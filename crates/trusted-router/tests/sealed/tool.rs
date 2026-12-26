//! The shared vectors of the command-line tool (`tool.json`), run through the library: the
//! files that a create writes, byte for byte, the results of a finished job, and the check
//! of a saved answer.

use super::custody::shared_key;
use super::files::{place, Folder};
use super::gateway::{reply, World};
use super::reads::refused;
use super::support::{list, text, unhex, unhex32, vectors, Seen, X25519, XWING};
use crate::batches::create::Prepared;
use crate::batches::error::SealedBatchErrorKind;
use crate::batches::files::{name_of, NewFile};
use crate::batches::frame::{owner_of, Header, Suite};
use crate::batches::hpke::{Private, PrivateHalf, Sender};
use crate::batches::job::HeldKey;
use crate::batches::{SealedBatchJob, SealedBatchResult};
use futures_util::TryStreamExt as _;
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;

const FILE: &str = "tool.json";

/// What a run of the tool printed.
fn printed(expect: &Value) -> Value {
    serde_json::from_str(text(&expect["stdout"])).unwrap()
}

async fn create_dry_run(seen: &Seen) {
    let with_xwing = [
        "create_dry_run_xwing",
        "create_dry_run_xwing_with_an_x25519_result_key",
    ];
    let cases = seen.cases_but(FILE, "create_dry_run", &with_xwing);
    for case in vectors(FILE)["create_dry_run"].as_array().unwrap() {
        let uses_xwing = case["suite"] == XWING || case["result_suite"] == XWING;
        assert_eq!(uses_xwing, with_xwing.contains(&text(&case["variant"])));
    }
    assert_eq!(cases.len(), 3);
    for case in cases {
        let folder = Folder::new();
        let args = list(&case["args"]);
        let flag = |name: &str| {
            let found = args.iter().position(|arg| arg == name).unwrap();
            text(&args[found + 1])
        };
        let (place, expect) = (place(&folder.file(flag("--job"))), &case["expect"]);
        // The tool seals each line as it is.
        let lines: Vec<_> = list(&expect["plaintexts"]).iter().map(text).collect();
        assert_eq!(
            text(&case["requests_jsonl"]).lines().collect::<Vec<_>>(),
            lines
        );
        let custom_ids = lines.iter().map(|line| {
            let request: Value = serde_json::from_str(line).unwrap();
            text(&request["custom_id"]).to_owned()
        });
        let given = &case["randomness"];
        let seed = Private::new(unhex32(&given["result_seed_hex"]));
        let prepared = Prepared {
            header: Header {
                suite: Suite::X25519,
                key_id: "0".repeat(32),
                endpoint: flag("--endpoint").to_owned(),
                model: flag("--model").to_owned(),
                count: lines.len(),
                owner: owner_of(text(&case["api_key"])).unwrap(),
                seal_id: unhex(&given["seal_id_hex"]).try_into().unwrap(),
                result_suite: Suite::X25519,
                result_public: PrivateHalf::from_seed(&seed).public().to_vec(),
                pool: None,
            },
            pool: None,
            result_key: HeldKey::Seed(seed),
            plaintexts: lines.iter().map(|line| line.as_bytes().to_vec()).collect(),
            custom_ids: Some(custom_ids.collect()),
            replaces: None,
            body: NewFile::create(&place.body, &place.body).unwrap(),
            place: place.clone(),
        };
        let key = shared_key();
        let frame = prepared.frame_for(&key).unwrap();
        let randomness = unhex32(&given["ikm_e_hex"]);
        let sender =
            Sender::begin_with_given_randomness(&randomness, &key.public_key, frame.header());
        let here = Arc::new(());
        let written = prepared.written(key, &frame, sender.unwrap(), &Arc::downgrade(&here));
        let (_, body) = written.unwrap();
        let name = name_of(&place.file);
        assert_eq!(folder.text(&name), text(&expect["job_file_json"]));
        assert_eq!(
            folder.text(&name_of(&place.body)),
            text(&expect["body_file"])
        );
        assert_eq!(body, text(&expect["body_file"]).as_bytes());

        let job = World::new().client().open(&place.file).await.unwrap();
        let found = json!({
            "dry_run": true, "batch_id": job.id(), "count": lines.len(), "suite": job.suite(),
            "result_suite": job.result_suite(), "job_file": name, "body_file": name_of(&place.body),
        });
        assert_eq!(found, printed(expect));
        assert_eq!([job.suite(), job.result_suite()], [X25519; 2]);
        case.done();
    }
}

/// The finished job of a set, in a folder of its own.
async fn opened(set: &str) -> (World, SealedBatchJob) {
    let (world, tool) = (World::new(), vectors(FILE));
    let file = world.folder.file(text(&tool[set]["args"][2]));
    fs::write(&file, text(&tool[set]["job_file_json"])).unwrap();
    let job = world.client().open(file).await.unwrap();
    (world, job)
}

/// The error of a read that did not verify, against what the tool printed of it.
fn unverified<T>(result: crate::Result<T>, printed: &Value) {
    let error = refused(result);
    assert_eq!(error.kind(), SealedBatchErrorKind::Check, "{error}");
    let found = json!({ "verified": false, "check": error.check() });
    assert_eq!(found, *printed, "{error}");
}

async fn results(seen: &Seen) {
    for case in seen.cases(FILE, "results.cases") {
        let (world, job) = opened("results").await;
        let expected = printed(&case["expect"]);
        for _ in 0..2 {
            let read = reply(200, text(&case["read_response_json"]));
            world.gateway().reads(|_, _| read);
        }
        let results: crate::Result<Vec<SealedBatchResult>> = job.results().try_collect().await;
        if expected["verified"] == false {
            assert_eq!(case["expect"]["answers_jsonl"], Value::Null);
            unverified(results, &expected);
            case.done();
            continue;
        }
        let results = results.unwrap();
        let lines = results.iter().map(|result| {
            let plaintext = std::str::from_utf8(&result.plaintext).unwrap();
            format!("{plaintext}\n")
        });
        assert_eq!(
            lines.collect::<String>(),
            text(&case["expect"]["answers_jsonl"])
        );
        let status = job.refresh().await.unwrap();
        let summary = status.summary.unwrap();
        let found = json!({
            "verified": true, "batch_id": status.id, "status": status.status,
            "count": summary.count, "written": results.len(),
        });
        assert_eq!(found, expected);
        case.done();
    }
}

async fn verify(seen: &Seen) {
    for case in seen.cases(FILE, "verify.cases") {
        let (world, job) = opened("verify").await;
        let expected = printed(&case["expect"]);
        let result = job.verify(text(&case["saved_response_json"])).await;
        if expected["verified"] == false {
            unverified(result, &expected);
        } else {
            let summary = result.unwrap();
            let found = json!({
                "verified": true, "batch_id": job.id(), "status": summary.status.as_str(),
                "count": summary.count,
            });
            assert_eq!(found, expected);
        }
        assert_eq!(world.gateway().asked, []);
        case.done();
    }
}

#[tokio::test]
async fn the_two_files_of_a_create_are_the_tools_byte_for_byte() {
    create_dry_run(&Seen::default()).await;
}

#[tokio::test]
async fn the_results_of_a_finished_job_are_the_tools() {
    results(&Seen::default()).await;
}

#[tokio::test]
async fn the_check_of_a_saved_answer_is_the_tools() {
    verify(&Seen::default()).await;
}

#[tokio::test]
async fn every_set_and_every_case_is_run() {
    let seen = Seen::default();
    create_dry_run(&seen).await;
    results(&seen).await;
    verify(&seen).await;
    seen.is_whole(FILE);
    let tool = vectors(FILE);
    let members = tool.as_object().unwrap().keys().map(String::as_str);
    let expected = ["about", "create_dry_run", "results", "set", "verify"];
    assert_eq!(members.collect::<Vec<_>>(), expected);
}

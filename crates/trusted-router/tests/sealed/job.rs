//! The job file: every case of the shared `job-file.json`, one change at a time in
//! a file that is otherwise whole, and how it is written, changed and read again.

use super::files::{job_file, place, said, Folder};
use super::support::{
    b64, list, number, opens, pair_of, text, to_b64, unhex, unhex32, vectors, KeyStore, Seen, XWING,
};
use crate::batches::error::{SealedBatchError, SealedBatchErrorKind};
use crate::batches::files::{taken, FileInfo, JobPlace, Step};
use crate::batches::frame::{answer_info, Place};
use crate::batches::hpke::PrivateHalf;
use crate::batches::job::{
    decode_job_file, encode_job_file, job_file_bytes, read_job_file, update_job_file,
    write_new_job_file, HeldKey, JobFile, SealedBatchState, Stage,
};
use crate::batches::recipient::Opener;
use crate::batches::results::BatchView;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

pub(super) fn text_of(variant: &str) -> String {
    let file = vectors("job-file.json");
    let mut cases = list(&file["cases"]).iter();
    let found = cases.find(|case| case["variant"] == variant).unwrap();
    text(&found["job_file_json"]).to_owned()
}

pub(super) fn job_of(variant: &str) -> JobFile {
    decode_job_file(text_of(variant).as_bytes()).unwrap()
}

fn decode(raw: impl AsRef<[u8]>) -> Result<(), SealedBatchError> {
    decode_job_file(raw.as_ref()).map(|_| ())
}

fn write_new(file: &Path, data: &str) -> Result<(), SealedBatchError> {
    write_new_job_file(&place(file), data.as_bytes())
}

/// The state that every client saves once a batch has been accepted.
const ACCEPTED: Stage = Stage::Accepted { receipt: None };

/// The reason that this library gives for a rule of the vectors.
fn reason_of(rule: &str) -> &'static str {
    match rule {
        "json" | "members" | "forms" | "state" | "receipt" | "refusal" | "custom_ids" => {
            "job_file_invalid"
        }
        "seed" => "job_file_seed_mismatch",
        "version" => "job_file_version",
        "batch_id" | "header_fields" | "result_key" | "epoch" | "replaces" => "job_file_mismatch",
        _ => panic!("another rule: {rule}"),
    }
}

#[test]
fn every_shared_job_file_is_read_or_refused_as_it_says() {
    let seen = Seen::default();
    let mut unavailable = 0;
    for case in seen.cases("job-file.json", "cases") {
        let (name, raw) = (text(&case["variant"]), text(&case["job_file_json"]));
        let decoded = decode_job_file(raw.as_bytes());
        // The seed's key pair needs ML-KEM-768, so even a wrong one is not noticed
        // here.
        if name.starts_with("xwing") && raw.contains("\"private_seed\"") {
            let expected = (
                SealedBatchErrorKind::SuiteUnavailable,
                "xwing_unavailable".into(),
            );
            assert_eq!(said(decoded), expected, "{name}");
            unavailable += 1;
            case.done();
            continue;
        }
        let expect = &case["expect"];
        if expect["accepted"] == false {
            assert_eq!(
                said(decoded),
                job_file(reason_of(text(&expect["rule"]))),
                "{name}"
            );
            case.done();
            continue;
        }
        let job = decoded.unwrap_or_else(|error| panic!("{name}: {error}"));
        let written = if expect["written_as_read"] == true {
            raw
        } else {
            text(&expect["writer_json"])
        };
        assert_eq!(*encode_job_file(&job), *written, "{name}");
        assert_eq!(job_file_bytes(&job).unwrap(), encode_job_file(&job));
        answer_opens(&case, &job, name);
        case.done();
    }
    assert_eq!(unavailable, 5);
    seen.is_whole("job-file.json");
}

/// The answer beside a job file opens with what the file holds, or with the key
/// that it names.
fn answer_opens(case: &Value, job: &JobFile, name: &str) {
    let Some(answer) = case.get("answer").filter(|_| name.starts_with("x25519")) else {
        return;
    };
    let opener = match &job.result_key {
        HeldKey::Seed(seed) => {
            assert_eq!(seed.as_slice(), unhex(&case["result_key"]["seed_hex"]));
            Opener::Seed(pair_of(&case["result_key"]))
        }
        HeldKey::External(named) => {
            assert_ne!(named, "");
            let private = PrivateHalf::from_bytes(unhex32(&case["result_key"]["private_hex"]));
            let store = KeyStore::new(private);
            assert_eq!(store.public, job.view.header.result_public);
            Opener::External(Arc::new(store))
        }
    };
    let returned: Value = serde_json::from_str(text(&answer["returned_json"])).unwrap();
    let view = &job.view;
    let info = answer_info(Place {
        batch_id: &view.batch_id,
        header_hash: &view.header_hash,
        index: number(&returned["index"]),
        count: view.header.count,
        run: text(&returned["run"]),
    });
    let (enc, ciphertext) = (b64(&returned["enc"]), b64(&returned["ciphertext"]));
    let opened = opens(&opener, &enc, &info, &ciphertext).unwrap();
    assert_eq!(opened, text(&answer["plaintext"]).as_bytes(), "{name}");
}

/// What the file says of an X-Wing key that is kept elsewhere can be read here.
#[test]
fn an_xwing_job_with_an_external_key_can_be_followed() {
    let job = job_of("xwing_external");
    assert_eq!(job.view.header.result_suite.name(), XWING);
    assert!(matches!(job.result_key, HeldKey::External(_)));
}

type Edit = fn(&mut Value);

/// One member changed in a file that is otherwise whole: the change, the file,
/// what is wrong with it, and words of the message.
const CHANGES: &[(&str, &str, Edit, &str, &str)] = &[
    (
        "an unknown member of result_key",
        "x25519_sealed",
        |d| d["result_key"]["note"] = json!("x"),
        "job_file_invalid",
        "result_key must hold",
    ),
    (
        "neither a seed nor an external name",
        "x25519_sealed",
        |d| remove(&mut d["result_key"], "private_seed"),
        "job_file_invalid",
        "exactly one",
    ),
    (
        "an empty external name",
        "x25519_external",
        |d| d["result_key"]["external"] = json!(""),
        "job_file_invalid",
        "result_key.external",
    ),
    (
        "a short seed",
        "x25519_sealed",
        |d| d["result_key"]["private_seed"] = json!("AAAA"),
        "job_file_invalid",
        "must be 32 bytes",
    ),
    (
        "a short public key",
        "x25519_sealed",
        |d| d["result_key"]["public_key"] = json!("AAAA"),
        "job_file_invalid",
        "result_key.public_key must be 32 bytes",
    ),
    (
        "another suite of the result key",
        "x25519_sealed",
        |d| d["result_key"]["suite"] = json!("other"),
        "job_file_invalid",
        "suite",
    ),
    (
        "an unknown state",
        "x25519_sealed",
        |d| d["state"] = json!("Accepted"),
        "job_file_invalid",
        "state must be",
    ),
    (
        "a sealed job without its body",
        "x25519_sealed",
        |d| remove(d, "body"),
        "job_file_invalid",
        "a sealed job file",
    ),
    (
        "a refused job without its body",
        "x25519_refused",
        |d| remove(d, "body"),
        "job_file_invalid",
        "a refused job file",
    ),
    (
        "a refused job with a receipt",
        "x25519_refused",
        |d| d["receipt"] = document("x25519_accepted")["receipt"].clone(),
        "job_file_invalid",
        "a refused job file",
    ),
    (
        "a short receipt",
        "x25519_accepted",
        |d| d["receipt"] = json!("AAAA"),
        "job_file_invalid",
        "receipt must be 64 bytes",
    ),
    (
        "a refusal of another epoch",
        "x25519_refused",
        |d| {
            within(d, "refusal", |raw| {
                let epoch = raw.find("\"epoch\":\"").unwrap() + 9;
                let digit = if raw[epoch..].starts_with('f') {
                    "e"
                } else {
                    "f"
                };
                format!("{}{digit}{}", &raw[..epoch], &raw[epoch + 1..])
            });
        },
        "job_file_mismatch",
        "another epoch",
    ),
    (
        "a refusal in another spelling",
        "x25519_refused",
        |d| within(d, "refusal", |raw| raw.replacen(',', ", ", 1)),
        "job_file_invalid",
        "one spelling",
    ),
    (
        "a body outside the folder",
        "x25519_sealed",
        |d| d["body"] = json!("../orders.sealed.body"),
        "job_file_invalid",
        "bare file name",
    ),
    (
        "a body in another folder on Windows",
        "x25519_sealed",
        |d| d["body"] = json!("..\\orders.sealed.body"),
        "job_file_invalid",
        "bare file name",
    ),
    (
        "a body that names a folder",
        "x25519_sealed",
        |d| d["body"] = json!(".."),
        "job_file_invalid",
        "bare file name",
    ),
    (
        "a body without a name",
        "x25519_sealed",
        |d| d["body"] = json!(""),
        "job_file_invalid",
        "bare file name",
    ),
    (
        "an epoch time as text",
        "x25519_sealed",
        |d| d["epoch"]["seal_not_after"] = json!("1"),
        "job_file_invalid",
        "epoch.seal_not_after must be a whole number",
    ),
    (
        "an epoch time before 1970",
        "x25519_sealed",
        |d| d["epoch"]["open_not_after"] = json!(-1),
        "job_file_invalid",
        "epoch.open_not_after must be a whole number",
    ),
    (
        "an epoch that the document does not name",
        "x25519_sealed",
        |d| d["epoch"]["id"] = json!("0".repeat(32)),
        "job_file_mismatch",
        "not named",
    ),
    (
        "a sealing key that its id does not name",
        "x25519_sealed",
        |d| {
            within(&mut d["key_evidence"], "document", |raw| {
                let mut document: Value = serde_json::from_str(raw).unwrap();
                for epoch in document["epochs"].as_array_mut().unwrap() {
                    for key in epoch["keys"].as_array_mut().unwrap() {
                        key["public_key"] = json!(to_b64([9; 32]));
                    }
                }
                document.to_string()
            });
        },
        "job_file_mismatch",
        "does not match its key_id",
    ),
    (
        "an epoch that is no id",
        "x25519_sealed",
        |d| d["epoch"]["id"] = json!(text(&d["epoch"]["id"]).to_uppercase()),
        "job_file_invalid",
        "epoch.id must be 32 lowercase hex digits",
    ),
    (
        "an empty token",
        "x25519_sealed",
        |d| d["key_evidence"]["att"] = json!(""),
        "job_file_invalid",
        "key_evidence.att",
    ),
    (
        "a key document that is none",
        "x25519_sealed",
        |d| d["key_evidence"]["document"] = json!("e30="),
        "job_file_invalid",
        "not a sealing-key document",
    ),
    (
        "base64 without its padding",
        "x25519_sealed",
        |d| d["enc"] = json!(text(&d["enc"]).trim_end_matches('=')),
        "job_file_invalid",
        "enc must be standard base64",
    ),
    (
        "a custom id that is no string",
        "x25519_sealed",
        |d| d["custom_ids"] = json!(["a", 1, "c"]),
        "job_file_invalid",
        "custom_ids",
    ),
    (
        "custom ids that are no list",
        "x25519_sealed",
        |d| d["custom_ids"] = json!("abc"),
        "job_file_invalid",
        "custom_ids",
    ),
    (
        "a count below 0",
        "x25519_sealed",
        |d| d["count"] = json!(-3),
        "job_file_mismatch",
        "count",
    ),
    (
        "a count as text",
        "x25519_sealed",
        |d| d["count"] = json!("3"),
        "job_file_invalid",
        "whole number",
    ),
    (
        "a batch id that is no text",
        "x25519_sealed",
        |d| d["batch_id"] = json!(1),
        "job_file_invalid",
        "batch_id must be a string",
    ),
    (
        "no header",
        "x25519_sealed",
        |d| d["header"] = json!("AAAA"),
        "job_file_invalid",
        "the header or enc is not a sealed batch's",
    ),
    (
        "an unnamed replaced file",
        "x25519_replaces",
        |d| d["replaces"]["job_file"] = json!(""),
        "job_file_invalid",
        "replaces.job_file",
    ),
    (
        "a replaced batch without a header",
        "x25519_replaces",
        |d| d["replaces"]["header"] = json!("AAAA"),
        "job_file_invalid",
        "header and enc",
    ),
    (
        "a replaced batch whose id is no text",
        "x25519_replaces",
        |d| d["replaces"]["batch_id"] = json!(1),
        "job_file_invalid",
        "header and enc",
    ),
    (
        "a replaced batch whose id is no batch id",
        "x25519_replaces",
        |d| d["replaces"]["batch_id"] = json!("batch_1"),
        "job_file_invalid",
        "header and enc",
    ),
    (
        "a replaced batch with a short signing key",
        "x25519_replaces",
        |d| d["replaces"]["epoch"]["result_signing_key"] = json!("AAAA"),
        "job_file_invalid",
        "replaces.epoch.result_signing_key must be 32 bytes",
    ),
];

fn remove(value: &mut Value, name: &str) {
    value.as_object_mut().unwrap().remove(name).unwrap();
}

/// Changes the text that a member holds in base64.
fn within(value: &mut Value, name: &str, change: fn(&str) -> String) {
    let raw = String::from_utf8(b64(&value[name])).unwrap();
    value[name] = json!(to_b64(change(&raw)));
}

fn document(variant: &str) -> Value {
    serde_json::from_str(&text_of(variant)).unwrap()
}

#[test]
fn one_wrong_member_refuses_the_file() {
    for (name, variant, edit, reason, words) in CHANGES {
        let mut changed = document(variant);
        assert!(decode(changed.to_string()).is_ok(), "{variant}");
        edit(&mut changed);
        let error = decode(changed.to_string()).expect_err(name);
        assert_eq!(
            (error.kind(), error.reason()),
            (SealedBatchErrorKind::JobFile, *reason),
            "{name}: {error}"
        );
        assert!(error.to_string().contains(words), "{name}: {error}");
    }
}

/// A count that is no whole number at most 2^53 is told from one that is another batch's,
/// however far that is away.
#[test]
fn a_wrong_count_is_named_as_another_batchs_or_as_none() {
    let beyond = format!("-1{}", "0".repeat(400));
    for (spelled, reason) in [
        ("3", ""),
        ("4", "job_file_mismatch"),
        ("0", "job_file_mismatch"),
        ("-3", "job_file_mismatch"),
        ("2147483648", "job_file_mismatch"),
        ("9007199254740992", "job_file_mismatch"),
        ("-9223372036854775809", "job_file_mismatch"),
        ("9007199254740993", "job_file_invalid"),
        ("3.0", "job_file_invalid"),
        ("3e0", "job_file_invalid"),
        (&beyond, "job_file_invalid"),
    ] {
        let given = format!("\"count\":{spelled}");
        let raw = text_of("x25519_sealed").replacen("\"count\":3", &given, 1);
        assert!(raw.contains(&given));
        let found = decode(raw);
        let found = found.map_err(|error| error.reason().to_owned());
        assert_eq!(found.err().unwrap_or_default(), reason, "{spelled}");
    }
}

#[test]
fn a_job_file_that_does_not_parse_carries_nothing_of_itself() {
    let raw = text_of("x25519_sealed").into_bytes();
    let seed = text(&document("x25519_sealed")["result_key"]["private_seed"]).to_owned();
    let with = |place: usize, bytes: &[u8]| [&raw[..place], bytes, &raw[place..]].concat();
    for damaged in [
        raw[..raw.len() - 1].to_vec(),
        with(40, &[0xff]),
        with(0, "\u{feff}".as_bytes()),
    ] {
        let error = decode(damaged).unwrap_err();
        assert!(error.to_string().contains("not JSON"), "{error}");
        assert!(!format!("{error:?} {error}").contains(&seed));
        assert!(std::error::Error::source(&error).is_none());
    }
    assert!(decode("[]").unwrap_err().to_string().contains("an object"));
    let large = decode(vec![b' '; 64 * 1024 * 1024 + 1]).unwrap_err();
    assert!(large.to_string().contains("too large"));
    for version in ["1e0", "1.0", "\"1\"", "null", "-1", "9007199254740993"] {
        let raw = format!("{{\"v\":{version}}}");
        assert_eq!(said(decode(raw)), job_file("job_file_version"), "{version}");
    }
    let newer = decode("{\"v\":2}").unwrap_err().to_string();
    assert!(newer.contains("version 2, newer than"), "{newer}");
    assert_eq!(said(decode("{}")), job_file("job_file_invalid"));
}

/// The rest of the file stays readable when the seed is the only thing wrong.
#[test]
fn a_seed_of_another_key_is_named_as_that_and_never_shown() {
    let mut changed = document("x25519_sealed");
    let other = to_b64([7; 32]);
    changed["result_key"]["private_seed"] = json!(other);
    let error = decode(changed.to_string()).unwrap_err();
    assert_eq!(error.reason(), "job_file_seed_mismatch");
    let shown = format!("{error:?} {error}");
    assert!(!shown.contains(&other) && !shown.contains(text(&changed["result_key"]["public_key"])));
}

#[test]
fn a_job_that_would_not_open_again_as_itself_is_not_written() {
    type Change = fn(&mut JobFile);
    let changes: [(Change, &str, &str); 6] = [
        (
            |job| job.result_key = HeldKey::External(String::new()),
            "job_file_invalid",
            "external",
        ),
        (
            |job| {
                job.stage = Stage::Accepted {
                    receipt: Some("AAAA".into()),
                }
            },
            "job_file_invalid",
            "receipt",
        ),
        (
            |job| job.stage = Stage::Sealed { body: "a/b".into() },
            "job_file_invalid",
            "body",
        ),
        (
            |job| job.seal_not_after = 0,
            "job_file_mismatch",
            "epoch times",
        ),
        (
            |job| job.custom_ids = Some(Vec::new()),
            "job_file_invalid",
            "custom_ids",
        ),
        (|job| job.evidence.att.clear(), "job_file_invalid", "att"),
    ];
    for (change, reason, words) in changes {
        let mut job = job_of("x25519_sealed");
        change(&mut job);
        let error = job_file_bytes(&job).unwrap_err();
        assert_eq!(said(Err::<(), _>(error)), job_file(reason), "{words}");
        let error = job_file_bytes(&job).unwrap_err().to_string();
        assert!(
            error.contains("would not reopen (") && error.contains(words),
            "{error}"
        );
    }
    // It would open again, but as another value than the one in hand.
    let mut job = job_of("x25519_sealed");
    job.view.header_hash = [0; 32];
    let error = job_file_bytes(&job).unwrap_err();
    assert_eq!(error.reason(), "job_file_invalid");
    assert!(
        error
            .to_string()
            .contains("would not reopen as it was written"),
        "{error}"
    );
}

#[test]
fn a_job_file_is_changed_whole_and_only_while_it_holds_its_own_job() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    let job = job_of("x25519_sealed");
    let id = job.view.batch_id.clone();
    let place = place(&file);
    write_new(&file, &text_of("x25519_sealed")).unwrap();
    assert!(read_job_file(&place, Some(&id)).unwrap() == job);

    let (before, after) = update_job_file(&place, &id, |_| Some(ACCEPTED)).unwrap();
    assert!(before == job.stage && after.stage == ACCEPTED);
    assert!(read_job_file(&place, None).unwrap() == after);
    #[cfg(unix)]
    assert_eq!(super::files::mode_of(&file), 0o600);

    // Nothing to change, so nothing is written.
    let info = FileInfo::at(&file).unwrap();
    let (before, same) = update_job_file(&place, &id, |_| None).unwrap();
    assert!(before == ACCEPTED && same == after && info == FileInfo::at(&file).unwrap());

    // Another batch has its name now.
    let other = job_of("xwing_external").view.batch_id;
    let asked = |_: &Stage| -> Option<Stage> { panic!("asked about another batch") };
    let error = update_job_file(&place, &other, asked)
        .map(|_| ())
        .unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        ("job_file_changed", Some(file.as_path()))
    );
    assert_eq!(
        said(read_job_file(&place, Some(&other))),
        job_file("job_file_changed")
    );

    // A state that would not be read again is not written.
    let wrong = |_: &Stage| {
        Some(Stage::Accepted {
            receipt: Some("AAAA".into()),
        })
    };
    assert_eq!(
        said(update_job_file(&place, &id, wrong)),
        job_file("job_file_invalid")
    );
    assert!(read_job_file(&place, None).unwrap() == after);
    assert_eq!(folder.names(), ["orders.sealed.json"]);

    // The stored body has the name that goes with the job file's own.
    fs::write(folder.file("renamed.json"), text_of("x25519_sealed")).unwrap();
    let renamed = folder.file("renamed.json");
    let error = read_job_file(&super::files::place(&renamed), None)
        .map(|_| ())
        .unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        ("job_file_invalid", Some(renamed.as_path()))
    );
    assert!(error.to_string().contains("companion name"), "{error}");
}

/// A sealed job's file with other custom ids or none, as another client might
/// save it.
fn without_custom_ids(stage: Option<Stage>) -> String {
    let mut job = job_of("x25519_sealed");
    job.custom_ids = None;
    if let Some(stage) = stage {
        job.stage = stage;
    }
    job_file_bytes(&job).unwrap().to_string()
}

#[test]
fn what_another_program_saves_while_the_new_file_is_written_counts_in_the_change() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    let place = place(&file);
    let sealed = job_of("x25519_sealed");
    let id = sealed.view.batch_id.clone();
    assert!(sealed.custom_ids.is_some());
    let accept = |now: &Stage| (now.state() != SealedBatchState::Accepted).then_some(ACCEPTED);

    // It saves that the job is accepted: then nothing is left to change.
    write_new(&file, &text_of("x25519_sealed")).unwrap();
    let theirs = without_custom_ids(Some(ACCEPTED));
    let saved = theirs.clone();
    folder.before(Step::Sync, 1, move |file| fs::write(file, &saved).unwrap());
    let (before, after) = update_job_file(&place, &id, accept).unwrap();
    assert!(before == ACCEPTED && after.custom_ids.is_none());
    assert_eq!(
        (folder.text("orders.sealed.json"), folder.names().len()),
        (theirs.clone(), 1)
    );

    // It saves something else: then the change is made to that.
    fs::write(&file, text_of("x25519_sealed")).unwrap();
    let saved = without_custom_ids(None);
    folder.before(Step::Sync, 1, move |file| fs::write(file, &saved).unwrap());
    let (before, after) = update_job_file(&place, &id, accept).unwrap();
    assert!(before == sealed.stage && after.stage == ACCEPTED && after.custom_ids.is_none());
    assert_eq!(
        (folder.text("orders.sealed.json"), folder.names().len()),
        (theirs, 1)
    );
}

#[test]
fn a_job_file_that_another_program_changes_again_and_again_is_left_to_it() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    let versions = [text_of("x25519_sealed"), without_custom_ids(None)];
    write_new(&file, &versions[0]).unwrap();
    let id = job_of("x25519_sealed").view.batch_id;
    let (turn, theirs) = (AtomicUsize::new(0), versions.clone());
    let saved = folder.before(Step::Sync, 100, move |file| {
        let next = turn.fetch_add(1, Ordering::SeqCst) + 1;
        fs::write(file, &theirs[next % 2]).unwrap();
    });
    let error = update_job_file(&place(&file), &id, |_| Some(ACCEPTED))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        ("job_file_changed", Some(file.as_path()))
    );
    assert!(error.to_string().contains("keeps changing"), "{error}");
    assert_eq!(saved.load(Ordering::SeqCst), 10);
    assert_eq!(
        (&folder.text("orders.sealed.json"), folder.names().len()),
        (&versions[0], 1)
    );
}

/// Two calls of one process change the file one after the other, so neither
/// loses what the other learned.
#[test]
fn changes_of_one_process_take_turns() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    write_new(&file, &text_of("x25519_sealed")).unwrap();
    let id = job_of("x25519_sealed").view.batch_id;
    let place = place(&file);
    let (inside, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let changed = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let written = update_job_file(&place, &id, |now| {
                    let count = inside.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(count, Ordering::SeqCst);
                    std::thread::yield_now();
                    inside.fetch_sub(1, Ordering::SeqCst);
                    (now.state() != SealedBatchState::Accepted).then_some(ACCEPTED)
                });
                let (before, after) = written.unwrap();
                assert!(after.stage == ACCEPTED);
                changed.fetch_add(usize::from(before != ACCEPTED), Ordering::SeqCst);
            });
        }
    });
    assert_eq!((most.into_inner(), changed.into_inner()), (1, 1));
    assert_eq!(folder.names(), ["orders.sealed.json"]);
}

/// Begins a read on another thread, which says here when it has ended.
fn read_elsewhere(place: &JobPlace) -> mpsc::Receiver<()> {
    let (ends, ended) = mpsc::channel();
    let place = place.clone();
    std::thread::spawn(move || {
        read_job_file(&place, None).unwrap();
        ends.send(())
    });
    ended
}

#[test]
fn a_read_waits_for_a_change_of_the_same_process_and_not_for_another_read() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    write_new(&file, &text_of("x25519_sealed")).unwrap();
    let id = job_of("x25519_sealed").view.batch_id;
    let place = place(&file);
    let long = Duration::from_secs(20);
    let ((says, said), reader) = (mpsc::channel(), place.clone());
    folder.before(Step::Rename, 1, move |_| {
        let ended = read_elsewhere(&reader);
        let waits = ended.recv_timeout(Duration::from_millis(200)).is_err();
        says.send((waits, ended)).unwrap();
    });
    update_job_file(&place, &id, |_| Some(ACCEPTED)).unwrap();
    let (waits, ended) = said.try_recv().unwrap();
    assert!(waits);
    // It goes on now, and has ended before the next step is watched.
    ended.recv_timeout(long).unwrap();
    let ((says, said), reader) = (mpsc::channel(), place.clone());
    folder.before(Step::Read, 1, move |_| {
        let ended = read_elsewhere(&reader).recv_timeout(long);
        says.send(ended).unwrap();
    });
    assert!(read_job_file(&place, None).unwrap().stage == ACCEPTED);
    assert_eq!(said.try_recv().unwrap(), Ok(()));
}

#[test]
fn an_empty_job_file_is_named_as_one_except_for_a_job_that_was_open() {
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    fs::write(&file, "").unwrap();
    let place = place(&file);
    let error = read_job_file(&place, None).map(|_| ()).unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        ("job_file_empty", Some(file.as_path()))
    );
    // The whole text: that nothing was sent, and that the files can go, is said on
    // one condition only.
    assert_eq!(
        error.to_string(),
        "orders.sealed.json is empty, and nothing in it says why. If a new batch was being made \
         at this name when its process ended, and nothing else has touched the file, nothing of \
         that batch was sent, and orders.sealed.json and orders.sealed.body can both go. If the \
         file may ever have held a job (a copy that broke off, a disk that was full, a name used \
         before), keep both files and look for a copy first."
    );
    let error = read_job_file(&place, Some("batch_x"))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(error.reason(), "job_file_invalid");
    assert!(error.to_string().contains("not JSON"), "{error}");
}

#[test]
fn a_job_file_that_is_missing_or_no_regular_file_is_not_read() {
    let folder = Folder::new();
    let read = |name: &str| read_job_file(&place(&folder.file(name)), None).map(|_| ());
    let error = read("orders.json").unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        (
            "job_file_missing",
            Some(folder.file("orders.json").as_path())
        )
    );
    assert_eq!(error.to_string(), "no job file at orders.json");
    fs::create_dir(folder.file("folder.json")).unwrap();
    assert!(read("folder.json")
        .unwrap_err()
        .to_string()
        .contains("regular file"));
    let large = fs::File::create(folder.file("large.json")).unwrap();
    large.set_len(64 * 1024 * 1024 + 1).unwrap();
    assert!(read("large.json")
        .unwrap_err()
        .to_string()
        .contains("too large"));
    assert_eq!(taken(&folder.file("large.json")), Some(false));
}

/// The file holds what the view was made from, and nothing of it is shown by
/// accident: neither type of the library that holds the seed can be printed or
/// copied, but the seed itself has a printed form that says nothing.
#[test]
fn a_held_seed_is_not_shown() {
    let job = job_of("x25519_sealed");
    let HeldKey::Seed(seed) = &job.result_key else {
        panic!("not a seed");
    };
    let given = document("x25519_sealed");
    assert_eq!(seed.as_slice(), b64(&given["result_key"]["private_seed"]));
    assert_eq!(format!("{seed:?}"), "Private(..)");
    let view = BatchView::new(
        job.view.raw_header.clone(),
        job.view.enc.clone(),
        job.view.epoch.clone(),
        job.view.signing_public,
    );
    assert!(view.unwrap() == job.view);
}

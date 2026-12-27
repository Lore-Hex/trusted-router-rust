//! Sealed Pool orders: two whole jobs that the gateway's own code made
//! (`gateway/pool-job.json`), read as a caller reads them, and what an error says of an
//! order that is not taken.

use super::create::{ended, no, requests, until};
use super::files::place;
use super::gateway::{
    lost, ok, orders, refuse, refuse_with, reply, Asked, Batch, World, CALLER, ENDPOINT,
};
use super::holder::random;
use super::reads::refused;
use super::support::{
    b64, list, number, opener_of, signing, text, unhex32, vectors, KeyStore, Seen, X25519, XWING,
};
use crate::batches::call::Reply;
use crate::batches::error::{SealedBatchErrorKind, SealedBatchOutcome};
use crate::batches::files::name_of;
use crate::batches::frame::Header;
use crate::batches::hpke::{Private, PrivateHalf};
use crate::batches::job::{
    job_file_bytes, write_new_job_file, HeldKey, JobFile, KeyEvidence, SealedBatchState, Stage,
};
use crate::batches::objects::SealedBatchEnd;
use crate::batches::results::{BatchView, SealedBatchSummary, SealedBatchUsage};
use crate::batches::{
    BatchPoolTerms, Batches, NewSealedBatch, SealedBatchJob, SealedBatchResult, StoredSealedBatch,
};
use crate::Result;
use futures_util::future::join;
use futures_util::TryStreamExt as _;
use serde_json::{json, Value};
use std::fs;
use std::time::Duration;

const FILE: &str = "gateway/pool-job.json";
const HOUR: Duration = Duration::from_secs(3600);
const GRADE: &str = "professional";

fn terms() -> BatchPoolTerms {
    BatchPoolTerms::new("85%", "4h").on_deadline("cancel")
}

fn order(world: &World) -> NewSealedBatch {
    NewSealedBatch::new(ENDPOINT, GRADE, requests(), world.file()).pool(terms())
}

fn stored(world: &World) -> StoredSealedBatch {
    StoredSealedBatch::new(world.file())
}

async fn all(job: &SealedBatchJob) -> Result<Vec<SealedBatchResult>> {
    job.results().try_collect().await
}

// --- the jobs that the gateway's own code made --------------------------------------------

/// A case's two files, as a create leaves them before it sends the body, and a client
/// with its owner's key. The key evidence is `sealing-document.json`'s.
fn held(case: &Value, external: Option<&str>) -> (World, Batches) {
    let world = World::new();
    let place = place(&world.file());
    let evidence = &vectors("sealing-document.json")["valid"];
    let answer: Value = serde_json::from_str(text(&evidence["answer_json"])).unwrap();
    let record = &vectors("epochs.json")["epochs"]["epoch"]["record"];
    let bytes = |value: &Value| text(value).as_bytes().to_vec();
    let view = BatchView::new(
        b64(&case["header_b64"]),
        b64(&case["enc_b64"]),
        text(&case["epoch"]).to_owned(),
        signing(text(&case["signing_key"])),
    );
    let custom_ids = list(&case["custom_ids"]).iter();
    let job = JobFile {
        view: view.unwrap(),
        result_key: match external {
            Some(name) => HeldKey::External(name.to_owned()),
            None => HeldKey::Seed(Private::new(unhex32(&case["result_key"]["seed_hex"]))),
        },
        seal_not_after: number(&record["seal_not_after"]),
        open_not_after: number(&record["open_not_after"]),
        evidence: KeyEvidence {
            document: b64(&answer["document"]),
            att: text(&answer["att"]).to_owned(),
            custody_list: bytes(&evidence["custody_list_json"]),
            custody_bundle: bytes(&evidence["custody_bundle_json"]),
        },
        stage: Stage::Sealed {
            body: name_of(&place.body),
        },
        replaces: None,
        custom_ids: Some(custom_ids.map(|id| text(id).to_owned()).collect()),
    };
    assert_eq!(job.view.batch_id, text(&case["batch_id"]));
    write_new_job_file(&place, job_file_bytes(&job).unwrap().as_bytes()).unwrap();
    fs::write(&place.body, text(&case["create_body_json"])).unwrap();
    let client = world.client_with(Some(text(&case["api_key_preimage"])));
    (world, client)
}

fn summary_of(case: &Value) -> SealedBatchSummary {
    let expect = &case["expect"];
    let count = |name: &str| number(&expect[name]);
    let used = |name: &str| number(&expect["usage"][name]);
    SealedBatchSummary {
        status: match text(&expect["status"]) {
            "expired" => SealedBatchEnd::Expired,
            "failed" => SealedBatchEnd::Failed,
            other => panic!("{other}"),
        },
        count: number(&case["count"]),
        completed: count("completed"),
        failed: count("failed"),
        created_at: number(&expect["created_at"]),
        finalized_at: number(&expect["finalized_at"]),
        ended_at: number(&expect["ended_at"]),
        usage: SealedBatchUsage {
            prompt_tokens: used("prompt_tokens"),
            completion_tokens: used("completion_tokens"),
            cost_microdollars: used("cost_microdollars"),
            is_byok: false,
        },
    }
}

#[tokio::test]
async fn a_pool_job_that_the_gateway_made_is_sent_followed_and_read() {
    let seen = Seen::default();
    let cases = seen.cases(FILE, "cases");
    let suites = cases.iter().map(|case| text(&case["result_key"]["suite"]));
    assert_eq!(suites.collect::<Vec<_>>(), [X25519, XWING]);
    for case in cases {
        // Without ML-KEM-768 the library opens no answer to the other suite. With the key
        // kept elsewhere it takes every other step.
        let opens = text(&case["result_key"]["suite"]) == X25519;
        assert_eq!(opener_of(&case["result_key"]).is_some(), opens);
        let header = Header::parse(&b64(&case["header_b64"])).unwrap();
        assert_eq!(header.result_public, b64(&case["result_key"]["public_b64"]));
        let its = list(&case["expect"]["answers"]).iter();
        let custom_ids: Vec<_> = its.map(|answer| answer["custom_id"].clone()).collect();
        assert_eq!(*list(&case["custom_ids"]), custom_ids);
        let (world, client) = held(&case, (!opens).then_some("kept elsewhere"));
        let id = text(&case["batch_id"]);
        let says = |status: u16, member: &str| reply(status, text(&case[member]));
        let opened = || client.open(world.file());

        // The create goes as the gateway got it, and the library accepts the answer.
        let job = opened().await.unwrap();
        assert_eq!(
            (job.id(), job.result_suite()),
            (id, text(&case["result_key"]["suite"]))
        );
        assert_eq!(job.state().await.unwrap(), SealedBatchState::Sealed);
        let taken = says(202, "create_response_json");
        world.gateway().creates(|_| taken);
        let created = client.create(stored(&world)).await.unwrap();
        assert_eq!(created.id(), id);
        assert_eq!(world.gateway().kinds(), ["create"]);
        assert_eq!(world.gateway().bodies()[0], text(&case["create_body_json"]));
        assert_eq!(world.folder.names(), ["orders.sealed.json"]);
        let answer: Value = serde_json::from_str(text(&case["create_response_json"])).unwrap();
        let kept = world.stored("orders.sealed.json");
        assert_eq!(kept["receipt"], answer["seal"]["receipt"]);
        assert_eq!(answer["seal"]["header_hash"], case["header_hash_hex"]);

        // While it runs: the gateway's status and counts, and no summary.
        let running = says(200, "running_response_json");
        world.gateway().reads(|_, _| running);
        let status = opened().await.unwrap().refresh().await.unwrap();
        let expect = &case["expect"];
        let found = (status.id.as_str(), status.status.as_deref(), status.state);
        let running = expect["running"]["status"].as_str();
        assert_eq!(found, (id, running, SealedBatchState::Accepted));
        assert_eq!(
            (status.ended, status.summary, status.receipt_verified),
            (false, None, true)
        );
        let counts = json!({
            "total": case["count"], "completed": expect["running"]["completed"],
            "failed": expect["running"]["failed"],
        });
        assert_eq!(status.request_counts, Some(counts));

        // `wait` goes on past such a read, and ends on the signed summary.
        for member in ["running_response_json", "read_response_json"] {
            let answer = says(200, member);
            world.gateway().reads(|_, _| answer);
        }
        let status = opened().await.unwrap().wait(HOUR).await.unwrap();
        assert_eq!((status.ended, world.gateway().pauses.len()), (true, 1));
        assert_eq!(status.status.as_deref(), expect["status"].as_str());
        assert_eq!(status.summary, Some(summary_of(&case)));

        // One answer for each request, from the run that the summary names for it.
        let finished = says(200, "read_response_json");
        world.gateway().reads(|_, _| finished);
        let results = all(&opened().await.unwrap()).await;
        if opens {
            let results = results.unwrap();
            let answers = case.each("expect.answers");
            assert_eq!(results.len(), answers.len());
            let mut failed = 0;
            for ((result, answer), ran) in results
                .iter()
                .zip(answers)
                .zip(list(&case["runs_in_store"]))
            {
                let found = (
                    result.index as u64,
                    result.custom_id.as_deref(),
                    &*result.run,
                );
                let expected = (
                    number(&answer["index"]),
                    answer["custom_id"].as_str(),
                    text(&answer["run"]),
                );
                assert_eq!(found, expected);
                assert_eq!(result.plaintext, text(&answer["plaintext"]).as_bytes());
                let plaintext: Value = serde_json::from_str(text(&answer["plaintext"])).unwrap();
                assert_eq!(
                    (&result.response, &result.error),
                    (&plaintext["response"], &plaintext["error"])
                );
                assert!(list(ran).contains(&answer["run"]));
                failed += u64::from(!result.error.is_null());
                answer.done();
            }
            assert_eq!(failed, number(&expect["failed"]));
        } else {
            no(results, SealedBatchErrorKind::JobFile, "result_key_missing");
        }
        let saved = text(&case["read_response_json"]);
        assert_eq!(
            opened().await.unwrap().verify(saved).await.unwrap(),
            summary_of(&case)
        );

        // Each read names the batch, and gives both of its sealed headers.
        for asked in &world.gateway().asked[1..] {
            let Asked::Read {
                batch_id,
                header,
                enc,
                key,
            } = asked
            else {
                panic!("{asked:?}")
            };
            assert_eq!((&**batch_id, &**key), (id, text(&case["api_key_preimage"])));
            assert_eq!(
                [header, enc],
                [&case["header_b64"], &case["enc_b64"]].map(text)
            );
        }
        assert_eq!(world.gateway().asked.len(), 5);
        case.done();
    }
    seen.is_whole(FILE);
}

/// What the finished job says is noticed: each row changes one value of its read, which the
/// client then refuses.
#[tokio::test]
async fn a_finished_pool_job_with_another_value_is_refused() {
    type Change = fn(&mut Value);
    let cases: [(u8, &str, Option<usize>, Change); 8] = [
        (1, "summary_signature", None, |read| {
            read["final"]["usage"]["cost_microdollars"] = 0.into();
        }),
        (1, "summary_signature", None, |read| {
            read["final"]["status"] = "completed".into();
        }),
        (1, "summary_signature", None, |read| {
            read["final"]["ended_at"] = (number(&read["final"]["ended_at"]) - 1).into();
        }),
        (1, "summary_signature", None, |read| {
            read["final"]["kept"][1]["run"] = "155-1".into();
        }),
        (2, "answer_set", None, |read| {
            drop(read["results"].as_array_mut().unwrap().pop());
        }),
        (3, "answer_run", Some(1), |read| {
            read["results"][1]["run"] = "155-1".into();
        }),
        // Two answers in each other's place.
        (3, "answer_signature", Some(1), |read| {
            let runs = [0, 1].map(|index| read["results"][index]["run"].clone());
            for (index, run) in [1, 0].into_iter().zip(runs) {
                let other = &mut read["results"][index];
                (other["index"], other["run"]) = ((1 - index).into(), run);
            }
        }),
        (3, "answer_signature", Some(0), |read| {
            read["results"][0]["ciphertext"] = read["results"][1]["ciphertext"].clone();
        }),
    ];
    let case = &vectors(FILE)["cases"][0];
    for (check, reason, index, change) in cases {
        let (world, client) = held(case, None);
        let mut read = serde_json::from_str(text(&case["read_response_json"])).unwrap();
        change(&mut read);
        world.gateway().reads_as(&read);
        let mut results = client.open(world.file()).await.unwrap().results();
        // The first that comes is the error.
        let error = refused(results.try_next().await);
        let found = (error.kind(), error.check(), error.reason(), error.index());
        assert_eq!(
            found,
            (SealedBatchErrorKind::Check, Some(check), reason, index),
            "{error}"
        );
        assert!(results.try_next().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn the_answers_of_an_orders_runs_may_come_in_any_order_and_are_given_in_the_requests() {
    let case = &vectors(FILE)["cases"][0];
    let (world, client) = held(case, None);
    let mut read: Value = serde_json::from_str(text(&case["read_response_json"])).unwrap();
    read["results"].as_array_mut().unwrap().reverse();
    world.gateway().reads_as(&read);
    let results = all(&client.open(world.file()).await.unwrap())
        .await
        .unwrap();
    let found = results.iter().map(|result| (result.index, &*result.run));
    assert_eq!(
        found.collect::<Vec<_>>(),
        [(0, "138-1"), (1, "213-1"), (2, "237-1")]
    );
}

#[tokio::test]
async fn another_jobs_receipt_does_not_verify_for_an_order_that_runs() {
    let cases = &vectors(FILE)["cases"];
    let (world, client) = held(&cases[0], None);
    let answer = |place: usize| -> Value {
        serde_json::from_str(text(&cases[place]["running_response_json"])).unwrap()
    };
    let mut read = answer(0);
    read["seal"]["receipt"] = answer(1)["seal"]["receipt"].clone();
    world.gateway().reads_as(&read);
    let status = client
        .open(world.file())
        .await
        .unwrap()
        .refresh()
        .await
        .unwrap();
    assert_eq!(
        (status.state, status.receipt_verified),
        (SealedBatchState::Sealed, false)
    );
    assert_eq!(status.status.as_deref(), Some("in_progress"));
}

// --- the time for reading --------------------------------------------------------------------

#[tokio::test]
async fn the_end_of_the_time_for_reading_is_told_as_28_days_or_as_25_for_an_order() {
    let over = || refuse(410, "batch_expired");
    for (days, other, is_order) in [("28-day", "25-day", false), ("25-day", "28-day", true)] {
        let world = World::new();
        let batch = |name: &str| {
            let batch = NewSealedBatch::new(ENDPOINT, GRADE, requests(), world.folder.file(name));
            if is_order {
                batch.pool(terms())
            } else {
                batch
            }
        };
        let part = format!("The {days} read window from ended_at has closed.");
        let job = world.client().create(batch("first.json")).await.unwrap();
        for _ in 0..3 {
            world.gateway().reads(move |_, _| over());
        }
        let errors = [
            refused(job.refresh().await),
            refused(job.wait(HOUR).await),
            refused(all(&job).await),
        ];
        for error in errors {
            let found = (error.outcome(), error.reason(), error.status_code());
            let expired = Some(SealedBatchOutcome::Expired);
            assert_eq!(found, (expired, "batch_expired", Some(410)));
            assert!(error.to_string().contains(&part), "{error}");
        }
        world.gateway().creates(move |_| over());
        let result = world.client().create(batch("second.json")).await;
        let gone = SealedBatchOutcome::Gone;
        let error = ended(result, gone, "batch_expired", Some(410), &part);
        assert!(!error.to_string().contains(other), "{error}");
    }
}

// --- an order that the gateway does not take ----------------------------------------------------

/// What an order may have as its model and as each of its terms, by the name that an error
/// gives.
const RULES: [(&str, &str); 5] = [
    (
        "model",
        "A Pool order takes a grade as its model: \"advanced\", \"professional\" or \"efficient\", \
         with or without \"trustedrouter/\" in front.",
    ),
    (
        "pool.max_price",
        "A Pool order takes as max_price a percentage in quotes from \"0.01%\" to \"10000%\", with \
         at most two decimal places (\"85%\", say).",
    ),
    (
        "pool.finish_within",
        "A sealed Pool order takes a finish_within from 60 seconds to three days, as a whole number \
         with s, m, h or d (\"4h\", say), and not \"instant\".",
    ),
    (
        "pool.on_deadline",
        "A sealed Pool order needs on_deadline: \"cancel\". Left out, it means \"spot\", which a \
         sealed order cannot have.",
    ),
    (
        "pool.min_privacy",
        "A sealed Pool order takes \"confidential\" as min_privacy, or none.",
    ),
];

/// The whole message of a no that names one of these.
fn says_no(code: &str, param: &str) -> String {
    let (_, rule) = RULES.iter().find(|(name, _)| *name == param).unwrap();
    format!(
        "the gateway said no (400 {code}, param {param}); sending the same body again would not \
         help, and the library does not seal again by itself. {rule} The model and the terms are part \
         of what was sealed: to change one, create a new batch with a new job file. The answer is not \
         signed, so it proves nothing about the batch."
    )
}

fn no_to(code: &'static str, param: impl Into<Value>) -> Reply {
    refuse_with(
        400,
        code,
        json!({ "param": param.into(), "message": "unit words" }),
    )
}

#[tokio::test]
async fn the_error_for_a_term_names_it_and_says_what_may_be_there() {
    let (now, bad) = ("sealed_pool_unavailable", "bad_request");
    let new = BatchPoolTerms::new;
    let cases = [
        (
            new("85%", "4d").on_deadline("cancel"),
            now,
            "pool.finish_within",
        ),
        (
            new("85%", "30s").on_deadline("cancel"),
            bad,
            "pool.finish_within",
        ),
        (new("85%", "4h"), now, "pool.on_deadline"),
        (terms().min_privacy("open"), now, "pool.min_privacy"),
        (new("85", "4h").on_deadline("cancel"), bad, "pool.max_price"),
    ];
    for (given, code, param) in cases {
        let world = World::new();
        world.gateway().creates(move |_| no_to(code, param));
        let result = world
            .client()
            .create(order(&world).pool(given.clone()))
            .await;
        // The whole message is the library's own: the gateway's words are not signed, and
        // not in it.
        let message = says_no(code, param);
        let stopped = SealedBatchOutcome::Stopped;
        let error = ended(result, stopped, code, Some(400), &message);
        assert_eq!((error.to_string(), error.param()), (message, Some(param)));
        // The terms went once, as they were given, and both files stay.
        let bodies = world.gateway().bodies();
        let sent: Value = serde_json::from_slice(&bodies[0]).unwrap();
        let mut expected = json!({
            "max_price": given.0.max_price, "finish_within": given.0.finish_within,
        });
        for (name, value) in [
            ("on_deadline", &given.0.on_deadline),
            ("min_privacy", &given.0.min_privacy),
        ] {
            if let Some(value) = value {
                expected[name] = json!(value);
            }
        }
        assert_eq!((bodies.len(), &sent["pool"]), (1, &expected));
        assert_eq!(
            world.folder.names(),
            ["orders.sealed.body", "orders.sealed.json"]
        );
        // A new batch with a new job file, as the message says, is taken.
        let file = world.folder.file("again.json");
        let again = NewSealedBatch::new(ENDPOINT, GRADE, requests(), file).pool(terms());
        world.client().create(again).await.unwrap();
        assert_eq!(world.gateway().bodies().len(), 2);
    }
}

#[tokio::test]
async fn terms_without_a_form_are_refused_before_anything_is_sealed_or_sent() {
    for given in [
        BatchPoolTerms::new("", "4h").on_deadline("cancel"),
        BatchPoolTerms::new("85%", "").on_deadline("cancel"),
        BatchPoolTerms::new("85%", "4h").on_deadline(""),
        terms().min_privacy("caf\u{e9}"),
    ] {
        let world = World::new();
        let result = world.client().create(order(&world).pool(given)).await;
        let error = no(result, SealedBatchErrorKind::Format, "invalid_value");
        assert!(error.to_string().contains("pool"), "{error}");
        assert!(world.gateway().asked.is_empty() && world.folder.names().is_empty());
    }
}

#[tokio::test]
async fn an_error_names_only_what_the_caller_gave_and_has_rules_for_orders_alone() {
    let world = World::new();
    let mut place = 0;
    let mut told = async |code: &'static str, param: Value, pool: bool, model: &str| {
        place += 1;
        let file = world.folder.file(&format!("{place}.json"));
        let batch = NewSealedBatch::new(ENDPOINT, model, requests(), file);
        let batch = if pool { batch.pool(terms()) } else { batch };
        world.gateway().creates(move |_| no_to(code, param));
        let result = world.client().create(batch).await;
        let error = ended(result, SealedBatchOutcome::Stopped, code, Some(400), "");
        assert!(
            !format!("{error} {error:?}").contains("unit words"),
            "{error:?}"
        );
        error
    };
    // A model that is no grade, as a managed batch has one.
    let bad = "bad_request";
    let model = told(bad, "model".into(), true, "unit/model").await;
    assert_eq!(
        (model.param(), model.to_string()),
        (Some("model"), says_no(bad, "model"))
    );
    // The same answer about a managed batch says nothing of grades and terms.
    let managed = told(bad, "model".into(), false, "unit/model").await;
    assert_eq!(managed.param(), Some("model"));
    let message = managed.to_string();
    assert!(message.starts_with("the gateway said no (400 bad_request, param model); "));
    assert!(
        !message.contains("grade") && !message.contains("terms"),
        "{message}"
    );
    // The form of the block. Whether such orders are taken at all is another matter.
    let form = told(bad, "pool".into(), true, GRADE).await;
    assert_eq!(form.param(), Some("pool"));
    let message = form.to_string();
    assert!(message.starts_with("the gateway said no (400 bad_request, param pool); "));
    assert!(
        !message.contains("Pool orders") && !message.contains("terms"),
        "{message}"
    );
    // No other name in an answer is repeated.
    for param in [
        json!("unit words"),
        json!("pool.unit words"),
        json!("pool."),
        json!("seal.suite"),
        json!(""),
        json!(null),
        json!(7),
        json!(["pool"]),
        json!({ "pool": "pool" }),
    ] {
        let other = told("sealed_pool_unavailable", param, true, GRADE).await;
        assert_eq!(other.param(), None);
        let message = other.to_string();
        assert!(message.starts_with("the gateway said no (400 sealed_pool_unavailable); "));
        assert!(
            !message.contains("param") && !message.contains("terms"),
            "{message}"
        );
    }
}

/// The answer of an instance that takes no sealed Pool orders from the account now.
fn not_now() -> Reply {
    refuse_with(400, "sealed_pool_unavailable", json!({ "param": "pool" }))
}

const NOT_THIS_SENDING: &str =
    "the gateway takes no sealed Pool orders from this account now (400 sealed_pool_unavailable, \
     param pool). It did not take this sending of the body, and the library does not seal again by \
     itself. If anything else may have sent the same body (another call with this job file, say), an \
     order may exist: refresh the job first, once no other call is working on its job file. The job \
     file and the stored body are kept. As long as no acceptance is known, \
     create(StoredSealedBatch::new(job_file)) can send the same bytes again once the gateway takes \
     sealed Pool orders. The answer is not signed, so it proves nothing about the batch.";
const MAYBE_AN_EARLIER_ONE: &str =
    "an instance of the gateway takes no sealed Pool orders from this account now (400 \
     sealed_pool_unavailable, param pool). This body may have been sent before, and an earlier \
     sending may have been accepted: refresh the job first, once no other call is working on its job \
     file. The batch may exist and may be running. The library removes neither the job file nor the \
     stored body: create it again from the job file (the same bytes), refresh it, or seal the \
     requests again with `replaces` (then a second batch may run and be charged beside the first).";

/// The error of an order that is not taken now: whether it says that nothing was taken, or
/// that an earlier sending may have been.
fn not_taken<T>(result: Result<T>, may_exist: bool) {
    let (outcome, message) = if may_exist {
        (SealedBatchOutcome::Uncertain, MAYBE_AN_EARLIER_ONE)
    } else {
        (SealedBatchOutcome::Stopped, NOT_THIS_SENDING)
    };
    let error = ended(
        result,
        outcome,
        "sealed_pool_unavailable",
        Some(400),
        message,
    );
    assert_eq!(
        (error.to_string().as_str(), error.param()),
        (message, Some("pool"))
    );
}

fn state_of(world: &World) -> String {
    text(&world.stored("orders.sealed.json")["state"]).to_owned()
}

#[tokio::test]
async fn an_order_that_is_not_taken_now_can_go_later_as_the_same_bytes() {
    let world = World::new();
    world.gateway().creates(|_| not_now());
    not_taken(world.client().create(order(&world)).await, false);
    assert_eq!(
        (state_of(&world), world.body().exists()),
        ("sealed".to_owned(), true)
    );
    world.client().create(stored(&world)).await.unwrap();
    let bodies = world.gateway().bodies();
    assert_eq!((bodies.len(), &bodies[0]), (2, &bodies[1]));
    assert_eq!(
        (state_of(&world), world.body().exists()),
        ("accepted".to_owned(), false)
    );
}

/// A gateway that stops taking sealed Pool orders goes on with those that it has, and it
/// refuses a repeated create of one of them like a new one.
#[tokio::test]
async fn an_order_that_may_have_been_sent_before_is_not_denied_and_a_read_says_what_it_is() {
    for by_another_call in [false, true] {
        for is_running in [false, true] {
            let world = World::new();
            world.gateway().stores(|_| lost());
            if by_another_call {
                let once = order(&world).timeout(Duration::ZERO);
                let result = world.client().create(once).await;
                ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
            }
            world.gateway().creates(|_| not_now());
            not_taken(
                if by_another_call {
                    world.client().create(stored(&world)).await
                } else {
                    world.client().create(order(&world)).await
                },
                true,
            );
            let bodies = world.gateway().bodies();
            assert_eq!((bodies.len(), &bodies[0]), (2, &bodies[1]));
            assert_eq!(fs::read(world.body()).unwrap(), *bodies[0]);
            assert_eq!(state_of(&world), "sealed");
            // Such an instance answers a read all the same.
            let job = world.client().open(world.file()).await.unwrap();
            if is_running {
                let status = job.refresh().await.unwrap();
                assert_eq!(status.status.as_deref(), Some("in_progress"));
                assert_eq!(
                    (state_of(&world), world.body().exists()),
                    ("accepted".to_owned(), false)
                );
            } else {
                world.gateway().reads(|_, _| refuse(410, "batch_expired"));
                let error = refused(job.refresh().await);
                assert_eq!(error.outcome(), Some(SealedBatchOutcome::Expired));
                assert_eq!(
                    (state_of(&world), world.body().exists()),
                    ("sealed".to_owned(), true)
                );
            }
        }
    }
}

/// While a create's one request is under way, another call sends the same body from the job
/// file, and the order is taken. This call then meets an instance that takes no such orders.
/// What it can know is what the other call recorded in the job file.
#[tokio::test]
async fn an_order_that_another_call_made_meanwhile_is_not_denied() {
    for (recorded, sends) in [("accepted", 2), ("refused", 3), ("sealed", 2)] {
        let world = World::new();
        let answer = world.gateway().holds();
        let client = world.client();
        let another = async {
            until(|| world.gateway().bodies().len() == 1).await;
            let other = world.client();
            match recorded {
                "accepted" => drop(other.create(stored(&world)).await.unwrap()),
                "refused" => {
                    world.gateway().stores(|_| lost());
                    world.gateway().stores(Batch::refused);
                    world
                        .gateway()
                        .reads(|_, _| refuse(503, "sealing_key_unavailable"));
                    let result = other.create(stored(&world)).await;
                    let outcome = SealedBatchOutcome::Refused;
                    ended(result, outcome, "sealing_key_expired", Some(409), "");
                }
                _ => {
                    world.gateway().stores(|_| lost());
                    let once = stored(&world).timeout(Duration::ZERO);
                    let result = other.create(once).await;
                    ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
                }
            }
            world.gateway().creates(|_| not_now());
            answer.add_permits(1);
        };
        let (result, ()) = join(client.create(order(&world)), another).await;
        match recorded {
            "accepted" => drop(result.unwrap()),
            _ => not_taken(result, recorded == "refused"),
        }
        let bodies = world.gateway().bodies();
        assert!(bodies.iter().all(|body| *body == bodies[0]));
        assert_eq!((state_of(&world).as_str(), bodies.len()), (recorded, sends));
        assert_eq!(world.body().exists(), recorded != "accepted");
        // The order is there, as a read says.
        let job = world.client().open(world.file()).await.unwrap();
        let status = job.refresh().await.unwrap();
        assert_eq!(
            (status.state, status.receipt_verified),
            (SealedBatchState::Accepted, true)
        );
        assert_eq!(status.id, world.only_batch().id());
    }
}

#[tokio::test]
async fn the_request_that_an_order_may_not_contain_is_named_to_a_caller_with_its_result_key() {
    let world = World::new();
    let key = std::sync::Arc::new(KeyStore::new(PrivateHalf::from_seed(&random())));
    let detail = r#"{"index":1,"rule":"pool_request","message":"unit why"}"#;
    world
        .gateway()
        .creates(|_| refuse(503, "sealing_key_unavailable"));
    for _ in 0..2 {
        world.gateway().stores(|batch| batch.rejected(detail));
    }
    let once = order(&world)
        .result_key(key.clone())
        .timeout(Duration::ZERO);
    let result = world.client().create(once).await;
    let uncertain = SealedBatchOutcome::Uncertain;
    ended(result, uncertain, "sealing_key_unavailable", Some(503), "");
    let result = world.client().create(stored(&world)).await;
    let part = "(result_key_missing)";
    let error = ended(
        result,
        SealedBatchOutcome::Unchecked,
        "detail_unverified",
        Some(400),
        part,
    );
    assert_eq!(error.param(), None);
    let result = world.client().create(stored(&world).result_key(key)).await;
    let rejected = SealedBatchOutcome::Rejected;
    let part = "request 1 is not valid (pool_request): unit why";
    let error = ended(result, rejected, "sealed_request_rejected", Some(400), part);
    assert_eq!((error.index(), error.param()), (Some(1), None));
}

/// Without the body a create reads the batch, and takes only what the epoch signed. That
/// the time for reading is over is no such thing.
#[tokio::test]
async fn with_the_stored_body_gone_a_refresh_says_what_the_gateway_answers() {
    let world = World::new();
    world.gateway().stores(|_| lost());
    let once = order(&world).timeout(Duration::ZERO);
    let (uncertain, client) = (SealedBatchOutcome::Uncertain, world.client());
    ended(client.create(once).await, uncertain, "no_answer", None, "");
    fs::remove_file(world.body()).unwrap();
    for _ in 0..2 {
        world.gateway().reads(|_, _| refuse(410, "batch_expired"));
    }
    let part =
        "The batch may exist all the same: refresh the job to see what the gateway says of it";
    let error = ended(
        client.create(stored(&world)).await,
        uncertain,
        "body_missing",
        None,
        part,
    );
    assert!(error.to_string().ends_with(part));
    let job = client.open(world.file()).await.unwrap();
    let error = refused(job.refresh().await);
    assert_eq!(error.outcome(), Some(SealedBatchOutcome::Expired));
    assert!(error.to_string().contains("25-day"), "{error}");
    assert_eq!(
        (world.gateway().bodies().len(), state_of(&world)),
        (1, "sealed".to_owned())
    );
}

// --- an order that is taken ------------------------------------------------------------------------

/// A new order is answered 202, and one that is there 200, however far it is.
#[tokio::test]
async fn a_repeated_create_gives_the_job_of_an_order_that_is_there_already() {
    for status in ["validating", "in_progress", "failed"] {
        let world = World::new();
        world.gateway().stores(|_| lost());
        world.gateway().stores(move |batch| {
            let mut running = batch.running();
            running["status"] = status.into();
            ok(&running)
        });
        let job = world.client().create(order(&world)).await.unwrap();
        let bodies = world.gateway().bodies();
        assert_eq!((bodies.len(), &bodies[0]), (2, &bodies[1]));
        assert_eq!(job.id(), world.only_batch().id());
        assert_eq!(
            (state_of(&world), world.body().exists()),
            ("accepted".to_owned(), false)
        );
    }
}

#[tokio::test]
async fn an_order_is_followed_to_its_end_and_each_answer_says_what_became_of_its_request() {
    let without = |index: usize, code: &str| (index, code.to_owned());
    let refused_all = [0, 1, 2].map(|index| without(index, "pool_insufficient_balance"));
    let cases = [
        (
            "completed",
            vec![("8-1", "0,2"), ("9-1", "1")],
            ["8-1", "9-1", "8-1"],
            vec![],
            120,
        ),
        // One portion more, and a request that none of them had.
        (
            "expired",
            vec![("8-1", "0"), ("9-1", "1"), ("11-2", "2")],
            ["8-1", "9-1", "11-2"],
            vec![without(2, "batch_item_not_run")],
            80,
        ),
        // An order that was refused: nothing ran.
        (
            "failed",
            vec![("8-1", "0-2")],
            ["8-1"; 3],
            refused_all.to_vec(),
            0,
        ),
    ];
    for (end, kept, runs, errors, cost) in cases {
        let world = World::new();
        let job = world.client().create(order(&world)).await.unwrap();
        let batch = world.only_batch();
        let kept = kept
            .iter()
            .map(|(run, items)| json!({ "run": run, "items": items }));
        let kept: Vec<_> = kept.collect();
        let summary = batch.summary_with(&batch.by, |summary| {
            summary["status"] = end.into();
            summary["completed"] = (3 - errors.len()).into();
            summary["failed"] = errors.len().into();
            summary["kept"] = kept.into();
            summary["usage"]["cost_microdollars"] = cost.into();
        });
        let error_at = |index: usize| {
            let own = errors.iter().find(|(own, _)| *own == index);
            own.map_or(
                Value::Null,
                |(_, code)| json!({ "code": code, "message": "unit why" }),
            )
        };
        let answers = (0..3).map(|index| {
            let error = error_at(index);
            let not_run = json!({
                "custom_id": orders()[index]["custom_id"], "response": null, "error": error,
            });
            let not_run = not_run.to_string();
            let instead = super::gateway::Instead {
                run: Some(runs[index]),
                plaintext: (!error.is_null()).then_some(&not_run),
                ..Default::default()
            };
            batch.answer_with(index, &instead)
        });
        let finished = batch.finished_with(summary, answers.collect());
        // Its order is placed, it runs, and it is brought to its end: a job in each of these
        // goes on.
        let running = ["validating", "in_progress", "finalizing"].map(|status| {
            let mut running = batch.running();
            running["status"] = status.into();
            (status, running)
        });
        for (status, answer) in &running {
            world.gateway().reads_as(answer);
            world.gateway().reads_as(answer);
            let now = job.refresh().await.unwrap();
            assert_eq!((now.status.as_deref(), now.ended), (Some(*status), false));
            assert_eq!((now.summary, now.receipt_verified), (None, true));
            let error = refused(all(&job).await);
            assert_eq!(error.outcome(), Some(SealedBatchOutcome::NotFinished));
            assert!(
                error
                    .to_string()
                    .contains(&format!("its status is {status},")),
                "{error}"
            );
        }
        // `wait` goes on past all three, and gives whichever end the summary says.
        for (_, answer) in &running {
            world.gateway().reads_as(answer);
        }
        world.gateway().reads_as(&finished);
        let done = job.wait(30 * HOUR).await.unwrap();
        assert_eq!((done.status.as_deref(), done.ended), (Some(end), true));
        assert_eq!(world.gateway().pauses.len(), 3);
        let summary = done.summary.unwrap();
        let counts = (summary.count, summary.completed, summary.failed);
        let failed = errors.len() as u64;
        assert_eq!(counts, (3, 3 - failed, failed));
        assert_eq!(summary.usage.cost_microdollars, cost);
        world.gateway().reads_as(&finished);
        let results = all(&job).await.unwrap();
        assert_eq!(results.len(), 3);
        for (index, result) in results.iter().enumerate() {
            let custom_id = orders()[index]["custom_id"].clone();
            assert_eq!((result.index, json!(result.custom_id)), (index, custom_id));
            assert_eq!(
                (&*result.run, &result.error),
                (runs[index], &error_at(index))
            );
            assert_eq!(result.response.is_null(), !result.error.is_null());
        }
    }
}

/// Another client's key has no part in an order.
#[tokio::test]
async fn an_order_is_its_owners() {
    let world = World::new();
    world.client().create(order(&world)).await.unwrap();
    let batch = world.only_batch();
    let owner = crate::batches::frame::owner_of(CALLER).unwrap();
    assert_eq!(batch.view.header.owner, owner);
    assert!(batch.id().starts_with("batch_pool_"), "{}", batch.id());
}

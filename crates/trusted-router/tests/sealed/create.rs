//! A sealed create from its requests to its outcome, against a stand-in gateway and
//! stand-ins for those that vouch for its key.

use super::authority::Making;
use super::files::Folder;
use super::gateway::{
    after, lost, ok, orders, refuse, refuse_with, reply, unknown_seal, Batch, Gateway, Known,
    Sealing, World, ENDPOINT, MODEL,
};
use super::holder::{bytes_of, edited, image, random, signing_key, Holder, NOW};
use super::hosts::{Update, AUTHORITY};
use super::hpke::sealed_for;
use super::reads::refused;
use super::support::{b64, number, text, GivesError, KeyStore};
use crate::batches::call::Reply;
use crate::batches::custody::{Pair, HOSTS};
use crate::batches::error::{SealedBatchError, SealedBatchErrorKind, SealedBatchOutcome};
use crate::batches::files::Step;
use crate::batches::frame::{Suite, MAX_REQUESTS};
use crate::batches::hpke::PrivateHalf;
use crate::batches::job::SealedBatchState;
use crate::batches::objects::parse_sealed_create;
use crate::batches::recipient::{DecapsulateFuture, ExternalResultKey};
use crate::batches::trust::Checker;
use crate::batches::{
    BatchPoolTerms, BatchRequest, NewSealedBatch, SealedBatchJob, StoredSealedBatch,
};
use crate::Result;
use futures_util::future::pending;
use futures_util::TryStreamExt as _;
use serde_json::{json, Value};
use std::fmt::Debug;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const JOB: &str = "orders.sealed.json";
const BODY: &str = "orders.sealed.body";
const EIO: i32 = 5;

pub(super) fn requests() -> Vec<BatchRequest> {
    let request = |order: &Value| {
        let custom_id = text(&order["custom_id"]);
        BatchRequest::new(custom_id, order["body"].clone())
    };
    orders().iter().map(request).collect()
}

/// The three requests, for the world's own job file.
pub(super) fn batch(world: &World) -> NewSealedBatch {
    NewSealedBatch::new(ENDPOINT, MODEL, requests(), world.file())
}

async fn create(world: &World) -> Result<SealedBatchJob> {
    world.client().create(batch(world)).await
}

/// With time for one send alone.
async fn create_once(world: &World) -> Result<SealedBatchJob> {
    let batch = batch(world).timeout(Duration::ZERO);
    world.client().create(batch).await
}

fn stored(world: &World) -> StoredSealedBatch {
    StoredSealedBatch::new(world.file())
}

async fn again(world: &World) -> Result<SealedBatchJob> {
    world.client().create(stored(world)).await
}

async fn state(job: &SealedBatchJob) -> SealedBatchState {
    job.state().await.unwrap()
}

/// The error of a create that did not end accepted, by its outcome, its reason, its
/// status and a part of its message.
pub(super) fn ended<T>(
    result: Result<T>,
    outcome: SealedBatchOutcome,
    reason: &str,
    status: Option<u16>,
    part: &str,
) -> SealedBatchError {
    let error = refused(result);
    let kind = SealedBatchErrorKind::Create;
    let expected = (kind, Some(outcome), reason, status);
    let found = (
        error.kind(),
        error.outcome(),
        error.reason(),
        error.status_code(),
    );
    assert_eq!(found, expected, "{error}");
    assert!(error.to_string().contains(part), "{error}");
    assert!(error.job_file().is_some() && error.job_file() == error.path());
    error
}

/// The error of a call by its kind and its reason.
pub(super) fn no<T>(
    result: Result<T>,
    kind: SealedBatchErrorKind,
    reason: &str,
) -> SealedBatchError {
    let error = refused(result);
    assert_eq!((error.kind(), error.reason()), (kind, reason), "{error}");
    error
}

/// Nothing was sealed that is left, and no batch was sent.
fn nothing_made(world: &World, what: &str) {
    assert_eq!(world.folder.names(), Vec::<String>::new(), "{what}");
    assert!(world.gateway().bodies().is_empty(), "{what}");
}

/// The job is as it was before its first send: both files are there.
fn both_stay(world: &World) {
    assert_eq!(world.folder.names(), [BODY, JOB]);
    let job = world.stored(JOB);
    assert_eq!(
        (&job["state"], &job["body"]),
        (&json!("sealed"), &json!(BODY))
    );
}

fn accepted(world: &World) {
    assert_eq!(world.folder.names(), [JOB]);
    let job = world.stored(JOB);
    let receipt = world.only_batch().receipt();
    assert_eq!(
        (&job["state"], &job["receipt"]),
        (&json!("accepted"), &json!(receipt))
    );
    assert_eq!((job.get("body"), job.get("refusal")), (None, None));
}

// --- a create that is accepted -----------------------------------------------------------

#[tokio::test]
async fn a_create_writes_the_job_file_and_the_body_before_it_sends_them() {
    let world = World::new();
    let folder = world.folder.path().to_owned();
    world.gateway().creates(move |gateway| {
        let sent = gateway.asked.last().unwrap().body();
        assert_eq!(fs::read(folder.join(BODY)).unwrap(), **sent);
        let job: Value = serde_json::from_slice(&fs::read(folder.join(JOB)).unwrap()).unwrap();
        assert_eq!(
            (&job["state"], &job["body"]),
            (&json!("sealed"), &json!(BODY))
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
        #[cfg(unix)]
        assert_eq!(
            [BODY, JOB].map(|name| super::files::mode_of(&folder.join(name))),
            [0o600; 2]
        );
        reply(202, gateway.opened().taken().to_string())
    });
    let job = create(&world).await.unwrap();
    let batch = world.only_batch();
    let opened = batch.requests.iter();
    let opened: Vec<Value> = opened
        .map(|request| serde_json::from_slice(request).unwrap())
        .collect();
    assert_eq!(opened, orders());
    assert_eq!((job.id(), job.job_file()), (batch.id(), &*world.file()));
    assert_eq!(state(&job).await, SealedBatchState::Accepted);
    let suites = [batch.view.header.suite, batch.view.header.result_suite];
    assert_eq!([job.suite(), job.result_suite()], suites.map(Suite::name));
    assert_eq!(world.gateway().kinds(), ["key", "create"]);
    accepted(&world);
    // What the job file keeps of the key is what the gateway and a trust host gave.
    let held = world.stored(JOB);
    let answer: Value = serde_json::from_slice(&world.gateway().epoch().answer()).unwrap();
    assert_eq!(held["key_evidence"]["document"], answer["document"]);
    assert_eq!(
        b64(&held["key_evidence"]["custody_list"]),
        bytes_of(&Holder::list())
    );
    assert_eq!(held["epoch"]["id"], world.gateway().epoch().epoch_id);
    assert_eq!(held["custom_ids"], json!(["first", "second", "third"]));
}

#[tokio::test]
async fn a_batch_goes_from_its_create_to_its_opened_answers() {
    let world = World::new();
    let job = create(&world).await.unwrap();
    let running = job.refresh().await.unwrap();
    assert!(!running.ended && running.receipt_verified);
    world.only_batch().ends(true);
    let status = job.wait(Duration::from_secs(60)).await.unwrap();
    assert_eq!(
        (status.ended, status.status.as_deref()),
        (true, Some("completed"))
    );
    let results: Vec<_> = job.results().try_collect().await.unwrap();
    for ((index, result), order) in results.iter().enumerate().zip(&orders()) {
        assert_eq!(
            (result.index, result.custom_id.as_deref()),
            (index, order["custom_id"].as_str())
        );
        assert_eq!(result.response["body"]["echo"], order["body"]);
    }
    assert_eq!(results.len(), 3);
}

/// The README names the file that a failed cleanup can leave, and what it can hold.
#[tokio::test]
async fn a_cleanup_that_fails_ends_nothing_and_can_leave_a_second_name_with_the_seed() {
    for links in [true, false] {
        let world = World::new();
        let links = links && world.folder.has_links();
        world.folder.meanwhile(move |step, _| match step {
            Step::Link if !links => Err(std::io::ErrorKind::Unsupported.into()),
            Step::Remove => Err(std::io::ErrorKind::PermissionDenied.into()),
            _ => Ok(()),
        });
        let job = create(&world).await.unwrap();
        assert_eq!(state(&job).await, SealedBatchState::Accepted);
        assert!(!world.body().exists());
        let its_own = |name: &String| {
            let hex = name.strip_prefix(".orders.sealed.json.");
            let hex = hex.and_then(|name| name.strip_suffix(".tmp"));
            hex.is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        let names = world.folder.names().into_iter();
        let left: Vec<_> = names.filter(its_own).collect();
        // Without hard links the file moved to its name, and has no second one.
        assert_eq!(left.len(), usize::from(links));
        let seed = |name: &str| world.stored(name)["result_key"]["private_seed"].clone();
        assert!(seed(JOB).is_string());
        for second in left {
            assert_eq!(seed(&second), seed(JOB));
        }
    }
}

#[tokio::test]
async fn the_result_keys_private_half_is_in_the_job_file_and_nowhere_else() {
    let world = World::new();
    world.gateway().creates(|_| lost());
    let error = create_once(&world).await.unwrap_err();
    let held = world.stored(JOB)["result_key"]["private_seed"].clone();
    let seed = b64(&held);
    let job = again(&world).await.unwrap();
    let hex = crate::batches::frame::hex(&seed);
    let shown = format!("{error} {error:?} {job:?} {:?}", world.gateway().asked);
    for spelling in [text(&held), &hex] {
        assert!(!shown.contains(spelling));
    }
    for asked in &world.gateway().asked {
        if asked.kind() == "create" {
            let body = asked.body();
            assert!(!body.windows(32).any(|part| part == seed));
            assert!(!String::from_utf8_lossy(body).contains(text(&held)));
        }
    }
    // Two batches have two keys.
    let second = World::new();
    create(&second).await.unwrap();
    assert_ne!(second.stored(JOB)["result_key"]["private_seed"], held);
}

#[tokio::test]
async fn custom_ids_stay_out_of_the_job_file_when_they_are_not_to_be_kept() {
    let world = World::new();
    let batch = batch(&world).keep_custom_ids(false);
    world.client().create(batch).await.unwrap();
    assert_eq!(world.stored(JOB).get("custom_ids"), None);
}

#[tokio::test]
async fn an_answer_200_that_hands_the_receipt_on_is_an_acceptance() {
    let world = World::new();
    world.gateway().stores(|batch| {
        ok(&json!({ "id": batch.id(), "sealed": true, "seal": batch.seal_by(&batch.by) }))
    });
    let job = create(&world).await.unwrap();
    assert_eq!(state(&job).await, SealedBatchState::Accepted);
    accepted(&world);
}

// --- before anything is sealed --------------------------------------------------------------

#[tokio::test]
async fn without_a_sealing_key_nothing_is_sealed_or_left() {
    let gone = "sealing_key_unavailable";
    let cases = [
        (
            "is answered 503",
            gone,
            refuse(503, "unit"),
            "status 503; nothing was sealed",
        ),
        (
            "is answered by a redirect",
            gone,
            reply(307, ""),
            "status 307;",
        ),
        (
            "is not answered",
            gone,
            lost(),
            "no answer (exchange: ConnectionReset); nothing was",
        ),
        (
            "is over 1 MiB",
            "invalid_envelope",
            reply(200, vec![b' '; (1 << 20) + 1]),
            "1048576",
        ),
        (
            "is not the evidence",
            "invalid_envelope",
            reply(200, "{}"),
            "",
        ),
    ];
    for (name, reason, answer, part) in cases {
        let world = World::new();
        world.gateway().keys(|_| answer);
        let error = no(
            create(&world).await,
            SealedBatchErrorKind::SealingKey,
            reason,
        );
        assert_eq!(error.step(), Some(1), "{name}");
        assert!(error.to_string().contains(part), "{name}: {error}");
        assert_eq!(world.gateway().kinds(), ["key"], "{name}");
        assert_eq!(world.hosts.told().fetched, [], "{name}");
        nothing_made(&world, name);
    }
}

/// The gateway's answer with a change to its document, which its token covers.
fn answered_with(gateway: &Gateway, edit: impl FnOnce(&mut Value)) -> Reply {
    let document = bytes_of(&edited(gateway.epoch().document(), edit));
    reply(200, Holder::answer_of(&document, &Holder::att(&document)))
}

/// Each step of the key's check, with evidence that all the other steps take.
#[tokio::test]
async fn a_create_ends_without_a_file_or_a_send_whatever_step_of_the_keys_check_refuses() {
    type Change = fn(&World);
    let cases: [(u8, &str, Change); 9] = [
        (2, "token_expired", |world| {
            world.gateway().unix = NOW + 3000;
        }),
        (2, "unknown_kid", |world| {
            let other = edited(Holder::key_set(), |keys| {
                keys["keys"][0]["kid"] = "x".into();
            });
            let url = crate::attestation::GCP_JWKS_URL.to_owned();
            world.hosts.told().answers.insert(url, bytes_of(&other));
        }),
        (3, "document_binding_mismatch", |world| {
            world.gateway().keys(|gateway| {
                let document = bytes_of(&gateway.epoch().document());
                let of_another = Holder::att(&bytes_of(&Holder::new().document()));
                reply(200, Holder::answer_of(&document, &of_another))
            });
        }),
        (4, "custody_list_unavailable", |world| {
            world
                .hosts
                .told()
                .answers
                .retain(|url, _| url.contains("google"));
        }),
        (4, "custody_signature_invalid", |world| {
            let making = Making {
                issuer: "x",
                ..Making::default()
            };
            let pair = AUTHORITY.pair_with(&bytes_of(&Holder::list()), &making, |_| ());
            world.hosts.told().both_give(&pair);
        }),
        (4, "custody_list_older_than_document", |world| {
            world.gateway().keys(|gateway| {
                answered_with(gateway, |document| {
                    document["custody_list"]["issued_at"] = (NOW - 3500).into();
                })
            });
        }),
        (5, "image_digest_not_in_custody_list", |world| {
            world.gateway().keys(|gateway| {
                let document = bytes_of(&gateway.epoch().document());
                let claims = edited(Holder::claims(&document), |claims| {
                    claims["submods"]["container"]["image_digest"] = image("unknown").into();
                });
                let att = Holder::att_of(&Holder::att_header(), &claims.to_string());
                reply(200, Holder::answer_of(&document, &att))
            });
        }),
        (6, "seal_window", |world| {
            world.gateway().keys(|gateway| {
                answered_with(gateway, |document| {
                    document["epochs"][0]["seal_not_after"] = (NOW + 60).into();
                })
            });
        }),
        (6, "no_preferred_epoch", |world| {
            world.gateway().keys(|gateway| {
                answered_with(gateway, |document| {
                    document["epochs"][0]["preferred"] = false.into();
                })
            });
        }),
    ];
    for (step, reason, change) in cases {
        let world = World::new();
        change(&world);
        let error = no(
            create(&world).await,
            SealedBatchErrorKind::SealingKey,
            reason,
        );
        assert_eq!(error.step(), Some(step), "{reason}");
        assert_eq!((error.path(), error.job_file()), (None, None));
        assert_eq!(world.gateway().kinds(), ["key"], "{reason}");
        nothing_made(&world, reason);
    }
}

#[tokio::test]
async fn a_check_that_cannot_be_made_here_refuses_before_anything_is_fetched() {
    let world = World::new();
    world.hosts.told().has_package = false;
    let error = no(
        create(&world).await,
        SealedBatchErrorKind::SealingKey,
        "sigstore_missing",
    );
    assert_eq!(error.step(), Some(4));
    assert!(error.to_string().contains("sealed-batches"), "{error}");
    assert_eq!(
        (
            world.gateway().kinds().len(),
            world.hosts.told().fetched.len()
        ),
        (0, 0)
    );
    nothing_made(&world, "no package");
}

// --- the final decision ----------------------------------------------------------------------

/// A list as the hosts give it when it was issued this much later, with a change.
fn later(seconds: u64, edit: impl FnOnce(&mut Value)) -> Pair {
    let list = edited(Holder::list(), |list| {
        list["issued_at"] = (number(&list["issued_at"]) + seconds).into();
        edit(list);
    });
    let making = Making {
        at: NOW + 60,
        ..Making::default()
    };
    AUTHORITY.pair_with(&bytes_of(&list), &making, |_| ())
}

/// Another call of this process checks a key at the same time.
fn checked_too(checker: &Arc<Checker>, holder: &Holder, now: u64) {
    let check = checker.check(holder.answer(), now);
    tokio::runtime::Handle::current().block_on(check).unwrap();
}

#[tokio::test]
async fn when_the_evidence_has_gone_stale_at_the_decision_the_key_is_checked_once_more() {
    let world = World::new();
    let gateway = world.shared_gateway();
    let stale = move || gateway.lock().unwrap().unix = NOW + 3000;
    let (first, second) = (stale.clone(), stale);
    // The first look at the checker asks whether it can check, then each round looks twice.
    world.gateway().at_checker(3, move |_| first());
    world.gateway().at_checker(5, move |_| second());
    world
        .gateway()
        .keys(|gateway| reply(200, gateway.epoch().answer()));
    world.gateway().keys(|gateway| {
        gateway.unix = NOW;
        reply(200, gateway.epoch().answer())
    });
    let error = no(
        create(&world).await,
        SealedBatchErrorKind::SealingKey,
        "token_expired",
    );
    assert_eq!(error.step(), Some(2));
    assert_eq!(world.gateway().kinds(), ["key", "key"]);
    nothing_made(&world, "stale twice");
}

/// The clock is read for the check, and right before and right after the encapsulation:
/// evidence that has expired by then gives no sender, or one that seals none of the three
/// requests.
#[tokio::test]
async fn the_encapsulation_is_made_between_two_looks_at_the_evidence() {
    const LATE: u64 = NOW + 3000;
    for (readings, sealed, is_taken) in [
        (vec![NOW, NOW, NOW], vec![3], true),
        (vec![NOW, NOW, LATE, NOW, NOW, NOW], vec![0, 3], true),
        (vec![NOW, LATE, NOW, NOW, NOW], vec![3], true),
        (vec![NOW, LATE, NOW, LATE], vec![], false),
        (vec![NOW, NOW, LATE, NOW, NOW, LATE], vec![0, 0], false),
    ] {
        let world = World::new();
        world.gateway().readings.extend(&readings);
        let result = create(&world).await;
        let key = world.gateway().epoch().recipient.public();
        assert_eq!(sealed_for(&key), sealed, "{readings:?}");
        assert!(world.gateway().readings.is_empty(), "{readings:?}");
        if is_taken {
            assert_eq!(state(&result.unwrap()).await, SealedBatchState::Accepted);
            accepted(&world);
            continue;
        }
        let error = no(result, SealedBatchErrorKind::SealingKey, "token_expired");
        assert_eq!(error.step(), Some(2));
        nothing_made(&world, "stale twice");
    }
}

#[tokio::test]
async fn a_batch_is_sealed_on_the_evidence_of_the_second_check_when_the_first_went_stale() {
    let world = World::new();
    let first = world.gateway().epoch();
    let hosts = world.hosts.clone();
    // Another call of this process accepts a newer list between the check and the decision.
    let holder = Arc::clone(&first);
    world.gateway().at_checker(3, move |checker| {
        hosts.told().both_give(&later(60, |_| ()));
        checked_too(checker, &holder, NOW);
    });
    world.gateway().keys(|gateway| {
        let answer = gateway.epoch().answer();
        gateway.renew(); // the next answer names another epoch
        reply(200, answer)
    });
    create(&world).await.unwrap();
    assert_eq!(world.gateway().kinds(), ["key", "key", "create"]);
    let epoch = world.gateway().epoch();
    assert_ne!(epoch.epoch_id, first.epoch_id);
    let job = world.stored(JOB);
    assert_eq!(job["epoch"]["id"], epoch.epoch_id);
    let list: Value = serde_json::from_slice(&b64(&job["key_evidence"]["custody_list"])).unwrap();
    assert_eq!(number(&list["issued_at"]), NOW - 3600 + 60);
    accepted(&world);
}

#[tokio::test]
async fn a_disagreement_of_two_lists_that_is_known_is_not_asked_about_again() {
    let world = World::new();
    // One host is a second too far ahead at the check. At the decision its list counts, and
    // another call has accepted another list of that same time.
    world.hosts.told().gives(0, &later(3600 + 301, |_| ()));
    let (hosts, gateway) = (world.hosts.clone(), world.shared_gateway());
    let holder = world.gateway().epoch();
    world.gateway().at_checker(3, move |checker| {
        let other = later(3600 + 301, |list| {
            list["image_digests"] = json!([image("the gateway's image")]);
        });
        hosts.told().both_give(&other);
        checked_too(checker, &holder, NOW + 1);
        gateway.lock().unwrap().unix = NOW + 1;
    });
    let kind = SealedBatchErrorKind::SealingKey;
    let error = no(create(&world).await, kind, "custody_list_conflict");
    assert_eq!(error.step(), Some(4));
    assert_eq!(world.gateway().kinds(), ["key"]);
    nothing_made(&world, "a conflict");
}

// --- what cannot be sealed ---------------------------------------------------------------------

/// The error of a batch that has no valid form. Nothing is asked for it.
async fn no_form(world: &World, batch: NewSealedBatch, reason: &str) -> SealedBatchError {
    let result = world.client().create(batch).await;
    let error = no(result, SealedBatchErrorKind::Format, reason);
    assert_eq!(world.gateway().asked, [], "{reason}");
    assert_eq!(world.hosts.told().fetched, [], "{reason}");
    nothing_made(world, reason);
    error
}

/// A body with this many arrays and objects in one another. `json!` would write the
/// whole value, and so take a stack that is as deep.
fn nested(depth: usize) -> Value {
    let mut list = Value::Array(Vec::new());
    for _ in 2..depth {
        list = Value::Array(vec![list]);
    }
    Value::Object([("a".to_owned(), list)].into_iter().collect())
}

#[tokio::test]
async fn requests_that_cannot_be_sealed_are_named_by_their_place_and_not_quoted() {
    let of = |body: Value| BatchRequest::new("unit words", body);
    let good = || of(json!({}));
    let object = "a body that is a JSON object";
    let deep = "over 500 arrays and objects";
    let cases = [
        (vec![], None, "at least one request"),
        (vec![of(json!(["unit words"]))], Some(0), object),
        (vec![good(), of(json!("unit words"))], Some(1), object),
        (vec![good(), good(), of(Value::Null)], Some(2), object),
        (vec![good(), of(nested(501))], Some(1), deep),
        (
            vec![good(), of(nested(501)), of(nested(502))],
            Some(1),
            deep,
        ),
    ];
    for (requests, index, part) in cases {
        let world = World::new();
        let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests, world.file());
        let error = no_form(&world, batch, "invalid_request").await;
        assert_eq!(error.index(), index, "{part}");
        assert!(error.to_string().contains(part), "{error}");
        assert!(
            !format!("{error} {error:?}").contains("unit words"),
            "{error}"
        );
    }
    // The deepest one that goes, and one that is as wide as it likes.
    let world = World::new();
    let requests = [of(nested(500)), of(json!({ "a": vec![json!([{}]); 1000] }))];
    let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests, world.file());
    world.client().create(batch).await.unwrap();
}

/// To write such a request, or only to drop it, takes a stack that is as deep. Whatever
/// else is wrong with the batch, it ends no process.
#[tokio::test]
async fn a_request_of_any_depth_is_refused_and_ends_no_process() {
    let deep = || [BatchRequest::new("a", nested(100_000))];
    let world = World::new();
    let refusal = no_form(
        &world,
        NewSealedBatch::new(ENDPOINT, MODEL, deep(), world.file()),
        "invalid_request",
    );
    assert_eq!(refusal.await.index(), Some(0));
    let nowhere = NewSealedBatch::new(ENDPOINT, MODEL, deep(), "");
    let error = refused(world.client().create(nowhere).await);
    assert_eq!(error.reason(), "job_file_invalid");
    let unowned = NewSealedBatch::new(ENDPOINT, MODEL, deep(), world.file());
    let error = refused(world.client_with(None).create(unowned).await);
    assert_eq!(error.reason(), "api_key_missing");
}

#[tokio::test]
async fn more_than_50_000_requests_are_refused_and_no_more_are_taken() {
    let world = World::new();
    let mut taken = 0;
    let endless = std::iter::repeat_with(|| {
        taken += 1;
        BatchRequest::new("a", json!({}))
    });
    let batch = NewSealedBatch::new(ENDPOINT, MODEL, endless.take(60_000), world.file());
    let error = no_form(&world, batch, "invalid_request").await;
    assert_eq!(error.index(), None);
    assert!(
        error.to_string().contains("more than 50000 requests"),
        "{error}"
    );
    assert_eq!(taken, MAX_REQUESTS + 1);
}

#[tokio::test]
async fn as_many_requests_as_a_batch_may_have_are_sealed_and_sent() {
    let world = World::new();
    world.gateway().creates(|_| lost());
    let requests = (0..MAX_REQUESTS).map(|index| BatchRequest::new(index.to_string(), json!({})));
    let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests, world.file());
    let batch = batch.timeout(Duration::ZERO);
    let error = refused(world.client().create(batch).await);
    assert_eq!(error.reason(), "no_answer");
    let body = &world.gateway().bodies()[0];
    let sent = parse_sealed_create(body).unwrap();
    assert_eq!(sent.requests.len(), MAX_REQUESTS);
}

#[tokio::test]
async fn a_body_over_10_mib_is_refused_before_the_key_is_fetched_with_the_number_that_fits() {
    let world = World::new();
    let text = "x".repeat(3 * 1024 * 1024);
    let requests = [(); 3].map(|()| BatchRequest::new("a", json!({ "text": text })));
    let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests, world.file());
    let error = no_form(&world, batch, "create_too_large").await;
    let part = "the first 2 of the 3 requests fit";
    assert!(error.to_string().ends_with(part), "{error}");
}

#[tokio::test]
async fn an_endpoint_a_model_or_terms_without_their_form_are_refused() {
    let world = World::new();
    let of = |endpoint: &str, model: &str| {
        NewSealedBatch::new(endpoint, model, requests(), world.file())
    };
    let long = "x".repeat(1025);
    for (endpoint, model) in [
        ("a\"", MODEL),
        ("", MODEL),
        (&long[..257], MODEL),
        (ENDPOINT, ""),
        (ENDPOINT, "caf\u{e9}"),
        (ENDPOINT, &long),
    ] {
        no_form(&world, of(endpoint, model), "invalid_value").await;
    }
}

/// So a wrong name or price is said as such, and sends nobody to look for a free file.
#[tokio::test]
async fn the_form_of_a_batch_is_looked_at_before_its_files_are() {
    let world = World::new();
    fs::write(world.file(), "mine").unwrap();
    let of = |endpoint: &str, model: &str| {
        NewSealedBatch::new(endpoint, model, requests(), world.file())
    };
    let priceless = BatchPoolTerms::new("", "4h").on_deadline("cancel");
    for batch in [
        of("", MODEL),
        of(ENDPOINT, ""),
        of(ENDPOINT, MODEL).pool(priceless),
    ] {
        let result = world.client().create(batch).await;
        no(result, SealedBatchErrorKind::Format, "invalid_value");
    }
    let result = create(&world).await;
    no(result, SealedBatchErrorKind::JobFile, "job_file_exists");
}

#[tokio::test]
async fn a_batch_has_no_owner_without_a_usable_api_key() {
    for (key, reason) in [
        (None, "api_key_missing"),
        (Some(""), "api_key_missing"),
        (Some("unit caller"), "api_key_invalid"),
        (Some("unit-\u{e9}"), "api_key_invalid"),
    ] {
        let world = World::new();
        let result = world.client_with(key).create(batch(&world)).await;
        let error = no(result, SealedBatchErrorKind::Format, reason);
        if let Some(key) = key.filter(|key| !key.is_empty()) {
            assert!(!format!("{error} {error:?}").contains(key));
        }
        assert_eq!(world.gateway().asked, []);
        nothing_made(&world, reason);
        // A stored body does not go either.
        world.sealed(
            &world.file(),
            Sealing {
                known: Known::Sealed,
                ..Sealing::default()
            },
        );
        let result = world.client_with(key).create(stored(&world)).await;
        no(result, SealedBatchErrorKind::Format, reason);
        assert_eq!(world.gateway().asked, []);
    }
}

// --- the files ------------------------------------------------------------------------------------

#[tokio::test]
async fn a_file_that_exists_is_never_written_over() {
    let world = World::new();
    for name in [JOB, BODY] {
        let file = world.folder.file(name);
        fs::write(&file, "mine").unwrap();
        let error = no(
            create(&world).await,
            SealedBatchErrorKind::JobFile,
            "job_file_exists",
        );
        assert_eq!(error.path(), Some(file.as_path()));
        let said = format!("{name} exists already; a new batch needs new files");
        assert!(error.to_string().starts_with(&said), "{error}");
        assert_eq!(world.folder.names(), [name]);
        assert_eq!(world.folder.text(name), "mine");
        fs::remove_file(&file).unwrap();
    }
    assert_eq!(world.gateway().asked, []);
}

#[tokio::test]
async fn a_file_that_appears_while_the_key_is_checked_is_not_written_over() {
    for name in [JOB, BODY] {
        let world = World::new();
        let file = world.folder.file(name);
        world.gateway().keys(move |gateway| {
            fs::write(&file, "mine").unwrap();
            reply(200, gateway.epoch().answer())
        });
        let error = no(
            create(&world).await,
            SealedBatchErrorKind::JobFile,
            "job_file_exists",
        );
        assert_eq!(error.path(), Some(world.folder.file(name).as_path()));
        // The other file did not stay either.
        assert_eq!(world.folder.names(), [name]);
        assert_eq!(world.folder.text(name), "mine");
        assert_eq!(world.gateway().kinds(), ["key"]);
    }
}

#[tokio::test]
async fn a_name_that_is_a_folders_is_no_job_files() {
    let world = World::new();
    fs::create_dir(world.folder.file("there")).unwrap();
    for end in ["", "/", "/.", "/.."] {
        let path = PathBuf::from(format!("{}{end}", world.folder.file("there").display()));
        let batch = || NewSealedBatch::new(ENDPOINT, MODEL, requests(), &path);
        let calls = [
            world.client().create(batch()).await,
            world.client().create(StoredSealedBatch::new(&path)).await,
            world
                .client()
                .create(self::batch(&world).replaces(&path))
                .await,
        ];
        for result in calls {
            let error = refused(result);
            assert_eq!(error.kind(), SealedBatchErrorKind::JobFile, "{error}");
            assert_eq!(error.path(), Some(path.as_path()));
        }
    }
    assert_eq!(
        (world.folder.names(), world.gateway().asked.len()),
        (vec!["there".to_owned()], 0)
    );
}

/// The paths of errors and of the job are the ones that the caller gave, and both files
/// are where the system resolves them.
#[cfg(unix)]
#[tokio::test]
async fn a_path_that_goes_through_a_link_and_back_names_one_folder_for_both_files() {
    let world = World::new();
    let folder = world.folder.path();
    fs::create_dir_all(folder.join("data/child")).unwrap();
    std::os::unix::fs::symlink("data/child", folder.join("current")).unwrap();
    let given = PathBuf::from(format!("{}/current/../j.json", folder.display()));
    let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests(), &given).timeout(Duration::ZERO);
    world.gateway().stores(|_| lost());
    let error = refused(world.client().create(batch).await);
    assert_eq!(error.job_file(), Some(given.as_path()));
    let names = |folder: &Path| {
        let entries = fs::read_dir(folder).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    assert_eq!(names(&folder.join("data")), ["child", "j.body", "j.json"]);
    assert_eq!(names(folder), ["current", "data"]);
    // The stored body is found again by either path.
    for path in [given.clone(), folder.join("data/j.json")] {
        world.gateway().creates(|_| lost());
        let stored = StoredSealedBatch::new(&path).timeout(Duration::ZERO);
        let error = refused(world.client().create(stored).await);
        assert_eq!(
            (error.reason(), error.job_file()),
            ("no_answer", Some(path.as_path()))
        );
    }
    let bodies = world.gateway().bodies();
    assert_eq!((bodies.len(), &bodies[0]), (3, &bodies[1]));
    assert_eq!(bodies[1], bodies[2]);
    let job = world.client().open(&given).await.unwrap();
    // The job stays in its folder, wherever the link goes.
    fs::remove_file(folder.join("current")).unwrap();
    std::os::unix::fs::symlink(".", folder.join("current")).unwrap();
    assert_eq!(
        job.refresh().await.unwrap().state,
        SealedBatchState::Accepted
    );
    assert_eq!(names(&folder.join("data")), ["child", "j.json"]);
}

/// What is there when a file is about to take its name: a process can end here.
#[tokio::test]
async fn without_hard_links_what_an_ended_create_left_is_empty_and_nothing_of_it_was_sent() {
    let world = World::new();
    let steps = Arc::new(Mutex::new(Vec::new()));
    let (seen, folder) = (Arc::clone(&steps), world.folder.path().to_owned());
    let gateway = world.shared_gateway();
    world.folder.meanwhile(move |step, _| {
        if step == Step::Link {
            return Err(std::io::ErrorKind::Unsupported.into());
        }
        if step == Step::Rename {
            let size = |name| {
                fs::metadata(folder.join(name))
                    .ok()
                    .map(|file| file.len() > 0)
            };
            let sent = gateway.lock().unwrap().bodies().len();
            seen.lock().unwrap().push(([BODY, JOB].map(size), sent));
        }
        Ok(())
    });
    create(&world).await.unwrap();
    let expected = [([Some(false), None], 0), ([Some(true), Some(false)], 0)];
    assert_eq!(steps.lock().unwrap()[..2], expected);
    accepted(&world);
    world.folder.as_usual();
    fs::remove_file(world.file()).unwrap();
    world.gateway().asked.clear();

    let empty = |error: &SealedBatchError, name: &str| {
        assert_eq!(
            (error.reason(), error.path()),
            ("job_file_empty", Some(&*world.file()))
        );
        let said = format!("{name} is empty, and nothing in it says why. If a new batch was");
        assert!(error.to_string().starts_with(&said), "{error}");
        assert!(
            error
                .to_string()
                .contains(" If the file may ever have held"),
            "{error}"
        );
    };
    let second = || {
        let file = world.folder.file("second.json");
        NewSealedBatch::new(ENDPOINT, MODEL, requests(), file).replaces(world.file())
    };
    // Of an empty body alone only a new batch knows, since a job is found by its job file.
    fs::write(world.body(), "").unwrap();
    empty(&refused(create(&world).await), BODY);
    for result in [again(&world).await, world.client().create(second()).await] {
        no(result, SealedBatchErrorKind::JobFile, "job_file_missing");
    }
    // An empty job file is the same to all, with a body beside it and without one.
    fs::write(world.file(), "").unwrap();
    fs::write(world.body(), "{}").unwrap();
    for _ in 0..2 {
        for result in [
            create(&world).await,
            again(&world).await,
            world.client().create(second()).await,
        ] {
            empty(&refused(result), JOB);
        }
        let _ = fs::remove_file(world.body());
    }
    assert_eq!(
        (world.gateway().asked.len(), world.folder.names()),
        (0, vec![JOB.to_owned()])
    );
    // Here a create did leave it, so the name can go, and is free again.
    fs::remove_file(world.file()).unwrap();
    create(&world).await.unwrap();
}

/// A folder whose syncing fails while the job file has its name, or has not.
fn folder_fails(world: &World, code: i32, when: impl Fn(bool) -> bool + Send + Sync + 'static) {
    let file = world.file();
    world.folder.meanwhile(move |step, _| {
        if step == Step::SyncFolder && when(file.exists()) {
            return Err(std::io::Error::from_raw_os_error(code));
        }
        Ok(())
    });
}

#[tokio::test]
async fn a_batch_is_not_sent_while_its_folder_cannot_be_synced_and_the_job_stays() {
    for second in [false, true] {
        let world = World::new();
        folder_fails(&world, EIO, move |named| named == second);
        let result = create(&world).await;
        let (outcome, reason) = (SealedBatchOutcome::Stopped, "folder_not_synced");
        let error = ended(result, outcome, reason, None, " The batch was not sent. ");
        assert_eq!(error.job_file(), Some(world.file().as_path()));
        let source = std::error::Error::source(&error).unwrap();
        let source = source.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(source.raw_os_error(), Some(EIO));
        assert!(error
            .to_string()
            .contains("create(StoredSealedBatch::new(job_file)) sends"));
        both_stay(&world);
        assert_eq!(world.gateway().kinds(), ["key"]);
        // A stored body is sent only once its folder is synced.
        folder_fails(&world, EIO, |_| true);
        ended(
            again(&world).await,
            outcome,
            reason,
            None,
            " This call sent nothing. ",
        );
        assert_eq!(world.gateway().kinds(), ["key"]);
        world.folder.as_usual();
        again(&world).await.unwrap();
        assert_eq!(world.gateway().kinds(), ["key", "create"]);
        accepted(&world);
    }
}

#[tokio::test]
async fn a_create_goes_on_where_the_system_cannot_sync_a_folder_and_once_an_answer_has_come() {
    #[cfg(unix)]
    {
        const EINVAL: i32 = 22;
        let world = World::new();
        folder_fails(&world, EINVAL, |_| true);
        create(&world).await.unwrap();
        accepted(&world);
    }
    let world = World::new();
    let gateway = world.shared_gateway();
    world.folder.meanwhile(move |step, _| {
        if step == Step::SyncFolder && !gateway.lock().unwrap().bodies().is_empty() {
            return Err(std::io::Error::from_raw_os_error(EIO));
        }
        Ok(())
    });
    create(&world).await.unwrap();
    accepted(&world);
}

#[tokio::test]
async fn nothing_is_sent_when_a_file_changed_after_it_was_written() {
    type Change = fn(&Path);
    let cases: &[(&str, &str, Change)] = &[
        ("body_missing", BODY, |folder| {
            fs::remove_file(folder.join(BODY)).unwrap();
        }),
        ("body_mismatch", BODY, |folder| {
            fs::write(folder.join(BODY), "{}").unwrap();
        }),
        // The same bytes in another file. Without a number its time tells it apart.
        ("body_changed", BODY, |folder| {
            let other = folder.join("other");
            fs::write(&other, fs::read(folder.join(BODY)).unwrap()).unwrap();
            if !cfg!(unix) {
                super::files::aged(&other, Duration::from_secs(3600));
            }
            fs::rename(other, folder.join(BODY)).unwrap();
        }),
        ("job_file_changed", JOB, |folder| {
            fs::write(folder.join(JOB), "{}").unwrap();
        }),
    ];
    for &(reason, name, change) in cases {
        let world = World::new();
        let folder = world.folder.path().to_owned();
        world.folder.meanwhile(move |step, _| {
            // Both files have their names when the folder is synced for the job file.
            if step == Step::SyncFolder && folder.join(JOB).exists() {
                change(&folder);
            }
            Ok(())
        });
        let error = no(create(&world).await, SealedBatchErrorKind::JobFile, reason);
        assert_eq!(error.path(), Some(world.folder.file(name).as_path()));
        assert_eq!(world.gateway().kinds(), ["key"], "{reason}");
    }
}

/// The body goes with a job file that did not get its name, and stays with one that did.
#[tokio::test]
async fn an_error_at_the_job_file_leaves_no_body_without_a_job() {
    for linked in [false, true] {
        let world = World::new();
        let file = world.file();
        world.folder.meanwhile(move |step, at| {
            let of_the_job = at == file || at.to_str().unwrap().contains(".orders.sealed.json.");
            if step == Step::Link && of_the_job && linked {
                // The system made the link, and an error came all the same.
                let folder = fs::read_dir(at.parent().unwrap()).unwrap();
                let mut paths = folder.map(|entry| entry.unwrap().path());
                let made = paths.find(|path| path.extension().is_some_and(|end| end == "tmp"));
                fs::hard_link(made.unwrap(), at).unwrap();
            }
            if matches!(step, Step::Link | Step::Rename) && of_the_job {
                return Err(std::io::Error::from_raw_os_error(EIO));
            }
            Ok(())
        });
        let error = refused(create(&world).await);
        assert_eq!(world.gateway().kinds(), ["key"]);
        if linked {
            assert_eq!(error.reason(), "job_file_exists");
            both_stay(&world);
            world.folder.as_usual();
            again(&world).await.unwrap();
            accepted(&world);
        } else {
            assert_eq!(error.kind(), SealedBatchErrorKind::System, "{error}");
            nothing_made(&world, "no job file");
        }
    }
}

// --- a create whose outcome is not known ---------------------------------------------------

type Answer = fn(&Batch) -> Reply;

/// Answers after which the batch may exist: the name, what is answered, the error's
/// reason, its status and a part of its message.
const UNCERTAIN: [(&str, Answer, &str, Option<u16>, &str); 14] = [
    (
        "no answer",
        |_| lost(),
        "no_answer",
        None,
        "was no answer (exchange: ConnectionReset), and",
    ),
    (
        "a 500",
        |_| refuse(500, "unit"),
        "unknown_code",
        Some(500),
        "was 500 with a code that this library does not name, and",
    ),
    (
        "a 502 without a body",
        |_| reply(502, ""),
        "502",
        Some(502),
        "was 502, and",
    ),
    (
        "a 503 with a code",
        |_| refuse(503, "sealing_key_unavailable"),
        "sealing_key_unavailable",
        Some(503),
        "was 503 sealing_key_unavailable, and",
    ),
    (
        "a 429",
        |_| refuse(429, "bad_request"),
        "bad_request",
        Some(429),
        "was 429 bad_request, and",
    ),
    (
        "a 409 of an instance without the key",
        |_| refuse(409, "sealing_key_unknown"),
        "sealing_key_unknown",
        Some(409),
        "was 409 sealing_key_unknown, and",
    ),
    (
        "a 409 without a code",
        |_| reply(409, "{}"),
        "conflict",
        Some(409),
        "was 409, and",
    ),
    (
        "a 409 that is too long to be read",
        |_| {
            refuse_with(
                409,
                "batch_id_conflict",
                json!({ "note": "x".repeat(4096) }),
            )
        },
        "conflict",
        Some(409),
        "was 409",
    ),
    (
        "a receipt of another key",
        |batch| {
            reply(
                202,
                batch
                    .object(json!({ "seal": batch.seal_by(&signing_key()) }))
                    .to_string(),
            )
        },
        "receipt_unverified",
        Some(202),
        "a 202 without a receipt that verifies (receipt_signature)",
    ),
    (
        "a 200 without a receipt",
        |batch| ok(&batch.object(json!({}))),
        "receipt_unverified",
        Some(200),
        "a 200 without a receipt that verifies (invalid_value)",
    ),
    (
        "a receipt that is too large",
        |batch| {
            ok(&batch.object(json!({ "seal": batch.seal_by(&batch.by), "x": "x".repeat(65_536) })))
        },
        "receipt_unverified",
        Some(200),
        "a 200 without a receipt that verifies (too_large)",
    ),
    (
        "a refusal of another key",
        |batch| batch.refused_by(&signing_key(), "seal_window_closed", |_| ()),
        "refusal_unverified",
        Some(409),
        "409 sealing_key_expired without a refusal that verifies (refusal_signature)",
    ),
    (
        "a refusal of another batch",
        |batch| {
            batch.refused_by(&batch.by, "seal_window_closed", |refusal| {
                refusal["batch_id"] = format!("batch_{}", "0".repeat(32)).into();
            })
        },
        "refusal_unverified",
        Some(409),
        "409 sealing_key_expired without a refusal that verifies (refusal_batch_id)",
    ),
    (
        "a refusal without a signature",
        |_| refuse(409, "sealing_key_expired"),
        "refusal_unverified",
        Some(409),
        "409 sealing_key_expired without a refusal that verifies (refusal_answer)",
    ),
];

#[tokio::test]
async fn after_an_answer_that_settles_nothing_the_same_bytes_are_sent_again() {
    for (name, answer, ..) in UNCERTAIN {
        let world = World::new();
        world.gateway().stores(answer);
        create(&world).await.unwrap();
        assert_eq!(
            world.gateway().kinds(),
            ["key", "create", "create"],
            "{name}"
        );
        let bodies = world.gateway().bodies();
        assert_eq!(bodies[0], bodies[1], "{name}");
        assert_eq!(world.gateway().pauses_in_ms(), [1000], "{name}");
        accepted(&world);
    }
}

#[tokio::test]
async fn a_create_that_ends_without_a_settled_answer_may_exist_and_both_files_stay() {
    let may_exist = "no further attempt fits in the time allowed. The batch may exist and may be \
                     running. The library removes neither the job file nor the stored body: create \
                     it again from the job file (the same bytes), refresh it, or seal the requests \
                     again with `replaces` (then a second batch may run and be charged beside the \
                     first).";
    for (name, answer, reason, status, part) in UNCERTAIN {
        let world = World::new();
        world.gateway().stores(answer);
        let result = create_once(&world).await;
        let error = ended(result, SealedBatchOutcome::Uncertain, reason, status, part);
        assert_eq!(error.job_file(), Some(world.file().as_path()));
        let message = error.to_string();
        let start = "the outcome of the create is not known: the last answer was ";
        assert!(
            message.starts_with(start) && message.ends_with(may_exist),
            "{name}: {error}"
        );
        assert_eq!(world.gateway().kinds(), ["key", "create"], "{name}");
        both_stay(&world);
    }
}

#[tokio::test]
async fn an_answer_lost_after_the_batch_was_stored_is_settled_by_the_same_bytes() {
    let world = World::new();
    world.gateway().stores(|_| lost());
    let job = create(&world).await.unwrap();
    assert_eq!(world.gateway().bodies().len(), 2);
    assert_eq!(job.id(), world.only_batch().id());
}

#[tokio::test]
async fn a_pause_doubles_up_to_30_seconds_and_none_is_made_that_would_end_after_the_time() {
    let world = World::new();
    for _ in 0..20 {
        world.gateway().creates(|_| lost());
    }
    let batch = batch(&world).timeout(Duration::from_secs(100));
    let result = world.client().create(batch).await;
    ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
    let pauses = [1000, 2000, 4000, 8000, 16_000, 30_000, 30_000];
    assert_eq!(world.gateway().pauses_in_ms(), pauses);
    assert_eq!(world.gateway().bodies().len(), 8);
}

#[tokio::test]
async fn a_create_goes_on_for_300_seconds_unless_a_time_is_given() {
    for from_the_job_file in [false, true] {
        let world = World::new();
        if from_the_job_file {
            world.gateway().creates(|_| lost());
            create_once(&world).await.unwrap_err();
        }
        for _ in 0..40 {
            world.gateway().creates(|_| lost());
        }
        let began = world.gateway().now;
        let result = if from_the_job_file {
            again(&world).await
        } else {
            create(&world).await
        };
        ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
        let took = world.gateway().now.saturating_sub(began).as_secs();
        assert!((271..=300).contains(&took), "{took}");
    }
}

#[tokio::test]
async fn a_pause_that_ends_late_makes_no_further_attempt() {
    let world = World::new();
    world.gateway().late = Duration::from_secs(60);
    world.gateway().creates(|_| lost());
    let batch = batch(&world).timeout(Duration::from_secs(30));
    let result = world.client().create(batch).await;
    ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
    assert_eq!(world.gateway().pauses_in_ms(), [1000]);
    assert_eq!(world.gateway().bodies().len(), 1);
}

#[tokio::test]
async fn the_time_of_a_create_counts_from_its_first_send() {
    let world = World::new();
    world.gateway().keys(|gateway| {
        gateway.now += Duration::from_secs(500);
        reply(200, gateway.epoch().answer())
    });
    world.gateway().creates(|_| lost());
    let batch = batch(&world).timeout(Duration::from_secs(1));
    world.client().create(batch).await.unwrap();
    assert_eq!(world.gateway().bodies().len(), 2);
}

#[tokio::test]
async fn the_servers_hint_is_a_floor_under_the_pause_after_a_429_and_a_5xx_and_nothing_else() {
    for (status, code, hint, pause) in [
        (429, "unit", 7, 7000),
        (500, "unit", 7, 7000),
        (503, "sealing_key_unavailable", 7, 7000),
        (503, "sealing_key_unavailable", 0, 1000),
        (409, "sealing_key_unknown", 7, 1000),
    ] {
        let world = World::new();
        world
            .gateway()
            .creates(move |_| after(hint, refuse(status, code)));
        create(&world).await.unwrap();
        assert_eq!(world.gateway().pauses_in_ms(), [pause], "{status} {hint}");
    }
    let world = World::new();
    world
        .gateway()
        .stores(|batch| after(5, reply(202, batch.object(json!({})).to_string())));
    let batch = batch(&world).timeout(Duration::from_secs(3));
    world.client().create(batch).await.unwrap();
    assert_eq!(world.gateway().pauses_in_ms(), [1000]);
}

// --- a create that is refused -----------------------------------------------------------------------

#[tokio::test]
async fn a_signed_refusal_ends_the_create_when_nothing_signed_is_found_by_the_id() {
    for reason in ["seal_window_closed", "hard_end_beyond_epoch"] {
        let world = World::new();
        world
            .gateway()
            .stores(move |batch| batch.refused_by(&batch.by, reason, |_| ()));
        world.gateway().reads(|_, _| refuse(404, "not_found"));
        let result = create(&world).await;
        let part = format!(
            "refused the batch, under its signature ({reason}), and a read of the batch by its id \
             found nothing that the epoch signed. The library stops and does not seal again. The \
             batch may exist all the same if an earlier attempt got through. The batch may exist and"
        );
        let refused = SealedBatchOutcome::Refused;
        let error = ended(result, refused, "sealing_key_expired", Some(409), &part);
        assert_eq!(error.refusal_reason(), Some(reason));
        assert_eq!(world.gateway().kinds(), ["key", "create", "read"]);
        // The job file holds the refusal, and the body stays beside it.
        let job = world.stored(JOB);
        assert_eq!(
            (&job["state"], job.get("receipt")),
            (&json!("refused"), None)
        );
        let kept: Value = serde_json::from_slice(&b64(&job["refusal"])).unwrap();
        assert_eq!(
            (&kept["reason"], &kept["batch_id"]),
            (&json!(reason), &job["batch_id"])
        );
        assert_eq!(world.folder.names(), [BODY, JOB]);
        let job = world.client().open(world.file()).await.unwrap();
        assert_eq!(state(&job).await, SealedBatchState::Refused);
        // The same bytes go again on the caller's word, and another refusal takes its place.
        let batch = world.only_batch();
        let second = Arc::clone(&batch);
        world.gateway().creates(move |_| second.refused());
        world.gateway().reads(|_, _| refuse(404, "not_found"));
        ended(
            again(&world).await,
            refused,
            "sealing_key_expired",
            Some(409),
            "",
        );
        again(&world).await.unwrap();
        accepted(&world);
    }
}

/// The answer to a read of a batch.
type Read = fn(&Batch) -> Value;

#[tokio::test]
async fn after_a_signed_refusal_whatever_the_epoch_signed_for_the_batch_is_an_acceptance() {
    let found: [(Read, bool); 3] = [
        (Batch::running, true),
        (
            |batch| batch.object(json!({ "final": batch.summary() })),
            false,
        ),
        (
            |batch| batch.object(json!({ "results": [{}, batch.answer(1)] })),
            false,
        ),
    ];
    for (answer, with_receipt) in found {
        let world = World::new();
        world.gateway().stores(Batch::refused);
        world
            .gateway()
            .reads(move |gateway, _| ok(&answer(&gateway.batches[0])));
        let job = create(&world).await.unwrap();
        assert_eq!(state(&job).await, SealedBatchState::Accepted);
        assert_eq!(world.gateway().kinds(), ["key", "create", "read"]);
        assert_eq!(world.folder.names(), [JOB]);
        let job = world.stored(JOB);
        assert_eq!(
            (job.get("refusal"), job.get("receipt").is_some()),
            (None, with_receipt)
        );
    }
}

#[tokio::test]
async fn after_a_signed_refusal_a_read_that_is_not_the_epochs_word_proves_nothing() {
    let reads: [Read; 4] = [
        |batch| {
            let other = signing_key();
            let instead = super::gateway::Instead {
                by: Some(&other),
                ..Default::default()
            };
            batch.object(json!({
                "seal": batch.seal_by(&other), "final": batch.summary_with(&other, |_| ()),
                "results": [batch.answer_with(0, &instead)],
            }))
        },
        |batch| {
            edited(batch.finished(), |read| {
                read["seal"] = batch.seal_by(&batch.by);
                read["sealed"] = false.into();
            })
        },
        |batch| edited(batch.running(), |read| read["id"] = "batch_0".into()),
        |_| json!([]),
    ];
    for answer in reads {
        let world = World::new();
        world.gateway().stores(Batch::refused);
        world
            .gateway()
            .reads(move |gateway, _| ok(&answer(&gateway.batches[0])));
        let result = create(&world).await;
        let outcome = SealedBatchOutcome::Refused;
        ended(result, outcome, "sealing_key_expired", Some(409), "");
    }
}

const DETAIL: &str = r#"{"index":1,"rule":"unit_rule","message":"messages must not be empty"}"#;

#[tokio::test]
async fn a_request_that_is_not_valid_is_named_by_the_detail_that_the_gateway_sealed() {
    let world = World::new();
    world.gateway().stores(|batch| batch.rejected(DETAIL));
    let part = "request 1 is not valid (unit_rule): messages must not be empty";
    let (outcome, reason) = (SealedBatchOutcome::Rejected, "sealed_request_rejected");
    let error = ended(create(&world).await, outcome, reason, Some(400), part);
    assert_eq!(error.to_string(), part);
    assert_eq!((error.index(), error.rule()), (Some(1), Some("unit_rule")));
    assert_eq!(error.detail_message(), Some("messages must not be empty"));
    assert_eq!(error.job_file(), Some(world.file().as_path()));
    // Its text can quote the request, so the form for logs leaves it out.
    assert!(!format!("{error:?}").contains("messages must"), "{error:?}");
    both_stay(&world);
    assert_eq!(world.gateway().kinds(), ["key", "create"]);
}

#[tokio::test]
async fn a_detail_that_does_not_verify_or_open_is_not_shown() {
    let cases: [(Answer, &str); 5] = [
        (
            |batch| batch.rejected_by(&signing_key(), DETAIL),
            "detail_signature",
        ),
        (|batch| batch.rejected("{}"), "detail_plaintext"),
        (
            |batch| batch.rejected(&DETAIL.replace('1', "3")),
            "detail_plaintext",
        ),
        (
            |_| refuse(400, "sealed_request_rejected"),
            "rejected_answer",
        ),
        (
            |batch| {
                refuse_with(
                    400,
                    "sealed_request_rejected",
                    json!({ "detail": batch.id() }),
                )
            },
            "invalid_value",
        ),
    ];
    for (answer, why) in cases {
        let world = World::new();
        world.gateway().stores(answer);
        let part = format!(
            "the gateway said a request was not valid, and its answer could not be checked ({why}). \
             The library stops and does not seal again."
        );
        let (outcome, reason) = (SealedBatchOutcome::Unchecked, "detail_unverified");
        let error = ended(create(&world).await, outcome, reason, Some(400), &part);
        assert_eq!(
            (error.rule(), error.detail_message(), error.index()),
            (None, None, None)
        );
        both_stay(&world);
    }
}

// --- the gateway says no ------------------------------------------------------------------------------

/// Whether the message says that the same bytes can go later.
fn can_go_later(error: &SealedBatchError) -> bool {
    let message = error.to_string();
    let later = message.contains(
        "sending the same body again now would not help, and the library does not seal again by \
         itself. The job file and the stored body are kept: once that is put right, \
         create(StoredSealedBatch::new(job_file)) sends the same bytes again.",
    );
    let never = message.contains(
        "sending the same body again would not help, and the library does not seal again by itself.",
    );
    assert!(later != never, "{message}");
    later
}

#[tokio::test]
async fn any_other_no_ends_the_create_and_says_whether_the_same_bytes_can_go_later() {
    let (stopped, gone) = (SealedBatchOutcome::Stopped, SealedBatchOutcome::Gone);
    let lost_key = "The gateway reports that the sealing key was lost before the batch finished. Keep \
                    the job file and any saved body private. As the owner, contact support with the \
                    batch ID to request a refund of all charges for this job.";
    let cases = [
        (
            400,
            Some("sealed_request_invalid"),
            stopped,
            "sealed_request_invalid",
            false,
            "",
        ),
        (
            400,
            Some("sealed_pool_unavailable"),
            stopped,
            "sealed_pool_unavailable",
            false,
            "",
        ),
        (
            400,
            Some("bad_request"),
            stopped,
            "bad_request",
            false,
            "(400 bad_request)",
        ),
        (400, None, stopped, "bad_request", false, "(400)"),
        (
            401,
            Some("invalid_api_key"),
            stopped,
            "invalid_api_key",
            true,
            "",
        ),
        (
            403,
            Some("sealed_model_unavailable"),
            stopped,
            "sealed_model_unavailable",
            true,
            "",
        ),
        (
            404,
            Some("not_found"),
            stopped,
            "not_found",
            true,
            "(404 not_found)",
        ),
        (
            413,
            Some("batch_too_large"),
            stopped,
            "batch_too_large",
            true,
            "",
        ),
        (
            404,
            Some("batch_deleted"),
            stopped,
            "batch_deleted",
            false,
            "",
        ),
        (402, None, stopped, "402", false, "(402)"),
        (
            409,
            Some("batch_id_conflict"),
            stopped,
            "batch_id_conflict",
            false,
            "",
        ),
        (307, None, stopped, "307", false, "(307)"),
        (410, Some("batch_deleted"), gone, "batch_deleted", false, ""),
        (
            410,
            Some("sealing_key_lost"),
            gone,
            "sealing_key_lost",
            false,
            lost_key,
        ),
        (
            410,
            Some("batch_expired"),
            gone,
            "batch_expired",
            false,
            "The 28-day read window from ended_at has closed.",
        ),
        (410, None, gone, "gone", false, "(410)"),
        (
            418,
            Some("a code of its own"),
            stopped,
            "unknown_code",
            false,
            "(418 with a code that this library does not name)",
        ),
    ];
    for (status, code, outcome, reason, later, part) in cases {
        let world = World::new();
        world.gateway().creates(move |_| match code {
            Some(code) => refuse(status, code),
            None => reply(status, ""),
        });
        let error = ended(create(&world).await, outcome, reason, Some(status), part);
        assert_eq!(can_go_later(&error), later, "{status} {code:?}");
        let message = error.to_string();
        assert!(message.starts_with("the gateway said no ("), "{message}");
        let end = " The answer is not signed, so it proves nothing about the batch.";
        assert!(message.ends_with(end), "{message}");
        assert_eq!(error.param(), None);
        assert_eq!(
            world.gateway().kinds(),
            ["key", "create"],
            "{status} {code:?}"
        );
        both_stay(&world);
    }
}

#[tokio::test]
async fn a_400_over_its_limit_is_not_read_for_a_code() {
    let world = World::new();
    world.gateway().creates(|_| {
        refuse_with(
            400,
            "sealed_request_rejected",
            json!({ "note": "x".repeat(16_438) }),
        )
    });
    let part = "(400 with an answer over 16438 bytes)";
    ended(
        create(&world).await,
        SealedBatchOutcome::Stopped,
        "too_large",
        Some(400),
        part,
    );
    // One that has just this length is read.
    let world = World::new();
    let code = "sealed_model_unavailable";
    let long = |length| refuse_with(400, code, json!({ "note": "x".repeat(length) }));
    let rest = 16_438 - long(0).unwrap().body.len();
    let reply = long(rest);
    assert_eq!(reply.as_ref().unwrap().body.len(), 16_438);
    world.gateway().creates(|_| reply);
    let (result, stopped) = (create(&world).await, SealedBatchOutcome::Stopped);
    ended(result, stopped, code, Some(400), code);
}

#[tokio::test]
async fn a_gateway_that_does_not_know_the_seal_block_does_not_take_sealed_batches() {
    let world = World::new();
    world.gateway().creates(|_| unknown_seal());
    let (outcome, reason) = (SealedBatchOutcome::NotTaken, "sealed_batches_not_taken");
    let part = "This sending of the body created nothing. If anything else sent the same body";
    let error = ended(create(&world).await, outcome, reason, Some(400), part);
    assert_eq!(error.param(), None);
    both_stay(&world);
}

#[tokio::test]
async fn after_an_earlier_send_a_gateway_that_does_not_know_the_seal_block_settles_nothing() {
    let world = World::new();
    world.gateway().creates(|_| lost());
    world.gateway().creates(|_| unknown_seal());
    world.gateway().creates(|_| unknown_seal());
    let (outcome, reason) = (SealedBatchOutcome::Uncertain, "sealed_batches_not_taken");
    let part = "so another instance may have taken it. The batch may exist and may be running.";
    ended(create(&world).await, outcome, reason, Some(400), part);
    // A stored body may have been sent before, by a call that nobody remembers.
    ended(again(&world).await, outcome, reason, Some(400), part);
    both_stay(&world);
}

#[tokio::test]
async fn a_400_about_another_field_or_with_another_code_does_not_say_that_they_are_not_taken() {
    for (code, param, named) in [
        ("bad_request", "model", Some("model")),
        ("sealed_request_invalid", "seal", None),
        ("bad_request", "unit words", None),
    ] {
        let world = World::new();
        world
            .gateway()
            .creates(move |_| refuse_with(400, code, json!({ "param": param })));
        let result = create(&world).await;
        let error = ended(result, SealedBatchOutcome::Stopped, code, Some(400), "");
        assert_eq!(error.param(), named);
        assert!(!error.to_string().contains("unit words"), "{error}");
    }
}

// --- the same bytes from the job file ----------------------------------------------------------

/// A job whose create went out, was stored, and got no answer.
async fn unsettled() -> World {
    let world = World::new();
    world.gateway().stores(|_| lost());
    let result = create_once(&world).await;
    ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
    world.gateway().asked.clear();
    world
}

#[tokio::test]
async fn a_later_process_sends_the_stored_body_with_no_new_look_at_the_key() {
    let world = World::new();
    world.gateway().creates(|_| lost());
    let result = create_once(&world).await;
    ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
    // Neither the epoch nor its evidence is of any use for a new batch by then.
    world.gateway().unix = NOW + 100_000;
    world.hosts.told().answers.clear();
    let job = again(&world).await.unwrap();
    assert_eq!(world.gateway().kinds(), ["key", "create", "create"]);
    let bodies = world.gateway().bodies();
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(
        (job.id(), job.job_file()),
        (world.only_batch().id(), &*world.file())
    );
    accepted(&world);
    // A job that is accepted is given as it is, to any client.
    let before = world.folder.text(JOB);
    again(&world).await.unwrap();
    world
        .client_with(None)
        .create(stored(&world))
        .await
        .unwrap();
    assert_eq!(world.gateway().asked.len(), 3);
    assert_eq!(world.folder.text(JOB), before);
}

#[tokio::test]
async fn a_stored_body_goes_only_with_its_owners_key() {
    let world = unsettled().await;
    let result = world
        .client_with(Some("unit-other"))
        .create(stored(&world))
        .await;
    let (outcome, reason) = (SealedBatchOutcome::Stopped, "owner_mismatch");
    let error = ended(result, outcome, reason, None, "sealed for another API key");
    assert!(!format!("{error} {error:?}").contains("unit-other"));
    assert_eq!(world.gateway().asked, []);
    both_stay(&world);
}

#[tokio::test]
async fn with_the_body_gone_the_batch_is_read_by_its_id_and_nothing_is_sent() {
    let world = unsettled().await;
    fs::remove_file(world.body()).unwrap();
    world.gateway().reads(|_, _| refuse(404, "not_found"));
    world.gateway().reads(|gateway, _| {
        let batch = &gateway.batches[0];
        ok(&batch.object(json!({ "seal": batch.seal_by(&signing_key()) })))
    });
    for _ in 0..2 {
        let part = "a read of the batch by its id found nothing that the epoch signed";
        let outcome = SealedBatchOutcome::Uncertain;
        ended(again(&world).await, outcome, "body_missing", None, part);
        assert_eq!(world.stored(JOB)["state"], "sealed");
    }
    let job = again(&world).await.unwrap();
    assert_eq!(state(&job).await, SealedBatchState::Accepted);
    assert_eq!(world.gateway().kinds(), ["read"; 3]);
    accepted(&world);
}

/// The bytes that stand where a job's stored body was.
type OtherBody<'a> = &'a dyn Fn(&World) -> Vec<u8>;

#[tokio::test]
async fn a_stored_body_that_is_not_the_jobs_is_not_sent() {
    let another = |world: &World| {
        let other = World::new();
        other.sealed(
            &other.file(),
            Sealing {
                known: Known::Sealed,
                ..Sealing::default()
            },
        );
        assert_ne!(other.folder.text(BODY), world.folder.text(BODY));
        fs::read(other.body()).unwrap()
    };
    let with = |world: &World, name: &str, value: Value| {
        // The members keep their order, which is part of the form.
        let body = world.folder.text(BODY);
        let old = serde_json::from_str::<Value>(&body).unwrap()["seal"][name].to_string();
        assert_eq!(body.matches(&old).count(), 1);
        body.replace(&old, &value.to_string()).into_bytes()
    };
    let cases: [(&str, OtherBody<'_>); 6] = [
        ("body_mismatch", &another),
        ("body_invalid", &|_| b"{}".to_vec()),
        ("body_invalid", &|_| vec![b' '; 10 * 1024 * 1024 + 1]),
        ("body_mismatch", &|world| {
            with(world, "enc", super::support::to_b64([9; 32]).into())
        }),
        ("body_mismatch", &|world| {
            with(world, "seal_id", "0".repeat(32).into())
        }),
        ("body_invalid", &|world| {
            let body = world.folder.text(BODY);
            body.as_bytes()[..body.len() - 1].to_vec()
        }),
    ];
    for (reason, change) in cases {
        let world = unsettled().await;
        fs::write(world.body(), change(&world)).unwrap();
        let error = no(again(&world).await, SealedBatchErrorKind::JobFile, reason);
        assert_eq!(error.path(), Some(world.body().as_path()), "{error}");
        assert!(error.to_string().ends_with("it is not sent") || reason == "body_invalid");
        assert_eq!(world.gateway().asked, [], "{reason}");
    }
    // Nor one that is no file of its own.
    let world = unsettled().await;
    fs::rename(world.body(), world.folder.file("elsewhere")).unwrap();
    fs::create_dir(world.body()).unwrap();
    no(
        again(&world).await,
        SealedBatchErrorKind::JobFile,
        "body_invalid",
    );
    assert_eq!(world.gateway().asked, []);
}

// --- files that change under the call ----------------------------------------------------------------

/// Another program finds the batch accepted, and says so in the job file.
fn accepted_by_another(file: &Path, batch: &Batch) -> String {
    let mut job: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    let own = job.as_object_mut().unwrap();
    own.remove("body");
    own.remove("refusal");
    own.insert("state".to_owned(), "accepted".into());
    own.insert("receipt".to_owned(), batch.receipt().into());
    let text = in_order(&job);
    fs::write(file, &text).unwrap();
    text
}

/// The members of a job file in their order, which its one spelling needs.
fn in_order(job: &Value) -> String {
    let names = [
        "v",
        "batch_id",
        "endpoint",
        "model",
        "count",
        "header",
        "enc",
        "result_key",
        "epoch",
        "key_evidence",
        "state",
        "body",
        "receipt",
        "refusal",
        "replaces",
        "custom_ids",
    ];
    assert!(job
        .as_object()
        .unwrap()
        .keys()
        .all(|name| names.contains(&&**name)));
    let members = names.iter().filter_map(|name| {
        let value = job.get(name)?;
        Some(format!("{}:{value}", json!(name)))
    });
    format!("{{{}}}", members.collect::<Vec<_>>().join(","))
}

#[tokio::test]
async fn a_job_accepted_meanwhile_by_another_process_is_not_moved_back() {
    for answer in [Batch::refused, |_: &Batch| unknown_seal()] {
        let world = World::new();
        let (file, body) = (world.file(), world.body());
        world.gateway().stores(move |batch| {
            accepted_by_another(&file, batch);
            fs::remove_file(body).unwrap();
            answer(batch)
        });
        world.gateway().reads(|_, _| refuse(404, "not_found"));
        let job = create(&world).await.unwrap();
        assert_eq!(state(&job).await, SealedBatchState::Accepted);
        accepted(&world);
    }
}

#[tokio::test]
async fn an_acceptance_that_another_program_saves_while_a_refusal_is_written_stays() {
    let world = unsettled().await;
    let batch = world.only_batch();
    let refusing = Arc::clone(&batch);
    world.gateway().creates(move |_| refusing.refused());
    world.gateway().reads(|_, _| refuse(404, "not_found"));
    let (file, body) = (world.file(), world.body());
    let accepting = Arc::clone(&batch);
    let done = world.folder.before(Step::Sync, 1, move |_| {
        accepted_by_another(&file, &accepting);
        fs::remove_file(&body).unwrap();
    });
    let job = again(&world).await.unwrap();
    assert_eq!(done.load(Ordering::SeqCst), 1);
    assert_eq!(state(&job).await, SealedBatchState::Accepted);
    accepted(&world);
}

#[tokio::test]
async fn a_refusal_that_another_program_saves_while_an_acceptance_is_written_gives_way_to_it() {
    let world = unsettled().await;
    let sealed = world.folder.text(JOB);
    let batch = world.only_batch();
    let refusing = Arc::clone(&batch);
    world.gateway().creates(move |_| refusing.refused());
    world.gateway().reads(|_, _| refuse(404, "not_found"));
    let refused = SealedBatchOutcome::Refused;
    ended(
        again(&world).await,
        refused,
        "sealing_key_expired",
        Some(409),
        "",
    );
    let refusal = world.folder.text(JOB);
    fs::write(world.file(), sealed).unwrap();
    let file = world.file();
    let saved = world
        .folder
        .before(Step::Sync, 1, move |_| fs::write(&file, &refusal).unwrap());
    again(&world).await.unwrap();
    assert!(saved.load(Ordering::SeqCst) > 0);
    accepted(&world);
}

#[tokio::test]
async fn a_job_file_that_now_holds_another_batch_is_not_written() {
    let other = World::new();
    create(&other).await.unwrap();
    let theirs = other.folder.text(JOB);
    for answer in [
        |batch: &Batch| reply(202, batch.taken().to_string()),
        Batch::refused,
        |_: &Batch| unknown_seal(),
    ] {
        let world = World::new();
        let (file, saved) = (world.file(), theirs.clone());
        world.gateway().stores(move |batch| {
            fs::write(file, saved).unwrap();
            answer(batch)
        });
        world.gateway().reads(|_, _| refuse(404, "not_found"));
        let error = refused(create(&world).await);
        assert_eq!(error.kind(), SealedBatchErrorKind::JobFile, "{error}");
        assert_eq!(world.folder.text(JOB), theirs);
        assert_eq!(world.folder.names(), [BODY, JOB]);
    }
}

#[tokio::test]
async fn the_body_stays_when_the_job_file_does_not_say_accepted_right_before_it_would_go() {
    let world = World::new();
    let (file, folder) = (world.file(), world.folder.path().to_owned());
    world.gateway().stores(move |batch| {
        // Another program puts back what it had read before.
        let sealed = fs::read(&file).unwrap();
        super::files::at_each(&folder, move |step, _| {
            if step == Step::SyncFolder {
                fs::write(&file, &sealed).unwrap();
            }
            Ok(())
        });
        reply(202, batch.taken().to_string())
    });
    let job = create(&world).await.unwrap();
    assert_eq!(state(&job).await, SealedBatchState::Sealed);
    both_stay(&world);
    // So the two are still a job, whose bytes can go again.
    world.folder.as_usual();
    again(&world).await.unwrap();
    accepted(&world);
}

#[tokio::test]
async fn a_file_that_took_the_bodys_name_while_the_job_was_accepted_stays() {
    let world = World::new();
    let body = world.body();
    world.gateway().stores(move |batch| {
        fs::write(body, "mine").unwrap();
        reply(202, batch.taken().to_string())
    });
    create(&world).await.unwrap();
    assert_eq!(
        (world.folder.names(), world.folder.text(BODY)),
        (vec![BODY.to_owned(), JOB.to_owned()], "mine".to_owned())
    );
}

/// Where the system numbers its files, the one that took the name is told apart even with
/// the same bytes.
#[cfg(unix)]
#[tokio::test]
async fn another_file_with_the_same_bytes_at_the_bodys_name_stays_too() {
    let world = World::new();
    let (body, folder) = (world.body(), world.folder.path().to_owned());
    world.gateway().stores(move |batch| {
        super::files::at_each(&folder, move |step, _| {
            if step == Step::SyncFolder {
                let copy = body.with_file_name("copy");
                fs::copy(&body, &copy).unwrap();
                fs::rename(copy, &body).unwrap();
            }
            Ok(())
        });
        reply(202, batch.taken().to_string())
    });
    create(&world).await.unwrap();
    assert_eq!(world.stored(JOB)["state"], "accepted");
    assert_eq!(world.folder.names(), [BODY, JOB]);
}

// --- a batch that is sealed again -----------------------------------------------------------------------

const SECOND: &str = "second.sealed.json";

fn replacing(world: &World) -> NewSealedBatch {
    let file = world.folder.file(SECOND);
    NewSealedBatch::new(ENDPOINT, MODEL, requests(), file).replaces(world.file())
}

#[tokio::test]
async fn a_batch_sealed_again_names_the_one_that_it_replaces() {
    let world = unsettled().await;
    let first = world.only_batch();
    let before = world.folder.text(JOB);
    let job = world.client().create(replacing(&world)).await.unwrap();
    let held = &world.stored(SECOND)["replaces"];
    assert_eq!(
        (&held["batch_id"], &held["job_file"]),
        (&json!(first.id()), &json!(world.file()))
    );
    assert_ne!(job.id(), first.id());
    assert_eq!(world.gateway().batches.len(), 2);
    let status = job.refresh().await.unwrap();
    let replaced = status.replaced.unwrap();
    assert_eq!((&*replaced.batch_id, replaced.accepted), (first.id(), true));
    // The first job's files are as they were.
    assert_eq!(
        (world.folder.text(JOB), world.body().exists()),
        (before, true)
    );
}

/// It has its history from the last reading of its file, as a job that is opened has it.
#[tokio::test]
async fn the_job_that_a_create_gives_knows_of_a_replaced_batch_what_its_file_says_last() {
    for is_new in [true, false] {
        let world = unsettled().await;
        let second = world.folder.file(SECOND);
        if !is_new {
            world.gateway().creates(|_| lost());
            let once = replacing(&world).timeout(Duration::ZERO);
            let result = world.client().create(once).await;
            ended(result, SealedBatchOutcome::Uncertain, "no_answer", None, "");
        }
        // The job file says `accepted` by then, and the body is about to go.
        let (file, body) = (second.clone(), world.folder.file("second.sealed.body"));
        world.folder.meanwhile(move |step, moved| {
            if step == Step::Rename && moved == body {
                let mut job: Value = serde_json::from_slice(&fs::read(&file)?).unwrap();
                assert_eq!(job["state"], "accepted");
                assert!(job.as_object_mut().unwrap().remove("replaces").is_some());
                fs::write(&file, in_order(&job))?;
            }
            Ok(())
        });
        let client = world.client();
        let job = if is_new {
            client.create(replacing(&world)).await
        } else {
            client.create(StoredSealedBatch::new(&second)).await
        };
        let job = job.unwrap();
        assert_eq!(world.stored(SECOND).get("replaces"), None);
        world.gateway().asked.clear();
        assert_eq!(job.refresh().await.unwrap().replaced, None);
        assert_eq!(world.gateway().kinds(), ["read"]);
    }
}

#[tokio::test]
async fn only_a_job_that_is_not_known_to_be_accepted_can_be_replaced() {
    let world = World::new();
    world.sealed(&world.file(), Sealing::default());
    let kind = SealedBatchErrorKind::JobFile;
    let error = no(
        world.client().create(replacing(&world)).await,
        kind,
        "already_accepted",
    );
    assert_eq!(error.path(), Some(world.file().as_path()));
    assert!(
        error
            .to_string()
            .ends_with("(both batches may then be charged)"),
        "{error}"
    );
    let missing = replacing(&world).replaces(world.folder.file("none"));
    no(
        world.client().create(missing).await,
        kind,
        "job_file_missing",
    );
    assert_eq!(
        (world.gateway().asked.len(), world.folder.names()),
        (0, vec![JOB.to_owned()])
    );
}

#[tokio::test]
async fn a_job_that_is_accepted_or_changes_while_its_replacement_is_prepared_is_not_replaced() {
    let other = unsettled().await;
    let theirs = other.folder.text(JOB);
    for reason in ["already_accepted", "job_file_changed"] {
        let world = unsettled().await;
        let (file, batch, theirs) = (world.file(), world.only_batch(), theirs.clone());
        world.gateway().keys(move |gateway| {
            if reason == "already_accepted" {
                accepted_by_another(&file, &batch);
            } else {
                fs::write(&file, theirs).unwrap();
            }
            reply(200, gateway.epoch().answer())
        });
        let result = world.client().create(replacing(&world)).await;
        let error = no(result, SealedBatchErrorKind::JobFile, reason);
        assert_eq!(error.path(), Some(world.file().as_path()));
        assert_eq!(world.folder.names(), [BODY, JOB]);
        assert_eq!(world.gateway().kinds(), ["key"]);
    }
}

// --- a result key that is kept elsewhere -------------------------------------------------------------------

fn key_store() -> KeyStore {
    KeyStore::new(PrivateHalf::from_seed(&random()))
}

#[tokio::test]
async fn a_batch_can_be_sealed_to_a_result_key_that_is_kept_elsewhere() {
    let world = World::new();
    let key = Arc::new(key_store());
    let batch = batch(&world).result_key(key.clone());
    let job = world.client().create(batch).await.unwrap();
    let held = world.stored(JOB)["result_key"].clone();
    let expected = json!({
        "suite": key.suite, "public_key": super::support::to_b64(&key.public), "external": "unit",
    });
    assert_eq!(held, expected);
    let batch = world.only_batch();
    assert_eq!(batch.view.header.result_public, key.public);
    // The job goes on with the key that the create was given.
    batch.ends(true);
    let results: Vec<_> = job.results().try_collect().await.unwrap();
    assert_eq!(results.len(), 3);
}

#[tokio::test]
async fn a_result_key_that_no_batch_can_be_sealed_to_is_refused_before_anything_is_fetched() {
    type Change = fn(&mut KeyStore);
    let format = SealedBatchErrorKind::Format;
    let cases: [(SealedBatchErrorKind, &str, Change); 5] = [
        (
            SealedBatchErrorKind::SuiteUnavailable,
            "xwing_unavailable",
            |key| {
                *key = KeyStore::of_xwing();
            },
        ),
        (format, "unknown_suite", |key| key.suite = "unit"),
        (format, "public_key_unusable", |key| {
            key.public = vec![0; 32];
        }),
        (format, "public_key_unusable", |key| key.public.truncate(31)),
        (format, "invalid_value", |key| key.name = String::new()),
    ];
    for (kind, reason, change) in cases {
        let world = World::new();
        let mut key = key_store();
        change(&mut key);
        let batch = batch(&world).result_key(Arc::new(key));
        no(world.client().create(batch).await, kind, reason);
        assert_eq!(world.gateway().asked, [], "{reason}");
        nothing_made(&world, reason);
    }
}

#[tokio::test]
async fn an_error_of_this_library_that_the_outside_key_gives_a_create_is_handed_on_unchanged() {
    for key in GivesError::of_this_library(key_store) {
        let world = World::new();
        world.gateway().stores(|batch| batch.rejected(DETAIL));
        let batch = batch(&world).result_key(Arc::new(key));
        GivesError::ended(&refused(world.client().create(batch).await));
        both_stay(&world);
    }
}

#[tokio::test]
async fn an_outside_key_opens_the_detail_of_a_request_that_is_not_valid() {
    let (outcome, reason) = (SealedBatchOutcome::Rejected, "sealed_request_rejected");
    let world = World::new();
    let private = PrivateHalf::from_seed(&random());
    let key = Arc::new(KeyStore::new(private));
    world.gateway().stores(|batch| batch.rejected(DETAIL));
    let first = batch(&world).result_key(key.clone());
    ended(
        world.client().create(first).await,
        outcome,
        reason,
        Some(400),
        "request 1 is not",
    );
    // A later create needs the key again.
    let batch = world.only_batch();
    for _ in 0..3 {
        let batch = Arc::clone(&batch);
        world.gateway().creates(move |_| batch.rejected(DETAIL));
    }
    let (unchecked, unverified) = (SealedBatchOutcome::Unchecked, "detail_unverified");
    let part = "could not be checked (result_key_missing)";
    ended(again(&world).await, unchecked, unverified, Some(400), part);
    let with = |key: KeyStore| stored(&world).result_key(Arc::new(key));
    // An error of the key's own goes on as it is.
    let mut offline = key_store().offline();
    offline.public.clone_from(&key.public);
    let error = refused(world.client().create(with(offline)).await);
    assert_eq!(error.kind(), SealedBatchErrorKind::ResultKey, "{error}");
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.to_string(), "the key store is offline");
    both_stay(&world);
    let result = world.client().create(stored(&world).result_key(key)).await;
    ended(
        result,
        outcome,
        reason,
        Some(400),
        "request 1 is not valid (unit_rule)",
    );
}

// --- a call that is dropped --------------------------------------------------------------------------------

/// Waits until this holds, and no longer than a test may take.
pub(super) async fn until(holds: impl Fn() -> bool) {
    let look = async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let bound = Duration::from_secs(60);
    tokio::time::timeout(bound, look)
        .await
        .expect("it comes to it");
}

/// Drops a call a moment after this holds, while it waits for what does not come.
pub(super) async fn dropped_once<T: Debug>(
    call: impl Future<Output = T>,
    holds: impl Fn() -> bool,
) {
    let reached = async {
        until(holds).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    tokio::select! {
        got = call => panic!("it ended: {got:?}"),
        () = reached => (),
    }
}

#[tokio::test]
async fn a_create_that_is_dropped_before_its_files_have_names_leaves_nothing() {
    type Silence = fn(&World);
    type Holds = fn(&World) -> bool;
    let cases: [(&str, Silence, Holds); 5] = [
        (
            "the sealing key",
            |world| world.gateway().silent = true,
            |world| world.gateway().kinds() == ["key"],
        ),
        (
            "Google's key set",
            |world| world.hosts.told().silent = Some(|url| url.contains("google")),
            |world| world.hosts.told().fetched.len() == 1,
        ),
        (
            "the first host's list",
            |world| world.hosts.told().silent = Some(|url| url.starts_with(HOSTS[0])),
            |world| world.hosts.told().fetched.len() >= 3,
        ),
        (
            "the second host's list",
            |world| world.hosts.told().silent = Some(|url| url.starts_with(HOSTS[1])),
            |world| world.hosts.told().fetched.len() >= 3,
        ),
        (
            "the root of Sigstore",
            |world| world.hosts.told().update = Update::Never,
            |world| world.hosts.told().updates == 1,
        ),
    ];
    for (name, silence, holds) in cases {
        let world = World::new();
        silence(&world);
        dropped_once(create(&world), || holds(&world)).await;
        nothing_made(&world, name);
        // Nor does anything come later, when there would be an answer.
        world.gateway().silent = false;
        world.hosts.told().silent = None;
        tokio::time::sleep(Duration::from_millis(20)).await;
        nothing_made(&world, name);
    }
}

/// A result key that is kept elsewhere, and does not answer.
struct SilentKey {
    key: KeyStore,
    asked: AtomicUsize,
}

impl ExternalResultKey for SilentKey {
    fn suite(&self) -> &str {
        self.key.suite()
    }
    fn public_key(&self) -> &[u8] {
        self.key.public_key()
    }
    fn name(&self) -> &str {
        self.key.name()
    }
    fn decapsulate<'a>(&'a self, _: &'a [u8]) -> DecapsulateFuture<'a> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(pending())
    }
}

#[tokio::test]
async fn a_create_that_is_dropped_after_its_files_have_names_leaves_a_job_that_can_be_sent() {
    type Silence = fn(&World);
    type Holds = fn(&World, &SilentKey) -> bool;
    let key = || {
        Arc::new(SilentKey {
            key: key_store(),
            asked: AtomicUsize::new(0),
        })
    };
    let cases: [(&str, Silence, Holds); 4] = [
        (
            "the answer to the create",
            |world| {
                world.gateway().keys(|gateway| {
                    gateway.silent = true;
                    reply(200, gateway.epoch().answer())
                });
            },
            |world, _| world.gateway().kinds() == ["key", "create"],
        ),
        (
            "the end of a pause",
            |world| {
                world.gateway().creates(|gateway| {
                    gateway.silent = true;
                    lost()
                });
            },
            |world, _| world.gateway().pauses.len() == 1,
        ),
        (
            "the read after a refusal",
            |world| {
                world.gateway().creates(|gateway| {
                    gateway.silent = true;
                    gateway.opened().refused()
                });
            },
            |world, _| world.gateway().kinds() == ["key", "create", "read"],
        ),
        (
            "the caller's own key",
            |world| world.gateway().stores(|batch| batch.rejected(DETAIL)),
            |_, key| key.asked.load(Ordering::SeqCst) == 1,
        ),
    ];
    for (name, silence, holds) in cases {
        let world = World::new();
        let key = key();
        silence(&world);
        let client = world.client();
        let call = client.create(batch(&world).result_key(key.clone()));
        dropped_once(call, || holds(&world, &key)).await;
        both_stay(&world);
        world.gateway().silent = false;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(world.gateway().bodies().len(), 1, "{name}");
        both_stay(&world);
        // A later call goes on with the same bytes.
        again(&world).await.unwrap();
        let bodies = world.gateway().bodies();
        assert_eq!((bodies.len(), &bodies[0]), (2, &bodies[1]), "{name}");
        accepted(&world);
    }
}

/// Drops a create while its work on another thread is at this step of the body's file, and
/// lets that work go on afterwards.
async fn dropped_at(world: &World, wanted: Step) {
    let (there, mut reached) = tokio::sync::mpsc::unbounded_channel();
    let (go, goes) = std::sync::mpsc::channel::<()>();
    let (goes, body) = (Mutex::new(goes), world.body());
    world.folder.meanwhile(move |step, file| {
        if step == wanted && file == body {
            there.send(()).unwrap();
            goes.lock().unwrap().recv().unwrap();
        }
        Ok(())
    });
    tokio::select! {
        got = create(world) => panic!("it ended: {got:?}"),
        got = reached.recv() => got.unwrap(),
    }
    go.send(()).unwrap();
}

#[tokio::test]
async fn work_that_goes_on_after_its_create_was_dropped_makes_nothing_or_a_whole_job() {
    // Before the first of the two files has its name.
    let world = World::new();
    dropped_at(&world, Step::Sync).await;
    until(|| world.folder.names().is_empty()).await;
    // Once it is about to get it.
    let second = World::new();
    dropped_at(&second, Step::Link).await;
    until(|| second.folder.names() == [BODY, JOB]).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    for world in [&world, &second] {
        assert_eq!(world.gateway().kinds(), ["key"]);
    }
    nothing_made(&world, "dropped");
    both_stay(&second);
    second.folder.as_usual();
    again(&second).await.unwrap();
    accepted(&second);
}

// --- a process that ends at any point -----------------------------------------------------------------------

/// What the library did with the two files and when it sent, in order.
#[tokio::test]
async fn both_files_are_written_named_and_synced_before_the_create_is_sent() {
    let world = World::new();
    let steps = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&steps);
    world.folder.meanwhile(move |step, file| {
        let name = file.file_name().unwrap().to_str().unwrap().to_owned();
        let whole = |name: &str| {
            let mut entries = fs::read_dir(file.parent().unwrap()).unwrap();
            entries.any(|entry| {
                let entry = entry.unwrap();
                let is_its = entry.file_name().to_str().unwrap().starts_with(name);
                let text = fs::read(entry.path()).unwrap();
                is_its && serde_json::from_slice::<Value>(&text).is_ok()
            })
        };
        let said = match step {
            // All of the file is there when it is synced, under another name.
            Step::Sync => {
                let is_whole = whole(&format!(".{name}."));
                assert!(is_whole, "{name}");
                format!("sync {name}")
            }
            Step::Link => format!("name {name}"),
            Step::SyncFolder => "sync the folder".to_owned(),
            Step::Rename => "replace the job file".to_owned(),
            Step::Open | Step::Read | Step::PutBack | Step::Remove => return Ok(()),
        };
        log.lock().unwrap().push(said);
        Ok(())
    });
    let log = Arc::clone(&steps);
    world.gateway().stores(move |batch| {
        log.lock().unwrap().push("send".to_owned());
        reply(202, batch.taken().to_string())
    });
    create(&world).await.unwrap();
    let expected = [
        "sync orders.sealed.body",
        "name orders.sealed.body",
        "sync the folder",
        "sync orders.sealed.json",
        "name orders.sealed.json",
        "sync the folder",
        "send",
        "sync orders.sealed.json",
        "replace the job file",
        "sync the folder",
    ];
    assert_eq!(steps.lock().unwrap()[..expected.len()], expected);
}

/// A folder as a process leaves it that ends at some point: its files, and how many
/// creates had been sent.
struct Left {
    files: Vec<(String, Vec<u8>)>,
    sent: usize,
    at: Step,
}

/// Runs a create, and keeps what a process would leave that ends at each of its steps.
async fn left_by_a_create(world: &World, links: bool) -> Vec<Left> {
    let left = Arc::new(Mutex::new(Vec::new()));
    let (log, folder) = (Arc::clone(&left), world.folder.path().to_owned());
    let gateway = world.shared_gateway();
    world.folder.meanwhile(move |step, _| {
        let entries = fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap());
        let files = entries.map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        });
        let sent = gateway.lock().unwrap().bodies().len();
        log.lock().unwrap().push(Left {
            files: files.collect(),
            sent,
            at: step,
        });
        if step == Step::Link && !links {
            return Err(std::io::ErrorKind::Unsupported.into());
        }
        Ok(())
    });
    let _ = create_once(world).await;
    world.folder.as_usual();
    let mut left = left.lock().unwrap();
    std::mem::take(&mut *left)
}

#[tokio::test]
async fn after_a_process_ends_at_any_step_its_batch_was_not_sent_or_can_go_on() {
    type Script = fn(&World);
    let scripts: [Script; 5] = [
        |_| (),
        |world| world.gateway().stores(|_| lost()),
        |world| {
            world.gateway().stores(Batch::refused);
            world.gateway().reads(|_, _| refuse(404, "not_found"));
        },
        |world| world.gateway().stores(Batch::refused),
        |world| world.gateway().stores(|batch| batch.rejected(DETAIL)),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (script, links) in scripts
        .iter()
        .flat_map(|script| [(script, true), (script, false)])
    {
        let world = World::new();
        script(&world);
        for left in left_by_a_create(&world, links).await {
            let copy = Folder::new();
            for (name, data) in &left.files {
                fs::write(copy.file(name), data).unwrap();
            }
            let has = |name: &str| left.files.iter().any(|(own, _)| own == name);
            let file = copy.file(JOB);
            world.gateway().asked.clear();
            // Whatever is at the two names, a new batch does not take one.
            if has(BODY) || has(JOB) {
                let batch = NewSealedBatch::new(ENDPOINT, MODEL, requests(), &file);
                let error = refused(world.client().create(batch).await);
                let reasons = ["job_file_exists", "job_file_empty"];
                assert!(reasons.contains(&error.reason()), "{:?}: {error}", left.at);
            }
            assert_eq!(world.gateway().asked, []);
            let result = world.client().create(StoredSealedBatch::new(&file)).await;
            let bodies = world.gateway().bodies();
            let outcome = match result {
                Ok(job) => {
                    assert_eq!(job.id(), world.only_batch().id());
                    let own = left.files.iter().find(|(name, _)| name == BODY);
                    let own = own.map(|(_, data)| data.as_slice());
                    assert!(bodies.iter().all(|sent| Some(&**sent) == own));
                    if bodies.is_empty() {
                        "accepted already"
                    } else {
                        "sent and accepted"
                    }
                }
                // Only as long as nothing had been sent may there be no job.
                Err(error) => {
                    let error = refused::<()>(Err(error));
                    assert_eq!((left.sent, bodies.len()), (0, 0), "{:?}: {error}", left.at);
                    match error.reason() {
                        "job_file_missing" => "no job",
                        "job_file_empty" => "an empty job file",
                        other => panic!("{other}: {error}"),
                    }
                }
            };
            seen.insert((outcome, left.sent > 0));
        }
        assert_eq!(world.gateway().batches.len(), 1);
    }
    let expected = [
        ("accepted already", true),
        ("an empty job file", false),
        ("no job", false),
        ("sent and accepted", false),
        ("sent and accepted", true),
    ];
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), expected);
}

// --- the public calls -------------------------------------------------------------------------------------

#[test]
fn what_a_create_is_given_shows_no_request_and_no_key() {
    let world = World::new();
    let key = Arc::new(key_store());
    let batch = batch(&world)
        .result_key(key)
        .replaces(world.folder.file("old.json"));
    let request = BatchRequest::new("unit words", json!({ "text": "unit words" }));
    let shown = format!("{batch:?} {:?} {request:?}", stored(&world));
    assert!(shown.contains(ENDPOINT) && shown.contains(MODEL), "{shown}");
    for word in ["unit words", "Hello.", "first", "caf\u{e9}"] {
        assert!(!shown.contains(word), "{word}: {shown}");
    }
}

/// A caller can spawn each of the calls on a runtime with many threads.
#[test]
fn the_calls_can_go_from_thread_to_thread() {
    fn goes<T: Send>(_: T) {}
    fn stays_with<T: Send + Sync + 'static>(_: &T) {}
    let world = World::new();
    let client = world.client();
    stays_with(&client);
    stays_with(&batch(&world));
    stays_with(&stored(&world));
    goes(client.create(batch(&world)));
    goes(client.open(world.file()));
}

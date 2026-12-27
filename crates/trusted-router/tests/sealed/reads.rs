//! What a client reads of a sealed batch: its state, its signed summary, its
//! answers, and the batch that it replaces, against a stand-in gateway.

use super::create::dropped_once;
use super::gateway::{
    after, lost, ok, orders, refuse, reply, Asked, Batch, Instead, Known, Sealing, World, CALLER,
    RUN,
};
use super::holder::{random, signing_key, NOW};
use super::job::text_of;
use super::support::{b64, list, text, to_b64, unhex32, vectors, GivesError, KeyStore, XWING};
use crate::batches::call::Waiting;
use crate::batches::error::{
    ReplacedBatch, ReplacedEvidence, SealedBatchError, SealedBatchErrorKind, SealedBatchOutcome,
};
use crate::batches::files::Step;
use crate::batches::frame::PoolAsSent;
use crate::batches::hpke::PrivateHalf;
use crate::batches::job::{Replaces, SealedBatchState};
use crate::batches::objects::SealedBatchEnd;
use crate::batches::read::{SealedBatchResult, SealedBatchStatus};
use crate::batches::recipient::{DecapsulateFuture, ExternalResultKey};
use crate::batches::results::{SealedBatchSummary, SealedBatchUsage};
use crate::batches::SealedBatchJob;
use crate::{Error, Result};
use futures_util::{FutureExt as _, StreamExt as _, TryStreamExt as _};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MINUTE: Duration = Duration::from_secs(60);

/// A world with one job.
struct Given {
    world: World,
    job: SealedBatchJob,
    batch: Arc<Batch>,
}

async fn given(sealing: Sealing<'_>) -> Given {
    let world = World::new();
    let batch = world.sealed(&world.file(), sealing);
    let job = world.client().open(world.file()).await.unwrap();
    Given { world, job, batch }
}

async fn accepted() -> Given {
    given(Sealing::default()).await
}

/// The outcome of its create is not known.
fn unsettled() -> Sealing<'static> {
    Sealing {
        known: Known::Sealed,
        ..Sealing::default()
    }
}

pub(super) fn refused<T>(result: Result<T>) -> SealedBatchError {
    match result {
        Err(Error::SealedBatch(error)) => *error,
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("no error"),
    }
}

/// The error of a read by its outcome, its reason and a part of its message.
fn no_read<T>(
    result: Result<T>,
    outcome: SealedBatchOutcome,
    reason: &str,
    part: &str,
) -> SealedBatchError {
    let error = refused(result);
    let found = (error.kind(), error.outcome(), error.reason());
    assert_eq!(
        found,
        (SealedBatchErrorKind::Read, Some(outcome), reason),
        "{error}"
    );
    assert!(error.to_string().contains(part), "{error}");
    error
}

fn no_check<T>(result: Result<T>, check: u8, reason: &str) -> SealedBatchError {
    let error = refused(result);
    let found = (error.kind(), error.check(), error.reason());
    assert_eq!(
        found,
        (SealedBatchErrorKind::Check, Some(check), reason),
        "{error}"
    );
    error
}

async fn all(job: &SealedBatchJob) -> Result<Vec<SealedBatchResult>> {
    job.results().try_collect().await
}

fn names(world: &World) -> Vec<String> {
    world.folder.names()
}

// --- refresh ------------------------------------------------------------------------------

#[tokio::test]
async fn while_a_job_runs_its_receipt_is_checked_and_the_rest_is_the_gateways_word() {
    let Given { world, job, batch } = accepted().await;
    let expected = SealedBatchStatus {
        id: batch.id().to_owned(),
        state: SealedBatchState::Accepted,
        status: Some("in_progress".to_owned()),
        ended: false,
        request_counts: Some(json!({ "total": 3, "completed": 0, "failed": 0 })),
        summary: None,
        receipt_verified: true,
        replaced: None,
        retry_after: None,
    };
    assert_eq!(job.refresh().await.unwrap(), expected);
    let asked = Asked::Read {
        batch_id: batch.id().to_owned(),
        header: to_b64(&batch.view.raw_header),
        enc: to_b64(&batch.view.enc),
        key: CALLER.to_owned(),
    };
    assert_eq!(world.gateway().asked, [asked]);
}

#[tokio::test]
async fn the_servers_hint_for_the_next_read_is_handed_on() {
    let Given { world, job, batch } = accepted().await;
    let running = after(9, ok(&batch.running()));
    world.gateway().reads(|_, _| running);
    let status = job.refresh().await.unwrap();
    assert_eq!(status.retry_after, Some(Duration::from_secs(9)));
}

#[tokio::test]
async fn a_finished_jobs_status_is_the_one_of_its_signed_summary() {
    let Given { world, job, batch } = accepted().await;
    let summary = batch.summary_with(&batch.by, |summary| summary["status"] = "expired".into());
    let mut finished = batch.finished_with(summary, batch.answers());
    finished["status"] = "x".into();
    world.gateway().reads_as(&finished);
    let status = job.refresh().await.unwrap();
    assert_eq!(status.status.as_deref(), Some("expired"));
    assert_eq!((status.ended, status.receipt_verified), (true, false));
    let expected = SealedBatchSummary {
        status: SealedBatchEnd::Expired,
        count: 3,
        completed: 3,
        failed: 0,
        created_at: NOW,
        finalized_at: NOW + 600,
        ended_at: NOW + 600,
        usage: SealedBatchUsage {
            prompt_tokens: 10,
            completion_tokens: 20,
            cost_microdollars: 30,
            is_byok: false,
        },
    };
    assert_eq!(status.summary, Some(expected));
}

/// What the gateway says unsigned can hold anything, so the description leaves it out. The
/// fields have it as it came.
#[tokio::test]
async fn a_status_is_described_without_what_nobody_signed() {
    let Given { world, job, batch } = accepted().await;
    let said = format!("unit words {CALLER}");
    let counts = json!({ "total": 3, "note": said });
    let mut running = batch.running();
    running["status"] = said.clone().into();
    let mut finished = batch.finished();
    for document in [&mut running, &mut finished] {
        document["request_counts"] = counts.clone();
        world.gateway().reads_as(document);
    }
    for (status, named) in [(&*said, "unknown"), ("completed", "completed")] {
        let found = job.refresh().await.unwrap();
        assert_eq!(found.status.as_deref(), Some(status));
        assert_eq!(found.request_counts.as_ref(), Some(&counts));
        for shown in [format!("{found:?}"), format!("{found:#?}")] {
            assert!(!shown.contains("unit words"), "{shown}");
            assert!(
                !shown.contains(CALLER) && !shown.contains("total"),
                "{shown}"
            );
            assert!(shown.contains("has_request_counts: true"), "{shown}");
            assert!(shown.contains(&format!("\"{named}\"")), "{shown}");
        }
    }
    let mut without = batch.running();
    without.as_object_mut().unwrap().remove("request_counts");
    world.gateway().reads_as(&without);
    let shown = format!("{:?}", job.refresh().await.unwrap());
    let expected = r#"status: Some("in_progress"), ended: false, has_request_counts: false,"#;
    assert!(shown.contains(expected), "{shown}");
}

#[tokio::test]
async fn a_read_settles_a_create_whose_outcome_was_not_known() {
    for ended in [false, true] {
        let Given { world, job, batch } = given(unsettled()).await;
        batch.ends(ended);
        assert_eq!(job.state().await.unwrap(), SealedBatchState::Sealed);
        assert_eq!(names(&world), ["orders.sealed.body", "orders.sealed.json"]);
        assert_eq!(
            job.refresh().await.unwrap().state,
            SealedBatchState::Accepted
        );
        let stored = world.stored("orders.sealed.json");
        assert_eq!(stored["state"], "accepted");
        assert_eq!(stored.get("receipt").is_some(), !ended);
        assert_eq!(names(&world), ["orders.sealed.json"]);
    }
}

#[cfg(unix)]
fn number_of(file: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(file).unwrap().ino()
}

#[cfg(unix)]
#[tokio::test]
async fn a_receipt_that_is_verified_later_is_added_and_then_stays() {
    let Given { world, job, batch } = given(unsettled()).await;
    batch.ends(true);
    job.refresh().await.unwrap();
    assert!(world.stored("orders.sealed.json").get("receipt").is_none());
    batch.ends(false);
    assert!(job.refresh().await.unwrap().receipt_verified);
    assert_eq!(
        world.stored("orders.sealed.json")["receipt"],
        batch.receipt()
    );
    let number = number_of(&world.file());
    job.refresh().await.unwrap();
    assert_eq!(number_of(&world.file()), number); // the same file, not one like it
}

/// The job file of an unsettled job as another program saves it once accepted.
fn accepted_by_another(world: &World, receipt: Option<String>) -> String {
    let mut stored = world.stored("orders.sealed.json");
    stored.as_object_mut().unwrap().remove("body");
    stored["state"] = "accepted".into();
    if let Some(receipt) = receipt {
        stored["receipt"] = receipt.into();
    }
    stored.to_string()
}

#[tokio::test]
async fn a_receipt_that_another_program_saves_meanwhile_stays() {
    let Given { world, job, batch } = given(unsettled()).await;
    batch.ends(true); // so that the read itself carries no receipt
    let saved = accepted_by_another(&world, Some(batch.receipt()));
    let (file, body, theirs) = (world.file(), world.body(), saved.clone());
    let done = world.folder.before(Step::Sync, 1, move |_| {
        fs::write(&file, &theirs).unwrap();
        fs::remove_file(&body).unwrap();
    });
    assert_eq!(
        job.refresh().await.unwrap().state,
        SealedBatchState::Accepted
    );
    assert!(done.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert_eq!(world.folder.text("orders.sealed.json"), saved);
}

#[tokio::test]
async fn a_receipt_is_added_to_an_acceptance_without_one_that_another_program_saves_meanwhile() {
    let Given { world, job, batch } = given(unsettled()).await;
    let (file, saved) = (world.file(), accepted_by_another(&world, None));
    world
        .folder
        .before(Step::Sync, 1, move |_| fs::write(&file, &saved).unwrap());
    assert_eq!(
        job.refresh().await.unwrap().state,
        SealedBatchState::Accepted
    );
    let stored = world.stored("orders.sealed.json");
    assert_eq!(
        (&stored["state"], &stored["receipt"]),
        (&json!("accepted"), &json!(batch.receipt()))
    );
}

#[tokio::test]
async fn a_receipt_that_does_not_verify_leaves_the_job_as_it_was() {
    let Given { world, job, batch } = given(unsettled()).await;
    let seal = batch.seal_by(&signing_key());
    world
        .gateway()
        .reads_as(&batch.object(json!({ "seal": seal })));
    let status = job.refresh().await.unwrap();
    assert_eq!(
        (status.state, status.receipt_verified),
        (SealedBatchState::Sealed, false)
    );
    assert_eq!(status.status.as_deref(), Some("in_progress"));
    assert_eq!(names(&world), ["orders.sealed.body", "orders.sealed.json"]);
}

#[tokio::test]
async fn what_the_batch_object_says_of_itself_without_a_signature_is_not_believed() {
    let Given { world, job, batch } = given(unsettled()).await;
    // Not even the epoch's own receipt counts in an answer that is no sealed batch.
    let mut plain = batch.running();
    plain["sealed"] = false.into();
    plain["status"] = "completed".into();
    world.gateway().reads_as(&plain);
    let status = job.refresh().await.unwrap();
    assert_eq!(
        (status.state, status.ended),
        (SealedBatchState::Sealed, false)
    );
}

#[tokio::test]
async fn a_summary_that_fails_its_check_is_refused_and_an_answer_beside_it_is_still_evidence() {
    let Given { world, job, batch } = given(unsettled()).await;
    let summary = batch.summary_with(&signing_key(), |_| ());
    for (answers, state) in [(vec![], "sealed"), (vec![batch.answer(2)], "accepted")] {
        let more = json!({ "final": summary, "results": answers });
        world.gateway().reads_as(&batch.object(more));
        no_check(job.refresh().await, 1, "summary_signature");
        assert_eq!(world.stored("orders.sealed.json")["state"], state);
    }
}

#[tokio::test]
async fn answers_that_cannot_be_read_are_refused() {
    let Given { world, job, .. } = accepted().await;
    // The counts of a small answer can be more than the library takes.
    let most = format!(r#"{{"request_counts":[0,0{}]}}"#, ",{}".repeat(190_475));
    let many = most.replacen('0', "0,0", 1);
    let bodies: [(&[u8], &str); 4] = [
        (b"no", "not_json"),
        ("\u{feff}{}".as_bytes(), "byte_order_mark"),
        (b"\x22\xff\x22", "not_utf8"),
        (many.as_bytes(), "not_json"),
    ];
    for (body, reason) in bodies {
        let body = body.to_vec();
        world.gateway().reads(move |_, _| reply(200, body));
        let error = refused(job.refresh().await);
        assert_eq!(
            (error.kind(), error.reason()),
            (SealedBatchErrorKind::Format, reason)
        );
    }
    world.gateway().reads(|_, _| reply(200, most));
    let counts = job.refresh().await.unwrap().request_counts.unwrap();
    assert_eq!(list(&counts).len(), 190_477);
}

// --- the gateway says no --------------------------------------------------------------------

#[tokio::test]
async fn an_answer_other_than_the_batch_ends_the_read_with_what_it_says() {
    use SealedBatchOutcome::{Deleted, Expired, KeyLost, Stopped};
    let cases = [
        (
            410,
            "batch_deleted",
            Deleted,
            "batch_deleted",
            "was deleted",
        ),
        (
            410,
            "batch_expired",
            Expired,
            "batch_expired",
            "28-day read window",
        ),
        (
            410,
            "sealing_key_lost",
            KeyLost,
            "sealing_key_lost",
            "contact support with the batch ID",
        ),
        (
            410,
            "not_found",
            Stopped,
            "not_found",
            "the read was answered 410 not_found",
        ),
        (
            403,
            "batch_deleted",
            Stopped,
            "batch_deleted",
            "the read was answered 403 batch_deleted",
        ),
        (
            401,
            "invalid_api_key",
            Stopped,
            "invalid_api_key",
            "401 invalid_api_key",
        ),
        (500, "", Stopped, "500", "answered 500"),
        (307, "", Stopped, "307", "answered 307"),
        (
            400,
            "a code of its own",
            Stopped,
            "unknown_code",
            "400 with a code that this library does not name",
        ),
    ];
    for (status, code, outcome, reason, part) in cases {
        let Given { world, job, .. } = accepted().await;
        for _ in 0..2 {
            world.gateway().reads(move |_, _| match code {
                "" => reply(status, ""),
                code => refuse(status, code),
            });
        }
        for result in [job.refresh().await.map(|_| ()), all(&job).await.map(|_| ())] {
            let error = no_read(result, outcome, reason, part);
            assert_eq!(error.status_code(), Some(status));
            assert!(!error.proof_of_acceptance());
            assert!(!error.to_string().contains("a code of its own"));
        }
        assert_eq!(world.gateway().asked.len(), 2);
        assert_eq!(job.state().await.unwrap(), SealedBatchState::Accepted);
    }
}

#[tokio::test]
async fn a_404_proves_nothing_unless_the_job_file_holds_the_epochs_receipt() {
    let absent = |world: &World| world.gateway().reads(|_, _| refuse(404, "not_found"));
    let not_found = SealedBatchOutcome::NotFound;
    let sealed = given(unsettled()).await;
    absent(&sealed.world);
    let part = "A 404 is not signed and proves nothing";
    let error = no_read(sealed.job.refresh().await, not_found, "not_found", part);
    assert!(!error.proof_of_acceptance());
    let accepted = accepted().await;
    absent(&accepted.world);
    let part = "holds proof, signed by the epoch";
    let error = no_read(accepted.job.refresh().await, not_found, "not_found", part);
    assert!(error.proof_of_acceptance());
    let without = given(unsettled()).await;
    without.batch.ends(true);
    without.job.refresh().await.unwrap();
    absent(&without.world);
    let part = "accepted batch without a saved receipt";
    let error = no_read(without.job.refresh().await, not_found, "not_found", part);
    assert!(!error.proof_of_acceptance());
}

#[tokio::test]
async fn a_read_is_made_again_while_another_instance_or_a_later_moment_may_answer() {
    for status in [0, 429, 502, 503, 504] {
        let Given { world, job, .. } = accepted().await;
        for _ in 0..2 {
            world.gateway().reads(move |_, _| match status {
                0 => lost(),
                status => refuse(status, "unit"),
            });
        }
        assert_eq!(
            job.refresh().await.unwrap().state,
            SealedBatchState::Accepted
        );
        let gateway = world.gateway();
        assert_eq!(gateway.asked.len(), 3, "{status}");
        assert_eq!(gateway.pauses_in_ms(), [1000, 2000], "{status}");
    }
}

#[tokio::test]
async fn a_read_goes_on_for_60_seconds_unless_a_time_is_given() {
    let Given { world, job, .. } = accepted().await;
    let unavailable = SealedBatchOutcome::Unavailable;
    let busy = |count: usize| {
        for _ in 0..count {
            world.gateway().reads(|_, _| after(5, refuse(503, "unit")));
        }
    };
    busy(20);
    let error = no_read(
        job.refresh().await,
        unavailable,
        "unavailable",
        "503 with a code",
    );
    assert_eq!(error.status_code(), Some(503));
    let expected = [5000, 5000, 5000, 8000, 16_000];
    assert_eq!(world.gateway().pauses_in_ms(), expected);
    world.gateway().asked.clear();
    let short = job.clone().with_read_timeout(Duration::ZERO);
    no_read(short.refresh().await, unavailable, "unavailable", "");
    no_read(all(&short).await, unavailable, "unavailable", "");
    assert_eq!(world.gateway().asked.len(), 2);
}

#[tokio::test]
async fn a_pause_that_ends_late_is_followed_by_no_read_after_the_deadline() {
    let Given { world, job, .. } = accepted().await;
    world.gateway().late = MINUTE;
    world.gateway().reads(|_, _| lost());
    let outcome = SealedBatchOutcome::Unavailable;
    let part = "no answer (exchange: ConnectionReset)";
    let error = no_read(job.refresh().await, outcome, "unavailable", part);
    assert_eq!(error.status_code(), None);
    assert_eq!(world.gateway().asked.len(), 1);
}

#[tokio::test]
async fn a_read_goes_with_the_key_of_the_client_that_opened_the_job() {
    let Given { world, .. } = accepted().await;
    let job = world
        .client_with(Some("unit-later"))
        .open(world.file())
        .await
        .unwrap();
    no_read(
        job.refresh().await,
        SealedBatchOutcome::NotFound,
        "not_found",
        "",
    );
    let asked = world.gateway().asked.clone();
    assert!(matches!(&asked[..], [Asked::Read { key, .. }] if key == "unit-later"));
}

// --- a call that is dropped --------------------------------------------------------------------

/// The call is dropped while it waits for an answer, and in the pause after one.
#[tokio::test]
async fn a_call_that_is_dropped_asks_nothing_more_and_leaves_the_job_as_it_was() {
    for in_a_pause in [false, true] {
        let Given { world, job, .. } = given(unsettled()).await;
        let before = world.folder.text("orders.sealed.json");
        let calls: [Waiting<'_, bool>; 3] = [
            Box::pin(job.refresh().map(|result| result.is_ok())),
            Box::pin(job.wait(MINUTE).map(|result| result.is_ok())),
            Box::pin(all(&job).map(|result| result.is_ok())),
        ];
        for call in calls {
            world.gateway().asked.clear();
            world.gateway().pauses.clear();
            world.gateway().silent = !in_a_pause;
            if in_a_pause {
                world.gateway().reads(|gateway, _| {
                    gateway.silent = true;
                    lost()
                });
            }
            let waits = || {
                let gateway = world.gateway();
                (gateway.asked.len(), gateway.pauses.len()) == (1, usize::from(in_a_pause))
            };
            dropped_once(call, waits).await;
            assert!(waits());
            assert_eq!(world.folder.text("orders.sealed.json"), before);
        }
        world.gateway().silent = false;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(world.gateway().asked.len(), 1);
        assert_eq!(
            job.refresh().await.unwrap().state,
            SealedBatchState::Accepted
        );
    }
}

// --- wait ---------------------------------------------------------------------------------------

#[tokio::test]
async fn wait_reads_until_the_job_has_ended_at_longer_and_longer_pauses() {
    let Given { world, job, batch } = accepted().await;
    for _ in 0..12 {
        world.gateway().reads_as(&batch.running());
    }
    batch.ends(true);
    let status = job.wait(Duration::from_secs(3600)).await.unwrap();
    assert_eq!(
        (status.ended, status.status.as_deref()),
        (true, Some("completed"))
    );
    let gateway = world.gateway();
    assert_eq!(gateway.asked.len(), 13);
    assert_eq!(gateway.pauses_in_ms()[..4], [2000, 3000, 4500, 6750]);
    assert_eq!(gateway.pauses.iter().max(), Some(&MINUTE));
}

#[tokio::test]
async fn wait_gives_up_when_no_further_read_fits_in_its_time() {
    let Given { world, job, .. } = accepted().await;
    let part = "its status was in_progress, as the gateway said it; not signed";
    let result = job.wait(Duration::from_secs(6)).await;
    no_read(result, SealedBatchOutcome::Timeout, "timeout", part);
    let gateway = world.gateway();
    assert_eq!(
        (gateway.asked.len(), gateway.pauses_in_ms()),
        (3, vec![2000, 3000])
    );
}

#[tokio::test]
async fn wait_pauses_for_as_long_as_the_gateway_says_and_no_longer_than_its_own_time() {
    let Given { world, job, batch } = accepted().await;
    let running = || after(7, ok(&batch.running()));
    let first = running();
    world.gateway().reads(|_, _| first);
    batch.ends(true);
    assert!(job.wait(MINUTE).await.unwrap().ended);
    assert_eq!(world.gateway().pauses_in_ms(), [7000]);
    assert_eq!(world.gateway().asked.len(), 2);
    let next = running();
    world.gateway().reads(|_, _| next);
    let result = job.wait(Duration::from_secs(6)).await;
    no_read(result, SealedBatchOutcome::Timeout, "timeout", "");
    // No pause, and no further read.
    assert_eq!(world.gateway().pauses_in_ms(), [7000]);
    assert_eq!(world.gateway().asked.len(), 3);
}

#[tokio::test]
async fn reading_the_job_file_again_before_a_read_takes_of_the_time_too() {
    let world = Arc::new(World::new());
    world.sealed(&world.file(), Sealing::default());
    let job = world.client().open(world.file()).await.unwrap();
    let slow = Arc::downgrade(&world);
    world.folder.meanwhile(move |step, _| {
        let Some(world) = slow.upgrade() else {
            return Ok(());
        };
        let mut gateway = world.gateway();
        if step == Step::Open && gateway.pauses.len() == 1 {
            gateway.now += MINUTE;
        }
        Ok(())
    });
    let result = job.wait(Duration::from_secs(6)).await;
    no_read(result, SealedBatchOutcome::Timeout, "timeout", "");
    assert_eq!(world.gateway().asked.len(), 1);
    assert_eq!(world.gateway().pauses_in_ms(), [2000]);
}

#[tokio::test]
async fn a_status_that_the_library_does_not_name_reaches_no_error() {
    let Given { world, job, batch } = accepted().await;
    let mut odd = batch.running();
    odd["status"] = "unit words".into();
    for _ in 0..3 {
        world.gateway().reads_as(&odd);
    }
    let (timeout, not_finished) = (SealedBatchOutcome::Timeout, SealedBatchOutcome::NotFinished);
    let result = job.wait(Duration::ZERO).await;
    no_read(result, timeout, "timeout", "its status was unknown,");
    no_read(
        all(&job).await,
        not_finished,
        "not_finished",
        "its status is unknown,",
    );
    let status = job.refresh().await.unwrap().status;
    assert_eq!(status.as_deref(), Some("unit words"));
}

// --- the results -----------------------------------------------------------------------------------

#[tokio::test]
async fn results_come_in_request_order_each_verified_and_opened() {
    let Given { world, job, batch } = accepted().await;
    let answers = [2, 0, 1].map(|index| batch.answer(index)).to_vec();
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    assert_eq!(results.len(), 3);
    for (index, (result, order)) in results.iter().zip(orders()).enumerate() {
        let expected = SealedBatchResult {
            index,
            custom_id: Some(text(&order["custom_id"]).to_owned()),
            response: json!({ "status_code": 200, "body": { "echo": order["body"] } }),
            error: Value::Null,
            run: String::new(),
            plaintext: batch.plaintext(index).into_bytes(),
        };
        assert_eq!(*result, expected);
        let shown = format!("{result:?}");
        assert!(
            !shown.contains("echo") && !shown.contains(text(&order["custom_id"])),
            "{shown}"
        );
    }
}

#[tokio::test]
async fn an_answer_that_is_no_result_object_is_given_as_it_opened() {
    let Given { world, job, batch } = accepted().await;
    let texts = ["[]", r#"{"custom_id":7}"#, r#"{"error":{"code":"unit"}}"#];
    let answers = texts.iter().enumerate().map(|(index, text)| {
        let plaintext = Some(*text);
        batch.answer_with(
            index,
            &Instead {
                plaintext,
                ..Instead::default()
            },
        )
    });
    let answers = answers.collect();
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    for (result, text) in results.iter().zip(texts) {
        assert_eq!((&result.custom_id, &result.response), (&None, &Value::Null));
        assert_eq!(result.plaintext, text.as_bytes());
    }
    let errors: Vec<_> = results.into_iter().map(|result| result.error).collect();
    assert_eq!(
        errors,
        [Value::Null, Value::Null, json!({ "code": "unit" })]
    );
}

/// What the library cannot read is in `plaintext` all the same.
#[tokio::test]
async fn an_answer_that_is_no_json_or_nests_too_deep_is_given_as_it_opened() {
    let Given { world, job, batch } = accepted().await;
    let nested = |depth: usize| {
        let (open, close) = ("[".repeat(depth), "]".repeat(depth));
        format!(r#"{{"custom_id":"deep","response":1,"error":{open}{close}}}"#)
    };
    // The object is one of the 127.
    let texts = ["no JSON".to_owned(), nested(127), nested(126)];
    let answers = texts.iter().enumerate().map(|(index, text)| {
        let plaintext = Some(text.as_str());
        batch.answer_with(
            index,
            &Instead {
                plaintext,
                ..Instead::default()
            },
        )
    });
    let answers = answers.collect();
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    for (result, text) in results.iter().zip(&texts) {
        assert_eq!(result.plaintext, text.as_bytes());
    }
    for result in &results[..2] {
        let read = (&result.custom_id, &result.response, &result.error);
        assert_eq!(read, (&None, &Value::Null, &Value::Null));
    }
    assert_eq!(results[2].custom_id.as_deref(), Some("deep"));
    assert!(results[2].response == 1 && results[2].error.is_array());
}

/// Small objects take far more memory than their text. So there is a limit, and an answer
/// over it is still given as it opened.
#[tokio::test]
async fn an_answer_of_very_many_objects_is_given_as_it_opened() {
    let Given { world, job, batch } = accepted().await;
    // An answer may cost 16,000,000: here 15,999,963 for the objects, 25 for what is around
    // them, and 1 for each number.
    let objects = "{},".repeat(761_903);
    let many = |numbers: usize| {
        let numbers = vec!["0"; numbers].join(",");
        format!(r#"{{"custom_id":"many","response":[{objects}{numbers}]}}"#)
    };
    let texts = [many(12), many(13), batch.plaintext(2)];
    let answers = texts.iter().enumerate().map(|(index, text)| {
        let plaintext = Some(text.as_str());
        batch.answer_with(
            index,
            &Instead {
                plaintext,
                ..Instead::default()
            },
        )
    });
    let answers = answers.collect();
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    for (result, text) in results.iter().zip(&texts) {
        assert!(result.plaintext == text.as_bytes(), "{}", result.index);
    }
    let read = |result: &SealedBatchResult| {
        let entries = result.response.as_array().map(Vec::len);
        (result.custom_id.clone(), entries)
    };
    assert_eq!(read(&results[0]), (Some("many".to_owned()), Some(761_915)));
    assert_eq!(read(&results[1]), (None, None));
    assert_eq!(results[1].response, Value::Null);
    assert!(results[2].custom_id.is_some());
}

/// As every other reader of numbers has them, to the last digit.
#[tokio::test]
async fn the_numbers_of_an_answer_and_of_the_counts_are_the_nearest() {
    let Given { world, job, batch } = accepted().await;
    let numbers = "[2.23456789123456789,9007199254740993,18446744073709551616,1e400]";
    let nearest = json!([
        2.234_567_891_234_567_7,
        9_007_199_254_740_993_u64,
        2_f64.powi(64),
        null
    ]);
    let running = batch.running().to_string();
    let counts = running.replace(r#""completed":0"#, &format!(r#""completed":{numbers}"#));
    assert_ne!(counts, running);
    world.gateway().reads(|_, _| reply(200, counts));
    let counts = job.refresh().await.unwrap().request_counts.unwrap();
    assert_eq!(counts["completed"], nearest);
    let said = format!(r#"{{"response":{numbers},"error":{numbers}}}"#);
    let instead = Instead {
        plaintext: Some(&said),
        ..Instead::default()
    };
    let answers = vec![
        batch.answer_with(0, &instead),
        batch.answer(1),
        batch.answer(2),
    ];
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    assert_eq!(
        (&results[0].response, &results[0].error),
        (&nearest, &nearest)
    );
}

#[tokio::test]
async fn a_large_answer_is_opened_like_a_small_one() {
    let Given { world, job, batch } = accepted().await;
    let long = json!({ "custom_id": "long", "response": "x".repeat(300_000) }).to_string();
    let plaintext = Some(long.as_str());
    let large = batch.answer_with(
        1,
        &Instead {
            plaintext,
            ..Instead::default()
        },
    );
    let answers = vec![batch.answer(0), large, batch.answer(2)];
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let results = all(&job).await.unwrap();
    assert_eq!(results[1].custom_id.as_deref(), Some("long"));
    assert_eq!(results[1].plaintext, long.as_bytes());
}

#[tokio::test]
async fn the_answers_of_a_pool_order_come_from_the_runs_that_its_summary_keeps() {
    let pool = PoolAsSent {
        max_price: "1".to_owned(),
        finish_within: "24h".to_owned(),
        on_deadline: None,
        min_privacy: None,
    };
    let sealing = Sealing {
        pool: Some(pool),
        ..Sealing::default()
    };
    let Given { world, job, batch } = given(sealing).await;
    batch.ends(true);
    let runs = all(&job)
        .await
        .unwrap()
        .into_iter()
        .map(|result| result.run);
    assert_eq!(runs.collect::<Vec<_>>(), [RUN; 3]);
    let run = Some("9-2");
    let another = |index| {
        batch.answer_with(
            index,
            &Instead {
                run,
                ..Instead::default()
            },
        )
    };
    let answers = (0..3).map(another).collect();
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    no_check(all(&job).await, 3, "answer_run");
}

#[tokio::test]
async fn nothing_is_given_of_a_set_that_does_not_pass_its_checks() {
    type Edit = fn(&Batch) -> Value;
    let cases: [(u8, &str, Edit); 3] = [
        (1, "summary_signature", |batch| {
            batch.finished_with(batch.summary_with(&signing_key(), |_| ()), batch.answers())
        }),
        (2, "answer_set", |batch| {
            batch.finished_with(batch.summary(), vec![batch.answer(0), batch.answer(1)])
        }),
        (3, "answer_signature", |batch| {
            let by = signing_key();
            let another = batch.answer_with(
                2,
                &Instead {
                    by: Some(&by),
                    ..Instead::default()
                },
            );
            batch.finished_with(
                batch.summary(),
                vec![batch.answer(0), batch.answer(1), another],
            )
        }),
    ];
    for (check, reason, edit) in cases {
        let Given { world, job, batch } = given(unsettled()).await;
        world.gateway().reads_as(&edit(&batch));
        let mut results = job.results();
        no_check(results.next().await.unwrap(), check, reason);
        assert!(results.next().await.is_none(), "{reason}");
        // What did verify in the read is still evidence that the batch exists.
        assert_eq!(
            job.state().await.unwrap(),
            SealedBatchState::Accepted,
            "{reason}"
        );
    }
}

#[tokio::test]
async fn an_answer_that_does_not_open_ends_the_results_at_that_answer() {
    let Given { world, job, batch } = accepted().await;
    let to = Some(PrivateHalf::from_seed(&random()).public());
    let another = batch.answer_with(
        1,
        &Instead {
            to,
            ..Instead::default()
        },
    );
    let answers = vec![batch.answer(0), another, batch.answer(2)];
    world
        .gateway()
        .reads_as(&batch.finished_with(batch.summary(), answers));
    let mut results = job.results();
    assert_eq!(results.next().await.unwrap().unwrap().index, 0);
    let error = no_check(results.next().await.unwrap(), 4, "answer_open");
    assert_eq!(error.index(), Some(1));
    assert!(results.next().await.is_none());
}

#[tokio::test]
async fn a_job_that_has_not_ended_has_no_results_yet() {
    let given = accepted().await;
    let outcome = SealedBatchOutcome::NotFinished;
    let results = all(&given.job).await;
    no_read(
        results,
        outcome,
        "not_finished",
        "its status is in_progress",
    );
}

#[tokio::test]
async fn a_saved_answer_is_verified_without_the_network() {
    let Given { world, job, batch } = accepted().await;
    let summary = job.verify(batch.finished().to_string()).await.unwrap();
    assert_eq!(
        (summary.status, summary.count),
        (SealedBatchEnd::Completed, 3)
    );
    let running = refused(job.verify(batch.running().to_string()).await);
    assert!(running.is_format(), "{running}");
    assert_eq!(refused(job.verify("no").await).reason(), "not_json");
    let answers = vec![batch.answer(0), batch.answer(1)];
    let part = batch.finished_with(batch.summary(), answers);
    no_check(job.verify(part.to_string()).await, 2, "answer_set");
    assert_eq!(world.gateway().asked, []);
}

// --- a result key that is kept elsewhere ---------------------------------------------------------------

fn key_store() -> KeyStore {
    KeyStore::new(PrivateHalf::from_seed(&random()))
}

#[tokio::test]
async fn a_result_key_kept_elsewhere_opens_the_answers_and_is_asked_for_when_it_is_not_given() {
    let key = Arc::new(key_store());
    let sealing = Sealing {
        result_key: Some(&key),
        ..Sealing::default()
    };
    let Given { world, job, batch } = given(sealing).await;
    batch.ends(true);
    let error = refused(all(&job).await);
    let found = (error.kind(), error.reason());
    assert_eq!(found, (SealedBatchErrorKind::JobFile, "result_key_missing"));
    assert!(
        error.to_string().contains("is kept elsewhere (unit)"),
        "{error}"
    );
    assert_eq!(error.path(), Some(world.file().as_path()));
    let open = world.client().open_with_result_key(world.file(), key).await;
    assert_eq!(all(&open.unwrap()).await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_result_key_of_a_suite_that_nobody_knows_opens_no_answer() {
    let mut key = key_store();
    let sealing = Sealing {
        result_key: Some(&key),
        ..Sealing::default()
    };
    let Given { world, batch, .. } = given(sealing).await;
    batch.ends(true);
    key.suite = "unit";
    let open = world
        .client()
        .open_with_result_key(world.file(), Arc::new(key))
        .await;
    let error = refused(all(&open.unwrap()).await);
    let found = (error.kind(), error.reason());
    assert_eq!(found, (SealedBatchErrorKind::Format, "unknown_suite"));
}

/// The job file is read again once it says that the job is accepted, and the key that it
/// has then is the one that opens the answers.
#[tokio::test]
async fn the_answers_are_opened_with_the_key_that_the_job_file_has_in_the_end() {
    for (has_body, removed) in [(true, false), (false, false), (false, true)] {
        let Given { world, job, batch } = given(unsettled()).await;
        batch.ends(true);
        if !has_body {
            fs::remove_file(world.body()).unwrap();
        }
        let file = world.file();
        let changed = world.folder.before(Step::SyncFolder, 1, move |_| {
            let stored = fs::read(&file).unwrap();
            let mut stored: Value = serde_json::from_slice(&stored).unwrap();
            assert_eq!(stored["state"], "accepted");
            if removed {
                return fs::remove_file(&file).unwrap();
            }
            let key = stored["result_key"].as_object_mut().unwrap();
            key.remove("private_seed").unwrap();
            key.insert("external".to_owned(), "unit".into());
            fs::write(&file, stored.to_string()).unwrap();
        });
        let error = refused(all(&job).await);
        assert!(changed.load(Ordering::SeqCst) >= 1);
        let expected = if removed {
            "job_file_missing"
        } else {
            "result_key_missing"
        };
        assert_eq!(error.reason(), expected, "{has_body}");
        assert!(!world.body().exists());
    }
}

#[tokio::test]
async fn an_error_of_the_key_that_is_kept_elsewhere_ends_the_results_as_its_source() {
    let key = key_store();
    let sealing = Sealing {
        result_key: Some(&key),
        ..Sealing::default()
    };
    let Given { world, batch, .. } = given(sealing).await;
    batch.ends(true);
    let key = Arc::new(key.offline());
    let job = world
        .client()
        .open_with_result_key(world.file(), key)
        .await
        .unwrap();
    let error = refused(all(&job).await);
    assert_eq!(error.kind(), SealedBatchErrorKind::ResultKey);
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.to_string(), "the key store is offline");
}

/// It says nothing about this batch, and is not taken for a check that failed.
#[tokio::test]
async fn an_error_of_this_library_that_the_outside_key_gives_is_handed_on_unchanged() {
    let private = random();
    let outside = || KeyStore::new(PrivateHalf::from_seed(&private));
    for key in GivesError::of_this_library(outside) {
        let known = outside();
        let sealing = Sealing {
            result_key: Some(&known),
            ..Sealing::default()
        };
        let Given { world, batch, .. } = given(sealing).await;
        batch.ends(true);
        let client = world.client();
        let job = client.open_with_result_key(world.file(), Arc::new(key));
        GivesError::ended(&refused(all(&job.await.unwrap()).await));
    }
}

/// A key that is kept elsewhere and does not answer the call of this number.
struct OutOfReach {
    key: KeyStore,
    call: usize,
    /// One more for each call.
    calls: AtomicUsize,
    /// The call that waits holds it too.
    waits: Arc<()>,
}

impl ExternalResultKey for OutOfReach {
    fn suite(&self) -> &str {
        self.key.suite()
    }
    fn public_key(&self) -> &[u8] {
        self.key.public_key()
    }
    fn name(&self) -> &str {
        self.key.name()
    }
    fn decapsulate<'a>(&'a self, enc: &'a [u8]) -> DecapsulateFuture<'a> {
        if self.calls.fetch_add(1, Ordering::SeqCst) != self.call {
            return self.key.decapsulate(enc);
        }
        let waits = Arc::clone(&self.waits);
        Box::pin(async move {
            std::future::pending::<()>().await;
            drop(waits);
            Err("no answer".into())
        })
    }
}

#[tokio::test]
async fn results_that_are_dropped_open_no_further_answer_and_can_be_read_again() {
    let key = Arc::new(OutOfReach {
        key: key_store(),
        call: 2,
        calls: AtomicUsize::new(0),
        waits: Arc::new(()),
    });
    let sealing = Sealing {
        result_key: Some(&key.key),
        ..Sealing::default()
    };
    let Given { world, batch, .. } = given(sealing).await;
    batch.ends(true);
    let before = world.folder.text("orders.sealed.json");
    let client = world.client();
    let open = client.open_with_result_key(world.file(), key.clone());
    let job = open.await.unwrap();
    let first = || async {
        let mut results = job.results();
        let first = tokio::time::timeout(MINUTE, results.try_next()).await;
        let first = first.expect("it comes before another is opened");
        assert_eq!(first.unwrap().unwrap().index, 0);
        results
    };
    // Between two answers. None is opened before it is asked for.
    drop(first().await);
    assert_eq!(key.calls.load(Ordering::SeqCst), 1);
    // While the key is asked for the second one.
    let mut results = first().await;
    assert!(results.try_next().now_or_never().is_none());
    assert_eq!(Arc::strong_count(&key.waits), 2);
    drop(results);
    assert_eq!(Arc::strong_count(&key.waits), 1);
    assert_eq!(key.calls.load(Ordering::SeqCst), 3);
    assert_eq!(all(&job).await.unwrap().len(), 3);
    assert_eq!(world.gateway().asked.len(), 3);
    assert_eq!(world.folder.text("orders.sealed.json"), before);
}

#[tokio::test]
async fn an_xwing_job_whose_key_is_kept_elsewhere_is_followed_and_verified_here() {
    let world = World::new();
    let file = vectors("answers.json");
    let mut cases = list(&file["cases"]).iter();
    let case = cases.find(|case| case["name"] == "managed-xwing").unwrap();
    let read = text(&case["read_response_json"]).to_owned();
    fs::write(world.file(), text_of("xwing_external")).unwrap();
    for _ in 0..3 {
        let read = read.clone();
        world.gateway().reads(|_, _| reply(200, read));
    }
    let job = world.client().open(world.file()).await.unwrap();
    assert_eq!(
        (job.result_suite(), job.state().await.unwrap()),
        (XWING, SealedBatchState::Accepted)
    );
    let status = job.refresh().await.unwrap();
    assert!(status.ended);
    assert_eq!(status.summary, Some(job.verify(read).await.unwrap()));
    assert_eq!(refused(all(&job).await).reason(), "result_key_missing");
    let key = Arc::new(KeyStore::of_xwing());
    let held = world
        .client()
        .open_with_result_key(world.file(), key)
        .await
        .unwrap();
    let unavailable = (SealedBatchErrorKind::SuiteUnavailable, "xwing_unavailable");
    let error = refused(all(&held).await);
    assert_eq!((error.kind(), error.reason()), unavailable);
    assert_eq!(world.gateway().asked.len(), 3);
    // With the seed in the file, its key pair cannot be checked, so the same job
    // does not open at all.
    fs::write(world.file(), text_of("xwing_accepted")).unwrap();
    let error = refused(world.client().open(world.file()).await);
    assert_eq!((error.kind(), error.reason()), unavailable);
}

// --- a job that another client made ------------------------------------------------------------------

/// The vectors' job files and answers were made by the gateway's own tool.
#[tokio::test]
async fn a_job_that_another_client_made_is_followed_and_its_answers_open() {
    let file = vectors("answers.json");
    let mut cases = list(&file["cases"]).iter();
    let case = cases.find(|case| case["name"] == "managed-x25519").unwrap();
    for (variant, state) in [
        ("x25519_sealed", SealedBatchState::Sealed),
        ("x25519_accepted", SealedBatchState::Accepted),
        ("x25519_refused", SealedBatchState::Refused),
        ("x25519_external", SealedBatchState::Accepted),
        ("in_another_spelling", SealedBatchState::Accepted),
    ] {
        let world = World::new();
        fs::write(world.file(), text_of(variant)).unwrap();
        for _ in 0..2 {
            let read = text(&case["read_response_json"]).to_owned();
            world.gateway().reads(|_, _| reply(200, read));
        }
        let private = private_of(variant);
        let job = match private {
            None => world.client().open(world.file()).await.unwrap(),
            Some(private) => {
                let key = Arc::new(KeyStore::new(private));
                world
                    .client()
                    .open_with_result_key(world.file(), key)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            (job.id(), job.job_file()),
            (text(&case["batch_id"]), &*world.file())
        );
        assert_eq!(job.state().await.unwrap(), state, "{variant}");
        assert_eq!(
            job.refresh().await.unwrap().state,
            SealedBatchState::Accepted
        );
        assert_eq!(names(&world), ["orders.sealed.json"], "{variant}");
        let results = all(&job).await.unwrap();
        let expected = list(&case["answers"])
            .iter()
            .map(|answer| text(&answer["plaintext"]));
        let found = results
            .iter()
            .map(|result| std::str::from_utf8(&result.plaintext).unwrap());
        assert_eq!(found.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    }
}

/// The private half of a result key that the job file only names.
fn private_of(variant: &str) -> Option<PrivateHalf> {
    let file = vectors("job-file.json");
    let mut cases = list(&file["cases"]).iter();
    let case = cases.find(|case| case["variant"] == variant).unwrap();
    let private = case.get("result_key")?.get("private_hex")?;
    Some(PrivateHalf::from_bytes(unhex32(private)))
}

// --- a batch that replaces another ------------------------------------------------------------------------

const SECOND: &str = "second.sealed.json";

/// Two jobs of the same requests: the second one replaces the first, whose
/// create's outcome is not known.
struct Replacing {
    world: World,
    first: Arc<Batch>,
    batch: Arc<Batch>,
    job: SealedBatchJob,
}

fn replaced_by(first: &Batch, job_file: &Path) -> Replaces {
    Replaces {
        view: first.view.clone(),
        job_file: job_file.to_str().unwrap().to_owned(),
    }
}

async fn replacing(renewed: bool) -> Replacing {
    let world = World::new();
    let first = world.sealed(&world.file(), unsettled());
    if renewed {
        let another = Arc::new(super::holder::Holder::new());
        world.gateway().epochs.push(another);
    }
    let replaces = Some(replaced_by(&first, &world.file()));
    let sealing = Sealing {
        replaces,
        ..Sealing::default()
    };
    let batch = world.sealed(&world.folder.file(SECOND), sealing);
    let job = world
        .client()
        .open(world.folder.file(SECOND))
        .await
        .unwrap();
    Replacing {
        world,
        first,
        batch,
        job,
    }
}

impl Replacing {
    /// The next look finds the job running, and nothing of the other batch.
    fn finds_nothing_more(&self) {
        let running = ok(&self.batch.running());
        self.world.gateway().reads(|_, _| running);
        self.world.gateway().reads(|_, _| refuse(404, "not_found"));
    }

    fn report(&self, evidence: Option<ReplacedEvidence>, job_file_found: bool) -> ReplacedBatch {
        ReplacedBatch {
            batch_id: self.first.id().to_owned(),
            job_file: self.world.file(),
            accepted: evidence.is_some(),
            job_file_found,
            evidence,
        }
    }

    async fn look(&self) -> ReplacedBatch {
        self.job.refresh().await.unwrap().replaced.unwrap()
    }
}

#[tokio::test]
async fn each_read_looks_for_the_replaced_batch_too_and_what_was_verified_stays() {
    let made = replacing(false).await;
    made.finds_nothing_more();
    assert_eq!(made.look().await, made.report(None, true));
    let receipt = Some(ReplacedEvidence::Receipt);
    assert_eq!(made.look().await, made.report(receipt, true));
    // Once verified it stays known, and only the file is looked for again.
    fs::remove_file(made.world.file()).unwrap();
    made.finds_nothing_more();
    assert_eq!(made.look().await, made.report(receipt, false));
    let asked = made.world.gateway().asked.clone();
    let ids = asked.iter().map(|asked| match asked {
        Asked::Read { batch_id, .. } => batch_id.as_str(),
        _ => panic!("not a read"),
    });
    let (first, second) = (made.first.id(), made.batch.id());
    assert_eq!(
        ids.collect::<Vec<_>>(),
        [second, first, second, first, second, first]
    );
}

#[tokio::test]
async fn a_summary_and_a_single_answer_are_evidence_of_the_replaced_batch_too() {
    for (evidence, answers) in [
        (ReplacedEvidence::Summary, Vec::new()),
        (ReplacedEvidence::Answer, vec![1]),
    ] {
        let made = replacing(false).await;
        let running = ok(&made.batch.running());
        made.world.gateway().reads(|_, _| running);
        let answers = answers
            .into_iter()
            .map(|index| made.first.answer(index))
            .collect();
        let summary = match evidence {
            ReplacedEvidence::Summary => made.first.summary(),
            _ => made.first.summary_with(&signing_key(), |_| ()),
        };
        made.world
            .gateway()
            .reads_as(&made.first.finished_with(summary, answers));
        assert_eq!(made.look().await, made.report(Some(evidence), true));
    }
}

#[tokio::test]
async fn the_replaced_batch_is_checked_with_its_own_epochs_key() {
    let made = replacing(true).await;
    assert_ne!(made.first.view.epoch, made.batch.view.epoch);
    let other = signing_key();
    for (by, accepted) in [
        (&other, false),
        (&made.batch.by, false),
        (&made.first.by, true),
    ] {
        let running = ok(&made.batch.running());
        made.world.gateway().reads(|_, _| running);
        let seal = json!({ "seal": made.first.seal_by(by) });
        made.world.gateway().reads_as(&made.first.object(seal));
        assert_eq!(made.look().await.accepted, accepted);
    }
}

#[tokio::test]
async fn an_error_of_the_jobs_own_read_tells_what_was_found_of_the_batch_that_it_replaces() {
    let made = replacing(false).await;
    let absent = || made.world.gateway().reads(|_, _| refuse(404, "not_found"));
    let not_found = SealedBatchOutcome::NotFound;
    absent();
    absent();
    let part = "Nothing that its epoch signed was found for the batch this job replaces";
    let error = no_read(made.job.refresh().await, not_found, "not_found", part);
    assert_eq!(error.replaced(), Some(&made.report(None, true)));
    absent();
    let part = format!(
        "was accepted after all, by something its epoch signed; its job file is {}. This job's own \
         state is still accepted.",
        made.world.file().display()
    );
    let error = no_read(made.job.refresh().await, not_found, "not_found", &part);
    let receipt = Some(ReplacedEvidence::Receipt);
    assert_eq!(error.replaced(), Some(&made.report(receipt, true)));
    fs::remove_file(made.world.file()).unwrap();
    absent();
    let part = format!(
        "; its job file ({}) cannot be found: to open that batch's answers, put the original job \
         file back, and supply its result key if that was kept elsewhere. This job's own state",
        made.world.file().display()
    );
    no_read(made.job.refresh().await, not_found, "not_found", &part);
    // So does an answer that cannot be read, and the end of the time to wait.
    made.world.gateway().reads(|_, _| reply(200, "no"));
    let error = refused(made.job.refresh().await);
    assert_eq!(
        (error.reason(), error.replaced().is_some()),
        ("not_json", true)
    );
    let outcome = SealedBatchOutcome::Timeout;
    let part = "was accepted after all";
    no_read(
        made.job.wait(Duration::ZERO).await,
        outcome,
        "timeout",
        part,
    );
}

/// The job file of the second batch, with this in it.
fn renamed(made: &Replacing, edit: impl FnOnce(&mut Value)) {
    let mut stored = made.world.stored(SECOND);
    edit(&mut stored["replaces"]);
    fs::write(made.world.folder.file(SECOND), stored.to_string()).unwrap();
}

async fn file_is_found(made: &Replacing) -> bool {
    let file = made.world.folder.file(SECOND);
    let job = made.world.client().open(file).await.unwrap();
    job.refresh()
        .await
        .unwrap()
        .replaced
        .unwrap()
        .job_file_found
}

#[tokio::test]
async fn the_replaced_batchs_job_file_is_looked_for_beside_the_job_file_too() {
    let made = replacing(false).await;
    assert!(file_is_found(&made).await);
    renamed(&made, |replaces| {
        replaces["job_file"] = "orders.sealed.json".into();
    });
    assert!(file_is_found(&made).await);
    // What has the name must be that very batch's file, and name its epoch.
    let whole = made.world.folder.text(SECOND);
    for (name, value) in [
        ("id", "0".repeat(32)),
        ("result_signing_key", to_b64([9; 32])),
    ] {
        renamed(&made, |replaces| replaces["epoch"][name] = value.into());
        assert!(!file_is_found(&made).await, "{name}");
        fs::write(made.world.folder.file(SECOND), &whole).unwrap();
    }
    fs::write(made.world.file(), &whole).unwrap();
    assert!(!file_is_found(&made).await, "another batch's file");
}

/// A name beside the job file goes through a link and `..` as the system goes.
#[cfg(unix)]
#[tokio::test]
async fn the_replaced_batchs_job_file_is_found_as_the_system_resolves_its_name() {
    let made = replacing(false).await;
    let folder = &made.world.folder;
    fs::create_dir_all(folder.file("elsewhere/child")).unwrap();
    std::os::unix::fs::symlink("elsewhere/child", folder.file("current")).unwrap();
    fs::rename(
        made.world.file(),
        folder.file("elsewhere/orders.sealed.json"),
    )
    .unwrap();
    renamed(&made, |replaces| {
        replaces["job_file"] = "current/../orders.sealed.json".into();
    });
    assert!(file_is_found(&made).await);
}

// --- a job keeps to its own batch ---------------------------------------------------------------------

#[tokio::test]
async fn a_job_never_follows_a_file_that_now_holds_another_batch() {
    let Given { world, job, batch } = accepted().await;
    world.sealed(&world.folder.file(SECOND), Sealing::default());
    fs::copy(world.folder.file(SECOND), world.file()).unwrap();
    let saved = batch.finished().to_string();
    let errors = [
        refused(job.state().await),
        refused(job.refresh().await),
        refused(job.wait(MINUTE).await),
        refused(all(&job).await),
        refused(job.verify(saved).await),
    ];
    for error in errors {
        assert_eq!(error.kind(), SealedBatchErrorKind::JobFile);
        assert_eq!(error.reason(), "job_file_changed");
    }
    assert_eq!(world.gateway().asked, []);
}

#[tokio::test]
async fn opening_a_job_file_needs_no_network_and_no_key() {
    let Given { world, batch, .. } = accepted().await;
    let job = world.client_with(None).open(world.file()).await.unwrap();
    assert_eq!((job.id(), job.job_file()), (batch.id(), &*world.file()));
    assert_eq!(job.state().await.unwrap(), SealedBatchState::Accepted);
    assert_eq!(world.gateway().asked, []);
    let missing = refused(world.client().open(world.folder.file("none")).await);
    assert_eq!(missing.reason(), "job_file_missing");
    assert_eq!(missing.path(), Some(&*world.folder.file("none")));
}

#[tokio::test]
async fn neither_a_handle_nor_a_job_shows_the_key_or_the_seed() {
    let Given { world, job, .. } = accepted().await;
    let seed = world.stored("orders.sealed.json")["result_key"]["private_seed"].clone();
    let shown = format!("{:?} {job:?}", world.client());
    assert!(
        !shown.contains(CALLER) && !shown.contains(text(&seed)),
        "{shown}"
    );
    let bytes = b64(&seed);
    assert!(!shown.contains(&format!("{bytes:?}")), "{shown}");
}

/// Two calls at once: one reads an older answer without a signature, the other one
/// a receipt. What either learns stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_at_the_same_time_lose_nothing_of_what_each_learned() {
    for _ in 0..20 {
        let Given { world, job, batch } = given(unsettled()).await;
        let nothing = batch.object(json!({}));
        for _ in 0..4 {
            world.gateway().reads_as(&nothing);
            world
                .gateway()
                .reads_as(&batch.finished_with(batch.summary(), Vec::new()));
        }
        let calls = (0..12).map(|_| {
            let job = job.clone();
            tokio::spawn(async move { job.refresh().await.map(|_| ()) })
        });
        for call in calls.collect::<Vec<_>>() {
            call.await.unwrap().unwrap();
        }
        let stored = world.stored("orders.sealed.json");
        assert_eq!(stored["state"], "accepted");
        assert_eq!(stored["receipt"], batch.receipt());
        assert_eq!(names(&world), ["orders.sealed.json"]);
    }
}

fn is_send_and_sync<T: Send + Sync>(_: &T) {}
fn is_send<T: Send>(value: T) -> T {
    value
}

#[tokio::test]
async fn a_job_and_its_calls_can_go_to_other_threads() {
    let Given { world, job, batch } = accepted().await;
    batch.ends(true);
    is_send_and_sync(&job);
    is_send_and_sync(&world.client());
    is_send(job.refresh()).await.unwrap();
    is_send(job.wait(MINUTE)).await.unwrap();
    assert!(is_send(job.results()).next().await.is_some());
}

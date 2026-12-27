//! A sealed batch that was created: its state, its signed summary, its answers, and
//! the batch that it replaces.

use super::call::{aside, code_of, deadline, describe, Answer, Outside, Pauses, Request};
use super::error::{
    ReplacedBatch, ReplacedEvidence, Sealed, SealedBatchError, SealedBatchErrorKind,
    SealedBatchOutcome,
};
use super::files::{whole_path, JobPlace};
use super::frame::{is_pool_batch, to_base64, Suite};
use super::hpke::Private;
use super::job::{read_job_file, HeldKey, JobFile, Replaces, SealedBatchState, Stage};
use super::json::{parse_opened, Json};
use super::objects::{
    finished_read, read_answer, returned_answer, summary_from_read, OneSpelling as _,
    ReturnedAnswer, MAX_CREATE_REPLY,
};
use super::recipient::{ExternalResultKey, Opener};
use super::reply::verify_batch_object;
use super::results::{
    answer_shared, check_answers, check_single_answer, check_summary, open_answer, BatchView,
    SealedBatchSummary,
};
use super::stored::accept;
use futures_core::Stream;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// What a read of a sealed job found.
///
/// Its `Debug` form shows a `status` that is no known word as `unknown`, and of
/// `request_counts` only whether there are any.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct SealedBatchStatus {
    /// The batch's id.
    pub id: String,
    /// What the job file says of the job.
    pub state: SealedBatchState,
    /// The signed summary's status once the job has ended. Before that it is the
    /// gateway's word, which nothing signs.
    pub status: Option<String>,
    /// The job has ended, and its signed summary verified.
    pub ended: bool,
    /// The gateway's word as it gave it: not signed, and unchecked.
    pub request_counts: Option<Value>,
    /// The signed summary of a job that has ended.
    pub summary: Option<SealedBatchSummary>,
    /// This read of a running job carried a receipt that verified. It is false for
    /// a job that has ended, of which the signed summary alone is checked.
    pub receipt_verified: bool,
    /// For a job made with
    /// [`NewSealedBatch::replaces`](crate::NewSealedBatch::replaces), what was found
    /// of the batch that it replaces.
    pub replaced: Option<ReplacedBatch>,
    /// The server's hint for the next read.
    pub retry_after: Option<Duration>,
}

// What the gateway says unsigned can hold anything, what this client sent it included.
impl fmt::Debug for SealedBatchStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status.as_deref();
        formatter
            .debug_struct("SealedBatchStatus")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("status", &status.map(|status| named_status(Some(status))))
            .field("ended", &self.ended)
            .field("has_request_counts", &self.request_counts.is_some())
            .field("summary", &self.summary)
            .field("receipt_verified", &self.receipt_verified)
            .field("replaced", &self.replaced)
            .field("retry_after", &self.retry_after)
            .finish()
    }
}

/// One answer of a sealed batch, verified and opened.
///
/// Its `Debug` form leaves out what the answer says.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct SealedBatchResult {
    /// The request's position, from 0.
    pub index: usize,
    /// Your own name for the request, or none when `plaintext` cannot be read (see there).
    pub custom_id: Option<String>,
    /// The response. It is null when the request has none, or when `plaintext` cannot be
    /// read.
    pub response: Value,
    /// The request's error. It is null when the request has none, or when `plaintext`
    /// cannot be read.
    pub error: Value,
    /// Names the run of a Pool order that gave the answer. Otherwise it is empty.
    pub run: String,
    /// The answer as it opened, always whole. `custom_id`, `response` and `error` are read
    /// from it. The library cannot read it when it is no JSON, when more than 127 of its
    /// arrays and objects are in one another, or when it has more than 16,000,000 values,
    /// where an object counts as 21 and each member's name as 1.
    pub plaintext: Vec<u8>,
}

impl fmt::Debug for SealedBatchResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedBatchResult")
            .field("index", &self.index)
            .field("run", &self.run)
            .field("plaintext_bytes", &self.plaintext.len())
            .finish_non_exhaustive()
    }
}

// --- what the epoch signed ----------------------------------------------------------------

/// Something that the epoch signed for a batch, verified. A receipt is in base64,
/// as the job file holds it.
pub(super) struct Evidence {
    pub(super) kind: ReplacedEvidence,
    pub(super) receipt: Option<String>,
}

/// A receipt, a final summary or one answer in a read, each checked on its own with
/// the key that the client holds. No key and no statement is taken from the answer.
fn signed_evidence(document: &Json<'_>, view: &BatchView) -> Option<Evidence> {
    let found = |kind, receipt| Some(Evidence { kind, receipt });
    if document.member("sealed").and_then(Json::flag) != Some(true) {
        return None;
    }
    if let Ok(receipt) = verify_batch_object(view, document) {
        return found(ReplacedEvidence::Receipt, Some(to_base64(&receipt)));
    }
    let summary = summary_from_read(document).and_then(|summary| check_summary(&summary, view));
    if summary.is_ok() {
        return found(ReplacedEvidence::Summary, None);
    }
    let answers = document.member("results").and_then(Json::list);
    let verifies = |answer: &Json<'_>| {
        returned_answer(answer, ReturnedAnswer::LIMIT)
            .and_then(|answer| check_single_answer(&answer, view))
            .is_ok()
    };
    if answers.unwrap_or_default().iter().any(verifies) {
        return found(ReplacedEvidence::Answer, None);
    }
    None
}

/// One read of a batch, only for what the epoch signed in it.
pub(super) async fn evidence_of(outside: &dyn Outside, view: &BatchView) -> Option<Evidence> {
    let answer = outside.ask(&Request::read(view)).await.ok()?;
    if answer.status != 200 {
        return None;
    }
    let view = view.clone();
    let found = aside(move || {
        let document = read_answer(&answer.body, None, "read answer")?;
        Ok(signed_evidence(&document, &view))
    });
    found.await.ok().flatten()
}

// --- the gateway says no -------------------------------------------------------------------

pub(super) const KEY_LOST: &str =
    "The gateway reports that the sealing key was lost before the batch finished. Keep the job file \
     and any saved body private. As the owner, contact support with the batch ID to request a refund \
     of all charges for this job. If you still need results after confirming the loss, submit a new \
     batch with a new job file. The library will not resubmit automatically.";

/// What `410 batch_expired` says of a batch: a Pool order can be read for a shorter
/// time than the others.
pub(super) fn read_window_closed(batch_id: &str) -> String {
    let days = if is_pool_batch(batch_id) { 25 } else { 28 };
    format!(
        "The {days}-day read window from ended_at has closed. The gateway no longer serves the \
         results. Keep the job file and any results you saved."
    )
}

/// The error of a read that was answered, but not with the batch.
fn gone(answer: Answer, view: &BatchView, stage: &Stage) -> SealedBatchError {
    let code = code_of(&answer, MAX_CREATE_REPLY);
    let status = answer.status;
    let (outcome, reason, message) = match (status, code) {
        (410, Some("batch_deleted")) => (
            SealedBatchOutcome::Deleted,
            code,
            "the batch was deleted; its answers are gone".to_owned(),
        ),
        (410, Some("batch_expired")) => (
            SealedBatchOutcome::Expired,
            code,
            read_window_closed(&view.batch_id),
        ),
        (410, Some("sealing_key_lost")) => {
            (SealedBatchOutcome::KeyLost, code, KEY_LOST.to_owned())
        }
        (404, _) => (
            SealedBatchOutcome::NotFound,
            Some("not_found"),
            format!(
                "the gateway says it has no such batch. {}",
                match stage {
                    Stage::Accepted { receipt: Some(_) } =>
                        "The job file holds proof, signed by the epoch, that the batch was accepted: \
                         storage may have removed it since",
                    Stage::Accepted { receipt: None } =>
                        "The file records an accepted batch without a saved receipt",
                    Stage::Sealed { .. } | Stage::Refused { .. } =>
                        "A 404 is not signed and proves nothing: whether the batch exists is still \
                         not known",
                }
            ),
        ),
        _ => (
            SealedBatchOutcome::Stopped,
            code,
            format!("the read was answered {}", describe(&Ok(answer))),
        ),
    };
    let reason = reason.map_or_else(|| Cow::Owned(status.to_string()), Cow::Borrowed);
    let proven = status == 404 && matches!(stage, Stage::Accepted { receipt: Some(_) });
    SealedBatchError::read(outcome, reason, message, Some(status)).with_proof(proven)
}

/// The statuses of a job. What the gateway says is signed by nobody, so any other
/// word goes into no error and into no `Debug` form.
fn named_status(status: Option<&str>) -> &'static str {
    const NAMED: [&str; 8] = [
        "validating",
        "in_progress",
        "finalizing",
        "completed",
        "failed",
        "expired",
        "cancelling",
        "cancelled",
    ];
    let found = NAMED.iter().find(|named| Some(**named) == status);
    found.copied().unwrap_or("unknown")
}

// --- a job ------------------------------------------------------------------------------------

/// What one read said, once whatever is signed in it has been checked and saved.
struct Found {
    status: Option<String>,
    request_counts: Option<Value>,
    summary: Option<SealedBatchSummary>,
    receipt_verified: bool,
}

/// A job file that was opened. It has to go on holding the same batch.
pub(super) struct Job {
    outside: Arc<dyn Outside>,
    pub(super) place: JobPlace,
    pub(super) id: String,
    pub(super) suite: Suite,
    pub(super) result_suite: Suite,
    result_key: Option<Arc<dyn ExternalResultKey>>,
    /// The batch that this one replaces, as the file named it at first.
    replaces: Option<Replaces>,
    /// The first report that the replaced batch was accepted. It stays.
    verified: Mutex<Option<ReplacedBatch>>,
}

impl Job {
    /// Reads a job file, which with `expected` must still hold that batch. No
    /// network.
    pub(super) async fn open(
        outside: Arc<dyn Outside>,
        place: JobPlace,
        expected: Option<String>,
        result_key: Option<Arc<dyn ExternalResultKey>>,
    ) -> Sealed<Self> {
        aside(move || {
            let job = read_job_file(&place, expected.as_deref())?;
            Ok(Self {
                outside,
                place,
                suite: job.view.header.suite,
                result_suite: job.view.header.result_suite,
                id: job.view.batch_id,
                result_key,
                replaces: job.replaces,
                verified: Mutex::default(),
            })
        })
        .await
    }

    /// An error of the client's own settings, before anything is asked.
    pub(super) fn usable(&self) -> crate::Result<()> {
        self.outside.usable()
    }

    /// The job as its file holds it now.
    async fn read_file(&self) -> Sealed<JobFile> {
        let (place, id) = (self.place.clone(), self.id.clone());
        aside(move || read_job_file(&place, Some(&id))).await
    }

    pub(super) async fn state(&self) -> Sealed<SealedBatchState> {
        Ok(self.read_file().await?.stage.state())
    }

    pub(super) async fn refresh(&self, timeout: Duration) -> Sealed<SealedBatchStatus> {
        let deadline = deadline(&*self.outside, timeout);
        let job = self.read_file().await?;
        self.refreshed(job, deadline).await
    }

    /// One read of the batch, made again while its answer says that another
    /// instance or a later moment answers better, and while the next read would
    /// start in time. Anything but a 200 ends it with an error.
    async fn read(&self, job: &JobFile, deadline: Duration) -> Sealed<Answer> {
        let request = Request::read(&job.view);
        let mut pauses = Pauses::of_attempts();
        loop {
            let reply = self.outside.ask(&request).await;
            let hint = match reply {
                Ok(answer) if answer.status == 200 => return Ok(answer),
                Ok(answer) if !matches!(answer.status, 429 | 502..=504) => {
                    return Err(gone(answer, &job.view, &job.stage));
                }
                Ok(ref answer) => answer.retry_after,
                Err(_) => None,
            };
            if !pauses.before_another(&*self.outside, deadline, hint).await {
                let message = format!(
                    "the read gave no usable answer, and no further one fits in the time allowed: {}",
                    describe(&reply)
                );
                return Err(SealedBatchError::read(
                    SealedBatchOutcome::Unavailable,
                    "unavailable",
                    message,
                    reply.ok().map(|answer| answer.status),
                ));
            }
        }
    }

    async fn refreshed(&self, job: JobFile, deadline: Duration) -> Sealed<SealedBatchStatus> {
        let held = job.stage.state();
        let (state, found, retry_after) = match self.read(&job, deadline).await {
            Err(error) => (held, Err(error), None),
            Ok(answer) => {
                let place = self.place.clone();
                let retry_after = answer.retry_after;
                let settled = aside(move || Ok(settle(&place, job, &answer.body)));
                let (state, found) = settled.await?;
                (state, found, retry_after)
            }
        };
        let found = match (found, &self.replaces) {
            // The job has no usable answer of its own. What is known of the batch
            // that it replaces is reported all the same.
            (Err(error), Some(replaces))
                if error.is_format() || error.kind() == SealedBatchErrorKind::Read =>
            {
                let report = self.look_at_replaced(replaces).await;
                return Err(error.with_replaced(report, state.as_str()));
            }
            (found, _) => found?,
        };
        let replaced = match &self.replaces {
            Some(replaces) => Some(self.look_at_replaced(replaces).await),
            None => None,
        };
        Ok(SealedBatchStatus {
            id: self.id.clone(),
            state,
            status: found.status,
            ended: found.summary.is_some(),
            request_counts: found.request_counts,
            summary: found.summary,
            receipt_verified: found.receipt_verified,
            replaced,
            retry_after,
        })
    }

    /// The batch that this job replaces, read by its id with its own header and
    /// `enc` and checked with its own epoch's key. Its files stay as they are.
    async fn look_at_replaced(&self, replaces: &Replaces) -> ReplacedBatch {
        let found = evidence_of(&*self.outside, &replaces.view).await;
        let (view, recorded) = (replaces.view.clone(), PathBuf::from(&replaces.job_file));
        let beside = self.place.file.with_file_name(&recorded);
        let job_file_found = aside(move || Ok(holds_replaced(&view, &recorded, &beside))).await;
        let mut verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        let first = verified.clone().unwrap_or_else(|| ReplacedBatch {
            batch_id: replaces.view.batch_id.clone(),
            job_file: PathBuf::from(&replaces.job_file),
            accepted: found.is_some(),
            job_file_found: false,
            evidence: found.map(|found| found.kind),
        });
        if first.accepted {
            *verified = Some(first.clone());
        }
        ReplacedBatch {
            job_file_found: job_file_found.unwrap_or(false),
            ..first
        }
    }

    /// `refresh` until the job has ended, by one deadline for the whole call. The
    /// first read is always made.
    pub(super) async fn wait(&self, timeout: Duration) -> Sealed<SealedBatchStatus> {
        let deadline = deadline(&*self.outside, timeout);
        let mut pauses = Pauses::of_waiting();
        let mut job = self.read_file().await?;
        loop {
            let status = self.refreshed(job, deadline).await?;
            if status.ended {
                return Ok(status);
            }
            let hint = status.retry_after;
            if pauses.before_another(&*self.outside, deadline, hint).await {
                // The file is read again for each read, and that takes time too.
                job = self.read_file().await?;
                if self.outside.elapsed() <= deadline {
                    continue;
                }
            }
            let message = format!(
                "the job had not ended, and no further read fits in the time allowed (its status \
                 was {}, as the gateway said it; not signed)",
                named_status(status.status.as_deref())
            );
            let outcome = SealedBatchOutcome::Timeout;
            let error = SealedBatchError::read(outcome, "timeout", message, None);
            return Err(match status.replaced {
                Some(replaced) => error.with_replaced(replaced, status.state.as_str()),
                None => error,
            });
        }
    }

    /// Every answer in request order, each verified and opened. Nothing is given
    /// before the summary and the whole set of answers have passed checks 1 to 3.
    /// After an error the stream has ended.
    pub(super) fn results(
        self: Arc<Self>,
        timeout: Duration,
    ) -> impl Stream<Item = Sealed<SealedBatchResult>> + Send {
        async_stream::try_stream! {
            let deadline = deadline(&*self.outside, timeout);
            let job = self.read_file().await?;
            let answer = self.read(&job, deadline).await?;
            let place = self.place.clone();
            let checked = aside(move || checked_answers(&place, job, &answer.body));
            let (view, held, answers) = checked.await?;
            let opener = Opener::of(&held, self.result_key.as_ref(), &self.place.given)?;
            let view = Arc::new(view);
            for answer in answers {
                let shared = answer_shared(&answer, &opener).await?;
                yield if answer.ciphertext.len() > LARGE {
                    let view = Arc::clone(&view);
                    aside(move || opened(&answer, &view, &shared)).await?
                } else {
                    opened(&answer, &view, &shared)?
                };
            }
        }
    }

    /// Checks 1 to 3 on the saved answer to a read of the finished job, without the
    /// network. Nothing is opened, so a job whose result key is elsewhere verifies
    /// too.
    pub(super) async fn verify(&self, saved: Vec<u8>) -> Sealed<SealedBatchSummary> {
        let (place, id) = (self.place.clone(), self.id.clone());
        aside(move || {
            let finished = finished_read(&read_answer(&saved, None, "saved answer")?)?;
            let view = read_job_file(&place, Some(&id))?.view;
            check_answers(&finished.summary, finished.answers, &view).map(|(summary, _)| summary)
        })
        .await
    }
}

/// An answer that is opened away from the threads that run futures.
const LARGE: usize = 64 * 1024;

fn opened(
    answer: &ReturnedAnswer,
    view: &BatchView,
    shared: &Private<32>,
) -> Sealed<SealedBatchResult> {
    let plaintext = open_answer(answer, view, shared)?;
    let text = std::str::from_utf8(&plaintext).ok();
    let mut item = text.and_then(parse_opened);
    let mut take = |name: &str| item.as_mut().and_then(|item| item.take(name));
    let custom_id = match take("custom_id") {
        Some(Json::Text(custom_id)) => Some(custom_id.into_owned()),
        _ => None,
    };
    let mut value = |name: &str| take(name).map(Json::into_value).unwrap_or_default();
    let (response, error) = (value("response"), value("error"));
    Ok(SealedBatchResult {
        index: usize::try_from(answer.index).unwrap_or(usize::MAX),
        custom_id,
        response,
        error,
        run: answer.run.clone(),
        plaintext,
    })
}

/// The job is accepted when anything in the read is signed for it.
fn accept_evidence(place: &JobPlace, job: JobFile, document: &Json<'_>) -> Sealed<JobFile> {
    match signed_evidence(document, &job.view) {
        Some(found) => accept(place, &job.view, found.receipt.as_deref()),
        None => Ok(job),
    }
}

/// Checks what a read says of the job, and saves in the job file what is signed.
/// The state is the one that the job file has then.
fn settle(place: &JobPlace, job: JobFile, body: &[u8]) -> (SealedBatchState, Sealed<Found>) {
    let mut state = job.stage.state();
    let found = settled(place, job, body, &mut state);
    (state, found)
}

fn settled(
    place: &JobPlace,
    job: JobFile,
    body: &[u8],
    state: &mut SealedBatchState,
) -> Sealed<Found> {
    let mut document = read_answer(body, None, "read answer")?;
    let mut summary = None;
    let mut receipt_verified = false;
    let job = if document.member("final").is_some() {
        let checked = summary_from_read(&document).and_then(|raw| check_summary(&raw, &job.view));
        match checked {
            Ok((checked, _)) => summary = Some(checked),
            Err(error) => {
                *state = accept_evidence(place, job, &document)?.stage.state();
                return Err(error);
            }
        }
        accept(place, &job.view, None)?
    } else if let Ok(receipt) = verify_batch_object(&job.view, &document) {
        receipt_verified = true;
        accept(place, &job.view, Some(&to_base64(&receipt)))?
    } else {
        accept_evidence(place, job, &document)?
    };
    *state = job.stage.state();
    let status = match &summary {
        Some(summary) => Some(summary.status.as_str()),
        None => document.member("status").and_then(Json::text),
    };
    let status = status.map(str::to_owned);
    let counts = document.take("request_counts").map(Json::into_value);
    Ok(Found {
        status,
        request_counts: counts.filter(|counts| !counts.is_null()),
        summary,
        receipt_verified,
    })
}

/// The answers of a finished job, once checks 1 to 3 have passed over the whole
/// set, and what they were checked by. The job is then accepted, or was already, and
/// the key that opens them is the one that its file has after that.
fn checked_answers(
    place: &JobPlace,
    job: JobFile,
    body: &[u8],
) -> Sealed<(BatchView, HeldKey, Vec<ReturnedAnswer>)> {
    let document = read_answer(body, None, "read answer")?;
    if document.member("final").is_none() {
        let status = named_status(document.member("status").and_then(Json::text));
        let message = format!(
            "the job has not ended (its status is {status}, as the gateway says it; not signed); its \
             answers are served once it has"
        );
        let outcome = SealedBatchOutcome::NotFinished;
        return Err(SealedBatchError::read(
            outcome,
            "not_finished",
            message,
            None,
        ));
    }
    let checked = finished_read(&document)
        .and_then(|finished| check_answers(&finished.summary, finished.answers, &job.view));
    match checked {
        Ok((_, answers)) => {
            accept(place, &job.view, None)?;
            let now = read_job_file(place, Some(&job.view.batch_id))?;
            Ok((job.view, now.result_key, answers))
        }
        Err(error) => {
            if error.is_format() {
                accept_evidence(place, job, &document)?;
            }
            Err(error)
        }
    }
}

/// Whether the replaced batch's job file is there: from here, or beside the job
/// that replaces it. The system resolves both. What has the name must be that very
/// batch's file, and name its epoch.
fn holds_replaced(view: &BatchView, recorded: &Path, beside: &Path) -> bool {
    [recorded, beside].iter().any(|file| {
        whole_path(file)
            .and_then(|whole| JobPlace::of_job(file, &whole))
            .and_then(|place| read_job_file(&place, Some(&view.batch_id)))
            .is_ok_and(|old| {
                old.view.epoch == view.epoch && old.view.signing_public == view.signing_public
            })
    })
}

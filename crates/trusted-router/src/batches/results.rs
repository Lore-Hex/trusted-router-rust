//! The checks of a finished job: 1 the signed summary, 2 one answer for every
//! index, 3 each answer's signature, 4 each answer opens under the result key.
//!
//! They take the header, the encapsulation, the epoch and its result-signing key
//! from the job file, and nothing from what is being checked.

use super::error::{Sealed, SealedBatchError};
use super::frame::{
    answer_info, answer_message, batch_id, check_hex, hex, is_pool_batch, sha256, summary_message,
    Header, Place,
};
use super::hpke::Private;
use super::objects::{kept_runs, read_one_spelling, FinalSummary, ReturnedAnswer, SealedBatchEnd};
use super::recipient::{open_message, Opener};
use super::reply::epoch_signed;

/// One batch as the client holds it.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct BatchView {
    pub(super) batch_id: String,
    pub(super) header: Header,
    pub(super) raw_header: Vec<u8>,
    pub(super) header_hash: [u8; 32],
    pub(super) enc: Vec<u8>,
    pub(super) epoch: String,
    /// The epoch's result-signing key.
    pub(super) signing_public: [u8; 32],
}

impl BatchView {
    pub(super) fn new(
        raw_header: Vec<u8>,
        enc: Vec<u8>,
        epoch: String,
        signing_public: [u8; 32],
    ) -> Sealed<Self> {
        let header = Header::parse(&raw_header)?;
        check_hex(&epoch, "epoch", 32)?;
        Ok(Self {
            batch_id: batch_id(&header, &raw_header, &enc)?,
            header_hash: sha256(&raw_header),
            header,
            raw_header,
            enc,
            epoch,
            signing_public,
        })
    }

    fn place<'a>(&'a self, answer: &'a ReturnedAnswer) -> Place<'a> {
        Place {
            batch_id: &self.batch_id,
            header_hash: &self.header_hash,
            index: answer.index,
            count: self.header.count,
            run: &answer.run,
        }
    }
}

/// What a job used, as its signed summary counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealedBatchUsage {
    /// The tokens of all requests' prompts.
    pub prompt_tokens: u64,
    /// The tokens of all completions.
    pub completion_tokens: u64,
    /// What the job cost, in millionths of a US dollar.
    pub cost_microdollars: u64,
    /// The job ran with a provider key of your own.
    pub is_byok: bool,
}

/// The final summary of a job, whose signature and form have been checked. Times
/// are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealedBatchSummary {
    /// How the job ended.
    pub status: SealedBatchEnd,
    /// The requests of the batch.
    pub count: u64,
    /// The requests that ran to a response.
    pub completed: u64,
    /// The requests that have an error in place of a response.
    pub failed: u64,
    /// When the batch was accepted.
    pub created_at: u64,
    /// When the summary was signed.
    pub finalized_at: u64,
    /// When the job ended. The time for reading its answers counts from here.
    pub ended_at: u64,
    /// What the job used.
    pub usage: SealedBatchUsage,
}

fn refused(check: u8, reason: &'static str) -> SealedBatchError {
    SealedBatchError::failed_check(check, reason, "")
}

/// Check 1. With the summary come the runs whose answers count, one for each
/// index: the empty name in a managed job.
pub(super) fn check_summary(
    raw: &str,
    view: &BatchView,
) -> Sealed<(SealedBatchSummary, Vec<String>)> {
    let value: FinalSummary = read_one_spelling(raw.as_bytes())
        .map_err(|error| SealedBatchError::failed_check(1, "summary_spelling", error.reason()))?;
    if value.batch_id != view.batch_id {
        return Err(refused(1, "summary_batch_id"));
    }
    if value.header_hash != hex(&view.header_hash) {
        return Err(refused(1, "summary_header_hash"));
    }
    if value.epoch != view.epoch {
        return Err(refused(1, "summary_epoch"));
    }
    if usize::try_from(value.count) != Ok(view.header.count) {
        return Err(refused(1, "summary_count"));
    }
    let message = summary_message(&view.batch_id, raw)?;
    if !epoch_signed(&view.signing_public, &message, &value.sig) {
        return Err(refused(1, "summary_signature"));
    }
    let runs = match (&view.header.pool, &value.kept) {
        (None, _) => vec![String::new(); view.header.count],
        (Some(_), kept) => kept_runs(kept.as_deref().unwrap_or_default(), view.header.count)
            .map_err(|error| SealedBatchError::failed_check(1, "summary_kept", error.detail()))?,
    };
    let summary = SealedBatchSummary {
        status: value.status,
        count: value.count,
        completed: value.completed,
        failed: value.failed,
        created_at: value.created_at,
        finalized_at: value.finalized_at,
        ended_at: value.ended_at,
        usage: SealedBatchUsage {
            prompt_tokens: value.usage.prompt_tokens,
            completion_tokens: value.usage.completion_tokens,
            cost_microdollars: value.usage.cost_microdollars,
            is_byok: value.usage.is_byok,
        },
    };
    Ok((summary, runs))
}

/// Check 3 of one answer: its run, then its encapsulation's length, then its
/// signature.
fn check_signed(answer: &ReturnedAnswer, view: &BatchView, run_fits: bool) -> Sealed<()> {
    let refused = |reason| Err(refused(3, reason).at_index(answer.index));
    if !run_fits {
        return refused("answer_run");
    }
    if answer.enc.len() != view.header.result_suite.enc_len() {
        return refused("answer_enc_length");
    }
    let message = answer_message(view.place(answer), &answer.enc, &answer.ciphertext);
    if !epoch_signed(&view.signing_public, &message, &answer.sig) {
        return refused("answer_signature");
    }
    Ok(())
}

/// Checks 1 to 3 over the whole set. Nothing is opened. The answers come back in
/// the order of their indexes.
pub(super) fn check_answers(
    summary: &str,
    mut answers: Vec<ReturnedAnswer>,
    view: &BatchView,
) -> Sealed<(SealedBatchSummary, Vec<ReturnedAnswer>)> {
    let (summary, runs) = check_summary(summary, view)?;
    let place = |answer: &ReturnedAnswer| usize::try_from(answer.index).ok();
    let mut places: Vec<_> = answers.iter().map(place).collect();
    places.sort_unstable();
    if !places.into_iter().eq((0..view.header.count).map(Some)) {
        let detail = "not exactly one answer for every index";
        return Err(SealedBatchError::failed_check(2, "answer_set", detail));
    }
    for answer in &answers {
        let run = place(answer).and_then(|place| runs.get(place));
        check_signed(answer, view, run == Some(&answer.run))?;
    }
    answers.sort_unstable_by_key(|answer| answer.index);
    Ok((summary, answers))
}

/// Check 4, whose first half may have to wait for a key that is kept elsewhere:
/// the shared secret of one answer.
pub(super) async fn answer_shared(answer: &ReturnedAnswer, opener: &Opener) -> Sealed<Private<32>> {
    let shared = opener.shared(&answer.enc).await;
    shared.map_err(|error| unopened(error, answer))
}

/// The other half of check 4: the answer as it opens.
pub(super) fn open_answer(
    answer: &ReturnedAnswer,
    view: &BatchView,
    shared: &Private<32>,
) -> Sealed<Vec<u8>> {
    let info = answer_info(view.place(answer));
    open_message(shared, &info, &answer.ciphertext).map_err(|error| unopened(error, answer))
}

fn unopened(error: SealedBatchError, answer: &ReturnedAnswer) -> SealedBatchError {
    if error.is_format() {
        refused(4, "answer_open").at_index(answer.index)
    } else {
        error // of the caller's own key
    }
}

/// One answer on its own, as evidence that the batch was accepted. Without a
/// summary a Pool order's own run is the one that its signature has to bind.
pub(super) fn check_single_answer(answer: &ReturnedAnswer, view: &BatchView) -> Sealed<()> {
    if usize::try_from(answer.index).map_or(true, |index| index >= view.header.count) {
        return Err(refused(2, "answer_index").at_index(answer.index));
    }
    check_signed(
        answer,
        view,
        answer.run.is_empty() != is_pool_batch(&view.batch_id),
    )
}

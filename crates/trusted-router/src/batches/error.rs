//! The errors of sealed batches.
//!
//! Every error has a `reason`, a short stable word for the rule or the answer
//! that stopped the call, and a message in plain words. Neither ever holds a
//! result key's seed, a shared secret, an API key, a request or an opened
//! answer. One kind holds private text of another sort: a request that the
//! gateway found not valid comes with the rule and the message that the gateway
//! sealed to this client, and that message can quote from the request.

use super::objects::DetailPlaintext;
use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};

/// What a sealed batch's error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealedBatchErrorKind {
    /// Bytes that are not in their form, or a value that a format cannot hold.
    Format,
    /// One of the checks of a finished job refused what came back.
    /// [`SealedBatchError::check`] is its number.
    Check,
    /// This version of the library cannot do what a suite needs: today the
    /// X-Wing suite, which needs ML-KEM-768.
    SuiteUnavailable,
    /// The sealing key could not be got or checked, so nothing was sealed and no batch
    /// was sent. [`SealedBatchError::step`] is the step of the check that refused.
    SealingKey,
    /// A job file that is not in its form or does not hold together, or a file
    /// of the job that is not what it has to be.
    JobFile,
    /// The system refused something that the call needs: to write a file of the job,
    /// say. Its own error is the source of this one. When a file of the job cannot be
    /// read, the kind is another and the reason `job_file_invalid` or `body_invalid`.
    System,
    /// A sealed create that did not end accepted. [`SealedBatchError::outcome`]
    /// says what is known of the batch.
    Create,
    /// A sealed batch could not be read, or it has not finished.
    /// [`SealedBatchError::outcome`] says which.
    Read,
    /// The result key that is kept elsewhere gave an error, which is the source
    /// of this one.
    ResultKey,
}

/// What is known after a create that did not end accepted, or what a read that
/// gave no batch or no results ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealedBatchOutcome {
    /// Create: the batch may exist and may be running.
    Uncertain,
    /// Create: an instance that holds the key refused the body, under its
    /// signature. The batch may exist all the same.
    Refused,
    /// Create: the gateway found a request not valid, under its signature.
    Rejected,
    /// Create: the gateway said that a request was not valid, but its answer
    /// could not be checked.
    Unchecked,
    /// Create: the gateway does not take sealed batches from this account, as it
    /// said to the first attempt of a new create.
    NotTaken,
    /// Create: an HTTP 410 answer; see the error's reason.
    Gone,
    /// Any other answer after which the library does not send again, or something
    /// here that keeps it from sending. After a create the message says whether the
    /// same bytes can go later, once that is put right.
    Stopped,
    /// Read: the batch was deleted.
    Deleted,
    /// Read: the time for reading the answers is over.
    Expired,
    /// Read: the key that opens the batch was lost.
    KeyLost,
    /// Read: the gateway says that it has no such batch.
    NotFound,
    /// Read: the job has not ended.
    NotFinished,
    /// Read: the finished job is stored in a form without a signed summary.
    FormatOld,
    /// Read: no read gave a usable answer in the time allowed.
    Unavailable,
    /// Read: the job had not ended when the time allowed was over.
    Timeout,
}

impl SealedBatchOutcome {
    /// The outcome as one stable word, the same in every client library.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uncertain => "uncertain",
            Self::Refused => "refused",
            Self::Rejected => "rejected",
            Self::Unchecked => "unchecked",
            Self::NotTaken => "not_taken",
            Self::Gone => "gone",
            Self::Stopped => "stopped",
            Self::Deleted => "deleted",
            Self::Expired => "expired",
            Self::KeyLost => "key_lost",
            Self::NotFound => "not_found",
            Self::NotFinished => "not_finished",
            Self::FormatOld => "format_old",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for SealedBatchOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What proves that a replaced batch was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReplacedEvidence {
    /// The epoch's signed receipt.
    Receipt,
    /// The signed summary of the finished job.
    Summary,
    /// An answer that the epoch signed.
    Answer,
}

impl ReplacedEvidence {
    /// The evidence as one stable word, the same in every client library.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Receipt => "receipt",
            Self::Summary => "summary",
            Self::Answer => "answer",
        }
    }
}

/// What a call found of the batch that a job made with
/// [`NewSealedBatch::replaces`](crate::NewSealedBatch::replaces) replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplacedBatch {
    /// The replaced batch's id.
    pub batch_id: String,
    /// Its job file, as `replaces` named it.
    pub job_file: PathBuf,
    /// Something that its epoch signed was found, so that batch was accepted.
    pub accepted: bool,
    /// Its job file was found. Opening that batch's answers takes that file, and its
    /// result key too if that is kept elsewhere.
    pub job_file_found: bool,
    /// What was found.
    pub evidence: Option<ReplacedEvidence>,
}

/// An error about a sealed batch, its key or its files.
///
/// [`SealedBatchError::reason`] is the word to decide by, together with
/// [`SealedBatchError::kind`] and [`SealedBatchError::outcome`]. The message is
/// for people to read.
///
/// No message has a key in it, or anything of a request or an answer, with one
/// exception: when the gateway found a request not valid
/// ([`SealedBatchOutcome::Rejected`]), the message is the gateway's, and it can quote
/// from that request. So log the reason, not the message.
pub struct SealedBatchError {
    kind: SealedBatchErrorKind,
    reason: Cow<'static, str>,
    message: String,
    details: Box<Details>,
}

/// What only some of the kinds have.
#[derive(Default)]
struct Details {
    detail: String,
    index: Option<usize>,
    check: Option<u8>,
    step: Option<u8>,
    outcome: Option<SealedBatchOutcome>,
    path: Option<PathBuf>,
    status_code: Option<u16>,
    param: Option<&'static str>,
    refusal_reason: Option<&'static str>,
    rule: Option<String>,
    detail_message: Option<String>,
    proof_of_acceptance: bool,
    replaced: Option<ReplacedBatch>,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl SealedBatchError {
    /// What the error is about.
    pub fn kind(&self) -> SealedBatchErrorKind {
        self.kind
    }

    /// A short stable word for the rule or the answer that stopped the call, the
    /// same in every client library.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The step of the sealing key's check that refused: 1 the answer that
    /// carries the key, 2 the attestation token, 3 the token's binding to the key
    /// document, 4 the signed custody list, 5 the image on that list, 6 the time
    /// left to seal and a suite that this client has.
    pub fn step(&self) -> Option<u8> {
        self.details.step
    }

    /// The check of a finished job that refused: 1 the signed summary, 2 one
    /// answer for every index, 3 each answer's signature, 4 each answer opens
    /// under the result key.
    pub fn check(&self) -> Option<u8> {
        self.details.check
    }

    /// What is known of the batch after a create or a read.
    pub fn outcome(&self) -> Option<SealedBatchOutcome> {
        self.details.outcome
    }

    /// What the gateway's answer was about, when it named the `model`, the `pool`
    /// or one of the order's terms (`pool.on_deadline`, say).
    pub fn param(&self) -> Option<&str> {
        self.details.param
    }

    /// The position, from 0, of the request or the answer concerned.
    pub fn index(&self) -> Option<usize> {
        self.details.index
    }

    /// For a request that the gateway found not valid, the rule that it broke.
    /// Nothing should be decided by it.
    pub fn rule(&self) -> Option<&str> {
        self.details.rule.as_deref()
    }

    /// For a request that the gateway found not valid, what the gateway said
    /// about it, sealed to this client. It can quote from the request.
    pub fn detail_message(&self) -> Option<&str> {
        self.details.detail_message.as_deref()
    }

    /// The reason that a signed refusal of the create gives.
    pub fn refusal_reason(&self) -> Option<&str> {
        self.details.refusal_reason
    }

    /// The file that the error is about: the job file, as the call named it, or for
    /// a few errors the stored body beside it.
    pub fn path(&self) -> Option<&Path> {
        self.details.path.as_deref()
    }

    /// For a create that did not end accepted, its job file, as the call named it.
    /// Keep it as long as the batch may exist.
    pub fn job_file(&self) -> Option<&Path> {
        self.path()
            .filter(|_| self.kind == SealedBatchErrorKind::Create)
    }

    /// The HTTP status of the answer that ended the call.
    pub fn status_code(&self) -> Option<u16> {
        self.details.status_code
    }

    /// True on a read's 404 when the job file holds the epoch's signed receipt:
    /// the batch was accepted, and storage may have removed it since.
    pub fn proof_of_acceptance(&self) -> bool {
        self.details.proof_of_acceptance
    }

    /// For a job made with [`NewSealedBatch::replaces`](crate::NewSealedBatch::replaces),
    /// what the call found of the batch that it replaces.
    pub fn replaced(&self) -> Option<&ReplacedBatch> {
        self.details.replaced.as_ref()
    }

    // --- how the rest of this module makes them ---------------------------------

    fn new(
        kind: SealedBatchErrorKind,
        reason: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            reason: reason.into(),
            message: message.into(),
            details: Box::default(),
        }
    }

    /// A rule of a format, by its word and what broke it.
    pub(super) fn format(reason: &'static str, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        let message = if detail.is_empty() {
            reason.to_owned()
        } else {
            format!("{reason}: {detail}")
        };
        let mut error = Self::new(SealedBatchErrorKind::Format, reason, message);
        error.details.detail = detail;
        error
    }

    /// One of the four checks of a finished job.
    pub(super) fn failed_check(check: u8, reason: &'static str, detail: &str) -> Self {
        let mut error = Self::format(reason, detail);
        error.kind = SealedBatchErrorKind::Check;
        error.details.check = Some(check);
        error
    }

    pub(super) fn suite_unavailable(reason: &'static str, message: &str) -> Self {
        Self::new(SealedBatchErrorKind::SuiteUnavailable, reason, message)
    }

    /// The caller's own key, which is kept elsewhere, gave an error.
    pub(super) fn result_key(source: Box<dyn StdError + Send + Sync>) -> Self {
        let mut error = Self::new(
            SealedBatchErrorKind::ResultKey,
            "result_key_failed",
            "the result key that is kept elsewhere gave an error, which is this one's source",
        );
        error.details.source = Some(source);
        error
    }

    /// A rule of the sealing key's check, by its step.
    pub(super) fn sealing_key(step: u8, reason: &'static str, message: &str) -> Self {
        let message = format!("sealing key check {step} refused ({reason}): {message}");
        let mut error = Self::new(SealedBatchErrorKind::SealingKey, reason, message);
        error.details.step = Some(step);
        error
    }

    /// There was no sealing key to check.
    pub(super) fn no_sealing_key(got: &str) -> Self {
        let message = format!("the sealing key could not be fetched: {got}; nothing was sealed");
        let reason = "sealing_key_unavailable";
        let mut error = Self::new(SealedBatchErrorKind::SealingKey, reason, message);
        error.details.step = Some(1);
        error
    }

    /// Something about the job file or the stored body.
    pub(super) fn of_file(
        reason: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
        path: Option<&Path>,
    ) -> Self {
        let error = Self::new(SealedBatchErrorKind::JobFile, reason, message);
        match path {
            Some(path) => error.with_path(path),
            None => error,
        }
    }

    /// What the system refused, with its own error.
    pub(super) fn system(what: &str, source: std::io::Error) -> Self {
        let message = format!("{what}: {source}");
        let mut error = Self::new(SealedBatchErrorKind::System, "system_error", message);
        error.details.source = Some(Box::new(source));
        error
    }

    /// A create that did not end accepted. The job file stays where it is.
    pub(super) fn create(
        outcome: SealedBatchOutcome,
        reason: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
        job_file: &Path,
    ) -> Self {
        let mut error = Self::new(SealedBatchErrorKind::Create, reason, message);
        error.details.outcome = Some(outcome);
        error.with_path(job_file)
    }

    /// A signed refusal that verified, by the reason that it gives.
    pub(super) fn refused(
        reason: &'static str,
        message: impl Into<String>,
        job_file: &Path,
    ) -> Self {
        let code = "sealing_key_expired";
        let mut error = Self::create(SealedBatchOutcome::Refused, code, message, job_file);
        error.details.refusal_reason = Some(reason);
        error.with_answer(Some(409), None)
    }

    /// A request that is not valid, as the gateway said under its signature.
    pub(super) fn rejected(detail: DetailPlaintext, job_file: &Path) -> Self {
        let DetailPlaintext {
            index,
            rule,
            message: said,
        } = detail;
        let message = format!("request {index} is not valid ({rule}): {said}");
        let code = "sealed_request_rejected";
        let mut error = Self::create(SealedBatchOutcome::Rejected, code, message, job_file);
        error.details.rule = Some(rule);
        error.details.detail_message = Some(said);
        error.with_answer(Some(400), None).at_index(index)
    }

    /// The answer that ended a create, and what it names of the create.
    pub(super) fn with_answer(mut self, status: Option<u16>, param: Option<&'static str>) -> Self {
        self.details.status_code = status;
        self.details.param = param;
        self
    }

    pub(super) fn with_source(mut self, source: std::io::Error) -> Self {
        self.details.source = Some(Box::new(source));
        self
    }

    /// A batch that could not be read, or that has no results yet.
    pub(super) fn read(
        outcome: SealedBatchOutcome,
        reason: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
        status_code: Option<u16>,
    ) -> Self {
        let mut error = Self::new(SealedBatchErrorKind::Read, reason, message);
        error.details.outcome = Some(outcome);
        error.details.status_code = status_code;
        error
    }

    /// Whether the job file holds the epoch's signed receipt.
    pub(super) fn with_proof(mut self, proven: bool) -> Self {
        self.details.proof_of_acceptance = proven;
        self
    }

    /// Adds what is known of the batch that the job replaces. `state` is what the
    /// job file says of the job itself.
    pub(super) fn with_replaced(mut self, report: ReplacedBatch, state: &str) -> Self {
        let (id, file) = (&report.batch_id, report.job_file.display());
        let place = if report.job_file_found {
            format!("its job file is {file}")
        } else {
            format!(
                "its job file ({file}) cannot be found: to open that batch's answers, put the \
                 original job file back, and supply its result key if that was kept elsewhere"
            )
        };
        let found = if report.accepted {
            format!(
                "The batch this job replaces ({id}) was accepted after all, by something its \
                 epoch signed; {place}. This job's own state is still {state}."
            )
        } else {
            format!(
                "Nothing that its epoch signed was found for the batch this job replaces ({id})."
            )
        };
        self.message = format!("{} {found}", self.message);
        self.details.replaced = Some(report);
        self
    }

    /// Adds to the message.
    pub(super) fn with_note(mut self, note: &str) -> Self {
        self.message.push_str(note);
        self
    }

    pub(super) fn with_path(mut self, path: &Path) -> Self {
        self.details.path = Some(path.to_owned());
        self
    }

    pub(super) fn at_index(mut self, index: u64) -> Self {
        self.details.index = usize::try_from(index).ok();
        self
    }

    /// What broke the rule, when the reason has more to say.
    pub(super) fn detail(&self) -> &str {
        &self.details.detail
    }

    /// Whether bytes or a value broke a rule of the formats, the checks of a
    /// finished job among them.
    pub(super) fn is_format(&self) -> bool {
        matches!(
            self.kind,
            SealedBatchErrorKind::Format | SealedBatchErrorKind::Check
        )
    }
}

impl fmt::Display for SealedBatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

// The message and the rule's text are left out: for a request that is not valid
// they can quote from it.
impl fmt::Debug for SealedBatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let details = &self.details;
        formatter
            .debug_struct("SealedBatchError")
            .field("kind", &self.kind)
            .field("reason", &self.reason)
            .field("step", &details.step)
            .field("check", &details.check)
            .field("outcome", &details.outcome)
            .field("index", &details.index)
            .field("param", &details.param)
            .field("refusal_reason", &details.refusal_reason)
            .field("path", &details.path)
            .field("status_code", &details.status_code)
            .field("proof_of_acceptance", &details.proof_of_acceptance)
            .field("replaced", &details.replaced)
            .finish_non_exhaustive()
    }
}

impl StdError for SealedBatchError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.details.source {
            Some(source) => Some(&**source),
            None => None,
        }
    }
}

/// The result of what this module does by itself.
pub(super) type Sealed<T> = Result<T, SealedBatchError>;

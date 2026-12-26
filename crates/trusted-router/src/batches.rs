//! Batches of requests, sealed on this machine by default.

mod call;
mod custody;
mod document;
mod error;
mod evidence;
mod files;
mod frame;
mod hpke;
mod job;
mod json;
mod live;
mod objects;
mod read;
mod recipient;
mod reply;
mod results;
mod stored;
mod trust;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Test assertions and fixture construction deliberately fail loudly"
)]
#[path = "../tests/sealed/mod.rs"]
mod tests;

pub use error::{
    ReplacedBatch, ReplacedEvidence, SealedBatchError, SealedBatchErrorKind, SealedBatchOutcome,
};
pub use job::SealedBatchState;
pub use objects::SealedBatchEnd;
pub use read::{SealedBatchResult, SealedBatchStatus};
pub use recipient::{DecapsulateFuture, ExternalResultKey};
pub use results::{SealedBatchSummary, SealedBatchUsage};

use crate::{Client, Result};
use call::Outside;
use error::Sealed;
use files::{whole_path, JobPlace};
use futures_core::Stream;
use futures_util::future::ready;
use futures_util::{stream, StreamExt as _};
use live::Live;
use read::Job;
use std::fmt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// The opened answers of a sealed batch, in request order. After an error the
/// stream has ended.
pub type SealedBatchResultStream = Pin<Box<dyn Stream<Item = Result<SealedBatchResult>> + Send>>;

/// How long a read may go on asking, unless the caller says otherwise.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Batches of requests: sealed ones, and unsealed ones on request.
/// [`Client::batches`] gives it.
///
/// A **sealed** batch is encrypted by this library, request by request, on your
/// machine. Before it seals, the library checks the gateway's sealing key: when the
/// key's attestation token was minted, an enclave held the key's private half, and
/// it was running an image on the signed custody list. Each answer comes back
/// signed by the key's epoch and sealed to a result key that stays with you. What
/// each call checks is in its own comment.
///
/// **The job file is the job.** A create writes it, and the sealed body beside it,
/// before it sends the batch. For a result key that the library made it holds the
/// key's private seed in the clear: whoever has the file can read the answers, and
/// without it nobody can. On Linux and macOS both files are readable by their owner
/// only. Windows does not keep that mode, so keep them there in a folder that only
/// you can read. Let one program at a time work on a job file: nothing locks it.
///
/// Save finished results before the time for reading ends: it is 28 days from the
/// signed summary's `ended_at`, or 25 for a Pool order.
#[derive(Clone)]
pub struct Batches {
    outside: Arc<dyn Outside>,
}

impl fmt::Debug for Batches {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Batches").finish_non_exhaustive()
    }
}

impl Client {
    /// Batches of requests, sealed on this machine by default.
    pub fn batches(&self) -> Batches {
        Batches {
            outside: Arc::new(Live::new(self.clone())),
        }
    }
}

impl Batches {
    /// Opens a job file, which is checked to hold together. No network.
    ///
    /// A relative path starts in the folder that the process is in when the call
    /// begins to run.
    pub async fn open(&self, job_file: impl AsRef<Path>) -> Result<SealedBatchJob> {
        Ok(self.opened(job_file.as_ref(), None).await?)
    }

    /// [`Batches::open`] for a job whose result key is kept elsewhere.
    pub async fn open_with_result_key(
        &self,
        job_file: impl AsRef<Path>,
        result_key: Arc<dyn ExternalResultKey>,
    ) -> Result<SealedBatchJob> {
        Ok(self.opened(job_file.as_ref(), Some(result_key)).await?)
    }

    async fn opened(
        &self,
        given: &Path,
        result_key: Option<Arc<dyn ExternalResultKey>>,
    ) -> Sealed<SealedBatchJob> {
        let whole = whole_path(given)?;
        let given = given.to_owned();
        let place = call::aside(move || JobPlace::of_job(&given, &whole)).await?;
        let job = Job::open(Arc::clone(&self.outside), place, None, result_key).await?;
        Ok(SealedBatchJob::of(job))
    }
}

/// A sealed batch, by its job file.
///
/// Its clones are one job. A call that is dropped before it is done sends nothing
/// more and leaves the job file as good as it was: go on with another call, or open
/// the file again.
#[derive(Clone)]
pub struct SealedBatchJob {
    job: Arc<Job>,
    read_timeout: Duration,
}

impl fmt::Debug for SealedBatchJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedBatchJob")
            .field("id", &self.id())
            .field("job_file", &self.job_file())
            .field("suite", &self.suite())
            .field("result_suite", &self.result_suite())
            .finish_non_exhaustive()
    }
}

impl SealedBatchJob {
    fn of(job: Job) -> Self {
        Self {
            job: Arc::new(job),
            read_timeout: READ_TIMEOUT,
        }
    }

    /// The batch's id.
    pub fn id(&self) -> &str {
        &self.job.id
    }

    /// The job file, as the call that gave this job named it.
    pub fn job_file(&self) -> &Path {
        &self.job.place.given
    }

    /// The suite that the requests are sealed with.
    pub fn suite(&self) -> &'static str {
        self.job.suite.name()
    }

    /// The suite that the answers are sealed with.
    pub fn result_suite(&self) -> &'static str {
        self.job.result_suite.name()
    }

    /// Sets the time within which [`SealedBatchJob::refresh`] and
    /// [`SealedBatchJob::results`] may start another request, 60 seconds unless you
    /// give one. The first request is always made, and one under way is not cut
    /// short.
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// What the job file says now.
    pub async fn state(&self) -> Result<SealedBatchState> {
        Ok(self.job.state().await?)
    }

    /// Reads the job. While it runs, `status` and `request_counts` are the gateway's
    /// word, unsigned and unchecked, and its receipt is checked. Once it has ended,
    /// its signed summary alone is, and the status is that summary's. Whether the
    /// answers are all there, and verify, is for [`SealedBatchJob::results`].
    pub async fn refresh(&self) -> Result<SealedBatchStatus> {
        self.job.usable()?;
        Ok(self.job.refresh(self.read_timeout).await?)
    }

    /// [`SealedBatchJob::refresh`] until the job has ended, and gives that status. A
    /// job that ended as `expired` or `failed` is given like one that `completed`:
    /// what became of each request is in its answer. Between reads the call pauses
    /// as the server suggests, for at most 60 seconds at a time. For a job made with
    /// `replaces`, each read is followed by one of the batch that it replaces.
    ///
    /// No read starts once `timeout` is over, apart from the first. When that comes
    /// before the job's end, call this again on the same job. A Pool order runs for
    /// at most its `finish_within` and 25 hours, counted from the create. The
    /// summary normally comes right after the order's end, and later if the gateway
    /// was interrupted.
    pub async fn wait(&self, timeout: Duration) -> Result<SealedBatchStatus> {
        self.job.usable()?;
        Ok(self.job.wait(timeout).await?)
    }

    /// Every answer of the finished job, in request order, each verified and opened.
    ///
    /// Nothing is given before the signed summary and the whole set of answers have
    /// passed their checks. An answer that then does not open ends the stream with
    /// an error of the kind [`SealedBatchErrorKind::Check`] (check 4). Answers are
    /// opened one at a time, as you take them.
    pub fn results(&self) -> SealedBatchResultStream {
        if let Err(error) = self.job.usable() {
            return Box::pin(stream::once(ready(Err(error))));
        }
        let results = Arc::clone(&self.job).results(self.read_timeout);
        Box::pin(results.map(|result| result.map_err(Into::into)))
    }

    /// Checks, without the network, the answer to a read of the finished job that
    /// you saved as it came: the signed summary, one answer for every request, and
    /// each answer's signature. Nothing is opened.
    pub async fn verify(&self, saved: impl Into<Vec<u8>>) -> Result<SealedBatchSummary> {
        Ok(self.job.verify(saved.into()).await?)
    }
}

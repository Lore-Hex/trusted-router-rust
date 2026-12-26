//! Batches of requests, sealed on this machine by default.
//!
//! **An unsealed batch is an ordinary API call**: it goes through the library's one
//! sending loop ([`crate::transport::engine`]). Sealed ones never do. They go out
//! through [`live`], one request at a time.

mod call;
mod create;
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
#[cfg(feature = "sealed-batches")]
mod sigstore;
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

use crate::client::{CallOptions, Plane};
use crate::{Client, Error, Result};
use call::{aside, Outside};
use create::{first_too_deep, Call, NewBatch};
use error::Sealed;
use files::{whole_path, JobPlace};
use frame::{check_batch_id, PoolAsSent, MAX_REQUESTS};
use futures_core::Stream;
use futures_util::future::ready;
use futures_util::{stream, StreamExt as _};
use http::Method;
use live::Live;
use read::Job;
use serde_json::{Map, Value};
use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// The opened answers of a sealed batch, in request order. After an error the
/// stream has ended.
pub type SealedBatchResultStream = Pin<Box<dyn Stream<Item = Result<SealedBatchResult>> + Send>>;

/// How long a create may go on sending, unless the caller says otherwise.
const CREATE_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a read may go on asking, unless the caller says otherwise.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

// --- what a create takes ------------------------------------------------------------------

/// One request of a batch: your own name for it, and what the endpoint takes.
///
/// Its `Debug` form leaves out what the request says.
#[derive(Clone, PartialEq, serde::Serialize)]
pub struct BatchRequest {
    /// Your own name for the request. It comes back with the answer.
    pub custom_id: String,
    /// The body of the request, as the endpoint takes it: a JSON object.
    pub body: Value,
}

impl BatchRequest {
    /// A request by its name and its body.
    pub fn new(custom_id: impl Into<String>, body: Value) -> Self {
        Self {
            custom_id: custom_id.into(),
            body,
        }
    }
}

impl fmt::Debug for BatchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BatchRequest")
            .finish_non_exhaustive()
    }
}

/// The terms of an order in the Pool. They are sent as you give them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPoolTerms(PoolAsSent);

impl BatchPoolTerms {
    /// An order at no more than `max_price`, a percentage of the grade's index from
    /// `"0.01%"` to `"10000%"`, that is done within `finish_within` (`"4h"`, say).
    pub fn new(max_price: impl Into<String>, finish_within: impl Into<String>) -> Self {
        Self(PoolAsSent {
            max_price: max_price.into(),
            finish_within: finish_within.into(),
            on_deadline: None,
            min_privacy: None,
        })
    }

    /// What becomes of requests that are not done in time: `"spot"`, which it means when
    /// it is not given, or `"cancel"`, which a sealed order has to say.
    pub fn on_deadline(mut self, on_deadline: impl Into<String>) -> Self {
        self.0.on_deadline = Some(on_deadline.into());
        self
    }

    /// The least privacy that a provider of the order has to keep. A sealed order takes
    /// `"confidential"`, which it means when it is not given.
    pub fn min_privacy(mut self, min_privacy: impl Into<String>) -> Self {
        self.0.min_privacy = Some(min_privacy.into());
        self
    }
}

/// A batch to seal and send, for [`Batches::create`].
///
/// Its `Debug` form leaves out what the requests say.
#[derive(Clone)]
pub struct NewSealedBatch {
    endpoint: String,
    model: String,
    requests: Vec<BatchRequest>,
    job_file: PathBuf,
    pool: Option<BatchPoolTerms>,
    keep_custom_ids: bool,
    replaces: Option<PathBuf>,
    result_key: Option<Arc<dyn ExternalResultKey>>,
    timeout: Duration,
}

impl NewSealedBatch {
    /// What every batch needs: the endpoint (`"/v1/chat/completions"`, say), the model,
    /// the requests, and a `job_file` that does not exist yet.
    ///
    /// The path has to end with the file's name. A relative one starts in the folder that
    /// the process is in when the call begins to run.
    ///
    /// A batch takes at most 50,000 requests, and its sealed body 10 MiB.
    pub fn new(
        endpoint: impl Into<String>,
        model: impl Into<String>,
        requests: impl IntoIterator<Item = BatchRequest>,
        job_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            // One too many is enough to refuse them.
            requests: requests.into_iter().take(MAX_REQUESTS + 1).collect(),
            job_file: job_file.into(),
            pool: None,
            keep_custom_ids: true,
            replaces: None,
            result_key: None,
            timeout: CREATE_TIMEOUT,
        }
    }

    /// Makes the batch an order in the Pool, with a grade as its model.
    /// [`Batches::create`] says which terms a sealed order takes.
    pub fn pool(mut self, terms: BatchPoolTerms) -> Self {
        self.pool = Some(terms);
        self
    }

    /// Whether the job file keeps the list of the requests' `custom_id`s, which it does
    /// unless you say `false`.
    pub fn keep_custom_ids(mut self, keep: bool) -> Self {
        self.keep_custom_ids = keep;
        self
    }

    /// The job file of a batch whose requests these are, sealed again on your word: a
    /// second batch may then run and be charged beside the first. It names only a job that
    /// is not known to be accepted.
    pub fn replaces(mut self, job_file: impl Into<PathBuf>) -> Self {
        self.replaces = Some(job_file.into());
        self
    }

    /// A result key that is kept elsewhere. Without one the library makes a new key for
    /// the job, and the job file holds its private seed.
    pub fn result_key(mut self, result_key: Arc<dyn ExternalResultKey>) -> Self {
        self.result_key = Some(result_key);
        self
    }

    /// The time, from the first send of the body, within which it may be sent again: 300
    /// seconds unless you give one. It stops neither the first send nor one that is under
    /// way.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for NewSealedBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewSealedBatch")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("requests", &self.requests.len())
            .field("job_file", &self.job_file)
            .field("pool", &self.pool)
            .field("replaces", &self.replaces)
            .finish_non_exhaustive()
    }
}

/// A create whose outcome is not known, for [`Batches::create`] to go on with. Its job file
/// names it.
#[derive(Clone)]
pub struct StoredSealedBatch {
    job_file: PathBuf,
    result_key: Option<Arc<dyn ExternalResultKey>>,
    timeout: Duration,
}

impl StoredSealedBatch {
    /// The batch of this job file.
    pub fn new(job_file: impl Into<PathBuf>) -> Self {
        Self {
            job_file: job_file.into(),
            result_key: None,
            timeout: CREATE_TIMEOUT,
        }
    }

    /// The job's result key, for a job whose key is kept elsewhere.
    pub fn result_key(mut self, result_key: Arc<dyn ExternalResultKey>) -> Self {
        self.result_key = Some(result_key);
        self
    }

    /// As [`NewSealedBatch::timeout`].
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for StoredSealedBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredSealedBatch")
            .field("job_file", &self.job_file)
            .finish_non_exhaustive()
    }
}

/// What [`Batches::create`] takes: a [`NewSealedBatch`] or a [`StoredSealedBatch`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SealedBatchCreate {
    /// Seal these requests and send them.
    New(Box<NewSealedBatch>),
    /// Send the stored body of a job again.
    Stored(StoredSealedBatch),
}

impl From<NewSealedBatch> for SealedBatchCreate {
    fn from(batch: NewSealedBatch) -> Self {
        Self::New(Box::new(batch))
    }
}

impl From<StoredSealedBatch> for SealedBatchCreate {
    fn from(batch: StoredSealedBatch) -> Self {
        Self::Stored(batch)
    }
}

/// A batch that is not sealed, for [`Batches::create_unsealed`].
///
/// Its `Debug` form leaves out what the requests say.
#[derive(Clone)]
pub struct UnsealedBatch {
    endpoint: String,
    model: String,
    requests: Vec<BatchRequest>,
    pool: Option<BatchPoolTerms>,
}

impl UnsealedBatch {
    /// The endpoint (`"/v1/chat/completions"`, say), the model and the requests.
    pub fn new(
        endpoint: impl Into<String>,
        model: impl Into<String>,
        requests: impl IntoIterator<Item = BatchRequest>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            requests: requests.into_iter().collect(),
            pool: None,
        }
    }

    /// Makes the batch an order in the Pool, with a grade as its model. The terms go to the
    /// gateway as you give them, for it to judge.
    pub fn pool(mut self, terms: BatchPoolTerms) -> Self {
        self.pool = Some(terms);
        self
    }

    /// The body of the create.
    fn body(self) -> Result<Map<String, Value>> {
        let Self {
            endpoint,
            model,
            mut requests,
            pool,
        } = self;
        if let Some(error) = first_too_deep(&mut requests) {
            return Err(Error::Serialization(error.to_string()));
        }
        let requests = requests
            .into_iter()
            .map(|BatchRequest { custom_id, body }| {
                let members = [("custom_id", custom_id.into()), ("body", body)];
                Value::Object(
                    members
                        .map(|(name, value)| (name.to_owned(), value))
                        .into_iter()
                        .collect(),
                )
            });
        let mut body = Map::new();
        body.insert("endpoint".to_owned(), endpoint.into());
        body.insert("model".to_owned(), model.into());
        if let Some(BatchPoolTerms(terms)) = pool {
            body.insert("pool".to_owned(), Value::Object(terms.members()));
        }
        body.insert("requests".to_owned(), requests.collect());
        Ok(body)
    }
}

impl fmt::Debug for UnsealedBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnsealedBatch")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("requests", &self.requests.len())
            .field("pool", &self.pool)
            .finish()
    }
}

// --- the calls ----------------------------------------------------------------------------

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
/// without it nobody can. On Linux and macOS the library makes both files with mode
/// 0600, for their owner alone. Windows does not keep that mode, so keep them there in
/// a folder that only you can read. An interrupted write or a failed cleanup can leave
/// temporary files in the job's folder, even if the job file never got its name. When you
/// clear the seed of a job file `orders.sealed.json`, look for every file like
/// `.orders.sealed.json.<hex>.tmp`: each can hold all that the job file holds, the seed
/// too. Let one program at a time work on a job file: nothing locks it.
///
/// Save finished results before the time for reading ends: it is 28 days from the
/// signed summary's `ended_at`, or 25 for a Pool order.
///
/// An **unsealed** batch ([`Batches::create_unsealed`]) is encrypted at rest with the
/// cloud's key service, as the plain batch API has it. A batch says which it is in its
/// `sealed` member.
#[derive(Clone)]
pub struct Batches {
    outside: Arc<dyn Outside>,
    /// For unsealed batches.
    client: Client,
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
            client: self.clone(),
        }
    }
}

impl Batches {
    /// Makes a sealed batch, or sends a stored one again.
    ///
    /// **A [`NewSealedBatch`]** needs a job file that does not exist yet. The library gets
    /// the sealing key and checks it, seals, writes the job file and the sealed body beside
    /// it (its name with `.body`), sends the create, checks the signed receipt, marks the
    /// job file accepted, and then removes the stored body if it can. If a check of the key
    /// fails (the kind [`SealedBatchErrorKind::SealingKey`]), nothing is sealed, neither file
    /// is published, and no batch is sent. An empty file under a private name can stay when
    /// it cannot be removed.
    ///
    /// This needs the crate's feature `sealed-batches`, which brings the packages that check
    /// the Sigstore signature of the custody list. Without it the call ends before anything
    /// is fetched or written, with the reason `sigstore_missing`.
    ///
    /// While the outcome of a create is not known, the library can send the same bytes again
    /// within its `timeout` (the guide in the repository says after which answers). If the
    /// outcome stays unknown, the error's outcome is [`SealedBatchOutcome::Uncertain`]: the
    /// batch may exist, and the library removes neither file. An error of the kind
    /// [`SealedBatchErrorKind::JobFile`] or [`SealedBatchErrorKind::System`] can come after
    /// the send too, and then the batch may exist as well.
    ///
    /// **A [`StoredSealedBatch`]** sends the stored body of such a create again, with no new
    /// look at the sealing key. If that body is gone, the library looks for the batch by its
    /// id. A job that is accepted already is given as it is.
    ///
    /// **[`NewSealedBatch::pool`]** makes the batch an order in the Pool, with a grade as
    /// its model (`professional`, say). For now a sealed order takes a `finish_within` from
    /// 60 seconds to three days, and not `"instant"`. Its `on_deadline` has to be given, as
    /// `"cancel"`: left out, it means `"spot"`, which a sealed order cannot have. Its
    /// `min_privacy` is `"confidential"`, or left out. The terms are sent as you give them.
    /// Those without a valid form end the call with [`SealedBatchErrorKind::Format`] before
    /// anything is sealed or sent. A term that the gateway does not take ends it with
    /// [`SealedBatchErrorKind::Create`], and [`SealedBatchError::param`] names it. The
    /// create does not check the credit for the order. If the gateway records a refusal for
    /// too little credit, the job ends as `failed`. If it first records that the time to
    /// place the order is over (one hour from the create, or `finish_within` if that is
    /// shorter), the job ends as `expired`. Neither costs anything.
    ///
    /// **Dropping the call** ends it, and the library starts no further request for it. What
    /// it has begun to do with the files is still carried on. If there is a job file
    /// afterwards, a create from it goes on with the job, whose body may have gone out
    /// already.
    ///
    /// The batch belongs to the client's API key: a client with another one cannot read it.
    pub async fn create(&self, batch: impl Into<SealedBatchCreate>) -> Result<SealedBatchJob> {
        let (call, id) = match batch.into() {
            SealedBatchCreate::New(batch) => self.create_new(*batch).await?,
            SealedBatchCreate::Stored(batch) => {
                let call = Call {
                    outside: Arc::clone(&self.outside),
                    place: old_place(batch.job_file).await?,
                    result_key: batch.result_key,
                    timeout: batch.timeout,
                };
                let id = call.resend().await?;
                (call, id)
            }
        };
        let job = Job::open(call.outside, call.place, Some(id), call.result_key).await?;
        Ok(SealedBatchJob::of(job))
    }

    async fn create_new(&self, batch: NewSealedBatch) -> Result<(Call, String)> {
        let NewSealedBatch {
            endpoint,
            model,
            mut requests,
            job_file: given,
            pool,
            keep_custom_ids,
            replaces,
            result_key,
            timeout,
        } = batch;
        // A relative path starts in the folder that the process is in now.
        let new = (whole_path(&given), given);
        let old = replaces.map(|old| (whole_path(&old), old));
        let looked_at = aside(move || {
            // This comes before any error, so that no request is dropped that nests too deep.
            let too_deep = first_too_deep(&mut requests);
            Ok((requests, too_deep, places_of(new, old)))
        });
        let (requests, too_deep, places) = looked_at.await?;
        let (place, replaces) = places?;
        let call = Call {
            outside: Arc::clone(&self.outside),
            place,
            result_key,
            timeout,
        };
        let batch = NewBatch {
            endpoint,
            model,
            requests,
            too_deep,
            pool: pool.map(|BatchPoolTerms(terms)| terms),
            keep_custom_ids,
            replaces,
        };
        let id = call.create(batch).await?;
        Ok((call, id))
    }

    /// Opens a job file, which is checked to hold together. No network.
    ///
    /// A relative path starts in the folder that the process is in when the call
    /// begins to run.
    pub async fn open(&self, job_file: impl AsRef<Path>) -> Result<SealedBatchJob> {
        Ok(self.opened(job_file.as_ref().to_owned(), None).await?)
    }

    /// [`Batches::open`] for a job whose result key is kept elsewhere.
    pub async fn open_with_result_key(
        &self,
        job_file: impl AsRef<Path>,
        result_key: Arc<dyn ExternalResultKey>,
    ) -> Result<SealedBatchJob> {
        let job_file = job_file.as_ref().to_owned();
        Ok(self.opened(job_file, Some(result_key)).await?)
    }

    async fn opened(
        &self,
        given: PathBuf,
        result_key: Option<Arc<dyn ExternalResultKey>>,
    ) -> Sealed<SealedBatchJob> {
        let place = old_place(given).await?;
        let job = Job::open(Arc::clone(&self.outside), place, None, result_key).await?;
        Ok(SealedBatchJob::of(job))
    }

    /// Makes an unsealed batch: no job file and no seal. Gives the batch object.
    ///
    /// The library sends the create once, whatever the answer. An error after that does not
    /// show that there is no batch: the gateway may have taken this one, and another create
    /// can then run and be charged beside it.
    ///
    /// The call goes through the client like any other, not over the connections that sealed
    /// batches have. An HTTP client that you gave it
    /// ([`ClientBuilder::http_client`](crate::ClientBuilder::http_client)) does with this
    /// call what it does with others: it may follow a redirect, say.
    pub async fn create_unsealed(&self, batch: UnsealedBatch) -> Result<Map<String, Value>> {
        let body = Value::Object(batch.body()?);
        self.unsealed(Method::POST, "", Some(body)).await
    }

    /// An unsealed batch by its id, with its results once it has ended. The call goes through
    /// the client as [`Batches::create_unsealed`] does.
    pub async fn retrieve_unsealed(&self, id: &str) -> Result<Map<String, Value>> {
        // Nothing but an id goes into the path.
        if check_batch_id(id, "id").is_err() {
            return Err(Error::InvalidConfiguration("not a batch id".to_owned()));
        }
        self.unsealed(Method::GET, &format!("/{id}"), None).await
    }

    /// One call of the plain batch API. The library sends it to the API host that the client
    /// was made with and to no other, since a batch is where it was made. Telemetry sees
    /// nothing of it.
    async fn unsealed(
        &self,
        method: Method,
        id: &str,
        body: Option<Value>,
    ) -> Result<Map<String, Value>> {
        let mut client = self.client.clone();
        client.api_base_urls = vec![client.api_base_url.clone()];
        client.telemetry = false;
        client.telemetry_sink = None;
        // The batch routes are at the API host's root, beside `/v1`.
        let root = if client.api_base_url.path().ends_with("/v1/") {
            "/.."
        } else {
            ""
        };
        let path = format!("{root}/api/beta/batches{id}");
        let (plane, options) = (Plane::Inference, CallOptions::default());
        client.request(plane, method, &path, body, options).await
    }
}

/// A path of a job file, whole and as the caller gave it.
type Named = (Sealed<PathBuf>, PathBuf);

/// Where a new job goes, and where the one is that it replaces.
fn places_of(new: Named, old: Option<Named>) -> Sealed<(JobPlace, Option<JobPlace>)> {
    let (whole, given) = new;
    let whole = whole?;
    let old = match old {
        Some((whole, given)) => Some((whole?, given)),
        None => None,
    };
    let place = JobPlace::of_new(&given, &whole)?;
    let old = old.map(|(whole, given)| JobPlace::of_job(&given, &whole));
    Ok((place, old.transpose()?))
}

/// Where the job file is that the caller named, tied to its folder.
async fn old_place(given: PathBuf) -> Sealed<JobPlace> {
    let whole = whole_path(&given)?;
    aside(move || JobPlace::of_job(&given, &whole)).await
}

/// A sealed batch, by its job file.
///
/// Its clones are one job. A call that is dropped before it is done starts no further
/// request. What it has begun to save in the job file is still carried on. Go on with
/// another call, or open the file again.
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
    /// give one. It stops neither the first request nor one that is under way.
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
    /// `replaces`, it also reads the batch that this one replaces.
    ///
    /// `timeout` stops neither the first read nor one that is under way. When it is over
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
    /// No answer is given before the signed summary and the whole set of answers have
    /// passed their checks. An answer that then does not open ends the stream with
    /// an error of the kind [`SealedBatchErrorKind::Check`] (check 4). An error of a
    /// result key that is kept elsewhere ends it with one of the kind
    /// [`SealedBatchErrorKind::ResultKey`]. Answers are opened one at a time, as you
    /// take them.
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

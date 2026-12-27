//! Blocking facade for applications that do not use an async runtime.

use crate::batches::{
    Batches, ExternalResultKey, SealedBatchCreate, SealedBatchJob, SealedBatchResult,
    SealedBatchResultStream, SealedBatchState, SealedBatchStatus, SealedBatchSummary,
    UnsealedBatch,
};
use crate::client::{CallOptions, Client, ClientBuilder, Plane};
use crate::types::{
    ChatCompletion, ChatRequest, CreditsBalance, EmbeddingResponse, EmbeddingsRequest,
    MessagesRequest, MessagesResponse, ModelFilters, ModelList, ProviderList, RegionList,
    ResponseEvent, ResponseObject, ResponsesRequest,
};
use crate::Result;
use futures_util::StreamExt;
use http::Method;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::fmt;
use std::iter::FusedIterator;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;

/// Blocking wrapper around the asynchronous [`Client`].
pub struct BlockingClient {
    client: Client,
    runtime: Runtime,
}

impl fmt::Debug for BlockingClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlockingClient")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl BlockingClient {
    /// Constructs a blocking client with production defaults.
    pub fn new(api_key: impl Into<String>) -> Result<Self> {
        Self::from_builder(Client::builder().api_key(api_key))
    }

    /// Constructs a blocking client from a configured async client builder.
    pub fn from_builder(builder: ClientBuilder) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|error| crate::Error::InvalidConfiguration(error.to_string()))?;
        Ok(Self {
            client: builder.build()?,
            runtime,
        })
    }

    /// Returns the underlying asynchronous client.
    pub fn asynchronous(&self) -> &Client {
        &self.client
    }

    /// Sends a typed JSON request.
    pub fn request<T: DeserializeOwned>(
        &self,
        plane: Plane,
        method: Method,
        path: &str,
        body: Option<Value>,
        options: CallOptions,
    ) -> Result<T> {
        self.runtime
            .block_on(self.client.request(plane, method, path, body, options))
    }

    /// Creates a chat completion.
    pub fn chat_completions(&self, request: ChatRequest) -> Result<ChatCompletion> {
        self.runtime.block_on(self.client.chat_completions(request))
    }

    /// Streams chat completion JSON chunks to a callback.
    pub fn chat_completions_stream<F>(&self, request: ChatRequest, mut callback: F) -> Result<()>
    where
        F: FnMut(Value) -> bool,
    {
        self.runtime.block_on(async {
            let mut stream = self.client.chat_completions_stream(request).await?;
            while let Some(item) = stream.next().await {
                if !callback(item?) {
                    break;
                }
            }
            Ok(())
        })
    }

    /// Creates a non-streaming Responses API result.
    pub fn responses(&self, request: ResponsesRequest) -> Result<ResponseObject> {
        self.runtime.block_on(self.client.responses(request))
    }

    /// Streams Responses events to a callback.
    pub fn responses_stream<F>(&self, request: ResponsesRequest, mut callback: F) -> Result<()>
    where
        F: FnMut(ResponseEvent) -> bool,
    {
        self.runtime.block_on(async {
            let mut stream = self.client.responses_stream(request).await?;
            while let Some(item) = stream.next().await {
                if !callback(item?) {
                    break;
                }
            }
            Ok(())
        })
    }

    /// Sends an Anthropic-compatible Messages request.
    pub fn messages(&self, request: MessagesRequest) -> Result<MessagesResponse> {
        self.runtime.block_on(self.client.messages(request))
    }

    /// Creates embeddings.
    pub fn embeddings(&self, request: EmbeddingsRequest) -> Result<EmbeddingResponse> {
        self.runtime.block_on(self.client.embeddings(request))
    }

    /// Fetches the model catalog.
    pub fn models(&self, filters: ModelFilters) -> Result<ModelList> {
        self.runtime.block_on(self.client.models(filters))
    }

    /// Fetches the provider catalog.
    pub fn providers(&self) -> Result<ProviderList> {
        self.runtime.block_on(self.client.providers())
    }

    /// Fetches published regions.
    pub fn regions(&self) -> Result<RegionList> {
        self.runtime.block_on(self.client.regions())
    }

    /// Fetches workspace credits.
    pub fn credits(&self, options: CallOptions) -> Result<CreditsBalance> {
        self.runtime.block_on(self.client.credits(options))
    }

    /// Batches of requests, sealed on this machine by default: the calls of
    /// [`Client::batches`].
    pub fn batches(&self) -> BlockingBatches<'_> {
        BlockingBatches {
            batches: self.client.batches(),
            runtime: &self.runtime,
        }
    }

    /// Streams raw SSE events from an inference endpoint to a callback.
    pub fn raw_sse<F>(
        &self,
        path: &str,
        body: Value,
        options: CallOptions,
        mut callback: F,
    ) -> Result<()>
    where
        F: FnMut(crate::SseEvent) -> bool,
    {
        self.runtime.block_on(async {
            let mut stream = self.client.raw_sse(path, body, options).await?;
            while let Some(item) = stream.next().await {
                if !callback(item?) {
                    break;
                }
            }
            Ok(())
        })
    }

    /// Streams raw SSE events, applying strict prompt-stream validation for
    /// the Chat Completions and Responses routes.
    pub fn validated_raw_sse<F>(
        &self,
        path: &str,
        body: Value,
        options: CallOptions,
        mut callback: F,
    ) -> Result<()>
    where
        F: FnMut(crate::SseEvent) -> bool,
    {
        self.runtime.block_on(async {
            let mut stream = self.client.validated_raw_sse(path, body, options).await?;
            while let Some(item) = stream.next().await {
                if !callback(item?) {
                    break;
                }
            }
            Ok(())
        })
    }
}

/// The calls of [`Batches`] for applications that do not use an async runtime.
/// [`BlockingClient::batches`] gives it. What each call does is said there.
#[derive(Clone)]
pub struct BlockingBatches<'client> {
    batches: Batches,
    runtime: &'client Runtime,
}

impl fmt::Debug for BlockingBatches<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlockingBatches")
            .finish_non_exhaustive()
    }
}

impl<'client> BlockingBatches<'client> {
    fn job(&self, job: SealedBatchJob) -> BlockingSealedBatchJob<'client> {
        let runtime = self.runtime;
        BlockingSealedBatchJob { job, runtime }
    }

    /// Makes a sealed batch, or sends a stored one again: [`Batches::create`].
    pub fn create(
        &self,
        batch: impl Into<SealedBatchCreate>,
    ) -> Result<BlockingSealedBatchJob<'client>> {
        let job = self.runtime.block_on(self.batches.create(batch))?;
        Ok(self.job(job))
    }

    /// Opens a job file, without the network: [`Batches::open`].
    pub fn open(&self, job_file: impl AsRef<Path>) -> Result<BlockingSealedBatchJob<'client>> {
        let job = self.runtime.block_on(self.batches.open(job_file))?;
        Ok(self.job(job))
    }

    /// [`BlockingBatches::open`] for a job whose result key is kept elsewhere.
    pub fn open_with_result_key(
        &self,
        job_file: impl AsRef<Path>,
        result_key: Arc<dyn ExternalResultKey>,
    ) -> Result<BlockingSealedBatchJob<'client>> {
        let opened = self.batches.open_with_result_key(job_file, result_key);
        let job = self.runtime.block_on(opened)?;
        Ok(self.job(job))
    }

    /// Makes an unsealed batch: [`Batches::create_unsealed`].
    pub fn create_unsealed(&self, batch: UnsealedBatch) -> Result<Map<String, Value>> {
        self.runtime.block_on(self.batches.create_unsealed(batch))
    }

    /// An unsealed batch by its id: [`Batches::retrieve_unsealed`].
    pub fn retrieve_unsealed(&self, id: &str) -> Result<Map<String, Value>> {
        self.runtime.block_on(self.batches.retrieve_unsealed(id))
    }
}

/// A sealed batch, by its job file: the calls of [`SealedBatchJob`] for applications
/// that do not use an async runtime.
#[derive(Debug, Clone)]
pub struct BlockingSealedBatchJob<'client> {
    job: SealedBatchJob,
    runtime: &'client Runtime,
}

impl<'client> BlockingSealedBatchJob<'client> {
    /// The same job with asynchronous calls.
    pub fn asynchronous(&self) -> &SealedBatchJob {
        &self.job
    }

    /// The batch's id.
    pub fn id(&self) -> &str {
        self.job.id()
    }

    /// The job file, as the call that gave this job named it.
    pub fn job_file(&self) -> &Path {
        self.job.job_file()
    }

    /// The suite that the requests are sealed with.
    pub fn suite(&self) -> &'static str {
        self.job.suite()
    }

    /// The suite that the answers are sealed with.
    pub fn result_suite(&self) -> &'static str {
        self.job.result_suite()
    }

    /// As [`SealedBatchJob::with_read_timeout`].
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.job = self.job.with_read_timeout(timeout);
        self
    }

    /// What the job file says now.
    pub fn state(&self) -> Result<SealedBatchState> {
        self.runtime.block_on(self.job.state())
    }

    /// Reads the job: [`SealedBatchJob::refresh`].
    pub fn refresh(&self) -> Result<SealedBatchStatus> {
        self.runtime.block_on(self.job.refresh())
    }

    /// Reads the job until it has ended, or no further read fits in the time:
    /// [`SealedBatchJob::wait`].
    pub fn wait(&self, timeout: Duration) -> Result<SealedBatchStatus> {
        self.runtime.block_on(self.job.wait(timeout))
    }

    /// Every answer of the finished job, in request order, each verified and opened:
    /// [`SealedBatchJob::results`]. The work begins with the first answer that is
    /// asked for.
    pub fn results(&self) -> BlockingSealedBatchResults<'client> {
        BlockingSealedBatchResults {
            results: self.job.results(),
            runtime: self.runtime,
        }
    }

    /// Checks an answer that you saved, without the network: [`SealedBatchJob::verify`].
    pub fn verify(&self, saved: impl Into<Vec<u8>>) -> Result<SealedBatchSummary> {
        self.runtime.block_on(self.job.verify(saved))
    }
}

/// The opened answers of a sealed batch, in request order. After an error there are no
/// more.
pub struct BlockingSealedBatchResults<'client> {
    results: SealedBatchResultStream,
    runtime: &'client Runtime,
}

impl fmt::Debug for BlockingSealedBatchResults<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlockingSealedBatchResults")
            .finish_non_exhaustive()
    }
}

impl Iterator for BlockingSealedBatchResults<'_> {
    type Item = Result<SealedBatchResult>;

    fn next(&mut self) -> Option<Self::Item> {
        self.runtime.block_on(self.results.next())
    }
}

impl FusedIterator for BlockingSealedBatchResults<'_> {}

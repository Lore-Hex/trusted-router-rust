# TrustedRouter Rust SDK

[![CI](https://github.com/Lore-Hex/trusted-router-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/Lore-Hex/trusted-router-rust/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/trusted-router.svg)](https://crates.io/crates/trusted-router)
[![docs.rs](https://docs.rs/trusted-router/badge.svg)](https://docs.rs/trusted-router)
[![MSRV](https://img.shields.io/badge/MSRV-1.88-blue)](Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Official Rust SDK and stable C ABI for [TrustedRouter](https://trustedrouter.com).

It supports async and blocking Rust, Chat Completions, Responses, Messages,
embeddings, streaming, end-to-end encrypted batches, routing filters,
orchestration primitives, OAuth credit delegation, billing and observability
controls, and Google Confidential Space attestation verification.

## Install

```sh
cargo add trusted-router
```

Rust 1.88 or newer is supported.

## Chat

```rust,no_run
use trusted_router::{ChatRequest, Client, FAST_MODEL};

#[tokio::main]
async fn main() -> trusted_router::Result<()> {
    let client = Client::new(std::env::var("TRUSTEDROUTER_API_KEY").unwrap())?;
    let response = client
        .chat_completions(ChatRequest::user(FAST_MODEL, "Reply with PONG"))
        .await?;
    println!("{}", response.choices[0].message.text_content().unwrap_or(""));
    Ok(())
}
```

## Streaming

```rust,no_run
use futures_util::StreamExt;
use trusted_router::{ChatRequest, Client, FAST_MODEL};

#[tokio::main]
async fn main() -> trusted_router::Result<()> {
    let client = Client::new(std::env::var("TRUSTEDROUTER_API_KEY").unwrap())?;
    let mut stream = client
        .chat_completions_text(ChatRequest::user(FAST_MODEL, "Write a haiku"))
        .await?;
    while let Some(delta) = stream.next().await {
        print!("{}", delta?);
    }
    Ok(())
}
```

Responses streaming preserves lifecycle event names such as
`response.output_text.delta`:

```rust,no_run
use futures_util::StreamExt;
use trusted_router::{Client, ResponsesRequest, FAST_MODEL};

# async fn run() -> trusted_router::Result<()> {
# let client = Client::new("sk-tr-example")?;
let mut events = client
    .responses_stream(ResponsesRequest::text(FAST_MODEL, "Reply with PONG"))
    .await?;
while let Some(event) = events.next().await {
    let event = event?;
    println!("{}: {}", event.event, event.data);
}
# Ok(()) }
```

## Privacy and routing

Privacy settings are hard routing requirements, not labels:

```rust,no_run
use trusted_router::{ChatRequest, Client, ProviderPreferences, E2E_MODEL};

# async fn run() -> trusted_router::Result<()> {
# let client = Client::new("sk-tr-example")?;
let mut request = ChatRequest::user(E2E_MODEL, "Analyze this document");
request.provider = Some(ProviderPreferences::confidential());
let response = client.chat_completions(request).await?;
# Ok(()) }
```

Available aliases include `trustedrouter/zdr`, `trustedrouter/e2e`,
`trustedrouter/confidential`, `trustedrouter/eu`, and `trustedrouter/us`.
Provider filters also support explicit order, allow and deny lists, billing
source, quantization, fallback policy, sort mode, and US jurisdiction.
Use `trustedrouter/eu` for the EU-focused routing pool.

## Orchestration

The SDK builds the five TrustedRouter orchestration primitives without custom
JSON string construction:

- `synth_tool`: parallel panel, judge, and final synthesis
- `advisor_tool`: worker plus one or more private advisors
- `selector_tool`: parallel answers with one verbatim selection
- `map_reduce_tool`: bounded mapping, parallel work, and reduction
- `subagent_tool`: delegated agent calls

```rust
use trusted_router::{advisor_tool, AdvisorToolOptions};

let tool = advisor_tool(AdvisorToolOptions {
    worker_models: vec!["deepseek/deepseek-v4-flash".into()],
    advisor_models: vec!["trustedrouter/zeus-1.0".into()],
    depth: Some(2),
    ..Default::default()
});
assert_eq!(tool["type"], "trustedrouter:advisor");
```

Named orchestration models, including Socrates, Prometheus, Zeus, and Athena,
are ordinary model IDs and do not require SDK-specific methods.

## Encrypted batches

`client.batches()` sends many requests as one job, for the gateway's four batch
endpoints: `/v1/chat/completions`, `/v1/responses`, `/v1/messages` and
`/v1/embeddings`. The first three also take [sealed Pool orders](#sealed-pool-orders).
A batch is **sealed** unless you ask for an unsealed one.

Sealed batches are end-to-end encrypted. The library encrypts each request on your
machine. The gateway's attested enclave sends it, encrypted, to a confidential
provider, and each answer comes back encrypted to a key that only you hold.

While the gateway does not take sealed batches from your account, a new `create` ends
with the outcome `NotTaken` when its first attempt is told so. After an earlier attempt,
and for a stored body that is sent again, the same answer settles nothing (the outcome
`Uncertain`, below).

Every batch says how it is protected, in its `sealed` field:

- `sealed: true`: each request is encrypted on your machine to the gateway's
  sealing key. The checks below establish that when the key's attestation token
  was minted, an enclave running an image on the signed custody list held the
  key's private half. Each answer comes back signed by the key's epoch and
  encrypted to a result key: one that the library makes on your machine, or one
  that you pass in with `result_key` and keep elsewhere. Its public half goes to the
  gateway in the batch's header; its private half is never sent.
- `sealed: false`: an unsealed batch, encrypted at rest using the cloud key
  service. Its answers are not sealed to you.
- `provider_native: true`: an unsealed batch that was uploaded to a model provider
  as a file to get the provider's batch price. Never set on a sealed batch.

**Who holds the sealing key.** Its private half exists only inside attested gateway
enclaves, and one enclave hands it only to another whose image is on the custody
list. So nobody, the operator included, can read a sealed batch without first
publishing a gateway release that does it. If every enclave that holds the key stops,
the key is gone, and a batch that has not finished cannot be (the outcome `KeyLost`,
below).

**By default, each sealed request goes to a confidential provider.** It runs the model on
verified hardware and keeps nothing. The
[model list](https://trustedrouter.com/models?filter=confidential) shows which models
have one. If none of them can run a request's model, that request's answer is an error,
and nothing is charged for it. For now, Privatemode gets no sealed request, and NEAR AI
gets none for GLM 5.3 Flash.

To allow other providers, set `provider.min_privacy` in the request's body:
`"provider": {"min_privacy": "zdr"}` allows any that keeps nothing, and `"open"` in its
place allows any at all. If a request goes to a provider that is not confidential, that
provider sees the request and its answer, and TrustedRouter may be able to see them
through its account with that provider. An embeddings request may set no other provider
preference, and a sealed Pool order takes none.

**What stays visible.** The gateway's operator sees what prices and routes the
requests, as with any other call: the API key that owns the batch, the endpoint, the
number of requests and their sizes, the timing, and for each request its model and
fallback models, its service tier, the names of the parameters that it uses, its kinds
of input (text or images, say), its routing wishes, the provider that was chosen, and
the estimated and counted tokens.

**Making a new sealed batch needs the feature `sealed-batches`.** It is off unless you
turn it on, since it brings the packages that check the Sigstore signature of the
custody list. All other calls work without it: opening a job, following it, reading its
answers, sending a stored batch again, and unsealed batches.

```text
[dependencies]
trusted-router = { version = "0.6", features = ["sealed-batches"] }
serde_json = "1"
```

With the feature on, `rustls` has a second cryptography provider in your program,
`aws-lc-rs` beside `ring`. The SDK is ready for that. But where your own code makes a
`rustls` configuration, it has to name its provider, or install one for the whole
process with `CryptoProvider::install_default`: `rustls` does not choose between two,
and panics.

```rust,no_run
use futures_util::TryStreamExt;
use serde_json::json;
use std::time::Duration;
use trusted_router::{BatchRequest, Client, NewSealedBatch};

# async fn run() -> trusted_router::Result<()> {
let client = Client::new(std::env::var("TRUSTEDROUTER_API_KEY").unwrap())?;
let batches = client.batches();
let body = json!({"messages": [{"role": "user", "content": "hi"}]});
let batch = NewSealedBatch::new(
    "/v1/chat/completions",
    "meta-llama/llama-3.3-70b-instruct",
    [BatchRequest::new("a", body)],
    "orders-2026-12.sealed.json", // the job is kept here
);
let job = batches.create(batch).await?;
job.wait(Duration::from_secs(26 * 3600)).await?; // up to 25 hours for the job, and time to poll
let mut results = job.results(); // verified and opened, in request order
while let Some(result) = results.try_next().await? {
    println!("{:?} {} {}", result.custom_id, result.response, result.error);
}

// Later, in another process:
let again = batches.open("orders-2026-12.sealed.json").await?;
# let _ = again;
# Ok(()) }
```

`BlockingClient::batches()` has the same calls for programs without an async runtime.
Its `results()` is an iterator.

**The job file is the job.** `create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends the batch. For a result key that
the library made, it holds the key's private seed in the clear: whoever has the
file can read the answers, and without it nobody can. Keep it where your secrets
live; the library never prints the seed and never puts it in an error. For a key
that you pass in with `result_key`, the job file keeps only its name and public half.
On Linux and macOS the library makes both files with mode 0600, for you alone. Windows
does not keep that mode: there they take the access rules of their folder, so keep
them in a folder only you can read. An interrupted write or a failed cleanup can leave
temporary files in the job's folder, even if the job file never got its name. When you
clear the seed, look for every file like `.orders-2026-12.sealed.json.<hex>.tmp`: each
can hold all that the job file holds, the seed too. The Python, JavaScript and Go
clients use the same job file, so a job with an X25519 result key, as every job made
here has, can be handed from one client to another.

Let one program at a time work on a job file: nothing locks it. Each change starts from
what the file says just before, so what another program saves at that very moment can
be lost.

Before it sends the batch, `create` syncs the folder of the files to its disk. If
that fails, the call does not send the batch (`folder_not_synced`). The anonymous
requests for the sealing key and its evidence can have gone out by then. Once the
batch has been sent, a folder that cannot be synced ends nothing: a crash could then
bring back the earlier job file, which says less and nothing that is wrong. Where the
system has no such sync, as on Windows, `create` goes on.

A file system without hard links can be left with an empty file at one of the two
names, when a process ends while its `create` puts the files in place. A call that is
given the path of an empty job file says so (`job_file_empty`), whether or not there is
a body beside it. To a job that was open before, it is no job file any more
(`job_file_invalid`). An empty body alone is noticed by a new `create` only: to other
calls with that path there is no job file (`job_file_missing`). What an empty file means
only you can know. If a new batch was being made at that name when its process ended,
and nothing else has touched the file, nothing of that batch was sent, and both names
can go. If the file may ever have held a job (a copy that broke off, a disk that was
full, a name used before), keep both files and look for a copy first.

What each call checks before it returns anything:

- `create` gives the job once something that the key's epoch signed for the batch has
  verified (its receipt, as a rule), and the job file says `accepted`.
- `refresh()` of a running job checks the receipt in the answer, and
  `receipt_verified` says whether it verified. `status` and `request_counts` are as the
  gateway says them: they are not signed, and nothing checks them. Once the job has
  ended, the signed final summary alone is checked, and `status` is the summary's.
  Use `summary.count`, `summary.completed` and `summary.failed` for verified counts.
- `wait(timeout)` gives a status only once a final summary has verified. Like
  `refresh()` it does not say whether the set of answers is complete.
- `results()` gives no answer until the summary and the whole set of answers have
  passed their checks; each answer is opened as it is given.
- `verify(saved)` makes those checks, without the network, on the answer to a read
  that you saved as it came.

A create is sent again, the same bytes, while its outcome is not known and another
attempt fits in the time: 300 seconds for a create (`timeout`) and 60 for a read
(`with_read_timeout`) unless you say otherwise. That is so after no answer, a `429`, a
`5xx`, a `200` or `202` without a receipt that verifies, and some `409` answers: one with
a body over 4,096 bytes, one without an error code that the library can read, one with
the code `sealing_key_unknown`, and one with the code `sealing_key_expired` in which no
refusal verifies. Any other `409` ends the create. After a refusal that verifies, the
library first looks for the batch by its ID, since an earlier attempt may have got
through.

The time of a call stops neither its first attempt nor one that is under way. What
bounds an attempt is the client's own `ClientBuilder::timeout`, 120 seconds unless you
set another, within which the body has to be sent and an answer to begin: give more for
large batches over a slow connection.

The library never seals the same requests a second time by itself. If the outcome
stays unknown, the error's outcome is `Uncertain`: **the batch may exist**, and the
library removes neither file. Then

- `create(StoredSealedBatch::new(job_file))` sends the stored body again, or looks for
  the batch by its ID if that body is gone,
- `refresh()` of the opened job looks for the batch, or
- `NewSealedBatch::replaces(old_job_file)` seals the requests again, knowing
  that a second batch may then run and be charged beside the first.

An error of the job file or of the system (the kinds `JobFile` and `System`) can also
come after the batch was sent, when its answer could not be saved. Then too the batch
may exist.

Dropping a call's future ends the call, whatever it waits for, and the library starts no
further request for it. What it has begun to do with the files is still carried on. If
there is a job file afterwards, a create from it goes on with the job, whose body may
have gone out already.

A sealed batch is made and read with the client's API key, which has to be the same one
for both, and at the host that the client was made with: no request moves to an
[alias domain](#domain-failover). Sealed batches have connections of the SDK's own. A
client that you gave to `ClientBuilder::http_client` takes no part in them, since the
SDK cannot see what such a client sends again.

What goes wrong with a sealed batch is an `Error::SealedBatch`. It has a `reason()`
that is stable, and a `kind()`: `SealingKey` (nothing was sealed), `Create` and `Read`,
each with an `outcome()`, `Check`, and so on. An answer of the gateway that nothing
signs is named by its code and never quoted. A request that is not valid is named by
the signed detail that the gateway sealed to you (the outcome `Rejected`): its message
can quote from your request, so treat it as private, and log the `reason()` alone. A
client with which no sealed call can go out (its base URL has a user name in it, say)
gives an `Error::InvalidConfiguration`.

**Save finished results before the deadline.** A finished batch is served for 28
days from `ended_at` in the signed summary, and a Pool order for 25. After that a read
ends with the outcome `Expired`, and once storage has removed the batch, `NotFound`. If
it is `KeyLost`, keep the job file private and contact support with the batch ID to ask
for a refund.

Before it seals, a new `create` checks the sealing key, in six steps:

1. The answer to `GET /sealing-key`. The library asks for it uncompressed, and takes
   at most 1 MiB. It does not unpack an answer that comes compressed all the same, so
   that one is refused.
2. Its attestation token: Google's signature, the issuer, the audience, its times,
   and the claims of a production Confidential Space.
3. The token's binding of the exact bytes of the key document.
4. A custody list from `trust.trustedrouter.com` or its mirror
   `trust.quill.lorehex.co`. At least one host's list must verify against that same
   host's Sigstore bundle, and the newest one that does and is within its times is
   used. After a newer list an older one is refused. That history belongs to one
   process: a new one starts with its own.
5. The image that the token names is on that list.
6. The epoch's seal window, with a minute to spare.

Right before the encapsulation the clock is read again and every rule that time can
change is applied once more, and again right after it. If that decision fails, the
key is fetched and checked once more, except when two lists of one time differ:
another look may show only one of them. Unless every check passes, `create` gives an
error of the kind `SealingKey` with its `step()` and `reason()`: it seals nothing,
publishes neither file and sends no batch. An empty file under a private name can stay
when it cannot be removed. Without the feature `sealed-batches` it refuses at step 4
(`sigstore_missing`), before anything is fetched. At step 6 `no_preferred_epoch` means
that the gateway offers no key to seal to just now, so try again later.

Google's key set and the lists are fetched on connections of their own, which take no
proxy from the environment. Their certificates are checked against the authorities that
are compiled into the SDK, whatever features of `reqwest` your program turns on. The
Sigstore root is updated from `tuf-repo-cdn.sigstore.dev`, at the first check and then
at the first one after 12 hours, or after 10 minutes when an update failed. Until one
succeeds, the root that ships with the package `sigstore-trust-root` is used. The update
takes no proxy from the environment either, and the certificate of its connection is
checked against the authorities of your system. What it brings counts only when keys
that the shipped root leads to have signed it.

Encrypted batches have these limits in this client:

- **X25519 only.** The answers and requests have no protection against a later
  quantum computer. The Python and Go clients can also use the X-Wing suite. A job
  file of theirs that holds the private seed of an X-Wing result key cannot be
  opened here at all, not even for the job's state (the kind `SuiteUnavailable`):
  read such a job with the client that made it. Where that key is kept elsewhere,
  the job can be followed and verified here, but its answers cannot be opened.
- **No orchestration models**, such as Fusion or an advisor
  (`sealed_model_unavailable`). A request whose body asks for one, or for web
  search, fails and is not charged. In a Pool order, `create` refuses the batch.
- **Complete results only**, and no deletion by the owner. A read brings the whole
  set of answers, which is held in memory while it is checked.
- **50,000 requests and 10 MiB** in one batch at most. The 10 MiB are the sealed
  body's, which is about 7.5 MiB of requests.
- **500 arrays and objects in one another** at most in a request. In what it reads, the
  library takes 127 of them, and 4,000,000 values (16,000,000 in an answer that it
  opened), where an object counts as 21 and each member's name as 1. An answer with more
  has no `response`, `error` or `custom_id`; its `plaintext` is whole.
- The C interface has no calls for batches.

Unsealed batches use the plain batch API, and need none of this. The library sends such
a create once, and to the host that the client was made with. An error after that does
not show that there is no batch. These are ordinary calls of the client. Its base URL is
taken as it is, a user name in it too. An HTTP client of your own does with them what it
does with others (it may follow a redirect, say), and an `Authorization` header that you
set counts only when the client was given no API key.

```rust,no_run
use serde_json::json;
use trusted_router::{BatchRequest, Client, UnsealedBatch};

# async fn run() -> trusted_router::Result<()> {
# let client = Client::new("sk-tr-example")?;
let batches = client.batches();
let body = json!({"messages": [{"role": "user", "content": "hi"}]});
let batch = UnsealedBatch::new(
    "/v1/chat/completions",
    "meta-llama/llama-3.3-70b-instruct",
    [BatchRequest::new("a", body)],
);
let made = batches.create_unsealed(batch).await?;
let id = made["id"].as_str().unwrap_or_default();
println!("{:?}", batches.retrieve_unsealed(id).await?);
# Ok(()) }
```

### Sealed Pool orders

With a `pool`, a sealed batch is an end-to-end encrypted order in TrustedRouter's
Pool: it waits for capacity at your price, and runs on confidential providers only. The
[Pool page](https://trustedrouter.com/docs/pool#sealed-pool) has all the terms, and
says what a Pool batch may contain. For a request that it may not contain, `create`
refuses the whole batch. If the signed detail can be opened, the error has the outcome
`Rejected` and the request's `index()`. A result key that you keep elsewhere has to be
passed again for that when a stored body is sent.

```rust,no_run
use futures_util::TryStreamExt;
use serde_json::json;
use std::time::Duration;
use trusted_router::{BatchPoolTerms, BatchRequest, Client, NewSealedBatch};

# async fn run() -> trusted_router::Result<()> {
# let client = Client::new("sk-tr-example")?;
let messages = json!([{"role": "user", "content": "hi"}]);
let order = NewSealedBatch::new(
    "/v1/chat/completions", // or /v1/responses, or /v1/messages
    "professional",         // the grade: advanced, professional or efficient
    [BatchRequest::new("a", json!({"messages": messages, "max_tokens": 512}))],
    "summary.sealed.json",
)
.pool(BatchPoolTerms::new("85%", "4h").on_deadline("cancel"));
let job = client.batches().create(order).await?;
// The order runs for at most 4 + 25 hours.
let ended = job.wait(Duration::from_secs(30 * 3600)).await?;
let cost = ended.summary.map(|summary| summary.usage.cost_microdollars);
println!("{:?} {cost:?}", ended.status);
let mut results = job.results(); // each has a response or an error
while let Some(result) = results.try_next().await? {
    println!("{:?} {} {}", result.custom_id, result.response, result.error);
}
# Ok(()) }
```

For now the gateway takes these terms. The library sends them as you give them:

- `max_price` is a percentage of the grade's index, from `"0.01%"` to `"10000%"`.
- `finish_within` is from 60 seconds to three days (`"90s"` or `"3d"`, say), and not
  `"instant"`. It counts from when the order is placed, which can be up to an hour
  after the create.
- `on_deadline` has to be given, as `"cancel"`. Left out, it means `"spot"`, which a
  sealed order cannot have. At the deadline the gateway asks for the order to be
  cancelled, and nothing runs at the ordinary price. What was matched before the order
  closed can still run and be charged.
- `min_privacy` is `"confidential"`, or left out.

Terms without a valid form (an empty value, say) end `create` with the kind `Format`
before anything is sealed or sent; `create_unsealed` sends its terms as you give them,
for the gateway to judge. A term that the gateway does not take ends `create` with an
error whose `param()` names it (`pool.on_deadline`, say). The terms are part of what was
sealed: to change one, create a new batch with a new job file.

When the error's `reason()` is `sealed_pool_unavailable` and its `param()` is `pool`, the
gateway instance that answered takes no sealed Pool orders from your account now. If the
job file already has an acceptance, `create` gives the job instead. If the library knows
that the body may have been sent before, the outcome is `Uncertain`: the earlier sending
may have been accepted, so `refresh()` the job first, once no other call is working on
its job file. (When the reason is `bad_request`, `pool` is about the form of the block.)

The results come at the end, all together. With an active API key, and unless the
sealing key or an answer was lost or the time for reading is over, `wait()` gives the
status whichever way the order ends, and `results()` has a signed answer for every
request:

- `completed`: every request has its answer, which can still be an error.
- `expired`: when the job was ended, at least one request had no kept answer. Each of
  these gets the error `batch_item_not_run`. A request that was never matched is not
  charged. In rare cases a request ran and was charged, and its answer was lost: a
  charge can then be given back (below).
- `failed`: the gateway recorded a refusal, and every request gets the code of that
  refusal: `pool_insufficient_balance` if it was for too little credit,
  `key_window_limit_exceeded` if it was for a daily, weekly or monthly limit of the key,
  `key_limit_exceeded` if it was for the key's total limit. `create` checks none of
  these. The daily, weekly and monthly limits are checked before the total one, so you
  get their code even if the hold (below) is above what is left of both. If the gateway
  first records that the time to place the order is over (one hour from the create, or
  `finish_within` if that is shorter), the job ends as `expired`. None of this costs
  anything.

An order runs for at most `finish_within` and 25 hours, counted from the create. The
summary normally comes right after the order's end, and later if the gateway was
interrupted. When `wait()` runs out of time, call it again on the same job.

To try again, seal only the requests that you still need, as a new batch with a new
job file. What was charged already can be charged again.

The worst case at your `max_price` is held from your credits when the order is
placed. You are charged for the tokens that ran, at the price of the round that ran
them, and the rest of the hold is released when the order is final. Disabling the
API key does not cancel an order, but `refresh()`, `wait()` and `results()` can then
fail.

What stays visible to TrustedRouter is as for every sealed batch (above). Besides
that, the exchange, which matches the orders, sees the grade, your `max_price` and
`finish_within`, and for each request the length of its body in bytes and its output
cap. It never sees the requests. For now, Privatemode gets none.

Save the results early. Reading ends 25 days after `ended_at`, and `ended_at` can lie
before you could first read them.

Within a year after the create, the workspace's owner can ask support to give a charge
back as credit, which comes once the order is final. If a request that was charged has
an error as its answer, send the batch ID and the `index` of every request whose answer
is an error. Pool does not charge each request by itself, so the amount is agreed with
you. If the results could not be read in the time for reading, because the sealing key
was lost, an answer is gone for good, or the results came only when that time was over,
the batch ID is enough, and the whole charge is given back. One read that broke off does
not show that an answer is gone. Never send the job file, a key or any content.

## Two API planes

The client deliberately separates:

- Inference: `https://api.trustedrouter.com/v1`
- Control: `https://trustedrouter.com/v1`

Prompt-bearing calls use only the inference plane. Catalog, credits, billing,
OAuth, activity, and broadcast configuration use only the control plane.
Authenticated low-level calls reject absolute and scheme-relative paths.
Trust and status URLs are fetched by a credential-free transport path.

SDK-owned transports never follow redirects. A client supplied through
`ClientBuilder::http_client` is used verbatim for general API traffic because
Reqwest clients are immutable; its redirects, cookies, and default headers are
therefore a caller-owned trust boundary. Configure that client with
`reqwest::redirect::Policy::none()` and without ambient credentials when the
same guarantee is required. Credential-free SDK operations still use their
separate owned transport. Standalone JWKS verification also defaults to a
fresh non-redirecting client, while an explicitly supplied verifier client is
used verbatim.

## Retries and billing safety

The SDK retries connection failures, timeouts, `429`, and retryable `5xx`
responses with bounded full jitter. Mutating inference and billing helpers add
idempotency keys automatically. Errors retain `layer`, `source`, `provider`,
`request_id`, status, payload, and `Retry-After` so applications can make
actionable retry decisions.

`chat_completions`, `responses` and `messages` are not streamed: nothing arrives
before the answer is complete, and the gateway allows an answer an hour. So each
attempt may wait an hour for its response to begin, and as long for the rest of it.
Other calls may wait two minutes, and a stream may be silent for two minutes; those of
encrypted batches have limits of their own. `ClientBuilder::timeout` sets one limit
for all of them, and `CallOptions::timeout` that of one call. A `reqwest::Client` of
your own keeps the timeouts that you set on it.

Money remains JSON integer or decimal data. The SDK never converts account
balances or charges through floating point.

## Domain failover

`DEFAULT_API_BASE_URL` is one name on one DNS provider, and the domain sits
above every cloud behind it. A zone that stops answering, a registrar lock, or
a resolver handing out a stale record takes the API down no matter how many
regions are healthy.

`ALIAS_API_BASE_URLS` — `api.allyrouter.com` and `api.uptimerouter.com` — are
exact aliases of the primary, on separate domains served by separate DNS
providers, resolving to the same attested enclaves. Both the request loop and
the streaming open walk them in order after the primary, so a healthy
deployment never touches them. Nothing to configure; it is on by default.

Failover changes host only on connection failures and on `502`, `503`, or
`504` — deliberately narrower than the retry set above. A `500` means a server
received and processed the request. You are not charged twice for it —
authorization is idempotent per `Idempotency-Key` and settlement happens once —
but the work would run a second time, so the answer could differ and
TrustedRouter pays the provider again. A 500 is retried on the same host.

Aliases are used only for the default base URL. A custom one — a private
deployment, a test server, a regional pin — is never rewritten.

```rust,no_run
# fn main() -> trusted_router::Result<()> {
// Pin every attempt to one host. Retries still happen; they just stay put.
let client = trusted_router::Client::builder()
    .api_key("sk-tr-example")
    .regional_failover(false)
    .build()?;
# let _ = client;
# Ok(()) }
```

## Blocking Rust

The default `blocking` feature provides `BlockingClient`:

```rust,no_run
use trusted_router::{BlockingClient, ChatRequest, AUTO_MODEL};

fn main() -> trusted_router::Result<()> {
    let client = BlockingClient::new(std::env::var("TRUSTEDROUTER_API_KEY").unwrap())?;
    let response = client.chat_completions(ChatRequest::user(AUTO_MODEL, "Hello"))?;
    println!("{}", response.choices[0].message.text_content().unwrap_or(""));
    Ok(())
}
```

## C and C++

`trusted-router-ffi` builds a static and dynamic library with the checked-in
header at `crates/trusted-router-ffi/include/trusted_router.h`.

```sh
cargo build --release -p trusted-router-ffi
cc examples/c/chat.c \
  -I crates/trusted-router-ffi/include \
  -L target/release -ltrusted_router_ffi -o trusted-router-chat
```

An attempt of `tr_chat_completions` or `tr_responses` may wait an hour for its answer,
one of `tr_request_json` two minutes.

The ABI uses an opaque client, explicit `TrResult` ownership, panic containment,
generic JSON calls, Chat and Responses helpers, and streaming callbacks. C++ can
link the same ABI directly.

## Attestation

Every gateway attestation check verifies the token itself:

- Google RS256 signature, issuer, audience, and expiration
- production `dbgstat=disabled-since-boot`
- Confidential Space, Secure Boot, and supported SEV or TDX hardware
- image digest and image reference pins
- a fresh nonce in the token's nonce set

What a pass also proves about *your connection* depends on what you can check,
and every result reports it as an `AttestationBinding`:

| Binding | Verifier | What a pass adds |
| --- | --- | --- |
| `TlsExporter` | `verify_gateway_attestation` with `tls_exporter` | The token was minted inside your own TLS session (RFC 9266). |
| `TlsCert` | `verify_gateway_attestation` with `tls_certificate_der` | The token commits to the certificate your connection presented. |
| `None` | `verify_gateway_attestation_document` | Nothing about your connection. With your fresh nonce, a pinned build answered just now. |

Reqwest does not expose the TLS connection, so with `Client` you verify the
document:

```rust,no_run
use trusted_router::{
    policy_from_trust_release, verify_gateway_attestation_document, AttestationBinding, Client,
    DocumentVerificationOptions,
};

# fn fresh_nonce_hex() -> String { "00".repeat(32) }
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::new("sk-tr-example")?;
let policy = policy_from_trust_release(&client.trust_release(None).await?, None)?;
let nonce_hex = fresh_nonce_hex(); // 32 random bytes as hex, from your CSPRNG
let document = client.attestation(Some(&nonce_hex)).await?; // GET /attestation?nonce=...
let verified = verify_gateway_attestation_document(
    &document,
    DocumentVerificationOptions {
        policy,
        nonce_hex,
        jwks: None,
        jwks_url: None,
        http_client: None,
    },
)
.await?;
assert_eq!(verified.binding(), AttestationBinding::None);
println!("{}", verified.image_digest); // a digest the trust release pins
# Ok(()) }
```

`verify_gateway_attestation_document` requires a fresh nonce of 16 to 64
random bytes (as hex) and requires it in the token's `eat_nonce`, so a stored
token cannot be replayed at you. Its result has no `cert_sha256`, because the
token names no certificate as your connection's. `cert_sha256_candidates` lists
the SHA-256-shaped values the token commits to besides your nonce; the
gateway's leaf certificate hash is one of them. If you hold the DER certificate
of your connection, pass it to `verify_gateway_attestation` as
`tls_certificate_der` instead, which checks it and reports `TlsCert`.

`verify_gateway_attestation` keeps its behaviour: it requires a certificate
binding. Live tokens carry the certificate hash only as an `eat_nonce` entry,
so it fails without `tls_certificate_der`, naming the document verifier in the
error. The certificate and exporter must come from the same TLS connection that
fetched the attestation. Supplying values from a separate connection weakens
the binding and is intentionally not presented as equivalent.

A document check shows that the gateway is serving a published build right now.
It does not show that your other requests reach that gateway, and it says
nothing about the model providers the gateway routes to.

### Receipt attestation documents

Receipt verification requires an explicit issuer pin and, by default, exact
request bytes plus either response-body or captured response-stream bytes. For
TrustedRouter production receipts, pin the public API origin:

```rust,no_run
use trusted_router::{verify_receipt, ReceiptVerificationOptions};

# async fn verify(receipt: &str, request_body: &[u8], response_body: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
let claims = verify_receipt(
    receipt,
    "https://api.trustedrouter.com",
    ReceiptVerificationOptions {
        request_body: Some(request_body),
        response_body: Some(response_body),
        ..Default::default()
    },
)
.await?;
# Ok(()) }
```

Set `ReceiptVerificationOptions::require_bindings` to `false` only for an
intentional signature-only or partial-binding inspection.

Flattened receipts carry their GCP receipt-key attestation. Compact receipts
instead pin the document with `att_sha256`; pass the exact document bytes as
`ReceiptVerificationOptions::attestation` to verify the full receipt-key chain.
The `/receipt-attestation` endpoint serves a **per-instance** document. Behind a
load balancer, retry that fetch until its SHA-256 matches the compact receipt's
`att_sha256` claim.

## More

- [API parity](PARITY.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [TrustedRouter docs](https://trustedrouter.com/docs)
- [Model chooser](https://trustedrouter.com/choose)
- [Trust and source verification](https://trust.trustedrouter.com)

Licensed under Apache 2.0.

# trusted-router

Official Rust SDK for [TrustedRouter](https://trustedrouter.com).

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

The crate includes async and blocking clients, SSE streaming, Chat Completions,
Responses, Messages, embeddings, end-to-end encrypted batches, model and provider
catalogs, privacy filters, orchestration builders, OAuth delegation, billing and
broadcast helpers, and Google Confidential Space attestation verification.

Receipt verification requires an explicit issuer pin (use
`https://api.trustedrouter.com` for production `TrustedRouter` receipts) and
requires request and response traffic bindings by default. The
`ReceiptVerificationOptions::require_bindings = false` escape hatch is for
intentional signature-only or partial-binding inspection.

## Encrypted batches

`Client::batches` sends many requests as one job. A batch is sealed unless you ask
for an unsealed one, and sealed batches are end-to-end encrypted: the crate encrypts
each request on your machine, and each answer comes back encrypted to a key that only
you hold. Making a new sealed batch needs the feature `sealed-batches`:

```text
[dependencies]
trusted-router = { version = "0.6", features = ["sealed-batches"] }
serde_json = "1"
```

```rust,no_run
use futures_util::TryStreamExt;
use serde_json::json;
use std::time::Duration;
use trusted_router::{BatchRequest, Client, NewSealedBatch};

# async fn run() -> trusted_router::Result<()> {
let client = Client::new(std::env::var("TRUSTEDROUTER_API_KEY").unwrap())?;
let body = json!({"messages": [{"role": "user", "content": "hi"}]});
let batch = NewSealedBatch::new(
    "/v1/chat/completions",
    "meta-llama/llama-3.3-70b-instruct",
    [BatchRequest::new("a", body)],
    "orders-2026-12.sealed.json", // the job is kept here
);
let job = client.batches().create(batch).await?;
job.wait(Duration::from_secs(26 * 3600)).await?;
let mut results = job.results(); // verified and opened, in request order
while let Some(result) = results.try_next().await? {
    println!("{:?} {} {}", result.custom_id, result.response, result.error);
}
# Ok(()) }
```

The [guide in the repository](https://github.com/Lore-Hex/trusted-router-rust#encrypted-batches)
says what the job file is, what each call checks, what stays visible to the service's
operator, and how an order in the Pool is made.

## More

See the [repository README](https://github.com/Lore-Hex/trusted-router-rust) for
the complete guide and C ABI.

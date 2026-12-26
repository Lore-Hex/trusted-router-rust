//! The requests of sealed batches as they go out: each one once, to the API host
//! that the client was made with, over connections of their own. Nothing here
//! sends a request again, and no other host is tried.
//!
//! An HTTP client that the caller handed to the SDK is not used. It may follow
//! redirects, go through a proxy or add headers of its own, and the SDK can neither
//! see nor change that. What the caller set for the SDK's own connections counts
//! here too: root certificates, addresses of host names, headers and the time that
//! an attempt has.

use super::call::{Answer, Outside, Reply, Request, Waiting};
use crate::client::{owned_http_builder, CallOptions, Client};
use crate::transport::policy::parse_retry_after;
use crate::{Error, Result};
use http::header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE};
use http::Method;
use std::future::Future;
use std::io;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

/// The most time that the whole answer to `GET /sealing-key` may take.
const KEY_TIME: Duration = Duration::from_secs(60);

/// Headers that say how a message is framed or where it goes. They belong to the
/// connection, so none of the client's own is taken over.
const OF_THE_CONNECTION: [&str; 10] = [
    "accept-encoding",
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(super) struct Live {
    client: Client,
    /// For creates and reads. A proxy that the environment names passes the
    /// encrypted connection on, as for the SDK's other requests.
    api: OnceLock<reqwest::Client>,
    /// For the sealing key, which is fetched without any proxy.
    direct: OnceLock<reqwest::Client>,
}

impl Live {
    pub(super) fn new(client: Client) -> Self {
        Self {
            client,
            api: OnceLock::new(),
            direct: OnceLock::new(),
        }
    }

    /// The connections of one kind, made when they are first needed. None is kept
    /// open for the next request, and only HTTP/1.1 is spoken, so that no part of
    /// `reqwest` has a reason to send a request a second time. Neither does it
    /// decode an answer, whatever features another package turns on in it.
    fn connections(&self, request: &Request) -> Result<reqwest::Client> {
        let kept = match request {
            Request::SealingKey => &self.direct,
            Request::Create(_) | Request::Read { .. } => &self.api,
        };
        if let Some(made) = kept.get() {
            return Ok(made.clone());
        }
        let own = &self.client.owned_transport;
        let mut builder = owned_http_builder(&own.root_certificate_pems, &own.host_resolutions)?
            .http1_only()
            .pool_max_idle_per_host(0)
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate();
        if matches!(request, Request::SealingKey) {
            builder = builder.no_proxy();
        }
        let made = builder
            .build()
            .map_err(|error| Error::InvalidConfiguration(error.to_string()))?;
        Ok(kept.get_or_init(|| made).clone())
    }

    /// The batch routes and `/sealing-key` are at the API host's root.
    fn url(&self, path: &str) -> Result<Url> {
        let mut url = self.client.api_base_url.clone();
        // A name or a password in the URL could take the place of the batch's owner.
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::InvalidConfiguration(
                "sealed batches need an inference base URL without user information".to_owned(),
            ));
        }
        let base = url.path();
        let root = base
            .strip_suffix("/v1/")
            .unwrap_or(base.trim_end_matches('/'));
        let whole = format!("{root}{path}");
        url.set_path(&whole);
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    /// The client's own headers, with its API key and its workspace. The key takes
    /// the place of any other credential, since a batch belongs to it.
    fn headers(&self) -> Result<HeaderMap> {
        let mut headers = self.client.request_headers(&CallOptions::default(), None)?;
        for name in OF_THE_CONNECTION {
            headers.remove(name);
        }
        if self
            .client
            .api_key
            .as_deref()
            .is_some_and(|key| !key.is_empty())
        {
            headers.remove("x-api-key");
        }
        Ok(headers)
    }

    fn message(&self, request: &Request) -> Result<reqwest::Request> {
        let json = HeaderValue::from_static("application/json");
        let own = |value: &str| {
            HeaderValue::from_str(value)
                .map_err(|error| Error::InvalidConfiguration(error.to_string()))
        };
        let (method, path, mut headers) = match request {
            // Nothing of the client's goes with it.
            Request::SealingKey => {
                let identity = HeaderValue::from_static("identity");
                let headers = HeaderMap::from_iter([(ACCEPT_ENCODING, identity)]);
                (Method::GET, "/sealing-key".to_owned(), headers)
            }
            Request::Create(_) => {
                let mut headers = self.headers()?;
                headers.insert(CONTENT_TYPE, json.clone());
                (Method::POST, "/api/beta/batches".to_owned(), headers)
            }
            Request::Read {
                batch_id,
                header,
                enc,
            } => {
                let mut headers = self.headers()?;
                headers.insert("tr-sealed-header", own(header)?);
                headers.insert("tr-sealed-enc", own(enc)?);
                let path = format!("/api/beta/batches/{batch_id}");
                (Method::GET, path, headers)
            }
        };
        headers.insert(ACCEPT, json);
        let mut message = reqwest::Request::new(method, self.url(&path)?);
        *message.headers_mut() = headers;
        if let Request::Create(body) = request {
            *message.body_mut() = Some(body.clone().into());
        }
        Ok(message)
    }

    /// Sends one request and reads its answer, up to the first bytes beyond what is
    /// of use. The client's own time for an attempt bounds the wait for the answer
    /// and then each wait for more of it.
    async fn exchange(&self, request: &Request) -> Reply {
        let time = self.client.timeout.filter(|time| !time.is_zero());
        let made = self.connections(request).and_then(|connections| {
            let message = self.message(request)?;
            Ok(connections.execute(message))
        });
        // The client's settings were looked at before (see `usable`).
        let sent = made.map_err(|_| "a request that cannot be made")?;
        let mut response = within(time, sent).await?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        // Of an answer without the key nothing more is of use.
        if status == 200 || !matches!(request, Request::SealingKey) {
            while let Some(chunk) = within(time, response.chunk()).await? {
                body.extend_from_slice(&chunk);
                if body.len() > request.limit() {
                    break;
                }
            }
        }
        Ok(Answer {
            status,
            retry_after: parse_retry_after(response.headers()),
            body,
        })
    }
}

async fn within<T>(
    time: Option<Duration>,
    work: impl Future<Output = reqwest::Result<T>>,
) -> std::result::Result<T, String> {
    let done = match time {
        Some(time) => match tokio::time::timeout(time, work).await {
            Ok(done) => done,
            Err(_) => return Err("timeout".to_owned()),
        },
        None => work.await,
    };
    done.map_err(|error| failure_of(&error))
}

/// The kind of a failure, in words that quote nothing of it.
fn failure_of(error: &reqwest::Error) -> String {
    let step = if error.is_connect() {
        "connect"
    } else if error.is_body() || error.is_decode() {
        "body"
    } else {
        "exchange"
    };
    let mut link = std::error::Error::source(error);
    while let Some(cause) = link {
        if let Some(cause) = cause.downcast_ref::<io::Error>() {
            return format!("{step}: {:?}", cause.kind());
        }
        link = cause.source();
    }
    step.to_owned()
}

impl Outside for Live {
    fn usable(&self) -> Result<()> {
        self.url("/")?;
        self.headers()?;
        self.connections(&Request::SealingKey).map(|_| ())
    }

    fn ask<'a>(&'a self, request: &'a Request) -> Waiting<'a, Reply> {
        Box::pin(async move {
            let exchange = self.exchange(request);
            if !matches!(request, Request::SealingKey) {
                return exchange.await;
            }
            match tokio::time::timeout(KEY_TIME, exchange).await {
                Ok(reply) => reply,
                Err(_) => Err("timeout".to_owned()),
            }
        })
    }

    fn api_key(&self) -> Option<&str> {
        self.client.api_key.as_deref().filter(|key| !key.is_empty())
    }

    fn clock(&self) -> u64 {
        // A clock before 1970 is one at which no evidence counts.
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.map_or(0, |now| now.as_secs())
    }

    fn elapsed(&self) -> Duration {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        START.elapsed()
    }

    fn pause(&self, time: Duration) -> Waiting<'_, ()> {
        Box::pin(tokio::time::sleep(time))
    }
}

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::option_option,
    reason = "Test assertions and fixture construction deliberately fail loudly"
)]
//! How long each call waits for a server that takes the connection and says nothing. The
//! clock is tokio's paused one, which goes on to the next deadline whenever nothing else
//! can happen, so an hour passes at once.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use futures_util::StreamExt;
use http::Method;
use serde_json::{json, Value};
use tokio::time::Instant;
use trusted_router::{
    CallOptions, ChatRequest, Client, ClientBuilder, EmbeddingsRequest, Error, MessagesRequest,
    Plane, ResponsesRequest, DEFAULT_ANSWER_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};

const HOUR: Duration = Duration::from_secs(3600);
const TWO_MINUTES: Duration = Duration::from_secs(120);
const ANSWERS: [&str; 3] = ["chat_completions", "responses", "messages"];

/// The time that the call takes to give up, with a timeout of the client and one of the call.
async fn patience(
    name: &str,
    client: Option<Option<Duration>>,
    call: Option<Duration>,
) -> Duration {
    let builder = Client::builder().max_retries(0);
    let builder = match client {
        Some(timeout) => builder.timeout(timeout),
        None => builder,
    };
    let (waited, error) = failure(name, builder, call).await;
    assert!(matches!(error, Error::Timeout(_)), "{name}: {error:?}");
    waited
}

/// The time that the call takes to fail, in whole seconds, and its error.
async fn failure(name: &str, builder: ClientBuilder, call: Option<Duration>) -> (Duration, Error) {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    failure_at(silent.local_addr().unwrap(), name, builder, call).await
}

async fn failure_at(
    address: SocketAddr,
    name: &str,
    builder: ClientBuilder,
    call: Option<Duration>,
) -> (Duration, Error) {
    let base = format!("http://{address}/v1");
    let client = builder
        .api_key("sk-test")
        .api_base_url(&base)
        .control_base_url(&base)
        .build()
        .unwrap();
    let call_options = CallOptions {
        timeout: call,
        ..CallOptions::default()
    };
    let started = Instant::now();
    let error = match name {
        "chat_completions" => {
            let mut request = ChatRequest::new("m", Vec::new());
            request.call_options = call_options;
            client.chat_completions(request).await.err()
        }
        "responses" => {
            let mut request = ResponsesRequest::text("m", "hi");
            request.call_options = call_options;
            client.responses(request).await.err()
        }
        "messages" => {
            let request = MessagesRequest {
                model: "m".to_owned(),
                messages: Vec::new(),
                max_tokens: 1,
                system: None,
                provider: None,
                extra: BTreeMap::new(),
                call_options,
            };
            client.messages(request).await.err()
        }
        "embeddings" => {
            let request = EmbeddingsRequest {
                model: "m".to_owned(),
                input: "hi".into(),
                provider: None,
                extra: BTreeMap::new(),
                call_options,
            };
            client.embeddings(request).await.err()
        }
        "responses_input_tokens" => {
            let mut request = ResponsesRequest::text("m", "hi");
            request.call_options = call_options;
            client.responses_input_tokens(request).await.err()
        }
        "chat_completions_stream" => {
            let mut request = ChatRequest::new("m", Vec::new());
            request.call_options = call_options;
            match client.chat_completions_stream(request).await {
                Ok(mut events) => events.next().await.unwrap().err(),
                Err(error) => Some(error),
            }
        }
        "responses_stream" => {
            let mut request = ResponsesRequest::text("m", "hi");
            request.call_options = call_options;
            match client.responses_stream(request).await {
                Ok(mut events) => events.next().await.unwrap().err(),
                Err(error) => Some(error),
            }
        }
        "request" => client
            .request::<Value>(
                Plane::Inference,
                Method::POST,
                "/messages",
                Some(json!({})),
                call_options,
            )
            .await
            .err(),
        _ => panic!("{name}"),
    };
    let waited = Duration::from_secs(started.elapsed().as_secs());
    (waited, error.unwrap())
}

#[tokio::test(start_paused = true)]
async fn a_whole_answer_may_take_an_hour() {
    assert_eq!(DEFAULT_ANSWER_TIMEOUT, HOUR);
    for name in ANSWERS {
        assert_eq!(patience(name, None, None).await, HOUR, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_timeout_that_was_set_counts() {
    let seven = Duration::from_secs(7);
    let nine = Duration::from_secs(9);
    for name in ANSWERS {
        assert_eq!(
            patience(name, Some(Some(seven)), None).await,
            seven,
            "{name}"
        );
        assert_eq!(patience(name, None, Some(nine)).await, nine, "{name}");
        assert_eq!(
            patience(name, Some(Some(seven)), Some(nine)).await,
            nine,
            "{name}"
        );
        assert_eq!(patience(name, Some(None), Some(nine)).await, nine, "{name}");
        // The default's number, but asked for.
        for (client, call) in [(Some(Some(TWO_MINUTES)), None), (None, Some(TWO_MINUTES))] {
            assert_eq!(patience(name, client, call).await, TWO_MINUTES, "{name}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_callers_own_http_client_keeps_its_timeout() {
    for name in ANSWERS {
        let theirs = reqwest::Client::builder()
            .timeout(Duration::from_secs(11))
            .build()
            .unwrap();
        let builder = Client::builder().max_retries(0).http_client(theirs);
        let (waited, _) = failure(name, builder, None).await;
        assert_eq!(waited, Duration::from_secs(11), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn each_attempt_may_take_an_hour() {
    for name in ANSWERS {
        let (waited, _) = failure(name, Client::builder().max_retries(2), None).await;
        assert!(
            waited >= 3 * HOUR && waited < 3 * HOUR + TWO_MINUTES,
            "{name}: {waited:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn no_timeout_means_none() {
    for name in ANSWERS {
        for (client, call) in [(Some(None), None), (None, Some(Duration::ZERO))] {
            let waiting = tokio::time::timeout(24 * HOUR, patience(name, client, call)).await;
            assert!(waiting.is_err(), "{name} gave up after {waiting:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn other_calls_and_streams_keep_their_limit() {
    for name in [
        "embeddings",
        "responses_input_tokens",
        "chat_completions_stream",
        "responses_stream",
        "request",
    ] {
        assert_eq!(patience(name, None, None).await, TWO_MINUTES, "{name}");
    }
    assert_eq!(DEFAULT_REQUEST_TIMEOUT, TWO_MINUTES);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_has_begun_may_be_silent_for_as_long() {
    let begun = [
        ("chat_completions", HOUR),
        ("responses", HOUR),
        ("messages", HOUR),
        ("embeddings", TWO_MINUTES),
        ("chat_completions_stream", TWO_MINUTES),
        ("responses_stream", TWO_MINUTES),
    ];
    for (name, limit) in begun {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        // The clock stands still while this thread works.
        let connection = tokio::task::spawn_blocking(move || {
            let (mut socket, _) = server.accept().unwrap();
            assert_ne!(socket.read(&mut [0; 8192]).unwrap(), 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 9\r\n\r\n")
                .unwrap();
            socket
        });
        let builder = Client::builder().max_retries(0);
        let (waited, error) = failure_at(address, name, builder, None).await;
        assert!(matches!(error, Error::Timeout(_)), "{name}: {error:?}");
        assert_eq!(waited, limit, "{name}");
        drop(connection.await.unwrap());
    }
}

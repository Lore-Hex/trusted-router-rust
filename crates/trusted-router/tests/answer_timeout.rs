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
use std::net::TcpListener;
use std::time::Duration;

use tokio::time::Instant;
use trusted_router::{
    CallOptions, ChatRequest, Client, EmbeddingsRequest, Error, MessagesRequest, ResponsesRequest,
    DEFAULT_ANSWER_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};

const HOUR: Duration = Duration::from_secs(3600);
const ANSWERS: [&str; 3] = ["chat_completions", "responses", "messages"];

/// The time that the call takes to give up, with a timeout of the client and one of the call.
async fn patience(
    name: &str,
    client: Option<Option<Duration>>,
    call: Option<Duration>,
) -> Duration {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/v1", silent.local_addr().unwrap());
    let mut builder = Client::builder()
        .api_key("sk-test")
        .api_base_url(&base)
        .control_base_url(&base)
        .max_retries(0);
    if let Some(timeout) = client {
        builder = builder.timeout(timeout);
    }
    let client = builder.build().unwrap();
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
            client.chat_completions_stream(request).await.err()
        }
        _ => panic!("{name}"),
    };
    assert!(
        matches!(error, Some(Error::Timeout(_))),
        "{name}: {error:?}"
    );
    Duration::from_secs(started.elapsed().as_secs())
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
        assert_eq!(
            patience(name, Some(Some(DEFAULT_REQUEST_TIMEOUT)), None).await,
            DEFAULT_REQUEST_TIMEOUT,
            "{name}"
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
    ] {
        assert_eq!(
            patience(name, None, None).await,
            DEFAULT_REQUEST_TIMEOUT,
            "{name}"
        );
    }
}

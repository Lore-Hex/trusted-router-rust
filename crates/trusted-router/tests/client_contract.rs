#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::as_conversions,
    reason = "Test assertions and fixture construction deliberately fail loudly"
)]
#![allow(
    missing_docs,
    reason = "Integration test helpers are not public SDK API"
)]

use futures_util::StreamExt;
use http::Method;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "blocking")]
use trusted_router::BlockingClient;
use trusted_router::{
    AttestationPolicy, AttestationVerificationOptions, BroadcastDestination, CallOptions,
    ChatMessage, ChatRequest, Client, DocumentVerificationOptions, ErrorKind, ModelFilters, Plane,
    ProviderPreferences, ResponsesRequest,
};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn client(server: &MockServer) -> Client {
    Client::builder()
        .api_key("sk-test")
        .workspace_id("workspace-default")
        .api_base_url(format!("{}/inference/v1", server.uri()))
        .control_base_url(format!("{}/control/v1", server.uri()))
        .max_retries(0)
        .build()
        .unwrap()
}

/// A description can end in a log.
#[test]
fn no_description_has_an_api_key_or_a_value_of_the_given_headers_in_it() {
    let private = ["for", "nobody", "else"].join(" ");
    let mut defaults = http::HeaderMap::new();
    defaults.insert("x-default", private.parse().unwrap());
    let http = reqwest::Client::builder()
        .default_headers(defaults)
        .build()
        .unwrap();
    let url = format!(
        "http://user:{}@127.0.0.1:1/v1?q={0}",
        private.replace(' ', "-")
    );
    let builder = Client::builder()
        .api_key(&private)
        .header("x-team", &private)
        .api_base_url(&url)
        .control_base_url(&url)
        .telemetry(true)
        .http_client(http);
    let mut request = ChatRequest::user("unit/model", "Hello.");
    request.call_options = CallOptions {
        api_key: Some(private.clone()),
        headers: [("x-team".to_owned(), private.clone())].into(),
        ..CallOptions::default()
    };
    let options = &request.call_options;
    let client = builder.clone().build().unwrap();
    #[cfg(feature = "blocking")]
    let blocking = BlockingClient::from_builder(builder.clone()).unwrap();
    for shown in [
        format!("{builder:?} {builder:#?}"),
        format!("{client:?} {client:#?}"),
        #[cfg(feature = "blocking")]
        format!("{blocking:?} {blocking:#?}"),
        format!("{options:?} {options:#?}"),
        format!("{request:?} {request:#?}"),
    ] {
        assert!(!shown.contains("nobody"), "{shown}");
        assert_eq!(shown.matches("api_key: set").count(), 2, "{shown}");
        assert_eq!(shown.matches("\"x-team\"").count(), 2, "{shown}");
    }
    for shown in [format!("{builder:?}"), format!("{client:?}")] {
        assert!(shown.contains("\"http://127.0.0.1:1/v1"), "{shown}");
    }
    let without = CallOptions::default();
    assert!(format!("{without:?}").contains("api_key: not set"));
    let none = CallOptions {
        api_key: Some(String::new()),
        ..without
    };
    assert!(format!("{none:?}").contains("api_key: empty"));
}

/// The caller's HTTP client can have credentials in its headers, and an address in itself.
#[test]
fn no_description_has_a_given_http_client_or_a_credential_of_an_address_in_it() {
    let private = ["for", "nobody", "else"].join("-");
    let mut defaults = http::HeaderMap::new();
    defaults.insert("x-default", private.parse().unwrap());
    let http = reqwest::Client::builder()
        .default_headers(defaults)
        .build()
        .unwrap();
    assert!(format!("{http:?}").contains(&private));
    let url = format!("http://user:{private}@127.0.0.1:1/keys?q={private}");
    let live = AttestationVerificationOptions {
        policy: AttestationPolicy::default(),
        nonce_hex: None,
        tls_certificate_der: None,
        tls_exporter: Some(private.clone().into_bytes()),
        jwks: None,
        jwks_url: Some(url.clone()),
        http_client: Some(http.clone()),
    };
    let document = DocumentVerificationOptions {
        policy: AttestationPolicy::default(),
        nonce_hex: "00".repeat(16),
        jwks: None,
        jwks_url: Some(url),
        http_client: Some(http),
    };
    let destination: BroadcastDestination = serde_json::from_value(json!({
        "id": "unit", "type": "webhook",
        "endpoint": format!("https://user:{private}@hooks.example:8443/{private}?q={private}"),
    }))
    .unwrap();
    let numbers = format!("{:?}", private.as_bytes()).replace(['[', ']', ' '], "");
    for (shown, part) in [
        (format!("{live:?} {live:#?}"), "\"http://127.0.0.1:1/keys\""),
        (format!("{live:?} {live:#?}"), "has_tls_exporter: true"),
        (format!("{live:?} {live:#?}"), "has_http_client: true"),
        (
            format!("{document:?} {document:#?}"),
            "\"http://127.0.0.1:1/keys\"",
        ),
        (
            format!("{document:?} {document:#?}"),
            "has_http_client: true",
        ),
        (
            format!("{destination:?} {destination:#?}"),
            "\"https://hooks.example:8443\"",
        ),
    ] {
        let dense: String = shown.split_whitespace().collect();
        assert!(
            !shown.contains("nobody") && !dense.contains(&numbers),
            "{shown}"
        );
        assert_eq!(shown.matches(part).count(), 2, "{part}: {shown}");
    }
}

#[tokio::test]
async fn routes_inference_and_control_to_separate_planes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/inference/v1/chat/completions"))
        .and(header("authorization", "Bearer sk-test"))
        .and(header("x-trustedrouter-workspace", "workspace-default"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chat_1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "PONG"}}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/control/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let chat = client
        .chat_completions(ChatRequest::user("trustedrouter/auto", "ping"))
        .await
        .unwrap();
    assert_eq!(chat.choices[0].message.text_content(), Some("PONG"));
    let models = client.models(ModelFilters::default()).await.unwrap().data;
    assert!(models.is_empty(), "{models:?}");
}

#[tokio::test]
async fn per_call_workspace_and_idempotency_are_headers_not_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/inference/v1/chat/completions"))
        .and(header("x-trustedrouter-workspace", "workspace-call"))
        .and(header("idempotency-key", "request-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chat_1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]
        })))
        .mount(&server)
        .await;
    let mut request = ChatRequest::user("trustedrouter/auto", "hello");
    request.call_options.workspace_id = Some("workspace-call".to_owned());
    request.call_options.idempotency_key = Some("request-123".to_owned());
    client(&server).chat_completions(request).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert!(body.get("workspace_id").is_none());
    assert!(body.get("idempotency_key").is_none());
}

#[tokio::test]
async fn explicit_empty_overrides_suppress_credentials() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/control/v1/credits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"total": "0"}})))
        .mount(&server)
        .await;
    client(&server)
        .credits(CallOptions {
            api_key: Some(String::new()),
            workspace_id: Some(String::new()),
            ..CallOptions::default()
        })
        .await
        .unwrap();
    let request = &server.received_requests().await.unwrap()[0];
    assert!(!request.headers.contains_key("authorization"));
    assert!(!request.headers.contains_key("x-trustedrouter-workspace"));
}

#[tokio::test]
async fn rejects_absolute_and_scheme_relative_request_paths() {
    let server = MockServer::start().await;
    let client = client(&server);
    for malicious in [
        "https://attacker.test/steal",
        "//attacker.test/steal",
        "models",
    ] {
        let error = client
            .request::<Value>(
                Plane::Control,
                Method::GET,
                malicious,
                None,
                CallOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidConfiguration);
    }
    let requests = server.received_requests().await.unwrap();
    assert!(requests.is_empty(), "{requests:?}");
}

#[tokio::test]
async fn preserves_actionable_provider_error_fields() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/control/v1/providers"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({
            "error": {
                "message": "quota exceeded", "layer": "provider", "source": "upstream",
                "provider": "example", "request_id": "req_123"
            }
        })))
        .mount(&server)
        .await;
    let error = client(&server).providers().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RateLimit);
    let api = error.api_error().unwrap();
    assert_eq!(api.layer.as_deref(), Some("provider"));
    assert_eq!(api.source.as_deref(), Some("upstream"));
    assert_eq!(api.provider.as_deref(), Some("example"));
    assert_eq!(api.request_id.as_deref(), Some("req_123"));
}

#[tokio::test]
async fn retries_retryable_status_then_succeeds() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    Mock::given(method("GET"))
        .and(path("/control/v1/providers"))
        .respond_with(move |_request: &Request| {
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(503).set_body_json(json!({"error": {"message": "retry"}}))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({"data": []}))
            }
        })
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_base_url(format!("{}/inference/v1", server.uri()))
        .control_base_url(format!("{}/control/v1", server.uri()))
        .max_retries(1)
        .build()
        .unwrap();
    let providers = client.providers().await.unwrap().data;
    assert!(providers.is_empty(), "{providers:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn model_filters_are_encoded_without_hand_built_query_strings() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/control/v1/models"))
        .and(query_param("open_weights", "true"))
        .and(query_param("provider[jurisdiction]", "us"))
        .and(query_param("provider[region]", "eu"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .expect(1)
        .mount(&server)
        .await;
    client(&server)
        .models(ModelFilters {
            open_weights: Some(true),
            provider_jurisdiction: Some("us".to_owned()),
            provider_region: Some("eu".to_owned()),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn privacy_filters_serialize_as_hard_requirements() {
    let verified = ProviderPreferences::verified();
    assert_eq!(verified.min_privacy.as_deref(), Some("verified"));
    assert_eq!(verified.data_collection.as_deref(), Some("deny"));
    let preferences = ProviderPreferences::confidential();
    assert_eq!(preferences.min_privacy.as_deref(), Some("confidential"));
    assert_eq!(preferences.data_collection.as_deref(), Some("deny"));
    let zdr = serde_json::to_value(ProviderPreferences::zdr()).unwrap();
    assert_eq!(zdr["min_privacy"], "zdr");
    assert_eq!(zdr["data_collection"], "deny");

    let advanced = ProviderPreferences {
        usage: Some("credits".to_owned()),
        quantizations: vec!["fp8".to_owned()],
        max_price: [
            ("prompt".to_owned(), json!(1.25)),
            ("completion".to_owned(), json!(4.5)),
        ]
        .into_iter()
        .collect(),
        ..ProviderPreferences::default()
    };
    let advanced = serde_json::to_value(advanced).unwrap();
    assert_eq!(advanced["usage"], "credits");
    assert_eq!(advanced["quantizations"], json!(["fp8"]));
    assert_eq!(
        advanced["max_price"],
        json!({"prompt": 1.25, "completion": 4.5})
    );
}

#[tokio::test]
async fn chat_and_responses_streams_parse_sse_and_done() {
    let server = MockServer::start().await;
    let chat_body = concat!(
        "data: {\"id\":\"chunk_1\",\"choices\":[{\"delta\":{\"content\":\"PO\"}}]}\n\n",
        "data: {\"id\":\"chunk_1\",\"choices\":[{\"delta\":{\"content\":\"NG\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/inference/v1/chat/completions"))
        .and(body_json(json!({
            "model": "trustedrouter/fast",
            "messages": [{"role": "user", "content": "ping"}],
            "stream": true,
            "stream_options": {"include_usage": true}
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_raw(chat_body, "text/event-stream"),
        )
        .mount(&server)
        .await;
    let mut stream = client(&server)
        .chat_completions_text(ChatRequest::new(
            "trustedrouter/fast",
            vec![ChatMessage::user("ping")],
        ))
        .await
        .unwrap();
    let mut text = String::new();
    while let Some(delta) = stream.next().await {
        text.push_str(&delta.unwrap());
    }
    assert_eq!(text, "PONG");

    Mock::given(method("POST"))
        .and(path("/inference/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(
                    "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\ndata: [DONE]\n\n",
                    "text/event-stream",
                ),
        )
        .mount(&server)
        .await;
    let mut events = client(&server)
        .responses_stream(ResponsesRequest::text("trustedrouter/fast", "ping"))
        .await
        .unwrap();
    assert_eq!(
        events.next().await.unwrap().unwrap().event,
        "response.created"
    );
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn zero_timeout_disables_sdk_deadline() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/control/v1/providers"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(20))
                .set_body_json(json!({"data": []})),
        )
        .mount(&server)
        .await;
    let client = Client::builder()
        .control_base_url(format!("{}/control/v1", server.uri()))
        .timeout(Some(Duration::from_millis(1)))
        .max_retries(0)
        .build()
        .unwrap();
    let value: Value = client
        .request(
            Plane::Control,
            Method::GET,
            "/providers",
            None,
            CallOptions {
                timeout: Some(Duration::ZERO),
                ..CallOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(value, json!({"data": []}));
}

#[tokio::test]
async fn header_layers_preserve_values_and_suppress_workspace() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let client = Client::builder()
        .api_base_url(format!("{}/v1", server.uri()))
        .header("X-Multi", "default-one")
        .header("x-multi", "default-two")
        .header("X-Only-Default", "one")
        .header("x-only-default", "two")
        .header("X-TrustedRouter-Workspace", "custom-workspace")
        .build()
        .unwrap();
    let mut options = CallOptions {
        workspace_id: Some(String::new()),
        ..CallOptions::default()
    };
    options
        .headers
        .insert("X-Multi".to_owned(), "call-one".to_owned());
    options
        .headers
        .insert("x-multi".to_owned(), "call-two".to_owned());
    let _: Value = client
        .request(Plane::Inference, Method::GET, "/probe", None, options)
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    let headers = &requests[0].headers;
    assert_eq!(
        headers
            .get_all("x-multi")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["call-one", "call-two"]
    );
    assert_eq!(
        headers
            .get_all("x-only-default")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert!(!headers.contains_key("x-trustedrouter-workspace"));
}

#[tokio::test]
async fn sse_consumed_fields_reject_wrong_shapes() {
    for payload in [
        json!([]),
        json!(null),
        json!({"type": 7}),
        json!({"error": []}),
        json!({"error": {"status": "429"}}),
        json!({"error": {"status": 65536}}),
        json!({"error": {"status": -1}}),
        json!({"error": {"status": 99}}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("data: {payload}\n\ndata: [DONE]\n\n"),
                "text/event-stream",
            ))
            .mount(&server)
            .await;
        let mut stream = client(&server)
            .responses_stream(ResponsesRequest::text("test", "hello"))
            .await
            .unwrap();
        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Serialization, "{payload}");
    }
}

#[tokio::test]
async fn chat_text_rejects_malformed_consumed_fields() {
    for payload in [
        json!({"choices": {}}),
        json!({"choices": [7]}),
        json!({"choices": [{"delta": []}]}),
        json!({"choices": [{"delta": {"content": 7}}]}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("data: {payload}\n\ndata: [DONE]\n\n"),
                "text/event-stream",
            ))
            .mount(&server)
            .await;
        let mut stream = client(&server)
            .chat_completions_text(ChatRequest::user("test", "hello"))
            .await
            .unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().kind(),
            ErrorKind::Serialization,
            "{payload}"
        );
    }
}

#[tokio::test]
async fn attestation_is_fetched_from_the_api_root_without_credentials() {
    // The gateway serves /attestation beside the /v1 base path, not under it;
    // /v1/attestation is an authenticated router path that answers 401.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/inference/attestation"))
        .and(query_param("nonce", "ab".repeat(32)))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"challenged".to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/inference/attestation"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"evidence".to_vec()))
        .mount(&server)
        .await;
    let client = client(&server);
    let nonce = "ab".repeat(32);
    assert_eq!(
        client.attestation(Some(&nonce)).await.unwrap(),
        b"challenged"
    );
    assert_eq!(client.attestation(None).await.unwrap(), b"evidence");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.url.path(), "/inference/attestation");
        assert!(request.headers.get("authorization").is_none());
    }

    // A base URL without /v1 is already the API root.
    let root = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/gateway/attestation"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"evidence".to_vec()))
        .mount(&root)
        .await;
    let unversioned = Client::builder()
        .api_key("sk-test")
        .api_base_url(format!("{}/gateway", root.uri()))
        .max_retries(0)
        .build()
        .unwrap();
    assert_eq!(unversioned.attestation(None).await.unwrap(), b"evidence");
}

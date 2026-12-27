//! Batches that are not sealed: ordinary calls to the one host that keeps the batch.

use super::server::{http, Play, Server};
use crate::telemetry::reporter::RecordingSink;
use crate::{
    BatchPoolTerms, BatchRequest, ChatRequest, Client, ClientBuilder, Error, UnsealedBatch,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const KEY: &str = "unit-caller";
const ID: &str = "batch_0123456789abcdef0123456789abcdef";
const POOL_ID: &str = "batch_pool_0123456789abcdef0123456789abcdef";

/// A client whose every request goes to this server, whatever a test calls.
fn client(server: &Server) -> ClientBuilder {
    Client::builder()
        .api_key(KEY)
        .api_base_url(server.url("/v1"))
        .control_base_url(server.url("/control/v1"))
        .telemetry(true)
}

/// One answer, and the end of the connection.
fn say(status: u16, body: &Value) -> Play {
    let body = body.to_string();
    Play::Say(http(status, "connection: close\r\n", body.as_bytes()))
}

fn requests() -> Vec<BatchRequest> {
    let body = |text: &str| json!({"messages": [{"role": "user", "content": text}]});
    vec![
        BatchRequest::new("a", body("say one")),
        BatchRequest::new("b", body("say two")),
    ]
}

fn batch() -> UnsealedBatch {
    let model = "meta-llama/llama-3.3-70b-instruct";
    UnsealedBatch::new("/v1/chat/completions", model, requests())
}

fn wire() -> Value {
    json!({
        "endpoint": "/v1/chat/completions",
        "model": "meta-llama/llama-3.3-70b-instruct",
        "requests": [
            {"custom_id": "a", "body": {"messages": [{"role": "user", "content": "say one"}]}},
            {"custom_id": "b", "body": {"messages": [{"role": "user", "content": "say two"}]}},
        ],
    })
}

#[tokio::test]
async fn an_unsealed_create_says_what_it_was_given_and_no_more() {
    let answer = json!({"id": ID, "sealed": false});
    let server = Server::new((0..4).map(|_| say(200, &answer)).collect());
    let batches = client(&server)
        .workspace_id("unit-workspace")
        .build()
        .unwrap()
        .batches();
    let made = batches.create_unsealed(batch()).await.unwrap();
    assert_eq!(Value::Object(made), answer);
    // The terms go to the gateway as they are given, also those that it will not take.
    let order = BatchPoolTerms::new("85%", "24h");
    let whole = BatchPoolTerms::new("1", "\"instant\"")
        .on_deadline("cancel")
        .min_privacy("");
    for (terms, sent) in [
        (order, json!({"max_price": "85%", "finish_within": "24h"})),
        (
            whole,
            json!({
                "max_price": "1", "finish_within": "\"instant\"",
                "on_deadline": "cancel", "min_privacy": "",
            }),
        ),
    ] {
        batches.create_unsealed(batch().pool(terms)).await.unwrap();
        let mut expected = wire();
        expected["pool"] = sent;
        let last = server.sent().pop().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&last.body).unwrap(),
            expected
        );
    }
    let [first, ..] = &server.sent()[..] else {
        panic!("nothing came");
    };
    assert_eq!(first.line(), "POST /api/beta/batches HTTP/1.1");
    assert_eq!(
        serde_json::from_slice::<Value>(&first.body).unwrap(),
        wire()
    );
    assert_eq!(first.all("content-type"), ["application/json"]);
    assert_eq!(first.all("authorization"), [format!("Bearer {KEY}")]);
    assert_eq!(first.all("x-trustedrouter-workspace"), ["unit-workspace"]);
    // Nothing of it goes into telemetry, and no name asks for the same batch twice.
    for name in ["x-tr-client", "idempotency-key"] {
        assert!(first.all(name).is_empty(), "{name}");
    }
}

#[tokio::test]
async fn telemetry_sees_nothing_of_an_unsealed_batch() {
    let answers = [200, 200, 404, 404].map(|status| say(status, &json!({})));
    let server = Server::new(answers.into());
    let sink = Arc::new(RecordingSink::default());
    let mut client = client(&server).build().unwrap();
    client.telemetry_sink = Some(sink.clone());
    let batches = client.batches();
    batches.create_unsealed(batch()).await.unwrap();
    batches.retrieve_unsealed(ID).await.unwrap();
    batches.retrieve_unsealed(POOL_ID).await.unwrap_err();
    assert_eq!((server.sent().len(), sink.events().len()), (3, 0));
    // Another call of the same client is seen.
    let chat = ChatRequest::user("unit/model", "unit");
    client.chat_completions(chat).await.unwrap_err();
    assert_eq!((server.sent().len(), sink.events().len()), (4, 1));
}

#[tokio::test]
async fn an_unsealed_create_goes_out_once_whatever_becomes_of_it() {
    let busy = json!({"error": {"message": "unit"}});
    for play in [Play::Say(Vec::new()), say(503, &busy), say(429, &busy)] {
        let server = Server::new(vec![play]);
        let batches = client(&server).max_retries(3).build().unwrap().batches();
        batches.create_unsealed(batch()).await.unwrap_err();
        assert_eq!(server.sent().len(), 1);
    }
}

#[tokio::test]
async fn an_unsealed_batch_is_read_by_its_id_and_nothing_else_goes_into_the_path() {
    let server = Server::new((0..2).map(|_| say(200, &json!({"results": []}))).collect());
    let batches = client(&server).build().unwrap().batches();
    for id in [ID, POOL_ID] {
        let read = batches.retrieve_unsealed(id).await.unwrap();
        assert_eq!(Value::Object(read), json!({"results": []}));
    }
    for (sent, id) in server.sent().iter().zip([ID, POOL_ID]) {
        assert_eq!(sent.line(), format!("GET /api/beta/batches/{id} HTTP/1.1"));
        assert_eq!(sent.all("authorization"), [format!("Bearer {KEY}")]);
        for name in ["tr-sealed-header", "tr-sealed-enc", "x-tr-client"] {
            assert!(sent.all(name).is_empty(), "{name}");
        }
    }
    let wrong = [
        String::new(),
        "batch_1".to_owned(),
        format!("{ID}/"),
        format!("{ID}?a=1"),
        format!("../{ID}"),
        format!("{ID}\n"),
        ID.to_uppercase(),
        ID.replace("batch_", "batch_other_"),
    ];
    for id in wrong {
        let error = batches.retrieve_unsealed(&id).await.unwrap_err();
        assert!(
            matches!(&error, Error::InvalidConfiguration(said) if said == "not a batch id"),
            "{id:?}: {error}"
        );
    }
    assert_eq!(server.sent().len(), 2);
}

#[tokio::test]
async fn an_unsealed_batch_is_asked_for_at_the_one_host_that_made_it() {
    let busy = json!({"error": {"message": "unit"}});
    let first = Server::new(vec![say(503, &busy), say(200, &json!({"id": ID}))]);
    let other = Server::new(Vec::new());
    let mut client = client(&first).max_retries(1).build().unwrap();
    let bases = [&first, &other].map(|server| server.url("/v1/").parse().unwrap());
    client.api_base_urls = bases.to_vec();
    let read = client.batches().retrieve_unsealed(ID).await.unwrap();
    assert_eq!(read["id"], json!(ID));
    assert_eq!((first.sent().len(), other.sent().len()), (2, 0));
}

#[tokio::test]
async fn the_routes_of_unsealed_batches_are_at_the_root_of_the_api_host() {
    for (base, path) in [
        ("/v1", "/api/beta/batches"),
        ("", "/api/beta/batches"),
        ("/unit/v1/", "/unit/api/beta/batches"),
        ("/unit", "/unit/api/beta/batches"),
    ] {
        let server = Server::new(vec![say(200, &json!({}))]);
        let builder = client(&server).api_base_url(server.url(base));
        let batches = builder.build().unwrap().batches();
        batches.retrieve_unsealed(ID).await.unwrap();
        assert_eq!(server.sent()[0].line(), format!("GET {path}/{ID} HTTP/1.1"));
    }
}

#[tokio::test]
async fn what_the_gateway_says_of_an_unsealed_batch_comes_as_the_librarys_own_errors() {
    let no = json!({"error": {"message": "no such batch", "code": "batch_not_found"}});
    let server = Server::new(vec![say(404, &no), say(200, &json!([]))]);
    let batches = client(&server).build().unwrap().batches();
    let error = batches.retrieve_unsealed(ID).await.unwrap_err();
    assert_eq!(error.status_code(), Some(404));
    assert!(error.to_string().contains("no such batch"), "{error}");
    // The answer has to be an object.
    let error = batches.retrieve_unsealed(ID).await.unwrap_err();
    assert!(matches!(error, Error::Serialization(_)), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_nests_too_deep_ends_no_process() {
    let server = Server::new(Vec::new());
    let batches = client(&server)
        .timeout(Some(Duration::from_secs(5)))
        .build()
        .unwrap()
        .batches();
    let mut deep = json!(1);
    for _ in 0..100_000 {
        deep = Value::Array(vec![deep]);
    }
    let mut requests = requests();
    requests[1].body = Value::Object([("messages".to_owned(), deep)].into_iter().collect());
    let batch = UnsealedBatch::new("/v1/chat/completions", "unit", requests);
    let error = batches.create_unsealed(batch).await.unwrap_err();
    assert!(matches!(error, Error::Serialization(_)));
    assert!(
        error.to_string().contains("over 500 arrays and objects"),
        "{error}"
    );
    assert!(server.sent().is_empty());
}

#[test]
fn an_unsealed_batch_does_not_show_what_its_requests_say() {
    let shown = format!("{:?}", batch().pool(BatchPoolTerms::new("85%", "4h")));
    assert!(
        shown.contains("requests: 2") && shown.contains("85%"),
        "{shown}"
    );
    assert!(
        !shown.contains("say one") && !shown.contains("content"),
        "{shown}"
    );
}

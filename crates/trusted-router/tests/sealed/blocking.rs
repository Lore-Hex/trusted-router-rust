//! The blocking client's calls: each is the asynchronous one, over a server on this
//! machine.

use super::gateway::{Known, Sealing, World};
use super::holder::random;
use super::server::{http, Play, Sent, Server};
use super::support::{text, KeyStore};
use crate::batches::hpke::PrivateHalf;
use crate::{
    BatchRequest, BlockingClient, Client, ErrorKind, NewSealedBatch, SealedBatchEnd,
    SealedBatchErrorKind, StoredSealedBatch, UnsealedBatch,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// A client whose every request goes to this server, whatever a test calls.
fn client(server: &Server) -> BlockingClient {
    let builder = Client::builder()
        .api_key("unit-caller")
        .api_base_url(server.url("/v1"))
        .control_base_url(server.url("/control/v1"));
    BlockingClient::from_builder(builder).unwrap()
}

/// One answer, and the end of the connection.
fn say(status: u16, body: &Value) -> Play {
    let body = body.to_string();
    Play::Say(http(status, "connection: close\r\n", body.as_bytes()))
}

#[test]
fn a_blocking_client_sends_follows_and_opens_a_sealed_batch() {
    let world = World::new();
    let sealing = Sealing {
        known: Known::Sealed,
        ..Sealing::default()
    };
    let batch = world.sealed(&world.file(), sealing);
    batch.ends(true);
    let finished = batch.finished();
    let server = Server::new(vec![
        say(202, &batch.taken()),
        say(200, &batch.running()),
        say(200, &finished),
        say(200, &finished),
    ]);
    let client = client(&server);
    let batches = client.batches();
    let job = batches
        .create(StoredSealedBatch::new(world.file()))
        .unwrap();
    assert_eq!(
        (job.id(), job.job_file()),
        (batch.id(), world.file().as_path())
    );
    let suite = "x25519-hkdf-sha256-aes-256-gcm";
    assert_eq!((job.suite(), job.result_suite()), (suite, suite));
    assert!(!job.refresh().unwrap().ended);
    let status = job.wait(Duration::from_secs(60)).unwrap();
    assert!(status.ended);
    // The answers come in request order, and nothing after them.
    let mut results = job.results();
    let ids: Vec<_> = results
        .by_ref()
        .map(|result| result.unwrap().custom_id.unwrap())
        .collect();
    assert_eq!(ids, ["first", "second", "third"]);
    assert!(results.next().is_none());
    let sent = server.sent();
    let read = format!("GET /api/beta/batches/{} HTTP/1.1", batch.id());
    let lines: Vec<_> = sent.iter().map(Sent::line).collect();
    assert_eq!(
        lines,
        ["POST /api/beta/batches HTTP/1.1", &read, &read, &read]
    );
    // Another handle on the same file, and a saved answer.
    let again = batches.open(world.file()).unwrap();
    assert_eq!(again.state().unwrap(), job.state().unwrap());
    let summary = again.verify(finished.to_string()).unwrap();
    assert_eq!(
        (summary.status, summary.count),
        (SealedBatchEnd::Completed, 3)
    );
    assert_eq!(again.asynchronous().id(), batch.id());
}

#[test]
fn a_blocking_handle_shows_no_key_no_seed_and_nothing_of_an_answer() {
    let world = World::new();
    let batch = world.sealed(&world.file(), Sealing::default());
    batch.ends(true);
    let server = Server::new(vec![say(200, &batch.finished())]);
    let client = client(&server);
    let batches = client.batches();
    let job = batches.open(world.file()).unwrap();
    let mut results = job.results();
    let result = results.next().unwrap().unwrap();
    let handles = format!("{client:?} {batches:?} {job:?} {results:?} {result:?}");
    let shown = format!("{handles} {client:#?} {batches:#?} {job:#?} {results:#?} {result:#?}");
    let file: Value = serde_json::from_str(&world.folder.text("orders.sealed.json")).unwrap();
    let echo = result.response["body"]["echo"].to_string();
    let custom_id = result.custom_id.unwrap();
    let seed = text(&file["result_key"]["private_seed"]);
    for hidden in ["unit-caller", seed, &custom_id, &echo, "echo"] {
        assert!(!hidden.is_empty() && !shown.contains(hidden), "{hidden}");
    }
    // It says which job it is.
    assert!(shown.contains(batch.id()), "{shown}");
}

#[test]
fn a_blocking_call_gives_the_same_errors() {
    let world = World::new();
    let batch = world.sealed(&world.file(), Sealing::default());
    let server = Server::new(vec![say(200, &batch.running())]);
    let client = client(&server);
    let batches = client.batches();
    let job = batches.open(world.file()).unwrap();
    let mut results = job.with_read_timeout(Duration::ZERO).results();
    let error = results.next().unwrap().unwrap_err();
    assert_eq!(error.sealed_batch_error().unwrap().reason(), "not_finished");
    assert!(results.next().is_none() && results.next().is_none());
    let error = batches.open(world.folder.file("none")).unwrap_err();
    let error = error.sealed_batch_error().unwrap();
    assert_eq!(error.kind(), SealedBatchErrorKind::JobFile);
    let request = BatchRequest::new("a", json!({}));
    let taken = NewSealedBatch::new("/v1/embeddings", "unit", [request], world.file());
    let error = batches.create(taken).unwrap_err();
    assert_eq!(
        error.sealed_batch_error().unwrap().reason(),
        "job_file_exists"
    );
    assert_eq!(server.sent().len(), 1);
}

#[test]
fn a_blocking_client_opens_a_job_whose_key_is_kept_elsewhere() {
    let world = World::new();
    let key = KeyStore::new(PrivateHalf::from_seed(&random()));
    let sealing = Sealing {
        result_key: Some(&key),
        ..Sealing::default()
    };
    let batch = world.sealed(&world.file(), sealing);
    batch.ends(true);
    let server = Server::new(vec![say(200, &batch.finished())]);
    let client = client(&server);
    let job = client
        .batches()
        .open_with_result_key(world.file(), Arc::new(key))
        .unwrap();
    assert_eq!(job.results().map(Result::unwrap).count(), 3);
}

#[test]
fn a_blocking_client_makes_and_reads_an_unsealed_batch() {
    let id = "batch_0123456789abcdef0123456789abcdef";
    let answer = json!({"id": id, "sealed": false});
    let server = Server::new(vec![say(200, &answer), say(200, &answer)]);
    let client = client(&server);
    let batches = client.batches();
    let request = BatchRequest::new("a", json!({"input": "unit"}));
    let batch = UnsealedBatch::new("/v1/embeddings", "unit", [request]);
    let made = batches.create_unsealed(batch).unwrap();
    assert_eq!(batches.retrieve_unsealed(id).unwrap(), made);
    let lines = server
        .sent()
        .iter()
        .map(|sent| sent.line().to_owned())
        .collect::<Vec<_>>();
    let read = format!("GET /api/beta/batches/{id} HTTP/1.1");
    assert_eq!(lines, ["POST /api/beta/batches HTTP/1.1", &read]);
    let error = batches.retrieve_unsealed("batch_1").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidConfiguration);
}

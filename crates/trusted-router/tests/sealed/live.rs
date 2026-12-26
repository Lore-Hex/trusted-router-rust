//! The requests of sealed batches as they go out, over connections of this machine.

use super::create::until;
use super::gateway::{Known, Sealing, World};
use super::hosts::AUTHORITY;
use super::reads::refused;
use super::server::{http, Play, Sent, Server};
use crate::batches::call::{Outside, Reply, Request};
use crate::batches::error::SealedBatchErrorKind;
use crate::batches::live::Live;
use crate::batches::{trust, BatchRequest, NewSealedBatch, StoredSealedBatch};
use crate::{Client, ClientBuilder, Error, ErrorKind};
use bytes::Bytes;
use futures_util::TryStreamExt as _;
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Duration;

const KEY: &str = "unit-caller";

/// A client whose every request goes to this server, whatever a test calls.
fn client(server: &Server) -> ClientBuilder {
    Client::builder()
        .api_key(KEY)
        .api_base_url(server.url("/v1"))
        .control_base_url(server.url("/control/v1"))
        .telemetry(true)
}

fn live(builder: ClientBuilder) -> Live {
    Live::new(builder.build().unwrap())
}

fn create() -> Request {
    Request::Create(Bytes::from_static(b"{\"unit\":1}"))
}

fn read() -> Request {
    Request::Read {
        batch_id: "batch_unit".to_owned(),
        header: "aGVhZGVy".to_owned(),
        enc: "ZW5j".to_owned(),
    }
}

/// A server that answers once, what a client with these settings gives for a
/// request to it, and what the server was sent.
async fn exchange(
    answer: Vec<u8>,
    request: &Request,
    settings: impl FnOnce(ClientBuilder) -> ClientBuilder,
) -> (Reply, Vec<Sent>) {
    let server = Server::new(vec![Play::Say(answer)]);
    let reply = live(settings(client(&server))).ask(request).await;
    (reply, server.sent())
}

fn failure(reply: Reply) -> String {
    reply.map(|answer| answer.status).unwrap_err()
}

#[tokio::test]
async fn each_request_goes_out_once_with_the_clients_headers_or_with_none_of_them() {
    let settings = |builder: ClientBuilder| {
        builder
            .workspace_id("unit-workspace")
            .header("x-unit", "1")
            .header("Accept", "text/plain")
            .header("content-type", "text/plain")
            .header("x-api-key", "another")
            .header("authorization", "Bearer another")
            .header("x-tr-client", "unit")
            .header("Host", "elsewhere.test")
            .header("transfer-encoding", "chunked")
            .header("Accept-Encoding", "gzip")
            .header("tr-sealed-enc", "unit")
    };
    let answer = || http(200, "", b"{}");
    let (reply, sent) = exchange(answer(), &create(), settings).await;
    assert_eq!(reply.unwrap().body, b"{}");
    let [request] = &sent[..] else {
        panic!("{}", sent.len());
    };
    assert_eq!(request.line(), "POST /api/beta/batches HTTP/1.1");
    assert_eq!(request.body, b"{\"unit\":1}");
    assert_eq!(request.all("content-type"), ["application/json"]);
    assert_eq!(request.all("accept"), ["application/json"]);
    assert_eq!(request.all("authorization"), [format!("Bearer {KEY}")]);
    let names = [
        "accept",
        "authorization",
        "content-length",
        "content-type",
        "host",
        "tr-sealed-enc",
        "user-agent",
        "x-trustedrouter-workspace",
        "x-unit",
    ];
    assert_eq!(request.names(), names);
    assert!(request.all("host")[0].starts_with("127.0.0.1:"));

    let (reply, sent) = exchange(answer(), &read(), settings).await;
    assert_eq!(reply.unwrap().status, 200);
    let [request] = &sent[..] else {
        panic!("{}", sent.len());
    };
    assert_eq!(request.line(), "GET /api/beta/batches/batch_unit HTTP/1.1");
    assert_eq!(request.all("tr-sealed-header"), ["aGVhZGVy"]);
    assert_eq!(request.all("tr-sealed-enc"), ["ZW5j"]);
    assert_eq!(request.all("authorization"), [format!("Bearer {KEY}")]);
    assert_eq!(request.all("x-trustedrouter-workspace"), ["unit-workspace"]);
    assert!(request.all("x-api-key").is_empty() && request.all("x-tr-client").is_empty());

    let (reply, sent) = exchange(answer(), &Request::SealingKey, settings).await;
    assert_eq!(reply.unwrap().status, 200);
    let [request] = &sent[..] else {
        panic!("{}", sent.len());
    };
    assert_eq!(request.line(), "GET /sealing-key HTTP/1.1");
    let names = ["accept", "accept-encoding", "host", "user-agent"];
    assert_eq!(request.names(), names);
    assert_eq!(request.all("accept-encoding"), ["identity"]);
}

#[tokio::test]
async fn a_client_without_a_key_sends_the_credentials_that_it_has() {
    let settings = |builder: ClientBuilder| builder.api_key("").header("x-api-key", "unit");
    let (_, sent) = exchange(http(200, "", b"{}"), &read(), settings).await;
    assert_eq!(sent[0].all("x-api-key"), ["unit"]);
    assert_eq!(sent[0].all("authorization"), Vec::<&str>::new());
}

#[tokio::test]
async fn the_routes_are_at_the_root_of_the_api_host() {
    for (base, line) in [
        ("/v1", "GET /sealing-key HTTP/1.1"),
        ("/v1/", "GET /sealing-key HTTP/1.1"),
        ("", "GET /sealing-key HTTP/1.1"),
        ("/unit/v1", "GET /unit/sealing-key HTTP/1.1"),
        ("/unit", "GET /unit/sealing-key HTTP/1.1"),
    ] {
        let server = Server::new(vec![Play::Say(http(200, "", b"{}"))]);
        let live = live(client(&server).api_base_url(server.url(base)));
        assert_eq!(live.ask(&Request::SealingKey).await.unwrap().status, 200);
        assert_eq!(server.sent()[0].line(), line, "{base}");
    }
}

#[tokio::test]
async fn each_connection_checks_the_hosts_certificate() {
    for request in [create(), read(), Request::SealingKey] {
        for (host, is_trusted) in [
            ("unit.test", true),
            ("unit.test", false),
            ("other.test", true),
        ] {
            let answer = Play::Say(http(200, "", b"{}"));
            let server = Server::secure(vec![answer], AUTHORITY.server("unit.test"));
            let port = server.address.port();
            let mut builder = Client::builder()
                .api_key(KEY)
                .api_base_url(format!("https://{host}:{port}/v1"))
                .resolve_hostname(host, server.address);
            if is_trusted {
                builder = builder.root_certificate_pem(AUTHORITY.root_pem());
            }
            let is_taken = is_trusted && host == "unit.test";
            let reply = live(builder).ask(&request).await;
            assert_eq!(reply.is_ok(), is_taken, "{host} {is_trusted}");
            assert_eq!(server.sent().len(), usize::from(is_taken));
        }
    }
}

#[tokio::test]
async fn no_redirect_is_followed() {
    for request in [create(), read(), Request::SealingKey] {
        for status in [301, 307, 308] {
            let answer = http(status, "location: /v1/elsewhere\r\n", b"");
            let (reply, sent) = exchange(answer, &request, |builder| builder).await;
            assert_eq!((reply.unwrap().status, sent.len()), (status, 1));
        }
    }
}

#[tokio::test]
async fn a_connection_that_breaks_is_no_answer_and_nothing_is_sent_again() {
    // It closes without an answer, in the middle of the head, and in the body.
    let part = http(200, "", b"{\"unit\":1}");
    for (answer, step) in [
        (Vec::new(), "exchange"),
        (part[..10].to_vec(), "exchange"),
        (part[..part.len() - 4].to_vec(), "body"),
    ] {
        for request in [create(), read(), Request::SealingKey] {
            let (reply, sent) = exchange(answer.clone(), &request, |builder| builder).await;
            let failure = failure(reply);
            assert!(failure.starts_with(step), "{step}: {failure}");
            assert!(!failure.contains("127.0.0.1"), "{failure}");
            assert_eq!(sent.len(), 1);
        }
    }
    let server = Server::new(Vec::new());
    let (address, nobody) = (server.address, live(client(&server)));
    drop(server);
    // The listener goes a moment after the server was dropped.
    while std::net::TcpStream::connect(address).is_ok() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let failure = failure(nobody.ask(&create()).await);
    assert_eq!(failure, "connect: ConnectionRefused");
}

#[tokio::test]
async fn an_answer_is_read_no_further_than_it_is_of_use() {
    let long = vec![b' '; 3 << 20];
    for (request, limit) in [(create(), 64 << 10), (Request::SealingKey, 1 << 20)] {
        assert_eq!(request.limit(), limit);
        let answer = http(200, "", &long);
        let (reply, _) = exchange(answer, &request, |builder| builder).await;
        let length = reply.unwrap().body.len();
        assert!(length > limit && length < 2 << 20, "{length}");
    }
    let answer = http(200, "", &long);
    let (reply, _) = exchange(answer, &read(), |builder| builder).await;
    assert_eq!(reply.unwrap().body.len(), long.len());
    assert!(read().limit() >= 1 << 30);
    // Of a sealing key's answer that is no key only the status is of use.
    let answer = http(503, "retry-after: 7\r\n", &long);
    let (reply, _) = exchange(answer, &Request::SealingKey, |builder| builder).await;
    assert_eq!(reply.unwrap().body.len(), 0);
}

#[tokio::test]
async fn the_servers_hint_comes_with_the_answer_and_a_coded_body_as_it_is() {
    let answer = http(503, "retry-after: 7\r\ncontent-encoding: gzip\r\n", b"unit");
    let (reply, _) = exchange(answer, &create(), |builder| builder).await;
    let answer = reply.unwrap();
    assert_eq!(
        (answer.status, answer.body.as_slice()),
        (503, b"unit".as_slice())
    );
    assert_eq!(answer.retry_after, Some(Duration::from_secs(7)));
}

#[tokio::test]
async fn the_clients_time_for_an_attempt_bounds_each_wait_and_not_the_whole_answer() {
    let pause = Duration::from_millis(400);
    let whole = http(200, "", b"abcdef");
    let head = whole.len() - 6;
    let parts = || {
        let (first, rest) = whole.split_at(head);
        vec![first.to_vec(), rest[..3].to_vec(), rest[3..].to_vec()]
    };
    for (time, expected) in [
        (Some(Duration::from_secs(1)), Ok(200)),
        (Some(Duration::from_millis(150)), Err("timeout".to_owned())),
        (Some(Duration::ZERO), Ok(200)),
        (None, Ok(200)),
    ] {
        let server = Server::new(vec![Play::Slowly(pause, parts())]);
        let reply = live(client(&server).timeout(time)).ask(&create()).await;
        assert_eq!(reply.map(|answer| answer.status), expected, "{time:?}");
        assert_eq!(server.sent().len(), 1);
    }
}

/// The clock stands still from when the request has come, and goes on by itself when
/// nothing is left but to wait.
#[tokio::test]
async fn the_sealing_key_has_a_minute_in_all_and_the_other_requests_what_the_client_allows() {
    let seconds = Duration::from_secs;
    let day = seconds(86_400);
    for (request, allowed, expected) in [
        (Request::SealingKey, None, Some(60)),
        (Request::SealingKey, Some(seconds(600)), Some(60)),
        (Request::SealingKey, Some(seconds(10)), Some(10)),
        (create(), None, None),
        (create(), Some(seconds(600)), Some(600)),
        (read(), None, None),
        (read(), Some(seconds(600)), Some(600)),
    ] {
        let server = Server::new(vec![Play::Silence]);
        let live = live(client(&server).timeout(allowed));
        let begun = tokio::time::Instant::now();
        let mut reply = live.ask(&request);
        tokio::select! {
            reply = &mut reply => panic!("it ended: {}", failure(reply)),
            () = until(|| server.sent().len() == 1) => tokio::time::pause(),
        }
        let ended = tokio::time::timeout(day, reply).await.ok();
        let waited = ended.is_some().then(|| begun.elapsed().as_secs());
        assert_eq!(waited, expected, "{allowed:?}");
        assert!(ended.is_none_or(|reply| failure(reply) == "timeout"));
        tokio::time::resume();
    }
}

#[tokio::test]
async fn a_request_goes_to_the_one_host_that_the_client_was_made_with() {
    for request in [create(), read(), Request::SealingKey] {
        let first = Server::new(vec![Play::Say(http(503, "", b""))]);
        let other = Server::new(Vec::new());
        let mut client = client(&first).max_retries(3).build().unwrap();
        let bases = [&other, &first, &other].map(|server| server.url("/v1/").parse().unwrap());
        client.api_base_urls = bases.to_vec();
        let reply = Live::new(client).ask(&request).await;
        assert_eq!(reply.unwrap().status, 503);
        assert_eq!((first.sent().len(), other.sent().len()), (1, 0));
    }
}

#[tokio::test]
async fn an_http_client_of_the_callers_takes_no_part_in_it() {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-of-the-caller", "1".parse().unwrap());
    let nowhere = reqwest::Proxy::all("http://127.0.0.1:1").unwrap();
    let own = reqwest::Client::builder()
        .default_headers(headers)
        .proxy(nowhere)
        .build()
        .unwrap();
    for request in [create(), read(), Request::SealingKey] {
        let own = own.clone();
        let answer = http(200, "", b"{}");
        let (reply, sent) = exchange(answer, &request, |builder| builder.http_client(own)).await;
        assert_eq!(reply.unwrap().status, 200);
        assert_eq!(sent[0].all("x-of-the-caller"), Vec::<&str>::new());
    }
}

#[tokio::test]
async fn settings_that_no_request_can_be_made_with_are_named_before_anything_is_sent() {
    let server = Server::new(Vec::new());
    let host = server.address;
    for builder in [
        client(&server).api_base_url(format!("http://unit@{host}/v1")),
        client(&server).api_base_url(format!("http://unit:word@{host}/v1")),
        client(&server).api_key("unit\nkey"),
        client(&server).header("bad name", "1"),
    ] {
        let live = live(builder);
        assert_eq!(
            live.usable().unwrap_err().kind(),
            ErrorKind::InvalidConfiguration
        );
        assert_eq!(
            failure(live.ask(&create()).await),
            "a request that cannot be made"
        );
    }
    assert!(live(client(&server)).usable().is_ok());
    assert!(server.sent().is_empty());
}

/// The environment is the whole process's, so another process has the proxy in it.
#[test]
fn the_sealing_key_and_what_vouches_for_it_are_fetched_without_a_proxy_of_the_environment() {
    const URL: &str = "SEALED_BATCHES_TEST_URL";
    if let Ok(base) = std::env::var(URL) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let list = format!("{base}/list.json");
        let connections = trust::connections().unwrap().build().unwrap();
        let live = live(Client::builder().api_key(KEY).api_base_url(base));
        let status = |request| runtime.block_on(live.ask(&request)).unwrap().status;
        assert_eq!(status(Request::SealingKey), 200);
        let fetched = runtime.block_on(trust::fetch(&connections, &list, 100));
        assert_eq!(fetched.unwrap(), b"{}");
        assert_eq!(status(read()), 200);
        return;
    }
    let answer = || Play::Say(http(200, "", b"{}"));
    let server = Server::new(vec![answer(), answer()]);
    let proxy = Server::new(vec![answer()]);
    let name =
        "the_sealing_key_and_what_vouches_for_it_are_fetched_without_a_proxy_of_the_environment";
    let output = Command::new(std::env::current_exe().unwrap())
        .args([&format!("batches::tests::live::{name}"), "--exact"])
        .env(URL, server.url("/v1"))
        .env("HTTP_PROXY", proxy.url(""))
        .env("http_proxy", proxy.url(""))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let lines = |server: &Server| -> Vec<String> {
        let sent = server.sent();
        sent.iter().map(|sent| sent.line().to_owned()).collect()
    };
    let expected = ["GET /sealing-key HTTP/1.1", "GET /v1/list.json HTTP/1.1"];
    assert_eq!(lines(&server), expected);
    // Which shows that the environment had one.
    let through = format!(
        "GET {} HTTP/1.1",
        server.url("/api/beta/batches/batch_unit")
    );
    assert_eq!(lines(&proxy), [through]);
}

// --- a client's own calls ------------------------------------------------------------------

#[tokio::test]
async fn a_stored_batch_goes_from_a_client_to_the_gateway_and_is_followed() {
    let world = World::new();
    let sealing = Sealing {
        known: Known::Sealed,
        ..Sealing::default()
    };
    let batch = world.sealed(&world.file(), sealing);
    let body = fs::read(world.body()).unwrap();
    batch.ends(true);
    let answers = [
        http(202, "", batch.taken().to_string().as_bytes()),
        http(200, "", batch.running().to_string().as_bytes()),
        http(200, "", batch.finished().to_string().as_bytes()),
    ];
    let server = Server::new(answers.map(Play::Say).into());
    let batches = client(&server).build().unwrap().batches();
    let stored = StoredSealedBatch::new(world.file());
    let job = batches.create(stored).await.unwrap();
    assert_eq!(job.id(), batch.id());
    assert_eq!(world.folder.names(), ["orders.sealed.json"]);
    let status = job.refresh().await.unwrap();
    assert!(status.receipt_verified && !status.ended);
    let results: Vec<_> = job.results().try_collect().await.unwrap();
    assert_eq!(results.len(), 3);
    let sent = server.sent();
    let read = format!("GET /api/beta/batches/{} HTTP/1.1", batch.id());
    let lines: Vec<_> = sent.iter().map(Sent::line).collect();
    assert_eq!(lines, ["POST /api/beta/batches HTTP/1.1", &read, &read]);
    assert_eq!(sent[0].body, body);
}

fn new_batch(world: &World) -> NewSealedBatch {
    NewSealedBatch::new(
        "/v1/chat/completions",
        "unit/model",
        [BatchRequest::new("a", json!({}))],
        world.file(),
    )
}

/// Without the package that verifies a Sigstore bundle nothing is asked for. With it the
/// gateway is asked for its key, and here it has none.
#[tokio::test]
async fn a_new_batch_without_the_package_or_without_a_key_ends_there_and_leaves_no_file() {
    let no_key = Play::Say(http(200, "", b"{}"));
    let (world, server) = (World::new(), Server::new(vec![no_key]));
    let batches = client(&server).build().unwrap().batches();
    let error = refused(batches.create(new_batch(&world)).await);
    assert_eq!(error.kind(), SealedBatchErrorKind::SealingKey, "{error}");
    let found = (error.step(), error.reason(), server.sent().len());
    if cfg!(feature = "sealed-batches") {
        assert_eq!(found, (Some(1), "invalid_envelope", 1));
    } else {
        assert_eq!(found, (Some(4), "sigstore_missing", 0));
        assert!(error.to_string().contains("`sealed-batches`"), "{error}");
    }
    assert_eq!(world.folder.names(), Vec::<String>::new());
}

/// The key's own error comes first, and nothing is written or sent.
#[tokio::test]
async fn a_create_says_what_is_wrong_with_the_api_key_or_with_another_setting() {
    let server = Server::new(Vec::new());
    let (of_the_key, of_a_setting) = (ErrorKind::SealedBatch, ErrorKind::InvalidConfiguration);
    let address = format!("http://unit@{}/v1", server.address);
    let builders = || {
        [
            (of_the_key, client(&server).api_key("unit\nkey")),
            (of_the_key, client(&server).api_key("unit-caller\n")),
            (
                of_the_key,
                client(&server).api_key("unit\nkey").header("bad name", "1"),
            ),
            (of_a_setting, client(&server).header("bad name", "1")),
            (of_a_setting, client(&server).api_base_url(&address)),
        ]
    };
    let check = |error: Error, kind| {
        assert_eq!(error.kind(), kind, "{error}");
        assert!(!format!("{error} {error:?}").contains("unit"), "{error}");
        if kind == of_the_key {
            let error = refused::<()>(Err(error));
            let found = (error.kind(), error.reason());
            assert_eq!(found, (SealedBatchErrorKind::Format, "api_key_invalid"));
        }
    };
    for (kind, builder) in builders() {
        let world = World::new();
        let batches = builder.build().unwrap().batches();
        let error = batches.create(new_batch(&world)).await.unwrap_err();
        check(error, kind);
        assert_eq!(world.folder.names(), Vec::<String>::new());
    }
    for known in [Known::Sealed, Known::Accepted] {
        for (kind, builder) in builders() {
            let world = World::new();
            let is_accepted = matches!(known, Known::Accepted);
            let sealing = Sealing {
                known,
                ..Sealing::default()
            };
            let batch = world.sealed(&world.file(), sealing);
            let files = || -> Vec<_> {
                let names = world.folder.names().into_iter();
                names.map(|name| world.folder.text(&name)).collect()
            };
            let before = files();
            let batches = builder.build().unwrap().batches();
            let stored = StoredSealedBatch::new(world.file()).timeout(Duration::ZERO);
            match batches.create(stored).await {
                // Nothing goes out for that one.
                Ok(job) => assert_eq!((job.id(), is_accepted), (batch.id(), true)),
                Err(error) => {
                    assert!(!is_accepted, "{error}");
                    check(error, kind);
                }
            }
            assert_eq!(files(), before);
        }
    }
    assert!(server.sent().is_empty());
}

#[tokio::test]
async fn a_job_says_at_once_that_its_client_can_make_no_request() {
    let (world, server) = (World::new(), Server::new(Vec::new()));
    world.sealed(&world.file(), Sealing::default());
    let batches = client(&server).api_key("unit\nkey").build().unwrap();
    let job = batches.batches().open(world.file()).await.unwrap();
    let hour = Duration::from_secs(3600);
    for error in [
        job.refresh().await.unwrap_err(),
        job.wait(hour).await.unwrap_err(),
        job.results().try_next().await.unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::InvalidConfiguration, "{error}");
    }
    assert!(server.sent().is_empty());
}

// --- the time ---------------------------------------------------------------------------------

#[test]
fn the_time_of_a_call_only_goes_forward_and_the_clock_is_the_systems() {
    let live = live(Client::builder().api_key(KEY));
    let first = live.elapsed();
    std::thread::sleep(Duration::from_millis(5));
    assert!(live.elapsed() >= first + Duration::from_millis(5));
    let system = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert!(live.clock().abs_diff(system.as_secs()) <= 1);
    assert_eq!(live.api_key(), Some(KEY));
}

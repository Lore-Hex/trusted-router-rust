//! The requests of sealed batches as they go out, over connections of this machine.

use super::hosts::AUTHORITY;
use super::server::{http, Play, Sent, Server};
use crate::batches::call::{Outside, Reply, Request};
use crate::batches::live::Live;
use crate::{Client, ClientBuilder, ErrorKind};
use bytes::Bytes;
use std::process::Command;
use std::time::Duration;

const KEY: &str = "unit-caller";

fn client(server: &Server) -> ClientBuilder {
    Client::builder()
        .api_key(KEY)
        .api_base_url(server.url("/v1"))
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
    assert!(sent[0].all("authorization").is_empty());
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
    assert!(reply.unwrap().body.is_empty());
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
        assert!(sent[0].all("x-of-the-caller").is_empty());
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
fn the_sealing_key_is_fetched_without_a_proxy_of_the_environment() {
    const URL: &str = "SEALED_BATCHES_TEST_URL";
    if let Ok(base) = std::env::var(URL) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let live = live(Client::builder().api_key(KEY).api_base_url(base));
        assert_eq!(
            runtime
                .block_on(live.ask(&Request::SealingKey))
                .unwrap()
                .status,
            200
        );
        assert_eq!(runtime.block_on(live.ask(&read())).unwrap().status, 200);
        return;
    }
    let answer = || Play::Say(http(200, "", b"{}"));
    let (server, proxy) = (Server::new(vec![answer()]), Server::new(vec![answer()]));
    let name = "the_sealing_key_is_fetched_without_a_proxy_of_the_environment";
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
    assert_eq!(lines(&server), ["GET /sealing-key HTTP/1.1"]);
    // Which shows that the environment had one.
    let through = format!(
        "GET {} HTTP/1.1",
        server.url("/api/beta/batches/batch_unit")
    );
    assert_eq!(lines(&proxy), [through]);
}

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

//! A server on this machine that says exactly what a test gives it, once for each
//! connection, and keeps what it was sent.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// What the server does once it has read a request.
pub(super) enum Play {
    /// Says this and closes the connection.
    Say(Vec<u8>),
    /// Says these one after another, with this long before each.
    Slowly(Duration, Vec<Vec<u8>>),
    /// Says nothing for as long as the client is there.
    Silence,
}

/// One request as it came.
#[derive(Clone)]
pub(super) struct Sent {
    /// The request line and the header lines.
    pub(super) head: Vec<String>,
    pub(super) body: Vec<u8>,
}

impl Sent {
    pub(super) fn line(&self) -> &str {
        &self.head[0]
    }

    /// Every value of a header, in the order they came.
    pub(super) fn all(&self, name: &str) -> Vec<&str> {
        let lines = self.head[1..]
            .iter()
            .filter_map(|line| line.split_once(": "));
        lines
            .filter(|(given, _)| given.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }

    /// The names of all headers, sorted.
    pub(super) fn names(&self) -> Vec<String> {
        let lines = self.head[1..]
            .iter()
            .filter_map(|line| line.split_once(": "));
        let mut names: Vec<_> = lines.map(|(name, _)| name.to_ascii_lowercase()).collect();
        names.sort();
        names
    }
}

pub(super) struct Server {
    pub(super) address: SocketAddr,
    sent: Arc<Mutex<Vec<Sent>>>,
    done: Arc<AtomicBool>,
}

/// A connection, encrypted or not.
trait Exchange: Read + Write {}
impl<T: Read + Write> Exchange for T {}

fn read_request(stream: &mut dyn Exchange) -> Option<Sent> {
    let mut data = Vec::new();
    let mut part = [0; 4096];
    let end = loop {
        if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        match stream.read(&mut part).ok()? {
            0 => return None,
            count => data.extend_from_slice(&part[..count]),
        }
    };
    let head = String::from_utf8(data[..end].to_vec()).unwrap();
    let mut sent = Sent {
        head: head.split("\r\n").map(str::to_owned).collect(),
        body: data[end + 4..].to_vec(),
    };
    let length: usize = match sent.all("content-length")[..] {
        [] => 0,
        [length] => length.parse().unwrap(),
        _ => panic!("more than one content-length"),
    };
    while sent.body.len() < length {
        match stream.read(&mut part).ok()? {
            0 => return None,
            count => sent.body.extend_from_slice(&part[..count]),
        }
    }
    Some(sent)
}

fn play(stream: &mut dyn Exchange, play: Play) {
    let (pause, parts) = match play {
        Play::Say(all) => (Duration::ZERO, vec![all]),
        Play::Slowly(pause, parts) => (pause, parts),
        Play::Silence => {
            let _ = stream.read(&mut [0]);
            return;
        }
    };
    for part in parts {
        thread::sleep(pause);
        if stream.write_all(&part).is_err() {
            return; // the other side has gone
        }
    }
    let _ = stream.flush();
}

/// A host's certificate and its private key, in their DER forms.
pub(super) struct Identity {
    pub(super) certificate: Vec<u8>,
    pub(super) private: Vec<u8>,
}

impl Identity {
    fn config(self) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let private = PrivateKeyDer::Pkcs8(self.private.into());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(self.certificate)], private);
        Arc::new(config.unwrap())
    }
}

impl Server {
    /// Plays each of these to one connection. Any further connection is answered
    /// 500, so that a request too many is seen and not waited for.
    pub(super) fn new(plays: Vec<Play>) -> Self {
        Self::start(plays, None)
    }

    /// The same over TLS, with this identity.
    pub(super) fn secure(plays: Vec<Play>, identity: Identity) -> Self {
        Self::start(plays, Some(identity.config()))
    }

    fn start(plays: Vec<Play>, config: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, done) = (
            Arc::<Mutex<Vec<_>>>::default(),
            Arc::<AtomicBool>::default(),
        );
        let (log, over) = (Arc::clone(&sent), Arc::clone(&done));
        thread::spawn(move || {
            let mut plays = plays.into_iter();
            for stream in listener.incoming() {
                if over.load(Ordering::SeqCst) {
                    return;
                }
                let mut stream = stream.unwrap();
                let mut answer = |stream: &mut dyn Exchange| {
                    // One that ends before its request, or a client that does not
                    // trust this server, asks for nothing.
                    let Some(request) = read_request(stream) else {
                        return;
                    };
                    log.lock().unwrap().push(request);
                    let next = plays
                        .next()
                        .unwrap_or_else(|| Play::Say(http(500, "", b"")));
                    play(stream, next);
                };
                match &config {
                    None => answer(&mut stream),
                    Some(config) => {
                        let connection = ServerConnection::new(Arc::clone(config)).unwrap();
                        let mut secure = StreamOwned::new(connection, stream);
                        answer(&mut secure);
                        secure.conn.send_close_notify();
                        let _ = secure.flush();
                        stream = secure.sock;
                    }
                }
                let _ = stream.shutdown(Shutdown::Write);
            }
        });
        Self {
            address,
            sent,
            done,
        }
    }

    pub(super) fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

/// An answer in its bytes, with these further header lines.
pub(super) fn http(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let head = format!("HTTP/1.1 {status} Unit\r\ncontent-length: {length}\r\n{headers}\r\n");
    [head.as_bytes(), body].concat()
}

//! A certificate authority, a certificate log and a one-leaf transparency log, all
//! made in the test: signed lists for the check of the custody list.

use super::holder::{random, NOW};
use super::server::Identity;
use super::support::to_b64;
use crate::batches::custody::{Pair, ISSUER, SIGNER};
use crate::batches::frame::{hex, sha256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};

// --- DER ---

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let size = u16::try_from(body.len()).unwrap().to_be_bytes();
    let size = match body.len() {
        0..=127 => vec![size[1]],
        128..=255 => vec![0x81, size[1]],
        _ => vec![0x82, size[0], size[1]],
    };
    [&[tag][..], &size, &body].concat()
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, parts)
}

fn oid(text: &str) -> Vec<u8> {
    let arcs: Vec<u32> = text.split('.').map(|arc| arc.parse().unwrap()).collect();
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut digits = vec![(arc & 127) as u8];
        let mut left = arc >> 7;
        while left > 0 {
            digits.insert(0, (left & 127) as u8 | 128);
            left >>= 7;
        }
        body.extend(digits);
    }
    der(0x06, &[&body])
}

fn extension(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical {
        der(0x01, &[&[0xff]])
    } else {
        Vec::new()
    };
    sequence(&[&oid(id), &flag, &der(0x04, &[value])])
}

/// As X.509 has it: a year before 2050 has two digits.
fn time(seconds: u64) -> Vec<u8> {
    let time = time::OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).unwrap()).unwrap();
    let (year, month, day) = (time.year(), u8::from(time.month()), time.day());
    let (hour, minute, second) = time.to_hms();
    let rest = format!("{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    if year < 2050 {
        der(0x17, &[format!("{:02}{rest}", year % 100).as_bytes()])
    } else {
        der(0x18, &[format!("{year}{rest}").as_bytes()])
    }
}

fn common_name(name: &str) -> Vec<u8> {
    if name.is_empty() {
        return sequence(&[]);
    }
    let name = sequence(&[&oid("2.5.4.3"), &der(0x0c, &[name.as_bytes()])]);
    sequence(&[&der(0x31, &[&name])])
}

/// ECDSA with SHA-256.
fn algorithm() -> Vec<u8> {
    sequence(&[&oid("1.2.840.10045.4.3.2")])
}

/// With its size before it, in two bytes.
fn sized(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u16).to_be_bytes()[..], data].concat()
}

fn pem(label: &str, data: &[u8]) -> String {
    let text = to_b64(data);
    let lines: Vec<_> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    let lines = lines.join("\n");
    format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n")
}

/// A name of a certificate that is a URI.
pub(super) fn uri(name: &str) -> Vec<u8> {
    der(0x86, &[name.as_bytes()])
}

/// One that is the name of a host.
pub(super) fn domain(name: &str) -> Vec<u8> {
    der(0x82, &[name.as_bytes()])
}

struct Key {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
}

impl Key {
    fn new() -> Self {
        let (algorithm, random) = (&ECDSA_P256_SHA256_ASN1_SIGNING, SystemRandom::new());
        let made = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pkcs8 = made.as_ref().to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, &pkcs8, &random).unwrap();
        Self { pair, pkcs8 }
    }

    /// The public half as X.509 has it.
    fn spki(&self) -> Vec<u8> {
        let point = self.pair.public_key().as_ref();
        let kind = sequence(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]);
        sequence(&[&kind, &der(0x03, &[&[0], point])])
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signature = self.pair.sign(&SystemRandom::new(), data).unwrap();
        signature.as_ref().to_vec()
    }
}

// --- the authority ---

/// What can be wrong with a signature in a bundle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Wrong {
    /// The certificate log's timestamp is over something else.
    Timestamp,
    /// The certificate has no timestamp of that log.
    NoTimestamp,
    /// The signature is over other bytes than the list's.
    Signature,
    /// The log entry records another signature of the same key over the same list.
    LoggedSignature,
}

/// How a bundle is made. What is not said is as it should be.
#[derive(Clone, Copy)]
pub(super) struct Making<'a> {
    /// The log time.
    pub(super) at: u64,
    /// The middle of the two minutes for which the signing certificate lasts.
    pub(super) signed_at: Option<u64>,
    pub(super) identity: &'a str,
    /// The names in the signing certificate, in place of the identity alone.
    pub(super) names: Option<&'a [Vec<u8>]>,
    pub(super) issuer: &'a str,
    pub(super) wrong: Option<Wrong>,
    /// The other leaf of a log with two, and what the proof of inclusion says that it is.
    pub(super) other_leaf: Option<[[u8; 32]; 2]>,
    /// The certificate that the log entry records.
    pub(super) recorded: Option<&'a [u8]>,
    /// The bytes that the log entry is about.
    pub(super) logged: Option<&'a [u8]>,
}

impl Default for Making<'_> {
    fn default() -> Self {
        Self {
            at: NOW,
            signed_at: None,
            identity: SIGNER,
            names: None,
            issuer: ISSUER,
            wrong: None,
            other_leaf: None,
            recorded: None,
            logged: None,
        }
    }
}

struct Certificate<'a> {
    name: &'a str,
    key: &'a Key,
    from: u64,
    to: u64,
    serial: [u8; 8],
    extensions: Vec<Vec<u8>>,
}

pub(super) struct Authority {
    ca: Key,
    ct: Key,
    log: Key,
    /// Its own certificate.
    pub(super) root: Vec<u8>,
}

const FROM: u64 = 946_684_800; // 2000
const TO: u64 = 4_070_908_800; // 2099

impl Authority {
    pub(super) fn new() -> Self {
        let mut made = Self {
            ca: Key::new(),
            ct: Key::new(),
            log: Key::new(),
            root: Vec::new(),
        };
        let extensions = vec![
            extension("2.5.29.19", true, &sequence(&[&der(0x01, &[&[0xff]])])),
            extension("2.5.29.15", true, &der(0x03, &[&[1, 0x86]])),
            extension("2.5.29.14", false, &der(0x04, &[&made.key_id()])),
        ];
        let root = Certificate {
            name: "Unit test",
            key: &made.ca,
            from: FROM,
            to: TO,
            serial: random(),
            extensions,
        };
        made.root = made.certificate(&root).1;
        made
    }

    fn key_id(&self) -> Vec<u8> {
        sha256(&self.ca.spki())[..20].to_vec()
    }

    /// The part of a certificate that is signed, and the whole.
    fn certificate(&self, of: &Certificate<'_>) -> (Vec<u8>, Vec<u8>) {
        let extensions: Vec<&[u8]> = of.extensions.iter().map(Vec::as_slice).collect();
        let covered = sequence(&[
            &der(0xa0, &[&der(0x02, &[&[2]])]),
            &der(0x02, &[&[1], &of.serial]),
            &algorithm(),
            &common_name("Unit test"),
            &sequence(&[&time(of.from), &time(of.to)]),
            &common_name(of.name),
            &of.key.spki(),
            &der(0xa3, &[&sequence(&extensions)]),
        ]);
        let signature = der(0x03, &[&[0], &self.ca.sign(&covered)]);
        let whole = sequence(&[&covered, &algorithm(), &signature]);
        (covered, whole)
    }

    fn leaf_extensions(&self, usage: &str, names: &[Vec<u8>]) -> Vec<Vec<u8>> {
        vec![
            extension("2.5.29.19", true, &sequence(&[])),
            extension("2.5.29.15", true, &der(0x03, &[&[7, 0x80]])),
            extension("2.5.29.37", false, &sequence(&[&oid(usage)])),
            extension(
                "2.5.29.35",
                false,
                &sequence(&[&der(0x80, &[&self.key_id()])]),
            ),
            extension("2.5.29.17", true, &sequence(&[&names.concat()])),
        ]
    }

    /// The identity of a server with this name.
    pub(super) fn server(&self, host: &str) -> Identity {
        let key = Key::new();
        let name = domain(host);
        let certificate = Certificate {
            name: host,
            key: &key,
            from: FROM,
            to: TO,
            serial: random(),
            extensions: self.leaf_extensions("1.3.6.1.5.5.7.3.1", &[name]),
        };
        let (_, certificate) = self.certificate(&certificate);
        Identity {
            certificate,
            private: key.pkcs8,
        }
    }

    /// Its own certificate, as a client is told to trust it.
    pub(super) fn root_pem(&self) -> String {
        pem("CERTIFICATE", &self.root)
    }

    /// The Sigstore trusted root, in its JSON form, that names this authority.
    pub(super) fn trusted_root(&self) -> Value {
        let since = json!({ "start": "2000-01-01T00:00:00Z" });
        let log = |key: &Key| {
            json!([{
                "baseUrl": "https://test.invalid", "hashAlgorithm": "SHA2_256",
                "logId": { "keyId": to_b64(sha256(&key.spki())) },
                "publicKey": {
                    "rawBytes": to_b64(key.spki()), "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": since,
                },
            }])
        };
        json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "certificateAuthorities": [{
                "subject": { "organization": "Unit", "commonName": "Unit test" },
                "uri": "https://test.invalid", "validFor": since,
                "certChain": { "certificates": [{ "rawBytes": to_b64(&self.root) }] },
            }],
            "tlogs": log(&self.log), "ctlogs": log(&self.ct), "timestampAuthorities": [],
        })
    }

    /// A signing certificate with the certificate log's timestamp in it, and its key.
    fn signer(&self, making: &Making<'_>) -> (Key, Vec<u8>) {
        let key = Key::new();
        let at = making.signed_at.unwrap_or(making.at);
        let identity = [uri(making.identity)];
        let names = making.names.unwrap_or(&identity);
        let mut extensions = self.leaf_extensions("1.3.6.1.5.5.7.3.3", names);
        // Sigstore's certificates say who vouched for the name twice.
        let issuer = making.issuer.as_bytes();
        extensions.push(extension("1.3.6.1.4.1.57264.1.1", false, issuer));
        let issuer = der(0x0c, &[issuer]);
        extensions.push(extension("1.3.6.1.4.1.57264.1.8", false, &issuer));
        let mut parts = Certificate {
            name: "",
            key: &key,
            from: at - 60,
            to: at + 60,
            serial: random(),
            extensions,
        };
        // The log signs the certificate as it is before its timestamps are added.
        let (before, without) = self.certificate(&parts);
        if making.wrong == Some(Wrong::NoTimestamp) {
            return (key, without);
        }
        let stamp = (at * 1000).to_be_bytes();
        let size = (before.len() as u32).to_be_bytes();
        let issuer = sha256(&self.ca.spki());
        let mut covered: Vec<u8> = [
            &[0, 0][..],
            &stamp,
            &[0, 1],
            &issuer,
            &size[1..],
            &before,
            &[0, 0],
        ]
        .concat();
        if making.wrong == Some(Wrong::Timestamp) {
            covered.push(1);
        }
        let log = sha256(&self.ct.spki());
        let signature = sized(&self.ct.sign(&covered));
        let item = [&[0][..], &log, &stamp, &[0, 0, 4, 3], &signature].concat();
        let stamps = der(0x04, &[&sized(&sized(&item))]);
        parts
            .extensions
            .push(extension("1.3.6.1.4.1.11129.2.4.2", false, &stamps));
        let (_, whole) = self.certificate(&parts);
        (key, whole)
    }

    /// The bundle of a list's exact bytes, as a value to change and spell out.
    pub(super) fn bundle(&self, list: &[u8], making: &Making<'_>) -> Value {
        let (key, certificate) = self.signer(making);
        let changed = [list, b"x"].concat();
        let covered = if making.wrong == Some(Wrong::Signature) {
            &changed
        } else {
            list
        };
        let signature = to_b64(key.sign(covered));
        let logged_signature = if making.wrong == Some(Wrong::LoggedSignature) {
            let another = to_b64(key.sign(covered));
            assert_ne!(another, signature); // each has a random number in it
            another
        } else {
            signature.clone()
        };
        let recorded = pem("CERTIFICATE", making.recorded.unwrap_or(&certificate));
        let logged = hex(&sha256(making.logged.unwrap_or(list)));
        // Both logs sign JSON with sorted members.
        let body = json!({
            "apiVersion": "0.0.1", "kind": "hashedrekord",
            "spec": {
                "data": { "hash": { "algorithm": "sha256", "value": logged } },
                "signature": {
                    "content": logged_signature, "publicKey": { "content": to_b64(recorded) },
                },
            },
        });
        let body = body.to_string().into_bytes();
        let log = sha256(&self.log.spki());
        let leaf = sha256(&[&[0], &body[..]].concat());
        let (root, size, siblings) = match &making.other_leaf {
            None => (leaf, "1", Vec::new()),
            Some([other, said]) => {
                let root = sha256(&[&[1], &leaf[..], other].concat());
                (root, "2", vec![to_b64(said)])
            }
        };
        let root = to_b64(root);
        let note = format!("test.invalid\n{size}\n{root}\n");
        let mark = [&log[..4], &self.log.sign(note.as_bytes())].concat();
        let checkpoint = format!("{note}\n\u{2014} test.invalid {}\n", to_b64(mark));
        let promise = json!({
            "body": to_b64(&body), "integratedTime": making.at, "logID": hex(&log), "logIndex": 0,
        });
        let promise = self.log.sign(promise.to_string().as_bytes());
        json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": to_b64(&certificate) },
                "tlogEntries": [{
                    "logIndex": "0", "logId": { "keyId": to_b64(log) },
                    "kindVersion": { "kind": "hashedrekord", "version": "0.0.1" },
                    "integratedTime": making.at.to_string(),
                    "inclusionPromise": { "signedEntryTimestamp": to_b64(promise) },
                    "inclusionProof": {
                        "logIndex": "0", "rootHash": root, "treeSize": size,
                        "hashes": siblings,
                        "checkpoint": { "envelope": checkpoint },
                    },
                    "canonicalizedBody": to_b64(&body),
                }],
            },
            "messageSignature": {
                "messageDigest": { "algorithm": "SHA2_256", "digest": to_b64(sha256(list)) },
                "signature": signature,
            },
        })
    }

    /// A list and its bundle, as a trust host has them.
    pub(super) fn pair(&self, list: &[u8]) -> Pair {
        self.pair_with(list, &Making::default(), |_| ())
    }

    pub(super) fn pair_with(
        &self,
        list: &[u8],
        making: &Making<'_>,
        edit: impl FnOnce(&mut Value),
    ) -> Pair {
        let mut bundle = self.bundle(list, making);
        edit(&mut bundle);
        Pair {
            list: list.to_vec(),
            bundle: bundle.to_string().into_bytes(),
        }
    }
}

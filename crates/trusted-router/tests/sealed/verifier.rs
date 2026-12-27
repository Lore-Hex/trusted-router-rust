//! A verifier of Sigstore bundles for these tests, written out for the P-256 keys and
//! the one kind of log entry that they have. The library has a package for this, in
//! builds with its feature; here every build has to run the rules around it.

use crate::batches::custody::{BundleVerifier, Signed};
use crate::batches::frame::{hex, sha256};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use serde_json::{json, Value};

// --- DER ---

struct Element<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

/// The elements that follow each other in these bytes.
fn elements(mut data: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut found = Vec::new();
    while let [tag, first, rest @ ..] = data {
        let (size, head) = match (first, rest) {
            (0..=127, _) => (usize::from(*first), 2),
            (0x81, [size, ..]) => (usize::from(*size), 3),
            (0x82, [high, low, ..]) => (usize::from(u16::from_be_bytes([*high, *low])), 4),
            _ => return None,
        };
        let whole = data.get(..head + size)?;
        found.push(Element {
            tag: *tag,
            content: &whole[head..],
            whole,
        });
        data = &data[head + size..];
    }
    data.is_empty().then_some(found)
}

fn encoded(tag: u8, content: &[u8]) -> Vec<u8> {
    let size = (content.len() as u16).to_be_bytes();
    let size = match content.len() {
        0..=127 => vec![size[1]],
        128..=255 => vec![0x81, size[1]],
        _ => vec![0x82, size[0], size[1]],
    };
    [&[tag][..], &size, content].concat()
}

/// The point of a P-256 key in its X.509 form.
fn point(spki: &[u8]) -> Option<Vec<u8>> {
    let whole = elements(spki)?;
    let parts = elements(whole.first()?.content)?;
    Some(parts.get(1)?.content.get(1..)?.to_vec())
}

const STAMPS: &[u8] = &[0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 4, 2];
const ISSUED_BY: &[u8] = &[0x2b, 6, 1, 4, 1, 0x83, 0xbf, 0x30, 1, 1];
const NAMES: &[u8] = &[0x55, 0x1d, 0x11];

/// What of a certificate counts here.
struct Certificate {
    /// The part that is signed, and that part without the certificate log's stamps.
    covered: Vec<u8>,
    before: Vec<u8>,
    signature: Vec<u8>,
    spki: Vec<u8>,
    from: String,
    to: String,
    extensions: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Certificate {
    fn read(data: &[u8]) -> Option<Self> {
        let whole = elements(data)?;
        let [covered, _, signature] = &elements(whole.first()?.content)?[..] else {
            return None;
        };
        let parts = elements(covered.content)?;
        let [version, serial, algorithm, issuer, validity, subject, spki, extensions] = &parts[..]
        else {
            return None;
        };
        let times = elements(validity.content)?;
        let time = |place: usize| String::from_utf8(times.get(place)?.content.to_vec()).ok();
        let list = elements(extensions.content)?;
        let (mut read, mut kept) = (Vec::new(), Vec::new());
        for extension in elements(list.first()?.content)? {
            let members = elements(extension.content)?;
            let id = members.first()?.content;
            read.push((id.to_vec(), members.last()?.content.to_vec()));
            if id != STAMPS {
                kept.extend_from_slice(extension.whole);
            }
        }
        let mut before = Vec::new();
        for part in [version, serial, algorithm, issuer, validity, subject, spki] {
            before.extend_from_slice(part.whole);
        }
        before.extend(encoded(extensions.tag, &encoded(0x30, &kept)));
        Some(Self {
            covered: covered.whole.to_vec(),
            before: encoded(0x30, &before),
            signature: signature.content.get(1..)?.to_vec(),
            spki: spki.whole.to_vec(),
            from: time(0)?,
            to: time(1)?,
            extensions: read,
        })
    }

    fn extension(&self, id: &[u8]) -> Option<&[u8]> {
        let found = self.extensions.iter().find(|(given, _)| given == id);
        found.map(|(_, value)| value.as_slice())
    }
}

// --- one verifier ---

struct Key {
    id: [u8; 32],
    point: Vec<u8>,
}

impl Key {
    fn of(spki: &[u8]) -> Option<Self> {
        Some(Self {
            id: sha256(spki),
            point: point(spki)?,
        })
    }

    fn verifies(&self, data: &[u8], signature: &[u8]) -> Option<()> {
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.point);
        key.verify(data, signature).ok()
    }
}

pub(super) struct Verifier {
    ca: Key,
    ct: Key,
    log: Key,
}

fn b64(value: &Value) -> Option<Vec<u8>> {
    STANDARD.decode(value.as_str()?).ok()
}

fn is(holds: bool) -> Option<()> {
    holds.then_some(())
}

/// The root of a log that has this leaf at `index` among `size`.
fn tree_root(leaf: [u8; 32], index: u64, size: u64, siblings: &[Vec<u8>]) -> Option<[u8; 32]> {
    let (mut node, mut last) = (index, size.checked_sub(1)?);
    is(node <= last)?;
    let mut root = leaf;
    for sibling in siblings {
        is(last > 0)?;
        if node % 2 == 1 || node == last {
            root = sha256(&[&[1], &sibling[..], &root].concat());
            while node % 2 == 0 && node > 0 {
                (node, last) = (node / 2, last / 2);
            }
        } else {
            root = sha256(&[&[1], &root[..], sibling].concat());
        }
        (node, last) = (node / 2, last / 2);
    }
    (last == 0).then_some(root)
}

impl Verifier {
    /// The verifier of a trusted root in its JSON form, with one authority and one log
    /// of each kind.
    pub(super) fn of(root: &Value) -> Self {
        let log = |name: &str| Key::of(&b64(&root[name][0]["publicKey"]["rawBytes"]).unwrap());
        let ca = &root["certificateAuthorities"][0]["certChain"]["certificates"][0]["rawBytes"];
        let ca = Certificate::read(&b64(ca).unwrap()).unwrap();
        Self {
            ca: Key::of(&ca.spki).unwrap(),
            ct: log("ctlogs").unwrap(),
            log: log("tlogs").unwrap(),
        }
    }

    /// The certificate log's stamp on the certificate.
    fn stamped(&self, certificate: &Certificate) -> Option<()> {
        let value = elements(certificate.extension(STAMPS)?)?;
        let stamps = value.first()?.content;
        // Two sizes, the version, the log and the time; then no extensions, the
        // algorithm and the size of the signature.
        let (head, signature) = (stamps.get(..51)?, stamps.get(51..)?);
        is(head[4] == 0 && head[5..37] == self.ct.id && head[45..49] == [0, 0, 4, 3])?;
        is(usize::from(u16::from_be_bytes([head[49], head[50]])) == signature.len())?;
        let size = (certificate.before.len() as u32).to_be_bytes();
        let covered: Vec<u8> = [
            &[0, 0][..],
            &head[37..45],
            &[0, 1],
            &self.ca.id,
            &size[1..],
            &certificate.before,
            &[0, 0],
        ]
        .concat();
        self.ct.verifies(&covered, signature)
    }

    /// The log's entry for this signature over this list, and its time.
    fn logged(&self, entry: &Value, list: &[u8], signature: &Value) -> Option<u64> {
        is(b64(&entry["logId"]["keyId"])? == self.log.id)?;
        let body = b64(&entry["canonicalizedBody"])?;
        let said: Value = serde_json::from_slice(&body).ok()?;
        let spec = &said["spec"];
        is(said["kind"] == "hashedrekord" && spec["signature"]["content"] == *signature)?;
        is(spec["data"]["hash"]["value"] == hex(&sha256(list)))?;
        let number = |value: &Value| {
            let text = value.as_str().and_then(|text| text.parse::<u64>().ok());
            text.or_else(|| value.as_u64())
        };
        let (time, index) = (
            number(&entry["integratedTime"])?,
            number(&entry["logIndex"])?,
        );
        let promise = json!({
            "body": entry["canonicalizedBody"], "integratedTime": time,
            "logID": hex(&self.log.id), "logIndex": index,
        });
        let given = b64(&entry["inclusionPromise"]["signedEntryTimestamp"])?;
        self.log.verifies(promise.to_string().as_bytes(), &given)?;

        let proof = &entry["inclusionProof"];
        let siblings = proof["hashes"].as_array()?.iter().map(b64);
        let siblings = siblings.collect::<Option<Vec<_>>>()?;
        let (index, size) = (number(&proof["logIndex"])?, number(&proof["treeSize"])?);
        let leaf = sha256(&[&[0], &body[..]].concat());
        let root = STANDARD.encode(tree_root(leaf, index, size, &siblings)?);
        is(proof["rootHash"] == root)?;
        let checkpoint = proof["checkpoint"]["envelope"].as_str()?;
        let (note, marks) = checkpoint.split_once("\n\n")?;
        let note = format!("{note}\n");
        let lines: Vec<_> = note.lines().collect();
        is(lines[1..] == [&size.to_string(), &root])?;
        let mark = marks.trim_end().rsplit_once(' ')?.1;
        let mark = STANDARD.decode(mark).ok()?;
        self.log.verifies(note.as_bytes(), mark.get(4..)?)?;
        Some(time)
    }
}

impl BundleVerifier for Verifier {
    fn verify(&self, list: &[u8], bundle: &str) -> Option<Signed> {
        let bundle: Value = serde_json::from_str(bundle).ok()?;
        let material = &bundle["verificationMaterial"];
        let certificate = Certificate::read(&b64(&material["certificate"]["rawBytes"])?)?;
        self.ca
            .verifies(&certificate.covered, &certificate.signature)?;
        self.stamped(&certificate)?;
        let message = &bundle["messageSignature"];
        is(b64(&message["messageDigest"]["digest"])? == sha256(list))?;
        let signature = b64(&message["signature"])?;
        Key::of(&certificate.spki)?.verifies(list, &signature)?;
        let time = self.logged(&material["tlogEntries"][0], list, &message["signature"])?;
        let at = time::OffsetDateTime::from_unix_timestamp(i64::try_from(time).ok()?).ok()?;
        let at = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            at.year() % 100,
            u8::from(at.month()),
            at.day(),
            at.hour(),
            at.minute(),
            at.second()
        );
        is(certificate.from <= at && at <= certificate.to)?;
        let names = elements(certificate.extension(NAMES)?)?;
        let name = elements(names.first()?.content)?.first()?.content.to_vec();
        Some(Signed {
            identity: String::from_utf8(name).ok()?,
            issuer: String::from_utf8(certificate.extension(ISSUED_BY)?.to_vec()).ok()?,
            log_time: time,
        })
    }
}

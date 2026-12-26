//! The bytes that the gateway and every client agree on: the header of a sealed
//! batch, its id, the additional data of each request, the messages that are
//! signed, and the body of a create. No key is used here.

use super::error::{Sealed, SealedBatchError};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub(super) const MAX_REQUESTS: usize = 50_000;
/// A create's body, as it is sent.
pub(super) const MAX_BODY: usize = 10 * 1024 * 1024;
pub(super) const MAX_HEADER: usize = 4096;
pub(super) const MAX_SEAL_BLOCK: usize = 4096;
pub(super) const MAX_ENDPOINT: usize = 256;
pub(super) const MAX_MODEL: usize = 1024;
const MAX_POOL_TEXT: usize = 128;
/// What AES-256-GCM adds to a message.
pub(super) const TAG: usize = 16;
/// The shortest sealed message: one byte and its tag.
pub(super) const MIN_CIPHERTEXT: usize = TAG + 1;

const MANAGED: &str = "batch_";
const POOL: &str = "batch_pool_";

pub(super) fn invalid_value(detail: impl Into<String>) -> SealedBatchError {
    SealedBatchError::format("invalid_value", detail)
}

pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lower-case hexadecimal.
pub(super) fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut text, byte| {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The bytes that lower-case hexadecimal of exactly `N` bytes spells.
pub(super) fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut digits = text.bytes().map(|digit| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    });
    let mut data = [0; N];
    for byte in &mut data {
        *byte = (digits.next()?? << 4) | digits.next()??;
    }
    digits.next().is_none().then_some(data)
}

pub(super) fn to_base64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Standard base64 with its padding, in the one spelling of its bytes.
pub(super) fn from_base64(text: &str, what: &str) -> Sealed<Vec<u8>> {
    if text.is_empty() {
        return Err(invalid_value(format!("{what} must be non-empty base64")));
    }
    // The decoder takes no other alphabet, no white space, no missing padding
    // and no trailing bits.
    STANDARD
        .decode(text)
        .map_err(|_| invalid_value(format!("{what} is not canonical base64")))
}

/// Printable ASCII other than the quotation mark and the backslash, so that a
/// text has one spelling in JSON and one byte for each character.
pub(super) fn check_text<'a>(text: &'a str, what: &str, limit: usize) -> Sealed<&'a str> {
    if text.is_empty() {
        return Err(invalid_value(format!("{what} must not be empty")));
    }
    if text
        .bytes()
        .any(|byte| !(b' '..=b'~').contains(&byte) || matches!(byte, b'"' | b'\\'))
    {
        return Err(invalid_value(format!(
            "{what} holds a character a text may not hold"
        )));
    }
    if text.len() > limit {
        return Err(invalid_value(format!(
            "{what} is longer than {limit} bytes"
        )));
    }
    Ok(text)
}

pub(super) fn check_hex<'a>(text: &'a str, what: &str, digits: usize) -> Sealed<&'a str> {
    if text.len() == digits
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(text)
    } else {
        Err(invalid_value(format!(
            "{what} must be {digits} lowercase hex digits"
        )))
    }
}

pub(super) fn check_batch_id<'a>(text: &'a str, what: &str) -> Sealed<&'a str> {
    let digits = text
        .strip_prefix(POOL)
        .or_else(|| text.strip_prefix(MANAGED));
    match digits.map(|digits| check_hex(digits, what, 32)) {
        Some(Ok(_)) => Ok(text),
        _ => Err(invalid_value(format!(
            "{what} is not a well-formed batch id"
        ))),
    }
}

pub(super) fn is_pool_batch(batch_id: &str) -> bool {
    batch_id.starts_with(POOL)
}

/// The two suites of the design. Only X25519 seals and opens here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Suite {
    X25519,
    XWing,
}

impl Suite {
    pub(super) const ALL: [Self; 2] = [Self::X25519, Self::XWing];

    pub(super) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name() == name)
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::X25519 => "x25519-hkdf-sha256-aes-256-gcm",
            Self::XWing => "xwing-hkdf-sha256-aes-256-gcm",
        }
    }

    /// The length of an encapsulation.
    pub(super) fn enc_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1120,
        }
    }

    /// The length of a public half.
    pub(super) fn public_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1216,
        }
    }
}

// --- canonical bytes ------------------------------------------------------------

/// `trustedrouter-sealed-v1/`, the label and a zero byte, then each field as its
/// length in 32 bits and its bytes. Every caller bounds its fields far below what
/// a length can say.
pub(super) fn labelled(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut raw = format!("trustedrouter-sealed-v1/{label}\0").into_bytes();
    for field in fields {
        raw.extend(u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        raw.extend(*field);
    }
    raw
}

fn canonical(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    labelled(&format!("batch-{label}"), fields)
}

fn header_error(detail: &str) -> SealedBatchError {
    SealedBatchError::format("invalid_header", detail)
}

/// The fields of canonical bytes, of which there have to be exactly `N`.
fn split<'a, const N: usize>(raw: &'a [u8], label: &str) -> Sealed<[&'a [u8]; N]> {
    let mut rest = raw
        .strip_prefix(canonical(label, &[]).as_slice())
        .ok_or_else(|| header_error("label"))?;
    let mut fields: [&[u8]; N] = [&[]; N];
    for field in &mut fields {
        let (length, after) = rest
            .split_first_chunk()
            .ok_or_else(|| header_error("truncated length"))?;
        (*field, rest) = usize::try_from(u32::from_be_bytes(*length))
            .ok()
            .and_then(|length| after.split_at_checked(length))
            .ok_or_else(|| header_error("truncated field"))?;
    }
    if rest.is_empty() {
        Ok(fields)
    } else {
        Err(header_error("trailing bytes"))
    }
}

fn count_bytes(count: usize) -> [u8; 8] {
    // A usize is at most 64 bits wide.
    u64::try_from(count).unwrap_or(u64::MAX).to_be_bytes()
}

// --- the terms of a Pool order ----------------------------------------------------

/// The four terms as the header has them, those left out expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PoolTerms {
    pub(super) max_price: String,
    pub(super) finish_within: String,
    pub(super) on_deadline: String,
    pub(super) min_privacy: String,
}

impl PoolTerms {
    fn check(&self) -> Sealed<()> {
        for (term, what) in [
            (&self.max_price, "pool.max_price"),
            (&self.finish_within, "pool.finish_within"),
            (&self.on_deadline, "pool.on_deadline"),
            (&self.min_privacy, "pool.min_privacy"),
        ] {
            check_text(term, what, MAX_POOL_TEXT)?;
        }
        Ok(())
    }
}

/// The terms as the caller gave them: one left out stays out of the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PoolAsSent {
    pub(super) max_price: String,
    pub(super) finish_within: String,
    pub(super) on_deadline: Option<String>,
    pub(super) min_privacy: Option<String>,
}

impl PoolAsSent {
    pub(super) fn terms(&self) -> Sealed<PoolTerms> {
        let or =
            |term: &Option<String>, left_out: &str| term.as_deref().unwrap_or(left_out).to_owned();
        let terms = PoolTerms {
            max_price: self.max_price.clone(),
            finish_within: self.finish_within.clone(),
            on_deadline: or(&self.on_deadline, "spot"),
            min_privacy: or(&self.min_privacy, "confidential"),
        };
        terms.check()?;
        Ok(terms)
    }

    /// The terms as JSON has them, whatever they say.
    pub(super) fn members(self) -> Map<String, Value> {
        let left_out = [
            ("on_deadline", self.on_deadline),
            ("min_privacy", self.min_privacy),
        ];
        let given = [
            ("max_price", self.max_price),
            ("finish_within", self.finish_within),
        ];
        let given = given.map(|(name, term)| (name, Some(term)));
        let terms = given.into_iter().chain(left_out);
        terms
            .filter_map(|(name, term)| Some((name.to_owned(), Value::String(term?))))
            .collect()
    }

    /// JSON of terms that passed their check, which need no escape.
    fn json(&self) -> String {
        let mut json = format!(
            r#"{{"max_price":"{}","finish_within":"{}""#,
            self.max_price, self.finish_within
        );
        for (name, term) in [
            ("on_deadline", &self.on_deadline),
            ("min_privacy", &self.min_privacy),
        ] {
            if let Some(term) = term {
                // Writing to a String cannot fail.
                let _ = write!(json, r#","{name}":"{term}""#);
            }
        }
        json.push('}');
        json
    }
}

// --- the header and the ids -------------------------------------------------------

/// The header of a sealed batch, which is the `info` of the create's HPKE context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) suite: Suite,
    pub(super) key_id: String,
    pub(super) endpoint: String,
    pub(super) model: String,
    pub(super) count: usize,
    pub(super) owner: String,
    pub(super) seal_id: [u8; 16],
    pub(super) result_suite: Suite,
    pub(super) result_public: Vec<u8>,
    pub(super) pool: Option<PoolTerms>,
}

impl Header {
    /// The canonical bytes. Every field is checked first.
    pub(super) fn encode(&self) -> Sealed<Vec<u8>> {
        check_hex(&self.key_id, "key id", 32)?;
        check_text(&self.endpoint, "endpoint", MAX_ENDPOINT)?;
        check_text(&self.model, "model", MAX_MODEL)?;
        check_hex(&self.owner, "owner", 64)?;
        if !(1..=MAX_REQUESTS).contains(&self.count) {
            return Err(invalid_value(format!(
                "a batch has 1 to {MAX_REQUESTS} requests"
            )));
        }
        if self.result_public.len() != self.result_suite.public_len() {
            return Err(invalid_value(
                "the result key does not have its suite's length",
            ));
        }
        let pool = match &self.pool {
            None => Vec::new(),
            Some(terms) => {
                terms.check()?;
                let fields = [
                    terms.max_price.as_bytes(),
                    terms.finish_within.as_bytes(),
                    terms.on_deadline.as_bytes(),
                    terms.min_privacy.as_bytes(),
                ];
                canonical("header-pool", &fields)
            }
        };
        let raw = canonical(
            "header",
            &[
                &1u64.to_be_bytes(),
                self.suite.name().as_bytes(),
                self.key_id.as_bytes(),
                self.endpoint.as_bytes(),
                self.model.as_bytes(),
                &count_bytes(self.count),
                self.owner.as_bytes(),
                &self.seal_id,
                self.result_suite.name().as_bytes(),
                &self.result_public,
                &pool,
            ],
        );
        if raw.len() > MAX_HEADER {
            return Err(SealedBatchError::format("header_too_large", ""));
        }
        Ok(raw)
    }

    /// The canonical bytes back to their fields. Any other bytes are refused.
    pub(super) fn parse(raw: &[u8]) -> Sealed<Self> {
        if raw.len() > MAX_HEADER {
            return Err(SealedBatchError::format("header_too_large", ""));
        }
        let [version, suite, key_id, endpoint, model, count, owner, seal_id, result_suite, result_public, pool] =
            split(raw, "header")?;
        let broken = || header_error("a field breaks its rule");
        let text = |field: &[u8]| String::from_utf8(field.to_vec()).map_err(|_| broken());
        let suite_of = |field: &[u8]| {
            std::str::from_utf8(field)
                .ok()
                .and_then(Suite::named)
                .ok_or_else(broken)
        };
        let integer = |field: &[u8]| match field.try_into() {
            Ok(bytes) => Ok(u64::from_be_bytes(bytes)),
            Err(_) => Err(header_error("an integer must be 8 bytes")),
        };
        if integer(version)? != 1 {
            return Err(header_error("v"));
        }
        let pool = if pool.is_empty() {
            None
        } else {
            let [max_price, finish_within, on_deadline, min_privacy] = split(pool, "header-pool")?;
            Some(PoolTerms {
                max_price: text(max_price)?,
                finish_within: text(finish_within)?,
                on_deadline: text(on_deadline)?,
                min_privacy: text(min_privacy)?,
            })
        };
        let header = Self {
            suite: suite_of(suite)?,
            key_id: text(key_id)?,
            endpoint: text(endpoint)?,
            model: text(model)?,
            count: usize::try_from(integer(count)?).map_err(|_| broken())?,
            owner: text(owner)?,
            seal_id: seal_id.try_into().map_err(|_| broken())?,
            result_suite: suite_of(result_suite)?,
            result_public: result_public.to_vec(),
            pool,
        };
        header.encode().map_err(|_| broken())?; // the writer checks every field
        Ok(header)
    }
}

/// The id of the batch with this header, whose bytes are `raw`, and this
/// encapsulation.
pub(super) fn batch_id(header: &Header, raw: &[u8], enc: &[u8]) -> Sealed<String> {
    if enc.len() != header.suite.enc_len() {
        return Err(invalid_value("enc does not have its suite's length"));
    }
    let kind = if header.pool.is_some() { POOL } else { MANAGED };
    let digest = sha256(&canonical("id", &[raw, enc]));
    Ok(first_16(kind, &digest))
}

/// The id of a sealing key: the first 16 bytes of the hash of its suite and its
/// public half.
pub(super) fn key_id(suite: Suite, public: &[u8]) -> String {
    let digest = sha256(&labelled("key-id", &[suite.name().as_bytes(), public]));
    first_16("", &digest)
}

fn first_16(prefix: &str, digest: &[u8; 32]) -> String {
    digest
        .iter()
        .take(16)
        .fold(prefix.to_owned(), |mut text, byte| {
            // Writing to a String cannot fail.
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Whose batch it is: the hash of the API key that the create goes with.
pub(super) fn owner_of(api_key: &str) -> Sealed<String> {
    if api_key.is_empty() || api_key.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(invalid_value(
            "the API key must be printable ASCII without spaces",
        ));
    }
    Ok(hex(&sha256(api_key.as_bytes())))
}

// --- what is signed, or sealed beside a message --------------------------------------

/// The additional data of the request at `index`, which counts from 0.
pub(super) fn item_aad(index: u64) -> Sealed<Vec<u8>> {
    if !usize::try_from(index).is_ok_and(|index| index < MAX_REQUESTS) {
        return Err(invalid_value(format!(
            "a batch has at most {MAX_REQUESTS} requests"
        )));
    }
    Ok(canonical("item", &[&index.to_be_bytes()]))
}

pub(super) fn receipt_message(batch_id: &str, header_hash: &[u8; 32]) -> Vec<u8> {
    canonical("receipt", &[batch_id.as_bytes(), header_hash])
}

pub(super) fn refusal_message(batch_id: &str, header_hash: &[u8; 32], reason: &str) -> Vec<u8> {
    canonical(
        "refusal",
        &[batch_id.as_bytes(), header_hash, reason.as_bytes()],
    )
}

pub(super) fn create_error_info(batch_id: &str, header_hash: &[u8; 32]) -> Vec<u8> {
    canonical("create-error", &[batch_id.as_bytes(), header_hash])
}

pub(super) fn create_error_message(
    batch_id: &str,
    header_hash: &[u8; 32],
    enc: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let fields: [&[u8]; 4] = [
        batch_id.as_bytes(),
        header_hash,
        &sha256(enc),
        &sha256(ciphertext),
    ];
    canonical("create-error-sig", &fields)
}

/// Where an answer belongs: the batch, the position in it, and for a Pool order
/// the run that gave the answer.
#[derive(Clone, Copy)]
pub(super) struct Place<'a> {
    pub(super) batch_id: &'a str,
    pub(super) header_hash: &'a [u8; 32],
    pub(super) index: u64,
    pub(super) count: usize,
    pub(super) run: &'a str,
}

pub(super) fn answer_info(place: Place<'_>) -> Vec<u8> {
    canonical(
        "answer",
        &[
            place.batch_id.as_bytes(),
            place.header_hash,
            &place.index.to_be_bytes(),
            &count_bytes(place.count),
            place.run.as_bytes(),
        ],
    )
}

pub(super) fn answer_message(place: Place<'_>, enc: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    canonical(
        "answer-sig",
        &[
            place.batch_id.as_bytes(),
            place.header_hash,
            &place.index.to_be_bytes(),
            &count_bytes(place.count),
            place.run.as_bytes(),
            &sha256(enc),
            &sha256(ciphertext),
        ],
    )
}

/// The signature of a summary covers its stored bytes without the `sig` member.
pub(super) fn summary_message(batch_id: &str, summary: &str) -> Sealed<Vec<u8>> {
    match summary.split(r#","sig":"#).collect::<Vec<_>>().as_slice() {
        [signed, _] => {
            let digest = sha256(format!("{signed}}}").as_bytes());
            Ok(canonical("final", &[batch_id.as_bytes(), &digest]))
        }
        _ => Err(invalid_value("the summary's sig field")),
    }
}

// --- the create ------------------------------------------------------------------------

/// The bytes that one sealed request takes in the body: its base64 text, its
/// quotation marks, and the comma before all but the first.
fn request_size(ciphertext: usize, index: usize) -> usize {
    let quotes = if index == 0 { 2 } else { 3 };
    ciphertext
        .div_ceil(3)
        .saturating_mul(4)
        .saturating_add(quotes)
}

/// The header and the body of one create, which always describe the same batch.
pub(super) struct CreateFrame {
    header: Header,
    raw: Vec<u8>,
    pool: Option<PoolAsSent>,
}

impl CreateFrame {
    /// `header.pool` is taken from `pool`.
    pub(super) fn new(header: Header, pool: Option<PoolAsSent>) -> Sealed<Self> {
        let terms = pool.as_ref().map(PoolAsSent::terms).transpose()?;
        let header = Header {
            pool: terms,
            ..header
        };
        let raw = header.encode()?;
        Ok(Self { header, raw, pool })
    }

    /// The header's bytes.
    pub(super) fn header(&self) -> &[u8] {
        &self.raw
    }

    /// The body as far as its first request.
    fn opening(&self, enc: &[u8]) -> Sealed<String> {
        let header = &self.header;
        let seal = format!(
            r#"{{"v":1,"suite":"{}","key_id":"{}","enc":"{}","seal_id":"{}","result_key":{{"suite":"{}","public_key":"{}"}},"count":{}}}"#,
            header.suite.name(),
            header.key_id,
            to_base64(enc),
            hex(&header.seal_id),
            header.result_suite.name(),
            to_base64(&header.result_public),
            header.count,
        );
        if seal.len() > MAX_SEAL_BLOCK {
            return Err(SealedBatchError::format("too_large", "the seal block"));
        }
        let pool = self
            .pool
            .as_ref()
            .map(|pool| format!(r#","pool":{}"#, pool.json()))
            .unwrap_or_default();
        Ok(format!(
            r#"{{"endpoint":"{}","model":"{}","seal":{seal}{pool},"requests":["#,
            header.endpoint, header.model
        ))
    }

    /// Of requests of these sizes before they are sealed, how many fit in the
    /// body, from the first.
    pub(super) fn fitting(&self, sizes: &[usize]) -> Sealed<usize> {
        let mut used = self.opening(&vec![0; self.header.suite.enc_len()])?.len() + 2;
        let over = sizes.iter().enumerate().position(|(index, size)| {
            used = used.saturating_add(request_size(size.saturating_add(TAG), index));
            used > MAX_BODY
        });
        Ok(over.unwrap_or(sizes.len()))
    }

    /// The batch's id and its body.
    pub(super) fn encode(&self, enc: &[u8], ciphertexts: &[Vec<u8>]) -> Sealed<(String, String)> {
        let id = batch_id(&self.header, &self.raw, enc)?;
        if ciphertexts.len() != self.header.count {
            return Err(SealedBatchError::format("count_mismatch", ""));
        }
        let mut body = self.opening(enc)?;
        for (index, ciphertext) in ciphertexts.iter().enumerate() {
            if ciphertext.len() < MIN_CIPHERTEXT {
                return Err(invalid_value("a sealed request is at least 17 bytes"));
            }
            // The size is known before the text is made. The body ends with `]}`.
            let used = body
                .len()
                .saturating_add(request_size(ciphertext.len(), index));
            if used.saturating_add(2) > MAX_BODY {
                return Err(SealedBatchError::format("create_too_large", ""));
            }
            body.push_str(if index == 0 { "\"" } else { ",\"" });
            STANDARD.encode_string(ciphertext, &mut body);
            body.push('"');
        }
        body.push_str("]}");
        Ok((id, body))
    }
}

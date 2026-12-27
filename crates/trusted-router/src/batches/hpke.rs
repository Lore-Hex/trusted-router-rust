//! RFC 9180's base mode for the X25519 suite of sealed batches, and its
//! `DeriveKeyPair`: the key schedule and the nonce sequence. X25519 comes from
//! `curve25519-dalek`, HMAC-SHA-256, AES-256-GCM and the random numbers from
//! `ring`.
//!
//! Nothing outside this file can choose a sender's randomness: [`Sender::begin`]
//! draws it, and the one other way in exists in tests only.

use super::frame::TAG;
use constant_time_eq::constant_time_eq_32;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt;
use std::ops::Deref;
use zeroize::Zeroizing;

const VERSION: &[u8] = b"HPKE-v1";
/// DHKEM(X25519, HKDF-SHA256).
const KEM: &[u8] = b"KEM\x00\x20";
/// That KEM, HKDF-SHA256 and AES-256-GCM.
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x02";

/// HPKE did not take what it was given. It says no more, since whoever made the
/// input would learn from it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refused;

/// Private bytes: wiped when they are dropped, never copied and never shown.
pub(super) struct Private<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> Private<N> {
    pub(super) fn new(bytes: [u8; N]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// New bytes from the system's random numbers.
    pub(super) fn random() -> Result<Self, Refused> {
        let mut bytes = Self::new([0; N]);
        SystemRandom::new()
            .fill(&mut *bytes.0)
            .map_err(|_| Refused)?;
        Ok(bytes)
    }
}

impl<const N: usize> Deref for Private<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for Private<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Private(..)")
    }
}

/// HMAC-SHA-256 over the parts, or as much of it as `N` takes.
fn mac<const N: usize>(salt: &[u8], parts: &[&[u8]]) -> Private<N> {
    const { assert!(N <= 32, "one block of HMAC-SHA-256 has 32 bytes") };
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, salt));
    for part in parts {
        context.update(part);
    }
    let mut bytes = Private::new([0; N]);
    for (byte, from) in bytes.0.iter_mut().zip(context.sign().as_ref()) {
        *byte = *from;
    }
    bytes
}

/// `LabeledExtract`. HKDF's extract step is HMAC with the salt as its key.
fn extract(scope: &[u8], salt: &[u8], label: &[u8], input: &[u8]) -> Private<32> {
    mac(salt, &[VERSION, scope, label, input])
}

/// `LabeledExpand` to at most one block, which is all that this suite needs.
fn expand<const N: usize>(scope: &[u8], from: &[u8; 32], label: &[u8], info: &[u8]) -> Private<N> {
    let length = u16::try_from(N).unwrap_or(u16::MAX).to_be_bytes();
    mac(from, &[&length, VERSION, scope, label, info, &[1]])
}

/// The private half of an X25519 key pair.
#[derive(Debug)]
pub(super) struct PrivateHalf(Private<32>);

impl PrivateHalf {
    /// `DeriveKeyPair` of RFC 9180, 7.1.3, from a seed of 32 bytes.
    pub(super) fn from_seed(seed: &[u8; 32]) -> Self {
        let from = extract(KEM, &[], b"dkp_prk", seed);
        Self(expand(KEM, &from, b"sk", &[]))
    }

    /// What the vectors list.
    #[cfg(test)]
    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub(super) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Private::new(bytes))
    }

    pub(super) fn public(&self) -> [u8; 32] {
        MontgomeryPoint::mul_base_clamped(*self.0).to_bytes()
    }

    /// The KEM's shared secret for an encapsulation to this key.
    pub(super) fn decapsulate(&self, enc: &[u8]) -> Result<Private<32>, Refused> {
        let enc = point(enc)?;
        let shared = exchange(&self.0, &enc)?;
        Ok(shared_secret(&shared, &enc, &self.public()))
    }
}

fn point(raw: &[u8]) -> Result<[u8; 32], Refused> {
    raw.try_into().map_err(|_| Refused)
}

/// X25519. The all-zero result, which a peer's point of small order gives, is
/// refused.
fn exchange(private: &[u8; 32], peer: &[u8; 32]) -> Result<Private<32>, Refused> {
    let shared = MontgomeryPoint(*peer).mul_clamped(*private).to_bytes();
    if constant_time_eq_32(&shared, &[0; 32]) {
        return Err(Refused);
    }
    Ok(Private::new(shared))
}

fn shared_secret(shared: &[u8; 32], enc: &[u8; 32], recipient: &[u8; 32]) -> Private<32> {
    let from = extract(KEM, &[], b"eae_prk", shared);
    expand(KEM, &from, b"shared_secret", &[*enc, *recipient].concat())
}

/// A trial exchange: whether anything can be sealed to this public half. Any
/// scalar serves, since only a point of small order gives the all-zero result.
pub(super) fn check_public(recipient: &[u8]) -> Result<(), Refused> {
    exchange(&[1; 32], &point(recipient)?).map(|_| ())
}

/// The key schedule of the base mode.
pub(super) struct Schedule {
    from: Private<32>,
    context: Vec<u8>,
}

impl Schedule {
    pub(super) fn new(shared_secret: &[u8; 32], info: &[u8]) -> Self {
        let mut context = vec![0]; // the base mode
        context.extend(*extract(SUITE, &[], b"psk_id_hash", &[]));
        context.extend(*extract(SUITE, &[], b"info_hash", info));
        Self {
            from: extract(SUITE, shared_secret, b"secret", &[]),
            context,
        }
    }

    pub(super) fn key(&self) -> Private<32> {
        expand(SUITE, &self.from, b"key", &self.context)
    }

    pub(super) fn base_nonce(&self) -> Private<12> {
        expand(SUITE, &self.from, b"base_nonce", &self.context)
    }

    /// Nothing of sealed batches exports. The published vectors list it.
    #[cfg(test)]
    pub(super) fn exporter(&self) -> Private<32> {
        expand(SUITE, &self.from, b"exp", &self.context)
    }

    fn aead(&self) -> Result<LessSafeKey, Refused> {
        UnboundKey::new(&AES_256_GCM, &*self.key())
            .map(LessSafeKey::new)
            .map_err(|_| Refused)
    }
}

/// The nonce of the message with this sequence number. RFC 9180, 5.2, asks that
/// the number after it still exists.
pub(super) fn message_nonce(base: &[u8; 12], sequence: u128) -> Result<[u8; 12], Refused> {
    if sequence >= (1 << 96) - 1 {
        return Err(Refused);
    }
    let mut nonce = *base;
    let number = sequence.to_be_bytes();
    for (byte, part) in nonce.iter_mut().rev().zip(number.iter().rev()) {
        *byte ^= part;
    }
    Ok(nonce)
}

/// The sender's side of one create: one encapsulation, and its messages one after
/// another.
pub(super) struct Sender {
    enc: [u8; 32],
    aead: LessSafeKey,
    base_nonce: Private<12>,
    /// The next message's number, or none once a message has failed.
    next: Option<u128>,
}

impl Sender {
    /// Encapsulates to the recipient with fresh randomness.
    pub(super) fn begin(recipient: &[u8], info: &[u8]) -> Result<Self, Refused> {
        let randomness = Private::random()?;
        let sender = Self::from_randomness(&randomness, recipient, info)?;
        #[cfg(test)]
        super::tests::hpke::begun(recipient, &sender.enc);
        Ok(sender)
    }

    /// For the published vectors, which give the sender's randomness.
    #[cfg(test)]
    pub(super) fn begin_with_given_randomness(
        randomness: &[u8; 32],
        recipient: &[u8],
        info: &[u8],
    ) -> Result<Self, Refused> {
        Self::from_randomness(randomness, recipient, info)
    }

    fn from_randomness(
        randomness: &[u8; 32],
        recipient: &[u8],
        info: &[u8],
    ) -> Result<Self, Refused> {
        let recipient = point(recipient)?;
        let ephemeral = PrivateHalf::from_seed(randomness);
        let enc = ephemeral.public();
        let shared = exchange(&ephemeral.0, &recipient)?;
        let schedule = Schedule::new(&shared_secret(&shared, &enc, &recipient), info);
        Ok(Self {
            enc,
            aead: schedule.aead()?,
            base_nonce: schedule.base_nonce(),
            next: Some(0),
        })
    }

    pub(super) fn enc(&self) -> &[u8; 32] {
        &self.enc
    }

    /// The end of the sequence is too far away for a test to walk there.
    #[cfg(test)]
    pub(super) fn next_is(&mut self, sequence: u128) {
        self.next = Some(sequence);
    }

    /// Seals the next message. After one that failed there is no next.
    pub(super) fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Refused> {
        #[cfg(test)]
        super::tests::hpke::seals(&self.enc);
        let sequence = self.next.take().ok_or(Refused)?;
        let nonce = message_nonce(&self.base_nonce, sequence)?;
        let mut sealed = Vec::with_capacity(plaintext.len().saturating_add(TAG));
        sealed.extend_from_slice(plaintext);
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut sealed,
            )
            .map_err(|_| Refused)?;
        self.next = Some(sequence + 1); // message_nonce has bounded it
        Ok(sealed)
    }
}

/// Opens the one message of a context, given the KEM's shared secret. Nothing is
/// given out before its tag has been checked.
pub(super) fn open_shared(
    shared_secret: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Refused> {
    let schedule = Schedule::new(shared_secret, info);
    let nonce = Nonce::assume_unique_for_key(message_nonce(&schedule.base_nonce(), 0)?);
    let mut message = ciphertext.to_vec();
    let length = schedule
        .aead()?
        .open_in_place(nonce, Aad::from(aad), &mut message)
        .map_err(|_| Refused)?
        .len();
    message.truncate(length);
    Ok(message)
}

//! HPKE's base mode, held to the vectors of RFC 9180 and to its own rules.

use super::support::{b64, unhex, unhex32, vectors, Seen, X25519};
use crate::batches::hpke::{
    check_public, message_nonce, open_shared, PrivateHalf, Refused, Schedule, Sender,
};
use ring::hmac;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// A sender that was made: how many there were before it, the key that it is for, and how
/// many messages it was given to seal.
struct Made {
    earlier: usize,
    recipient: Vec<u8>,
    messages: usize,
}

/// Every one, by what it encapsulated.
static SENDERS: Mutex<BTreeMap<[u8; 32], Made>> = Mutex::new(BTreeMap::new());

/// Where the library says that it has made a sender for this key.
pub(in crate::batches) fn begun(recipient: &[u8], enc: &[u8; 32]) {
    let mut senders = SENDERS.lock().unwrap();
    let made = Made {
        earlier: senders.len(),
        recipient: recipient.to_vec(),
        messages: 0,
    };
    senders.insert(*enc, made);
}

/// Where it says that the sender gets a message to seal.
pub(in crate::batches) fn seals(enc: &[u8; 32]) {
    if let Some(made) = SENDERS.lock().unwrap().get_mut(enc) {
        made.messages += 1;
    }
}

/// How many messages each sender for this key was given, in the order in which they were
/// made. No other test may have the key.
pub(super) fn sealed_for(recipient: &[u8]) -> Vec<usize> {
    let senders = SENDERS.lock().unwrap();
    let its = senders.values().filter(|made| made.recipient == recipient);
    let its: BTreeMap<_, _> = its.map(|made| (made.earlier, made.messages)).collect();
    its.into_values().collect()
}

fn open(
    private: &PrivateHalf,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, Refused> {
    open_shared(&*private.decapsulate(enc)?, info, aad, sealed)
}

/// SHAKE128 (FIPS 202), which the accumulated form of the vectors is made with.
/// No package of this SDK has it.
struct Shake128 {
    state: [u64; 25],
    at: usize,
    squeezing: bool,
}

impl Shake128 {
    const RATE: usize = 168;

    fn new() -> Self {
        Self {
            state: [0; 25],
            at: 0,
            squeezing: false,
        }
    }

    fn permute(&mut self) {
        const OFFSETS: [u32; 24] = [
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20,
            44,
        ];
        const LANES: [usize; 24] = [
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
        ];
        let state = &mut self.state;
        let mut register = 1u8;
        for _ in 0..24 {
            let columns: [u64; 5] =
                std::array::from_fn(|x| (0..5).fold(0, |sum, y| sum ^ state[x + 5 * y]));
            for x in 0..5 {
                let change = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
                (0..5).for_each(|y| state[x + 5 * y] ^= change);
            }
            let mut moved = state[1];
            for (lane, offset) in LANES.into_iter().zip(OFFSETS) {
                moved = std::mem::replace(&mut state[lane], moved.rotate_left(offset));
            }
            for row in state.chunks_mut(5) {
                let old: [u64; 5] = std::array::from_fn(|x| row[x]);
                (0..5).for_each(|x| row[x] = old[x] ^ (!old[(x + 1) % 5] & old[(x + 2) % 5]));
            }
            for bit in 0..7 {
                if register & 1 == 1 {
                    state[0] ^= 1 << ((1 << bit) - 1);
                }
                register = (register << 1) ^ (if register >> 7 == 1 { 0x71 } else { 0 });
            }
        }
    }

    fn mix(&mut self, byte: u8) {
        self.state[self.at / 8] ^= u64::from(byte) << (8 * (self.at % 8));
    }

    fn write(&mut self, data: &[u8]) {
        for byte in data {
            self.mix(*byte);
            self.at += 1;
            if self.at == Self::RATE {
                self.permute();
                self.at = 0;
            }
        }
    }

    fn read(&mut self, length: usize) -> Vec<u8> {
        if !self.squeezing {
            self.mix(0x1f);
            self.at = Self::RATE - 1;
            self.mix(0x80);
            self.at = Self::RATE;
            self.squeezing = true;
        }
        let bytes = (0..length).map(|_| {
            if self.at == Self::RATE {
                self.permute();
                self.at = 0;
            }
            let byte = (self.state[self.at / 8] >> (8 * (self.at % 8))) as u8;
            self.at += 1;
            byte
        });
        bytes.collect()
    }

    /// One byte that says a length, and that many bytes.
    fn next(&mut self) -> Vec<u8> {
        let length = usize::from(self.read(1)[0]);
        self.read(length)
    }
}

#[test]
fn the_tests_own_shake128_gives_the_published_digest() {
    // The digest of the empty message.
    let digest = crate::batches::frame::hex(&Shake128::new().read(32));
    assert_eq!(
        digest,
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
}

/// RFC 9180's export, which nothing of sealed batches uses.
fn export(exporter: &[u8; 32], context: &[u8], length: usize) -> Vec<u8> {
    let info = [
        &(length as u16).to_be_bytes()[..],
        b"HPKE-v1HPKE\x00\x20\x00\x01\x00\x02sec",
        context,
    ]
    .concat();
    let key = hmac::Key::new(hmac::HMAC_SHA256, exporter);
    let mut exported: Vec<u8> = Vec::new();
    let mut block: Vec<u8> = Vec::new();
    for number in 1u8..=32 {
        block = hmac::sign(&key, &[&block[..], &info, &[number]].concat())
            .as_ref()
            .to_vec();
        exported.extend(&block);
    }
    exported.truncate(length);
    exported
}

#[test]
fn rfc_9180_base_mode_matches_1000_encryptions_and_exports() {
    let file = "primitives/hpke-rfc9180.json";
    let seen = Seen::default();
    for vector in seen.cases(file, "vectors") {
        assert_eq!(
            [
                &vector["mode"],
                &vector["kem_id"],
                &vector["kdf_id"],
                &vector["aead_id"]
            ],
            [0, 32, 1, 2]
        );
        let private = PrivateHalf::from_seed(&unhex32(&vector["ikmR"]));
        assert_eq!(private.bytes().as_slice(), unhex(&vector["skRm"]));
        assert_eq!(private.public().as_slice(), unhex(&vector["pkRm"]));
        let info = unhex(&vector["info"]);
        let randomness = unhex32(&vector["ikmE"]);
        let mut sender =
            Sender::begin_with_given_randomness(&randomness, &private.public(), &info).unwrap();
        assert_eq!(sender.enc().as_slice(), unhex(&vector["enc"]));
        let (mut source, mut sink) = (Shake128::new(), Shake128::new());
        for _ in 0..1000 {
            let (aad, plaintext) = (source.next(), source.next());
            sink.write(&sender.seal(&aad, &plaintext).unwrap());
        }
        assert_eq!(sink.read(16), unhex(&vector["encryptions_accumulated"]));
        let schedule = Schedule::new(&private.decapsulate(sender.enc()).unwrap(), &info);
        let (mut source, mut sink) = (Shake128::new(), Shake128::new());
        for length in 0..1000 {
            sink.write(&export(&schedule.exporter(), &source.next(), length));
        }
        assert_eq!(sink.read(16), unhex(&vector["exports_accumulated"]));
        vector.done();
    }
    seen.is_whole(file);
}

/// The sealing vectors list every value between the randomness and the sealed
/// request. The whole bodies are in `vectors.rs`.
#[test]
fn every_value_of_the_senders_schedule_matches() {
    let file = vectors("sealing.json");
    let cases = file["cases"].as_array().unwrap().iter();
    for case in cases.filter(|case| case["recipient"]["suite"] == X25519) {
        let randomness = &case["sender_randomness"];
        let ephemeral = PrivateHalf::from_seed(&unhex32(&randomness["ikm_e_hex"]));
        assert_eq!(
            ephemeral.bytes().as_slice(),
            unhex(&randomness["ephemeral_private_hex"])
        );
        assert_eq!(
            ephemeral.public().as_slice(),
            b64(&randomness["ephemeral_public_b64"])
        );
        let expected = &case["key_schedule"];
        let shared = unhex32(&expected["shared_secret_hex"]);
        let schedule = Schedule::new(&shared, &unhex(&case["info_hex"]));
        assert_eq!(schedule.key().as_slice(), unhex(&expected["key_hex"]));
        assert_eq!(
            schedule.base_nonce().as_slice(),
            unhex(&expected["base_nonce_hex"])
        );
        assert_eq!(
            schedule.exporter().as_slice(),
            unhex(&expected["exporter_secret_hex"])
        );
        for (index, request) in case["requests"].as_array().unwrap().iter().enumerate() {
            let nonce = message_nonce(&schedule.base_nonce(), index as u128).unwrap();
            assert_eq!(nonce.as_slice(), unhex(&request["nonce_hex"]));
        }
    }
}

#[test]
fn contexts_are_fresh_and_an_answer_opens_only_as_it_was_sealed() {
    let private = PrivateHalf::from_seed(&[1; 32]);
    let info = vec![3; 70_000];
    let mut first = Sender::begin(&private.public(), &info).unwrap();
    let mut second = Sender::begin(&private.public(), &info).unwrap();
    assert_ne!(first.enc(), second.enc());
    let sealed = first.seal(&[4], b"example").unwrap();
    assert_eq!(sealed.len(), 7 + 16);
    assert_eq!(
        open(&private, first.enc(), &info, &[4], &sealed).unwrap(),
        b"example"
    );
    let empty = second.seal(&[], &[]).unwrap();
    assert_eq!(
        open(&private, second.enc(), &info, &[], &empty).unwrap(),
        b""
    );
    for place in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[place] ^= 1;
        assert_eq!(
            open(&private, first.enc(), &info, &[4], &changed),
            Err(Refused)
        );
    }
    let next = first.seal(&[4], b"example").unwrap();
    assert_ne!(next, sealed);
    let other = PrivateHalf::from_seed(&[2; 32]);
    for (private, enc, info, aad, sealed) in [
        (&private, first.enc(), &info[..], &[4][..], &next[..]),
        (&private, first.enc(), &info, &[4], &sealed[..15]),
        (&private, first.enc(), &info, &[4], &sealed[..16]),
        (&private, first.enc(), &info, &[4], &[]),
        (&private, second.enc(), &info, &[4], &sealed),
        (&other, first.enc(), &info, &[4], &sealed),
        (&private, first.enc(), &info[1..], &[4], &sealed),
        (&private, first.enc(), &info, &[], &sealed),
    ] {
        assert_eq!(open(private, enc, info, aad, sealed), Err(Refused));
    }
}

/// Points of small order, for which X25519 gives zeros whatever the private half
/// is.
#[test]
fn a_point_of_small_order_and_a_wrong_length_are_refused_in_both_directions() {
    let private = PrivateHalf::from_seed(&[1; 32]);
    let mut one = [0; 32];
    one[0] = 1;
    let mut minus_one = [0xff; 32]; // p - 1
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    let mut zero_again = minus_one; // p
    zero_again[0] = 0xed;
    let mut one_again = minus_one; // p + 1
    one_again[0] = 0xee;
    for small in [[0; 32], one, minus_one, zero_again, one_again] {
        assert_eq!(check_public(&small), Err(Refused));
        assert!(Sender::begin(&small, &[]).is_err());
        assert!(private.decapsulate(&small).is_err());
    }
    for length in [0, 31, 33, 1216] {
        let wrong = vec![9; length];
        assert_eq!(check_public(&wrong), Err(Refused));
        assert!(Sender::begin(&wrong, &[]).is_err());
        assert!(private.decapsulate(&wrong).is_err());
    }
    assert_eq!(check_public(&private.public()), Ok(()));
}

#[test]
fn the_sequence_of_nonces_ends_before_it_repeats() {
    let base = [0; 12];
    assert_eq!(message_nonce(&base, 0).unwrap(), base);
    assert_eq!(message_nonce(&base, 258).unwrap()[10..], [1, 2]);
    let last = (1u128 << 96) - 2;
    let mut expected = [0xff; 12];
    expected[11] = 0xfe;
    assert_eq!(message_nonce(&base, last).unwrap(), expected);
    for sequence in [last + 1, last + 2, u128::MAX] {
        assert_eq!(message_nonce(&base, sequence), Err(Refused));
    }
    assert_eq!(message_nonce(&[0xff; 12], 1).unwrap()[11], 0xfe);
}

#[test]
fn a_sender_that_failed_once_seals_nothing_more() {
    let private = PrivateHalf::from_seed(&[1; 32]);
    let mut sender = Sender::begin(&private.public(), &[]).unwrap();
    sender.seal(&[], b"first").unwrap();
    sender.next_is((1 << 96) - 1);
    assert_eq!(sender.seal(&[], b"beyond the last"), Err(Refused));
    assert_eq!(sender.seal(&[], b"after it"), Err(Refused));
}

/// The way in with given randomness is compiled for tests only, and what it leads
/// to is private to its file: neither the published library nor the rest of this
/// one can choose a sender's randomness.
#[test]
fn sealing_with_given_randomness_is_not_in_the_published_library() {
    // A checkout on Windows can have other ends of lines.
    let library = include_str!("../../src/batches/hpke.rs").replace("\r\n", "\n");
    let line_before = |name: &str| {
        let (before, _) = library.split_once(name).unwrap();
        let mut lines = before.lines().rev();
        let declared = lines.next().unwrap().trim().to_owned();
        (declared, lines.next().unwrap().trim().to_owned())
    };
    let (declared, attribute) = line_before("fn begin_with_given_randomness(");
    assert_eq!(
        (declared.as_str(), attribute.as_str()),
        ("pub(super)", "#[cfg(test)]")
    );
    let (declared, _) = line_before("fn from_randomness(");
    assert_eq!(declared, "", "it is private to the file");
    // Itself, the way in for tests, and the way in that draws the randomness.
    assert_eq!(library.matches("from_randomness(").count(), 3);
    let draws = "let randomness = Private::random()?;\n        \
                 let sender = Self::from_randomness(&randomness,";
    assert!(library.contains(draws));
}

#[test]
fn a_private_half_is_not_in_its_description() {
    let private = PrivateHalf::from_seed(&[1; 32]);
    assert_eq!(format!("{private:?}"), "PrivateHalf(Private(..))");
}

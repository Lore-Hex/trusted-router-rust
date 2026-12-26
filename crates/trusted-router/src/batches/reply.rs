//! What an answer of the API proves about a batch: its receipt, a refusal, or the
//! sealed detail of a request that is not valid. It is evidence, and never by
//! itself a retry, a state of the job or a permission to seal again.
//!
//! The batch that an answer has to be about comes from the job file. No key and no
//! statement is taken from what is being checked.

use super::error::{Sealed, SealedBatchError};
use super::frame::{
    create_error_info, create_error_message, from_base64, hex, invalid_value, receipt_message,
    refusal_message,
};
use super::json::Json;
use super::objects::{
    detail_from_answer, detail_plaintext, error_code, read_answer, read_one_spelling,
    refusal_from_answer, seal_from_batch_object, DetailPlaintext, SealedDetail, SignedRefusal,
    MAX_CREATE_REPLY, MAX_HANDED_ON, MAX_REJECTED_ANSWER,
};
use super::recipient::{open_message, Opener};
use super::results::BatchView;
use ed25519_dalek::{Signature, VerifyingKey};

/// Whether the epoch signed the message: strictly, so that neither another
/// spelling of a signature nor a key of small order passes.
pub(super) fn epoch_signed(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|public| {
        public
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    })
}

/// The epoch's receipt over the batch's id and its header's hash.
pub(super) fn verify_receipt(view: &BatchView, receipt: &[u8]) -> Sealed<[u8; 64]> {
    let message = receipt_message(&view.batch_id, &view.header_hash);
    <[u8; 64]>::try_from(receipt)
        .ok()
        .filter(|receipt| epoch_signed(&view.signing_public, &message, receipt))
        .ok_or_else(|| SealedBatchError::format("receipt_signature", "the receipt does not verify"))
}

/// The receipt as the job file holds it, in base64.
pub(super) fn verify_stored_receipt(view: &BatchView, receipt: &str) -> Sealed<[u8; 64]> {
    verify_receipt(view, &from_base64(receipt, "receipt")?)
}

/// The receipt in a batch object: a create's reply, a read of a running job, a
/// receipt handed on.
pub(super) fn verify_batch_object(view: &BatchView, document: &Json<'_>) -> Sealed<[u8; 64]> {
    let seal = seal_from_batch_object(document, &view.batch_id)?;
    if seal.header_hash != hex(&view.header_hash) {
        return Err(SealedBatchError::format(
            "receipt_header_hash",
            "the seal object names another header",
        ));
    }
    if seal.epoch != view.epoch {
        return Err(SealedBatchError::format(
            "receipt_epoch",
            "the seal object names another epoch",
        ));
    }
    verify_receipt(view, &seal.receipt)
}

/// A signed refusal. It reports what one holder of the epoch did, and says nothing
/// about whether the batch exists.
fn verify_refusal(view: &BatchView, refusal: SignedRefusal) -> Sealed<SignedRefusal> {
    if refusal.batch_id != view.batch_id {
        return Err(SealedBatchError::format(
            "refusal_batch_id",
            "the refusal names another batch",
        ));
    }
    if refusal.epoch != view.epoch {
        return Err(SealedBatchError::format(
            "refusal_epoch",
            "the refusal names another epoch",
        ));
    }
    let message = refusal_message(&view.batch_id, &view.header_hash, refusal.reason);
    if !epoch_signed(&view.signing_public, &message, &refusal.sig) {
        return Err(SealedBatchError::format(
            "refusal_signature",
            "the refusal does not verify",
        ));
    }
    Ok(refusal)
}

/// The refusal as the job file holds it: the base64 of its one spelling.
pub(super) fn verify_stored_refusal(view: &BatchView, refusal: &str) -> Sealed<SignedRefusal> {
    let raw = from_base64(refusal, "refusal")?;
    verify_refusal(view, read_one_spelling(&raw)?)
}

/// What a signed detail says is shown only when it opens under the result key as
/// well, so its text is not to be had without [`SignedDetail::open`].
pub(super) struct SignedDetail(SealedDetail);

pub(super) fn verify_detail(view: &BatchView, detail: SealedDetail) -> Sealed<SignedDetail> {
    if detail.enc.len() != view.header.result_suite.enc_len() {
        return Err(SealedBatchError::format(
            "detail_enc_length",
            "the detail's enc is not the result suite's",
        ));
    }
    let message = create_error_message(
        &view.batch_id,
        &view.header_hash,
        &detail.enc,
        &detail.ciphertext,
    );
    if !epoch_signed(&view.signing_public, &message, &detail.sig) {
        return Err(SealedBatchError::format(
            "detail_signature",
            "the detail does not verify",
        ));
    }
    Ok(SignedDetail(detail))
}

impl SignedDetail {
    pub(super) async fn open(&self, view: &BatchView, opener: &Opener) -> Sealed<DetailPlaintext> {
        let info = create_error_info(&view.batch_id, &view.header_hash);
        let shared = opener.shared(&self.0.enc).await;
        let plaintext = shared.and_then(|shared| open_message(&shared, &info, &self.0.ciphertext));
        let plaintext = plaintext.map_err(|error| {
            if error.is_format() {
                SealedBatchError::format("detail_open", "the detail does not open")
            } else {
                error
            }
        })?;
        detail_plaintext(&plaintext, view.header.count)
            .map_err(|error| SealedBatchError::format("detail_plaintext", error.reason()))
    }
}

/// What the answer to a create says about the batch.
pub(super) enum CreateReply {
    /// The epoch took the batch.
    Receipt([u8; 64]),
    /// An instance that holds the epoch refused the batch.
    Refusal(SignedRefusal),
    /// The gateway found a request not valid.
    Detail(SignedDetail),
    /// A `400` of another code. Nothing signs it.
    Unsigned(String),
}

pub(super) fn verify_create_reply(
    view: &BatchView,
    status: u16,
    raw: &[u8],
) -> Sealed<CreateReply> {
    match status {
        200 | 202 => {
            let reply = read_answer(raw, Some(MAX_CREATE_REPLY), "create reply")?;
            // Only the instance's own reply, which has a status, can be this large.
            if raw.len() > MAX_HANDED_ON && reply.member("status").is_none() {
                return Err(SealedBatchError::format(
                    "too_large",
                    "a handed-on answer exceeds 4096 bytes",
                ));
            }
            verify_batch_object(view, &reply).map(CreateReply::Receipt)
        }
        409 => verify_refusal(view, refusal_from_answer(raw)?).map(CreateReply::Refusal),
        400 => {
            let document = read_answer(raw, Some(MAX_REJECTED_ANSWER), "answer")?;
            match error_code(&document) {
                None | Some("") => Err(invalid_value("an error without a code")),
                Some("sealed_request_rejected") => {
                    verify_detail(view, detail_from_answer(raw)?).map(CreateReply::Detail)
                }
                Some(code) => Ok(CreateReply::Unsigned(code.to_owned())),
            }
        }
        _ => Err(invalid_value("not a reply that carries evidence")),
    }
}

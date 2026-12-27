//! Official Rust SDK for [TrustedRouter](https://trustedrouter.com).
//!
//! The crate keeps inference traffic on the attested API plane and account or
//! catalog traffic on the control plane. The async [`Client`] is the primary
//! API. Enable the default `blocking` feature for `BlockingClient`.

#![doc = include_str!("../README.md")]
#![deny(missing_docs, rustdoc::broken_intra_doc_links)]

mod attestation;
mod batches;
#[cfg(feature = "blocking")]
mod blocking;
mod client;
mod constants;
mod error;
mod oauth;
mod receipts;
mod sse;
mod telemetry;
mod tools;
mod transport;
mod types;

pub use attestation::{
    policy_from_trust_release, verify_gateway_attestation, verify_gateway_attestation_document,
    AttestationBinding, AttestationPolicy, AttestationVerificationOptions,
    DocumentVerificationOptions, GatewayAttestation, GatewayAttestationDocument, TrustRelease,
    TrustReleaseDataPolicy, TrustReleaseTls, EXPORTER_LABEL, EXPORTER_LENGTH, GCP_ISSUER,
    GCP_JWKS_URL,
};
pub use batches::{
    BatchPoolTerms, BatchRequest, Batches, DecapsulateFuture, ExternalResultKey, NewSealedBatch,
    ReplacedBatch, ReplacedEvidence, SealedBatchCreate, SealedBatchEnd, SealedBatchError,
    SealedBatchErrorKind, SealedBatchJob, SealedBatchOutcome, SealedBatchResult,
    SealedBatchResultStream, SealedBatchState, SealedBatchStatus, SealedBatchSummary,
    SealedBatchUsage, StoredSealedBatch, UnsealedBatch,
};
#[cfg(feature = "blocking")]
pub use blocking::{
    BlockingBatches, BlockingClient, BlockingSealedBatchJob, BlockingSealedBatchResults,
};
pub use client::{CallOptions, Client, ClientBuilder, Plane};
pub use constants::*;
pub use error::{ApiError, Error, ErrorKind, Result};
pub use oauth::{
    create_pkce_pair, random_oauth_state, OAuthAuthorization, OAuthAuthorizeOptions, OAuthCallback,
    OAuthKeyExchangeRequest, OAuthKeyExchangeResponse, OAuthLoopback, OAuthLoopbackOptions,
    OAuthPkcePair,
};
pub use receipts::{
    verify_receipt, MissingAttestationError, MissingBindingError, ReceiptAttestationStatus,
    ReceiptCapture, ReceiptClaims, ReceiptHashClaims, ReceiptIssuerError, ReceiptModelClaims,
    ReceiptResult, ReceiptUpstreamClaims, ReceiptVerificationError, ReceiptVerificationOptions,
    UnsupportedAttestationError,
};
pub use sse::{JsonStream, ResponseEventStream, SseEvent, SseStream, TextStream};
pub use tools::{
    advisor_tool, map_reduce_tool, selector_tool, subagent_tool, synth_tool, AdvisorToolOptions,
    MapReduceToolOptions, SelectionStrategy, SelectorToolOptions, SubagentToolOptions,
    SynthToolOptions,
};
pub use types::*;

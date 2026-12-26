//! Google Confidential Space attestation verification.
//!
//! A verified gateway token proves that a workload running the build the
//! trust release pins minted it. What it also proves about the caller's own
//! connection depends on what the caller can check, and every result reports
//! that as an [`AttestationBinding`]:
//!
//! - [`verify_gateway_attestation`] with `tls_exporter` binds the TLS session;
//! - [`verify_gateway_attestation`] with `tls_certificate_der` binds the leaf
//!   certificate;
//! - [`verify_gateway_attestation_document`] binds nothing, for callers that
//!   cannot see the TLS connection (reqwest does not expose it).

use crate::client::address;
use crate::{telemetry::wire::sdk_user_agent, Error, Result};
use constant_time_eq::constant_time_eq;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Issuer used by Google Confidential Space attestation JWTs.
pub const GCP_ISSUER: &str = "https://confidentialcomputing.googleapis.com";
/// Public Google JWKS for Confidential Space workload attestations.
pub const GCP_JWKS_URL: &str = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com";
/// RFC 9266 channel-binding label committed by the gateway.
pub const EXPORTER_LABEL: &str = "EXPORTER-Channel-Binding";
/// Required TLS exporter length.
pub const EXPORTER_LENGTH: usize = 32;

/// What a verified attestation proves about the connection the caller's
/// requests travel over, weakest first.
///
/// Every check on the token itself (Google's signature, issuer, audience,
/// expiry, production Confidential Space claims, image pins) passes before any
/// of these is reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestationBinding {
    /// Nothing ties the token to your connection. With a fresh nonce it shows
    /// a workload running a pinned build answered your challenge just now; it
    /// does not show that your requests reach that workload. Anything that can
    /// reach the gateway (a proxy, a relay, a TLS-terminating middlebox) can
    /// obtain such a token for your nonce and still serve your traffic itself.
    #[default]
    None,
    /// You supplied the DER leaf certificate of your own TLS connection, and
    /// the token commits to its SHA-256. A relay that terminates TLS presents a
    /// different certificate unless it holds the gateway's key.
    TlsCert,
    /// The token commits to the RFC 9266 exporter of your own TLS session, so
    /// it was minted inside that session.
    TlsExporter,
}

/// Pinned workload values that a gateway attestation must match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationPolicy {
    /// Required JWT audience.
    pub audience: String,
    /// Optional TLS leaf certificate SHA-256 pin.
    pub expected_cert_sha256: Option<String>,
    /// Optional container digest pin.
    pub expected_image_digest: Option<String>,
    /// Published transition set accepted during staged rollouts.
    #[serde(default)]
    pub expected_image_digests: Vec<String>,
    /// Optional container reference pin.
    pub expected_image_reference: Option<String>,
    /// Published image-reference transition set accepted during staged rollouts.
    #[serde(default)]
    pub expected_image_references: Vec<String>,
    /// Development-only escape hatch. Production callers should leave this false.
    #[serde(default)]
    pub allow_debug: bool,
}

impl AttestationPolicy {
    /// Whether this policy constrains *which* workload image is acceptable.
    ///
    /// Both image checks go through a private helper that is a no-op on an
    /// empty accepted set, so a policy pinning neither a digest nor a reference
    /// accepts any genuinely-attested Confidential Space workload — it proves
    /// "some CSP VM" rather than "the gateway build we published". Policy
    /// construction and verification both refuse that state rather than
    /// silently downgrading the guarantee.
    #[must_use]
    pub fn pins_image_identity(&self) -> bool {
        let has_pin = |single: &Option<String>, set: &[String]| {
            if set.is_empty() {
                single.as_ref().is_some_and(|value| !value.is_empty())
            } else {
                set.iter().any(|value| !value.is_empty())
            }
        };
        has_pin(&self.expected_image_digest, &self.expected_image_digests)
            || has_pin(
                &self.expected_image_reference,
                &self.expected_image_references,
            )
    }
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            audience: "quill-cloud".to_owned(),
            expected_cert_sha256: None,
            expected_image_digest: None,
            expected_image_digests: Vec::new(),
            expected_image_reference: None,
            expected_image_references: Vec::new(),
            allow_debug: false,
        }
    }
}

/// TLS metadata in the signed public trust release.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustReleaseTls {
    /// Public TLS mode.
    #[serde(default)]
    pub mode: String,
    /// Bound public hostname.
    #[serde(default)]
    pub hostname: String,
    /// Future fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Prompt and control-plane commitments in the trust release.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustReleaseDataPolicy {
    /// Whether prompt/output storage is enabled.
    #[serde(default)]
    pub prompt_output_storage: bool,
    /// Whether the control plane receives prompts.
    #[serde(default)]
    pub control_plane_prompt_access: bool,
    /// Future fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Signed public release metadata used to pin the attested image.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustRelease {
    /// Attestation platform.
    #[serde(default)]
    pub platform: String,
    /// Source repository.
    #[serde(default)]
    pub source_repo: String,
    /// Source repository map.
    #[serde(default)]
    pub source_repositories: BTreeMap<String, String>,
    /// Source commit.
    #[serde(default)]
    pub source_commit: String,
    /// Container image reference.
    #[serde(default)]
    pub image_reference: String,
    /// Image references accepted while a staged rollout is in progress.
    #[serde(default)]
    pub accepted_image_references: Vec<String>,
    /// Container image digest.
    #[serde(default)]
    pub image_digest: String,
    /// Digests accepted while a staged rollout is in progress.
    #[serde(default)]
    pub accepted_image_digests: Vec<String>,
    /// Published issuer.
    #[serde(default)]
    pub attestation_issuer: String,
    /// Published audience.
    #[serde(default)]
    pub attestation_audience: String,
    /// Public API base URL.
    #[serde(default)]
    pub api_base_url: String,
    /// TLS metadata.
    #[serde(default)]
    pub tls: Option<TrustReleaseTls>,
    /// Data handling metadata.
    #[serde(default)]
    pub data_policy: Option<TrustReleaseDataPolicy>,
    /// Future fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Builds a fail-closed policy from a trust release.
pub fn policy_from_trust_release(
    release: &TrustRelease,
    cert_sha256: Option<String>,
) -> Result<AttestationPolicy> {
    let expected_image_digests = if release.accepted_image_digests.is_empty() {
        nonempty(&release.image_digest).into_iter().collect()
    } else {
        release.accepted_image_digests.clone()
    };
    let expected_image_references = if release.accepted_image_references.is_empty() {
        nonempty(&release.image_reference).into_iter().collect()
    } else {
        release.accepted_image_references.clone()
    };
    let policy = AttestationPolicy {
        audience: if release.attestation_audience.is_empty() {
            "quill-cloud".to_owned()
        } else {
            release.attestation_audience.clone()
        },
        expected_cert_sha256: cert_sha256,
        expected_image_digest: nonempty(&release.image_digest),
        expected_image_digests,
        expected_image_reference: nonempty(&release.image_reference),
        expected_image_references,
        allow_debug: false,
    };
    if !policy.pins_image_identity() {
        // A truncated body, an error page that happens to parse as JSON, or a
        // schema change all land here. Returning the policy anyway would leave
        // the caller believing it verified a specific build while both image
        // checks silently no-op, so refuse where the degraded input is visible.
        return Err(Error::Attestation(
            "trust release pins no image identity (none of image_digest, \
             accepted_image_digests, image_reference, accepted_image_references); \
             refusing to build a policy that would accept any Confidential Space workload"
                .to_owned(),
        ));
    }
    Ok(policy)
}

/// Inputs for offline or live attestation verification.
///
/// Its `Debug` form says whether there is an HTTP client and a TLS exporter, and shows
/// nothing of either: a client can have credentials in its default headers.
#[derive(Clone)]
pub struct AttestationVerificationOptions {
    /// Policy to enforce.
    pub policy: AttestationPolicy,
    /// Fresh caller nonce supplied to `/attestation`.
    pub nonce_hex: Option<String>,
    /// TLS leaf certificate from the same verified connection.
    pub tls_certificate_der: Option<Vec<u8>>,
    /// RFC 9266 TLS exporter from the same verified connection.
    pub tls_exporter: Option<Vec<u8>>,
    /// Pre-fetched Google JWKS for deterministic/offline verification.
    pub jwks: Option<Value>,
    /// Optional JWKS endpoint override.
    pub jwks_url: Option<String>,
    /// Optional HTTP client for JWKS retrieval.
    ///
    /// When omitted, verification uses a fresh SDK-owned client that never
    /// follows redirects. Reqwest clients are immutable, so a supplied client
    /// is used verbatim: its redirect policy, cookie store, and default headers
    /// are an explicit caller-owned trust boundary.
    pub http_client: Option<reqwest::Client>,
}

impl fmt::Debug for AttestationVerificationOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestationVerificationOptions")
            .field("policy", &self.policy)
            .field("nonce_hex", &self.nonce_hex)
            .field("tls_certificate_der", &self.tls_certificate_der)
            .field("has_tls_exporter", &self.tls_exporter.is_some())
            .field("jwks", &self.jwks)
            .field("jwks_url", &self.jwks_url.as_deref().map(address))
            .field("has_http_client", &self.http_client.is_some())
            .finish()
    }
}

/// Verified gateway attestation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayAttestation {
    /// Which connection evidence was compared. With
    /// [`AttestationBinding::None`], `cert_sha256` is only what the token
    /// claims; nothing compared it with a connection.
    #[serde(default)]
    pub binding: AttestationBinding,
    /// TLS certificate SHA-256 committed by the JWT.
    pub cert_sha256: String,
    /// Attested container digest.
    pub image_digest: String,
    /// Attested container reference.
    pub image_reference: String,
    /// Verified caller nonce.
    pub nonce: Option<String>,
    /// JWT expiration.
    pub expires_at: i64,
    /// JWT issuer.
    pub issuer: String,
    /// Required audience that matched.
    pub audience: String,
    /// Fully verified claims.
    pub raw_claims: Value,
}

/// Inputs for [`verify_gateway_attestation_document`].
///
/// Its `Debug` form says whether there is an HTTP client, and shows nothing of it: a client
/// can have credentials in its default headers.
#[derive(Clone)]
pub struct DocumentVerificationOptions {
    /// Policy to enforce; it must pin an image.
    pub policy: AttestationPolicy,
    /// 16 to 64 fresh random bytes as hex, sent as `/attestation?nonce=`.
    pub nonce_hex: String,
    /// Pre-fetched Google JWKS for deterministic/offline verification.
    pub jwks: Option<Value>,
    /// Optional JWKS endpoint override.
    pub jwks_url: Option<String>,
    /// Optional HTTP client for JWKS retrieval, with the same trust boundary as
    /// [`AttestationVerificationOptions::http_client`].
    pub http_client: Option<reqwest::Client>,
}

impl fmt::Debug for DocumentVerificationOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentVerificationOptions")
            .field("policy", &self.policy)
            .field("nonce_hex", &self.nonce_hex)
            .field("jwks", &self.jwks)
            .field("jwks_url", &self.jwks_url.as_deref().map(address))
            .field("has_http_client", &self.http_client.is_some())
            .finish()
    }
}

/// Result of [`verify_gateway_attestation_document`].
///
/// It has no `cert_sha256`: the document names no certificate as the
/// connection's, so code written against [`GatewayAttestation`] that reads one
/// fails to compile rather than trusting it. [`Self::binding`] is always
/// [`AttestationBinding::None`].
#[derive(Debug, Clone, Serialize)]
pub struct GatewayAttestationDocument {
    binding: AttestationBinding,
    /// SHA-256-shaped values the token commits to other than your nonce:
    /// labelled certificate claims when present, then `eat_nonce` entries,
    /// lowercased and deduplicated. The gateway's TLS leaf certificate hash is
    /// among them, alongside other per-instance or per-connection commitments,
    /// so test membership rather than picking an entry. A match is a comparison
    /// you make, not a binding this SDK checked; when you hold the certificate,
    /// pass it to [`verify_gateway_attestation`] as `tls_certificate_der`.
    pub cert_sha256_candidates: Vec<String>,
    /// Attested container digest.
    pub image_digest: String,
    /// Attested container reference.
    pub image_reference: String,
    /// The fresh nonce you supplied, found in the token's `eat_nonce`.
    pub nonce: String,
    /// JWT expiration.
    pub expires_at: i64,
    /// JWT issuer.
    pub issuer: String,
    /// Required audience that matched.
    pub audience: String,
    /// Fully verified claims.
    pub raw_claims: Value,
}

impl GatewayAttestationDocument {
    /// Always [`AttestationBinding::None`]: document verification checks no
    /// TLS evidence.
    #[must_use]
    pub const fn binding(&self) -> AttestationBinding {
        self.binding
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttestationBindingMode {
    LiveChannel,
    // Checks the token alone: no TLS evidence, and the nonce (or receipt-key
    // commitment) must be in `eat_nonce` itself.
    Document,
}

/// Verifies a Google-signed Confidential Space JWT and every `TrustedRouter` pin.
///
/// The token must commit to a TLS certificate hash. Live gateway tokens carry
/// it only as an `eat_nonce` entry, which is found by hashing
/// `tls_certificate_der`, so without the certificate this fails. A caller that
/// cannot see its TLS connection uses [`verify_gateway_attestation_document`]
/// instead and gets [`AttestationBinding::None`] rather than a certificate
/// binding it never checked. The result's `binding` reports which connection
/// evidence was checked.
pub async fn verify_gateway_attestation(
    document: &[u8],
    options: AttestationVerificationOptions,
) -> Result<GatewayAttestation> {
    let claims = verified_jwt_claims(document, &options).await?;
    verify_claims(claims, &options, AttestationBindingMode::LiveChannel)
}

/// Verifies a gateway attestation document on its own, with no TLS binding.
///
/// For callers that cannot see the TLS connection their requests use, which
/// includes every caller of this crate's reqwest-based [`crate::Client`]. It
/// runs every check [`verify_gateway_attestation`] runs on the token (Google's
/// signature, issuer, audience, expiry, production Confidential Space claims,
/// and the policy's image pins) and requires `nonce_hex` in `eat_nonce`, so the
/// token was minted for this challenge rather than replayed.
///
/// It checks no TLS certificate or exporter, and the result says so with
/// [`AttestationBinding::None`]. A verified document shows that a workload
/// running a pinned build answered your challenge; it does not show that your
/// other requests reach that workload. Because nothing here trusts the
/// transport, the document may be fetched through a relay without weakening the
/// result; the JWKS and the policy must not come from that relay.
///
/// A missing, short, or non-hex nonce is refused before any network or crypto
/// work.
pub async fn verify_gateway_attestation_document(
    document: &[u8],
    options: DocumentVerificationOptions,
) -> Result<GatewayAttestationDocument> {
    if !is_fresh_nonce_hex(&options.nonce_hex) {
        return Err(Error::Attestation(
            "document verification requires a fresh nonce of 16 to 64 random bytes as hex"
                .to_owned(),
        ));
    }
    let options = AttestationVerificationOptions {
        policy: options.policy,
        nonce_hex: Some(options.nonce_hex),
        tls_certificate_der: None,
        tls_exporter: None,
        jwks: options.jwks,
        jwks_url: options.jwks_url,
        http_client: options.http_client,
    };
    let claims = verified_jwt_claims(document, &options).await?;
    let verified = verify_claims(claims, &options, AttestationBindingMode::Document)?;
    let nonce = verified.nonce.unwrap_or_default();
    Ok(GatewayAttestationDocument {
        binding: AttestationBinding::None,
        cert_sha256_candidates: cert_sha256_candidates(&verified.raw_claims, &nonce),
        image_digest: verified.image_digest,
        image_reference: verified.image_reference,
        nonce,
        expires_at: verified.expires_at,
        issuer: verified.issuer,
        audience: verified.audience,
        raw_claims: verified.raw_claims,
    })
}

/// Verifies a Google-signed receipt-key attestation without live-channel binding.
pub(crate) async fn verify_receipt_key_attestation(
    document: &[u8],
    options: AttestationVerificationOptions,
) -> Result<()> {
    if options.nonce_hex.is_none() {
        return Err(Error::Attestation(
            "receipt key commitment is required".to_owned(),
        ));
    }
    let claims = verified_jwt_claims(document, &options).await?;
    verify_claims(claims, &options, AttestationBindingMode::Document)?;
    Ok(())
}

async fn verified_jwt_claims(
    document: &[u8],
    options: &AttestationVerificationOptions,
) -> Result<Value> {
    let token = std::str::from_utf8(document)
        .map_err(|error| Error::Attestation(format!("attestation is not ASCII JWT: {error}")))?
        .trim();
    if token.split('.').count() != 3 {
        return Err(Error::Attestation("expected three JWT segments".to_owned()));
    }
    let header = decode_header(token)
        .map_err(|error| Error::Attestation(format!("invalid JWT header: {error}")))?;
    if header.alg != Algorithm::RS256 {
        return Err(Error::Attestation("expected RS256 JWT".to_owned()));
    }
    let kid = header
        .kid
        .ok_or_else(|| Error::Attestation("JWT header is missing kid".to_owned()))?;
    let jwks = match options.jwks.clone() {
        Some(value) => value,
        None => fetch_jwks(options).await?,
    };
    let key = jwks
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|key| key.get("kid").and_then(Value::as_str) == Some(kid.as_str()))
        })
        .ok_or_else(|| Error::Attestation("no JWK matches JWT kid".to_owned()))?;
    if key.get("kty").and_then(Value::as_str) != Some("RSA") {
        return Err(Error::Attestation("attestation JWK is not RSA".to_owned()));
    }
    let modulus = key
        .get("n")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Attestation("JWK is missing modulus".to_owned()))?;
    let exponent = key
        .get("e")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Attestation("JWK is missing exponent".to_owned()))?;
    let decoding_key = DecodingKey::from_rsa_components(modulus, exponent)
        .map_err(|error| Error::Attestation(format!("malformed RSA JWK: {error}")))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[GCP_ISSUER]);
    validation.set_audience(&[options.policy.audience.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let claims = decode::<Value>(token, &decoding_key, &validation)
        .map_err(|error| Error::Attestation(format!("JWT verification failed: {error}")))?
        .claims;
    Ok(claims)
}

async fn fetch_jwks(options: &AttestationVerificationOptions) -> Result<Value> {
    let client = match options.http_client.clone() {
        Some(client) => client,
        // The default URL is a third-party GCP endpoint, so this sends the SDK
        // name/version/runtime there: the same identity sent to TrustedRouter
        // and by every other SDK-owned request.
        None => reqwest::Client::builder()
            .user_agent(sdk_user_agent())
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                Error::Attestation(format!("cannot build JWKS HTTP client: {error}"))
            })?,
    };
    let response = client
        .get(options.jwks_url.as_deref().unwrap_or(GCP_JWKS_URL))
        .send()
        .await
        .map_err(|error| Error::Attestation(format!("JWKS fetch failed: {error}")))?;
    if !response.status().is_success() {
        return Err(Error::Attestation(format!(
            "JWKS fetch returned HTTP {}",
            response.status()
        )));
    }
    response
        .json()
        .await
        .map_err(|error| Error::Attestation(format!("invalid JWKS JSON: {error}")))
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the ordered protocol checks together for review"
)]
fn verify_claims(
    claims: Value,
    options: &AttestationVerificationOptions,
    binding_mode: AttestationBindingMode,
) -> Result<GatewayAttestation> {
    let policy = &options.policy;
    if !policy.allow_debug
        && !claims
            .get("dbgstat")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("disabled-since-boot"))
    {
        return Err(Error::Attestation(
            "debug state must be disabled-since-boot".to_owned(),
        ));
    }
    if claims.get("swname").and_then(Value::as_str) != Some("CONFIDENTIAL_SPACE") {
        return Err(Error::Attestation(
            "workload is not Confidential Space".to_owned(),
        ));
    }
    if claims.get("secboot").and_then(Value::as_bool) != Some(true) {
        return Err(Error::Attestation("Secure Boot is not attested".to_owned()));
    }
    let hardware = claims
        .get("hwmodel")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !matches!(hardware, "GCP_AMD_SEV" | "GCP_AMD_SEV_ES" | "GCP_INTEL_TDX") {
        return Err(Error::Attestation(format!(
            "unsupported confidential hardware: {hardware}"
        )));
    }
    let image_digest = optional_claim_string(&claims, "/submods/container/image_digest")?;
    let image_reference = optional_claim_string(&claims, "/submods/container/image_reference")?;
    let expires_at = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::Attestation("exp must be an integer".to_owned()))?;
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Attestation("iss must be a string".to_owned()))?
        .to_owned();
    if !policy.pins_image_identity() {
        // Defence in depth for hand-constructed policies: `require_one_of` is a
        // no-op on an empty accepted set, so reaching it with nothing pinned
        // would accept any attested workload.
        return Err(Error::Attestation(
            "attestation policy pins no image identity; refusing to verify against a \
             policy that cannot distinguish the gateway from any other workload"
                .to_owned(),
        ));
    }
    let accepted_image_digests = if policy.expected_image_digests.is_empty() {
        policy
            .expected_image_digest
            .iter()
            .cloned()
            .collect::<Vec<_>>()
    } else {
        policy.expected_image_digests.clone()
    };
    require_one_of("image digest", &image_digest, &accepted_image_digests)?;
    let accepted_image_references = if policy.expected_image_references.is_empty() {
        policy
            .expected_image_reference
            .iter()
            .cloned()
            .collect::<Vec<_>>()
    } else {
        policy.expected_image_references.clone()
    };
    require_one_of(
        "image reference",
        &image_reference,
        &accepted_image_references,
    )?;
    let eat_nonces = claims.get("eat_nonce");
    let nonces = string_list(
        eat_nonces
            .or_else(|| claims.get("nonces"))
            .unwrap_or(&Value::Null),
    )?;
    if let Some(nonce) = options.nonce_hex.as_ref() {
        let nonce_present = match binding_mode {
            AttestationBindingMode::LiveChannel => nonces.iter().any(|value| safe_eq(value, nonce)),
            // Receipt-key commitments and document challenges must appear in
            // eat_nonce itself, never only in the legacy `nonces` fallback.
            AttestationBindingMode::Document => string_list(eat_nonces.unwrap_or(&Value::Null))?
                .iter()
                .any(|value| safe_eq(&value.to_ascii_lowercase(), &nonce.to_ascii_lowercase())),
        };
        if !nonce_present {
            return Err(Error::Attestation("nonce is not bound in JWT".to_owned()));
        }
    }
    if binding_mode == AttestationBindingMode::Document {
        // A receipt attestation certifies a durable signing key, and a
        // document check has no connection to compare. Neither is evidence
        // about the verifier's current TLS connection.
        return Ok(GatewayAttestation {
            binding: AttestationBinding::None,
            cert_sha256: String::new(),
            image_digest,
            image_reference,
            nonce: options.nonce_hex.clone(),
            expires_at,
            issuer,
            audience: policy.audience.clone(),
            raw_claims: claims,
        });
    }
    if let Some(exporter) = options.tls_exporter.as_ref() {
        if exporter.len() != EXPORTER_LENGTH {
            return Err(Error::Attestation(format!(
                "TLS exporter must be {EXPORTER_LENGTH} bytes"
            )));
        }
        let nonce = options
            .nonce_hex
            .as_ref()
            .ok_or_else(|| Error::Attestation("fresh nonce required with exporter".to_owned()))?;
        let exporter_hex = hex(exporter);
        if safe_eq(&nonce.to_ascii_lowercase(), &exporter_hex) {
            return Err(Error::Attestation(
                "fresh nonce must differ from TLS exporter".to_owned(),
            ));
        }
        if !nonces
            .iter()
            .any(|value| safe_eq(&value.to_ascii_lowercase(), &exporter_hex))
        {
            return Err(Error::Attestation(
                "TLS exporter is not bound in JWT".to_owned(),
            ));
        }
    }
    let actual_cert = options
        .tls_certificate_der
        .as_ref()
        .map(|certificate| hex(&Sha256::digest(certificate)));
    let cert_sha256 = claims
        .get("tls_cert_sha256")
        .or_else(|| claims.get("workload_tls_cert_sha256"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            actual_cert.as_ref().and_then(|actual| {
                nonces
                    .iter()
                    .any(|nonce| safe_eq(&nonce.to_ascii_lowercase(), actual))
                    .then(|| actual.clone())
            })
        })
        .ok_or_else(|| {
            Error::Attestation(if options.tls_certificate_der.is_some() {
                "JWT does not bind a TLS certificate".to_owned()
            } else {
                "JWT does not bind a TLS certificate; pass tls_certificate_der from this \
                 connection, or use verify_gateway_attestation_document for document-only \
                 verification"
                    .to_owned()
            })
        })?;
    if cert_sha256.len() != 64 || !cert_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Attestation(
            "invalid TLS certificate commitment".to_owned(),
        ));
    }
    if let Some(actual) = actual_cert.as_ref() {
        if !safe_eq(actual, &cert_sha256) {
            return Err(Error::Attestation(
                "TLS certificate does not match JWT".to_owned(),
            ));
        }
    }
    require_equal(
        "TLS certificate",
        &cert_sha256,
        policy.expected_cert_sha256.as_deref(),
    )?;
    // A policy pin compares the token with a published hash, not with this
    // connection, so it does not raise the binding on its own.
    let binding = if options.tls_exporter.is_some() {
        AttestationBinding::TlsExporter
    } else if actual_cert.is_some() {
        AttestationBinding::TlsCert
    } else {
        AttestationBinding::None
    };
    Ok(GatewayAttestation {
        binding,
        cert_sha256,
        image_digest,
        image_reference,
        nonce: options.nonce_hex.clone(),
        expires_at,
        issuer,
        audience: policy.audience.clone(),
        raw_claims: claims,
    })
}

/// 16 to 64 bytes as hex. 16 bytes is the least a caller-chosen challenge
/// should carry; the upper bound only keeps input sane (the gateway enforces
/// its own, lower, limit).
fn is_fresh_nonce_hex(nonce: &str) -> bool {
    (32..=128).contains(&nonce.len())
        && nonce.len().is_multiple_of(2)
        && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn cert_sha256_candidates(claims: &Value, nonce_hex: &str) -> Vec<String> {
    let nonce = nonce_hex.to_ascii_lowercase();
    let labelled = ["tls_cert_sha256", "workload_tls_cert_sha256"]
        .into_iter()
        .filter_map(|name| claims.get(name));
    let eat_nonce = match claims.get("eat_nonce") {
        Some(Value::Array(values)) => values.iter().collect(),
        Some(value) => vec![value],
        None => Vec::new(),
    };
    let mut candidates: Vec<String> = Vec::new();
    for value in labelled.chain(eat_nonce) {
        let Some(text) = value.as_str().filter(|text| is_sha256_hex(text)) else {
            continue;
        };
        let hex = text.to_ascii_lowercase();
        if hex != nonce && !candidates.contains(&hex) {
            candidates.push(hex);
        }
    }
    candidates
}

fn optional_claim_string(claims: &Value, pointer: &str) -> Result<String> {
    match claims.pointer(pointer) {
        None => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(Error::Attestation(format!("{pointer} must be a string"))),
    }
}

fn string_list(value: &Value) -> Result<Vec<String>> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(value) => Ok(vec![value.clone()]),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Attestation("nonce must be a string".to_owned()))
            })
            .collect(),
        _ => Err(Error::Attestation(
            "nonces must be a string or string array".to_owned(),
        )),
    }
}

fn require_equal(field: &str, actual: &str, expected: Option<&str>) -> Result<()> {
    if let Some(expected) = expected.filter(|value| !value.is_empty()) {
        if !safe_eq(actual, expected) {
            return Err(Error::Attestation(format!("{field} pin mismatch")));
        }
    }
    Ok(())
}

fn require_one_of(field: &str, actual: &str, expected: &[String]) -> Result<()> {
    if !expected.is_empty()
        && !expected
            .iter()
            .any(|value| !value.is_empty() && safe_eq(actual, value))
    {
        return Err(Error::Attestation(format!("{field} pin mismatch")));
    }
    Ok(())
}

fn safe_eq(left: &str, right: &str) -> bool {
    left.len() == right.len() && constant_time_eq(left.as_bytes(), right.as_bytes())
}

fn hex(value: &[u8]) -> String {
    use std::fmt::Write;
    value.iter().fold(
        String::with_capacity(value.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    )
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::as_conversions,
    reason = "Test assertions and fixture construction deliberately fail loudly"
)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY_COMMITMENT: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";

    fn key_binding_claims(commitment_position: usize) -> Value {
        let mut nonces = vec!["1".repeat(64), "2".repeat(64)];
        nonces.insert(commitment_position, KEY_COMMITMENT.to_owned());
        json!({
            "iss": GCP_ISSUER,
            "aud": "quill-cloud",
            "exp": 4_000_000_000_i64,
            "dbgstat": "disabled-since-boot",
            "swname": "CONFIDENTIAL_SPACE",
            "secboot": true,
            "hwmodel": "GCP_INTEL_TDX",
            "eat_nonce": nonces,
            "submods": {"container": {
                "image_digest": "sha256:trusted",
                "image_reference": "registry.example/trusted:release"
            }}
        })
    }

    fn receipt_options(commitment: &str) -> AttestationVerificationOptions {
        AttestationVerificationOptions {
            policy: AttestationPolicy {
                expected_image_digest: Some("sha256:trusted".to_owned()),
                expected_image_reference: Some("registry.example/trusted:release".to_owned()),
                ..AttestationPolicy::default()
            },
            nonce_hex: Some(commitment.to_owned()),
            tls_certificate_der: None,
            tls_exporter: None,
            jwks: None,
            jwks_url: None,
            http_client: None,
        }
    }

    #[test]
    fn receipt_key_claims_pass_without_channel_binding_but_live_claims_do_not() {
        let claims = key_binding_claims(2);
        let options = receipt_options(KEY_COMMITMENT);

        let verified =
            verify_claims(claims.clone(), &options, AttestationBindingMode::Document).unwrap();
        assert_eq!(verified.cert_sha256, "");
        assert_eq!(verified.nonce.as_deref(), Some(KEY_COMMITMENT));

        let error =
            verify_claims(claims, &options, AttestationBindingMode::LiveChannel).unwrap_err();
        assert!(error.to_string().contains("TLS certificate"));
    }

    #[test]
    fn receipt_key_commitment_is_set_membership_at_any_nonce_position() {
        for position in [0, 2] {
            verify_claims(
                key_binding_claims(position),
                &receipt_options(KEY_COMMITMENT),
                AttestationBindingMode::Document,
            )
            .unwrap();
        }
    }

    #[test]
    fn receipt_key_claims_reject_the_wrong_commitment() {
        let mut claims = key_binding_claims(2);
        claims["nonces"] = json!(["f".repeat(64)]);
        let error = verify_claims(
            claims,
            &receipt_options(&"f".repeat(64)),
            AttestationBindingMode::Document,
        )
        .unwrap_err();
        assert!(error.to_string().contains("nonce is not bound"));
    }
    #[test]
    fn malformed_attestation_claims_are_not_defaulted() {
        for (pointer, replacement) in [
            ("/submods/container/image_digest", json!(7)),
            ("/submods/container/image_reference", json!([])),
            ("/exp", json!("tomorrow")),
            ("/iss", json!(7)),
            ("/eat_nonce", json!([KEY_COMMITMENT, 7])),
            ("/eat_nonce", json!(7)),
        ] {
            let mut claims = key_binding_claims(0);
            *claims.pointer_mut(pointer).unwrap() = replacement;
            let mut options = receipt_options(KEY_COMMITMENT);
            // Validate malformed fields even when only the other image field is pinned,
            // or when the caller isn't asking for nonce membership.
            if pointer.ends_with("image_digest") {
                options.policy.expected_image_digest = None;
            }
            if pointer.ends_with("image_reference") {
                options.policy.expected_image_reference = None;
            }
            if pointer == "/eat_nonce" {
                options.nonce_hex = None;
            }
            assert!(
                matches!(
                    verify_claims(claims, &options, AttestationBindingMode::Document),
                    Err(Error::Attestation(_))
                ),
                "{pointer}"
            );
        }
    }
    #[test]
    fn empty_image_pin_cannot_match_a_missing_claim() {
        let mut claims = key_binding_claims(0);
        claims
            .pointer_mut("/submods/container")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("image_digest");
        let mut options = receipt_options(KEY_COMMITMENT);
        options.policy.expected_image_digests = vec!["sha256:trusted".to_owned(), String::new()];
        options.policy.expected_image_reference = None;
        assert!(matches!(
            verify_claims(claims, &options, AttestationBindingMode::Document),
            Err(Error::Attestation(_))
        ));
    }
}

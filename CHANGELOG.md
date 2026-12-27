# Changelog

## 0.6.1

### Fixed

- `chat_completions`, `responses` and `messages` wait up to an hour for their answer,
  and so do `tr_chat_completions` and `tr_responses` of the C library. They gave up
  after two minutes, though the gateway allows an answer an hour, and nothing of it
  arrives before it is complete. The limit is for each attempt, as before: for its
  response to begin, and again for the rest of it. A `timeout` that you give, to the
  call or to the client, counts as before. Streams and every other call keep their
  limit.

### Added

- `DEFAULT_ANSWER_TIMEOUT`, which is the hour.

## 0.6.0

### Added

- **Encrypted batches.** `Client::batches` makes, follows and opens batches that are
  sealed on your machine: `create`, `open`, and the job's `state`, `refresh`, `wait`,
  `results` and `verify`. Sealed batches are end-to-end encrypted. The library checks
  the gateway's sealing key, writes the job file and the sealed body, and only then
  sends the batch. It gives no answer before the signed summary and the whole set of
  answers have passed their checks. Job files with an X25519 result key can be handed to
  the Python, JavaScript and Go SDKs and taken from them.
- **Sealed Pool orders**: `NewSealedBatch::pool` with `BatchPoolTerms`.
- **Unsealed batches**: `Batches::create_unsealed` and `Batches::retrieve_unsealed`.
- `BlockingClient::batches` has the same calls, with an iterator of results.
- The feature `sealed-batches`, which is off by default. Making a new sealed batch
  needs it, since it brings the packages that check the Sigstore signature of the
  custody list. Every other call works without it. With the feature on, `rustls` has
  two cryptography providers in your program, so code of your own that makes a `rustls`
  configuration has to name one.
- `Error::SealedBatch` with a `SealedBatchError`, `ErrorKind::SealedBatch`, and
  `Error::sealed_batch_error`. The C ABI's error kinds get the number 14 for it.

### Changed

- **Breaking:** `Error` and `ErrorKind` have a new variant. A `match` without a
  wildcard arm needs an arm for it.

### Fixed

- The `Debug` forms of `Client`, `ClientBuilder`, `CallOptions` and `BlockingClient` no
  longer show the API key and the values of the headers that you give, only whether there
  is a key and the headers' names. They show the workspace ID and the idempotency key as
  before.
- The `Debug` forms of the sign-in types no longer show the delegated key, the code, the
  verifier, the state and who signed in: `OAuthPkcePair`, `OAuthAuthorizeOptions`,
  `OAuthAuthorization`, `OAuthKeyExchangeRequest`, `OAuthKeyExchangeResponse`,
  `OAuthCallback`, `OAuthLoopbackOptions` and `OAuthLoopback`. They show the challenge,
  which does not tell the verifier with `S256`, the one method that this SDK makes.
- The `Debug` forms of `AttestationVerificationOptions` and `DocumentVerificationOptions`
  no longer show the HTTP client that you give, whose default headers can be credentials.
  That of `BroadcastDestination` shows of the endpoint only the scheme, the host and a
  port that is not the usual one.

## 0.5.3

- The README and `PARITY.md` say that this SDK has no calls for batches, and that
  the Python, JavaScript and Go SDKs create and read encrypted ones. The code is
  the same as in 0.5.2.

## 0.5.2

- Support the `verified` privacy floor with data collection denied. The existing `confidential` spelling remains available.

### Security

- Dependency updates for eight RustSec advisories reported by `cargo audit`:
  `ed25519-dalek` 2.2 → 3.0, which brings `curve25519-dalek` 5.1
  (RUSTSEC-2026-0620); `rustls-webpki` (RUSTSEC-2026-0382), `webpki-roots`
  (RUSTSEC-2026-0381), `serde_json` (RUSTSEC-2026-0649, -0650, -0659), `url`
  (RUSTSEC-2026-0592) and `quinn-udp` (RUSTSEC-2026-0538) by lockfile update.
  `tokio` is updated for RUSTSEC-2026-0386, and four yanked crates
  (`pin-project-lite`, `serde`, `serde_core`, `serde_derive`) are replaced.
  The public API is unchanged. The minimum supported Rust version stays at 1.88.

## 0.5.1 — 2026-10-15

### Fixed

- `Client::attestation` requested `/v1/attestation`, which the live gateway
  answers with 401 ("Invalid API key"), so it never returned a document in
  production. It now requests `/attestation` at the API root, beside the
  `/v1` base path, as the other SDKs do. A base URL without a trailing `/v1`
  is treated as the API root. The request still carries no credentials.

## 0.5.0 — 2026-10-15

Document-only gateway attestation, and an explicit binding level on every
attestation result. The C ABI (`trusted_router.h`) is unchanged.

### Added

- `verify_gateway_attestation_document(document, DocumentVerificationOptions)`
  verifies a gateway attestation without TLS evidence. This is for callers
  that cannot see their TLS connection, which includes every user of the
  reqwest-based `Client`. It runs every token check that
  `verify_gateway_attestation` runs: Google signature, issuer, audience,
  expiry, production Confidential Space claims, and image pins. It also
  requires a fresh 16–64-byte caller nonce in `eat_nonce`. It claims no TLS
  binding. Its `GatewayAttestationDocument` result reports
  `binding() == AttestationBinding::None`, has no `cert_sha256`, and lists
  `cert_sha256_candidates` for callers who later hold the certificate. Live
  gateway tokens carry the certificate hash only as an `eat_nonce` entry.
  Before this release nothing could pass without the certificate, and the
  crate-private receipt-key verifier was the only document-mode check.
- `AttestationBinding` (`None`, `TlsCert`, `TlsExporter`; serialized as
  `"none"`, `"tls-cert"`, `"tls-exporter"`) reports which connection
  evidence was actually compared.

### Changed

- **Breaking:** `GatewayAttestation` has a new public field, `binding`.
  Struct literals must set it; deserializing an older value without it gives
  `None`. `tls_exporter` reports `TlsExporter`, and `tls_certificate_der`
  reports `TlsCert`. A certificate hash that the token only claims, or that
  only matches a policy pin, reports `None`.
- `verify_gateway_attestation` behaves as before. When it cannot find a
  certificate commitment without `tls_certificate_der`, the error now names
  the document-only verifier.

### Internal

- A claims fixture captured from the live gateway (container env stripped)
  and three document-mode mutations in the mutation gate.

## 0.4.0 — 2026-09-20

Offline receipt verification, fail-closed defaults, and a boundary audit that
turns every remaining panic on external data into a typed error. The C ABI
(`trusted_router.h`) is unchanged.

### Added

- Offline signed inference receipt verification: `verify_receipt` accepts a
  compact or flattened JWS and fails closed with typed errors — structure
  (duplicate JSON members rejected at every depth via a custom serde
  deserializer), header, Ed25519 signature (`ed25519-dalek`), `rv`/`iat`,
  nonce, tee-verified claims, and both captured-stream hash domains.
  `ReceiptCapture` preserves exact wire bytes from a streaming response. GCP
  attestation chains verify through the existing verifier with the
  receipt-key commitment checked by set membership; other kinds fail closed
  with a typed unsupported error. The enclave-generated parity fixtures are
  byte-identical across all six SDKs and hard-fail when missing.
- Receipt-key attestation binding mode: compact receipts verify fully when
  the caller supplies the attestation document pinned by `att_sha256` (the
  `attestation` option); the live-gateway path is unchanged. Ignored live
  smoke tests run against production when `TRUSTEDROUTER_SMOKE_API_KEY` is
  set.
- The crate documentation now includes the README, so every README example
  is a doctest; `documentation` metadata points at docs.rs.

### Changed

- **Receipt verification fails closed by default**: request and response
  bindings are required unless explicitly disabled, the issuer must be pinned
  to a canonical HTTPS origin, and the receipt's `iss` is never followed.
- Attestation claims are required and typed instead of defaulting: a
  missing or non-integer `exp`, non-string `iss`, malformed image pin, or
  non-string nonce is `Error::Attestation`, never `0`, `""`, or an empty
  list. Image pins must be non-empty to count as a pin.
- OAuth exchange and userinfo records validate only the fields the SDK
  consumes (`identity` object-or-null with string-or-null `sub`/`email`;
  `data` object-or-null) and pass every unknown field through; the legacy
  userinfo `{"sub": null, "workspace_id": ...}` is accepted.
- SSE events, choices, deltas, and error bodies are shape-checked before use
  and report `Error::Serialization` when malformed.
- Layered header merges keep repeated values and let the later layer replace
  by name; the SDK-owned workspace header is removed when a workspace id is
  configured.
- The published crate contains only `src/`, `LICENSE`, and `README.md`
  (`include` allowlist, 26 files).

### Internal

- Clippy denies `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`,
  `unimplemented`, `indexing_slicing`, and `unwrap_in_result` in library
  code, with every remaining suppression naming its invariant; a shared
  cross-SDK auth wire fixture; a fails-without-fix mutation gate; a
  packaged-crate consumer smoke, all in CI.

## 0.3.0 — 2026-08-25

The client-events beacon channel and User-Agent runtime parity. This is the
first release published to crates.io; 0.1.0 and 0.2.0 were tagged but never
uploaded, because the registry credential was not configured. The C ABI
(`trusted_router.h`) is unchanged.

### Added

- Client-events beacon channel, client telemetry contract v1 §4–§6 (#25),
  completing the channel pair alongside the `x-tr-client` header shipped in
  0.2.0. `TelemetryReporter` owns its own HTTP client and never borrows the
  caller's, following the `credential_free_json` precedent; a single worker
  starts on the first record when a runtime is current. Failures, retried and
  failed-over attempts, and anything over 30 s are always recorded, while
  healthy fast successes are sampled at `telemetry_sample_rate` (default 0.01,
  set via `ClientBuilder::telemetry_sample_rate`). Exact per-minute counters
  fold error class, then endpoint, then an existing key at 256 keys; the event
  buffer holds 1 000 and drops the oldest success first; retention is 24 h and
  roughly 512 KiB, oldest first. Batches flush every 30 s, urgently at 50
  events or ~60 KiB, and are trimmed to 65 536 bytes. The server can quiet the
  channel: `x-tr-telemetry: off` is a kill switch; 400, 401, 403, 404 and 410
  disable that reporter rather than the process — a client and its clones
  share one, a separately built client is unaffected; 413 drops the oversized batch and counts the loss; anything else backs off, honouring `Retry-After` up to 600 s. `Drop`
  closes the reporter and attempts a final flush, bounded by a timeout rather
  than guaranteed to complete. Opting out disables both channels and starts no
  worker.

### Changed

- The `User-Agent` now carries the contract's optional runtime suffix (#26):
  `trusted-router-rust/<version> rustc/<release>`. Rust was the only SDK
  omitting it, so Rust was the only SDK whose requests landed with
  `client_sdk=tr-rust` and an empty `client_runtime` even though its own
  beacon reported the runtime correctly. The suffix is optional in the
  contract, so this is parity rather than a defect fix. The runtime token now
  comes from one shared builder used by the beacon identity and every
  User-Agent site, so the two channels cannot report different runtimes.

### Fixed

- The fallback JWKS client in `attestation.rs` sent no `User-Agent` at all
  (#26). It now uses the shared builder. A caller-injected client is left
  alone, since that one belongs to the caller.

### Packaging

- The published archive excludes `tests/**` (#27). The test fixtures include an
  RSA private key used to sign synthetic attestations, and `RELEASING.md`
  requires that no private fixture ship; a crates.io upload is permanent, so
  this has to hold before the first publish rather than be corrected after. CI
  now asserts the packaged file list carries no key material, since a checklist
  item did not catch it.
- The archive now carries the Apache-2.0 `LICENSE` text, which lives at the
  workspace root and so was not picked up from the crate directory (#27).

## 0.2.0 — 2026-08-21

Client telemetry header channel (contract v1), the cross-SDK hardening from the
review round, and domain failover. The `User-Agent` format is unchanged
(`trusted-router-rust/<version>`, §3.1) and the C ABI (`trusted_router.h`) is
unchanged.

### Added

- `x-tr-client` header channel, client telemetry contract v1 (#19). Every
  attempt of an inference call against a TrustedRouter host carries the
  bounded, content-free `x-tr-client` reliability header (§3.2 grammar, at most
  160 bytes; an out-of-grammar value sends nothing rather than failing the
  request). `ClientBuilder::telemetry` sets the switch, with precedence explicit
  argument > `TRUSTEDROUTER_TELEMETRY` > `DO_NOT_TRACK` > default on only for
  known TrustedRouter hosts. `/attestation` and `/internal/gateway/authorize`
  are always excluded; custom base URLs and control-plane calls send no header;
  the header name is SDK-reserved and a caller-supplied value is stripped. The
  closed vocabularies ship as public constants (`TELEMETRY_SCHEMA_VERSION`,
  `TELEMETRY_HOSTS`, `TELEMETRY_ENDPOINTS`, `TELEMETRY_OUTCOMES`,
  `TELEMETRY_ERROR_CLASSES`, `DEFAULT_TELEMETRY_PATH`). Beacons are
  deliberately absent per the contract rollout order; opting out never changes
  the `User-Agent`.
- Domain failover (#12, #13, #14). The request loop and the streaming open walk
  `ALIAS_API_BASE_URLS` (`api.allyrouter.com`, `api.uptimerouter.com`) after
  the primary on connection failures and `502`/`503`/`504`, subject to the
  replay-safety gate under Changed; a `500` is retried on the same host; a
  custom base URL is never rewritten.
  `ClientBuilder::regional_failover(false)` pins every attempt to one host and
  `Client::api_base_urls` exposes the candidate list.
- `x-should-retry` is honoured and `retry-after-ms` is parsed, winning over
  `retry-after` (#15).
- Accept the published attestation rollout pins (#11);
  `AttestationPolicy::pins_image_identity` (#17).
- `ClientBuilder::root_certificate_pem` and `ClientBuilder::resolve_hostname`,
  plus `validated_raw_sse` on the async and blocking clients (#21).

### Changed

- Cross-SDK hardening (#21):
  - Retries and domain failover are gated on replay safety: a failed attempt
    is re-sent only for `GET`/`HEAD`/`OPTIONS`/`TRACE` or when the request
    carries a non-empty `Idempotency-Key`; otherwise the first failure is
    returned. Generated keys now also cover `responses_input_tokens` and
    `logout`; in the C ABI, `tr_chat_completions`, `tr_responses`, and
    `tr_stream_json` generate an `Idempotency-Key` when the caller supplies
    none, while `tr_request_json` sends only a caller-supplied key, so a
    mutating raw call without one is not retried (the C header is unchanged).
  - The retryable status set is `429` or any status of `500` and above (was
    `429`, `500`, `502`, `503`, `504`), still overridden by `x-should-retry`;
    the failover set is unchanged.
  - A truncated or stalled diagnostic body on a retryable status consumes the
    attempt but no longer bypasses the retry policy.
  - SDK-owned API, metadata, and standalone JWKS transports never follow
    redirects, and an injected `reqwest` client is used verbatim as a
    caller-owned trust boundary; JWKS fetches are hardened; SSE streams are
    validated (in the C ABI as well) and strict streams are pinned to exact
    logical routes.
- `retry-after` (seconds and HTTP-date forms) is clamped to 60 s so one header
  cannot park a caller (#18).
- An attestation policy that pins no image identity is refused:
  `policy_from_trust_release` now returns `Result`, and verification rejects an
  unpinned policy (#17).
- Transport refactored into layered `policy`/`routing`/`engine`/`headers`
  modules with one retry/failover loop shared by the buffered and streaming
  paths and one idempotency-key generator; no intended behaviour change (#16).
- `h2` 0.4.15 → 0.4.16 for a RustSec advisory (#21).

### Repository

- FFI release artifacts are packaged per platform with checksums.
- SDK conformance gate on pull requests (#21, #22), CODEOWNERS, and a security
  policy with private vulnerability reporting and a 72-hour acknowledgement.

## 0.1.0

- Initial async and blocking Rust SDK.
- Chat Completions, Responses, Messages, embeddings, catalogs, credits,
  activity, billing, broadcast, auth, and OAuth delegation.
- Chat and Responses SSE streaming.
- Provider privacy, region, routing, and orchestration helpers.
- Google Confidential Space attestation verification.
- Stable C ABI for C and C++ applications.

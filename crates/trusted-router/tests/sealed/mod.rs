//! Tests of sealed batches that reach into the library. They belong to the
//! module `batches`, which includes them, and stay out of the published archive.

mod authority;
#[cfg(feature = "blocking")]
mod blocking;
mod create;
mod custody;
mod evidence;
pub(super) mod files;
mod formats;
mod gateway;
mod holder;
mod hosts;
pub(super) mod hpke;
mod job;
mod json;
mod live;
mod pool;
mod reads;
mod server;
mod shown;
#[cfg(feature = "sealed-batches")]
mod sigstore;
mod support;
mod tool;
mod trust;
mod unsealed;
mod vectors;
mod verifier;

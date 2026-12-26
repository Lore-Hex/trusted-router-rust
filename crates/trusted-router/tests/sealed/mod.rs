//! Tests of sealed batches that reach into the library. They belong to the
//! module `batches`, which includes them, and stay out of the published archive.

mod authority;
mod custody;
mod evidence;
pub(super) mod files;
mod formats;
mod gateway;
mod holder;
mod hosts;
mod hpke;
mod job;
mod json;
mod live;
mod reads;
mod server;
mod support;
mod trust;
mod vectors;
mod verifier;

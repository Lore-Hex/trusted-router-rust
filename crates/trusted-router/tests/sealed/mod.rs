//! Tests of sealed batches that reach into the library. They belong to the
//! module `batches`, which includes them, and stay out of the published archive.

pub(super) mod files;
mod formats;
mod hpke;
mod job;
mod json;
mod support;
mod vectors;

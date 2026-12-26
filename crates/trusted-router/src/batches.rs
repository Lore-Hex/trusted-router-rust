//! Batches of requests, sealed on this machine by default.

mod document;
mod error;
mod files;
mod frame;
mod hpke;
mod job;
mod json;
mod objects;
mod recipient;
mod reply;
mod results;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Test assertions and fixture construction deliberately fail loudly"
)]
#[path = "../tests/sealed/mod.rs"]
mod tests;

//! What a call of a sealed batch asks of the gateway, what it is told, and how long
//! it goes on asking.

use super::error::{Sealed, SealedBatchError};
use super::frame::to_base64;
use super::objects::{error_code, read_answer, MAX_CREATE_REPLY};
use super::results::BatchView;
use super::trust::Checker;
use bytes::Bytes;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// A future of what one of the traits here stands for.
pub(super) type Waiting<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The most bytes of a read that are taken. A batch of 50,000 long answers fits.
#[cfg(target_pointer_width = "64")]
const MAX_READ: usize = 4 << 30;
#[cfg(not(target_pointer_width = "64"))]
const MAX_READ: usize = 1 << 30;

/// The three requests of sealed calls. Each goes out once and to one host: every
/// further attempt is for the call to decide.
pub(super) enum Request {
    /// The gateway's sealing key. No credential goes with it.
    SealingKey,
    /// A create's stored body, byte for byte.
    Create(Bytes),
    /// A batch by its id, with the header and the encapsulation that only its
    /// owner has.
    Read {
        batch_id: String,
        header: String,
        enc: String,
    },
}

impl Request {
    pub(super) fn read(view: &BatchView) -> Self {
        Self::Read {
            batch_id: view.batch_id.clone(),
            header: to_base64(&view.raw_header),
            enc: to_base64(&view.enc),
        }
    }

    /// The most bytes of an answer that are of use. One that is longer is read no
    /// further than its first bytes beyond them.
    pub(super) fn limit(&self) -> usize {
        match self {
            Self::SealingKey => super::document::MAX_ENVELOPE,
            Self::Create(_) => MAX_CREATE_REPLY,
            Self::Read { .. } => MAX_READ,
        }
    }
}

pub(super) struct Answer {
    pub(super) status: u16,
    /// The server's hint for the next request.
    pub(super) retry_after: Option<Duration>,
    pub(super) body: Vec<u8>,
}

/// An answer, or the kind of failure in words that quote nothing of it.
pub(super) type Reply = Result<Answer, String>;

/// What a call takes from outside of this module: the gateway, the time and the
/// key that a batch belongs to. Tests put others in place.
pub(super) trait Outside: Send + Sync {
    /// An error of the client's own settings, before anything is asked or written.
    fn usable(&self) -> crate::Result<()>;

    fn ask<'a>(&'a self, request: &'a Request) -> Waiting<'a, Reply>;

    /// The client's API key, which stays the same for the life of the client.
    fn api_key(&self) -> Option<&str>;

    /// Unix seconds, for the dates of the evidence.
    fn clock(&self) -> u64;

    /// A time that setting the time of day does not move, for a call's own time.
    fn elapsed(&self) -> Duration;

    fn pause(&self, time: Duration) -> Waiting<'_, ()>;

    /// What checks a sealing key before anything is sealed to it.
    fn checker(&self) -> Arc<Checker>;
}

/// File work and long computations, away from the threads that run futures. When
/// the call is dropped meanwhile, what has begun goes on to its end.
pub(super) async fn aside<T: Send + 'static>(
    work: impl FnOnce() -> Sealed<T> + Send + 'static,
) -> Sealed<T> {
    // Without a runtime no other future waits for this thread.
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return work();
    };
    runtime.spawn_blocking(work).await.unwrap_or_else(|error| {
        let source = io::Error::other(if error.is_panic() {
            "it ended in a panic" // of the caller's own result key, say
        } else {
            "the runtime is shutting down"
        });
        Err(SealedBatchError::system(
            "work on a blocking thread",
            source,
        ))
    })
}

// --- the time of a call --------------------------------------------------------------

/// The gateway cannot answer now. Another answer to a create may say when to ask
/// again, and it does not count.
pub(super) fn is_busy(status: u16) -> bool {
    status == 429 || status >= 500
}

/// The pauses of a call between its requests, each longer than the one before.
pub(super) struct Pauses {
    next: Duration,
    longer: fn(Duration) -> Duration,
    longest: Duration,
}

impl Pauses {
    /// Between two attempts at one request: 1 second, doubled up to 30.
    pub(super) fn of_attempts() -> Self {
        Self {
            next: Duration::from_secs(1),
            longer: |pause| pause.saturating_mul(2),
            longest: Duration::from_secs(30),
        }
    }

    /// Between two looks at a job that runs: 2 seconds, half as much again each
    /// time, up to 60.
    pub(super) fn of_waiting() -> Self {
        Self {
            next: Duration::from_secs(2),
            longer: |pause| pause.saturating_mul(3) / 2,
            longest: Duration::from_secs(60),
        }
    }

    /// Pauses before another request, and says whether it may still be made. The
    /// server's hint is a floor under the pause and never takes it away. No pause
    /// is made that would end after `deadline`, and the clock is looked at again
    /// after it, since a pause can end late.
    pub(super) async fn before_another(
        &mut self,
        outside: &dyn Outside,
        deadline: Duration,
        hint: Option<Duration>,
    ) -> bool {
        let pause = self.next.max(hint.unwrap_or_default());
        self.next = (self.longer)(self.next).min(self.longest);
        if outside.elapsed().saturating_add(pause) > deadline {
            return false;
        }
        outside.pause(pause).await;
        outside.elapsed() <= deadline
    }
}

/// The end of a call's time, which counts from now.
pub(super) fn deadline(outside: &dyn Outside, timeout: Duration) -> Duration {
    outside.elapsed().saturating_add(timeout)
}

// --- what an answer says ----------------------------------------------------------------

/// The codes that go into an error. What an answer says is signed by nobody, so
/// any other code is named only as unknown, and its text is never repeated.
const NAMED_CODES: [&str; 25] = [
    "bad_request",
    "batch_creates_closed",
    "batch_deleted",
    "batch_expired",
    "batch_format_newer",
    "batch_format_old",
    "batch_id_conflict",
    "batch_not_finished",
    "batch_state_invalid",
    "batch_too_large",
    "invalid_api_key",
    "not_found",
    "pool_rule_refused",
    "pool_unavailable",
    "result_key_unusable",
    "sealed_header_required",
    "sealed_model_unavailable",
    "sealed_pool_unavailable",
    "sealed_request_invalid",
    "sealed_request_rejected",
    "sealing_key_expired",
    "sealing_key_lost",
    "sealing_key_unavailable",
    "sealing_key_unknown",
    "unsupported_endpoint",
];
const UNKNOWN_CODE: &str = "unknown_code";

/// The code of an answer, in a word that this library names.
pub(super) fn code_of(answer: &Answer, limit: usize) -> Option<&'static str> {
    let document = read_answer(&answer.body, Some(limit), "answer").ok()?;
    let code = error_code(&document)?;
    let named = NAMED_CODES.iter().find(|named| **named == code);
    Some(named.copied().unwrap_or(UNKNOWN_CODE))
}

pub(super) fn describe(reply: &Reply) -> String {
    match reply {
        Err(failure) => format!("no answer ({failure})"),
        Ok(answer) => match code_of(answer, MAX_CREATE_REPLY) {
            Some(UNKNOWN_CODE) => {
                let status = answer.status;
                format!("{status} with a code that this library does not name")
            }
            Some(code) => format!("{} {code}", answer.status),
            None => answer.status.to_string(),
        },
    }
}

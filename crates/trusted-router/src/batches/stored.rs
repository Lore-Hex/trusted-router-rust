//! The stored body of a create beside its job file, and what becomes of both once
//! the batch is accepted.

use super::error::{Sealed, SealedBatchError, SealedBatchErrorKind};
use super::files::{read_regular_file, remove_checked_file, FileInfo, FileRead, JobPlace};
use super::frame::{sha256, Header, PoolAsSent, MAX_BODY};
use super::job::{read_job_file, update_job_file, JobFile, SealedBatchState, Stage};
use super::objects::parse_sealed_create;
use super::results::BatchView;
use std::path::Path;

/// A stored body as it was read.
pub(super) struct Stored {
    pub(super) body: Vec<u8>,
    pub(super) info: FileInfo,
}

/// The stored body, or nothing when there is none. For a body that was sealed
/// just now its hash is compared, without a second reading of the whole.
pub(super) fn owned_body(
    file: &Path,
    view: &BatchView,
    digest: Option<[u8; 32]>,
) -> Sealed<Option<Stored>> {
    let (mut data, info) = match read_regular_file(file, MAX_BODY) {
        FileRead::Read(data, info) => (data, info),
        FileRead::Missing => return Ok(None),
        FileRead::TooLarge | FileRead::Unfit => {
            let message = "the stored body cannot be read";
            return Err(SealedBatchError::job_file(
                "body_invalid",
                message,
                Some(file),
            ));
        }
    };
    let body = std::mem::take(&mut *data);
    match digest {
        None => check_stored_body(&body, view, file)?,
        Some(digest) if sha256(&body) != digest => {
            let message = "the stored body differs from the bytes just sealed";
            return Err(SealedBatchError::job_file(
                "body_mismatch",
                message,
                Some(file),
            ));
        }
        Some(_) => (),
    }
    Ok(Some(Stored { body, info }))
}

/// The stored body is this job's create: the header that it gives with the owner
/// is the job's, and so is its `enc`.
fn check_stored_body(body: &[u8], view: &BatchView, file: &Path) -> Sealed<()> {
    let sealed_for = || -> Sealed<(Vec<u8>, Vec<u8>)> {
        let create = parse_sealed_create(body)?;
        let seal = create.seal;
        let header = Header {
            suite: seal.suite,
            key_id: seal.key_id,
            endpoint: create.endpoint,
            model: create.model,
            count: create.requests.len(),
            owner: view.header.owner.clone(),
            seal_id: seal.seal_id,
            result_suite: seal.result_suite,
            result_public: seal.result_public,
            pool: create.pool.as_ref().map(PoolAsSent::terms).transpose()?,
        };
        Ok((header.encode()?, seal.enc))
    };
    let (header, enc) = sealed_for().map_err(|error| {
        let reason = error.reason();
        let message = format!("the stored body is not a sealed create ({reason}); it is not sent");
        SealedBatchError::job_file("body_invalid", message, Some(file))
    })?;
    if header != view.raw_header || enc != view.enc {
        let message = "the stored body is another batch's create; it is not sent";
        return Err(SealedBatchError::job_file(
            "body_mismatch",
            message,
            Some(file),
        ));
    }
    Ok(())
}

/// Removes the stored body while it is still the file that `original` was, and
/// leaves anything else alone.
pub(super) fn remove_body(file: &Path, view: &BatchView, original: &FileInfo) -> Sealed<()> {
    let removed = owned_body(file, view, None).and_then(|held| match held {
        Some(held) if held.info.is_one_file(original) => remove_checked_file(file, &held.info),
        _ => Ok(()),
    });
    match removed {
        // What is there is not this job's body.
        Err(error) if error.kind() == SealedBatchErrorKind::JobFile => match error.reason() {
            "body_changed" => Err(error),
            _ => Ok(()),
        },
        other => other,
    }
}

/// The job is accepted: the job file says so, and the stored body goes. What
/// another program saved meanwhile counts too: a receipt that the file holds
/// already stays.
pub(super) fn accept(place: &JobPlace, view: &BatchView, receipt: Option<&str>) -> Sealed<JobFile> {
    let original = FileInfo::at(&place.body).ok();
    let (before, after) = update_job_file(place, &view.batch_id, |now| {
        let held = match now {
            Stage::Accepted { receipt: held } if held.is_some() || receipt.is_none() => {
                return None;
            }
            Stage::Accepted { receipt: held } => held.clone(),
            Stage::Sealed { .. } | Stage::Refused { .. } => None,
        };
        let receipt = receipt.map(str::to_owned).or(held);
        Some(Stage::Accepted { receipt })
    })?;
    if let Some(original) = original.filter(|_| before.body().is_some()) {
        let now = read_job_file(place, Some(&view.batch_id))?;
        if now.stage.state() == SealedBatchState::Accepted {
            remove_body(&place.body, view, &original)?;
        }
    }
    Ok(after)
}

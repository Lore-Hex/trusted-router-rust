//! The two files of a sealed batch as the system sees them: where they are, how a
//! new one gets its name without taking another's, how one is replaced whole, and
//! how one is read so that nothing else is read in its place.
//!
//! Both files are made with mode 0600 where the system keeps such modes (Linux,
//! macOS). Windows does not: a file there takes the access rules of its folder.

use super::error::{Sealed, SealedBatchError};
use super::frame::hex;
use super::hpke::Private;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use zeroize::Zeroizing;

/// The steps at which a test stands in for another program, or for a system that
/// cannot do what the step asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    Open,
    Read,
    Sync,
    SyncFolder,
    Link,
    Rename,
    PutBack,
    Remove,
}

#[cfg(test)]
use super::tests::files::at;

#[cfg(not(test))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "what stands here in a test can fail"
)]
fn at(_: Step, _: &Path) -> io::Result<()> {
    Ok(())
}

// --- where a job is ---------------------------------------------------------------

/// Where a job is. `given` is the job file's path as the caller spelled it, for
/// errors and for `replaces`. Everything that works with the files takes the two
/// other paths. Their folder is resolved once, by the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JobPlace {
    pub(super) given: PathBuf,
    pub(super) file: PathBuf,
    pub(super) body: PathBuf,
}

/// The last part of a path, for what is shown.
pub(super) fn name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// The body file's name beside the job file: `x.sealed.json` gives `x.sealed.body`.
pub(super) fn body_name(job_file: &str) -> String {
    format!(
        "{}.body",
        job_file.strip_suffix(".json").unwrap_or(job_file)
    )
}

/// `C:batch.json`: Windows keeps a folder of the process for every drive, and such a
/// path starts in the one of its drive.
pub(super) fn has_bare_drive(path: &[u8]) -> bool {
    match path {
        [drive, b':', rest @ ..] => {
            drive.is_ascii_alphabetic() && !matches!(rest, [b'/' | b'\\', ..])
        }
        _ => false,
    }
}

/// A job file's path, tied to the folder that the process is in now. One that
/// cannot be a job file's is refused.
pub(super) fn whole_path(given: &Path) -> Sealed<PathBuf> {
    let unfit = |why: &str| {
        let message = format!("the path of a job file {why}");
        SealedBatchError::of_file("job_file_invalid", message, Some(given))
    };
    if given.as_os_str().is_empty() {
        return Err(unfit("is empty"));
    }
    // Taking such a path apart finds a file where the caller named a folder.
    let is_separator = |byte: &u8| *byte == b'/' || (cfg!(windows) && *byte == b'\\');
    let spelled = given.as_os_str().as_encoded_bytes();
    if matches!(
        spelled.rsplit(is_separator).next(),
        None | Some(b"" | b"." | b"..")
    ) {
        return Err(unfit(
            "ends with a separator, `.` or `..`, so it names a folder",
        ));
    }
    if cfg!(windows) && has_bare_drive(spelled) {
        return Err(unfit(
            "has a drive without its folder: name that too, as in C:\\jobs\\batch.json",
        ));
    }
    // The system resolves a `..`, since a link before it can lead elsewhere.
    let whole = std::path::absolute(given)
        .map_err(|error| SealedBatchError::system("the process's own folder", error))?;
    match whole.file_name().map(|name| name.to_str().is_some()) {
        Some(true) => Ok(whole),
        Some(false) => Err(unfit("must end with a name in UTF-8")),
        None => Err(unfit("names no file")),
    }
}

impl JobPlace {
    fn at(given: &Path, whole: &Path) -> io::Result<Self> {
        let unfit = || io::Error::from(io::ErrorKind::InvalidInput);
        let name = whole
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(unfit)?;
        let folder = fs::canonicalize(whole.parent().ok_or_else(unfit)?)?;
        Ok(Self {
            given: given.to_owned(),
            file: folder.join(name),
            body: folder.join(body_name(name)),
        })
    }

    /// Where a new job goes. A folder that is not there is the system's own error.
    pub(super) fn of_new(given: &Path, whole: &Path) -> Sealed<Self> {
        Self::at(given, whole).map_err(|error| {
            SealedBatchError::system("the folder of the job file", error).with_path(given)
        })
    }

    /// Where a job is that should be there: without its folder there is none.
    pub(super) fn of_job(given: &Path, whole: &Path) -> Sealed<Self> {
        Self::at(given, whole).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => missing_file(given),
            _ => unfit_file(given),
        })
    }
}

pub(super) fn missing_file(given: &Path) -> SealedBatchError {
    let message = format!("no job file at {}", name_of(given));
    SealedBatchError::of_file("job_file_missing", message, Some(given))
}

pub(super) fn unfit_file(given: &Path) -> SealedBatchError {
    let message = "the job file must be a readable regular file that stays in place";
    SealedBatchError::of_file("job_file_invalid", message, Some(given))
}

fn exists_already(given: &Path) -> SealedBatchError {
    let message = format!("{} exists already; it is not replaced", name_of(given));
    SealedBatchError::of_file("job_file_exists", message, Some(given))
}

/// For an empty file at one of the two names. A create that ended early can leave
/// one (see [`give_name`]), and then its batch had not been sent. A copy that broke
/// off, or a full disk, can leave one of a job that exists. The file does not say
/// which, so the caller is told both.
pub(super) fn empty_file(empty: &Path, place: &JobPlace) -> SealedBatchError {
    let (file, body) = (name_of(&place.file), name_of(&place.body));
    let message = format!(
        "{} is empty, and nothing in it says why. If a new batch was being made at this name when \
         its process ended, and nothing else has touched the file, nothing of that batch was sent, \
         and {file} and {body} can both go. If the file may ever have held a job (a copy that broke \
         off, a disk that was full, a name used before), keep both files and look for a copy first.",
        name_of(empty)
    );
    SealedBatchError::of_file("job_file_empty", message, Some(&place.given))
}

// --- what tells one file from another --------------------------------------------------

/// The file system and the file's number in it.
#[cfg(unix)]
type Identity = (u64, u64);
/// When the file was made: the standard library gives no number of a file here.
#[cfg(not(unix))]
type Identity = Option<SystemTime>;

/// Which file it is, and what changes when it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileInfo {
    identity: Identity,
    pub(super) size: u64,
    modified: Option<SystemTime>,
}

impl FileInfo {
    fn of(metadata: &Metadata) -> Self {
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(not(unix))]
        let identity = metadata.created().ok();
        Self {
            identity,
            size: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }

    /// What is at a name now. A link is not followed.
    pub(super) fn at(file: &Path) -> io::Result<Self> {
        fs::symlink_metadata(file).map(|metadata| Self::of(&metadata))
    }

    /// Whether both are one file. Where the system gives no number of a file, its size and
    /// the time of its last change have to be the same, and nothing here tells it from
    /// another file with both in common, which is taken for it.
    pub(super) fn is_one_file(&self, other: &Self) -> bool {
        if cfg!(unix) {
            self.identity == other.identity
        } else {
            self.size == other.size && self.modified == other.modified
        }
    }
}

/// Whether anything is at a name, and whether it is a regular file with nothing in
/// it.
pub(super) fn taken(file: &Path) -> Option<bool> {
    let metadata = fs::symlink_metadata(file).ok()?;
    Some(metadata.is_file() && metadata.len() == 0)
}

// --- writing -----------------------------------------------------------------------------

fn remove_quietly(file: &Path) {
    // It is gone already, or it stays under its private name.
    let _ = at(Step::Remove, file).and_then(|()| fs::remove_file(file));
}

fn temporary_name(file: &Path) -> Sealed<PathBuf> {
    let suffix = Private::<8>::random().map_err(|_| no_randomness())?;
    Ok(file.with_file_name(format!(".{}.{}.tmp", name_of(file), hex(&*suffix))))
}

pub(super) fn no_randomness() -> SealedBatchError {
    let source = io::Error::other("none were given");
    SealedBatchError::system("the system's random numbers", source)
}

/// A file that must not be there, for its owner alone.
fn create_private(file: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(file)
}

fn rename(from: &Path, to: &Path) -> io::Result<()> {
    at(Step::Rename, from)?;
    fs::rename(from, to)
}

/// What a system answers that cannot sync a folder.
#[cfg(unix)]
fn syncs_no_folder(error: &io::Error) -> bool {
    let codes = [
        libc::EBADF,
        libc::EINVAL,
        libc::EISDIR,
        libc::ENOSYS,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
    ];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// Syncs the folder of `file`, so that the names in it outlast a crash. It gives
/// nothing once that is done, or where the system has no such thing, and otherwise
/// what went wrong, which is the caller's to weigh.
#[cfg(unix)]
pub(super) fn sync_folder(file: &Path) -> Option<io::Error> {
    let synced = at(Step::SyncFolder, file)
        .and_then(|()| File::open(file.parent().unwrap_or(file)))
        .and_then(|folder| folder.sync_all());
    synced.err().filter(|error| !syncs_no_folder(error))
}

/// Windows can neither open a folder nor sync one. Only a test's stand-in can fail.
#[cfg(not(unix))]
pub(super) fn sync_folder(file: &Path) -> Option<io::Error> {
    at(Step::SyncFolder, file).err()
}

/// Gives a written file its name, which fails if anything is there: by a hard
/// link, or where there can be none by taking the name first and then putting the
/// written file in its place. A file that is there, or appears meanwhile, is never
/// replaced. A process that ends between the last two steps leaves an empty file at
/// the name.
fn give_name(temporary: &Path, file: &Path, shown: &Path) -> Sealed<()> {
    let linked = at(Step::Link, file).and_then(|()| fs::hard_link(temporary, file));
    if linked.is_ok() {
        return Ok(());
    }
    // The file system has no hard links, or the name is taken, as the next step
    // finds.
    let refused = |error| SealedBatchError::system("a new file of the job", error).with_path(shown);
    match create_private(file) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(exists_already(shown));
        }
        Err(error) => return Err(refused(error)),
    }
    rename(temporary, file).map_err(|error| {
        remove_quietly(file);
        refused(error)
    })
}

/// A file that must not be there yet, open under a temporary name. An error calls
/// it `shown`. When this is dropped, the temporary name is removed, if it can be.
pub(super) struct NewFile {
    file: PathBuf,
    shown: PathBuf,
    temporary: PathBuf,
    open: Option<File>,
}

impl NewFile {
    pub(super) fn create(file: &Path, shown: &Path) -> Sealed<Self> {
        let temporary = temporary_name(file)?;
        let open = create_private(&temporary).map_err(|error| {
            SealedBatchError::system("a new file of the job", error).with_path(shown)
        })?;
        Ok(Self {
            file: file.to_owned(),
            shown: shown.to_owned(),
            temporary,
            open: Some(open),
        })
    }

    fn refused(&self, error: io::Error) -> SealedBatchError {
        SealedBatchError::system("a new file of the job", error).with_path(&self.shown)
    }

    /// Writes and syncs the whole file. It has no name of its own yet.
    pub(super) fn write(&mut self, data: &[u8]) -> Sealed<FileInfo> {
        let written = match &mut self.open {
            None => Err(io::Error::other("it was written already")),
            Some(open) => open
                .write_all(data)
                .and_then(|()| at(Step::Sync, &self.file))
                .and_then(|()| open.sync_all())
                .and_then(|()| open.metadata()),
        };
        self.open = None; // closed before it gets a name
        let written = written.and_then(|metadata| {
            if cfg!(unix) {
                // The number of the file that was open. By now another program's file can
                // be at the private name, and it is not taken for this one.
                Ok(FileInfo::of(&metadata))
            } else {
                // Without a number the time of the last change counts, and Windows can
                // settle that only when the file is closed.
                FileInfo::at(&self.temporary)
            }
        });
        written.map_err(|error| self.refused(error))
    }

    /// Gives the file its name, and fails if anything is there. The folder is not
    /// synced yet.
    pub(super) fn publish(self) -> Sealed<()> {
        give_name(&self.temporary, &self.file, &self.shown)
    }

    /// Puts the file in the place of the one that has its name. After a crash the
    /// earlier one may be back, which says less and nothing that is wrong. So a
    /// folder that cannot be synced ends nothing here, unlike before a send.
    pub(super) fn replace(self) -> Sealed<()> {
        rename(&self.temporary, &self.file).map_err(|error| self.refused(error))?;
        sync_folder(&self.file);
        Ok(())
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        self.open = None;
        remove_quietly(&self.temporary);
    }
}

// --- reading -------------------------------------------------------------------------------

pub(super) enum FileRead {
    /// What the file holds, wiped when it is dropped: it may be a job file.
    Read(Zeroizing<Vec<u8>>, FileInfo),
    Missing,
    TooLarge,
    /// No regular file, one that cannot be read, or one that changed meanwhile.
    Unfit,
}

/// Opens a file to read, without following a link at its name and without waiting
/// at a pipe.
fn open_to_read(file: &Path) -> io::Result<File> {
    at(Step::Open, file)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(file)
}

/// A regular file of at most `limit` bytes. The name and the open file are both
/// looked at, so that a change in between cannot select another file.
pub(super) fn read_regular_file(file: &Path, limit: usize) -> FileRead {
    read_file(file, limit).unwrap_or_else(|error| match error.kind() {
        io::ErrorKind::NotFound => FileRead::Missing,
        _ => FileRead::Unfit,
    })
}

fn read_file(file: &Path, limit: usize) -> io::Result<FileRead> {
    let named = fs::symlink_metadata(file)?;
    if !named.is_file() {
        return Ok(FileRead::Unfit);
    }
    let Some(size) = usize::try_from(named.len())
        .ok()
        .filter(|size| *size <= limit)
    else {
        return Ok(FileRead::TooLarge);
    };
    let mut open = open_to_read(file)?;
    let info = FileInfo::of(&open.metadata()?);
    if info != FileInfo::of(&named) {
        return Ok(FileRead::Unfit);
    }
    at(Step::Read, file)?;
    // One byte more than there should be, which tells a file that has grown.
    let most = size.saturating_add(1);
    let mut data = Zeroizing::new(Vec::with_capacity(most));
    (&mut open)
        .take(u64::try_from(most).unwrap_or(u64::MAX))
        .read_to_end(&mut data)?;
    if data.len() != size || info != FileInfo::at(file)? {
        return Ok(FileRead::Unfit);
    }
    Ok(FileRead::Read(data, info))
}

/// Whether the file holds exactly `data`.
pub(super) fn holds(file: &Path, data: &[u8]) -> bool {
    matches!(read_regular_file(file, data.len()), FileRead::Read(found, _) if **found == *data)
}

// --- removing ----------------------------------------------------------------------------------

/// Gives a file that was moved away its name back, if nothing has taken it.
fn put_back(temporary: &Path, moved: &Metadata, file: &Path) -> io::Result<()> {
    at(Step::PutBack, file)?;
    // A hard link to a symbolic link can follow it, so a link is made anew.
    #[cfg(unix)]
    if moved.is_symlink() {
        return std::os::unix::fs::symlink(fs::read_link(temporary)?, file);
    }
    let _ = moved;
    fs::hard_link(temporary, file)
}

/// Removes a file that was checked, and only that one: it is moved to a private
/// name first, and looked at again there. What arrived at its name meanwhile is put
/// back. This counts on other writers leaving private temporary files alone.
pub(super) fn remove_checked_file(file: &Path, checked: &FileInfo) -> Sealed<()> {
    let refused = |error| SealedBatchError::system("the stored body", error).with_path(file);
    match FileInfo::at(file) {
        Ok(info) if info == *checked => (),
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(refused(error)),
    }
    let temporary = temporary_name(file)?;
    // The private name is taken first, so that the move cannot replace anything. Windows
    // would then give the moved file the other one's time of creation.
    #[cfg(unix)]
    create_private(&temporary).map_err(refused)?;
    if let Err(error) = rename(file, &temporary) {
        remove_quietly(&temporary);
        return match error.kind() {
            io::ErrorKind::NotFound => Ok(()), // it went meanwhile
            _ => Err(refused(error)),
        };
    }
    let moved = fs::symlink_metadata(&temporary).map_err(refused)?;
    if FileInfo::of(&moved) != *checked && put_back(&temporary, &moved, file).is_err() {
        let message = format!(
            "the stored body changed during cleanup. The moved file is {}",
            name_of(&temporary)
        );
        return Err(SealedBatchError::of_file(
            "body_changed",
            message,
            Some(&temporary),
        ));
    }
    remove_quietly(&temporary);
    sync_folder(file);
    Ok(())
}

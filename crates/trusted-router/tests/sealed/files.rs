//! The files of a sealed batch: how they get and keep their names, what is read of
//! them, and what other programs and other systems do meanwhile.

use crate::batches::error::{SealedBatchError, SealedBatchErrorKind};
use crate::batches::files::{
    body_name, has_bare_drive, holds, name_of, read_regular_file, remove_checked_file, taken,
    whole_path, FileInfo, FileRead, JobPlace, NewFile, Step,
};
use crate::batches::frame::hex;
use crate::batches::hpke::Private;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use std::{env, fs, io};

type Meanwhile = Arc<dyn Fn(Step, &Path) -> io::Result<()> + Send + Sync>;

/// What another program writes at a name, where "checked" stood. Where the system gives
/// no number of a file, the size has to tell the two apart: they can have one time.
const ARRIVED: &str = if cfg!(unix) {
    "arrived"
} else {
    "arrived later"
};

/// What happens at the steps of the library's file work, by the folder of the
/// file: each test has a folder of its own.
static MEANWHILE: LazyLock<Mutex<HashMap<PathBuf, Meanwhile>>> = LazyLock::new(Mutex::default);

/// Where the library's own file work asks what a test has to say to this step.
pub(in crate::batches) fn at(step: Step, file: &Path) -> io::Result<()> {
    let folder = file.parent().unwrap_or(file);
    let meanwhile = MEANWHILE.lock().unwrap().get(folder).cloned();
    meanwhile.map_or(Ok(()), |meanwhile| meanwhile(step, file))
}

/// From now on this happens just before each step of the file work in the folder.
pub(super) fn at_each(
    folder: &Path,
    action: impl Fn(Step, &Path) -> io::Result<()> + Send + Sync + 'static,
) {
    let mut meanwhile = MEANWHILE.lock().unwrap();
    meanwhile.insert(folder.to_owned(), Arc::new(action));
}

/// A folder that is gone with its test.
pub(super) struct Folder(PathBuf);

impl Folder {
    pub(super) fn new() -> Self {
        let name = hex(&*Private::<8>::random().unwrap());
        let folder = env::temp_dir().join(format!("sealed-{name}"));
        fs::create_dir(&folder).unwrap();
        Self(fs::canonicalize(folder).unwrap())
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    pub(super) fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub(super) fn text(&self, name: &str) -> String {
        fs::read_to_string(self.file(name)).unwrap()
    }

    pub(super) fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Whether a file can have a second name here, which is how a new one gets its own.
    pub(super) fn has_links(&self) -> bool {
        let names = [self.file("one"), self.file("two")];
        fs::write(&names[0], "").unwrap();
        let linked = fs::hard_link(&names[0], &names[1]);
        for name in names {
            let _ = fs::remove_file(name);
        }
        linked.is_ok()
    }

    /// From now on this happens just before each step of the file work here.
    pub(super) fn meanwhile(
        &self,
        action: impl Fn(Step, &Path) -> io::Result<()> + Send + Sync + 'static,
    ) {
        at_each(&self.0, action);
    }

    /// The step fails with this error of the system, every time.
    #[cfg(unix)]
    pub(super) fn fails(&self, fails: Step, code: i32) {
        self.meanwhile(move |step, _| {
            if step == fails {
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(())
        });
    }

    /// The first times that the step comes, another program does this before it.
    pub(super) fn before(
        &self,
        wanted: Step,
        times: usize,
        action: impl Fn(&Path) + Send + Sync + 'static,
    ) -> Arc<AtomicUsize> {
        let done = Arc::new(AtomicUsize::new(0));
        let count = done.clone();
        self.meanwhile(move |step, file| {
            if step == wanted && count.fetch_add(1, Ordering::SeqCst) < times {
                action(file);
            }
            Ok(())
        });
        done
    }

    pub(super) fn as_usual(&self) {
        MEANWHILE.lock().unwrap().remove(&self.0);
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        self.as_usual();
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn place(file: &Path) -> JobPlace {
    JobPlace::of_new(file, &whole_path(file).unwrap()).unwrap()
}

/// The error's kind and reason, for a comparison.
pub(super) fn said<T>(result: Result<T, SealedBatchError>) -> (SealedBatchErrorKind, String) {
    let error = result.map(|_| ()).unwrap_err();
    (error.kind(), error.reason().to_owned())
}

pub(super) fn job_file(reason: &str) -> (SealedBatchErrorKind, String) {
    (SealedBatchErrorKind::JobFile, reason.to_owned())
}

fn write_new(file: &Path, data: &str) -> Result<(), SealedBatchError> {
    let mut created = NewFile::create(file, file)?;
    created.write(data.as_bytes())?;
    created.publish()
}

/// Which way a read went.
fn way(file: &Path, limit: usize) -> &'static str {
    match read_regular_file(file, limit) {
        FileRead::Read(..) => "read",
        FileRead::Missing => "missing",
        FileRead::TooLarge => "too_large",
        FileRead::Unfit => "unfit",
    }
}

/// The time of the file's last change.
fn changed_at(file: &Path) -> SystemTime {
    fs::metadata(file).unwrap().modified().unwrap()
}

/// From now on the file has its last change this much earlier.
pub(super) fn aged(file: &Path, by: Duration) {
    let open = fs::File::options().write(true).open(file).unwrap();
    open.set_modified(changed_at(file) - by).unwrap();
}

#[cfg(unix)]
pub(super) fn mode_of(file: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::symlink_metadata(file).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_body_file_sits_beside_the_job_file() {
    assert_eq!(body_name("orders.sealed.json"), "orders.sealed.body");
    assert_eq!(body_name("orders"), "orders.body");
    assert_eq!(body_name(".json"), ".body");
    let folder = Folder::new();
    let file = folder.file("orders.sealed.json");
    let expected = JobPlace {
        given: file.clone(),
        file: file.clone(),
        body: folder.file("orders.sealed.body"),
    };
    assert_eq!(place(&file), expected);
    assert_eq!(JobPlace::of_job(&file, &file).unwrap(), expected);
}

#[cfg(unix)]
#[test]
fn the_system_says_where_a_job_file_is_and_the_callers_spelling_is_kept() {
    let folder = Folder::new();
    fs::create_dir_all(folder.file("data/child")).unwrap();
    std::os::unix::fs::symlink("data/child", folder.file("current")).unwrap();
    // It is in data, as every system call has it.
    let given = folder.file("current/../orders.json");
    let whole = whole_path(&given).unwrap();
    for placed in [JobPlace::of_new, JobPlace::of_job] {
        let placed = placed(&given, &whole).unwrap();
        assert_eq!(placed.given, given);
        assert_eq!(placed.file, folder.file("data/orders.json"));
        assert_eq!(placed.body, folder.file("data/orders.body"));
    }
}

#[test]
fn a_path_is_tied_to_the_folder_of_the_call() {
    let here = env::current_dir().unwrap();
    for given in ["orders.json", "data/orders.json"] {
        assert_eq!(whole_path(Path::new(given)).unwrap(), here.join(given));
    }
    let whole = here.join("orders.json");
    assert_eq!(whole_path(&whole).unwrap(), whole);
}

#[test]
fn a_path_that_names_no_file_is_refused() {
    let named = [
        "", "/", "data/", "data/.", "data/..", ".", "..", "/data/", "//",
    ];
    #[cfg(windows)]
    let named = [
        &named[..],
        &["C:\\", "data\\", "C:\\data\\..", "\\\\server\\share"],
    ]
    .concat();
    for given in named.iter().map(Path::new) {
        let error = whole_path(given).unwrap_err();
        assert_eq!(error.path(), Some(given));
        assert_eq!(
            said(Err::<(), _>(error)),
            job_file("job_file_invalid"),
            "{given:?}"
        );
    }
}

/// Windows has a folder of the process for each drive, and takes such a path from there.
#[test]
fn a_drive_without_its_folder_is_told_apart() {
    for bare in [
        "C:batch.json",
        "z:jobs\\batch.json",
        "C:..\\batch.json",
        "C:.\\batch.json",
        "C:",
    ] {
        assert!(has_bare_drive(bare.as_bytes()), "{bare}");
    }
    for whole in [
        "C:\\batch.json",
        "z:/jobs/batch.json",
        "\\\\?\\C:\\batch.json",
        "\\batch.json",
        "batch.json",
        "1:batch.json",
        ":batch.json",
        "CD:batch.json",
        "\u{e9}:batch.json",
        "C",
        "",
    ] {
        assert!(!has_bare_drive(whole.as_bytes()), "{whole}");
    }
}

#[cfg(windows)]
#[test]
fn a_path_whose_drive_has_no_folder_is_refused() {
    let given = Path::new("C:batch.json");
    let error = whole_path(given).unwrap_err();
    assert_eq!(error.path(), Some(given));
    let words = "has a drive without its folder: name that too, as in C:\\jobs\\batch.json";
    assert!(error.to_string().contains(words), "{error}");
    assert_eq!(said(Err::<(), _>(error)), job_file("job_file_invalid"));
}

/// The name goes into the job file as text.
#[cfg(unix)]
#[test]
fn a_name_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let given = Path::new(std::ffi::OsStr::from_bytes(b"/data/orders\xff.json"));
    let error = whole_path(given).unwrap_err();
    assert!(error.to_string().contains("UTF-8"), "{error}");
}

#[test]
fn without_its_folder_a_job_file_is_missing_and_a_new_one_has_the_systems_own_error() {
    let folder = Folder::new();
    let file = folder.file("none/orders.json");
    let missing = JobPlace::of_job(&file, &file);
    assert_eq!(missing.as_ref().unwrap_err().path(), Some(file.as_path()));
    assert_eq!(said(missing), job_file("job_file_missing"));
    let error = JobPlace::of_new(&file, &file).unwrap_err();
    assert_eq!(
        (error.kind(), error.path()),
        (SealedBatchErrorKind::System, Some(file.as_path()))
    );
    let source = std::error::Error::source(&error).unwrap();
    let source = source.downcast_ref::<io::Error>().unwrap();
    assert_eq!(source.kind(), io::ErrorKind::NotFound);
    let unfit = Path::new("orders\0/orders.json");
    assert_eq!(
        said(JobPlace::of_job(unfit, unfit)),
        job_file("job_file_invalid")
    );
}

#[test]
fn a_new_file_is_its_owners_only_and_never_replaces_another() {
    let folder = Folder::new();
    let file = folder.file("orders");
    write_new(&file, "first").unwrap();
    #[cfg(unix)]
    assert_eq!(mode_of(&file), 0o600);
    let error = write_new(&file, "second").unwrap_err();
    assert_eq!(
        (error.reason(), error.path()),
        ("job_file_exists", Some(file.as_path()))
    );
    assert_eq!(
        (folder.text("orders"), folder.names()),
        ("first".into(), vec!["orders".into()])
    );
}

#[cfg(unix)]
#[test]
fn a_dangling_link_at_the_name_is_something_that_is_there() {
    let folder = Folder::new();
    let file = folder.file("orders");
    std::os::unix::fs::symlink(folder.file("elsewhere"), &file).unwrap();
    assert_eq!(said(write_new(&file, "first")), job_file("job_file_exists"));
    assert_eq!(
        (folder.names(), taken(&file)),
        (vec!["orders".into()], Some(false))
    );
}

#[cfg(unix)]
#[test]
fn without_hard_links_the_name_is_taken_first_and_nothing_is_replaced() {
    let folder = Folder::new();
    let file = folder.file("orders");
    folder.fails(Step::Link, libc::ENOTSUP);
    write_new(&file, "first").unwrap();
    assert_eq!(mode_of(&file), 0o600);
    assert_eq!(
        said(write_new(&file, "second")),
        job_file("job_file_exists")
    );
    assert_eq!(
        (folder.text("orders"), folder.names()),
        ("first".into(), vec!["orders".into()])
    );

    // A file that cannot be put in place leaves nothing.
    folder.meanwhile(|step, _| match step {
        Step::Link => Err(io::Error::from_raw_os_error(libc::ENOTSUP)),
        Step::Rename => Err(io::Error::from_raw_os_error(libc::EIO)),
        _ => Ok(()),
    });
    let error = write_new(&folder.file("other"), "first").unwrap_err();
    assert_eq!(error.kind(), SealedBatchErrorKind::System);
    assert_eq!(folder.names(), ["orders"]);
}

#[test]
fn a_new_file_has_only_a_private_name_until_it_is_whole_and_synced() {
    for links in [true, false] {
        has_only_a_private_name(links);
    }
}

fn has_only_a_private_name(links: bool) {
    let folder = Folder::new();
    let links = links && folder.has_links();
    let steps = Arc::new(Mutex::new(Vec::new()));
    let taken = steps.clone();
    folder.meanwhile(move |step, _| {
        taken.lock().unwrap().push(step);
        if step == Step::Link && !links {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(())
    });
    let mut created = NewFile::create(&folder.file("orders"), Path::new("shown")).unwrap();
    created.write(b"whole").unwrap();
    let names = folder.names();
    assert_eq!(names.len(), 1);
    let private = names[0]
        .strip_prefix(".orders.")
        .and_then(|name| name.strip_suffix(".tmp"));
    let digits = private.unwrap();
    assert!(digits.len() == 16 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    #[cfg(unix)]
    assert_eq!(mode_of(&folder.file(&names[0])), 0o600);
    // It is written once.
    assert_eq!(
        created.write(b"more").unwrap_err().path(),
        Some(Path::new("shown"))
    );
    created.publish().unwrap();
    // Without hard links the file moves to its name, and no private one is left to remove.
    let taken: &[Step] = if links {
        &[Step::Sync, Step::Link, Step::Remove]
    } else {
        &[Step::Sync, Step::Link, Step::Rename, Step::Remove]
    };
    assert_eq!(*steps.lock().unwrap(), taken);
    assert_eq!(
        (folder.names(), folder.text("orders")),
        (vec!["orders".into()], "whole".into())
    );
    // One that is dropped leaves nothing.
    let mut dropped = NewFile::create(&folder.file("other"), Path::new("shown")).unwrap();
    dropped.write(b"part").unwrap();
    assert_eq!(folder.names().len(), 2);
    drop(dropped);
    assert_eq!(folder.names(), ["orders"]);
}

#[cfg(unix)]
#[test]
fn a_file_that_took_the_private_name_is_not_taken_for_the_one_that_was_written() {
    let folder = Folder::new();
    let (file, moved) = (folder.file("orders.body"), folder.file("moved"));
    let mut created = NewFile::create(&file, &file).unwrap();
    let private = folder.file(&folder.names()[0]);
    folder.before(Step::Sync, 1, move |_| {
        fs::rename(&private, &moved).unwrap();
        fs::write(&private, "whole").unwrap();
    });
    let written = created.write(b"whole").unwrap();
    created.publish().unwrap();
    let is_the_one = |name| written.is_one_file(&FileInfo::at(&folder.file(name)).unwrap());
    assert!(is_the_one("moved") && !is_the_one("orders.body"));
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_synced_is_not_published() {
    let folder = Folder::new();
    folder.fails(Step::Sync, libc::EIO);
    let error = write_new(&folder.file("orders"), "whole").unwrap_err();
    assert_eq!(error.kind(), SealedBatchErrorKind::System);
    assert_eq!(folder.names(), Vec::<String>::new());
}

#[cfg(unix)]
#[test]
fn a_folder_is_synced_where_the_system_can_and_any_other_failure_is_handed_on() {
    use crate::batches::files::sync_folder;
    let folder = Folder::new();
    let file = folder.file("orders");
    let synced = folder.before(Step::SyncFolder, 0, |_| ());
    assert!(sync_folder(&file).is_none());
    assert_eq!(synced.load(Ordering::SeqCst), 1);
    for code in [
        libc::EBADF,
        libc::EINVAL,
        libc::EISDIR,
        libc::ENOSYS,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
    ] {
        folder.fails(Step::SyncFolder, code);
        assert!(sync_folder(&file).is_none(), "{code}");
    }
    for code in [libc::EIO, libc::ENOSPC, libc::EACCES, libc::ENOENT] {
        folder.fails(Step::SyncFolder, code);
        assert_eq!(sync_folder(&file).unwrap().raw_os_error(), Some(code));
    }
    assert!(sync_folder(&folder.file("none/orders")).is_some());
}

#[test]
fn only_a_regular_file_that_stays_in_place_is_read() {
    let folder = Folder::new();
    let file = folder.file("orders");
    assert_eq!((way(&file, 100), taken(&file)), ("missing", None));
    fs::write(&file, "").unwrap();
    assert_eq!((way(&file, 0), taken(&file)), ("read", Some(true)));
    fs::write(&file, "12345").unwrap();
    assert_eq!((way(&file, 4), taken(&file)), ("too_large", Some(false)));
    let FileRead::Read(data, info) = read_regular_file(&file, 5) else {
        panic!("not read");
    };
    assert_eq!((data.as_slice(), info.size), (b"12345".as_slice(), 5));
    assert!(info == FileInfo::at(&file).unwrap() && holds(&file, b"12345"));
    assert!(!holds(&file, b"12346") && !holds(&file, b"1234") && !holds(&file, b"123456"));
    assert_eq!(way(folder.path(), 1 << 20), "unfit");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&file, folder.file("link")).unwrap();
        assert_eq!(way(&folder.file("link"), 100), "unfit");
        let pipe = folder.file("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        assert_eq!((way(&pipe, 100), taken(&pipe)), ("unfit", Some(false)));
    }
}

#[test]
fn a_file_that_is_exchanged_or_written_while_it_is_read_is_not_read() {
    let folder = Folder::new();
    let file = folder.file("orders");
    fs::write(&file, "12345").unwrap();
    // Another file takes the name between the look at it and the open, and stays. Where the
    // system gives no number of a file, it has another size, and so has each change below:
    // on a quick run all of them can have one time.
    let other = folder.file("other");
    fs::write(&other, if cfg!(unix) { "67890" } else { "6789" }).unwrap();
    folder.before(Step::Open, 1, move |file| fs::rename(&other, file).unwrap());
    assert_eq!([way(&file, 100), way(&file, 100)], ["unfit", "read"]);
    // The file changes while it is read.
    for change in ["123456", "1234", "54321"] {
        folder.before(Step::Read, 1, move |file| fs::write(file, change).unwrap());
        assert_eq!(
            [way(&file, 100), way(&file, 100)],
            ["unfit", "read"],
            "{change}"
        );
        assert_eq!(folder.text("orders"), change);
    }
    // It is removed.
    folder.before(Step::Open, 1, |file| fs::remove_file(file).unwrap());
    assert_eq!(way(&file, 100), "missing");
}

/// A link that arrives between the look and the open is not followed, and a pipe
/// does not hold the call up.
#[cfg(unix)]
#[test]
fn a_link_or_a_pipe_that_takes_the_name_is_not_read() {
    let folder = Folder::new();
    let file = folder.file("orders");
    fs::write(folder.file("other"), "12345").unwrap();
    fs::write(&file, "12345").unwrap();
    let other = folder.file("other");
    folder.before(Step::Open, 1, move |file| {
        fs::remove_file(file).unwrap();
        std::os::unix::fs::symlink(&other, file).unwrap();
    });
    assert_eq!(way(&file, 100), "unfit");
    fs::remove_file(&file).unwrap();
    fs::write(&file, "12345").unwrap();
    folder.before(Step::Open, 1, |file| {
        fs::remove_file(file).unwrap();
        let made = std::process::Command::new("mkfifo").arg(file).status();
        assert!(made.unwrap().success());
    });
    assert_eq!(way(&file, 100), "unfit");
}

/// Where the system gives no number of a file, its size and the time of its last change
/// stand for it.
#[test]
fn a_file_is_told_from_another_with_the_same_bytes() {
    let folder = Folder::new();
    let (file, other) = (folder.file("orders.body"), folder.file("other"));
    fs::write(&file, "12345").unwrap();
    let info = FileInfo::at(&file).unwrap();
    let is_the_one = |file: &Path| info.is_one_file(&FileInfo::at(file).unwrap());
    assert!(is_the_one(&file));
    let hour = Duration::from_secs(3600);
    fs::write(&other, "12345").unwrap();
    aged(&other, hour);
    assert!(!is_the_one(&other));
    // Both have one time. Then only the number tells them apart, or the size.
    let takes_its_time = |file: &Path| {
        let open = fs::File::options().write(true).open(file).unwrap();
        open.set_modified(changed_at(&folder.file("orders.body")))
            .unwrap();
    };
    takes_its_time(&other);
    assert_eq!(is_the_one(&other), !cfg!(unix));
    fs::write(&other, "123456").unwrap();
    takes_its_time(&other);
    assert!(!is_the_one(&other));
}

#[test]
fn a_file_put_in_the_place_of_another_replaces_it_whole() {
    let folder = Folder::new();
    let file = folder.file("orders");
    fs::write(&file, "before").unwrap();
    // A folder that cannot be synced ends nothing here.
    #[cfg(unix)]
    folder.fails(Step::SyncFolder, libc::EIO);
    let mut next = NewFile::create(&file, &file).unwrap();
    next.write(b"after").unwrap();
    assert_eq!(folder.text("orders"), "before");
    next.replace().unwrap();
    assert_eq!(
        (folder.text("orders"), folder.names()),
        ("after".into(), vec!["orders".into()])
    );
}

#[test]
fn cleanup_removes_the_checked_file_and_only_that_one() {
    let folder = Folder::new();
    let file = folder.file("orders.body");
    let checked = || {
        fs::write(&file, "checked").unwrap();
        FileInfo::at(&file).unwrap()
    };
    remove_checked_file(&file, &checked()).unwrap();
    assert_eq!(folder.names(), Vec::<String>::new());

    // It was written since the look at it: nothing is moved.
    let before = checked();
    fs::write(&file, "changed since").unwrap();
    let moved = folder.before(Step::Rename, 0, |_| ());
    remove_checked_file(&file, &before).unwrap();
    assert_eq!(
        (folder.text("orders.body"), moved.load(Ordering::SeqCst)),
        ("changed since".into(), 0)
    );

    // Another file takes the name just before the move: it is put back.
    let info = checked();
    folder.before(Step::Rename, 1, |file| {
        fs::remove_file(file).unwrap();
        fs::write(file, ARRIVED).unwrap();
    });
    remove_checked_file(&file, &info).unwrap();
    assert_eq!(
        (folder.text("orders.body"), folder.names()),
        (ARRIVED.into(), vec!["orders.body".into()])
    );
    #[cfg(unix)]
    {
        let info = checked();
        folder.before(Step::Rename, 1, |file| {
            fs::remove_file(file).unwrap();
            std::os::unix::fs::symlink("elsewhere", file).unwrap();
        });
        remove_checked_file(&file, &info).unwrap();
        assert_eq!(fs::read_link(&file).unwrap(), Path::new("elsewhere"));
        assert_eq!(folder.names(), ["orders.body"]);
        fs::remove_file(&file).unwrap();
    }
}

/// Where an arrived file cannot be put back, it stays under its private name,
/// which the error gives.
#[test]
fn an_arrived_file_that_cannot_be_put_back_is_named() {
    let folder = Folder::new();
    let file = folder.file("orders.body");
    fs::write(&file, "checked").unwrap();
    let info = FileInfo::at(&file).unwrap();
    let steps = AtomicUsize::new(0);
    let at = file.clone();
    folder.meanwhile(
        move |step, _| match (step, steps.fetch_add(1, Ordering::SeqCst)) {
            (Step::Rename, 0) => {
                fs::remove_file(&at)?;
                fs::write(&at, ARRIVED)
            }
            (Step::PutBack, 1) => fs::write(&at, "later"),
            other => panic!("{other:?}"),
        },
    );
    let error = remove_checked_file(&file, &info).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (SealedBatchErrorKind::JobFile, "body_changed")
    );
    let kept = error.path().unwrap();
    assert_eq!(fs::read_to_string(kept).unwrap(), ARRIVED);
    assert!(
        name_of(kept).starts_with(".orders.body.") && error.to_string().contains(&name_of(kept))
    );
    assert_eq!(
        (folder.text("orders.body"), folder.names().len()),
        ("later".into(), 2)
    );
}

#[test]
fn a_name_is_shown_without_its_folder() {
    assert_eq!(name_of(Path::new("/data/orders.json")), "orders.json");
    assert_eq!(name_of(Path::new("/")), "/");
}

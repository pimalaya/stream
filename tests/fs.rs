//! `FsHost` against a temporary directory: every request of io-free's
//! filesystem group, its failures, the files it holds open, and a
//! coroutine answered whole by `FsHost::answer`.

#![cfg(feature = "fs")]

use std::{error::Error, fs, io, path::Path, pin::pin};

use io_free::{
    buffer::ReadBuffer,
    fs::{
        FsDirEntry, FsDirRemoveParams, FsError, FsFileReadRangeParams, FsFileTruncateParams,
        FsFileWriteMode, FsFileWriteParams, FsFileWriteRangeParams, FsKind,
    },
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use pimalaya_stream::fs::FsHost;
use tempfile::tempdir;

vocab! {
    App, AppYield, AppOutput {
        Fs(group io_free::fs_group),
    }
}

fn root(dir: &Path) -> String {
    dir.to_str().unwrap().replace('\\', "/")
}

fn at(dir: &Path, name: &str) -> String {
    dir.join(name).to_str().unwrap().replace('\\', "/")
}

fn write(path: &str, bytes: &[u8], mode: FsFileWriteMode) -> FsFileWriteParams {
    FsFileWriteParams {
        path: path.to_owned(),
        bytes: bytes.to_vec(),
        mode,
        private: false,
    }
}

fn read_range(path: &str, offset: u64, len: usize) -> FsFileReadRangeParams {
    FsFileReadRangeParams {
        path: path.to_owned(),
        offset,
        len,
    }
}

fn write_range(path: &str, offset: u64, bytes: &[u8]) -> FsFileWriteRangeParams {
    FsFileWriteRangeParams {
        path: path.to_owned(),
        offset,
        bytes: bytes.to_vec(),
    }
}

fn remove_dir(path: &str, recursive: bool) -> FsDirRemoveParams {
    FsDirRemoveParams {
        path: path.to_owned(),
        recursive,
    }
}

/// Whether `result` is the failure of a request on the path a file was held
/// at, which no longer leads to it.
fn stale<T>(result: &Result<T, FsError>) -> bool {
    let Err(FsError::Failed(err)) = result else {
        return false;
    };

    let err: &(dyn Error + 'static) = &**err;
    let kind = err.downcast_ref::<io::Error>().map(io::Error::kind);
    kind == Some(io::ErrorKind::StaleNetworkFileHandle)
}

#[test]
fn a_file_is_written_whole_as_its_mode_says() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "file");
    let host = FsHost::new();

    let err = host.file_write(&write(&path, b"x", FsFileWriteMode::Truncate));
    assert!(matches!(err, Err(FsError::NotFound)));

    host.file_write(&write(&path, b"first", FsFileWriteMode::CreateNew))
        .unwrap();
    assert_eq!(host.file_read(&path).unwrap(), b"first");

    let err = host.file_write(&write(&path, b"other", FsFileWriteMode::CreateNew));
    assert!(matches!(err, Err(FsError::AlreadyExists)));
    assert_eq!(host.file_read(&path).unwrap(), b"first");

    host.file_write(&write(&path, b"two", FsFileWriteMode::Create))
        .unwrap();
    assert_eq!(host.file_read(&path).unwrap(), b"two");

    host.file_write(&write(&path, b"3", FsFileWriteMode::Truncate))
        .unwrap();
    assert_eq!(host.file_read(&path).unwrap(), b"3");

    let missing = at(dir.path(), "missing/file");
    let err = host.file_write(&write(&missing, b"x", FsFileWriteMode::Create));
    assert!(matches!(err, Err(FsError::NotFound)));
    assert!(matches!(host.file_read(&missing), Err(FsError::NotFound)));
}

#[cfg(unix)]
#[test]
fn a_private_file_is_its_owner_alone() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let path = at(dir.path(), "private");
    let host = FsHost::new();

    let mut params = write(&path, b"secret", FsFileWriteMode::CreateNew);
    params.private = true;
    host.file_write(&params).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_range_is_read_and_written_at_its_offset() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "mbox");
    let host = FsHost::new();
    fs::write(&path, b"0123456789").unwrap();

    assert_eq!(
        host.file_read_range(&read_range(&path, 2, 3)).unwrap(),
        b"234"
    );
    assert_eq!(
        host.file_read_range(&read_range(&path, 8, 5)).unwrap(),
        b"89"
    );
    assert!(
        host.file_read_range(&read_range(&path, 20, 5))
            .unwrap()
            .is_empty()
    );

    host.file_write_range(&write_range(&path, 3, b"ab"))
        .unwrap();
    host.file_write_range(&write_range(&path, 10, b"END"))
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"012ab56789END");

    let missing = at(dir.path(), "missing");
    let err = host.file_write_range(&write_range(&missing, 0, b"x"));
    assert!(matches!(err, Err(FsError::NotFound)));
    assert!(!Path::new(&missing).exists());

    let truncate = |len| FsFileTruncateParams {
        path: path.clone(),
        len,
    };
    host.file_truncate(&truncate(4)).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"012a");
    host.file_truncate(&truncate(6)).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"012a\0\0");
}

#[test]
fn a_directory_lists_its_entries_with_their_kind() {
    let dir = tempdir().unwrap();
    let root = at(dir.path(), "root");
    let host = FsHost::new();

    assert!(matches!(host.dir_read(&root), Err(FsError::NotFound)));

    host.dir_create(&format!("{root}/cur/deep")).unwrap();
    host.dir_create(&format!("{root}/cur")).unwrap();
    fs::write(format!("{root}/mail"), b"x").unwrap();

    let err = host.dir_create(&format!("{root}/mail"));
    assert!(matches!(err, Err(FsError::AlreadyExists)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(format!("{root}/cur"), format!("{root}/link")).unwrap();
        symlink(format!("{root}/gone"), format!("{root}/dangling")).unwrap();
    }

    let mut entries = host.dir_read(&root).unwrap();
    entries.sort();

    let entry = |name: &str, kind, link| FsDirEntry {
        name: name.to_owned(),
        kind,
        link,
    };

    let mut expected = vec![
        entry("cur", FsKind::Dir, false),
        entry("mail", FsKind::File, false),
    ];

    if cfg!(unix) {
        expected.push(entry("dangling", FsKind::Missing, true));
        expected.push(entry("link", FsKind::Dir, true));
    }

    expected.sort();
    assert_eq!(entries, expected);

    host.dir_sync(&root).unwrap();
}

#[test]
fn a_directory_is_removed_empty_or_whole() {
    let dir = tempdir().unwrap();
    let root = at(dir.path(), "root");
    let mut host = FsHost::new();

    host.dir_create(&format!("{root}/sub")).unwrap();
    fs::write(format!("{root}/sub/file"), b"x").unwrap();

    let err = host.dir_remove(&remove_dir(&root, false)).unwrap_err();
    let FsError::Failed(err) = err else {
        panic!("expected a failure, got {err:?}");
    };
    let err = err.downcast_ref::<io::Error>().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::DirectoryNotEmpty);

    host.dir_remove(&remove_dir(&format!("{root}/sub"), true))
        .unwrap();
    host.dir_remove(&remove_dir(&root, false)).unwrap();
    assert!(!Path::new(&root).exists());

    let err = host.dir_remove(&remove_dir(&root, true));
    assert!(matches!(err, Err(FsError::NotFound)));
}

#[test]
fn a_path_is_renamed_copied_removed_and_described() {
    let dir = tempdir().unwrap();
    let a = at(dir.path(), "a");
    let b = at(dir.path(), "b");
    let c = at(dir.path(), "c");
    let mut host = FsHost::new();
    fs::write(&a, b"hello").unwrap();

    let meta = host.path_meta(&a).unwrap();
    assert_eq!(meta.kind, FsKind::File);
    assert_eq!(meta.len, 5);
    assert!(meta.modified.is_some());
    if cfg!(unix) {
        assert_ne!(meta.inode, 0);
    }

    assert_eq!(host.path_meta(&root(dir.path())).unwrap().kind, FsKind::Dir);

    host.path_rename(&a, &b).unwrap();
    assert!(matches!(host.path_meta(&a), Err(FsError::NotFound)));
    assert!(matches!(host.path_rename(&a, &b), Err(FsError::NotFound)));

    assert_eq!(host.file_copy(&b, &c).unwrap(), 5);
    assert_eq!(fs::read(&c).unwrap(), b"hello");
    host.file_sync(&c).unwrap();

    host.file_remove(&c).unwrap();
    assert!(matches!(host.file_remove(&c), Err(FsError::NotFound)));
    assert!(matches!(host.file_sync(&c), Err(FsError::NotFound)));

    let canonical = host
        .path_canonicalize(&format!("{}/./b", root(dir.path())))
        .unwrap();
    let expected = fs::canonicalize(&b).unwrap();
    assert_eq!(canonical, expected.to_str().unwrap());
    assert!(matches!(host.path_canonicalize(&a), Err(FsError::NotFound)));
}

#[cfg(unix)]
#[test]
fn a_path_refused_is_permission_denied() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let locked = at(dir.path(), "locked");
    let host = FsHost::new();

    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let read = host.dir_read(&locked);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(matches!(read, Err(FsError::PermissionDenied)));
}

#[test]
fn a_failure_keeps_the_io_error_whole() {
    let dir = tempdir().unwrap();
    let host = FsHost::new();

    let err = host.file_read(&root(dir.path())).unwrap_err();
    assert!(matches!(err, FsError::Failed(_)));

    let source = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(source.kind(), io::ErrorKind::IsADirectory);
}

/// A held file renamed behind the host's back is reached by its new path,
/// through its descriptor; the path it was held at, missing now, is stale.
#[test]
fn a_held_file_answers_every_request_on_its_path() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "mbox");
    let moved = at(dir.path(), "moved");
    let mut host = FsHost::new();

    assert!(matches!(host.hold(&path), Err(FsError::NotFound)));

    fs::write(&path, b"held").unwrap();
    host.hold(&path).unwrap();
    fs::rename(&path, &moved).unwrap();

    assert!(stale(&host.file_read(&path)));
    assert!(matches!(host.path_meta(&path), Err(FsError::NotFound)));

    assert_eq!(host.file_read(&moved).unwrap(), b"held");
    assert_eq!(
        host.file_read_range(&read_range(&moved, 1, 2)).unwrap(),
        b"el"
    );
    host.file_write_range(&write_range(&moved, 4, b"!"))
        .unwrap();
    assert_eq!(host.path_meta(&moved).unwrap().len, 5);
    host.file_sync(&moved).unwrap();

    let err = host.file_write(&write(&moved, b"x", FsFileWriteMode::CreateNew));
    assert!(matches!(err, Err(FsError::AlreadyExists)));

    host.file_write(&write(&moved, b"whole", FsFileWriteMode::Truncate))
        .unwrap();
    assert_eq!(fs::read(&moved).unwrap(), b"whole");

    let copy = at(dir.path(), "copy");
    assert_eq!(host.file_copy(&moved, &copy).unwrap(), 5);
    assert_eq!(fs::read(&copy).unwrap(), b"whole");

    assert!(host.release(&path), "released by the path it was held at");
    assert!(!host.release(&path));
    assert!(!host.release(&moved));
    assert_eq!(host.file_read(&moved).unwrap(), b"whole");
}

/// A held file renamed by the host is reached by its new path; removed, or
/// replaced by another file renamed over it, it is forgotten.
#[test]
fn a_held_file_follows_its_rename_and_goes_with_its_removal() {
    let dir = tempdir().unwrap();
    let a = at(dir.path(), "a");
    let b = at(dir.path(), "b");
    let mut host = FsHost::new();

    fs::write(&a, b"one").unwrap();
    host.hold(&a).unwrap();
    host.path_rename(&a, &b).unwrap();

    fs::write(&a, b"new").unwrap();
    assert_eq!(host.file_read(&a).unwrap(), b"new");
    assert_eq!(host.file_read(&b).unwrap(), b"one");

    host.file_remove(&a).unwrap();
    host.file_remove(&b).unwrap();
    assert!(!host.release(&b));
    assert!(!host.release(&a));

    fs::write(&a, b"held").unwrap();
    fs::write(&b, b"over").unwrap();
    host.hold(&a).unwrap();
    host.path_rename(&b, &a).unwrap();
    assert_eq!(host.file_read(&a).unwrap(), b"over");
    assert!(!host.release(&a), "the file renamed over was forgotten");
}

/// Every spelling of a held file's path reaches its descriptor: the file
/// made unreadable by its path is still read and written through it, which
/// proves no other descriptor was opened (and closed, dropping a classic
/// POSIX lock).
#[cfg(unix)]
#[test]
fn a_held_file_answers_every_spelling_of_its_path() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let root = root(dir.path());
    let path = at(dir.path(), "mbox");
    let mut host = FsHost::new();

    fs::write(&path, b"held").unwrap();
    symlink(&root, at(dir.path(), "link")).unwrap();
    host.hold(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

    let canonical = host.path_canonicalize(&path).unwrap();
    let spellings = [
        path.clone(),
        format!("{root}/./mbox"),
        format!("{root}//mbox"),
        format!("{root}/link/mbox"),
        canonical,
    ];

    for spelling in &spellings {
        assert_eq!(host.file_read(spelling).unwrap(), b"held", "{spelling}");
        let range = host.file_read_range(&read_range(spelling, 1, 2));
        assert_eq!(range.unwrap(), b"el", "{spelling}");
        host.file_sync(spelling).unwrap();
    }

    host.file_write_range(&write_range(&spellings[1], 4, b"!"))
        .unwrap();
    assert_eq!(host.path_meta(&spellings[2]).unwrap().len, 5);
    assert!(host.hold(&spellings[3]).is_ok());

    assert!(host.release(&spellings[4]));
    let read = host.file_read(&path);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(read, Err(FsError::PermissionDenied)), "{read:?}");
    assert_eq!(fs::read(&path).unwrap(), b"held!");
}

/// A removal that fails leaves the file in place, and held.
#[cfg(unix)]
#[test]
fn a_failed_removal_keeps_the_file_held() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let path = at(&sub, "mbox");
    fs::write(&path, b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&path).unwrap();

    fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
    let removed = host.file_remove(&path);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        matches!(removed, Err(FsError::PermissionDenied)),
        "{removed:?}"
    );
    assert!(fs::metadata(&path).is_ok());
    assert!(host.release(&path), "the file must still be held");
}

/// A recursive removal that fails leaves the file in place, and held.
#[cfg(unix)]
#[test]
fn a_failed_recursive_removal_keeps_the_file_held() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let path = at(&sub, "mbox");
    fs::write(&path, b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&path).unwrap();

    fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
    let removed = host.dir_remove(&remove_dir(&root(&sub), true));
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(removed.is_err(), "{removed:?}");
    assert!(fs::metadata(&path).is_ok());
    assert!(host.release(&path), "the file must still be held");
}

#[test]
fn a_rename_onto_itself_keeps_the_file_held() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "mbox");
    fs::write(&path, b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&path).unwrap();
    host.path_rename(&path, &path).unwrap();

    assert_eq!(fs::read(&path).unwrap(), b"held");
    assert!(host.release(&path), "the file must still be held");
}

/// A held file removed by another process leaves its path stale: the path
/// is missing, every request on the file there fails, a file created there
/// included, until the host releases it.
#[test]
fn a_held_file_removed_outside_leaves_its_path_stale() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "mbox");
    fs::write(&path, b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&path).unwrap();
    fs::remove_file(&path).unwrap();

    assert!(matches!(host.path_meta(&path), Err(FsError::NotFound)));
    assert!(stale(&host.file_read(&path)));
    let created = host.file_write(&write(&path, b"new", FsFileWriteMode::Create));
    assert!(stale(&created), "{created:?}");
    assert!(!fs::exists(&path).unwrap());

    assert!(host.release(&path), "released by the path it was held at");
    host.file_write(&write(&path, b"new", FsFileWriteMode::Create))
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert_eq!(host.path_meta(&path).unwrap().len, 3);
}

/// A held file replaced behind the host (a new file renamed over it, as a
/// compaction by another tool does) leaves its path stale: no request on
/// the file at that path reaches the new file, which stays whole, while
/// another path to the held file still reaches it.
#[test]
fn a_held_path_replaced_behind_the_host_reaches_no_other_file() {
    let dir = tempdir().unwrap();
    let path = at(dir.path(), "mbox");
    let link = at(dir.path(), "link");
    let other = at(dir.path(), "other");
    let new = at(dir.path(), "new");
    fs::write(&path, b"held").unwrap();
    fs::hard_link(&path, &link).unwrap();
    fs::write(&other, b"other").unwrap();

    let mut host = FsHost::new();
    host.hold(&path).unwrap();
    fs::write(&new, b"replacement").unwrap();
    fs::rename(&new, &path).unwrap();

    let mut requests = || -> Vec<bool> {
        vec![
            stale(&host.file_read(&path)),
            stale(&host.file_read_range(&read_range(&path, 0, 4))),
            stale(&host.file_write_range(&write_range(&path, 0, b"HELD"))),
            stale(&host.file_write(&write(&path, b"x", FsFileWriteMode::Create))),
            stale(&host.file_write(&write(&path, b"x", FsFileWriteMode::Truncate))),
            stale(&host.file_truncate(&FsFileTruncateParams {
                path: path.clone(),
                len: 1,
            })),
            stale(&host.file_sync(&path)),
            stale(&host.file_copy(&path, &at(dir.path(), "copy"))),
            stale(&host.file_copy(&other, &path)),
            stale(&host.file_remove(&path)),
            stale(&host.path_rename(&path, &at(dir.path(), "moved"))),
            stale(&host.path_rename(&other, &path)),
            stale(&host.hold(&path).map(|_| ())),
        ]
    };

    let refused = requests();
    assert!(refused.iter().all(|stale| *stale), "{refused:?}");
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert_eq!(fs::read(&other).unwrap(), b"other");
    assert!(!fs::exists(at(dir.path(), "copy")).unwrap());
    assert_eq!(host.path_meta(&path).unwrap().len, 11);

    host.file_write_range(&write_range(&link, 0, b"HELD"))
        .unwrap();
    assert_eq!(fs::read(&link).unwrap(), b"HELD");

    assert!(host.release(&path), "released by the path it was held at");
    assert!(!host.release(&link), "the held file was closed");
    assert_eq!(host.file_read(&path).unwrap(), b"replacement");
}

/// A held file under a directory the host renames is found under the new
/// path only: the path it was held at, gone with its parent, is stale.
#[test]
fn a_held_file_follows_its_parent_renamed() {
    let dir = tempdir().unwrap();
    let d = at(dir.path(), "d");
    let e = at(dir.path(), "e");
    fs::create_dir(&d).unwrap();
    fs::write(format!("{d}/m"), b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&format!("{d}/m")).unwrap();
    host.path_rename(&d, &e).unwrap();

    let meta = host.path_meta(&format!("{d}/m"));
    assert!(matches!(meta, Err(FsError::NotFound)), "old path: {meta:?}");
    assert!(stale(&host.file_read(&format!("{d}/m"))));
    assert_eq!(host.file_read(&format!("{e}/m")).unwrap(), b"held");
    assert!(host.release(&format!("{e}/m")));
}

/// A directory removed recursively by another spelling of its path takes
/// the file held inside with it.
#[test]
fn a_held_file_goes_with_its_parent_removed_by_another_spelling() {
    let dir = tempdir().unwrap();
    let d = at(dir.path(), "d");
    fs::create_dir(&d).unwrap();
    let held = format!("{d}/m");
    fs::write(&held, b"held").unwrap();

    let mut host = FsHost::new();
    host.hold(&held).unwrap();

    let spelling = format!("{}//d", root(dir.path()));
    host.dir_remove(&remove_dir(&spelling, true)).unwrap();

    let meta = host.path_meta(&held);
    assert!(matches!(meta, Err(FsError::NotFound)), "{meta:?}");
    assert!(!host.release(&held), "the removal forgot the held file");
}

/// A file standing where a parent directory is expected is a missing
/// path, as io-free's `NotFound` says ("a missing path or parent").
#[test]
fn a_file_as_parent_is_not_found() {
    let dir = tempdir().unwrap();
    let file = at(dir.path(), "f");
    fs::write(&file, b"x").unwrap();
    let host = FsHost::new();

    let meta = host.path_meta(&format!("{file}/cur"));
    assert!(matches!(meta, Err(FsError::NotFound)), "{meta:?}");

    let read = host.dir_read(&format!("{file}/cur"));
    assert!(matches!(read, Err(FsError::NotFound)), "{read:?}");

    let written = host.file_write(&write(&format!("{file}/x"), b"x", FsFileWriteMode::Create));
    assert!(matches!(written, Err(FsError::NotFound)), "{written:?}");
}

/// A file copied onto itself, by any spelling, is refused and left whole.
#[test]
fn a_file_copied_onto_itself_is_refused() {
    let dir = tempdir().unwrap();
    let file = at(dir.path(), "a");
    let spelling = format!("{}/./a", root(dir.path()));
    fs::write(&file, b"hello").unwrap();
    let mut host = FsHost::new();

    let refused = |copied: Result<u64, FsError>| {
        let Err(FsError::Failed(err)) = copied else {
            panic!("expected a refusal, got {copied:?}");
        };
        let err = err.downcast_ref::<io::Error>().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    };

    refused(host.file_copy(&file, &file));
    refused(host.file_copy(&file, &spelling));
    assert_eq!(fs::read(&file).unwrap(), b"hello");

    host.hold(&file).unwrap();
    refused(host.file_copy(&spelling, &file));
    assert_eq!(fs::read(&file).unwrap(), b"hello");
}

/// A copy onto a held file gives it the source's permissions, as a copy
/// onto any other file does.
#[cfg(unix)]
#[test]
fn a_copy_onto_a_held_file_takes_the_source_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let from = at(dir.path(), "from");
    let to = at(dir.path(), "to");
    fs::write(&from, b"hello").unwrap();
    fs::write(&to, b"old content").unwrap();
    fs::set_permissions(&from, fs::Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).unwrap();

    let mut host = FsHost::new();
    host.hold(&to).unwrap();
    assert_eq!(host.file_copy(&from, &to).unwrap(), 5);

    assert_eq!(fs::read(&to).unwrap(), b"hello");
    let mode = fs::metadata(&to).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
}

/// A name that is not valid UTF-8 is listed lossily, and a request naming
/// that lossy name reaches the file which has it, if any.
#[cfg(target_os = "linux")]
#[test]
fn a_lossy_name_may_name_another_file() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let dir = tempdir().unwrap();
    fs::write(dir.path().join(OsStr::from_bytes(b"a\xff")), b"bytes").unwrap();
    fs::write(dir.path().join("a\u{fffd}"), b"other").unwrap();
    let host = FsHost::new();

    let entries = host.dir_read(&root(dir.path())).unwrap();
    let names: Vec<_> = entries.iter().map(|entry| entry.name.clone()).collect();
    assert_eq!(names, ["a\u{fffd}", "a\u{fffd}"]);

    let read = host.file_read(&at(dir.path(), &names[0]));
    assert_eq!(read.unwrap(), b"other");
}

async fn session(io: Io<App>, dir: String) -> Result<(Vec<u8>, u64, Vec<FsDirEntry>), FsError> {
    let path = format!("{dir}/box/file");

    io.dir_create(format!("{dir}/box")).await?;
    io.file_write(write(&path, b"hello", FsFileWriteMode::CreateNew))
        .await?;
    io.file_write_range(path.clone(), 5, b" world".to_vec())
        .await?;
    io.file_sync(path.clone()).await?;
    io.dir_sync(format!("{dir}/box")).await?;
    io.file_truncate(path.clone(), 11).await?;
    let copied = io.file_copy(path.clone(), format!("{dir}/copy")).await?;
    io.path_rename(format!("{dir}/copy"), format!("{dir}/box/renamed"))
        .await?;
    let part = io.file_read_range(path.clone(), 6, 5).await?;
    let whole = io.file_read(format!("{dir}/box/renamed")).await?;
    assert_eq!(part, b"world");
    io.file_remove(format!("{dir}/box/renamed")).await?;
    let meta = io.path_meta(path.clone()).await?;
    let canonical = io.path_canonicalize(path.clone()).await?;
    assert!(canonical.ends_with("file"));
    let entries = io.dir_read(format!("{dir}/box")).await?;
    io.dir_remove(format!("{dir}/box"), true).await?;

    match io.dir_read(format!("{dir}/box")).await {
        Err(FsError::NotFound) => Ok((whole, meta.len + copied, entries)),
        other => panic!("expected the directory gone, got {other:?}"),
    }
}

#[test]
fn a_coroutine_is_answered_whole_by_the_host() {
    let dir = tempdir().unwrap();
    let mut host = FsHost::new();

    let coroutine = pin!(session(Io::<App>::new(), root(dir.path())));
    let mut pump = Pump::<App, _, _>::new(coroutine, ReadBuffer::new(4, 64));

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: AppYield::Fs(ask),
                answer,
            } => host.answer(ask, answer),
            PumpState::Complete(output) => break output,
        }
    };

    let (whole, lens, entries) = output.unwrap();
    assert_eq!(whole, b"hello world");
    assert_eq!(lens, 22);

    let file = FsDirEntry {
        name: String::from("file"),
        kind: FsKind::File,
        link: false,
    };
    assert_eq!(entries, vec![file]);
}

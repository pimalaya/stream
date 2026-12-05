//! Blocking std answers to the io-free filesystem requests.
//!
//! A filesystem crate built on io-free (Maildir, vdir, mbox) never touches
//! a file: its coroutines ask the requests of io-free's filesystem group,
//! one path each, and the application answers them. [`FsHost`] is that
//! answer for a blocking std application, one method per request plus
//! [`FsHost::answer`] for the whole group.
//!
//! Each request opens what it needs and closes it before answering, so the
//! host keeps no state between requests, with one exception: a file the
//! application holds open ([`FsHost::hold`]). A classic POSIX fcntl lock
//! (every Unix but Linux and Android, where open file description locks
//! exist) is released when the process closes any descriptor of the file,
//! so a host opening and closing a locked file for a ranged read would drop
//! the lock. The application taking such a lock for a coroutine (io-mbox's
//! own lock request) holds the file here and locks the descriptor
//! [`FsHost::hold`] gives; every request naming that path then goes through
//! it, until [`FsHost::release`].

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    time::UNIX_EPOCH,
};

use io_free::{
    buffer::HostBuffers,
    fs::{
        FsDirCreate, FsDirEntry, FsDirRead, FsDirRemove, FsDirRemoveParams, FsDirSync, FsError,
        FsFileCopy, FsFileRead, FsFileReadRange, FsFileReadRangeParams, FsFileRemove, FsFileSync,
        FsFileTruncate, FsFileTruncateParams, FsFileWrite, FsFileWriteMode, FsFileWriteParams,
        FsFileWriteRange, FsFileWriteRangeParams, FsIo, FsKind, FsMeta, FsPathCanonicalize,
        FsPathMeta, FsPathPair, FsPathRename, FsYield,
    },
    pump::Answer,
    vocab::Yields,
};
use log::trace;

/// Answers the filesystem requests of an application's coroutines with
/// [`std::fs`], and holds the files the application asks to keep open.
///
/// Every failure goes to the coroutine that asked: a missing path as
/// [`FsError::NotFound`], a path taken as [`FsError::AlreadyExists`], a
/// refusal as [`FsError::PermissionDenied`], anything else as
/// [`FsError::Failed`] keeping the [`io::Error`] whole.
#[derive(Debug, Default)]
pub struct FsHost {
    held: BTreeMap<String, File>,
}

/// A file a request goes through: one the application holds, or one opened
/// for the request alone and closed with it.
enum FsFile<'a> {
    Held(&'a File),
    Own(File),
}

impl FsFile<'_> {
    fn get(&self) -> &File {
        match self {
            Self::Held(file) => file,
            Self::Own(file) => file,
        }
    }
}

impl FsHost {
    /// Creates a host holding no file.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the existing file at `path` for reading and writing and keeps
    /// it open, giving its descriptor; a file held already is given as is.
    ///
    /// Until [`Self::release`], every request naming `path` (the same
    /// string) reads, writes, truncates, syncs, copies and stats through
    /// this descriptor, never opening another, so a lock taken on it
    /// stays. A request removing the path, or renaming another path over
    /// it, closes it; one renaming it holds it under its new path.
    pub fn hold(&mut self, path: &str) -> Result<&File, FsError> {
        match self.held.entry(path.to_owned()) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                trace!("hold file {path}");
                let file = OpenOptions::new().read(true).write(true).open(path);
                Ok(entry.insert(file.map_err(fs_error)?))
            }
        }
    }

    /// Closes the file held at `path`; returns whether one was.
    pub fn release(&mut self, path: &str) -> bool {
        trace!("release file {path}");
        self.held.remove(path).is_some()
    }

    /// Reads the whole file at `path`.
    pub fn file_read(&self, path: &str) -> Result<Vec<u8>, FsError> {
        trace!("read file {path}");
        let file = self.open(path, OpenOptions::new().read(true))?;
        let mut file = file.get();
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0)).map_err(fs_error)?;
        file.read_to_end(&mut bytes).map_err(fs_error)?;
        Ok(bytes)
    }

    /// Writes the whole file `params` name, as its mode says.
    pub fn file_write(&self, params: &FsFileWriteParams) -> Result<(), FsError> {
        let FsFileWriteParams {
            path,
            bytes,
            mode,
            private,
        } = params;

        trace!("write file {path} ({} bytes, {mode:?})", bytes.len());

        if let Some(mut file) = self.held.get(path.as_str()) {
            if *mode == FsFileWriteMode::CreateNew {
                return Err(FsError::AlreadyExists);
            }

            file.set_len(0).map_err(fs_error)?;
            file.seek(SeekFrom::Start(0)).map_err(fs_error)?;
            return file.write_all(bytes).map_err(fs_error);
        }

        let mut options = OpenOptions::new();
        options.write(true);

        match mode {
            FsFileWriteMode::Create => options.create(true).truncate(true),
            FsFileWriteMode::CreateNew => options.create_new(true),
            FsFileWriteMode::Truncate => options.truncate(true),
        };

        #[cfg(unix)]
        if *private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        #[cfg(not(unix))]
        let _ = private;

        let mut file = options.open(path).map_err(fs_error)?;
        file.write_all(bytes).map_err(fs_error)
    }

    /// Reads at most `len` bytes from `offset` of the file `params` name.
    pub fn file_read_range(&self, params: &FsFileReadRangeParams) -> Result<Vec<u8>, FsError> {
        let FsFileReadRangeParams { path, offset, len } = params;
        trace!("read file {path} ({len} bytes at {offset})");

        let file = self.open(path, OpenOptions::new().read(true))?;
        let mut file = file.get();
        let left = file.metadata().map_err(fs_error)?.len();
        let left = left.saturating_sub(*offset);
        let capacity = usize::try_from(left).unwrap_or(usize::MAX).min(*len);
        let mut bytes = Vec::with_capacity(capacity);

        file.seek(SeekFrom::Start(*offset)).map_err(fs_error)?;
        file.take(*len as u64)
            .read_to_end(&mut bytes)
            .map_err(fs_error)?;

        Ok(bytes)
    }

    /// Writes bytes from `offset` into the existing file `params` name,
    /// restoring its length when a write from its end fails.
    pub fn file_write_range(&self, params: &FsFileWriteRangeParams) -> Result<(), FsError> {
        let FsFileWriteRangeParams {
            path,
            offset,
            bytes,
        } = params;

        trace!("write file {path} ({} bytes at {offset})", bytes.len());

        let file = self.open(path, OpenOptions::new().read(true).write(true))?;
        let mut file = file.get();
        let len = file.metadata().map_err(fs_error)?.len();
        file.seek(SeekFrom::Start(*offset)).map_err(fs_error)?;

        if let Err(err) = file.write_all(bytes) {
            if *offset >= len {
                let _ = file.set_len(len);
            }

            return Err(fs_error(err));
        }

        Ok(())
    }

    /// Cuts or extends the existing file `params` name.
    pub fn file_truncate(&self, params: &FsFileTruncateParams) -> Result<(), FsError> {
        let FsFileTruncateParams { path, len } = params;
        trace!("truncate file {path} to {len}");

        let file = self.open(path, OpenOptions::new().write(true))?;
        file.get().set_len(*len).map_err(fs_error)
    }

    /// Removes the file at `path`, closing it when held.
    pub fn file_remove(&mut self, path: &str) -> Result<(), FsError> {
        trace!("remove file {path}");
        self.held.remove(path);
        fs::remove_file(path).map_err(fs_error)
    }

    /// Copies the file at `from` to `to`, its permissions with it; gives
    /// how many bytes were copied.
    pub fn file_copy(&self, from: &str, to: &str) -> Result<u64, FsError> {
        trace!("copy file {from} to {to}");

        if !self.held.contains_key(from) && !self.held.contains_key(to) {
            return fs::copy(from, to).map_err(fs_error);
        }

        let source = self.open(from, OpenOptions::new().read(true))?;
        let mut source = source.get();
        source.seek(SeekFrom::Start(0)).map_err(fs_error)?;

        let target = match self.held.get(to) {
            Some(mut file) => {
                file.set_len(0).map_err(fs_error)?;
                file.seek(SeekFrom::Start(0)).map_err(fs_error)?;
                FsFile::Held(file)
            }
            None => {
                let mut options = OpenOptions::new();
                let file = options.write(true).create(true).truncate(true).open(to);
                let file = file.map_err(fs_error)?;
                let permissions = source.metadata().map_err(fs_error)?.permissions();
                file.set_permissions(permissions).map_err(fs_error)?;
                FsFile::Own(file)
            }
        };

        io::copy(&mut source, &mut target.get()).map_err(fs_error)
    }

    /// Flushes the file at `path` to stable storage.
    ///
    /// Flushing needs write access outside Unix, so there a file it may not
    /// write is answered done.
    pub fn file_sync(&self, path: &str) -> Result<(), FsError> {
        trace!("sync file {path}");

        if let Some(file) = self.held.get(path) {
            return file.sync_all().map_err(fs_error);
        }

        #[cfg(unix)]
        let file = File::open(path);

        #[cfg(not(unix))]
        let file = match OpenOptions::new().write(true).open(path) {
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            file => file,
        };

        file.and_then(|file| file.sync_all()).map_err(fs_error)
    }

    /// Lists the directory at `path`.
    ///
    /// A symbolic link is followed for its kind, at the cost of a stat of
    /// its target; any other entry's kind comes from the directory itself
    /// where the platform gives it.
    pub fn dir_read(&self, path: &str) -> Result<Vec<FsDirEntry>, FsError> {
        trace!("read dir {path}");

        let mut entries = Vec::new();

        for entry in fs::read_dir(path).map_err(fs_error)? {
            let entry = entry.map_err(fs_error)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let (kind, link) = entry_kind(&entry);
            entries.push(FsDirEntry { name, kind, link });
        }

        Ok(entries)
    }

    /// Creates the directory at `path` and its missing parents.
    pub fn dir_create(&self, path: &str) -> Result<(), FsError> {
        trace!("create dir {path}");
        fs::create_dir_all(path).map_err(fs_error)
    }

    /// Removes the directory `params` name, closing the files held inside
    /// a recursive removal.
    pub fn dir_remove(&mut self, params: &FsDirRemoveParams) -> Result<(), FsError> {
        let FsDirRemoveParams { path, recursive } = params;
        trace!("remove dir {path} (recursive: {recursive})");

        if !*recursive {
            return fs::remove_dir(path).map_err(fs_error);
        }

        let inside = |held: &String| {
            let rest = held.strip_prefix(path.as_str());
            rest.is_some_and(|rest| rest.starts_with('/') || path.ends_with('/'))
        };

        self.held.retain(|held, _| !inside(held));
        fs::remove_dir_all(path).map_err(fs_error)
    }

    /// Flushes the directory at `path` to stable storage, so the names it
    /// holds survive a power cut.
    ///
    /// A directory cannot be flushed outside Unix: there it is answered
    /// done.
    pub fn dir_sync(&self, path: &str) -> Result<(), FsError> {
        trace!("sync dir {path}");
        sync_dir(path).map_err(fs_error)
    }

    /// Renames `from` to `to`, a file held at `from` held at `to` from then
    /// on, one held at `to` closed.
    pub fn path_rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        trace!("rename {from} to {to}");
        fs::rename(from, to).map_err(fs_error)?;

        self.held.remove(to);

        if let Some(file) = self.held.remove(from) {
            self.held.insert(to.to_owned(), file);
        }

        Ok(())
    }

    /// Reads the metadata of `path`, symbolic links followed.
    pub fn path_meta(&self, path: &str) -> Result<FsMeta, FsError> {
        trace!("stat {path}");

        let meta = match self.held.get(path) {
            Some(file) => file.metadata(),
            None => fs::metadata(path),
        };

        meta.map(|meta| fs_meta(&meta)).map_err(fs_error)
    }

    /// Resolves `path` to its absolute form, every symbolic link followed.
    ///
    /// A resolved path that is not valid UTF-8 fails.
    pub fn path_canonicalize(&self, path: &str) -> Result<String, FsError> {
        trace!("canonicalize {path}");

        let canonical = fs::canonicalize(path).map_err(fs_error)?;

        canonical.into_os_string().into_string().map_err(|_| {
            let err = "Canonical path is not valid UTF-8";
            FsError::failed(io::Error::new(io::ErrorKind::InvalidData, err))
        })
    }

    /// Answers one request of io-free's filesystem group with the method
    /// matching it.
    ///
    /// For a vocabulary embedding the group as `Fs(group
    /// io_free::fs_group)`, its arm is `Yield::Fs(ask) => host.answer(ask,
    /// answer)`.
    pub fn answer<V: FsIo, B: HostBuffers>(&mut self, ask: FsYield, answer: Answer<'_, V, B>) {
        match ask {
            FsYield::FileRead(path) => {
                let reply = self.file_read(&path);
                answer.reply(<V as Yields<FsFileRead>>::reply(reply));
            }
            FsYield::FileWrite(params) => {
                let reply = self.file_write(&params);
                answer.reply(<V as Yields<FsFileWrite>>::reply(reply));
            }
            FsYield::FileReadRange(params) => {
                let reply = self.file_read_range(&params);
                answer.reply(<V as Yields<FsFileReadRange>>::reply(reply));
            }
            FsYield::FileWriteRange(params) => {
                let reply = self.file_write_range(&params);
                answer.reply(<V as Yields<FsFileWriteRange>>::reply(reply));
            }
            FsYield::FileTruncate(params) => {
                let reply = self.file_truncate(&params);
                answer.reply(<V as Yields<FsFileTruncate>>::reply(reply));
            }
            FsYield::FileRemove(path) => {
                let reply = self.file_remove(&path);
                answer.reply(<V as Yields<FsFileRemove>>::reply(reply));
            }
            FsYield::FileCopy(FsPathPair { from, to }) => {
                let reply = self.file_copy(&from, &to);
                answer.reply(<V as Yields<FsFileCopy>>::reply(reply));
            }
            FsYield::FileSync(path) => {
                let reply = self.file_sync(&path);
                answer.reply(<V as Yields<FsFileSync>>::reply(reply));
            }
            FsYield::DirRead(path) => {
                let reply = self.dir_read(&path);
                answer.reply(<V as Yields<FsDirRead>>::reply(reply));
            }
            FsYield::DirCreate(path) => {
                let reply = self.dir_create(&path);
                answer.reply(<V as Yields<FsDirCreate>>::reply(reply));
            }
            FsYield::DirRemove(params) => {
                let reply = self.dir_remove(&params);
                answer.reply(<V as Yields<FsDirRemove>>::reply(reply));
            }
            FsYield::DirSync(path) => {
                let reply = self.dir_sync(&path);
                answer.reply(<V as Yields<FsDirSync>>::reply(reply));
            }
            FsYield::PathRename(FsPathPair { from, to }) => {
                let reply = self.path_rename(&from, &to);
                answer.reply(<V as Yields<FsPathRename>>::reply(reply));
            }
            FsYield::PathMeta(path) => {
                let reply = self.path_meta(&path);
                answer.reply(<V as Yields<FsPathMeta>>::reply(reply));
            }
            FsYield::PathCanonicalize(path) => {
                let reply = self.path_canonicalize(&path);
                answer.reply(<V as Yields<FsPathCanonicalize>>::reply(reply));
            }
        }
    }

    /// The file at `path`: the one held, or one opened with `options`.
    fn open(&self, path: &str, options: &OpenOptions) -> Result<FsFile<'_>, FsError> {
        match self.held.get(path) {
            Some(file) => Ok(FsFile::Held(file)),
            None => options.open(path).map(FsFile::Own).map_err(fs_error),
        }
    }
}

/// The kind of a directory entry, symbolic links followed, and whether it
/// is one.
fn entry_kind(entry: &fs::DirEntry) -> (FsKind, bool) {
    let file_type = match entry.file_type() {
        Ok(file_type) => file_type,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return (FsKind::Missing, false),
        Err(_) => return (FsKind::Other, false),
    };

    if !file_type.is_symlink() {
        return (kind(file_type), false);
    }

    let kind = match fs::metadata(entry.path()) {
        Ok(meta) => kind(meta.file_type()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => FsKind::Missing,
        Err(_) => FsKind::Other,
    };

    (kind, true)
}

#[cfg(unix)]
fn sync_dir(path: &str) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &str) -> io::Result<()> {
    Ok(())
}

fn kind(file_type: fs::FileType) -> FsKind {
    if file_type.is_file() {
        FsKind::File
    } else if file_type.is_dir() {
        FsKind::Dir
    } else {
        FsKind::Other
    }
}

fn fs_meta(meta: &fs::Metadata) -> FsMeta {
    let modified = meta.modified().ok();
    let modified = modified.and_then(|time| time.duration_since(UNIX_EPOCH).ok());

    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(meta);
    #[cfg(not(unix))]
    let inode = 0;

    FsMeta {
        kind: kind(meta.file_type()),
        len: meta.len(),
        modified,
        inode,
    }
}

/// The group's error for `err`, its kind told apart where the group names
/// it, kept whole otherwise.
fn fs_error(err: io::Error) -> FsError {
    match err.kind() {
        io::ErrorKind::NotFound => FsError::NotFound,
        io::ErrorKind::AlreadyExists => FsError::AlreadyExists,
        io::ErrorKind::PermissionDenied => FsError::PermissionDenied,
        _ => FsError::failed(err),
    }
}

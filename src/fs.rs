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
//! [`FsHost::hold`] gives; every request on a path leading to that file,
//! however spelled, then goes through it, until [`FsHost::release`].
//!
//! A held file is known by what it is: its device and inode on Unix, its
//! volume and file index elsewhere, read when it is held. Each request first
//! reads what its path leads to (a stat on Unix, which opens nothing), so a
//! held file renamed by this host or another process is reached by any path
//! that leads to it now.
//!
//! The path a file was held at, as spelled, never reaches another file:
//! once it no longer leads to the held file (another process renamed,
//! removed or replaced it), every request on the file at that path fails
//! instead of opening what is there now, so a lock taken on the held file
//! never covers a write to a file nobody locked. The failure is
//! [`FsError::Failed`] of kind [`io::ErrorKind::StaleNetworkFileHandle`]
//! (`ESTALE`), which a coroutine tells apart. A rename by this host carries
//! the held path along.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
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
/// Every failure goes to the coroutine that asked: a missing path or
/// parent as [`FsError::NotFound`] (a file standing where a directory is
/// expected included), a path taken as [`FsError::AlreadyExists`], a
/// refusal as [`FsError::PermissionDenied`], anything else as
/// [`FsError::Failed`] keeping the [`io::Error`] whole. A request on the
/// path a file was held at, once that path no longer leads to it, fails as
/// [`FsError::Failed`] of kind [`io::ErrorKind::StaleNetworkFileHandle`].
#[derive(Debug, Default)]
pub struct FsHost {
    held: Vec<FsHeld>,
}

/// A file held open: what it is, the path it was held at, and its
/// descriptor.
#[derive(Debug)]
struct FsHeld {
    id: FsId,
    path: String,
    file: File,
}

/// What a file is, whatever path leads to it: its device and inode.
#[cfg(unix)]
#[derive(Debug, Eq, PartialEq)]
struct FsId {
    dev: u64,
    ino: u64,
}

/// What a file is, whatever path leads to it: its volume and file index,
/// read through a handle of its own.
#[cfg(not(unix))]
#[derive(Debug, Eq, PartialEq)]
struct FsId(same_file::Handle);

#[cfg(unix)]
impl FsId {
    /// What `path` leads to, symbolic links followed, read without
    /// opening it.
    fn of_path(path: impl AsRef<Path>) -> io::Result<Self> {
        fs::metadata(path).map(|meta| Self::of_meta(&meta))
    }

    fn of_file(file: &File) -> io::Result<Self> {
        file.metadata().map(|meta| Self::of_meta(&meta))
    }

    fn of_meta(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

#[cfg(not(unix))]
impl FsId {
    /// What `path` leads to, symbolic links followed, read through a
    /// handle opened and closed for it, which takes no lock away there.
    fn of_path(path: impl AsRef<Path>) -> io::Result<Self> {
        same_file::Handle::from_path(path).map(Self)
    }

    fn of_file(file: &File) -> io::Result<Self> {
        same_file::Handle::from_file(file.try_clone()?).map(Self)
    }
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
    /// it open, giving its descriptor; a file held already, under any path,
    /// is given as is.
    ///
    /// Until [`Self::release`], every request on a path leading to this
    /// file, however spelled (`./`, `//`, a symbolic link, its canonical
    /// form), reads, writes, truncates, syncs, copies, removes and renames
    /// through this descriptor, never opening another, so a lock taken on it
    /// stays. Another path that no longer leads to it answers what is there
    /// now, but `path` itself, as spelled here, never reaches another file:
    /// once the file was renamed, removed or replaced behind the host, every
    /// such request on `path` fails as [`FsError::Failed`] of kind
    /// [`io::ErrorKind::StaleNetworkFileHandle`], and so does holding it
    /// again. A [`FsHost::path_rename`] of the held file carries `path`
    /// along to its new name. [`FsHost::path_meta`] always reads the path
    /// itself.
    ///
    /// The host forgets the file, closing its descriptor, once a request
    /// removing it succeeded: [`FsHost::file_remove`] on a path leading to
    /// it, a recursive [`FsHost::dir_remove`] of a directory holding it, a
    /// [`FsHost::path_rename`] of another file over it.
    pub fn hold(&mut self, path: &str) -> Result<&File, FsError> {
        if let Some(i) = self.held_position(path)? {
            return Ok(&self.held[i].file);
        }

        trace!("hold file {path}");
        let file = OpenOptions::new().read(true).write(true).open(path);
        let file = file.map_err(fs_error)?;
        let id = FsId::of_file(&file).map_err(fs_error)?;
        let i = self.held.len();
        let path = path.to_owned();
        self.held.push(FsHeld { id, path, file });
        Ok(&self.held[i].file)
    }

    /// Closes the file held at that very path, else the held file `path`
    /// leads to; returns whether one was.
    pub fn release(&mut self, path: &str) -> bool {
        trace!("release file {path}");

        let id = FsId::of_path(path).ok();
        let same = |held: &FsHeld| id.as_ref() == Some(&held.id);
        let named = |held: &FsHeld| held.path == path;

        let i = self.held.iter().position(|held| named(held) && same(held));
        let i = i.or_else(|| self.held.iter().position(named));
        let i = i.or_else(|| self.held.iter().position(same));

        match i {
            Some(i) => {
                self.held.swap_remove(i);
                true
            }
            None => false,
        }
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

        if let Some(mut file) = self.held(path)? {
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

    /// Removes the file at `path`, or the symbolic link itself; a held file
    /// it was is forgotten once removed.
    pub fn file_remove(&mut self, path: &str) -> Result<(), FsError> {
        trace!("remove file {path}");

        let held = self.held_named(path)?;
        fs::remove_file(path).map_err(fs_error)?;

        if let Some(i) = held {
            self.held.swap_remove(i);
        }

        Ok(())
    }

    /// Copies the file at `from` to `to`, its permissions with it; gives
    /// how many bytes were copied.
    ///
    /// Both paths leading to one file, however spelled, is refused with
    /// [`FsError::Failed`] of kind [`io::ErrorKind::InvalidInput`]: opening
    /// the target would empty the source.
    pub fn file_copy(&self, from: &str, to: &str) -> Result<u64, FsError> {
        trace!("copy file {from} to {to}");

        let held_source = self.held(from)?;
        let held_target = self.held(to)?;
        let source = FsId::of_path(from).map_err(fs_error)?;
        let target = FsId::of_path(to).ok();

        if target.as_ref() == Some(&source) {
            let err = "Cannot copy a file onto itself";
            let err = io::Error::new(io::ErrorKind::InvalidInput, err);
            return Err(FsError::failed(err));
        }

        if held_source.is_none() && held_target.is_none() {
            return fs::copy(from, to).map_err(fs_error);
        }

        let source = match held_source {
            Some(file) => FsFile::Held(file),
            None => FsFile::Own(File::open(from).map_err(fs_error)?),
        };

        let mut source = source.get();
        source.seek(SeekFrom::Start(0)).map_err(fs_error)?;
        let permissions = source.metadata().map_err(fs_error)?.permissions();

        let target = match held_target {
            Some(mut file) => {
                file.set_len(0).map_err(fs_error)?;
                file.seek(SeekFrom::Start(0)).map_err(fs_error)?;
                FsFile::Held(file)
            }
            None => {
                let mut options = OpenOptions::new();
                let file = options.write(true).create(true).truncate(true).open(to);
                FsFile::Own(file.map_err(fs_error)?)
            }
        };

        let mut target = target.get();
        target.set_permissions(permissions).map_err(fs_error)?;
        io::copy(&mut source, &mut target).map_err(fs_error)
    }

    /// Flushes the file at `path` to stable storage.
    ///
    /// Flushing needs write access outside Unix, so there a file it may not
    /// write is answered done.
    pub fn file_sync(&self, path: &str) -> Result<(), FsError> {
        trace!("sync file {path}");

        if let Some(file) = self.held(path)? {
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
    /// where the platform gives it. A name that is not valid UTF-8 is given
    /// with its invalid sequences replaced by U+FFFD: a request naming it
    /// reaches the file whose name that is, if any, never the entry.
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

    /// Removes the directory `params` name; the held files a recursive
    /// removal took with it are forgotten once it succeeded.
    ///
    /// While files are held, a recursive removal first walks the directory
    /// to find them, symbolic links not followed.
    pub fn dir_remove(&mut self, params: &FsDirRemoveParams) -> Result<(), FsError> {
        let FsDirRemoveParams { path, recursive } = params;
        trace!("remove dir {path} (recursive: {recursive})");

        if !*recursive {
            return fs::remove_dir(path).map_err(fs_error);
        }

        let mut inside = vec![false; self.held.len()];
        let link = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());

        if !self.held.is_empty() && !link {
            self.held_inside(Path::new(path), &mut inside);
        }

        fs::remove_dir_all(path).map_err(fs_error)?;

        let mut inside = inside.into_iter();
        self.held.retain(|_| !inside.next().unwrap_or(false));
        Ok(())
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

    /// Renames `from` to `to`; a held file `from` named is held at `to`
    /// from then on, and a held file `to` named, replaced by another, is
    /// forgotten, once the rename succeeded.
    ///
    /// A path renamed onto itself, or onto another path to the same file,
    /// changes nothing. A directory renamed over a file fails with
    /// [`FsError::Failed`] (not [`FsError::NotFound`]).
    pub fn path_rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        trace!("rename {from} to {to}");

        let moved = self.held_named(from)?;
        let replaced = self.held_named(to)?.filter(|i| moved != Some(*i));

        if let Err(err) = fs::rename(from, to) {
            let dir = || fs::metadata(from).is_ok_and(|meta| meta.is_dir());
            let file = || fs::metadata(to).is_ok_and(|meta| !meta.is_dir());

            return match err.kind() {
                io::ErrorKind::NotADirectory if dir() && file() => Err(FsError::failed(err)),
                _ => Err(fs_error(err)),
            };
        }

        if let Some(i) = moved {
            self.held[i].path = to.to_owned();
        }

        if let Some(i) = replaced {
            self.held.swap_remove(i);
        }

        Ok(())
    }

    /// Reads the metadata of `path`, symbolic links followed.
    ///
    /// Always the path itself, held file or not: it tells what is there
    /// now.
    pub fn path_meta(&self, path: &str) -> Result<FsMeta, FsError> {
        trace!("stat {path}");
        let meta = fs::metadata(path).map_err(fs_error)?;
        Ok(fs_meta(&meta))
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

    /// The file at `path`: the held one it leads to, or one opened with
    /// `options`.
    fn open(&self, path: &str, options: &OpenOptions) -> Result<FsFile<'_>, FsError> {
        match self.held(path)? {
            Some(file) => Ok(FsFile::Held(file)),
            None => options.open(path).map(FsFile::Own).map_err(fs_error),
        }
    }

    /// The held file a request on `path` goes through, as
    /// [`Self::held_position`] finds it.
    fn held(&self, path: &str) -> Result<Option<&File>, FsError> {
        let i = self.held_position(path)?;
        Ok(i.map(|i| &self.held[i].file))
    }

    /// Where the held file a request on `path` goes through is: the one
    /// held at that very path, else the one `path` leads to, symbolic links
    /// followed.
    ///
    /// A path a file was held at that no longer leads to it fails, so that
    /// a request on it never reaches a file nobody holds.
    fn held_position(&self, path: &str) -> Result<Option<usize>, FsError> {
        if self.held.is_empty() {
            return Ok(None);
        }

        let id = FsId::of_path(path).ok();
        let same = |held: &FsHeld| id.as_ref() == Some(&held.id);
        let named = |held: &FsHeld| held.path == path;

        if !self.held.iter().any(named) {
            return Ok(self.held.iter().position(same));
        }

        match self.held.iter().position(|held| named(held) && same(held)) {
            Some(i) => Ok(Some(i)),
            None => Err(fs_held_stale(path)),
        }
    }

    /// Where the held file `path` names is, as [`Self::held_position`]
    /// finds it, its last component not followed: a symbolic link names no
    /// held file, since removing or replacing it leaves its target.
    fn held_named(&self, path: &str) -> Result<Option<usize>, FsError> {
        let Some(i) = self.held_position(path)? else {
            return Ok(None);
        };

        let link = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
        Ok((!link).then_some(i))
    }

    /// Marks in `inside` the held files found under `dir`, symbolic links
    /// not followed, as a recursive removal does not follow them.
    fn held_inside(&self, dir: &Path, inside: &mut [bool]) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };

        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };

            if file_type.is_dir() {
                self.held_inside(&entry.path(), inside);
            } else if file_type.is_file()
                && let Ok(id) = FsId::of_path(entry.path())
            {
                for (held, inside) in self.held.iter().zip(inside.iter_mut()) {
                    *inside |= held.id == id;
                }
            }
        }
    }
}

/// The kind of a directory entry, symbolic links followed, and whether it
/// is one.
///
/// A link leading nowhere is `Missing` and a link; a link renamed or
/// removed between the listing and the reading of its kind is `Missing`
/// and no link, as any entry gone by then, so a reader tells a dangling
/// link from an entry to look for again.
fn entry_kind(entry: &fs::DirEntry) -> (FsKind, bool) {
    let file_type = match entry.file_type() {
        Ok(file_type) => file_type,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return (FsKind::Missing, false),
        Err(_) => return (FsKind::Other, false),
    };

    if !file_type.is_symlink() {
        return (kind(file_type), false);
    }

    let path = entry.path();

    match fs::metadata(&path) {
        Ok(meta) => (kind(meta.file_type()), true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            (FsKind::Missing, fs::symlink_metadata(&path).is_ok())
        }
        Err(_) => (FsKind::Other, true),
    }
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
/// it, kept whole otherwise. A file standing where a directory is expected
/// (`ENOTDIR`) is a missing path: nothing at the path is the directory
/// asked.
fn fs_error(err: io::Error) -> FsError {
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => FsError::NotFound,
        io::ErrorKind::AlreadyExists => FsError::AlreadyExists,
        io::ErrorKind::PermissionDenied => FsError::PermissionDenied,
        _ => FsError::failed(err),
    }
}

/// The failure of a request on the path `path` a file was held at, which no
/// longer leads to it: `ESTALE`, a handle whose file is no longer there.
fn fs_held_stale(path: &str) -> FsError {
    let err = format!("{path} no longer leads to the file held open at it");
    FsError::failed(io::Error::new(io::ErrorKind::StaleNetworkFileHandle, err))
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use io_free::fs::FsKind;
    use tempfile::tempdir;

    use super::entry_kind;

    /// A link to nothing is a missing link, while a link renamed between
    /// the listing and the reading of its kind is a missing entry, not a
    /// link: io-maildir lists again on the latter, and skips the former.
    #[test]
    fn a_link_renamed_after_the_listing_is_no_link() {
        let dir = tempdir().unwrap();
        let dangling = dir.path().join("dangling");
        let renamed = dir.path().join("renamed");
        symlink(dir.path().join("gone"), &dangling).unwrap();
        symlink(dir.path(), &renamed).unwrap();

        let mut entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(Result::unwrap)
            .collect();
        entries.sort_by_key(fs::DirEntry::file_name);

        fs::rename(&renamed, dir.path().join("elsewhere")).unwrap();

        let listed = entries[1].file_type().unwrap();
        assert!(listed.is_symlink(), "the listing keeps the entry's type");

        assert_eq!(entry_kind(&entries[0]), (FsKind::Missing, true));
        assert_eq!(entry_kind(&entries[1]), (FsKind::Missing, false));
    }
}

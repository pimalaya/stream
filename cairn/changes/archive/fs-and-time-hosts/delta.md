---
cairn: delta
change: fs-and-time-hosts
---

The two filesystem requirements go to a new cairn/spec/fs.md (capability `fs`), the time one to a new cairn/spec/time.md (capability `time`).

## ADDED Requirements

### Requirement: One answer per filesystem request

Under the `fs` feature, `FsHost` SHALL answer every request of io-free's filesystem group with std::fs, one public method per request and `answer` for the whole group. Each request SHALL open what it needs and close it before answering. A missing path or parent SHALL be answered `FsError::NotFound`, a file standing where a directory is expected (`ENOTDIR`) included, a path taken `AlreadyExists`, a refusal `PermissionDenied`, and any other failure `Failed` with the `io::Error` whole as its source. A write from a file's end that fails SHALL restore the file's length. A file copied onto itself, the two paths leading to one file however spelled, SHALL be refused with `Failed` of kind `InvalidInput`, the file left whole; a copy SHALL give the target the source's permissions. A directory entry's kind SHALL follow a symbolic link, a link to nothing being `Missing` with `link` set; an entry renamed or removed between the listing and the reading of its kind SHALL be `Missing` with `link` unset, a symbolic link included (the link followed and the link itself both missing), so a reader tells a dangling link it skips from an entry gone it looks for again; a name that is not valid UTF-8 SHALL be given lossily, a request naming it reaching the file whose name that lossy one is, if any. Outside Unix, a file the host may not write and a directory SHALL be answered synced.

#### Scenario: A file created new over one there
- GIVEN a file holding `first`
- WHEN a coroutine writes the path with `CreateNew`
- THEN it gets `AlreadyExists`, and the file still holds `first`

#### Scenario: A directory not empty
- GIVEN a directory holding a file
- WHEN a coroutine removes it without `recursive`
- THEN it gets `Failed`, whose source is the `io::Error` of kind `DirectoryNotEmpty`, and the directory stays

#### Scenario: A file as a parent
- GIVEN a file `f`
- WHEN a coroutine reads the metadata of `f/cur`
- THEN it gets `NotFound`

#### Scenario: A link renamed during a listing
- GIVEN a directory holding a symbolic link to nothing and a symbolic link to a directory
- WHEN another process renames the second link after the host listed the directory and before it read the link's kind
- THEN the first entry is `Missing` with `link` set, and the second `Missing` with `link` unset

#### Scenario: A file copied onto itself
- GIVEN a file holding `hello`
- WHEN a coroutine copies it to another spelling of its own path
- THEN it gets `Failed` of kind `InvalidInput`, and the file still holds `hello`

### Requirement: A held file answers every request on a path leading to it

`FsHost::hold` SHALL open an existing file for reading and writing and keep it open, giving its descriptor, until `FsHost::release`. The host SHALL know a held file by its identity (device and inode on Unix, volume and file index elsewhere), read when held. Every request on the file (read, write, range, truncation, sync, copy, file removal, rename) on a path that leads to a held file when asked, however spelled, SHALL go through its descriptor and never open another, so a lock taken on it, a classic POSIX fcntl lock included, stays. The path a file was held at, as spelled, SHALL never reach another file: once it no longer leads to the held file (renamed, removed or replaced behind the host), every such request on that path, a `Create` write and a new `hold` included, SHALL fail with `FsError::Failed` whose source is an `io::Error` of kind `StaleNetworkFileHandle` (`ESTALE`), writing nothing, so a lock taken on the held file never covers a write to a file nobody locked; any other path that no longer leads to a held file SHALL be answered as any path. A rename by the host of a path naming a held file SHALL carry the held path along to the new name. `FsPathMeta` SHALL always read the path itself. The host SHALL forget a held file, closing it, only once a request of its own removing it succeeded: a file removal of a path naming it, a recursive removal of a directory holding it, a rename of another file over it. A rename of a path onto itself, or onto another path to the same file, SHALL change nothing. `release` SHALL close the file held at that very path, else the held file its path leads to.

#### Scenario: A held file renamed behind the host
- GIVEN a held file renamed by another process
- WHEN a coroutine reads the old path, then reads, writes a range and stats the new one
- THEN the old path fails as stale, and each request on the new path goes to the held file through its descriptor

#### Scenario: A held file replaced behind the host
- GIVEN a held file another process replaced, writing a new file and renaming it over the path the file was held at
- WHEN a coroutine reads, writes, truncates, syncs, copies, removes, renames or holds that path
- THEN each request fails as stale and the new file stays whole, while another path still leading to the held file reaches it through its descriptor

#### Scenario: A held file reached by another spelling
- GIVEN a held file whose permissions no longer let it be opened
- WHEN a coroutine reads it through `./`, `//`, a symbolically linked parent or its canonical path
- THEN each read goes through the held descriptor and succeeds

#### Scenario: A removal failing
- GIVEN a held file in a directory the host may not write
- WHEN a coroutine removes the file, or the directory recursively
- THEN it gets the failure, and the file stays held

### Requirement: A clock and sleeps for coroutines

Under the `time` feature, `TimeHost` SHALL answer `TimeNow` with the time since its creation on a monotonic clock, and `TimeSleep` by sleeping the asked duration, any duration taken. Built with `interruptible(flag, poll)`, a sleep SHALL look at the flag before it starts and every `poll`, 1 ms at least, SHALL answer `TimeInterrupted` once it is raised, and SHALL sleep to a deadline on the monotonic clock, so the steps' oversleep does not add up, counting its steps down only when the deadline is past what the clock holds.

#### Scenario: A watch winding down
- GIVEN a coroutine sleeping `Duration::MAX` on an interruptible host
- WHEN another thread raises the flag
- THEN the sleep answers `TimeInterrupted` within a poll, without panicking

#### Scenario: A long sleep in short steps
- GIVEN an interruptible host polling every 1 ms
- WHEN a coroutine sleeps 2 s
- THEN the sleep lasts 2 s and a few milliseconds at most, not 2 s plus the oversleep of 2000 steps

## MODIFIED Requirements

## REMOVED Requirements

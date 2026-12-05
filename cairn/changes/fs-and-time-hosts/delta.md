---
cairn: delta
change: fs-and-time-hosts
---

The two filesystem requirements go to a new cairn/spec/fs.md (capability `fs`), the time one to a new cairn/spec/time.md (capability `time`).

## ADDED Requirements

### Requirement: One answer per filesystem request

Under the `fs` feature, `FsHost` SHALL answer every request of io-free's filesystem group with std::fs, one public method per request and `answer` for the whole group. Each request SHALL open what it needs and close it before answering. A missing path SHALL be answered `FsError::NotFound`, a path taken `AlreadyExists`, a refusal `PermissionDenied`, and any other failure `Failed` with the `io::Error` whole as its source. A write from a file's end that fails SHALL restore the file's length. A directory entry's kind SHALL follow a symbolic link, a link to nothing being `Missing` with `link` set. Outside Unix, a file the host may not write and a directory SHALL be answered synced.

#### Scenario: A file created new over one there
- GIVEN a file holding `first`
- WHEN a coroutine writes the path with `CreateNew`
- THEN it gets `AlreadyExists`, and the file still holds `first`

#### Scenario: A directory not empty
- GIVEN a directory holding a file
- WHEN a coroutine removes it without `recursive`
- THEN it gets `Failed`, whose source is the `io::Error` of kind `DirectoryNotEmpty`, and the directory stays

### Requirement: A held file answers every request on its path

`FsHost::hold` SHALL open an existing file for reading and writing and keep it open, giving its descriptor, until `FsHost::release`. Every request naming that path SHALL go through that descriptor and never open another, so a lock taken on it, a classic POSIX fcntl lock included, stays. Removing the path SHALL close it, renaming it SHALL keep it under the new path, and renaming another path over it SHALL close it.

#### Scenario: A held file renamed behind the host
- GIVEN a held file renamed by another process
- WHEN a coroutine reads, writes a range and stats the held path
- THEN each request goes to the held file, now under its new name

### Requirement: A clock and sleeps for coroutines

Under the `time` feature, `TimeHost` SHALL answer `TimeNow` with the time since its creation on a monotonic clock, and `TimeSleep` by sleeping the asked duration, any duration taken. Built with `interruptible(flag, poll)`, a sleep SHALL look at the flag before it starts and every `poll`, 1 ms at least, and SHALL answer `TimeInterrupted` once it is raised.

#### Scenario: A watch winding down
- GIVEN a coroutine sleeping `Duration::MAX` on an interruptible host
- WHEN another thread raises the flag
- THEN the sleep answers `TimeInterrupted` within a poll, without panicking

## MODIFIED Requirements

## REMOVED Requirements

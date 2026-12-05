---
cairn: change
id: fs-and-time-hosts
status: active
created: 2026-12-05
---

# Filesystem and time hosts

## Why

Wave 0 of io-free's cairn/changes/family-migration (P4): io-free gains a filesystem group (its change `fs-group`), which io-maildir, io-vdir and io-mbox move onto in wave 3, each dropping its own std driver; an application answering that group needs one blocking implementation shared by all of them. io-imap's std client answers io-free's `TimeNow` and `TimeSleep` itself (`start.elapsed()`, and a sleep polling a shutdown flag in its mailbox watch), and every other std client needing a clock would copy it.

## What

- `fs` feature, `fs::FsHost`: one public method per request of io-free's filesystem group over std::fs, and `answer` for the whole group, as `NetHost::answer` does for the network group. Each request opens what it needs and closes it before answering. `io::ErrorKind::NotFound`, `AlreadyExists` and `PermissionDenied` become the group's own variants, every other error goes whole into `FsError::Failed`. A failed append restores the file's length (io-mbox's driver does so today); `FsFileSync` and `FsDirSync` follow io-maildir's driver outside Unix (a read-only file and a directory answered done); a directory entry's kind follows a symbolic link and reports a dangling one as `Missing`, with `link` set.
- `FsHost::hold` and `FsHost::release`: a file kept open, through which every request naming its path goes. A classic POSIX fcntl lock (every Unix but Linux and Android) is released when the process closes any descriptor of the file, so io-mbox's lock answer, which stays io-mbox's own request, holds the file here and locks the descriptor `hold` gives. Removing the path closes it, renaming it re-keys it, renaming another path over it closes it.
- `time` feature, `time::TimeHost`: `now`, a monotonic duration since the host's creation, and `sleep`, which runs to its end, or, built with `interruptible(flag, poll)`, looks at a shared `AtomicBool` before it starts and every `poll` (1 ms at least) and answers `TimeInterrupted` once it is raised. Any duration is taken, `Duration::MAX` included. `answer_now` and `answer_sleep` answer the two requests, which io-free declares as standalone requests, not a group.
- `tempfile` as a dev-dependency, for the filesystem tests.

Neither feature pulls `std` (the stream, proxy and TLS dependencies): both need io-free alone.

## Can `TimeHost` replace io-imap's time code

Yes for both requests. io-imap's `ImapClientStd::watch_mailbox` answers `Now` with `start.elapsed()` (`TimeHost::now`, the start being the host's creation, taken where the worker starts today) and `Sleep` with `watch_sleep(duration, poll, &shutdown)`, which `TimeHost::interruptible(shutdown, poll).sleep(duration)` reproduces: the same flag, the same steps of `poll` at least 1 ms, any duration taken. Two differences, both stricter: a raised flag interrupts a zero-length sleep, and a flag raised during the last step answers `TimeInterrupted` instead of `Ok`. `watch_read`, the read polling the same flag, is a network concern and stays (or moves to `NetHost` with the read deadline P4 also lists).

## Consumers

None move: both features are new. io-maildir, io-vdir and io-mbox answer the filesystem group with `FsHost` once ported (wave 3); io-imap may answer time with `TimeHost`.

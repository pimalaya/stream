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

- `fs` feature, `fs::FsHost`: one public method per request of io-free's filesystem group over std::fs, and `answer` for the whole group, as `NetHost::answer` does for the network group. Each request opens what it needs and closes it before answering. `io::ErrorKind::NotFound` and `NotADirectory` (a file where a directory is expected: io-free's "missing path or parent", which io-maildir relies on) become `NotFound`, `AlreadyExists` and `PermissionDenied` the group's own variants, every other error goes whole into `FsError::Failed`. A failed append restores the file's length (io-mbox's driver does so today); a file copied onto itself is refused (std's copy would empty it); `FsFileSync` and `FsDirSync` follow io-maildir's driver outside Unix (a read-only file and a directory answered done); a directory entry's kind follows a symbolic link and reports a dangling one as `Missing`, with `link` set.
- `FsHost::hold` and `FsHost::release`: a file kept open, through which every data request on a path leading to it goes. A classic POSIX fcntl lock (every Unix but Linux and Android) is released when the process closes any descriptor of the file, so io-mbox's lock answer, which stays io-mbox's own request, holds the file here and locks the descriptor `hold` gives. A held file is known by its identity (device and inode on Unix, volume and file index elsewhere, through `same-file`, a dependency of the `fs` feature outside Unix only), read when it is held, never by a path: each request reads what its path leads to first (a stat on Unix, which opens nothing; a handle opened and closed elsewhere, where closing drops no other handle's lock), so any spelling of the path reaches the descriptor. The path the file was held at never reaches another file: once it no longer leads to the held file (renamed, removed or replaced behind the host), every request on the file there fails as `FsError::Failed` of kind `io::ErrorKind::StaleNetworkFileHandle` (`ESTALE`) instead of opening what is there now, so a lock on the held file never covers a write to a file nobody locked (io-mbox tells that error apart and reports the mbox replaced); a rename by the host carries the held path along, and any other path the file left answers what is there now. `FsPathMeta` always reads the path. The host forgets a held file only once its own removal of it succeeded (the file removed, a directory holding it removed recursively, another file renamed over it).
- `time` feature, `time::TimeHost`: `now`, a monotonic duration since the host's creation, and `sleep`, which runs to its end, or, built with `interruptible(flag, poll)`, looks at a shared `AtomicBool` before it starts and every `poll` (1 ms at least) and answers `TimeInterrupted` once it is raised, sleeping to a deadline so the oversleep of its steps never adds up (counted down only past what the clock holds). Any duration is taken, `Duration::MAX` included. `answer_now` and `answer_sleep` answer the two requests, which io-free declares as standalone requests, not a group.
- `tempfile` as a dev-dependency, for the filesystem tests.

Neither feature pulls `std` (the stream, proxy and TLS dependencies): both need io-free alone, plus `same-file` for `fs` outside Unix.

## Can `TimeHost` replace io-imap's time code

Yes for both requests. io-imap's `ImapClientStd::watch_mailbox` answers `Now` with `start.elapsed()` (`TimeHost::now`, the start being the host's creation, taken where the worker starts today) and `Sleep` with `watch_sleep(duration, poll, &shutdown)`, which `TimeHost::interruptible(shutdown, poll).sleep(duration)` reproduces: the same flag, the same steps of `poll` at least 1 ms, any duration taken. Two differences, both stricter: a raised flag interrupts a zero-length sleep, and a flag raised during the last step answers `TimeInterrupted` instead of `Ok`. `watch_read`, the read polling the same flag, is a network concern and stays (or moves to `NetHost` with the read deadline P4 also lists).

## Consumers

None move: both features are new. io-maildir, io-vdir and io-mbox answer the filesystem group with `FsHost` once ported (wave 3); io-imap may answer time with `TimeHost`.

## Fresh review of wave 0 (2026-12-06)

A fresh reviewer proved, with failing tests, that the first `hold` (a map keyed by the path string) let a held descriptor decouple from its path and close by accident: a failed removal or a rename onto itself closed it, a held file removed or moved behind the host still answered the old path's metadata and took a `Create` write into the unlinked file, a parent renamed or removed by another spelling left it held under a dead path, and another spelling of the path (`./`, `//`) opened and closed a second descriptor, which drops a classic POSIX lock. Also: `ENOTDIR` answered `Failed` where io-free says `NotFound`, a file copied onto itself was emptied, a copy onto a held file kept the target's permissions, and an interruptible sleep of 500 ms in 1 ms steps lasted 527 ms. The controller decided the redesign above; each proof is a test of tests/fs.rs or tests/time.rs, seen failing on the first code.

## Fresh review of io-mbox's port (2026-12-06)

The review of io-mbox's port proved that a held path whose file another program replaced (a Thunderbird compaction renaming a new file over the mbox, a tool taking flock only) sent every later request of a locked rewrite to the new file through a per-request open: the rewrite read the new file at the old offsets, copied back into it and truncated it to the old layout, unlocked, and returned `Ok`; an append wrote at the old size into it. The path a file was held at now fails every request on the file once it no longer leads there, as `ESTALE`; io-mbox, the only consumer of `hold`, reports the mbox replaced. Proofs, each seen failing first on the code before: `a_held_path_replaced_behind_the_host_reaches_no_other_file` and `a_held_file_removed_outside_leaves_its_path_stale` (renamed from `a_held_file_removed_outside_frees_its_path`, whose behaviour it reverses), with the old path now stale in `a_held_file_answers_every_request_on_its_path` and `a_held_file_follows_its_parent_renamed`.

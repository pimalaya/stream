---
cairn: log
change: fs-and-time-hosts
landed: 2026-12-06
---

# Filesystem and time hosts

Wave 0 of io-free's family migration. A new `fs` feature adds `FsHost`, answering every request of io-free's filesystem group with std::fs (one method per request, `answer` for the group), with `hold` and `release` keeping a file open so that a lock on its descriptor, a classic POSIX fcntl lock included, survives every request on a path leading to it. A held file is known by its identity, never by a path; the path it was held at fails as `ESTALE` once it no longer leads there, so a locked write never lands in a file nobody locked. A new `time` feature adds `TimeHost`, a monotonic clock from the host's creation and sleeps of any length, interruptible through a shared flag and run to a deadline so their steps' oversleep never adds up. Neither feature pulls `std`.

Capabilities moved: fs (new, cairn/spec/fs.md, "One answer per filesystem request" and "A held file answers every request on a path leading to it"); time (new, cairn/spec/time.md, "A clock and sleeps for coroutines").

At the fold, fs.md says a directory renamed over a file answers `Failed`, not `NotFound`: `FsHost::path_rename` answers that `ENOTDIR` so (src/fs.rs), an exception the delta's `ENOTDIR` rule did not name. No test covers it; its tasks record one owed.

Verified by its tasks: tests/fs.rs on temporary directories (write modes, private files, ranges, truncation, listings with links, removals, rename, copy, metadata, canonical paths, a refusal, an error kept whole, held files, a whole coroutine answered) and tests/time.rs (the clock, plain and interrupted sleeps, `Duration::MAX`, a zero poll, a coroutine answered). The fresh review of wave 0 and the one of io-mbox's port each proved defects with failing tests, every proof named in its tasks and seen failing first: held files keyed by identity, `ENOTDIR` as `NotFound`, a copy onto itself refused, a sleep to a deadline, a held path replaced behind the host reaching no other file, and a link renamed after a listing being no dangling link (`fs::tests::a_link_renamed_after_the_listing_is_no_link`). Checked at the fold: Cargo.lock takes io-free from its `coroutine-v2` branch at d0ef73b, and the `fs` feature builds against it.

Open, left unticked in its tasks:

- io-free (controller): its spec says nothing of an entry gone between the listing and the reading of its kind, and its `FsKind::Missing` doc does not tell `link` apart.
- A test of the length restored after a failed append (needs a write failing midway).
- A test of a directory renamed over a file answering `Failed`.
- The identity backend outside Unix (`same-file`) runs in no CI.

Left for wave 3 and the owner, in its tasks: who removes io-mbox's dotlocks after an interruption; per-request opens against io-mbox's one descriptor per run; `path_canonicalize` giving a Windows verbatim path with backslashes; `rustls_read` answering `TimedOut` on a zero-timeout read while processed packets hold plaintext when its send buffer is full; the end of a TLS stream without close_notify reading `Failed(UnexpectedEof)` on Rustls and `Ok(0)` on Native TLS.

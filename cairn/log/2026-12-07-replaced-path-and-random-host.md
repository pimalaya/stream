---
cairn: log
change: replaced-path-and-random-host
landed: 2026-12-07
---

# A replaced path said by its variant, and a host for random bytes

The crate follows io-free at 840cad1 (2026-12-06), which added `FsError::Replaced` and the `RandomBytes` request and marked `FsError` and `NetError` `#[non_exhaustive]`.

`FsHost` now answers `FsError::Replaced` to every request on the path a file was held at once that path no longer leads to it, a new `hold` included, where it answered `FsError::Failed` wrapping an `io::Error` of kind `StaleNetworkFileHandle`. A coroutine tells it without a downcast, so without std. The variant carries nothing: the message naming the path is gone, the coroutine knowing which path it asked. `fs_held_stale` had one caller and was folded into it. tests/fs.rs expects the variant, seen failing on the code before: 4 of 23 (`a_held_file_answers_every_request_on_its_path`, `a_held_file_follows_its_parent_renamed`, `a_held_file_removed_outside_leaves_its_path_stale`, `a_held_path_replaced_behind_the_host_reaches_no_other_file`).

A new `random` feature adds `random::RandomHost`, a unit struct: `bytes(len)` draws exactly `len` bytes from the operating system's secure source through `getrandom::fill`, a failure answered as `RandomError::Failed` with the `getrandom::Error` as its source, and `answer_bytes` answers a `RandomBytes` with it, named after `TimeHost::answer_now`. The crate gains `getrandom` 0.4 as an optional dependency behind the feature, with no default features, as io-oauth and io-vdir take it; Cargo.lock already held 0.4.3 through tempfile and jobserver, so it gains one line under pimalaya-stream. The feature pulls neither `std` nor a TLS provider. tests/random.rs: the count asked is the count given (1 to 65537 bytes, past the 256 bytes some system calls give at once), two draws of 32 bytes differ, zero bytes is answered empty, and a coroutine is answered through `answer_bytes` over io-free's `ReadBufferNone`.

No match of this crate names the variants of `FsError` or `NetError` without a wildcard, so the `#[non_exhaustive]` marking moved no code.

Consumers to follow, none edited here: io-mbox's `replaced` (src/coroutine.rs) matches `FsError::Replaced` and must move with this crate, its downcast seeing no replaced mbox against this `FsHost`; io-imap, io-smtp and the applications running them answer a `Random(RandomBytes)` entry with `RandomHost::answer_bytes`.

Open, left unticked in its tasks:

- A test of a failing source: the operating system's source cannot be made to fail from a test.
- Owner: tests/retry.rs has no `#![cfg(feature = "std")]`, so `cargo test --no-default-features --features random` stops at it, as with `time` or `fs` alone; the `random` feature alone was gated with `--lib --test random`.

Capabilities moved: fs ("A held file answers every request on a path leading to it", modified); random (new, cairn/spec/random.md, "Random bytes for coroutines").

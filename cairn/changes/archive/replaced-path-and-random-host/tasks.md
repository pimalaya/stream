---
cairn: tasks
change: replaced-path-and-random-host
---

- [x] Cargo.lock: io-free on 840cad1, its source line alone
- [x] tests/fs.rs expects `FsError::Replaced` where it expected the `StaleNetworkFileHandle` kind: seen failing on the code before, 4 of 23 (`a_held_file_answers_every_request_on_its_path`, `a_held_file_follows_its_parent_renamed`, `a_held_file_removed_outside_leaves_its_path_stale`, `a_held_path_replaced_behind_the_host_reaches_no_other_file`)
- [x] `FsHost` answers `FsError::Replaced`; `fs_held_stale` folded into its one caller; module, type and `hold` docs
- [x] `random` feature, `random::RandomHost` (`bytes`, `answer_bytes`), optional `getrandom` 0.4
- [x] tests/random.rs: the count asked is the count given, two draws differ, zero bytes is answered empty, a coroutine answered through `answer_bytes`
- [ ] A test of a failing source answered as `RandomError::Failed`: the operating system's source cannot be made to fail from a test
- [x] src/lib.rs header, CHANGELOG
- [x] Gate: fmt, clippy with warnings denied and tests under all features, the default set, rustls-ring, rustls-aws, native-tls (vendored) and no TLS; `random` alone with `--lib --test random`
- [ ] Owner: tests/retry.rs has no `#![cfg(feature = "std")]`, so `cargo test --no-default-features --features random` stops at it (`unresolved imports pimalaya_stream::retry, pimalaya_stream::stream`), as with `time` or `fs` alone; the file is not touched by this change
- [x] Fold, log, archive

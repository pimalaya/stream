---
cairn: tasks
change: fs-and-time-hosts
---

- [x] `fs` feature, `FsHost` answering the fifteen requests of io-free's filesystem group, `answer`, `hold` and `release`
- [x] tests/fs.rs on temporary directories: write modes, private files, ranges, truncation, directory listing with links, removal empty and recursive, rename, copy, remove, metadata, canonical paths, permission refused, an error kept whole, held files, a whole coroutine answered by `answer`
- [x] `time` feature, `TimeHost` (`now`, `sleep`, `interruptible`, `answer_now`, `answer_sleep`)
- [x] tests/time.rs: the clock, plain and interrupted sleeps (`Duration::MAX` included), a zero poll, a coroutine answered
- [x] CHANGELOG
- [x] Fresh review (2026-12-06): held files keyed by identity, any spelling reaching the descriptor, `FsPathMeta` reading the path, forgotten only after a removal succeeded, a rename onto itself changing nothing; `ENOTDIR` as `NotFound`; a copy onto itself refused, a copy onto a held file taking the source's permissions; an interruptible sleep to a deadline. Proofs, each seen failing first: `a_held_file_answers_every_spelling_of_its_path`, `a_failed_removal_keeps_the_file_held`, `a_failed_recursive_removal_keeps_the_file_held`, `a_rename_onto_itself_keeps_the_file_held`, `a_held_file_removed_outside_frees_its_path`, `a_held_file_follows_its_parent_renamed`, `a_held_file_goes_with_its_parent_removed_by_another_spelling`, `a_file_as_parent_is_not_found`, `a_file_copied_onto_itself_is_refused`, `a_copy_onto_a_held_file_takes_the_source_permissions`, `an_interruptible_sleep_keeps_to_its_deadline`; `a_lossy_name_may_name_another_file` pins what io-free's corrected docs now say
- [x] Old held-file tests moved to the identity semantics: `a_held_file_answers_every_request_on_its_path` (renamed outside: the old path is missing, the new one reaches the descriptor), `a_held_file_follows_its_rename_and_goes_with_its_removal` (a rename over a held file forgets it), `a_failure_keeps_the_io_error_whole` (a directory read as a file, `IsADirectory`, since `ENOTDIR` is now `NotFound`)
- [ ] A test of the length restored after a failed append (needs a write failing midway, such as a full filesystem or a file size limit; covered today by reading only)
- [ ] The identity backend outside Unix (`same-file`) runs in no CI: checked on Linux only, by swapping it in for the Unix one (every test but the Unix-only permission proof passes)
- [ ] Move the io-free pin once its `fs-group` change is pushed (controller)
- [ ] Fold into cairn/spec/fs.md and cairn/spec/time.md, log, archive (controller)

## Left for wave 3 and the owner

- io-mbox's cleanup after an interruption: its driver removes its dotlocks on any failure today; once in a coroutine, a request answered `Interrupted` ends it at once, so who removes a dotlock left behind (the application's host, the next run, a guard request)? Trigger: io-mbox's port in wave 3.
- Per-request opens instead of io-mbox's one descriptor per run: an mbox replaced mid-scan is read from the new file by the next ranged read, each request pays its open and close, and `FsFileSync` syncs a fresh read-only descriptor rather than the one that wrote (fine on Unix, where fsync flushes the file, not the descriptor). Trigger: io-mbox's port, or a slow scan measured.
- `path_canonicalize` gives a Windows verbatim path (`\\?\C:\...`) with backslashes, against io-free's `/`-separated path contract. Trigger: the first Windows consumer of `FsPathCanonicalize` (io-vdir and io-maildir compare canonical paths).
- `rustls_read` answers `TimedOut` on a zero-timeout read when writing the session's pending records after `process_new_packets` meets a full send buffer (`WouldBlock`), though the packets just processed hold plaintext, which waits for the next read. Trigger: io-http's probe on a Rustls stream with unsent bytes, or a rework of `NetHost::read`.
- The end of a TLS stream reads `Failed(UnexpectedEof)` on Rustls and `Ok(0)` on Native TLS when the peer closes without close_notify. Trigger: a coroutine telling a clean close from a truncation (io-http's body read to the end of the stream).

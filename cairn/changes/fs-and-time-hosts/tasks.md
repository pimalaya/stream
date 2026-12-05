---
cairn: tasks
change: fs-and-time-hosts
---

- [x] `fs` feature, `FsHost` answering the fifteen requests of io-free's filesystem group, `answer`, `hold` and `release`
- [x] tests/fs.rs on temporary directories: write modes, private files, ranges, truncation, directory listing with links, removal empty and recursive, rename, copy, remove, metadata, canonical paths, permission refused, an error kept whole, held files, a whole coroutine answered by `answer`
- [x] `time` feature, `TimeHost` (`now`, `sleep`, `interruptible`, `answer_now`, `answer_sleep`)
- [x] tests/time.rs: the clock, plain and interrupted sleeps (`Duration::MAX` included), a zero poll, a coroutine answered
- [x] CHANGELOG
- [ ] A test of the length restored after a failed append (needs a write failing midway, such as a full filesystem; covered today by reading only)
- [ ] Move the io-free pin once its `fs-group` change is pushed (controller)
- [ ] Fold into cairn/spec/fs.md and cairn/spec/time.md, log, archive (controller)

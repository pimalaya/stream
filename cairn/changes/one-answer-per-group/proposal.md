---
cairn: change
id: one-answer-per-group
status: active
created: 2026-12-05
---

# One answer per group

## Why

Every application embedding io-free's network group in its vocabulary writes the same match binding each request to its `NetHost` method, closing a stream's read buffer with it: four copies today (Himalaya's io-pim host, io-smtp's io-pim tests and example, and the trial before them). Running a program for a coroutine (a secret command, sendmail) is the same story, with a rule on what the program reads when it is given nothing.

## What

- `NetHost::answer`: answers one request of the network group with the method matching it, forgetting a stream's read buffer when it closes.
- Feature `process`, module `process`: `ProcessHost`, answering `ProcessExec` with `std::process`. A program given no input reads the terminal when `terminal` is set and there is one, else nothing; given input, it reads it from a pipe.

---
cairn: log
change: one-answer-per-group
landed: 2026-12-06
---

# One answer per group

`NetHost::answer` answers one request of io-free's network group with the method matching it and forgets a stream's read buffer when it closes, so an application embedding the group answers it in one arm instead of copying the match. A new `process` feature adds `ProcessHost`, answering `ProcessExec` with `std::process`: a program runs to its end and reports its exit code, standard output and standard error; given input it reads a pipe, given none it reads the terminal when `terminal` is set and there is one, else nothing; a program failing to start is reported with no exit code and the reason on its standard error.

Capabilities moved: net ("One answer per network request", appended); process (new, cairn/spec/process.md, "A program run for a coroutine"). The process requirement names the empty command among the programs failing to start, as `ProcessHost::exec` answers it (`Empty command`) and `a_program_failing_to_start_says_why` asserts.

Verified by its tasks: `NetHost::answer` tested over a loopback stream; `ProcessHost` tested with input, without, and with a program failing to start; Himalaya and io-smtp's io-pim tests run on both.

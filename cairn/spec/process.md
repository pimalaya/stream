---
cairn: spec
capability: process
status: current
---

# Process

The blocking std answer to io-free's program runs, under the `process` feature. A coroutine needing a program run (a secret command, a sendmail) asks `ProcessExec`, and the application answers it with `ProcessHost`.

### Requirement: A program run for a coroutine

`ProcessHost::exec` SHALL run a program to its end and report its exit code, standard output and standard error. A program given input SHALL read it from a pipe; one given none SHALL read the terminal when `terminal` is set and there is one, else nothing. A program failing to start, an empty command included, SHALL be reported with no exit code and the reason on its standard error.

#### Scenario: A program that does not exist
- GIVEN a command naming no program on the path
- WHEN it is run
- THEN the output has no exit code and says why on its standard error

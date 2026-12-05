---
cairn: delta
change: one-answer-per-group
---

## ADDED Requirements

### Requirement: One answer per network request

`NetHost::answer` SHALL answer each request of io-free's network group with the method matching it, and SHALL remove a stream's read buffer when it answers its close.

#### Scenario: A stream closed
- GIVEN a stream whose read buffer holds unread bytes
- WHEN `answer` answers its close
- THEN the socket is closed and the buffer is gone

### Requirement: A program run for a coroutine

`ProcessHost::exec` SHALL run a program to its end and report its exit code, standard output and standard error. A program given input SHALL read it from a pipe; one given none SHALL read the terminal when `terminal` is set and there is one, else nothing. A program failing to start SHALL be reported with no exit code and the reason on its standard error.

#### Scenario: A program that does not exist
- GIVEN a command naming no program on the path
- WHEN it is run
- THEN the output has no exit code and says why on its standard error

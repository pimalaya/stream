---
cairn: delta
change: replaced-path-and-random-host
---

## ADDED Requirements

### Requirement: Random bytes for coroutines (random, new capability)

Under the `random` feature, `RandomHost` SHALL answer `RandomBytes` with exactly the number of bytes asked, drawn from the operating system's cryptographically secure source, none for a zero count. A failure of that source SHALL be answered `RandomError::Failed` with the source's error whole as its source, and no weaker source SHALL be tried.

#### Scenario: A nonce drawn twice
- GIVEN a coroutine asking 18 random bytes, twice
- WHEN the host answers both
- THEN each reply holds 18 bytes, and the two differ

#### Scenario: No byte asked
- GIVEN a coroutine asking zero random bytes
- WHEN the host answers
- THEN the reply is empty, not an error

## MODIFIED Requirements

### Requirement: A held file answers every request on a path leading to it (fs)

"SHALL fail with `FsError::Failed` whose source is an `io::Error` of kind `StaleNetworkFileHandle` (`ESTALE`), writing nothing" becomes "SHALL fail with `FsError::Replaced`, writing nothing". The scenarios "A held file renamed behind the host" and "A held file replaced behind the host" say "fails as `Replaced`" where they said "fails as stale".

## REMOVED Requirements

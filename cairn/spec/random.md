---
cairn: spec
capability: random
status: current
---

# Random

The blocking std answer to io-free's `RandomBytes`, under the `random` feature. A coroutine has no source of random bytes: one needing a nonce, a boundary or a unique name asks its host, and `RandomHost` answers from the operating system's secure source.

### Requirement: Random bytes for coroutines

Under the `random` feature, `RandomHost` SHALL answer `RandomBytes` with exactly the number of bytes asked, drawn from the operating system's cryptographically secure source, none for a zero count. A failure of that source SHALL be answered `RandomError::Failed` with the source's error whole as its source, and no weaker source SHALL be tried.

#### Scenario: A nonce drawn twice
- GIVEN a coroutine asking 18 random bytes, twice
- WHEN the host answers both
- THEN each reply holds 18 bytes, and the two differ

#### Scenario: No byte asked
- GIVEN a coroutine asking zero random bytes
- WHEN the host answers
- THEN the reply is empty, not an error

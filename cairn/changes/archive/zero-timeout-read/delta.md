---
cairn: delta
change: zero-timeout-read
---

## ADDED Requirements

### Requirement: A zero read timeout reads without blocking

`NetHost::read` asking a zero timeout SHALL hand the plaintext a TLS session already holds, else read the socket without blocking, and SHALL answer `NetError::TimedOut` at once when nothing came, arming no socket timeout. The socket SHALL block again once the read is answered. When its blocking mode (or, for a non-zero timeout, its timeout) cannot be restored, the read SHALL be answered as it came, its bytes kept, and the stream SHALL be dropped, its next request failing.

#### Scenario: An idle connection probed
- GIVEN a TLS stream whose server sent nothing since the handshake
- WHEN a coroutine reads it a hundred times with a zero timeout
- THEN each read answers `TimedOut`, all of them within 50 ms, and the next blocking read gets the server's reply

## MODIFIED Requirements

## REMOVED Requirements

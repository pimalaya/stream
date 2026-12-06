---
cairn: tasks
change: zero-timeout-read
---

- [x] `NetHost::read` with a zero timeout: TLS plaintext first, then a non-blocking socket read, `WouldBlock` as `TimedOut`
- [x] Tests: 100 zero-timeout reads of an idle stream under 50 ms, plain TCP and TLS (213 ms before), bytes already there taken and the stream blocking again after, the end of the stream read as 0
- [x] A failed restore keeps the read's bytes and breaks the stream, for the zero and the non-zero timeout alike (`net::tests::a_failed_restore_keeps_the_bytes_read`, a unit test of `NetTransport::restored`: no real socket fails to restore its mode, so it was seen failing against the first code's rule, `restored?; read`, put behind the same seam)
- [x] CHANGELOG
- [x] Owner: a deadline on `connect` and the TLS handshake (see the proposal, "Found, not fixed here"): connect-and-write-deadlines
- [x] Fold with io-free-host when it lands (folded 2026-12-06, with the other changes of the `coroutine-v2` branch)

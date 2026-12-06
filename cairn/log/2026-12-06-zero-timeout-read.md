---
cairn: log
change: zero-timeout-read
landed: 2026-12-06
---

# A zero read timeout reads without blocking

`NetHost::read` asking a zero timeout hands the plaintext a TLS session already holds, else reads the socket in non-blocking mode and answers `NetError::TimedOut` at once when nothing came, where it used to arm a 1 µs socket timeout the kernel rounds up to a timer tick (100 zero reads took 213 ms, about 2 ms per reuse of an io-http connection). A socket whose mode cannot be restored after a read, blocking again or with no timeout, answers the read as it came, bytes kept, and the stream is dropped, its next request failing.

Capabilities moved: net ("A zero read timeout reads without blocking", appended).

Verified by its tasks: 100 zero-timeout reads of an idle stream under 50 ms over plain TCP and TLS, bytes already there taken and the stream blocking again after, the end of the stream read as 0; `net::tests::a_failed_restore_keeps_the_bytes_read`, a unit test of `NetTransport::restored` seen failing against the first code's rule. The deadline on `connect` and the TLS handshake it found missing was done by connect-and-write-deadlines.

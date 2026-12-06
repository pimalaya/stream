---
cairn: log
change: net-retries-and-kept-timeouts
landed: 2026-12-06
---

# NetHost: retries, socket timeouts kept, one rustls configuration per profile

Three findings of the coroutine-v2 audit of 2026-12-06.

`NetHost` runs again a socket operation a signal interrupted, and asks again, for the time left and after a pause of 1 ms doubling up to 250 ms, a socket not ready before its deadline, as `Stream::retry` does on master: a read was lost to a handled signal (Linux answers `EINTR` under `SO_RCVTIMEO` whatever `SA_RESTART`) and a spurious `EAGAIN` was taken for a timeout. Every socket operation goes through `NetWait::retry`: the reads of the three transports, the plain write (a loop of its own, so no byte goes twice), the rustls `write_tls`, flush and `complete_io` loops. A read takes one deadline for the request, each socket write and handshake step its own. A zero-timeout read still answers `TimedOut` at once. A native-tls write and handshake are left as they were, native-tls documenting no rule for repeating a write.

Each stream remembers the read and write timeouts its socket carries and sets one only when a request wants another, where every read and write under a timeout set it then removed it (three system calls for one). Nothing is restored after a request, so a stream is dropped for its socket mode only when a zero-timeout read cannot put it back to blocking. A native-tls read arms the host's write timeout, for what the platform library writes while reading.

Under rustls, the handshakes of one profile share one `ClientConfig` per ALPN list, kept in the profile's settings and dropped by `set_profile`, so TLS sessions are resumed between the connections of one host and the platform verifier is built once. A certificate file changed on disk is read again only after `set_profile`.

Capabilities moved: net ("Socket operations run again" and "Socket timeouts set only when they change" appended; "A zero read timeout reads without blocking", "Connect and write deadlines", "Read deadline" and "Network settings per profile" modified), tls ("One rustls configuration per profile" appended).

Verified by its tasks: the retry at `NetWait::retry` (interrupted then bytes, not ready before the deadline then bytes, not ready until the deadline), seen failing against a retry running its operation once; `a_socket_keeps_the_timeout_of_its_last_read`, seen failing against the old code; `the_handshakes_of_a_profile_share_one_rustls_configuration`, seen failing against a seam building a configuration per call; over real sockets, two reads asking different timeouts each honouring their own and a read asking none after one asking 50 ms waiting for bytes written 300 ms later. No test delivers a real signal to a blocked read.

Left open: a socket not ready with no timeout at all is still answered as a failure; the native-tls handshake is not resumed on a not-ready socket.

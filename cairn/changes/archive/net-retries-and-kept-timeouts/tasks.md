---
cairn: tasks
change: net-retries-and-kept-timeouts
---

- [x] Tests first, at the seam the real path goes through (`NetWait::retry`, seen failing against a retry running its operation once): `net::tests::an_interrupted_operation_runs_again`, `a_not_ready_before_the_deadline_runs_again_for_the_time_left`, `a_not_ready_until_the_deadline_times_out`; `a_not_ready_without_a_deadline_is_answered_at_once` guards the zero-timeout read
- [x] `NetWait` and `NetWait::retry`; every socket read, write, flush and rustls handshake step through it; the plain write as a loop of its own
- [x] `net::tests::a_socket_keeps_the_timeout_of_its_last_read` (seen failing against the old code, which removed the timeout after each read)
- [x] `NetSocket` remembers its read and write timeouts; no restore; `settle` removed; `secure` arms both timeouts whatever the connect timeout; a native-tls read arms the write timeout
- [x] Real sockets (tests/net.rs): a silent peer times out within its timeout, `two_reads_asking_different_timeouts_each_honour_their_own`, `a_read_asking_none_after_one_asking_a_timeout_waits_for_late_bytes`
- [x] `net::tests::the_handshakes_of_a_profile_share_one_rustls_configuration` (seen failing against a seam building a configuration per call), then the cache in `NetSettings`, dropped by `set_profile`
- [x] Gate: fmt, clippy with warnings denied and tests under all features, rustls-ring, rustls-aws, native-tls and no TLS
- [x] Spec (net, tls), CHANGELOG, log

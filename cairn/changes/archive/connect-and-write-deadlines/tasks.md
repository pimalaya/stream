---
cairn: tasks
change: connect-and-write-deadlines
---

- [x] `NetHost::set_connect_timeout`: TCP connect per resolved address, proxy connect and handshake (`Proxy::connect_within`, crate-private), TLS handshake of a TLS endpoint and of `tls_upgrade`, Rustls and Native TLS; timeouts removed after, a failed removal dropping the stream
- [x] `NetHost::set_write_timeout`: each write bounded, the timeout removed after, a timed out write dropping the stream
- [x] `NetError::TimedOut` for a timeout passing, the source chain kept otherwise
- [x] Rustls writes over 64 KiB (`WriteZero` before)
- [x] Tests, each failing on the code before (setters storing only): a silent TLS server fails the connect within the deadline (Rustls, Native TLS), a STARTTLS upgrade against a silent peer, a silent SOCKS5 proxy, a peer not reading fails a large write (plain, TLS) and the stream is dropped, a 1 MiB write reaches a TLS peer whole
- [x] Tests, without deadlines nothing changes: a peer reading 300 ms late takes a 16 MiB write whole; the deadlines leave no timeout on a plain or TLS stream (a reply 300 ms late, past the 100 ms deadline, is read)
- [x] CHANGELOG
- [x] Owner: io-free's `NetError::TimedOut` doc names reads only (done by io-free's wave0-review)
- [x] `NetHost::set_read_timeout`: the deadline of a read asking none, in `read` and `answer`; a read asking a timeout keeps it, a zero one still non-blocking
- [x] Tests, each seen failing on a setter storing only: `a_read_asking_none_times_out_under_the_read_deadline` (tests/net.rs) and `a_read_asking_none_is_answered_under_the_read_deadline` (tests/answer.rs, through `answer`); guards checked by mutating the default over the asked timeout: `a_read_asking_a_timeout_keeps_it_under_the_read_deadline`, `a_zero_timeout_read_waits_for_none_under_the_read_deadline`; `the_read_deadline_leaves_no_timeout_on_the_stream`
- [x] CHANGELOG (read deadline)
- [x] Fold with io-free-host when it lands (folded 2026-12-06, with the other changes of the `coroutine-v2` branch)
- [ ] Owner: a connect timeout per profile: io-pim-discovery's DNS-over-TCP connect waits `NetHost`'s host-wide connect timeout (60 s in its client) where its master waited 10 s (io-pim-discovery cairn/changes/coroutine-v2/tasks.md)

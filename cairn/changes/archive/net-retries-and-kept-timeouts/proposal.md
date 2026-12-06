---
cairn: change
id: net-retries-and-kept-timeouts
status: landed
created: 2026-12-06
---

# NetHost: retries, socket timeouts kept, one rustls configuration per profile

## Why

Three findings of the coroutine-v2 audit of 2026-12-06 on `NetHost`, the blocking answer to io-free's network requests.

- A regression against master. Every read, write and flush of a `Stream` goes through `Stream::retry` (src/retry.rs): an interrupted operation runs again, and a socket not ready before the retry budget runs out is asked again after a short backoff, callers seeing `EAGAIN` on a blocking socket mid-exchange. `NetHost` lost both: a read answered any `WouldBlock` or `TimedOut` as `NetError::TimedOut` at once, and an `Interrupted` as `NetError::Failed`. A family host reads under `SO_RCVTIMEO`, where Linux answers `EINTR` on any handled signal whatever `SA_RESTART`, so an application with a signal handler lost a read to a signal.
- A cost. `read` set then removed the socket's read timeout around every read asking one, and `write` did the same: three system calls where one does, on every read of a host with a read timeout.
- A cost. Each rustls handshake built a fresh `ClientConfig`, so no TLS session was resumed between the connections of one host and the platform verifier was built again each time.

## What

- `NetWait` says how long a request waits on its socket (not at all, for ever, or a timeout from a monotonic start), and `NetWait::retry` runs a socket operation under it: an interrupted one runs again; one not ready before the deadline runs again for the time left after a pause of 1 ms doubling up to 250 ms; at or past the deadline it fails as timed out; without a deadline a not-ready answer stands. Every socket operation of `NetHost` goes through it: the reads of the three transports, the plain write (a loop of its own, resuming after the bytes the socket took), the rustls `write_tls`, flush and `complete_io` loops. A read takes one deadline for the request; each socket write and each handshake step takes its own, so a write that progresses never runs out.
- A native-tls write is left as it was: native-tls documents no rule for repeating a write its socket refused, where OpenSSL wants the same bytes again, and std's `write_all` already runs an interrupted one again. Its handshake is left too, though native-tls documents resuming it (`HandshakeError::WouldBlock`).
- `NetSocket` remembers the read and write timeouts its socket carries and sets one only when a request wants another; nothing is restored after a request. A zero-timeout read leaves both alone. A TCP socket opened under a connect timeout is given it as both timeouts, whatever its proxy left on it. `NetTransport::settle` is gone, and a stream is dropped for its socket mode only when a zero-timeout read cannot put it back to blocking.
- A native-tls read now arms the host's write timeout, as a rustls read does for the records its session sends: the socket no longer carries "no timeout" between requests, so what the platform library writes while reading is bounded by the write timeout instead of by whatever the socket carried.
- `NetSettings` keeps one `Arc<ClientConfig>` per ALPN list, built by the first handshake asking it; `set_profile` replaces the settings, dropping them.

## Consumers

Every protocol crate answered by `NetHost` (io-imap, io-smtp, io-http and the crates over it, through their `XClientStd`). No public API moves. What they see:

- A read is no longer lost to a signal, nor a spurious not-ready taken for a timeout before the deadline.
- Under rustls, the connections of one profile resume TLS sessions, and a server or client certificate file changed on disk is read again only after `set_profile`.
- Under native-tls, a record the platform library writes while a read reads waits the write timeout at most.

## Found, not fixed here

- A socket not ready with no timeout at all (a spurious `EAGAIN` on a blocking socket, no read, write or connect timeout set) is still answered as `NetError::Failed`: retrying it for ever is a ruling this change does not take.
- The native-tls handshake is not resumed on a not-ready socket before the connect deadline.
- No real-socket test delivers a signal to a blocked read: it needs a signal handler, hence a dependency. The retry is tested at `NetWait::retry`, the seam every socket operation goes through.
- tests/retry.rs does not compile with `--no-default-features` alone (it imports `stream` and `retry`, which need `std`), as before this change.

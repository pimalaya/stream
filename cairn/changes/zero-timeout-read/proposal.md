---
cairn: change
id: zero-timeout-read
status: active
created: 2026-12-05
---

# A zero read timeout reads without blocking

## Why

io-free gave a zero timeout on a network read a contract: it reads only what is already there, answering `TimedOut` at once otherwise (io-free cairn/changes/archive/zero-read-timeout). `NetHost::read` raised a zero timeout to a socket timeout of 1 µs, which the kernel rounds up to a timer tick: io-http's layer, checking each idle connection with such a read before reusing it, paid about 2 ms per reuse (100 zero reads took 213 ms on the review machine).

## What

- `NetHost::read` with `Some(Duration::ZERO)` hands the plaintext a TLS session already holds first, then reads the socket in non-blocking mode, restored to blocking right after; `WouldBlock` answers `NetError::TimedOut`. The end of the stream reads 0 as before.
- A non-zero timeout keeps its socket timeout, at least 1 µs.
- A socket whose mode cannot be restored after the read (blocking again, or no timeout) gives the read's answer as it came, bytes or error, and the stream turns `Broken`, so its next request fails instead of running in the wrong mode (fresh review of 2026-12-06: the first code answered the restore error and dropped the bytes read).

## Consumers

io-http's layer probes an idle connection with a zero timeout. Any coroutine asking a zero timeout of `NetHost` now gets an answer without a timer; no other behaviour moves.

## Found, not fixed here

- `NetHost::connect` and the TLS handshake (implicit, and `tls_upgrade`) run with no deadline: a read timeout covers reads only, so a server accepting the connection and never answering the ClientHello blocks the caller for ever (io-http review B's `review_read_timeout_misses_the_tls_handshake`, a client with a 100 ms read timeout still blocked 2 s later). Trigger: a host that must bound every request, as io-http's std client means to with `HttpClientStd::read_timeout`. A connect timeout, and a handshake deadline on the socket, would cover it.

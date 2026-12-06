---
cairn: change
id: io-free-host
status: landed
created: 2026-12-04
---

# Answer the io-free network requests

## Why

The io-* crates are moving onto io-free, where a protocol coroutine never opens a socket: it asks to connect, to upgrade to TLS, to read and to write, and the application answers. Each crate used to forward every TLS feature (rustls-ring, rustls-aws, native-tls, vendored) down to this crate, so the provider matrix crossed the whole family. On io-free a protocol crate declares no TLS feature at all; only the application picks one, and it picks it here.

Every application would otherwise write the same answers: TCP through the proxy, a Unix-domain socket for a local proxy such as sirup, the TLS handshake with the configured provider, the in-place STARTTLS upgrade, reads with a timeout. This crate is where that code lives today, behind `Stream`.

## What

- A `net` feature and a `net` module holding `NetHost`, one method per request: `connect`, `tls_upgrade`, `read`, `write`, `close`. An application binds each arm of its vocabulary to the method it wants, or to its own code.
- A stream is a plain socket secured in place. Under Rustls the session sits beside the socket and ciphers each write and deciphers each read; under Native TLS the session owns the socket. The handle the coroutine holds never changes.
- `Tls` stays the configuration: provider, crypto, pinned certificate, client certificate. Its ALPN list is not read by the host: each request names its own.
- The provider choice, the Rustls configuration and the Native TLS connector move out of `Stream::_upgrade_tls` into crate functions both `Stream` and `NetHost` use, unchanged in behaviour.
- Under Native TLS, `NetHost` offers the ALPN list of each request (the `net` feature turns on the `alpn` feature of native-tls). `Stream` still offers none: its consumers get ALPN by moving to `NetHost`.
- `Stream` and its options stay as they are, so the crates still on 0.4 keep building while the family migrates one crate at a time.

## Consumers

None move by this change alone. io-smtp on io-free and himalaya are the first to bind `NetHost`, validated through local path patches on 2026-12-04. The other io-* crates move when they reach io-free.

## Why its siblings stay active

This change and the ones built on it on the `coroutine-v2` branch (net-profiles, zero-timeout-read, proxy-url-redaction, connect-and-write-deadlines, one-answer-per-group, fs-and-time-hosts) stayed active on purpose: the branch was the family migration's working line, its crates taking each other by git pins, and its `NetHost`, `FsHost`, `TimeHost` and `ProcessHost` kept moving while the ports landed. They were folded together on 2026-12-06, into cairn/spec and one log entry each, rather than one by one, which would have rewritten the same spec files several times for a surface still in review.

## Open

- No async twin yet. A tokio host would share the Rustls session code once `rustls_read` and the write path work on buffers instead of the socket.
- A protocol asking for TLS facts (negotiated ALPN, peer certificate, RFC 9266 exporter for SCRAM-PLUS) needs a request io-free does not have yet; Native TLS would answer it without the exporter.

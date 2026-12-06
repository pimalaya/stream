---
cairn: log
change: io-free-host
landed: 2026-12-06
---

# Answer the io-free network requests

Under a new `net` feature, `NetHost` answers the io-free network requests of a blocking std application, one public method per request (`connect`, `tls_upgrade`, `read`, `write`, `close`), so a protocol crate on io-free declares no TLS feature and the application picks the provider here. A stream is a plain socket secured in place: under Rustls the session sits beside the socket, under Native TLS it owns it, and the coroutine's handle never changes. The provider choice, the Rustls configuration and the Native TLS connector moved out of `Stream::_upgrade_tls` into crate functions `Stream` and `NetHost` share, unchanged in behaviour. Each handshake of `NetHost` offers the ALPN list its request names, under Native TLS too (the `net` feature turns on native-tls's `alpn`); `Stream` and its options stay as they were.

Capabilities moved: net (new, cairn/spec/net.md, requirement "io-free network answers"); tls ("ALPN" replaced); connect (preamble and "One connect path"); retry (preamble).

This change was folded first, together with the eight others of the `coroutine-v2` branch on the same day, in the order io-free-host, one-answer-per-group, net-profiles, zero-timeout-read, fs-and-time-hosts, proxy-url-redaction, connect-and-write-deadlines, io-proxy-coroutine-v2, proxy-https-refused: the order they were written in, each building on the ones before. Its "io-free network answers" requirement was written as the combined truth of the branch, since three later deltas add requirements that overlap its bullets without restating them: `connect` goes through the proxy and the TLS of its profile (net-profiles), `read` times out under the timeout it asks or else the host's read deadline (connect-and-write-deadlines), and a timeout passing answers `NetError::TimedOut` while every other failure keeps its source chain in `NetError::Failed` (its delta said every failure).

The fold also made true three spec sentences the coherence review of 2026-12-06 found false, each checked against src/: tls.md said ALPN lives on the rustls options because native-tls has no ALPN switch, which it has (`NetHost` calls `request_alpns`), so the requirement now says what `Stream` and `NetHost` each offer; connect.md said opening a stream has no second entry point, now scoped to `Stream`, `NetHost::connect` named as the io-free host's own, sharing `Proxy` and the TLS builders but not the constructor; retry.md now says the strategy is `Stream`'s, `NetHost` streams carrying none.

Verified by its tasks: loopback tests of implicit TLS with ALPN, STARTTLS keeping the handle, another host refused, the read timeout, an unknown handle and Native TLS STARTTLS with ALPN; and through Himalaya (SMTP on io-smtp) with path patches, its test suite and a loopback smoke test for both providers, implicit TLS and STARTTLS.

Open, left unticked in its tasks:

- Owner: io-free stays a git pin on `coroutine-v2` until the owner decides the release (ruling P6 of 2026-12-05).
- Owner: question 16 of io-free's family-migration proposal, the TLS name a host verifies; `tls_upgrade` refuses any name but the host the stream connected to, so a layer tunnelling a proxy itself cannot run on `NetHost` until it is ruled.
- Owner: clippy's `large_enum_variant` on `StreamKind` (src/stream.rs:37), there since 2026-11-13 and seen again at the fold.
- The src/tls.rs module header still says native-tls has no ALPN option: a doc fix in src/, outside the fold.

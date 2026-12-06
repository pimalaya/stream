---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review fixes

## Why

The coherence review of 2026-12-06, run before `coroutine-v2` is squash-merged and released as v1.0.0, found in this crate: an explicit `http://proxy:80` reaching port 8080, `Url::port` dropping a port equal to the scheme's default; a write `rustls_read` makes while reading with no write deadline armed; the name resolution unbounded while Himalaya promises a one-minute connect; the src/tls.rs header saying native-tls has no ALPN option; a `large_enum_variant` clippy warning; and a CHANGELOG entry naming the `coroutine-v2` branch. The owner ruled the same day that the family has one MSRV, 1.92.

## What

- `Proxy::from_url` reads an explicit port from the URL's authority when the parser dropped it as the scheme's default: `http://proxy:80` reaches 80, `http://proxy` still 8080.
- `rustls_read` writes what the session holds for the peer under the host's write timeout, a write failing there dropping the stream and a timeout answering `NetError::TimedOut`; with no timeout (a zero-timeout read, non-blocking) a socket not ready leaves those bytes for the next write. The review named a key update: rustls holds a TLS 1.3 key update back for the next write it sends, so what a read does write is an alert refusing a TLS 1.2 renegotiation, and the docs say so.
- The name resolution stays unbounded: std has no resolver timeout, and a thread per connect to bound it would outlive its connect. The system resolver's own timeouts end a resolution. The spec, `set_connect_timeout`'s docs and the CHANGELOG say so, and that the connect timeout applies per resolved address. Himalaya's promise (its cairn/spec/backends.md "one-minute connect") is another repository's to reword.
- src/tls.rs: ALPN is read by `Stream` under rustls only; `NetHost` offers each request's own identifiers under rustls and native-tls alike.
- `StreamKind::Rustls` boxes its stream (private type).
- CHANGELOG: io-proxy "taken by a git pin until io-proxy v1.0.0 is published"; churn folded; past-tense openings; MSRV 1.92.
- Stale archived text: proxy-https-refused and io-free-host proposals worded as landed, the port task ticked.

Consumers: none change; every crate taking `NetHost` gains the read write deadline and the explicit port.

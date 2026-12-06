---
cairn: change
id: io-proxy-coroutine-v2
status: landed
created: 2026-12-06
---

# Proxy handshakes on io-proxy's io-free coroutines

## Why

io-proxy moves onto io-free (its change coroutine-v2): the SOCKS5 and HTTP `CONNECT` handshakes become `async fn` coroutines asking `NetRead` and `NetWrite`, and its blocking client becomes one pump, `client::run`, over any `Read + Write` stream. The owner ruled on 2026-12-06 (question 8 of io-free cairn/changes/family-migration/proposal.md) that the handshake stays a coroutine run inside this crate's `NetHost`, so applications change nothing. `Proxy::connect_within`, which `NetHost::connect` and `Stream::connect_*` both go through, called io-proxy 0.3's `connect_socks5` and `connect_http`, which no longer exist.

## What

- io-proxy taken by a git pin on its `coroutine-v2` branch in `[patch.crates-io]`, beside io-free's (deny.toml already allows the pimalaya org); the dependency line stays `0.3`.
- `Proxy::connect_within` runs `socks5_connect` and `http_connect` through `io_proxy::client::run` on the socket it connected to the proxy, under the same deadlines as before: the connect timeout set as the socket's read and write timeouts before the handshake (`tcp_bound`), each TCP connect bounded by `connect_timeout`, the error contexts (`socks5 handshake to host:port`, `http connect to host:port`) unchanged. The SOCKS5 target and credentials are built and validated as before, after the TCP connect; an invalid HTTP target still fails before anything is written.
- io-proxy's pump reads one byte per read, so the socket handed back still starts at the target's first byte: a greeting the proxy sends in the same segment as its reply reaches the protocol coroutine, as it did with io-proxy 0.3's exact reads.
- `proxy::timed_out` finds a handshake's socket timeout as the `io::Error` in the error's source chain (io-proxy now answers it to the handshake as the source of `NetError::Failed`); the branch matching `ProxyClientError::Io`, which is gone, is dropped. A silent proxy still answers `NetError::TimedOut`.
- Fresh review, 2026-12-06 (inherited from master): `Proxy::from_url` percent-decodes the username and the password, which `Url::username` and `Url::password` give encoded, so `al%40ice` authenticates as `al@ice`; it refuses credentials that could never authenticate (not UTF-8, SOCKS5 fields outside RFC 1929's 1 to 255 bytes, `socks5://user@host` included, an HTTP username holding a colon). Master's spec makes a username alone into credentials with an empty password, not a request for no authentication, so a SOCKS5 URL without a password now fails at the parse instead of sending a sub-negotiation no proxy accepts; an HTTP one keeps working, an empty password being valid Basic.

## Consumers

Nothing to change for any of them: `Proxy`, `NetHost` and `Stream` keep their API, their deadlines and their error contexts. One error source changes: a proxy closing the stream mid-handshake now fails with the handshake's own `Eof` (`SOCKS5 connect failed: reached unexpected EOF`, `HTTP CONNECT failed: reached unexpected EOF`) under the same context, instead of the `UnexpectedEof` I/O error of a `read_exact` (`failed to fill whole buffer`). A caller downcasting the source to io-proxy 0.3's `ProxyClientError::Io` would no longer match; no family crate does. A SOCKS5 handshake now takes one read per byte of its replies (12 reads for a no-auth reply bound to an IPv4 address, where `read_exact` took 3; the HTTP head was already read byte by byte), each bounded by the connect timeout as before, so a proxy dripping bytes just under the timeout holds the connect a little longer, the limit connect-and-write-deadlines already names.

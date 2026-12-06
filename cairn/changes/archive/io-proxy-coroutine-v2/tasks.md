---
cairn: tasks
change: io-proxy-coroutine-v2
---

# Tasks

- [x] Cargo.toml: io-proxy git pin on `coroutine-v2` in `[patch.crates-io]`
- [x] src/proxy.rs: `connect_within` runs `socks5_connect` and `http_connect` through `io_proxy::client::run`; module header
- [x] src/proxy.rs: `timed_out` walks the chain for the `io::Error` only
- [x] Tests kept under their names: `connect_fails_when_socks5_stream_ends_during_handshake` and `connect_fails_when_http_stream_ends_during_handshake` now assert the handshake's `Eof` (`ProxyClientError::Socks5(Socks5ConnectError::Eof)`, `ProxyClientError::Http(HttpConnectError::Eof)`) instead of `ProxyClientError::Io` of kind `UnexpectedEof`; `a_silent_socks5_proxy_fails_the_connect_within_the_deadline` passes unchanged
- [x] Tests added in tests/net.rs: `a_greeting_sent_with_the_http_proxy_reply_reaches_the_coroutine` and `a_greeting_sent_with_the_socks5_proxy_reply_reaches_the_coroutine` (a proxy writing its reply and the target's greeting in one write; `NetHost::read` gets the greeting). They pass on master too (io-proxy 0.3 read exactly); they fail when io-proxy's pump reads more than one byte, checked by hand
- [x] CHANGELOG
- [x] Fresh review, 2026-12-06, inherited from master: src/proxy.rs `from_url` percent-decodes the username and the password as UTF-8 (`percent-encoding`, already in the tree through url, now a direct dependency under `std`), and refuses a credential that does not decode, SOCKS5 credentials io-proxy's `Socks5Credentials::new` refuses (a `socks5://user@host` URL, empty password, included) and an HTTP username holding a colon, each error naming the proxy through `url_location`, never the credential. Tests `from_url_percent_decodes_credentials` and `from_url_refuses_credentials_that_cannot_authenticate` fail on the old code; `from_url_takes_http_user_without_password` guards the HTTP case, where an empty password is valid Basic
- [x] Cargo.lock: built against the local io-proxy with `--config 'patch.crates-io.io-proxy.path="../io-proxy"'`, which wrote a path entry for io-proxy; run `cargo update -p io-proxy` once io-proxy's `coroutine-v2` is pushed, so the lock pins its commit (checked at the fold, 2026-12-06: Cargo.lock takes io-proxy from `git+https://github.com/pimalaya/io-proxy?branch=coroutine-v2` at c53ebc4, no path entry)
- [x] Fold into spec/proxy.md and log, with io-proxy's coroutine-v2 (folded 2026-12-06, with the other changes of the `coroutine-v2` branch)

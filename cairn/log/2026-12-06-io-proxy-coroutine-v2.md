---
cairn: log
change: io-proxy-coroutine-v2
landed: 2026-12-06
---

# Proxy handshakes on io-proxy's io-free coroutines

io-proxy moved onto io-free, and the owner ruled (question 8 of io-free's family migration) that its handshakes run as coroutines inside this crate. `Proxy::connect_within`, under `NetHost::connect` and `Stream::connect_*` alike, runs `socks5_connect` and `http_connect` through io-proxy's blocking pump on the socket connected to the proxy, under the same deadlines and error contexts. The pump reads one byte at a time, so the target's first bytes, even in the reply's segment, reach the protocol. A proxy closing mid-handshake now fails with the handshake's own `Eof` instead of an `UnexpectedEof` I/O error. Inherited from master and fixed on the way: `from_url` percent-decodes the username and the password, and refuses credentials that could never authenticate (not UTF-8, SOCKS5 fields outside RFC 1929's 1 to 255 bytes, a SOCKS5 username without a password included, an HTTP username holding a colon).

Capabilities moved: proxy ("The tunnel starts at the target's first byte", appended; "Proxy URLs" modified, its text then composed into proxy-https-refused's, which keeps its percent-decoding and credential rules and its three scenarios).

Verified by its tasks: the two end-of-stream tests kept under their names, asserting the handshake's `Eof`; `a_silent_socks5_proxy_fails_the_connect_within_the_deadline` unchanged; `a_greeting_sent_with_the_http_proxy_reply_reaches_the_coroutine` and `a_greeting_sent_with_the_socks5_proxy_reply_reaches_the_coroutine`, passing on master too and failing when the pump reads more than one byte, checked by hand; `from_url_percent_decodes_credentials` and `from_url_refuses_credentials_that_cannot_authenticate`, failing on the old code, and `from_url_takes_http_user_without_password`. Checked at the fold: Cargo.lock takes io-proxy from its `coroutine-v2` branch at c53ebc4, no path entry left.

---
cairn: tasks
change: pre-merge-review
---

- [x] `Proxy::from_url` keeps an explicit default port. Test `proxy::tests::from_url_keeps_an_explicit_default_port` seen failing on the code before (`http://proxy.corp:80: Http { port: 8080, .. }`)
- [x] A write made by a rustls read waits the write timeout. Test `net::tests::a_write_made_by_a_tls_read_waits_the_write_timeout_at_most` (a fresh session's pending ClientHello written while reading a warning alert, the socket buffers full) seen failing with the old write loop in `rustls_read` (the read still blocked after 5 s), passing three runs in a row with the fix
- [x] A first form of that test, a TLS 1.3 key update requested by the server, passed on the old code once its server-side race was fixed: rustls holds the key update back for the next write, so no read writes it. Dropped, and the docs name the renegotiation alert instead
- [x] Name resolution: said unbounded, and the connect timeout per address, in cairn/spec/net.md, `set_connect_timeout` and the CHANGELOG
- [ ] Himalaya: reword its cairn/spec/backends.md promise of a one-minute connect (per address, resolver unbounded), another repository's change
- [x] src/tls.rs header and `Rustls::alpn` docs
- [x] clippy `large_enum_variant`: `StreamKind::Rustls` boxed
- [x] CHANGELOG folded, MSRV 1.92
- [x] Archived proxy-https-refused and io-free-host proposals reworded as landed; the port task of proxy-https-refused ticked
- [x] Cargo.lock: io-free and io-proxy on their pushed `coroutine-v2` heads
- [x] Fold, log, archive

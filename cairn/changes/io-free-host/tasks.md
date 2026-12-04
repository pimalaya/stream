---
cairn: tasks
change: io-free-host
---

# Tasks

- [x] Extract `tls_provider`, `rustls_config` and `native_tls_connector` from `Stream::_upgrade_tls`.
- [x] Add the `net` feature, the io-free dependency and the `net` module with `NetHost`.
- [x] Loopback tests: implicit TLS with ALPN, STARTTLS keeping the handle, another host refused, read timeout, unknown handle, adopted stream, Native TLS STARTTLS with ALPN.
- [x] Validate through himalaya (SMTP on io-smtp flat-io) with path patches: test suite and a loopback smoke test for both providers, implicit TLS and STARTTLS.
- [ ] Publish io-free, then drop the io-free path patch.
- [ ] Fold the delta into cairn/spec, log, archive.

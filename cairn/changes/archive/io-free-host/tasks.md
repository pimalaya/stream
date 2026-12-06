---
cairn: tasks
change: io-free-host
---

# Tasks

- [x] Extract `tls_provider`, `rustls_config` and `native_tls_connector` from `Stream::_upgrade_tls`.
- [x] Add the `net` feature, the io-free dependency and the `net` module with `NetHost`.
- [x] Loopback tests: implicit TLS with ALPN, STARTTLS keeping the handle, another host refused, read timeout, unknown handle, Native TLS STARTTLS with ALPN.
- [x] Validate through himalaya (SMTP on io-smtp flat-io) with path patches: test suite and a loopback smoke test for both providers, implicit TLS and STARTTLS.
- [ ] Take io-free by its git pin on `coroutine-v2` until the branch lands (owner ruling P6 of 2026-12-05: nothing is published during the migration), then move to the release the owner decides.
- [x] Fold the delta into cairn/spec, log, archive (folded 2026-12-06, with the other changes of the `coroutine-v2` branch)
- [x] At the fold (2026-12-06), spec sentences the coherence review of 2026-12-06 found false, made true of the code: tls.md "ALPN" (native-tls has an ALPN switch, which `NetHost` turns on and `Stream` does not use), connect.md "One connect path" and its preamble (scoped to `Stream`, `NetHost::connect` named as the io-free host's own), and retry.md's preamble (the strategy is `Stream`'s)
- [ ] src/tls.rs module header still says `native-tls` does not expose an ALPN option, false since the `net` feature turns on native-tls's `alpn` (found at the fold, 2026-12-06; a doc fix in src/, outside the fold)
- [ ] Owner: question 16 of io-free cairn/changes/family-migration/proposal.md, the TLS name a host verifies: `tls_upgrade` refuses any name but the host the stream connected to (src/net.rs, `an_upgrade_naming_another_host_is_refused`), against io-free's requests spec
- [ ] Owner: `cargo clippy --all-features --all-targets` warns `large_enum_variant` on `StreamKind` (src/stream.rs:37), present since 2026-11-13 (log 2026-11-13-io-proxy-0-2), seen again at the fold on 2026-12-06

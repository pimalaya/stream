---
cairn: tasks
change: proxy-https-refused
---

- [x] src/proxy.rs: `from_url` refuses `https` first, through `ProxyTlsUnsupported` and `url_location`; `"http"` alone maps to `Proxy::Http`
- [x] src/proxy.rs: `from_vars` and `from_env` return a `Result`, an `https` variable failing the resolution, every other parse failure skipped as before; `connect_within` propagates it
- [x] Tests failing on the code before: `from_url_refuses_https_scheme` (`https://proxy:3128`, with and without credentials), `from_vars_fails_on_an_https_proxy_rather_than_going_direct` (`https_proxy`, `all_proxy`, and an `https` URL whose credentials do not decode behind a malformed `all_proxy`; seen failing in an old-signature form asserting that `from_vars` does not resolve an `https_proxy` to `Proxy::Http`, which the old code did)
- [x] Test guarding the kept skip rule: `from_vars_skips_a_malformed_variable_for_the_next_one` (passes on the code before too)
- [x] Docs: `Proxy::System`, `Proxy::from_url`, `Proxy::connect`, examples/proxy.rs header
- [x] CHANGELOG (BREAKING)
- [ ] Fold into spec/proxy.md after io-proxy-coroutine-v2 and proxy-url-redaction, and log

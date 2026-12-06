---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review fixes

The coherence review of 2026-12-06 before the v1.0.0 merge. `Proxy::from_url` keeps an explicit default port (`http://proxy:80` reached 8080, `Url::port` dropping it), read from the URL's authority, the defaults of a URL naming none unchanged. A rustls read writes what its session holds for the peer under the host's write timeout, a failing write dropping the stream; with no timeout, as in a zero-timeout read, a socket not ready keeps those bytes for the next write. The review named a key update, but rustls holds a key update back for the next write it sends, which a first form of the regression test showed by passing on the old code; what a read writes is an alert refusing a TLS 1.2 renegotiation, and the test drives a pending record through a read instead.

The name resolution stays unbounded, said so in the spec, the docs and the CHANGELOG with the connect timeout's per-address reach: std has no resolver timeout, and a resolver thread per connect would outlive the connect it bounds. Himalaya's spec promising a one-minute connect is left to Himalaya. The src/tls.rs header no longer says native-tls has no ALPN option; `StreamKind::Rustls` is boxed for clippy; the CHANGELOG names io-proxy's git pin until its v1.0.0, folds two "first code" asides, opens its entries in the past tense, and records the family MSRV, 1.92. The archived proxy-https-refused and io-free-host proposals read as landed.

Capabilities moved: proxy ("Proxy URLs"), net ("Connect and write deadlines").

Verified: `from_url_keeps_an_explicit_default_port` and `a_write_made_by_a_tls_read_waits_the_write_timeout_at_most` seen failing on the code before.

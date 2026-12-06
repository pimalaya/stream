---
cairn: log
change: proxy-https-refused
landed: 2026-12-06
---

# An `https` proxy URL is refused, and a malformed proxy variable fails

Two owner rulings of 2026-12-06. `Proxy::from_url` refuses the `https` scheme, with or without credentials, before reading anything else of the URL: it means TLS to the proxy, which this crate does not speak, and taking it as plain HTTP sent a `Proxy-Authorization` believed encrypted in clear. And the environment resolution fails on the first proxy variable set whose value is not a proxy URL or not UTF-8, naming the variable as spelled and the cause, instead of logging it and falling through to the next variable or a direct connection; a later variable is never read, so a valid `all_proxy` still shadows a malformed `https_proxy`. `from_vars` and `from_env` return a `Result`, and `Proxy::connect`, `Stream::connect_*` and `NetHost::connect` fail with it.

Capabilities moved: proxy ("Resolution from the environment" and "Proxy URLs" replaced). Folded last, as its proposal asks: its "Proxy URLs" composes its own rule with io-proxy-coroutine-v2's percent-decoding and credential rules and proxy-url-redaction's redaction. Two corrections were made at the fold, each checked against src/proxy.rs and its tests: the scenario "A value with no scheme" gives ``invalid https_proxy: proxy url without a `scheme://` has no host``, the error since the `url_location` fix the controller added to this change after its delta was written (the delta said `proxy url proxy.corp: has no host`), and "Proxy URLs" gains that fix's rule, a hostless URL showing its scheme only when it is a proxy scheme. The coherence review of 2026-12-06 found "defaults to port 8080" false for an explicit `:80`: `from_url` reads `Url::port`, which drops a port equal to the scheme's default, so `http://proxy:80` reaches 8080. The spec now says so, as an open defect; an explicit `:443` no longer matters, `https` being refused first.

Verified by its tasks, these tests seen failing on the code before: `from_url_refuses_https_scheme`, `from_vars_fails_on_an_https_proxy_rather_than_going_direct`, `from_vars_fails_on_each_kind_of_malformed_variable_rather_than_going_direct`, `from_vars_takes_an_empty_variable_as_unset`, `from_vars_reads_only_the_first_variable_set`, `from_vars_fails_on_a_malformed_variable_without_its_credentials` (failing by mutation for the hostless arm), `from_vars_fails_on_a_malformed_variable_rather_than_trying_the_next_one` (renamed from `from_vars_skips_a_malformed_variable_for_the_next_one`); and `from_vars_fails_on_a_variable_that_is_not_utf8` (Unix only), added with the `OsString` seam the old signature could not express.

Open, left unticked in its tasks:

- `http://proxy:80` reaching port 8080, a fix in `from_url`.
- Owner: TLS to an `https://` proxy, refused until it exists.

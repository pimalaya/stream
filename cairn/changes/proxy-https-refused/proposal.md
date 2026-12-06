---
cairn: change
id: proxy-https-refused
status: active
created: 2026-12-06
---

# An `https` proxy URL is refused

## Why

An `https://` proxy URL means TLS between the client and the proxy, which this crate does not speak. `Proxy::from_url` took `https` as a synonym of `http` and opened a plain HTTP `CONNECT` tunnel, so a `Proxy-Authorization` the user believed encrypted went in clear. Owner ruling, 2026-12-06: an `https` proxy scheme is refused, with or without credentials.

The environment resolution needs its own rule: a variable that fails to parse is logged and skipped, falling through to a direct connection. Applied to `https_proxy=https://...`, that would send the user direct while they asked for a proxy, silently bypassing it.

## What

- `Proxy::from_url` refuses the `https` scheme before anything else of the URL is looked at (host, credentials), with `` proxy url https://proxy:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``. The URL shows through the existing redaction (`url_location`: scheme, host, port), never its credentials. The refusal is a private error type, `ProxyTlsUnsupported`, so the environment resolution can tell it from the other parse failures.
- `Proxy::from_vars` and `Proxy::from_env` return a `Result`: an `all_proxy` or `https_proxy` naming an `https` proxy fails the resolution (`invalid https_proxy: proxy url ...`), and `Proxy::connect_within` fails the connection with it, so `Proxy::connect`, `Stream::connect_*` and `NetHost::connect` (as `NetError::Failed`) all fail rather than connect direct. Any other parse failure is still logged and skipped, unchanged.
- `all_proxy` still wins over `https_proxy`: an `https` value in a variable that is never reached (a valid `all_proxy` before it) does not fail anything.

## Why a change of its own

The fix is small and could ride in io-proxy-coroutine-v2, but it is a breaking owner ruling independent of the io-proxy port (it applies to master as is), so it stays separable for review and for the log. It stays active until `coroutine-v2` lands on master, as the other changes of this branch do.

Its delta restates the whole "Proxy URLs" requirement, which io-proxy-coroutine-v2 (percent-decoding, credentials refused at the parse) and proxy-url-redaction (errors showing scheme, host and port only) both modify too, each from master's text and without the other's sentences. The text here composes the three, so fold it last.

## Consumers

Every crate whose transport goes through `Proxy` (all the std clients of the family, and the applications' `NetHost`). A user with an `https://` proxy, in a configuration or in `all_proxy`/`https_proxy`, now gets an error naming the fix instead of a plaintext tunnel; nothing changes for the other schemes. No family crate builds `Proxy` from an `https` URL in its own code or tests.

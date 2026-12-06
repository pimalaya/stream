---
cairn: change
id: proxy-https-refused
status: active
created: 2026-12-06
---

# An `https` proxy URL is refused, and a malformed proxy variable fails

## Why

An `https://` proxy URL means TLS between the client and the proxy, which this crate does not speak. `Proxy::from_url` took `https` as a synonym of `http` and opened a plain HTTP `CONNECT` tunnel, so a `Proxy-Authorization` the user believed encrypted went in clear. Owner ruling, 2026-12-06: an `https` proxy scheme is refused, with or without credentials.

The environment resolution logged at debug and skipped any variable that failed to parse, falling through to the next variable and finally to a direct connection. A typo (`htp://`, `sock5://`, `proxy.corp:3128` with no scheme, an out-of-range port, an `https://` URL the parser rejects, a SOCKS5 user with no password, credentials that do not decode) silently sent the user direct while they had asked for a proxy. The first version of this change made an `https` value fail and kept the skip for the others. Owner ruling, 2026-12-06, "a serious bug": a proxy variable that is set but invalid fails the connection clearly, never falls through to the next variable or to a direct connection. This change widens the `https` rule to every set-but-invalid value.

## What

- `Proxy::from_url` refuses the `https` scheme before anything else of the URL is looked at (host, credentials), with `` proxy url https://proxy:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``. The URL shows through the existing redaction (`url_location`: scheme, host, port), never its credentials. The environment resolution no longer needs to tell this refusal from the other parse failures, so it is a plain error (the private `ProxyTlsUnsupported` type of the first version is gone).
- `Proxy::from_vars` and `Proxy::from_env` return a `Result`, and `Proxy::connect_within` fails the connection with it, so `Proxy::connect`, `Stream::connect_*` and `NetHost::connect` (as `NetError::Failed`) all fail rather than connect direct.
- `from_vars` reads `all_proxy`, `ALL_PROXY`, `https_proxy`, `HTTPS_PROXY` in that order (the precedence of before: `all_proxy` first, lowercase before uppercase; the spelling lookup moved from `env_var` into `from_vars`, so its test seam covers it), an empty value counting as unset as before. The first variable set is the only one read: its value fails the resolution when it is not a proxy URL, or not UTF-8 (`env::var` used to read a non-UTF-8 value as unset, sending the user direct), with `invalid {variable}: {cause}`, the variable as spelled (`invalid HTTPS_PROXY: ...`). The cause is `from_url`'s error, so the value shows through `url_location` only, and a value that does not parse as a URL shows nothing of itself (`invalid all_proxy: parse proxy url: invalid port number`). Nothing is logged for a malformed variable any more: the error carries it.
- Decision: a later variable is never read once one is set. A valid `all_proxy` shadows a malformed `https_proxy` behind it, which is never used, so failing on it would be surprising; the same holds for a valid lowercase spelling before a malformed uppercase one. Conversely, a malformed `all_proxy` fails even when `https_proxy` or `ALL_PROXY` is valid. `no_proxy` (and loopback) still bypass before any variable is read, so a bypassed target connects direct whatever the variables hold.
- The source label of the connect's debug record names the variable as spelled (`source: ALL_PROXY` for an uppercase one, `all_proxy` before).

## Why a change of its own

The fix is small and could ride in io-proxy-coroutine-v2, but it is a breaking owner ruling independent of the io-proxy port (it applies to master as is), so it stays separable for review and for the log. It stays active until `coroutine-v2` lands on master, as the other changes of this branch do.

Its delta restates the whole "Proxy URLs" requirement, which io-proxy-coroutine-v2 (percent-decoding, credentials refused at the parse) and proxy-url-redaction (errors showing scheme, host and port only) both modify too, each from master's text and without the other's sentences. The text here composes the three and replaces proxy-url-redaction's scenario of a malformed variable's debug record (that record no longer exists: the variable fails the connection), so fold it last.

## Consumers

Every crate whose transport goes through `Proxy` (all the std clients of the family, and the applications' `NetHost`). A user with an `https://` proxy, in a configuration or in `all_proxy`/`https_proxy`, now gets an error naming the fix instead of a plaintext tunnel. A user whose first set proxy variable is malformed now gets an error naming the variable and the cause instead of a direct connection: a setup that worked only because the connection went direct (a stale, broken `all_proxy` on a network that needs none) now fails until the variable is fixed or emptied. Nothing changes for an unset or empty variable, nor for a valid one. No family crate builds `Proxy` from an `https` URL in its own code or tests.

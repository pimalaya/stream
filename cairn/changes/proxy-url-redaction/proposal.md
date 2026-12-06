---
cairn: change
id: proxy-url-redaction
status: active
created: 2026-12-06
---

# Proxy URL errors without credentials

## Why

`Proxy::from_url` embedded the raw proxy URL in its errors (a URL that fails to parse, has no host, or names an unsupported scheme), password included, and `Proxy::System` logs that error at debug when `all_proxy` or `https_proxy` is malformed: `htp://alice:pw@proxy:3128` put `alice:pw` in the logs, against the proxy capability's rule that the password stays out of logs. Found by the reviews of 2026-12-06; the leak predates the io-free port.

## What

- A `from_url` error shows the scheme, host and port of the URL only, never its userinfo, path or query, as io-imap's `ImapSessionTransport::from_url` does: ``unsupported proxy scheme `htp` in htp://proxy:3128``, `proxy url socks5: has no host`. A URL that fails to parse shows nothing of itself, only the parser's reason.
- The parsed URL keeps its credentials where the code needs them (`ProxyAuth`), unchanged.
- The variable lookup of the environment resolution moves behind a crate-private `Proxy::from_vars`, so a test can hand it variables without touching the process environment.

## Consumers

Every crate whose transport goes through `Proxy` (all the std clients of the family, and the applications' `NetHost`) stops logging a malformed proxy variable's credentials. Only error and log texts change.

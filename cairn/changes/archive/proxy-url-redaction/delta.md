---
cairn: delta
change: proxy-url-redaction
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: Proxy URLs

A proxy SHALL be namable as a URL. `socks5`, `socks5h` and `socks` mean SOCKS5 and default to port 1080; `http` and `https` mean HTTP `CONNECT` and default to port 8080. Any other scheme SHALL be rejected. A username in the URL SHALL become proxy credentials, the password held as a secret and kept out of `Debug` output and logs. An error about a proxy URL, and so the log of a malformed environment variable, SHALL show its scheme, host and port only, never its userinfo, path or query; a URL that fails to parse SHALL show nothing of itself.

#### Scenario: Credentials in the URL
- GIVEN `socks5://alice:secret@10.0.0.1:1080`
- WHEN it is parsed
- THEN it names a SOCKS5 proxy at that address carrying alice's credentials, and the password never prints

#### Scenario: A malformed variable holding a password
- GIVEN `all_proxy=htp://alice:secret@proxy.corp:3128`
- WHEN a connection is opened through the default proxy
- THEN the variable is skipped, and its debug record reads ``unsupported proxy scheme `htp` in htp://proxy.corp:3128``, without the password

## REMOVED Requirements

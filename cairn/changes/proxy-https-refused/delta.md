---
cairn: delta
change: proxy-https-refused
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: Resolution from the environment

The default proxy SHALL be resolved at connect time, not before, so the decision sees the actual target host.

`all_proxy` SHALL be read first, then `https_proxy`, each in its lowercase spelling before its uppercase one, an empty value counting as unset. A variable that fails to parse SHALL be logged and skipped rather than aborting the connection, falling through to the next source and finally to a direct connection. A variable naming an `https` proxy SHALL NOT be skipped: it SHALL fail the connection, never fall through to a direct one, the user having asked for a proxy.

#### Scenario: A malformed variable
- GIVEN `all_proxy` holding something that is not a proxy URL
- WHEN a connection is opened
- THEN the variable is ignored, and the connect continues through the next source

#### Scenario: An `https` proxy in the environment
- GIVEN `https_proxy=https://alice:secret@proxy.corp:3128` and no `all_proxy`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with `` invalid https_proxy: proxy url https://proxy.corp:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``, and nothing is connected

### Requirement: Proxy URLs

A proxy SHALL be namable as a URL. `socks5`, `socks5h` and `socks` mean SOCKS5 and default to port 1080; `http` means HTTP `CONNECT` and defaults to port 8080. `https` SHALL be rejected, with or without credentials: it means TLS between the client and the proxy, which is not supported, and taking it as plain HTTP would send credentials believed encrypted in clear; the error SHALL say that TLS to the proxy is not supported and that a proxy speaking plain HTTP is named `http://`. Any other scheme SHALL be rejected. A username in the URL SHALL become proxy credentials, the password empty when the URL has none, held as a secret and kept out of `Debug` output and logs. The username and the password SHALL be percent-decoded as UTF-8 before they reach a handshake, so a reserved character a URL must encode authenticates as itself.

Credentials that could never authenticate SHALL fail the parse: a username or a password that does not decode as UTF-8, SOCKS5 credentials outside the 1 to 255 bytes RFC 1929 carries per field (a username without a password included), and an HTTP username holding a colon, which RFC 7617 forbids.

An error about a proxy URL, and so the log of a malformed environment variable, SHALL show its scheme, host and port only, never its userinfo, path or query; a URL that fails to parse SHALL show nothing of itself.

#### Scenario: Credentials in the URL
- GIVEN `socks5://alice:secret@10.0.0.1:1080`
- WHEN it is parsed
- THEN it names a SOCKS5 proxy at that address carrying alice's credentials, and the password never prints

#### Scenario: Percent-encoded credentials
- GIVEN `socks5://al%40ice:p%3Ass@host`
- WHEN it is parsed
- THEN the credentials are the username `al@ice` and the password `p:ss`

#### Scenario: A SOCKS5 username without a password
- GIVEN `socks5://alice@proxy.corp:1080`
- WHEN it is parsed
- THEN it fails with `proxy url socks5://proxy.corp:1080 has invalid SOCKS5 credentials: SOCKS5 password empty (min 1 byte)`

#### Scenario: A malformed variable holding a password
- GIVEN `all_proxy=htp://alice:secret@proxy.corp:3128`
- WHEN a connection is opened through the default proxy
- THEN the variable is skipped, and its debug record reads ``unsupported proxy scheme `htp` in htp://proxy.corp:3128``, without the password

#### Scenario: An `https` proxy URL
- GIVEN `https://alice:secret@proxy:3128`, or `https://proxy:3128`
- WHEN it is parsed
- THEN it fails with `` proxy url https://proxy:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``, without the credentials

## REMOVED Requirements

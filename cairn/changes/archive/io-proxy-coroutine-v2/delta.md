---
cairn: delta
change: io-proxy-coroutine-v2
---

## ADDED Requirements

### Requirement: The tunnel starts at the target's first byte

A proxy handshake SHALL consume nothing past the proxy's reply: the bytes the proxy relays from the target, even in the same segment as its reply, SHALL be the first the connected stream reads. The handshakes SHALL be io-proxy's coroutines, run inside the connect with io-proxy's blocking pump on the socket connected to the proxy, under the connect's deadlines.

#### Scenario: A greeting in the segment of the reply
- GIVEN an HTTP or SOCKS5 proxy writing its success reply and the target's greeting in one write
- WHEN `NetHost` connects through it and reads the stream
- THEN the read gets the greeting

## MODIFIED Requirements

### Requirement: Proxy URLs

A proxy SHALL be namable as a URL. `socks5`, `socks5h` and `socks` mean SOCKS5 and default to port 1080; `http` and `https` mean HTTP `CONNECT` and default to port 8080. Any other scheme SHALL be rejected. A username in the URL SHALL become proxy credentials, the password empty when the URL has none, held as a secret and kept out of `Debug` output and logs. The username and the password SHALL be percent-decoded as UTF-8 before they reach a handshake, so a reserved character a URL must encode authenticates as itself.

Credentials that could never authenticate SHALL fail the parse, the error naming the proxy by its scheme, host and port and the cause, never the credential: a username or a password that does not decode as UTF-8, SOCKS5 credentials outside the 1 to 255 bytes RFC 1929 carries per field (a username without a password included), and an HTTP username holding a colon, which RFC 7617 forbids.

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

## REMOVED Requirements

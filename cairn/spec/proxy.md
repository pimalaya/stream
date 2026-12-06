---
cairn: spec
capability: proxy
status: current
---

# Proxy

How a connection reaches its target: directly, through a SOCKS5 proxy, through an HTTP `CONNECT` proxy, or through whatever the environment names. Every transport funnels through the same connect, so proxy support is uniform across IMAP, SMTP, HTTP and any protocol added later.

### Requirement: Tunnels only

A proxy SHALL be used as a tunnel: the target host and port stay opaque to it, TLS still terminates at the target, and certificate validation stays bound to the target host.

Plaintext HTTP forward proxying (absolute-URI request lines) SHALL NOT be supported. It would leak proxy awareness into the HTTP layer, and every Pimalaya HTTP backend is HTTPS.

SOCKS5 SHALL carry the hostname to the proxy rather than an address resolved locally (`socks5h` semantics), so a target only the proxy can resolve still connects.

### Requirement: Target hosts

The target SHALL be a hostname or an IP literal. An IPv6 literal SHALL be taken with or without the brackets a URL writes around it: it reaches a SOCKS5 proxy as an address, an HTTP proxy between brackets, and a direct connection bare.

A target an HTTP `CONNECT` request cannot carry (anything outside a registered name or an IP literal, a space or a line break included) SHALL fail the connect before anything is written to the proxy. A target a SOCKS5 request cannot carry (an empty name, or one over 255 bytes) SHALL fail the same way.

A proxy that ends the stream before its handshake is complete SHALL fail the connect, never hand back a stream.

#### Scenario: A bracketed IPv6 target
- GIVEN the target `[2001:db8::1]`, as a URL writes it
- WHEN the connection goes through a SOCKS5 proxy
- THEN the proxy is asked for the address `2001:db8::1`, not for a domain name

#### Scenario: A target holding a line break
- GIVEN a target host holding a line break
- WHEN the connection goes through an HTTP proxy
- THEN the connect fails and the proxy has received nothing

### Requirement: Resolution from the environment

The default proxy SHALL be resolved at connect time, not before, so the decision sees the actual target host. A target that `no_proxy` or the loopback rule bypasses (see Bypass) SHALL connect directly without the proxy variables being read.

`all_proxy` SHALL be read first, then `https_proxy`, each in its lowercase spelling before its uppercase one, an empty value counting as unset. The first variable set SHALL be the only one read: a later one SHALL be neither used nor checked, even when it is malformed. When none is set, the connection SHALL go direct.

A variable that is set but whose value is not a proxy URL SHALL fail the connection, never fall through to the next variable or to a direct connection: a user who set a proxy variable asked for a proxy, and a typo SHALL NOT silently bypass it. This covers every value the proxy URL parse rejects (an unknown scheme, a value with no scheme, an out-of-range port, an `https` proxy, credentials that could never authenticate) and a value that is not UTF-8. The error SHALL name the variable as it was spelled (`invalid all_proxy`, `invalid HTTPS_PROXY`) and the cause, showing the value only through the redaction of proxy URL errors (scheme, host and port), never its credentials.

#### Scenario: A malformed variable
- GIVEN `all_proxy=htp://proxy.corp:3128` and `https_proxy=http://proxy.corp:3128`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with ``invalid all_proxy: unsupported proxy scheme `htp` in htp://proxy.corp:3128``, and nothing is connected, neither through `https_proxy` nor directly

#### Scenario: A value with no scheme
- GIVEN `https_proxy=proxy.corp:3128` and no `all_proxy`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with ``invalid https_proxy: proxy url without a `scheme://` has no host``, the URL parser reading `proxy.corp` as a scheme

#### Scenario: An out-of-range port
- GIVEN `all_proxy=http://alice:secret@proxy.corp:99999`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with `invalid all_proxy: parse proxy url: invalid port number`, without the credentials

#### Scenario: An `https` proxy in the environment
- GIVEN `https_proxy=https://alice:secret@proxy.corp:3128` and no `all_proxy`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with `` invalid https_proxy: proxy url https://proxy.corp:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``, and nothing is connected

#### Scenario: Credentials that cannot authenticate
- GIVEN `all_proxy=socks5://alice@proxy.corp:1080`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with `invalid all_proxy: proxy url socks5://proxy.corp:1080 has invalid SOCKS5 credentials: SOCKS5 password empty (min 1 byte)`

#### Scenario: An empty variable
- GIVEN `all_proxy` set to the empty string and `https_proxy=http://proxy.corp:3128`
- WHEN a connection is opened through the default proxy
- THEN the empty `all_proxy` counts as unset, and the connection goes through `proxy.corp:3128`

#### Scenario: A valid variable before a malformed one
- GIVEN `all_proxy=socks5://proxy.corp` and `https_proxy=htp://proxy.corp:3128`
- WHEN a connection is opened through the default proxy
- THEN the connection goes through the SOCKS5 proxy, `https_proxy` never read

#### Scenario: A malformed lowercase spelling before a valid uppercase one
- GIVEN `all_proxy=sock5://proxy.corp` and `ALL_PROXY=socks5://proxy.corp`
- WHEN a connection is opened through the default proxy
- THEN the connect fails with ``invalid all_proxy: unsupported proxy scheme `sock5` in sock5://proxy.corp``, the lowercase spelling being the variable set first

### Requirement: Bypass

Loopback targets SHALL always bypass the proxy, a proxy having no way to reach the caller's own machine. Beyond those, `no_proxy` SHALL bypass a target when an entry matches it exactly or as a domain suffix, and `*` SHALL bypass everything.

#### Scenario: A suffix entry
- GIVEN `no_proxy=example.com`
- WHEN `mail.example.com` is the target
- THEN the connection goes direct

### Requirement: Proxy URLs

A proxy SHALL be namable as a URL. `socks5`, `socks5h` and `socks` mean SOCKS5 and default to port 1080; `http` means HTTP `CONNECT` and defaults to port 8080. A port the URL names SHALL be the port reached, the scheme's own default included: `http://proxy:80` reaches port 80, though the URL parser drops a port equal to its scheme's default. `https` SHALL be rejected, with or without credentials: it means TLS between the client and the proxy, which is not supported, and taking it as plain HTTP would send credentials believed encrypted in clear; the error SHALL say that TLS to the proxy is not supported and that a proxy speaking plain HTTP is named `http://`. Any other scheme SHALL be rejected. A username in the URL SHALL become proxy credentials, the password empty when the URL has none, held as a secret and kept out of `Debug` output and logs. The username and the password SHALL be percent-decoded as UTF-8 before they reach a handshake, so a reserved character a URL must encode authenticates as itself.

Credentials that could never authenticate SHALL fail the parse: a username or a password that does not decode as UTF-8, SOCKS5 credentials outside the 1 to 255 bytes RFC 1929 carries per field (a username without a password included), and an HTTP username holding a colon, which RFC 7617 forbids.

An error about a proxy URL, and so the error of a malformed environment variable, SHALL show its scheme, host and port only, never its userinfo, path or query. A URL with no host SHALL show its scheme only when it is a proxy scheme (`socks5:`), else ``without a `scheme://` ``: a value written without a scheme, such as `alice:secret@proxy:3128`, parses with its username as the scheme. A URL that fails to parse SHALL show nothing of itself.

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
- THEN the connect fails with ``invalid all_proxy: unsupported proxy scheme `htp` in htp://proxy.corp:3128``, without the password

#### Scenario: An `https` proxy URL
- GIVEN `https://alice:secret@proxy:3128`, or `https://proxy:3128`
- WHEN it is parsed
- THEN it fails with `` proxy url https://proxy:3128 asks for TLS to the proxy, which is not supported: a proxy speaking plain HTTP is named `http://` ``, without the credentials

#### Scenario: An explicit default port
- GIVEN `http://proxy.corp:80`
- WHEN it is parsed
- THEN it names an HTTP proxy on port 80, where `http://proxy.corp` names port 8080

### Requirement: The tunnel starts at the target's first byte

A proxy handshake SHALL consume nothing past the proxy's reply: the bytes the proxy relays from the target, even in the same segment as its reply, SHALL be the first the connected stream reads. The handshakes SHALL be io-proxy's coroutines, run inside the connect with io-proxy's blocking pump on the socket connected to the proxy, under the connect's deadlines.

#### Scenario: A greeting in the segment of the reply
- GIVEN an HTTP or SOCKS5 proxy writing its success reply and the target's greeting in one write
- WHEN `NetHost` connects through it and reads the stream
- THEN the read gets the greeting

---
cairn: spec
capability: net
status: current
---

# Net

The blocking std answers to io-free's network requests, under the `net` feature. A protocol crate on io-free opens no socket: its coroutines ask to connect, to upgrade to TLS, to read, to write and to close, and the application answers. `NetHost` is that answer, so a protocol crate declares no TLS feature and the application picks the provider here. A stream is a plain socket, TCP or Unix-domain, secured in place when asked: under Rustls the session sits beside the socket, ciphering each write and deciphering each read, under Native TLS it owns the socket, and either way the handle the coroutine holds never changes.

### Requirement: io-free network answers

Under the `net` feature, `NetHost` SHALL answer the io-free network requests for a blocking std application, one public method per request: `connect`, `tls_upgrade`, `read`, `write` and `close`.

- `connect` opens TCP through the proxy of its profile, implicit TLS with the provider the TLS of its profile picks, or a Unix-domain socket, and returns a new handle; handles count from 0.
- `tls_upgrade` secures a plain TCP stream in place under the same handle, refusing a host other than the one the stream connected to and any stream that is not plain TCP.
- `read` deciphers when the stream is secured; under a timeout, the one the read asks or else the host's read deadline, a socket read that waits longer answers `NetError::TimedOut`.
- `write` sends every byte, ciphered when secured, before returning.
- The ALPN list of each handshake is the one its request names, under Rustls and Native TLS alike; the one in `Tls` is ignored.
- A timeout passing answers `NetError::TimedOut`; every other failure keeps its source chain inside `NetError::Failed`.

### Requirement: One answer per network request

`NetHost::answer` SHALL answer each request of io-free's network group with the method matching it, and SHALL remove a stream's read buffer when it answers its close.

#### Scenario: A stream closed
- GIVEN a stream whose read buffer holds unread bytes
- WHEN `answer` answers its close
- THEN the socket is closed and the buffer is gone

### Requirement: Network settings per profile

`NetHost` SHALL hold one TLS configuration and one proxy per `NetProfile`, those given to `new` as profile 0. A connection SHALL go through the proxy of its profile and, over implicit TLS, be secured with that profile's TLS; a STARTTLS upgrade SHALL use the TLS of the profile its stream was opened with. A connection naming a profile the host does not hold SHALL fail.

#### Scenario: Two trusts on one host
- GIVEN a host whose profile 0 trusts the system roots and whose profile 1 trusts a private CA
- WHEN it connects to a server holding a certificate of that CA, once with each profile
- THEN the connection of profile 1 succeeds and the one of profile 0 fails

#### Scenario: Unknown profile
- WHEN a connection names a profile the host was never given
- THEN it fails before opening any socket

### Requirement: A zero read timeout reads without blocking

`NetHost::read` asking a zero timeout SHALL hand the plaintext a TLS session already holds, else read the socket without blocking, and SHALL answer `NetError::TimedOut` at once when nothing came, arming no socket timeout. The socket SHALL block again once the read is answered. When its blocking mode (or, for a non-zero timeout, its timeout) cannot be restored, the read SHALL be answered as it came, its bytes kept, and the stream SHALL be dropped, its next request failing.

#### Scenario: An idle connection probed
- GIVEN a TLS stream whose server sent nothing since the handshake
- WHEN a coroutine reads it a hundred times with a zero timeout
- THEN each read answers `TimedOut`, all of them within 50 ms, and the next blocking read gets the server's reply

### Requirement: Connect and write deadlines

`NetHost` SHALL hold a connect timeout and a write timeout for all its profiles, both `None` by default, set by `set_connect_timeout` and `set_write_timeout`. Under a connect timeout, each socket operation of opening a stream SHALL wait that long at most: the TCP connect to each address the name resolves to, the connect and the handshake of a proxy, and the TLS handshake of an implicit TLS endpoint and of `tls_upgrade`, under each TLS provider. The socket SHALL lose those timeouts once the stream is open or secured; when it cannot, the request SHALL be answered as it came and the stream dropped, its next request failing. Under a write timeout, each socket write of `write` SHALL wait that long at most, the timeout removed after under the same rule, and a write timing out SHALL drop its stream. Under rustls, the records a session sends while `read` reads (an alert refusing a TLS 1.2 renegotiation) SHALL wait the write timeout too, a write failing there dropping the stream; rustls holds a key update back for the next write, and native-tls writes as its platform library decides. A timeout passing SHALL answer `NetError::TimedOut`, and a zero timeout SHALL stand for the shortest a socket takes. Without timeouts, connects and writes SHALL wait as long as the peer takes. The connect timeout bounds each address apart, so a name resolving to several addresses may take it once per address. The name resolution and the connect of a Unix-domain socket are not bounded, std offering no timeout for either: only the system resolver's own timeouts end a resolution.

#### Scenario: A server that never answers the ClientHello
- GIVEN a host with a connect timeout of 100 ms
- WHEN it connects to a TLS endpoint that accepts the connection and sends nothing
- THEN the connect answers `TimedOut` within seconds, not when the server closes

#### Scenario: A TLS read writing to a peer that reads nothing
- GIVEN a host with a write timeout of 100 ms and a rustls stream whose peer reads nothing, its socket buffers full
- WHEN a read processes a record the session must answer
- THEN the read answers `TimedOut` within seconds and the stream is dropped, its next request failing

#### Scenario: A peer that stops reading
- GIVEN a host with a write timeout of 100 ms and a stream whose peer reads nothing
- WHEN it writes 64 MiB
- THEN the write answers `TimedOut` and the stream's next write fails

#### Scenario: A stream opened under a deadline
- GIVEN a host with a connect timeout of 100 ms
- WHEN its stream is read with no timeout and the reply comes 300 ms later
- THEN the read gets the reply

### Requirement: Read deadline

`NetHost` SHALL hold a read timeout for all its profiles, `None` by default, set by `set_read_timeout`. A read asking no timeout, through `read` or `answer`, SHALL take it: each socket read SHALL wait that long at most, then answer `NetError::TimedOut`, the socket losing the timeout after under the restore rule of a read. A read asking a timeout SHALL keep its own, a zero one still reading without blocking. A zero read timeout SHALL stand for the shortest a socket takes. Without it, a read asking none SHALL wait as long as the peer takes.

#### Scenario: A silent server
- GIVEN a host with a read timeout of 100 ms and a stream whose peer sends nothing
- WHEN a coroutine reads it with no timeout, through `answer`
- THEN the read answers `TimedOut` within seconds

#### Scenario: A zero-timeout read
- GIVEN a host with a read timeout of 100 ms and an idle stream
- WHEN it is read 100 times with a zero timeout
- THEN every read answers `TimedOut` at once, the 100 under 50 ms

### Requirement: A write of any size

`write` SHALL send every byte whatever its size, under Rustls feeding the session what it takes and sending its records in turn.

#### Scenario: A write larger than the session buffers
- GIVEN an implicit TLS stream under Rustls
- WHEN a coroutine writes 1 MiB
- THEN the write succeeds and the server reads the 1 MiB whole

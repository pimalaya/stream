---
cairn: delta
change: connect-and-write-deadlines
---

## ADDED Requirements

### Requirement: Connect and write deadlines

`NetHost` SHALL hold a connect timeout and a write timeout for all its profiles, both `None` by default, set by `set_connect_timeout` and `set_write_timeout`. Under a connect timeout, each socket operation of opening a stream SHALL wait that long at most: the TCP connect to each address the name resolves to, the connect and the handshake of a proxy, and the TLS handshake of an implicit TLS endpoint and of `tls_upgrade`, under each TLS provider. The socket SHALL lose those timeouts once the stream is open or secured; when it cannot, the request SHALL be answered as it came and the stream dropped, its next request failing. Under a write timeout, each socket write of `write` SHALL wait that long at most, the timeout removed after under the same rule, and a write timing out SHALL drop its stream. A timeout passing SHALL answer `NetError::TimedOut`. Without timeouts, connects and writes SHALL wait as long as the peer takes.

#### Scenario: A server that never answers the ClientHello
- GIVEN a host with a connect timeout of 100 ms
- WHEN it connects to a TLS endpoint that accepts the connection and sends nothing
- THEN the connect answers `TimedOut` within seconds, not when the server closes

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

## MODIFIED Requirements

## REMOVED Requirements

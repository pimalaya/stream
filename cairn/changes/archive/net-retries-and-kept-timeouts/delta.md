---
cairn: delta
change: net-retries-and-kept-timeouts
---

## ADDED Requirements

### Requirement: Socket operations run again (net)

A socket operation of `NetHost` that a signal interrupted (`io::ErrorKind::Interrupted`) SHALL run again: the reads of plain, rustls and native-tls streams, the writes and flushes of plain and rustls streams, each step of a rustls handshake.

A read under a timeout, the one it asks or the host's, SHALL take a monotonic deadline at its start, shared by every socket read of the request. A socket answering not ready (`WouldBlock` or `TimedOut`) before that deadline SHALL be read again for the time left, after a pause of 1 ms doubling up to 250 ms and never longer than the time left; at or past the deadline the read SHALL answer `NetError::TimedOut`. Under a write timeout each socket write and flush of a plain or rustls stream, and under a connect timeout each step of a rustls handshake, SHALL take its own deadline the same way, so a write that progresses never runs out. No byte SHALL be sent twice: a plain write resumes after the bytes its socket took, and a rustls session keeps the records it has not sent.

Without a timeout a socket not ready SHALL NOT be asked again, its failure answered as it came; a zero-timeout read SHALL answer `NetError::TimedOut` at once.

A native-tls write SHALL NOT be run again on a socket not ready: native-tls documents no rule for repeating a write its socket refused, so it fails as it came, a timeout dropping the stream; std's `write_all` runs an interrupted one again. A native-tls handshake is not run again either.

#### Scenario: A read interrupted by a signal
- GIVEN a stream read under a timeout
- WHEN the socket read answers `Interrupted`, then bytes
- THEN the read answers the bytes

#### Scenario: A socket not ready before the deadline
- GIVEN a stream read under a timeout of 5 s
- WHEN the socket answers not ready at once, twice, then bytes
- THEN the read answers the bytes, each further attempt waiting the time left at most

#### Scenario: A socket not ready until the deadline
- GIVEN a stream read under a timeout of 40 ms
- WHEN the socket answers not ready every time
- THEN the read answers `TimedOut` once 40 ms have passed, not before

### Requirement: Socket timeouts set only when they change (net)

`NetHost` SHALL remember the read and write timeouts the socket of each stream carries, and SHALL set one only when a request wants another: a read its read timeout, a write, a handshake and what a TLS session sends while reading its write timeout. No request SHALL remove a timeout once answered; a request asking none SHALL remove the one its socket carries before it runs. A zero-timeout read SHALL leave both timeouts as they are. A TCP socket opened under a connect timeout SHALL be given it as its read and write timeouts, whatever its proxy left on it. A timeout that cannot be set SHALL fail the request.

#### Scenario: A timeout kept, then removed
- GIVEN a stream read with a timeout of 100 ms, which timed out
- WHEN it is read with a zero timeout, then with none once the peer wrote
- THEN its socket still carries the 100 ms after the zero-timeout read, and none after the last

#### Scenario: Two timeouts in turn
- GIVEN a stream whose peer sends nothing
- WHEN it is read with a timeout of 50 ms, then 400 ms, then 50 ms
- THEN each read answers `TimedOut` after its own timeout

#### Scenario: A read asking none after one asking a timeout
- GIVEN a stream read with a timeout of 50 ms, which timed out
- WHEN it is read with no timeout and the peer writes 300 ms later
- THEN the read gets the bytes

### Requirement: One rustls configuration per profile (tls)

Under rustls, `NetHost` SHALL build the client configuration of a profile (crypto provider, trust, client certificate) at its first handshake offering a given ALPN list, and SHALL share it with the next handshakes of that profile offering the same list, so the TLS sessions it remembers are resumed between the connections of one host and the platform verifier is built once. `NetHost::set_profile` SHALL drop the configurations of the profile it sets: a server or client certificate file changed on disk is read again only after it. A configuration failing to build is not kept, the next handshake building it again.

Under native-tls the connector is built, and the files read, at each handshake, as `Stream` does under both providers.

#### Scenario: Two handshakes of one profile
- GIVEN a host and one of its profiles
- WHEN two handshakes of that profile offer the same ALPN list
- THEN both run on the same configuration, where a third offering another list, or one following `set_profile`, runs on its own

## MODIFIED Requirements

### Requirement: A zero read timeout reads without blocking (net)

The restore rule covers the blocking mode alone, a non-zero timeout being restored no more: "When its blocking mode cannot be restored, the read SHALL be answered as it came, its bytes kept, and the stream SHALL be dropped, its next request failing." The read SHALL NOT ask again a socket that is not ready, nor change the timeouts its socket carries.

### Requirement: Connect and write deadlines (net)

The socket no longer loses the connect timeout once the stream is open or secured, nor the write timeout once written: neither bounds a later request, each request setting the timeout it wants (see "Socket timeouts set only when they change"). Under native-tls, what the platform library writes while a read reads SHALL wait the write timeout too, a write timing out there being a socket not ready to the read.

### Requirement: Read deadline (net)

The socket no longer loses the read timeout after the read.

### Requirement: Network settings per profile (net)

Under rustls, the handshakes of one profile share one configuration per ALPN list (see tls, "One rustls configuration per profile").

## REMOVED Requirements

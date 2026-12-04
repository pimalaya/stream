---
cairn: delta
change: io-free-host
---

# Delta

## ADDED Requirements

### Requirement: io-free network answers

Under the `net` feature, `NetHost` answers the io-free network requests for a blocking std application, one public method per request: `connect`, `tls_upgrade`, `read`, `write` and `close`, plus `adopt`.

- `connect` opens TCP through the configured proxy, implicit TLS with the provider `Tls` picks, or a Unix-domain socket, and returns a new handle; handles count from 0.
- `tls_upgrade` secures a plain TCP stream in place under the same handle, refusing a host other than the one the stream connected to and any stream that is not plain TCP.
- `read` deciphers when the stream is secured; with a timeout, a socket read that waits longer answers `NetError::TimedOut`.
- `adopt` takes a stream the application opened, under a new handle; a TLS upgrade of it is refused and a read timeout is not enforced on it.
- `write` sends every byte, ciphered when secured, before returning.
- The ALPN list of each handshake is the one its request names, under Rustls and Native TLS alike; the one in `Tls` is ignored.
- Every failure keeps its source chain inside `NetError::Failed`.

## MODIFIED Requirements

## REMOVED Requirements

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added the `net` feature and `net::NetHost`, the blocking answers to the io-free network requests (connect, TLS upgrade, read, write, close), so a protocol crate on io-free declares no TLS feature and the application picks the provider here.

  A read asking a zero timeout takes what is already there, the plaintext a TLS session holds first, then the socket read without blocking, and answers `TimedOut` at once otherwise, as io-free asks; it arms no socket timeout, which the kernel would round up to a timer tick. When the socket cannot be put back to blocking after a read, the bytes read still reach the coroutine and the stream is dropped, its next request failing.

  A write of any size goes through under Rustls, the session fed what it takes and its records sent in turn.

  A socket operation a signal interrupted runs again, and a socket not ready before its deadline is asked again for the time left after a short pause, as `Stream` does, so neither is taken for a failure or a timeout; a Native TLS write is left as it came. Without a timeout a socket not ready still fails, and a zero-timeout read still answers at once.

  A socket keeps the timeout of its last request, set again only when the next one asks another.

  Under Rustls the handshakes of one profile share one configuration per ALPN list, so TLS sessions are resumed between the connections of one host; a certificate file changed on disk is read again only after `set_profile`.

- Added network settings per profile to `NetHost`: `connect` takes the `NetProfile` io-free's `NetConnect` names, `set_profile` gives a profile its TLS and proxy (`new` sets profile 0), and a STARTTLS upgrade uses the TLS of the profile its stream opened with, so the backends of one application each connect with the settings of their own configuration.
- Added `NetHost::set_connect_timeout` and `NetHost::set_write_timeout`, host-wide, both off by default. The connect timeout bounds each socket operation of opening a stream: the TCP connect to each resolved address, the connect and handshake of a proxy, and the TLS handshake of a TLS endpoint or of `tls_upgrade`, Rustls and Native TLS alike. The write timeout bounds each socket write of `write`. A timeout passing answers `NetError::TimedOut`, so a server that accepts and never answers the ClientHello, or a peer that stops reading, no longer blocks a client for ever.

  Neither timeout bounds a later request. A write timing out has sent an unknown part of its bytes, so its stream is dropped. Under Rustls, a record the session sends while a read reads (an alert refusing a TLS 1.2 renegotiation) waits the write timeout too, and a write failing there drops the stream; so does what the platform library writes while reading under Native TLS, a write timing out there failing the read. The connect timeout applies to each resolved address apart; name resolution, bounded only by the system resolver's own timeouts, and Unix-domain connects take no timeout.

- Added `NetHost::set_read_timeout`, host-wide, off by default: the deadline of a read asking no timeout, through `read` or `answer`, answering `NetError::TimedOut` once it passes. The family's protocol coroutines read with no timeout and leave the deadline to their host, so a host sets it once instead of rewriting each read. A read asking its own timeout keeps it, and a zero one still reads without blocking.
- Added `NetHost::answer`, answering one request of io-free's network group with the method matching it and forgetting a stream's read buffer when it closes, so a vocabulary embedding the group as `Net(group io_free::net_group)` answers it in one arm.
- Added the `process` feature and `process::ProcessHost`, the blocking answer to io-free's `ProcessExec` (a secret command, a sendmail): `exec` runs a program to its end and gives its exit code, standard output and standard error. A program given input reads it from a pipe; one given none reads the terminal when `terminal` is set and there is one, else nothing. A program failing to start is reported with no exit code and the reason on its standard error.

- Added the `fs` feature and `fs::FsHost`, the blocking answers to io-free's filesystem requests over std::fs, one method per request and `answer` for the whole group, so io-maildir, io-vdir and io-mbox share one driver.

  `FsHost::hold` keeps a file open and routes through that descriptor every read, write, truncation, sync, copy, removal and rename on a path leading to the file, however spelled, until `FsHost::release`, so a classic POSIX fcntl lock taken on it is not released by a request opening and closing the file; `FsHost::path_meta` still reads the path itself. A held file is known by its identity (device and inode on Unix, volume and file index elsewhere, through `same-file`). The path it was held at never reaches another file: once another program renamed, removed or replaced the file, every request on that path fails as `FsError::Replaced`, so a write under a lock never lands in a file nobody locked; a rename by the host carries the held path along, and any other path the file left answers what is there now. A file standing where a directory is expected answers `NotFound`, and a file copied onto itself is refused instead of emptied.

  A directory read gives a symbolic link to nothing as `FsKind::Missing` with `link` set, and an entry renamed or removed between the listing and the reading of its kind, a link included, as `FsKind::Missing` with `link` unset, so a Maildir reader skips a dangling link but lists again for a symbolic link another program just renamed.

- Added the `time` feature and `time::TimeHost`, the answers to io-free's `TimeNow` (a monotonic clock from the host's creation) and `TimeSleep`, interruptible from another thread through a shared flag (`TimeHost::interruptible`), with `answer_now` and `answer_sleep`; an interruptible sleep runs to a deadline, so its steps never add up their oversleep.
- Added the `random` feature and `random::RandomHost`, the answer to io-free's `RandomBytes`: `bytes` draws exactly the bytes asked from the operating system's secure source, a failure of that source answered as `RandomError::Failed` keeping its cause, with `answer_bytes`. The feature takes `getrandom` as an optional dependency.

### Changed

- Raised the minimum Rust version to 1.92, the single MSRV of the Pimalaya family.
- **BREAKING**: Made `proxy::Proxy::from_url` refuse an `https://` proxy URL, with or without credentials, instead of taking it as plain HTTP `CONNECT`: `https` means TLS between the client and the proxy, which this crate does not speak, so a `Proxy-Authorization` believed encrypted went in clear. The error names the proxy by its scheme, host and port only and says that a proxy speaking plain HTTP is named `http://`.
- **BREAKING**: Made `proxy::Proxy::System` fail the connection when the first proxy variable set in the environment is invalid, instead of logging it at debug and going on to the next variable and finally to a direct connection, so a typo (`htp://`, `sock5://`, `proxy.corp:3128` with no scheme, an out-of-range port, an `https://` proxy, credentials that could never authenticate, a value that is not UTF-8) no longer silently bypasses the proxy the user asked for. The error names the variable as spelled and the cause (``invalid all_proxy: unsupported proxy scheme `htp` in htp://proxy.corp:3128``), showing the proxy by its scheme, host and port only, never its credentials. The precedence is unchanged (`all_proxy` before `https_proxy`, lowercase before uppercase, an empty value counting as unset, `no_proxy` and loopback bypassing first), and only the first variable set is read: a valid `all_proxy` still shadows a malformed `https_proxy`.
- Moved to io-proxy's io-free coroutines (taken by a git pin until io-proxy v1.0.0 is published): `proxy::Proxy` runs the SOCKS5 and HTTP `CONNECT` handshakes through io-proxy's blocking pump, under the same connect, read and write deadlines and the same error contexts. The socket still starts at the target's first byte, the pump reading one byte at a time.

  A proxy closing the stream mid-handshake now fails with the handshake's own end-of-stream error (`SOCKS5 connect failed: reached unexpected EOF`, `HTTP CONNECT failed: reached unexpected EOF`) under the same context, instead of an `UnexpectedEof` I/O error.

### Fixed

- Fixed `proxy::Proxy::from_url` errors printing the whole proxy URL, password included, which the default proxy logged at debug for a malformed `all_proxy` or `https_proxy`. An error now shows the scheme, host and port of the URL only, and nothing of a URL that fails to parse.

- Fixed `proxy::Proxy::from_url` sending the username and the password of a proxy URL percent-encoded, so a credential holding a reserved character (`al%40ice` for `al@ice`) never authenticated. Both are now percent-decoded as UTF-8, and a URL whose credentials could never authenticate fails to parse, the error naming the proxy and the cause, never the credential: a credential that does not decode, SOCKS5 credentials outside the 1 to 255 bytes of RFC 1929 (`socks5://user@host`, with no password, included, where the connect used to send an empty password), an HTTP username holding a colon.

- Fixed `proxy::Proxy::from_url` reaching port 8080 for a proxy URL naming its scheme's default port, `http://proxy:80`, the URL parser having dropped that port as the default. An explicit port is now the port reached; a URL naming none still defaults to 8080 for `http` and 1080 for SOCKS5.

## [0.4.1] - 2026-11-21

### Changed

- Moved to io-proxy 0.3, naming its `std` feature for the blocking proxy client.

## [0.4.0] - 2026-11-13

### Added

- Added `tls::TlsClient` and `Tls::client`, the certificate presented when the server asks for one (mutual TLS).

  Under native-tls the key must be PKCS#8, rustls also reads PKCS#1 and SEC1.

### Changed

- Moved `Tls::cert` to `Tls::server`, a `tls::TlsServer` holding the `cert`. **Breaking.**

  `cert: Some(path)` becomes `server: Some(TlsServer { cert: path })`.

## [0.3.2] - 2026-11-13

### Changed

- Changed the io-proxy requirement to 0.2.

  Its types stay out of the public API. An IPv6 target now goes between brackets in the `CONNECT` request of an HTTP proxy.

### Fixed

- Fixed `proxy::Proxy::connect` taking a bracketed IPv6 target for a hostname.

  A SOCKS5 proxy received it as a domain name, and a direct connection failed to resolve it.

### Security

- Fixed `proxy::Proxy::connect` writing a target host holding a line break or a space into the `CONNECT` request of an HTTP proxy.

  Such a target now fails the connect before anything is written.

## [0.3.1] - 2026-11-03

### Changed

- Changed the minimum Rust version to 1.89.

- Changed the io-proxy requirement to 0.1.1, which replaced the base64 crate with base64-codec.

### Security

- Raised the rustls requirement to 0.23.46, fixing RUSTSEC-2026-0346 to RUSTSEC-2026-0349.

## [0.3.0] - 2026-08-15

### Added

- Added `retry::Retry`, what a stream does when a read or a write reports it is not ready: `Never` hands the failure back untouched, `Until(Duration)` retries until that long passes without progress and then fails with `TimedOut`. Streams open with `Retry::default()`, which is `Until` the new `retry::DEFAULT_TIMEOUT` of one minute.

  A blocking socket is not supposed to report `EAGAIN`, yet callers do see one surface mid-exchange, macOS especially and the more readily the longer the exchange runs. Every protocol crate above was ending its exchange there, on a stream that was merely not ready yet: himalaya#731 and himalaya#732 are the same bare `Resource temporarily unavailable (os error 35)` reported from an IMAP `SORT` fallback and from a slow `AUTHENTICATE`, and every client arming a read deadline of its own was building the same failure in on purpose. The strategy is the only thing a caller chooses, `Read` and `Write` honoring it without a method of their own to call.

- Added `stream::TcpConnectOptions`, `stream::TlsConnectOptions` and `stream::UnixConnectOptions`, one per transport, each holding what that transport has and nothing more: a proxy where there is one to route through, TLS settings where there is a session to secure, and the retry strategy everywhere. All public fields with a `Default`, the shape the io- protocol crates already use for their own options.

### Changed

- `Read` and `Write` on `Stream` now honor the stream's retry strategy. **Behaviour change.**

  Reads, writes and flushes retry `EAGAIN`, `EINTR` and the Windows spelling of an expired deadline, pausing from one millisecond up to 250 between attempts and logging the raw errno of each at debug level. Each call carries its own budget, so a slow but progressing transfer never runs out, and the `write_all` std builds on `write` inherits the whole thing. Exhausting the budget yields `TimedOut` with a message saying so, in place of the raw errno callers used to surface. A caller that wants the not-ready failures for itself, a watcher polling a shutdown flag between IDLE keep-alives being the usual case, selects `Retry::Never`.

- Opening a stream now arms a socket read deadline matching its retry strategy, one minute by default. **Behaviour change.**

  Without it the budget would not be enforceable: a server that goes silent on an otherwise healthy connection blocks the caller in `read` forever, which is where the deadline turns the silence into a retry the budget can count. A caller arming a shorter one of its own keeps it, and only gets more wakeups.

- `Stream::connect_tcp`, `Stream::connect_tls` and `Stream::connect_unix` take their transport's options struct. **Breaking.**

  `connect_tls(&host, port, &tls)` becomes `connect_tls(&host, port, TlsConnectOptions { tls, ..Default::default() })`, and the proxy that only the builder could set is now a field beside it. A caller with nothing to say passes the default options and gets the ambient proxy and the default strategy.

- `Stream::retry` is a public field, replacing a setter. **Breaking.**

  Assigning `Retry::Never` is how a caller takes the not-ready failures back mid-connection, which is the only such switch the org makes. Assigning a different `Retry::Until` changes the budget alone: the deadline was armed at connect time, so a caller wanting a matching one calls `set_read_timeout` beside it rather than having a setter re-arm the socket behind its back.

- `Stream::set_nonblocking` no longer touches the retry strategy, and takes `&self` again. A caller reaching for non-blocking mode assigns `Retry::Never` beside it, the two settings being contradictory: it wants the `WouldBlock` failures a strategy would spend its whole budget hiding.

- Renamed `StreamStd` to `stream::Stream`, and dropped the `Stream` prefix from the rest of the public types: `StreamRetry` is `retry::Retry`, `DEFAULT_RETRY_TIMEOUT` is `retry::DEFAULT_TIMEOUT`, and the options structs are `stream::TcpConnectOptions`, `stream::TlsConnectOptions` and `stream::UnixConnectOptions`. **Breaking.**

  The crate name and the module path already namespace what these hold, which is why `Proxy` and `Tls` never carried a prefix either. Consumers import `pimalaya_stream::stream::Stream`, aliasing it where a `Stream` of their own is already in scope.

- Moved `Retry` and `DEFAULT_TIMEOUT` to a `retry` module of their own, with the loop honoring them. **Breaking.**

  The stream module carried two subjects: the transport it exists for, and the policy its reads and writes run under. The loop stays a method on `Stream`, running an operation being the job of the thing holding the socket, but it is written next to the strategy it honors.

- Replaced `proxy::dial` with `Proxy::connect`. **Breaking.**

  `dial(host, port, &proxy)` becomes `proxy.connect(host, port)`. A stream connects and a proxy dialled, which was one act under two verbs depending on the layer being read. The module's other free functions became private associated ones with it, so nothing floats at module level and the two public methods are visibly the surface.

- Moved `std::stream` and `std::proxy` to the crate root as `stream` and `proxy`. **Breaking.**

  The runtime module existed so an async twin could sit beside it as `tokio`, and there is none coming: this crate stays blocking. Imports lose the middle segment, `pimalaya_stream::std::stream::Stream` becoming `pimalaya_stream::stream::Stream`. The `std` cargo feature keeps its name and its job, gating the transport and the proxy selector so a consumer wanting only the TLS configuration vocabulary still gets it without sockets.

### Removed

- Removed `stream::StreamBuilder` and `Stream::builder`. **Breaking.**

  Four entry points said the same thing: three constructors, a builder with a setter per field, and two private layers behind both. Chained setters were also a second vocabulary for a job the rest of Pimalaya does with an options struct. Everything the builder could say, the connect options say.

## [0.2.0] - 2026-08-15

### Added

- Added examples for the three shapes a consumer opens a connection in: implicit TLS, a STARTTLS upgrade, and a connect through an explicitly configured proxy.

### Changed

- Rescoped the crate as public, dropping the internal-usage disclaimer from the README and the crate documentation.

  The blocking stream, the TLS options and the proxy selector are documented for any consumer of the io- protocol crates, not only for Pimalaya's own products. The crate stays on 0.x: breaking changes land in minor bumps and never in patch bumps.

### Removed

- Removed the `sasl` module. **Breaking.**

  `Sasl`, `SaslMechanism` and the six credential structs moved to io-sasl, which is no_std, opens nothing and pairs each credential type with the coroutine that computes its payloads. Callers import them from there, where the structs carry a `Creds` suffix (`SaslPlainCreds`, `SaslLoginCreds`, ...) and SCRAM gained the client nonce and the channel binding the mechanism needs.

  This is what the extraction was for: a transport crate wrapping sockets and TLS sessions had become the home of a vocabulary that a no_std protocol core needed, so io-imap and io-smtp had to depend on it just to name a mechanism. Both now depend on it only for their std clients, and their coroutine cores are free of it.

## [0.1.2] - 2026-07-26

### Added

- Added the `Proxy` selector and blocking `dial` under the `std::proxy` module (`std` feature), letting every `StreamStd` connect tunnel through a proxy.

  Variants: `None` (direct), `Socks5` and `Http` (`CONNECT`) with optional username/password auth, and the default `System`, which resolves `all_proxy`/`https_proxy` from the environment at dial time, honouring `no_proxy` and always bypassing loopback. `Proxy::from_url` parses `socks5://`, `socks5h://`, `socks://`, `http://` and `https://` URLs. The handshakes run on the I/O-free `io-proxy` coroutines.

## [0.1.1] - 2026-07-25

### Fixed

- Fixed the `tls.cert` option being unusable for self-signed servers (Proton Bridge, self-hosted).

  Under rustls a configured certificate is now pinned to the server's leaf, instead of being registered as a CA trust anchor that rejected the self-signed leaf with `CaUsedAsEndEntity`. A server presenting a different leaf still falls back to using the certificate as an extra trust anchor.

## [0.1.0] - 2026-07-15

### Changed

- Aligned logging with the Pimalaya guidelines: connect and upgrade lifecycle points now log a short debug phrase followed by trace lines carrying the data (host, port, path), instead of single data-inlined traces.

### Removed

- Removed the unused serde dependency, along with the serde feature of secrecy, lightening the dependency tree.

## [0.0.1] - 2026-06-03

### Added

- Added the protocol-agnostic `Sasl` enum and `SaslMechanism` tag.

  Variants `Anonymous`, `Login`, `Plain`, `OAuthBearer`, `XOAuth2`, `ScramSha256` wrap per-mechanism structs (`SaslAnonymous`, `SaslLogin`, `SaslPlain`, `SaslOauthbearer`, `SaslXoauth2`, `SaslScramSha256`) carrying only the bits each mechanism actually transmits. Consumer crates translate them into the appropriate protocol framing.

- Added the `Tls` configuration struct.

  Carries a `provider: Option<TlsProvider>` selector (`Rustls` / `NativeTls`, falling back to the first enabled feature in the order `rustls-ring`, `rustls-aws`, `native-tls`), a `Rustls` sub-struct (crypto provider + ALPN list) and an optional PEM trust anchor path.

- Added the `StreamStd` blocking transport behind the `std` feature.

  Single `Read + Write` handle wrapping a TCP socket, a Unix-domain socket, a `rustls` TLS session or a `native-tls` TLS session. Constructors: `connect_tcp`, `connect_unix`, `connect_tls` (implicit TLS), `upgrade_tls` (STARTTLS).

- Added the `rustls-ring` cargo feature (default).

  Enables the rustls TLS backend with the ring crypto provider; pulls in `rustls`, `rustls-platform-verifier` and gates the `Rustls(...)` `StreamStd` variant.

- Added the `rustls-aws` cargo feature.

  Same rustls backend but with the aws-lc-rs crypto provider.

- Added the `native-tls` cargo feature.

  Enables the platform-backed `native-tls` TLS backend and gates the `NativeTls(...)` `StreamStd` variant.

- Added the `vendored` cargo feature.

  Forwarded to `native-tls/vendored` so consumers can compile the underlying TLS dependencies in vendored mode.

[unreleased]: https://github.com/pimalaya/stream/compare/v0.4.1..HEAD
[0.4.1]: https://github.com/pimalaya/stream/compare/v0.4.0..v0.4.1
[0.4.0]: https://github.com/pimalaya/stream/compare/v0.3.2..v0.4.0
[0.3.2]: https://github.com/pimalaya/stream/compare/v0.3.1..v0.3.2
[0.3.1]: https://github.com/pimalaya/stream/compare/v0.3.0..v0.3.1
[0.3.0]: https://github.com/pimalaya/stream/compare/v0.2.0..v0.3.0
[0.2.0]: https://github.com/pimalaya/stream/compare/v0.1.2..v0.2.0
[0.1.2]: https://github.com/pimalaya/stream/compare/v0.1.1..v0.1.2
[0.1.1]: https://github.com/pimalaya/stream/compare/v0.1.0..v0.1.1
[0.1.0]: https://github.com/pimalaya/stream/compare/v0.0.1..v0.1.0
[0.0.1]: https://github.com/pimalaya/stream/compare/root...v0.0.1

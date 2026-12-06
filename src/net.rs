//! Blocking std answers to the io-free network requests.
//!
//! A protocol crate built on io-free never opens a socket: its coroutines
//! ask [`NetConnect`], [`NetTlsUpgrade`], [`NetRead`] and [`NetWrite`],
//! and the application answers them. [`NetHost`] is that answer for a
//! blocking std application, one method per request, so the application
//! binds each arm of its vocabulary to the method it wants, or to its own
//! code.
//!
//! A stream is a plain socket, TCP or Unix-domain, secured in place when
//! asked. Under Rustls the session sits beside the socket and ciphers
//! what [`NetHost::write`] sends and deciphers what [`NetHost::read`]
//! receives; under Native TLS the session owns the socket. Either way the
//! handle the coroutine holds never changes, and the coroutine never
//! learns which provider secured it.
//!
//! The provider, crypto, trust anchor and client certificate come from
//! [`Tls`], resolved once per handshake. The ALPN list of [`Tls`] is never
//! read: each request names the protocols its own session offers.
//!
//! A host holds one [`Tls`] and one [`Proxy`] per [`NetProfile`]: each
//! connection names its profile, so the backends of one application each
//! connect with the settings of their own configuration.
//!
//! [`NetConnect`]: io_free::net::NetConnect
//! [`NetTlsUpgrade`]: io_free::net::NetTlsUpgrade
//! [`NetRead`]: io_free::net::NetRead
//! [`NetWrite`]: io_free::net::NetWrite

#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Read, Write},
    mem,
    net::TcpStream,
    time::Duration,
};

use io_free::{
    buffer::HostBuffers,
    net::{
        Handle, NetClose, NetConnect, NetConnectTo, NetEndpoint, NetError, NetIo, NetProfile,
        NetRead, NetTlsUpgrade, NetWrite, NetYield,
    },
    pump::Answer,
    vocab::Yields,
};
use log::{debug, trace};
#[cfg(windows)]
use uds_windows::UnixStream;

use crate::{
    proxy::{self, Proxy},
    tls::Tls,
};

/// The shortest timeout a socket takes, standing for a shorter one; a
/// zero read timeout reads without blocking instead.
const NET_MIN_TIMEOUT: Duration = Duration::from_micros(1);

/// The streams of one application, each behind the handle it was given,
/// and the network settings of each profile they open with.
///
/// Every failure goes to the coroutine that asked, as a [`NetError`]
/// keeping its source chain. A read asking a timeout waits that long for
/// each socket read, then answers [`NetError::TimedOut`]; so do the
/// connect, the write and a read asking none under the host's own
/// timeouts ([`NetHost::set_connect_timeout`],
/// [`NetHost::set_write_timeout`], [`NetHost::set_read_timeout`]).
#[derive(Debug)]
pub struct NetHost {
    profiles: BTreeMap<NetProfile, NetSettings>,
    streams: Vec<NetStream>,
    next: u32,
    connect_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
}

/// The network settings of one profile.
#[derive(Debug)]
struct NetSettings {
    tls: Tls,
    proxy: Proxy,
}

/// One stream: its transport, the host it connected to, the only name an
/// upgrade may verify, and the profile whose TLS an upgrade uses.
#[derive(Debug)]
struct NetStream {
    handle: Handle,
    transport: NetTransport,
    host: String,
    profile: NetProfile,
}

/// A socket, plain or secured.
#[derive(Debug)]
enum NetTransport {
    Plain(NetSocket),
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    Rustls(NetSocket, Box<rustls::ClientConnection>),
    #[cfg(feature = "native-tls")]
    NativeTls(native_tls::TlsStream<NetSocket>),
    /// Left behind by a failed upgrade, which consumed the socket, by a
    /// write timing out, or by a request whose socket mode could not be
    /// restored, which dropped it.
    Broken,
}

/// The kernel objects a stream sits on.
enum NetSocket {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Default for NetHost {
    /// A host whose profile 0 takes the default TLS and proxy.
    fn default() -> Self {
        Self::new(Tls::default(), Proxy::default())
    }
}

impl NetHost {
    /// Creates a host whose profile 0 connects through `proxy` and
    /// secures its streams with `tls`.
    pub fn new(tls: Tls, proxy: Proxy) -> Self {
        let mut host = Self {
            profiles: BTreeMap::new(),
            streams: Vec::new(),
            next: 0,
            connect_timeout: None,
            write_timeout: None,
            read_timeout: None,
        };

        host.set_profile(NetProfile::default(), tls, proxy);
        host
    }

    /// Bounds the opening of a stream, whatever its profile: each socket
    /// operation of it waits `timeout` at most, then the request answers
    /// [`NetError::TimedOut`].
    ///
    /// It bounds the TCP connect to each address the host resolves to, so
    /// a name with several addresses may take that long for each, the
    /// connect and the handshake of a proxy, and the TLS handshake of a TLS
    /// endpoint or of a [`NetHost::tls_upgrade`]. The socket loses these
    /// timeouts once the stream is secured or open; when it cannot, the
    /// request is answered as it came and the stream is dropped.
    ///
    /// `None`, the default, waits for ever. The name resolution, bounded by
    /// the system resolver's own timeouts only, and the connect of a
    /// Unix-domain socket never take it: std offers no timeout for either.
    /// A zero timeout stands for the shortest a socket takes.
    pub fn set_connect_timeout(&mut self, timeout: Option<Duration>) {
        self.connect_timeout = timeout;
    }

    /// Bounds each [`NetHost::write`], whatever its stream: each socket
    /// write waits `timeout` at most, then the write answers
    /// [`NetError::TimedOut`]. A record a rustls session sends while
    /// [`NetHost::read`] reads waits it too.
    ///
    /// A write timing out has sent an unknown part of its bytes, so its
    /// stream is dropped, its next request failing. `None`, the default,
    /// waits for ever. A zero timeout stands for the shortest a socket
    /// takes.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    /// Bounds each [`NetHost::read`] asking no timeout, whatever its
    /// stream: each socket read waits `timeout` at most, then the read
    /// answers [`NetError::TimedOut`].
    ///
    /// The protocol coroutines of the family read with no timeout, leaving
    /// the deadline to their host, so this is the read deadline of a host
    /// answering them. A read asking its own timeout keeps it, a zero one
    /// still reading without blocking. `None`, the default, waits for
    /// ever. A zero timeout stands for the shortest a socket takes.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// Sets the TLS and the proxy of `profile`, replacing those it held.
    ///
    /// A stream already open keeps its profile, and an upgrade of it
    /// takes the TLS the profile holds then.
    pub fn set_profile(&mut self, profile: NetProfile, tls: Tls, proxy: Proxy) {
        self.profiles.insert(profile, NetSettings { tls, proxy });
    }

    /// Opens a stream with the settings of `profile`, running the
    /// handshake first when the endpoint is TLS.
    ///
    /// Fails before opening any socket when the host holds no such
    /// profile. Handles count from 0, so the first stream of a host is the
    /// one a single-stream client names with its constant handle. The
    /// connect timeout bounds the connect, the proxy and the handshake
    /// ([`NetHost::set_connect_timeout`]).
    pub fn connect(
        &mut self,
        endpoint: NetEndpoint,
        profile: NetProfile,
    ) -> Result<Handle, NetError> {
        let settings = settings(&self.profiles, profile)?;
        let timeout = self.connect_timeout.map(socket_timeout);
        let connect_failed = |err: anyhow::Error| match timeout {
            Some(_) if proxy::timed_out(&err) => NetError::TimedOut,
            _ => failed(err),
        };

        let (mut transport, host) = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                debug!("connect tcp stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = settings.proxy.connect_within(&host, port, timeout);
                let tcp = tcp.map_err(connect_failed)?;
                (NetTransport::Plain(NetSocket::Tcp(tcp)), host)
            }
            NetEndpoint::Tls { host, port, alpn } => {
                debug!("connect tls stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = settings.proxy.connect_within(&host, port, timeout);
                let socket = NetSocket::Tcp(tcp.map_err(connect_failed)?);
                (secure(&settings.tls, socket, &host, alpn, timeout)?, host)
            }
            NetEndpoint::Unix(path) => {
                debug!("connect unix stream");
                trace!("path: {path}");

                let unix = UnixStream::connect(&path).map_err(NetError::failed)?;
                (NetTransport::Plain(NetSocket::Unix(unix)), String::new())
            }
        };

        transport.settle(timeout);

        let handle = Handle(self.next);
        self.next += 1;
        self.streams.push(NetStream {
            handle,
            transport,
            host,
            profile,
        });

        Ok(handle)
    }

    /// Secures a plain stream in place, keeping its handle, with the TLS
    /// of the profile it was opened with.
    ///
    /// Only the host the stream connected to is verified. Bytes the
    /// coroutine left unread are refused before this is asked, so none
    /// can be taken for TLS. The connect timeout bounds the handshake
    /// ([`NetHost::set_connect_timeout`]).
    pub fn tls_upgrade(
        &mut self,
        handle: Handle,
        host: &str,
        alpn: Vec<String>,
    ) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let timeout = self.connect_timeout.map(socket_timeout);
        let stream = &mut self.streams[i];
        let settings = settings(&self.profiles, stream.profile)?;

        if stream.host != host {
            let err = format!(
                "TLS upgrade names {host}, stream connected to {}",
                stream.host
            );
            let err = io::Error::new(io::ErrorKind::InvalidInput, err);
            return Err(NetError::failed(err));
        }

        debug!("upgrade stream to tls");
        trace!("host: {host}");

        match mem::replace(&mut stream.transport, NetTransport::Broken) {
            NetTransport::Plain(NetSocket::Tcp(tcp)) => {
                let socket = NetSocket::Tcp(tcp);
                let mut transport = secure(&settings.tls, socket, host, alpn, timeout)?;
                transport.settle(timeout);
                stream.transport = transport;
                Ok(())
            }
            transport => {
                stream.transport = transport;
                let err = "Only a plain TCP stream can be upgraded to TLS";
                let err = io::Error::new(io::ErrorKind::InvalidInput, err);
                Err(NetError::failed(err))
            }
        }
    }

    /// Reads into `spare`, deciphering when the stream is secured.
    ///
    /// With a `timeout`, each socket read waits that long at most. A zero
    /// one waits for none, as io-free asks: the plaintext a TLS session
    /// already holds comes first, then the socket is read without
    /// blocking, and finding nothing answers [`NetError::TimedOut`] at
    /// once. With none, the host's read timeout applies
    /// ([`NetHost::set_read_timeout`]).
    ///
    /// The socket is put back to blocking with no timeout once read; when
    /// it cannot be, the read is answered as it came, its bytes kept, and
    /// the stream is dropped, its next request failing.
    ///
    /// Under rustls, what the session sends while reading (an alert
    /// refusing a TLS 1.2 renegotiation) waits the write timeout at most,
    /// a write failing there dropping the stream as [`NetHost::write`] does.
    pub fn read(
        &mut self,
        handle: Handle,
        spare: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, NetError> {
        let i = self.index(handle)?;
        let transport = &mut self.streams[i].transport;
        let timeout = timeout.or(self.read_timeout.map(socket_timeout));
        let write_timeout = self.write_timeout.map(socket_timeout);

        let read = match timeout {
            None => transport.read(spare, write_timeout),
            Some(Duration::ZERO) => transport.read_now(spare),
            Some(timeout) => {
                let timeout = Some(socket_timeout(timeout));
                transport
                    .set_read_timeout(timeout)
                    .map_err(NetError::failed)?;

                let read = transport.read(spare, write_timeout);
                let restored = transport.set_read_timeout(None);
                transport.restored(read, restored)
            }
        };

        let lost = matches!(transport, NetTransport::Broken);

        read.map_err(|err| match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if timeout.is_some() || lost => {
                NetError::TimedOut
            }
            _ => NetError::failed(err),
        })
    }

    /// Writes `bytes` whole, ciphering when the stream is secured.
    ///
    /// The coroutine reads the reply once its write is answered, so every
    /// byte is on the socket before this returns.
    ///
    /// Under a write timeout ([`NetHost::set_write_timeout`]), the socket
    /// is put back to no timeout once written, the restore failing as for
    /// a read; a write timing out drops the stream.
    pub fn write(&mut self, handle: Handle, bytes: &[u8]) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let transport = &mut self.streams[i].transport;

        let Some(timeout) = self.write_timeout else {
            return transport.write(bytes).map_err(NetError::failed);
        };

        let timeout = Some(socket_timeout(timeout));
        transport
            .set_write_timeout(timeout)
            .map_err(NetError::failed)?;

        let written = transport.write(bytes);
        let restored = transport.set_write_timeout(None);

        match transport.restored(written, restored) {
            Ok(()) => Ok(()),
            Err(err) if is_timeout(&err) => {
                debug!("drop stream whose write timed out");
                *transport = NetTransport::Broken;
                Err(NetError::TimedOut)
            }
            Err(err) => Err(NetError::failed(err)),
        }
    }

    /// Drops a stream, closing its socket.
    pub fn close(&mut self, handle: Handle) -> Result<(), NetError> {
        let i = self.index(handle)?;
        self.streams.swap_remove(i);
        Ok(())
    }

    /// Answers one request of io-free's network group with the method
    /// matching it, forgetting a stream's read buffer when it closes.
    ///
    /// A read asking no timeout takes the host's read timeout
    /// ([`NetHost::set_read_timeout`]), as [`NetHost::read`] does.
    ///
    /// For a vocabulary embedding the group as `Net(group
    /// io_free::net_group)`, its arm is `Yield::Net(ask) =>
    /// host.answer(ask, answer)`.
    pub fn answer<V: NetIo, B: HostBuffers>(
        &mut self,
        ask: NetYield,
        mut answer: Answer<'_, V, B>,
    ) {
        match ask {
            NetYield::Connect(NetConnectTo { endpoint, profile }) => {
                match self.connect(endpoint, profile) {
                    Ok(handle) => answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle))),
                    Err(err) => answer.fail::<NetConnect>(err),
                }
            }
            NetYield::TlsUpgrade((handle, host, alpn)) => {
                match self.tls_upgrade(handle, &host, alpn) {
                    Ok(()) => answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(()))),
                    Err(err) => answer.fail::<NetTlsUpgrade>(err),
                }
            }
            NetYield::Read((handle, timeout)) => {
                let read = match answer.spare(handle) {
                    Ok(spare) => self.read(handle, spare, timeout),
                    Err(err) => Err(err.into()),
                };

                match read {
                    Ok(n) => answer.filled(handle, n),
                    Err(err) => answer.fail::<NetRead>(err),
                }
            }
            NetYield::Write((handle, bytes)) => {
                let written = self.write(handle, &bytes);
                answer.reply(<V as Yields<NetWrite>>::reply(written));
            }
            NetYield::Close(handle) => {
                let closed = self.close(handle);
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(closed));
            }
        }
    }

    fn index(&self, handle: Handle) -> Result<usize, NetError> {
        let i = self.streams.iter().position(|s| s.handle == handle);
        let unknown = || io::Error::new(io::ErrorKind::NotFound, "Unknown stream");
        i.ok_or_else(|| NetError::failed(unknown()))
    }
}

/// The settings `profiles` hold for `profile`, a request naming another
/// failing.
fn settings(
    profiles: &BTreeMap<NetProfile, NetSettings>,
    profile: NetProfile,
) -> Result<&NetSettings, NetError> {
    profiles.get(&profile).ok_or_else(|| {
        let err = format!("Unknown network profile {}", profile.0);
        NetError::failed(io::Error::new(io::ErrorKind::NotFound, err))
    })
}

/// Runs a client handshake for `host` over `socket` with the provider
/// `tls` picks, offering `alpn`.
///
/// With a `timeout`, each socket read and write of the handshake waits
/// that long at most, a handshake timing out answering
/// [`NetError::TimedOut`]; the socket keeps the timeout, for the caller to
/// remove with [`NetTransport::settle`].
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
fn secure(
    tls: &Tls,
    socket: NetSocket,
    host: &str,
    alpn: Vec<String>,
    timeout: Option<Duration>,
) -> Result<NetTransport, NetError> {
    use crate::{stream, tls::TlsProvider};

    let mut tls = tls.clone();
    tls.rustls.alpn = alpn;

    if timeout.is_some() {
        socket.set_timeouts(timeout).map_err(NetError::failed)?;
    }

    let handshake_failed = |err: io::Error| match timeout {
        Some(_) if is_timeout(&err) => NetError::TimedOut,
        _ => NetError::failed(err),
    };

    match stream::tls_provider(&tls).map_err(failed)? {
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        TlsProvider::Rustls => {
            use std::sync::Arc;

            use rustls::{ClientConnection, pki_types::ServerName};

            let mut socket = socket;
            let config = stream::rustls_config(&tls).map_err(failed)?;
            let name = ServerName::try_from(host.to_owned()).map_err(NetError::failed)?;
            let mut session =
                ClientConnection::new(Arc::new(config), name).map_err(NetError::failed)?;

            while session.is_handshaking() {
                session.complete_io(&mut socket).map_err(handshake_failed)?;
            }

            debug!("tls stream connected");
            Ok(NetTransport::Rustls(socket, Box::new(session)))
        }

        #[cfg(feature = "native-tls")]
        TlsProvider::NativeTls => {
            use native_tls::HandshakeError;

            let alpn: Vec<&str> = tls.rustls.alpn.iter().map(String::as_str).collect();
            let connector = stream::native_tls_builder(&tls)
                .map_err(failed)?
                .request_alpns(&alpn)
                .build()
                .map_err(NetError::failed)?;
            let session = connector.connect(host, socket).map_err(|err| match err {
                HandshakeError::Failure(err) if timeout.is_some() && source_timed_out(&err) => {
                    NetError::TimedOut
                }
                HandshakeError::Failure(err) => NetError::failed(err),
                HandshakeError::WouldBlock(_) => {
                    handshake_failed(io::Error::from(io::ErrorKind::WouldBlock))
                }
            })?;

            debug!("tls stream connected");
            Ok(NetTransport::NativeTls(session))
        }

        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    }
}

/// Refuses a TLS request when no provider is compiled in.
#[cfg(not(feature = "rustls-aws"))]
#[cfg(not(feature = "rustls-ring"))]
#[cfg(not(feature = "native-tls"))]
fn secure(
    _: &Tls,
    _: NetSocket,
    _: &str,
    _: Vec<String>,
    _: Option<Duration>,
) -> Result<NetTransport, NetError> {
    let err = "Missing cargo feature: rustls-aws, rustls-ring or native-tls";
    Err(NetError::failed(io::Error::new(
        io::ErrorKind::Unsupported,
        err,
    )))
}

/// Keeps an error whole, its source chain included.
fn failed(err: anyhow::Error) -> NetError {
    let err: Box<dyn std::error::Error + Send + Sync> = err.into();
    NetError::Failed(err.into())
}

/// The timeout a socket takes for `timeout`, at least [`NET_MIN_TIMEOUT`].
fn socket_timeout(timeout: Duration) -> Duration {
    timeout.max(NET_MIN_TIMEOUT)
}

/// Whether `err` is a socket timeout passing: it reads as
/// [`io::ErrorKind::TimedOut`] or, on Unix, [`io::ErrorKind::WouldBlock`].
fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// Whether a socket timeout passing is the source of `err`, at any depth.
#[cfg(feature = "native-tls")]
fn source_timed_out(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut source = err.source();

    while let Some(err) = source {
        if err.downcast_ref::<io::Error>().is_some_and(is_timeout) {
            return true;
        }

        source = err.source();
    }

    false
}

impl NetTransport {
    /// Reads into `buf`; what a rustls session sends while reading waits
    /// `write_timeout` at most, a write failing there dropping the stream.
    #[cfg_attr(
        not(any(feature = "rustls-aws", feature = "rustls-ring")),
        expect(unused_variables)
    )]
    fn read(&mut self, buf: &mut [u8], write_timeout: Option<Duration>) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.read(buf),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => match rustls_read(session, socket, buf, write_timeout)
            {
                Ok(n) => Ok(n),
                Err(RustlsReadError::Read(err)) => Err(err),
                Err(RustlsReadError::Write(err)) => {
                    debug!("drop stream whose write while reading failed: {err}");
                    *self = Self::Broken;
                    Err(err)
                }
            },
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.read(buf),
            Self::Broken => Err(broken()),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(socket) => {
                socket.write_all(bytes)?;
                socket.flush()
            }
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => {
                let mut bytes = bytes;

                while !bytes.is_empty() {
                    let n = session.writer().write(bytes)?;
                    bytes = &bytes[n..];

                    if n == 0 && !session.wants_write() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }

                    while session.wants_write() {
                        session.write_tls(socket)?;
                    }
                }

                socket.flush()
            }
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => {
                session.write_all(bytes)?;
                session.flush()
            }
            Self::Broken => Err(broken()),
        }
    }

    /// Reads what is already there, waiting for none: the plaintext a
    /// TLS session holds, else the socket read without blocking, finding
    /// nothing failing with [`io::ErrorKind::WouldBlock`].
    fn read_now(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.set_nonblocking(true)?;
        let read = self.read(buf, None);
        let restored = self.set_nonblocking(false);
        self.restored(read, restored)
    }

    /// The answer of a request run in a mode the socket left right after
    /// (non-blocking, a timeout): `answer` as it came, bytes or error, the
    /// restore failing or not. A socket whose mode could not be restored
    /// is dropped, so the stream's next request fails instead of running
    /// in the wrong mode.
    fn restored<T>(&mut self, answer: io::Result<T>, restored: io::Result<()>) -> io::Result<T> {
        if let Err(err) = restored {
            debug!("drop stream whose socket mode was not restored: {err}");
            *self = Self::Broken;
        }

        answer
    }

    /// Removes the read and write timeouts a stream opened under
    /// `timeout` took, dropping the stream when they cannot be removed.
    fn settle(&mut self, timeout: Option<Duration>) {
        if timeout.is_some() {
            let restored = self.set_timeouts(None);
            let _settled: io::Result<()> = self.restored(Ok(()), restored);
        }
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Plain(socket) => socket.set_nonblocking(nonblocking),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => socket.set_nonblocking(nonblocking),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.get_ref().set_nonblocking(nonblocking),
            Self::Broken => Err(broken()),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(socket) => socket.set_read_timeout(timeout),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => socket.set_read_timeout(timeout),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.get_ref().set_read_timeout(timeout),
            Self::Broken => Err(broken()),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(socket) => socket.set_write_timeout(timeout),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => socket.set_write_timeout(timeout),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.get_ref().set_write_timeout(timeout),
            Self::Broken => Err(broken()),
        }
    }

    fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(socket) => socket.set_timeouts(timeout),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => socket.set_timeouts(timeout),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.get_ref().set_timeouts(timeout),
            Self::Broken => Err(broken()),
        }
    }
}

/// Why [`rustls_read`] failed: its read, or a write the session made
/// while reading, after which the stream cannot be trusted.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
enum RustlsReadError {
    Read(io::Error),
    Write(io::Error),
}

/// Reads plaintext out of `session`, feeding it ciphertext from `socket`
/// until some comes out. A clean close of the session reads 0.
///
/// What the session sends meanwhile (an alert refusing a TLS 1.2
/// renegotiation; rustls holds a key update back for the next write) is
/// written under `write_timeout`; with none, a socket not ready keeps it
/// for the next write instead of failing.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_read(
    session: &mut rustls::ClientConnection,
    socket: &mut NetSocket,
    buf: &mut [u8],
    write_timeout: Option<Duration>,
) -> Result<usize, RustlsReadError> {
    loop {
        match session.reader().read(buf) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            read => return read.map_err(RustlsReadError::Read),
        }

        if session.read_tls(socket).map_err(RustlsReadError::Read)? == 0 {
            let eof = io::ErrorKind::UnexpectedEof.into();
            return Err(RustlsReadError::Read(eof));
        }

        session
            .process_new_packets()
            .map_err(|err| RustlsReadError::Read(io::Error::other(err)))?;

        if session.wants_write() {
            rustls_flush(session, socket, write_timeout).map_err(RustlsReadError::Write)?;
        }
    }
}

/// Writes what `session` holds for the peer, each socket write waiting
/// `timeout` at most, the socket losing that timeout after.
///
/// With no timeout, a socket not ready (a non-blocking read) leaves the
/// rest in the session, for the next write to send first.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_flush(
    session: &mut rustls::ClientConnection,
    socket: &mut NetSocket,
    timeout: Option<Duration>,
) -> io::Result<()> {
    if timeout.is_some() {
        socket.set_write_timeout(timeout)?;
    }

    let mut flushed = Ok(());

    while session.wants_write() {
        match session.write_tls(socket) {
            Ok(_) => continue,
            Err(err) if timeout.is_none() && err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) => {
                flushed = Err(err);
                break;
            }
        }
    }

    match timeout {
        Some(_) => flushed.and(socket.set_write_timeout(None)),
        None => flushed,
    }
}

fn broken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Stream lost to a failed upgrade, a timed out write or a socket mode change",
    )
}

impl NetSocket {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.set_nonblocking(nonblocking),
            Self::Unix(unix) => unix.set_nonblocking(nonblocking),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.set_read_timeout(timeout),
            Self::Unix(unix) => unix.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.set_write_timeout(timeout),
            Self::Unix(unix) => unix.set_write_timeout(timeout),
        }
    }

    fn set_timeouts(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
}

impl Read for NetSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(tcp) => tcp.read(buf),
            Self::Unix(unix) => unix.read(buf),
        }
    }
}

impl Write for NetSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(tcp) => tcp.write(buf),
            Self::Unix(unix) => unix.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.flush(),
            Self::Unix(unix) => unix.flush(),
        }
    }
}

impl fmt::Debug for NetSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(tcp) => f.debug_tuple("Tcp").field(tcp).finish(),
            Self::Unix(unix) => f.debug_tuple("Unix").field(unix).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        net::{TcpListener, TcpStream},
    };

    use super::{NetSocket, NetTransport};

    /// A stream whose blocking mode cannot be restored after a read keeps
    /// the bytes it read, and fails its next request.
    #[test]
    fn a_failed_restore_keeps_the_bytes_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"hello").unwrap();

        let mut transport = NetTransport::Plain(NetSocket::Tcp(socket));
        let lost = io::Error::other("lost");
        let read = transport.restored(Ok(5), Err(lost));

        assert_eq!(read.unwrap(), 5);
        assert!(matches!(transport, NetTransport::Broken));

        let mut buf = [0; 8];
        let err = transport.read(&mut buf, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    /// Under rustls, a record the session sends while reading (here the
    /// ClientHello of a session the peer answers with a warning alert)
    /// waits the write timeout at most: a peer reading nothing fails the
    /// read within it, and the stream is dropped.
    #[cfg(feature = "rustls-ring")]
    #[test]
    fn a_write_made_by_a_tls_read_waits_the_write_timeout_at_most() {
        use std::{sync::Arc, sync::mpsc, thread, time::Duration};

        use io_free::net::{Handle, NetError, NetProfile};
        use rustls::{ClientConfig, ClientConnection, RootCertStore};

        use crate::{net::NetHost, net::NetStream, proxy::Proxy, tls::Tls};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        let session = ClientConnection::new(Arc::new(config), name).unwrap();
        assert!(session.wants_write());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();

        socket.set_nonblocking(true).unwrap();

        let mut full_rounds = 0;

        while full_rounds < 5 {
            let mut wrote = false;

            for size in [64 * 1024, 1] {
                loop {
                    match socket.write(&vec![0; size]) {
                        Ok(_) => wrote = true,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("{err}"),
                    }
                }
            }

            full_rounds = if wrote { 0 } else { full_rounds + 1 };
            thread::sleep(Duration::from_millis(20));
        }

        socket.set_nonblocking(false).unwrap();
        peer.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a])
            .unwrap();

        let mut host = NetHost::new(Tls::default(), Proxy::None);
        host.set_write_timeout(Some(Duration::from_millis(100)));
        host.streams.push(NetStream {
            handle: Handle(0),
            transport: NetTransport::Rustls(NetSocket::Tcp(socket), Box::new(session)),
            host: "localhost".into(),
            profile: NetProfile::default(),
        });

        let (done, reads) = mpsc::channel();

        thread::spawn(move || {
            let mut buf = [0u8; 8];
            let first = host.read(Handle(0), &mut buf, None);
            let next = host.read(Handle(0), &mut buf, None);
            let _ = done.send((first, next));
        });

        let reads = reads.recv_timeout(Duration::from_secs(5));
        let (first, next) = reads.expect("the read still blocks on its write");
        assert!(matches!(first, Err(NetError::TimedOut)), "{first:?}");
        assert!(matches!(next, Err(NetError::Failed(_))), "{next:?}");
        drop(peer);
    }
}

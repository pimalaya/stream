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
//! [`Tls`]. Under Rustls they are resolved once per profile and ALPN list,
//! the handshakes of one profile sharing a configuration and the TLS
//! sessions it remembers; under Native TLS, once per handshake. The ALPN
//! list of [`Tls`] is never read: each request names the protocols its own
//! session offers.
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
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
use std::sync::Arc;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    mem,
    net::TcpStream,
    thread,
    time::{Duration, Instant},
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

/// The pause before asking again a socket that was not ready before its
/// deadline, doubled each time up to [`NET_BACKOFF_MAX`].
const NET_BACKOFF_MIN: Duration = Duration::from_millis(1);

/// The longest pause between two attempts on a socket that is not ready.
const NET_BACKOFF_MAX: Duration = Duration::from_millis(250);

/// The streams of one application, each behind the handle it was given,
/// and the network settings of each profile they open with.
///
/// Every failure goes to the coroutine that asked, as a [`NetError`]
/// keeping its source chain. A read asking a timeout waits that long for
/// each socket read, then answers [`NetError::TimedOut`]; so do the
/// connect, the write and a read asking none under the host's own
/// timeouts ([`NetHost::set_connect_timeout`],
/// [`NetHost::set_write_timeout`], [`NetHost::set_read_timeout`]).
///
/// A socket operation a signal interrupted runs again, and one answering
/// not ready before its deadline runs again for the time left, so neither
/// is taken for a failure or a timeout.
#[derive(Debug)]
pub struct NetHost {
    profiles: BTreeMap<NetProfile, NetSettings>,
    streams: Vec<NetStream>,
    next: u32,
    connect_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
}

/// The network settings of one profile, with the rustls configurations
/// its handshakes built, one per ALPN list.
#[derive(Debug)]
struct NetSettings {
    #[cfg_attr(
        not(any(
            feature = "rustls-aws",
            feature = "rustls-ring",
            feature = "native-tls"
        )),
        expect(dead_code)
    )]
    tls: Tls,
    proxy: Proxy,
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    rustls: BTreeMap<Vec<String>, Arc<rustls::ClientConfig>>,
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
    /// write timing out, or by a zero-timeout read whose socket could not
    /// be put back to blocking, which dropped it.
    Broken,
}

/// The kernel object a stream sits on, with the read and write timeouts
/// it carries, set again only when a request wants others.
#[derive(Debug)]
struct NetSocket {
    raw: NetRawSocket,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

/// The kernel objects a stream sits on.
#[derive(Debug)]
enum NetRawSocket {
    Tcp(TcpStream),
    Unix(UnixStream),
}

/// How long a request waits on its socket.
#[derive(Clone, Copy, Debug)]
enum NetWait {
    /// Not at all: the socket is non-blocking, its timeouts left alone.
    Never,
    /// As long as the peer takes.
    Forever,
    /// A timeout counted from `start`.
    Until { timeout: Duration, start: Instant },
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
    /// endpoint or of a [`NetHost::tls_upgrade`]. They never bound a later
    /// request, each giving its socket the timeout it asks.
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
    ///
    /// Under Rustls the certificate files `tls` names are read at the
    /// first handshake of the profile for an ALPN list, then kept: a file
    /// changed on disk is read again only once the profile is set again.
    pub fn set_profile(&mut self, profile: NetProfile, tls: Tls, proxy: Proxy) {
        let settings = NetSettings {
            tls,
            proxy,
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            rustls: BTreeMap::new(),
        };

        self.profiles.insert(profile, settings);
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
        let settings = settings(&mut self.profiles, profile)?;
        let timeout = self.connect_timeout.map(socket_timeout);
        let connect_failed = |err: anyhow::Error| match timeout {
            Some(_) if proxy::timed_out(&err) => NetError::TimedOut,
            _ => failed(err),
        };

        let (transport, host) = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                debug!("connect tcp stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = settings.proxy.connect_within(&host, port, timeout);
                let tcp = tcp.map_err(connect_failed)?;
                let socket = NetSocket::opened(tcp, timeout).map_err(NetError::failed)?;
                (NetTransport::Plain(socket), host)
            }
            NetEndpoint::Tls { host, port, alpn } => {
                debug!("connect tls stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = settings.proxy.connect_within(&host, port, timeout);
                let tcp = tcp.map_err(connect_failed)?;
                let socket = NetSocket::opened(tcp, timeout).map_err(NetError::failed)?;
                (secure(settings, socket, &host, alpn, timeout)?, host)
            }
            NetEndpoint::Unix(path) => {
                debug!("connect unix stream");
                trace!("path: {path}");

                let unix = UnixStream::connect(&path).map_err(NetError::failed)?;
                let socket = NetSocket::new(NetRawSocket::Unix(unix));
                (NetTransport::Plain(socket), String::new())
            }
        };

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
        let settings = settings(&mut self.profiles, stream.profile)?;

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
            NetTransport::Plain(socket) if matches!(socket.raw, NetRawSocket::Tcp(_)) => {
                stream.transport = secure(settings, socket, host, alpn, timeout)?;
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
    /// With a `timeout`, each socket read waits that long at most. A
    /// socket read a signal interrupted is read again, and one answering
    /// not ready before the deadline, `timeout` from the start of the
    /// request, is read again for the time left after a short pause. With
    /// none, the host's read timeout applies
    /// ([`NetHost::set_read_timeout`]).
    ///
    /// A zero one waits for none, as io-free asks: the plaintext a TLS
    /// session already holds comes first, then the socket is read without
    /// blocking, and finding nothing answers [`NetError::TimedOut`] at
    /// once. The socket is put back to blocking once read; when it cannot
    /// be, the read is answered as it came, its bytes kept, and the stream
    /// is dropped, its next request failing.
    ///
    /// The socket keeps the timeout of its last read, set again only when
    /// a read asks another.
    ///
    /// Under rustls, what the session sends while reading (an alert
    /// refusing a TLS 1.2 renegotiation) waits the write timeout at most,
    /// a write failing there dropping the stream as [`NetHost::write`] does.
    /// Under native-tls, what the platform library sends while reading
    /// waits it too, a write timing out there failing the read.
    pub fn read(
        &mut self,
        handle: Handle,
        spare: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, NetError> {
        let i = self.index(handle)?;
        let transport = &mut self.streams[i].transport;
        let timeout = timeout.or(self.read_timeout.map(socket_timeout));
        let write_timeout = self.write_timeout;

        let read = match timeout {
            Some(Duration::ZERO) => transport.read_now(spare),
            timeout => transport.read(spare, NetWait::within(timeout), write_timeout),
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
    /// Under a write timeout ([`NetHost::set_write_timeout`]), each socket
    /// write waits that long at most, and a write timing out drops the
    /// stream. A socket write a signal interrupted is written again, and
    /// over a plain or a rustls stream so is one answering not ready
    /// before its deadline, no byte being sent twice.
    pub fn write(&mut self, handle: Handle, bytes: &[u8]) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let transport = &mut self.streams[i].transport;
        let timeout = self.write_timeout;

        match transport.write(bytes, NetWait::within(timeout)) {
            Ok(()) => Ok(()),
            Err(err) if timeout.is_some() && is_timeout(&err) => {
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
    profiles: &mut BTreeMap<NetProfile, NetSettings>,
    profile: NetProfile,
) -> Result<&mut NetSettings, NetError> {
    profiles.get_mut(&profile).ok_or_else(|| {
        let err = format!("Unknown network profile {}", profile.0);
        NetError::failed(io::Error::new(io::ErrorKind::NotFound, err))
    })
}

/// Runs a client handshake for `host` over `socket` with the provider
/// the TLS of `settings` picks, offering `alpn`.
///
/// With a `timeout`, each socket read and write of the handshake waits
/// that long at most, a handshake timing out answering
/// [`NetError::TimedOut`]; with none, they wait as long as the peer takes.
/// The socket keeps either as its read and write timeouts.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
fn secure(
    settings: &mut NetSettings,
    socket: NetSocket,
    host: &str,
    alpn: Vec<String>,
    timeout: Option<Duration>,
) -> Result<NetTransport, NetError> {
    use crate::{stream, tls::TlsProvider};

    let mut socket = socket;
    let wait = NetWait::within(timeout);
    socket.wait(wait).map_err(NetError::failed)?;

    let handshake_failed = |err: io::Error| match timeout {
        Some(_) if is_timeout(&err) => NetError::TimedOut,
        _ => NetError::failed(err),
    };

    match stream::tls_provider(&settings.tls).map_err(failed)? {
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        TlsProvider::Rustls => {
            use rustls::{ClientConnection, pki_types::ServerName};

            let config = settings.rustls_config(alpn)?;
            let name = ServerName::try_from(host.to_owned()).map_err(NetError::failed)?;
            let mut session = ClientConnection::new(config, name).map_err(NetError::failed)?;

            while session.is_handshaking() {
                let step = wait.restarted().retry(|wait| {
                    socket.wait(wait)?;
                    session.complete_io(&mut socket)
                });

                step.map_err(handshake_failed)?;
            }

            debug!("tls stream connected");
            Ok(NetTransport::Rustls(socket, Box::new(session)))
        }

        #[cfg(feature = "native-tls")]
        TlsProvider::NativeTls => {
            use native_tls::HandshakeError;

            let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
            let connector = stream::native_tls_builder(&settings.tls)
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
    _: &mut NetSettings,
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

#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
impl NetSettings {
    /// The rustls configuration of the profile offering `alpn`: built by
    /// the first handshake asking it, then shared by the next ones.
    fn rustls_config(&mut self, alpn: Vec<String>) -> Result<Arc<rustls::ClientConfig>, NetError> {
        use crate::stream;

        if let Some(config) = self.rustls.get(&alpn) {
            return Ok(config.clone());
        }

        let mut tls = self.tls.clone();
        tls.rustls.alpn = alpn.clone();

        let config = stream::rustls_config(&tls).map_err(failed)?;
        let config = Arc::new(config);
        self.rustls.insert(alpn, config.clone());

        Ok(config)
    }
}

impl NetTransport {
    /// Reads into `buf`, waiting `wait` on the socket; what a TLS session
    /// sends while reading waits `write_timeout` at most, a write failing
    /// there dropping a rustls stream.
    #[cfg_attr(
        not(any(
            feature = "rustls-aws",
            feature = "rustls-ring",
            feature = "native-tls"
        )),
        expect(unused_variables)
    )]
    fn read(
        &mut self,
        buf: &mut [u8],
        wait: NetWait,
        write_timeout: Option<Duration>,
    ) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => wait.retry(|wait| {
                socket.wait_read(wait)?;
                socket.read(buf)
            }),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => {
                match rustls_read(session, socket, buf, wait, write_timeout) {
                    Ok(n) => Ok(n),
                    Err(RustlsReadError::Read(err)) => Err(err),
                    Err(RustlsReadError::Write(err)) => {
                        debug!("drop stream whose write while reading failed: {err}");
                        *self = Self::Broken;
                        Err(err)
                    }
                }
            }
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => {
                session.get_mut().wait_write(wait.of_write(write_timeout))?;

                wait.retry(|wait| {
                    session.get_mut().wait_read(wait)?;
                    session.read(buf)
                })
            }
            Self::Broken => Err(broken()),
        }
    }

    /// Writes `bytes` whole, each socket write waiting `wait` anew.
    fn write(&mut self, bytes: &[u8], wait: NetWait) -> io::Result<()> {
        match self {
            Self::Plain(socket) => {
                let mut bytes = bytes;

                while !bytes.is_empty() {
                    let n = wait.restarted().retry(|wait| {
                        socket.wait_write(wait)?;
                        socket.write(bytes)
                    })?;

                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }

                    bytes = &bytes[n..];
                }

                wait.restarted().retry(|_| socket.flush())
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

                    rustls_flush(session, socket, wait)?;
                }

                wait.restarted().retry(|_| socket.flush())
            }
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => {
                session.get_mut().wait_write(wait)?;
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
        let read = self.read(buf, NetWait::Never, None);
        let restored = self.set_nonblocking(false);
        self.restored(read, restored)
    }

    /// The answer of a read run without blocking, the socket put back to
    /// blocking right after: `answer` as it came, bytes or error, the
    /// restore failing or not. A socket that could not be put back is
    /// dropped, so the stream's next request fails instead of running in
    /// the wrong mode.
    fn restored<T>(&mut self, answer: io::Result<T>, restored: io::Result<()>) -> io::Result<T> {
        if let Err(err) = restored {
            debug!("drop stream whose socket mode was not restored: {err}");
            *self = Self::Broken;
        }

        answer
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
}

/// Why [`rustls_read`] failed: its read, or a write the session made
/// while reading, after which the stream cannot be trusted.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
enum RustlsReadError {
    Read(io::Error),
    Write(io::Error),
}

/// Reads plaintext out of `session`, feeding it ciphertext from `socket`
/// until some comes out, every socket read sharing `wait`. A clean close
/// of the session reads 0.
///
/// What the session sends meanwhile (an alert refusing a TLS 1.2
/// renegotiation; rustls holds a key update back for the next write) is
/// written under `write_timeout`; with none, or when the read waits for
/// none, a socket not ready keeps it for the next write instead of
/// failing.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_read(
    session: &mut rustls::ClientConnection,
    socket: &mut NetSocket,
    buf: &mut [u8],
    wait: NetWait,
    write_timeout: Option<Duration>,
) -> Result<usize, RustlsReadError> {
    loop {
        match session.reader().read(buf) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            read => return read.map_err(RustlsReadError::Read),
        }

        let read = wait.retry(|wait| {
            socket.wait_read(wait)?;
            session.read_tls(socket)
        });

        if read.map_err(RustlsReadError::Read)? == 0 {
            let eof = io::ErrorKind::UnexpectedEof.into();
            return Err(RustlsReadError::Read(eof));
        }

        session
            .process_new_packets()
            .map_err(|err| RustlsReadError::Read(io::Error::other(err)))?;

        if session.wants_write() {
            let wait = wait.of_write(write_timeout);

            match rustls_flush(session, socket, wait) {
                Err(err) if !wait.bounded() && err.kind() == io::ErrorKind::WouldBlock => {}
                flushed => flushed.map_err(RustlsReadError::Write)?,
            }
        }
    }
}

/// Writes what `session` holds for the peer, each socket write waiting
/// `wait` anew.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_flush(
    session: &mut rustls::ClientConnection,
    socket: &mut NetSocket,
    wait: NetWait,
) -> io::Result<()> {
    while session.wants_write() {
        wait.restarted().retry(|wait| {
            socket.wait_write(wait)?;
            session.write_tls(socket)
        })?;
    }

    Ok(())
}

fn broken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Stream lost to a failed upgrade, a timed out write or a socket mode change",
    )
}

impl NetWait {
    /// The wait of a request starting now: `timeout`, at least
    /// [`NET_MIN_TIMEOUT`], or as long as the peer takes with none.
    fn within(timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self::Until {
                timeout: socket_timeout(timeout),
                start: Instant::now(),
            },
            None => Self::Forever,
        }
    }

    /// The same wait starting now, each socket write taking its own.
    fn restarted(self) -> Self {
        match self {
            Self::Until { timeout, .. } => Self::within(Some(timeout)),
            wait => wait,
        }
    }

    /// The wait of a write a read under this wait makes, starting now:
    /// `timeout`, or none when the read waits for none.
    #[cfg(any(
        feature = "rustls-aws",
        feature = "rustls-ring",
        feature = "native-tls"
    ))]
    fn of_write(self, timeout: Option<Duration>) -> Self {
        match self {
            Self::Never => Self::Never,
            _ => Self::within(timeout),
        }
    }

    /// Whether the wait ends at a deadline.
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    fn bounded(self) -> bool {
        matches!(self, Self::Until { .. })
    }

    /// Runs the socket operation `op` until it answers, giving it the wait
    /// its socket is to take: this one first, then the time left.
    ///
    /// An operation a signal interrupted runs again. One answering not
    /// ready before the deadline runs again after a pause, and at or past
    /// the deadline fails with [`io::ErrorKind::TimedOut`]; without a
    /// deadline its answer stands.
    fn retry<T>(self, mut op: impl FnMut(Self) -> io::Result<T>) -> io::Result<T> {
        let mut wait = self;
        let mut backoff = NET_BACKOFF_MIN;

        loop {
            let not_ready = match op(wait) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => None,
                Err(err) if is_timeout(&err) => Some(err),
                answer => return answer,
            };

            let Self::Until { timeout, start } = self else {
                match not_ready {
                    Some(err) => return Err(err),
                    None => continue,
                }
            };

            let left = timeout.saturating_sub(start.elapsed());

            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }

            if let Some(err) = not_ready {
                debug!("retry socket not ready {left:?} before its deadline: {err}");
                thread::sleep(backoff.min(left));
                backoff = (backoff * 2).min(NET_BACKOFF_MAX);
            }

            let left = timeout.saturating_sub(start.elapsed());
            wait = Self::within(Some(left));
        }
    }
}

impl NetSocket {
    /// Wraps a socket carrying no timeout.
    fn new(raw: NetRawSocket) -> Self {
        Self {
            raw,
            read_timeout: None,
            write_timeout: None,
        }
    }

    /// Wraps a TCP socket opened under the connect timeout `timeout`,
    /// which a proxy left on it or not: it carries it after.
    fn opened(tcp: TcpStream, timeout: Option<Duration>) -> io::Result<Self> {
        if timeout.is_some() {
            tcp.set_read_timeout(timeout)?;
            tcp.set_write_timeout(timeout)?;
        }

        Ok(Self {
            raw: NetRawSocket::Tcp(tcp),
            read_timeout: timeout,
            write_timeout: timeout,
        })
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match &self.raw {
            NetRawSocket::Tcp(tcp) => tcp.set_nonblocking(nonblocking),
            NetRawSocket::Unix(unix) => unix.set_nonblocking(nonblocking),
        }
    }

    /// Gives the socket the read timeout `wait` asks, unless it carries
    /// it already or `wait` leaves its timeouts alone.
    fn wait_read(&mut self, wait: NetWait) -> io::Result<()> {
        let timeout = match wait {
            NetWait::Never => return Ok(()),
            NetWait::Forever => None,
            NetWait::Until { timeout, .. } => Some(timeout),
        };

        if self.read_timeout != timeout {
            match &self.raw {
                NetRawSocket::Tcp(tcp) => tcp.set_read_timeout(timeout)?,
                NetRawSocket::Unix(unix) => unix.set_read_timeout(timeout)?,
            }

            self.read_timeout = timeout;
        }

        Ok(())
    }

    /// Gives the socket the write timeout `wait` asks, as
    /// [`NetSocket::wait_read`] does its read timeout.
    fn wait_write(&mut self, wait: NetWait) -> io::Result<()> {
        let timeout = match wait {
            NetWait::Never => return Ok(()),
            NetWait::Forever => None,
            NetWait::Until { timeout, .. } => Some(timeout),
        };

        if self.write_timeout != timeout {
            match &self.raw {
                NetRawSocket::Tcp(tcp) => tcp.set_write_timeout(timeout)?,
                NetRawSocket::Unix(unix) => unix.set_write_timeout(timeout)?,
            }

            self.write_timeout = timeout;
        }

        Ok(())
    }

    /// Gives the socket the read and write timeouts `wait` asks.
    #[cfg(any(
        feature = "rustls-aws",
        feature = "rustls-ring",
        feature = "native-tls"
    ))]
    fn wait(&mut self, wait: NetWait) -> io::Result<()> {
        self.wait_read(wait)?;
        self.wait_write(wait)
    }
}

impl Read for NetSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.read(buf),
            NetRawSocket::Unix(unix) => unix.read(buf),
        }
    }
}

impl Write for NetSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.write(buf),
            NetRawSocket::Unix(unix) => unix.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.flush(),
            NetRawSocket::Unix(unix) => unix.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        net::{TcpListener, TcpStream},
        time::{Duration, Instant},
    };

    use io_free::net::{Handle, NetError, NetProfile};

    use crate::{
        net::{NetHost, NetRawSocket, NetSocket, NetStream, NetTransport, NetWait},
        proxy::Proxy,
        tls::Tls,
    };

    /// A plain stream of `host` to a loopback peer, with a second handle
    /// on its socket and the peer's end.
    fn plain_pair(host: &mut NetHost) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let raw = NetRawSocket::Tcp(socket.try_clone().unwrap());

        host.streams.push(NetStream {
            handle: Handle(0),
            transport: NetTransport::Plain(NetSocket::new(raw)),
            host: "localhost".into(),
            profile: NetProfile::default(),
        });

        (socket, peer)
    }

    /// A socket operation a signal interrupted runs again, whatever the
    /// wait.
    #[test]
    fn an_interrupted_operation_runs_again() {
        let bounded = NetWait::within(Some(Duration::from_secs(5)));

        for wait in [NetWait::Never, NetWait::Forever, bounded] {
            let interrupted = || Err(io::Error::from(io::ErrorKind::Interrupted));
            let mut script = vec![Ok(5), interrupted(), interrupted()];
            let read = wait.retry(|_| script.pop().unwrap());

            assert_eq!(read.unwrap(), 5, "{wait:?}");
            assert!(script.is_empty(), "{wait:?}");
        }
    }

    /// A socket not ready before its deadline is asked again, each time
    /// for the time left.
    #[test]
    fn a_not_ready_before_the_deadline_runs_again_for_the_time_left() {
        let timeout = Duration::from_secs(5);
        let mut script = vec![
            Ok(5),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
        ];
        let mut waits = Vec::new();

        let read = NetWait::within(Some(timeout)).retry(|wait| {
            let NetWait::Until { timeout, .. } = wait else {
                panic!("{wait:?}");
            };

            waits.push(timeout);
            script.pop().unwrap()
        });

        assert_eq!(read.unwrap(), 5);
        assert_eq!(waits[0], timeout);
        assert!(waits[1] < timeout, "{waits:?}");
        assert!(waits[2] < waits[1], "{waits:?}");
    }

    /// A socket not ready until its deadline times out then, not before.
    #[test]
    fn a_not_ready_until_the_deadline_times_out() {
        let timeout = Duration::from_millis(40);
        let start = Instant::now();
        let mut attempts = 0;

        let read: io::Result<usize> = NetWait::within(Some(timeout)).retry(|_| {
            attempts += 1;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        });

        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= timeout, "{:?}", start.elapsed());
        assert!(attempts > 1, "{attempts} attempt");
    }

    /// Without a deadline a socket not ready is answered at once, so a
    /// zero-timeout read never waits.
    #[test]
    fn a_not_ready_without_a_deadline_is_answered_at_once() {
        for wait in [NetWait::Never, NetWait::Forever] {
            let mut attempts = 0;

            let read: io::Result<usize> = wait.retry(|_| {
                attempts += 1;
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            });

            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(attempts, 1, "{wait:?}");
        }
    }

    /// A read leaves its timeout on the socket, a zero-timeout read leaves
    /// it there too, and a read asking none removes it.
    #[test]
    fn a_socket_keeps_the_timeout_of_its_last_read() {
        let mut host = NetHost::new(Tls::default(), Proxy::None);
        let (socket, mut peer) = plain_pair(&mut host);
        let mut buf = [0; 8];

        let timeout = Some(Duration::from_millis(100));
        let read = host.read(Handle(0), &mut buf, timeout);
        assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
        assert!(socket.read_timeout().unwrap().is_some());

        let read = host.read(Handle(0), &mut buf, Some(Duration::ZERO));
        assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
        assert!(socket.read_timeout().unwrap().is_some());

        peer.write_all(b"hello").unwrap();
        let read = host.read(Handle(0), &mut buf, None);
        assert!(matches!(read, Ok(5)), "{read:?}");
        assert!(socket.read_timeout().unwrap().is_none());
    }

    /// A stream whose blocking mode cannot be restored after a read keeps
    /// the bytes it read, and fails its next request.
    #[test]
    fn a_failed_restore_keeps_the_bytes_read() {
        let mut host = NetHost::new(Tls::default(), Proxy::None);
        let (_socket, mut peer) = plain_pair(&mut host);
        peer.write_all(b"hello").unwrap();

        let transport = &mut host.streams[0].transport;
        let lost = io::Error::other("lost");
        let read = transport.restored(Ok(5), Err(lost));

        assert_eq!(read.unwrap(), 5);
        assert!(matches!(transport, NetTransport::Broken));

        let mut buf = [0; 8];
        let err = transport
            .read(&mut buf, NetWait::Forever, None)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    /// Two handshakes of one profile offering the same ALPN list share
    /// one rustls configuration, another list or the profile set again
    /// taking its own.
    #[cfg(feature = "rustls-ring")]
    #[test]
    fn the_handshakes_of_a_profile_share_one_rustls_configuration() {
        use std::sync::Arc;

        use crate::net::settings;

        let profile = NetProfile::default();
        let mut host = NetHost::new(Tls::default(), Proxy::None);

        let settings_of = |host: &mut NetHost, alpn: &str| {
            let settings = settings(&mut host.profiles, profile).unwrap();
            settings.rustls_config(vec![alpn.into()]).unwrap()
        };

        let first = settings_of(&mut host, "imap");
        let next = settings_of(&mut host, "imap");
        let other = settings_of(&mut host, "smtp");
        assert!(Arc::ptr_eq(&first, &next));
        assert!(!Arc::ptr_eq(&first, &other));
        assert_eq!(other.alpn_protocols, [b"smtp".to_vec()]);

        host.set_profile(profile, Tls::default(), Proxy::None);
        let reset = settings_of(&mut host, "imap");
        assert!(!Arc::ptr_eq(&first, &reset));
    }

    /// Under rustls, a record the session sends while reading (here the
    /// ClientHello of a session the peer answers with a warning alert)
    /// waits the write timeout at most: a peer reading nothing fails the
    /// read within it, and the stream is dropped.
    #[cfg(feature = "rustls-ring")]
    #[test]
    fn a_write_made_by_a_tls_read_waits_the_write_timeout_at_most() {
        use std::{sync::Arc, sync::mpsc, thread};

        use rustls::{ClientConfig, ClientConnection, RootCertStore};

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

        let socket = NetSocket::new(NetRawSocket::Tcp(socket));
        let mut host = NetHost::new(Tls::default(), Proxy::None);
        host.set_write_timeout(Some(Duration::from_millis(100)));
        host.streams.push(NetStream {
            handle: Handle(0),
            transport: NetTransport::Rustls(socket, Box::new(session)),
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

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
//! [`NetConnect`]: io_free::net::NetConnect
//! [`NetTlsUpgrade`]: io_free::net::NetTlsUpgrade
//! [`NetRead`]: io_free::net::NetRead
//! [`NetWrite`]: io_free::net::NetWrite

#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    fmt,
    io::{self, Read, Write},
    mem,
    net::TcpStream,
    time::Duration,
};

use io_free::{
    buffer::HostBuffers,
    net::{
        Handle, NetClose, NetConnect, NetEndpoint, NetError, NetIo, NetRead, NetTlsUpgrade,
        NetWrite, NetYield,
    },
    pump::Answer,
    vocab::Yields,
};
use log::{debug, trace};
#[cfg(windows)]
use uds_windows::UnixStream;

use crate::{proxy::Proxy, tls::Tls};

/// The shortest read timeout a socket takes, standing for a zero one.
const NET_MIN_READ_TIMEOUT: Duration = Duration::from_micros(1);

/// The streams of one application, each behind the handle it was given.
///
/// Every failure goes to the coroutine that asked, as a [`NetError`]
/// keeping its source chain. A read asking a timeout waits that long for
/// each socket read, then answers [`NetError::TimedOut`].
#[derive(Debug, Default)]
pub struct NetHost {
    tls: Tls,
    proxy: Proxy,
    streams: Vec<NetStream>,
    next: u32,
}

/// One stream: its transport and the host it connected to, the only name
/// an upgrade may verify.
#[derive(Debug)]
struct NetStream {
    handle: Handle,
    transport: NetTransport,
    host: String,
}

/// A socket, plain or secured.
#[derive(Debug)]
enum NetTransport {
    Plain(NetSocket),
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    Rustls(NetSocket, Box<rustls::ClientConnection>),
    #[cfg(feature = "native-tls")]
    NativeTls(native_tls::TlsStream<NetSocket>),
    /// Left behind by a failed upgrade, which consumed the socket.
    Broken,
}

/// The kernel objects a stream sits on, or a stream the application
/// opened itself.
enum NetSocket {
    Tcp(TcpStream),
    Unix(UnixStream),
    Adopted(Box<dyn NetAdopted>),
}

/// A stream [`NetHost::adopt`] takes: anything blocking that reads and
/// writes, and that may move to another thread with its host.
pub trait NetAdopted: Read + Write + Send {}

impl<T: Read + Write + Send> NetAdopted for T {}

impl NetHost {
    /// Creates a host connecting through `proxy` and securing its streams
    /// with `tls`.
    pub fn new(tls: Tls, proxy: Proxy) -> Self {
        Self {
            tls,
            proxy,
            ..Default::default()
        }
    }

    /// Opens a stream, running the handshake first when the endpoint is
    /// TLS.
    ///
    /// Handles count from 0, so the first stream of a host is the one a
    /// single-stream client names with its constant handle.
    pub fn connect(&mut self, endpoint: NetEndpoint) -> Result<Handle, NetError> {
        let (transport, host) = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                debug!("connect tcp stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = self.proxy.connect(&host, port).map_err(failed)?;
                (NetTransport::Plain(NetSocket::Tcp(tcp)), host)
            }
            NetEndpoint::Tls { host, port, alpn } => {
                debug!("connect tls stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = self.proxy.connect(&host, port).map_err(failed)?;
                let socket = NetSocket::Tcp(tcp);
                (secure(&self.tls, socket, &host, alpn)?, host)
            }
            NetEndpoint::Unix(path) => {
                debug!("connect unix stream");
                trace!("path: {path}");

                let unix = UnixStream::connect(&path).map_err(NetError::failed)?;
                (NetTransport::Plain(NetSocket::Unix(unix)), String::new())
            }
        };

        let handle = Handle(self.next);
        self.next += 1;
        self.streams.push(NetStream {
            handle,
            transport,
            host,
        });

        Ok(handle)
    }

    /// Secures a plain stream in place, keeping its handle.
    ///
    /// Only the host the stream connected to is verified. Bytes the
    /// coroutine left unread are refused before this is asked, so none
    /// can be taken for TLS.
    pub fn tls_upgrade(
        &mut self,
        handle: Handle,
        host: &str,
        alpn: Vec<String>,
    ) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let stream = &mut self.streams[i];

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
                stream.transport = secure(&self.tls, NetSocket::Tcp(tcp), host, alpn)?;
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
    /// With a `timeout`, each socket read waits that long at most.
    pub fn read(
        &mut self,
        handle: Handle,
        spare: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, NetError> {
        let i = self.index(handle)?;
        let transport = &mut self.streams[i].transport;

        if let Some(timeout) = timeout {
            let timeout = Some(timeout.max(NET_MIN_READ_TIMEOUT));
            transport
                .set_read_timeout(timeout)
                .map_err(NetError::failed)?;
        }

        let read = transport.read(spare);

        if timeout.is_some() {
            transport.set_read_timeout(None).map_err(NetError::failed)?;
        }

        read.map_err(|err| match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if timeout.is_some() => {
                NetError::TimedOut
            }
            _ => NetError::failed(err),
        })
    }

    /// Writes `bytes` whole, ciphering when the stream is secured.
    ///
    /// The coroutine reads the reply once its write is answered, so every
    /// byte is on the socket before this returns.
    pub fn write(&mut self, handle: Handle, bytes: &[u8]) -> Result<(), NetError> {
        let i = self.index(handle)?;
        self.streams[i]
            .transport
            .write(bytes)
            .map_err(NetError::failed)
    }

    /// Takes a stream the application opened itself (an in-memory peer, a
    /// socket pair, a transport of its own) under a new handle.
    ///
    /// The stream is plain and stays so: a TLS upgrade of it is refused.
    /// A read timeout is not enforced on it, the stream keeping its own.
    pub fn adopt(&mut self, stream: impl NetAdopted + 'static) -> Handle {
        let handle = Handle(self.next);
        self.next += 1;
        self.streams.push(NetStream {
            handle,
            transport: NetTransport::Plain(NetSocket::Adopted(Box::new(stream))),
            host: String::new(),
        });

        handle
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
    /// For a vocabulary embedding the group as `Net(group
    /// io_free::net_group)`, its arm is `Yield::Net(ask) =>
    /// host.answer(ask, answer)`.
    pub fn answer<V: NetIo, B: HostBuffers>(
        &mut self,
        ask: NetYield,
        mut answer: Answer<'_, V, B>,
    ) {
        match ask {
            NetYield::Connect(endpoint) => match self.connect(endpoint) {
                Ok(handle) => answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle))),
                Err(err) => answer.fail::<NetConnect>(err),
            },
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

/// Runs a client handshake for `host` over `socket` with the provider
/// `tls` picks, offering `alpn`.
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
) -> Result<NetTransport, NetError> {
    use crate::{stream, tls::TlsProvider};

    let mut tls = tls.clone();
    tls.rustls.alpn = alpn;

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
                session.complete_io(&mut socket).map_err(NetError::failed)?;
            }

            debug!("tls stream connected");
            Ok(NetTransport::Rustls(socket, Box::new(session)))
        }

        #[cfg(feature = "native-tls")]
        TlsProvider::NativeTls => {
            let alpn: Vec<&str> = tls.rustls.alpn.iter().map(String::as_str).collect();
            let connector = stream::native_tls_builder(&tls)
                .map_err(failed)?
                .request_alpns(&alpn)
                .build()
                .map_err(NetError::failed)?;
            let session = connector.connect(host, socket).map_err(|err| match err {
                native_tls::HandshakeError::Failure(err) => NetError::failed(err),
                native_tls::HandshakeError::WouldBlock(_) => {
                    NetError::failed(io::Error::from(io::ErrorKind::WouldBlock))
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
fn secure(_: &Tls, _: NetSocket, _: &str, _: Vec<String>) -> Result<NetTransport, NetError> {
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

impl NetTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.read(buf),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => rustls_read(session, socket, buf),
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
                session.writer().write_all(bytes)?;

                while session.wants_write() {
                    session.write_tls(socket)?;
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
}

/// Reads plaintext out of `session`, feeding it ciphertext from `socket`
/// until some comes out. A clean close of the session reads 0.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_read(
    session: &mut rustls::ClientConnection,
    socket: &mut NetSocket,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        match session.reader().read(buf) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            read => return read,
        }

        if session.read_tls(socket)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }

        session.process_new_packets().map_err(io::Error::other)?;

        while session.wants_write() {
            session.write_tls(socket)?;
        }
    }
}

fn broken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Stream broken by a failed upgrade",
    )
}

impl NetSocket {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.set_read_timeout(timeout),
            Self::Unix(unix) => unix.set_read_timeout(timeout),
            Self::Adopted(_) => Ok(()),
        }
    }
}

impl Read for NetSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(tcp) => tcp.read(buf),
            Self::Unix(unix) => unix.read(buf),
            Self::Adopted(stream) => stream.read(buf),
        }
    }
}

impl Write for NetSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(tcp) => tcp.write(buf),
            Self::Unix(unix) => unix.write(buf),
            Self::Adopted(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(tcp) => tcp.flush(),
            Self::Unix(unix) => unix.flush(),
            Self::Adopted(stream) => stream.flush(),
        }
    }
}

impl fmt::Debug for NetSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(tcp) => f.debug_tuple("Tcp").field(tcp).finish(),
            Self::Unix(unix) => f.debug_tuple("Unix").field(unix).finish(),
            Self::Adopted(_) => f.write_str("Adopted"),
        }
    }
}

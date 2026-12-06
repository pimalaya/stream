//! The io-free network answers over real sockets, against an in-process
//! rustls server: implicit TLS, a STARTTLS upgrade keeping its handle, the
//! refusals, and Native TLS when compiled in.
//!
//! The certificates are generated per run, a throwaway CA signing a leaf
//! for `localhost`; the CA is the client's extra trust anchor.
#![cfg(all(feature = "net", feature = "rustls-ring"))]

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use io_free::net::{Handle, NetEndpoint, NetError, NetProfile};
use pimalaya_stream::{
    net::NetHost,
    proxy::Proxy,
    tls::{Tls, TlsProvider, TlsServer},
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

/// The CA file for one run, and the server leaf it signed.
struct Pki {
    dir: PathBuf,
    ca: PathBuf,
    config: Arc<ServerConfig>,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pki(name: &str) -> Pki {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let dir = env::temp_dir().join(format!("pimalaya-stream-net-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "pimalaya-stream test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let chain = CertificateDer::pem_slice_iter(server_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(server_key.serialize_pem().as_bytes()).unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"smtp".to_vec()];

    let ca = dir.join("ca.pem");
    fs::write(&ca, ca_cert.pem()).unwrap();

    Pki {
        dir,
        ca,
        config: Arc::new(config),
    }
}

/// Serves one connection: with `starttls`, a plain `STARTTLS` line answered
/// `220` first, then a TLS session echoing one line behind the ALPN it
/// negotiated.
fn serve(pki: &Pki, starttls: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = pki.config.clone();

    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();

        if starttls {
            let mut line = String::new();
            BufReader::new(&mut tcp).read_line(&mut line).unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            tcp.write_all(b"220 Go\r\n").unwrap();
        }

        let conn = ServerConnection::new(config).unwrap();
        let mut tls = BufReader::new(StreamOwned::new(conn, tcp));
        let mut line = String::new();
        tls.read_line(&mut line).unwrap();

        let tls = tls.get_mut();
        let alpn = tls.conn.alpn_protocol().unwrap_or_default().to_vec();
        let alpn = String::from_utf8(alpn).unwrap();
        write!(tls, "{alpn} {line}").unwrap();
        tls.flush().unwrap();
    });

    port
}

fn host(pki: &Pki, provider: TlsProvider) -> NetHost {
    let tls = Tls {
        provider: Some(provider),
        server: Some(TlsServer {
            cert: pki.ca.clone(),
        }),
        ..Default::default()
    };

    NetHost::new(tls, Proxy::None)
}

/// Reads until a line ends, the way a protocol coroutine reads a reply.
fn read_line(host: &mut NetHost, handle: Handle) -> String {
    let mut line = Vec::new();
    let mut buf = [0u8; 64];

    while !line.ends_with(b"\n") {
        let n = host.read(handle, &mut buf, None).unwrap();
        assert!(n > 0, "stream ended after {line:?}");
        line.extend_from_slice(&buf[..n]);
    }

    String::from_utf8(line).unwrap()
}

#[test]
fn implicit_tls_negotiates_the_asked_alpn() {
    let pki = pki("implicit");
    let port = serve(&pki, false);
    let mut host = host(&pki, TlsProvider::Rustls);

    let endpoint = NetEndpoint::Tls {
        host: "localhost".into(),
        port,
        alpn: vec!["smtp".into()],
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    host.write(handle, b"ping\r\n").unwrap();

    assert_eq!(read_line(&mut host, handle), "smtp ping\r\n");
}

#[test]
fn starttls_secures_the_stream_under_its_handle() {
    let pki = pki("starttls");
    let port = serve(&pki, true);
    let mut host = host(&pki, TlsProvider::Rustls);

    let endpoint = NetEndpoint::Tcp {
        host: "localhost".into(),
        port,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    host.write(handle, b"STARTTLS\r\n").unwrap();
    assert_eq!(read_line(&mut host, handle), "220 Go\r\n");

    host.tls_upgrade(handle, "localhost", vec!["smtp".into()])
        .unwrap();
    host.write(handle, b"ping\r\n").unwrap();

    assert_eq!(read_line(&mut host, handle), "smtp ping\r\n");
}

#[test]
fn an_upgrade_naming_another_host_is_refused() {
    let pki = pki("other-host");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut host = host(&pki, TlsProvider::Rustls);

    let endpoint = NetEndpoint::Tcp {
        host: "localhost".into(),
        port,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    let refused = host.tls_upgrade(handle, "example.org", Vec::new());

    let err = refused.unwrap_err().to_string();
    assert_eq!(err, "Network request failed");
}

#[test]
fn a_silent_peer_times_the_read_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut host = NetHost::new(Tls::default(), Proxy::None);

    let endpoint = NetEndpoint::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    let (_peer, _) = listener.accept().unwrap();

    let mut buf = [0u8; 8];
    let timeout = Duration::from_millis(50);
    let start = Instant::now();
    let read = host.read(handle, &mut buf, Some(timeout));
    let elapsed = start.elapsed();

    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
    assert!(elapsed >= timeout, "answered after {elapsed:?}");
    assert!(elapsed < NET_DEADLINE_BOUND, "answered after {elapsed:?}");
}

#[test]
fn two_reads_asking_different_timeouts_each_honour_their_own() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let (handle, _peer) = plain_pair(&mut host);

    let short = Duration::from_millis(50);
    let long = Duration::from_millis(400);
    let mut waited = Vec::new();

    for timeout in [short, long, short] {
        let start = Instant::now();
        let read = host.read(handle, &mut [0u8; 8], Some(timeout));
        assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
        waited.push(start.elapsed());
    }

    assert!(waited[0] >= short, "{waited:?}");
    assert!(waited[1] >= long, "{waited:?}");
    assert!(waited[2] >= short && waited[2] < long, "{waited:?}");
}

#[test]
fn a_read_asking_none_after_one_asking_a_timeout_waits_for_late_bytes() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let (handle, mut peer) = plain_pair(&mut host);

    let read = host.read(handle, &mut [0u8; 8], Some(Duration::from_millis(50)));
    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");

    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        peer.write_all(b"late\r\n").unwrap();
        peer
    });

    assert_eq!(read_line(&mut host, handle), "late\r\n");
    drop(writer.join().unwrap());
}

#[test]
fn an_unknown_handle_is_refused() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);

    assert!(host.write(Handle(7), b"x").is_err());
    assert!(host.read(Handle(7), &mut [0u8; 1], None).is_err());
}

/// A host whose profile 0 trusts the system roots alone and whose profile
/// 1 trusts the run's CA.
fn two_profiles(pki: &Pki) -> NetHost {
    let system = Tls {
        provider: Some(TlsProvider::Rustls),
        ..Default::default()
    };
    let private = Tls {
        provider: Some(TlsProvider::Rustls),
        server: Some(TlsServer {
            cert: pki.ca.clone(),
        }),
        ..Default::default()
    };

    let mut host = NetHost::new(system, Proxy::None);
    host.set_profile(NetProfile(1), private, Proxy::None);
    host
}

#[test]
fn each_profile_connects_with_its_own_trust() {
    let pki = pki("profiles-implicit");
    let mut host = two_profiles(&pki);
    let endpoint = |port| NetEndpoint::Tls {
        host: "localhost".into(),
        port,
        alpn: vec!["smtp".into()],
    };

    let handle = host.connect(endpoint(serve(&pki, false)), NetProfile(1));
    let handle = handle.unwrap();
    host.write(handle, b"ping\r\n").unwrap();
    assert_eq!(read_line(&mut host, handle), "smtp ping\r\n");

    let refused = host.connect(endpoint(serve(&pki, false)), NetProfile(0));
    assert!(refused.is_err(), "{refused:?}");
}

#[test]
fn an_upgrade_takes_the_tls_of_its_streams_profile() {
    let pki = pki("profiles-starttls");
    let mut host = two_profiles(&pki);
    let starttls = |host: &mut NetHost, profile| {
        let endpoint = NetEndpoint::Tcp {
            host: "localhost".into(),
            port: serve(&pki, true),
        };
        let handle = host.connect(endpoint, profile).unwrap();
        host.write(handle, b"STARTTLS\r\n").unwrap();
        assert_eq!(read_line(host, handle), "220 Go\r\n");
        host.tls_upgrade(handle, "localhost", vec!["smtp".into()])
    };

    assert!(starttls(&mut host, NetProfile(1)).is_ok());
    assert!(starttls(&mut host, NetProfile(0)).is_err());
}

#[test]
fn an_unknown_profile_is_refused_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut host = NetHost::new(Tls::default(), Proxy::None);

    let endpoint = NetEndpoint::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    let refused = host.connect(endpoint, NetProfile(9));
    assert!(refused.is_err(), "{refused:?}");

    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err(), "a socket was opened");
}

#[cfg(feature = "native-tls")]
#[test]
fn native_tls_secures_the_same_way() {
    let pki = pki("native");
    let port = serve(&pki, true);
    let mut host = host(&pki, TlsProvider::NativeTls);

    let endpoint = NetEndpoint::Tcp {
        host: "localhost".into(),
        port,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    host.write(handle, b"STARTTLS\r\n").unwrap();
    assert_eq!(read_line(&mut host, handle), "220 Go\r\n");

    host.tls_upgrade(handle, "localhost", vec!["smtp".into()])
        .unwrap();
    host.write(handle, b"ping\r\n").unwrap();

    assert_eq!(read_line(&mut host, handle), "smtp ping\r\n");
}

/// How many zero-timeout reads a test asks in a row.
const NET_ZERO_READS: u32 = 100;

/// The bound those reads stay under together: loose, so that a loaded
/// machine never fails it, yet under one timer tick per read, the cost of
/// a socket read timeout however short.
const NET_ZERO_READ_BOUND: Duration = Duration::from_millis(50);

/// Reads the idle `handle` [`NET_ZERO_READS`] times with a zero timeout,
/// each timing out; gives how long they took.
fn zero_reads(host: &mut NetHost, handle: Handle) -> Duration {
    let start = Instant::now();

    for _ in 0..NET_ZERO_READS {
        let read = host.read(handle, &mut [0u8; 8], Some(Duration::ZERO));
        assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
    }

    start.elapsed()
}

/// A plain stream to a loopback peer, with the peer's end.
fn plain_pair(host: &mut NetHost) -> (Handle, std::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let endpoint = NetEndpoint::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    (handle, peer)
}

#[test]
fn a_zero_timeout_read_of_an_idle_stream_times_out_at_once() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let (handle, _peer) = plain_pair(&mut host);

    let elapsed = zero_reads(&mut host, handle);
    assert!(elapsed < NET_ZERO_READ_BOUND, "waited {elapsed:?}");
}

#[test]
fn a_zero_timeout_read_takes_what_is_there_then_blocks_again() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let (handle, mut peer) = plain_pair(&mut host);

    peer.write_all(b"hi").unwrap();
    thread::sleep(Duration::from_millis(50));

    let mut buf = [0u8; 8];
    let n = host.read(handle, &mut buf, Some(Duration::ZERO)).unwrap();
    assert_eq!(&buf[..n], b"hi");

    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        peer.write_all(b"later").unwrap();
        peer
    });

    let n = host.read(handle, &mut buf, None).unwrap();
    assert_eq!(&buf[..n], b"later", "the stream stayed non-blocking");

    drop(writer.join().unwrap());
    thread::sleep(Duration::from_millis(50));
    let read = host.read(handle, &mut buf, Some(Duration::ZERO));
    assert!(matches!(read, Ok(0)), "{read:?}");
}

#[test]
fn a_zero_timeout_read_of_an_idle_tls_stream_times_out_at_once() {
    let pki = pki("zero-timeout");
    let port = serve(&pki, false);
    let mut host = host(&pki, TlsProvider::Rustls);

    let endpoint = NetEndpoint::Tls {
        host: "localhost".into(),
        port,
        alpn: vec!["smtp".into()],
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();

    let elapsed = zero_reads(&mut host, handle);
    assert!(elapsed < NET_ZERO_READ_BOUND, "waited {elapsed:?}");

    host.write(handle, b"ping\r\n").unwrap();
    assert_eq!(read_line(&mut host, handle), "smtp ping\r\n");
}

/// The connect and write timeout the deadline tests give a host.
const NET_DEADLINE: Duration = Duration::from_millis(100);

/// The bound a request under [`NET_DEADLINE`] answers within: loose, so
/// that a loaded machine never fails it, yet far under the 30 s a silent
/// peer holds its socket.
const NET_DEADLINE_BOUND: Duration = Duration::from_secs(5);

/// A host whose connects and writes take [`NET_DEADLINE`] at most.
fn bounded(mut host: NetHost) -> NetHost {
    host.set_connect_timeout(Some(NET_DEADLINE));
    host.set_write_timeout(Some(NET_DEADLINE));
    host
}

/// Accepts one connection and holds it 30 s, answering and reading
/// nothing; with `starttls`, answers a `STARTTLS` line with `220` first.
fn serve_silent(starttls: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();

        if starttls {
            let mut line = String::new();
            BufReader::new(&mut tcp).read_line(&mut line).unwrap();
            tcp.write_all(b"220 Go\r\n").unwrap();
        }

        thread::sleep(Duration::from_secs(30));
        drop(tcp);
    });

    port
}

/// Runs `f` on its own thread and gives what it answered and how long it
/// took, failing the test when it is still running after
/// [`NET_DEADLINE_BOUND`].
fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> (T, Duration) {
    let (done, wait) = std::sync::mpsc::channel();
    let start = Instant::now();

    thread::spawn(move || {
        let _ = done.send(f());
    });

    match wait.recv_timeout(NET_DEADLINE_BOUND) {
        Ok(out) => (out, start.elapsed()),
        Err(_) => {
            panic!("still blocked {NET_DEADLINE_BOUND:?} past a deadline of {NET_DEADLINE:?}")
        }
    }
}

fn tls_endpoint(port: u16) -> NetEndpoint {
    NetEndpoint::Tls {
        host: "localhost".into(),
        port,
        alpn: vec!["smtp".into()],
    }
}

#[test]
fn a_silent_tls_server_fails_the_connect_within_the_deadline() {
    let port = serve_silent(false);

    let (connected, _) = within(move || {
        let tls = Tls {
            provider: Some(TlsProvider::Rustls),
            ..Default::default()
        };
        let mut host = bounded(NetHost::new(tls, Proxy::None));
        host.connect(tls_endpoint(port), NetProfile::default())
    });

    assert!(
        matches!(connected, Err(NetError::TimedOut)),
        "{connected:?}"
    );
}

#[cfg(feature = "native-tls")]
#[test]
fn a_silent_tls_server_fails_the_native_tls_connect_within_the_deadline() {
    let port = serve_silent(false);

    let (connected, _) = within(move || {
        let tls = Tls {
            provider: Some(TlsProvider::NativeTls),
            ..Default::default()
        };
        let mut host = bounded(NetHost::new(tls, Proxy::None));
        host.connect(tls_endpoint(port), NetProfile::default())
    });

    assert!(
        matches!(connected, Err(NetError::TimedOut)),
        "{connected:?}"
    );
}

#[test]
fn a_starttls_upgrade_against_a_silent_peer_fails_within_the_deadline() {
    let port = serve_silent(true);

    let (upgraded, _) = within(move || {
        let tls = Tls {
            provider: Some(TlsProvider::Rustls),
            ..Default::default()
        };
        let mut host = bounded(NetHost::new(tls, Proxy::None));
        let endpoint = NetEndpoint::Tcp {
            host: "localhost".into(),
            port,
        };
        let handle = host.connect(endpoint, NetProfile::default()).unwrap();
        host.write(handle, b"STARTTLS\r\n").unwrap();
        assert_eq!(read_line(&mut host, handle), "220 Go\r\n");
        host.tls_upgrade(handle, "localhost", vec!["smtp".into()])
    });

    assert!(matches!(upgraded, Err(NetError::TimedOut)), "{upgraded:?}");
}

#[test]
fn a_silent_socks5_proxy_fails_the_connect_within_the_deadline() {
    let port = serve_silent(false);

    let (connected, _) = within(move || {
        let proxy = Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port,
            auth: None,
        };
        let mut host = bounded(NetHost::new(Tls::default(), proxy));
        let endpoint = NetEndpoint::Tcp {
            host: "imap.example.org".into(),
            port: 993,
        };
        host.connect(endpoint, NetProfile::default())
    });

    assert!(
        matches!(connected, Err(NetError::TimedOut)),
        "{connected:?}"
    );
}

/// Serves one connection as a proxy: for each exchange, reads exactly the
/// given number of bytes, then answers its bytes in one write. Keeps the
/// connection open until the client closes it.
fn serve_proxy(exchanges: Vec<(usize, Vec<u8>)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();

        for (n, reply) in exchanges {
            let mut request = vec![0; n];
            tcp.read_exact(&mut request).unwrap();
            tcp.write_all(&reply).unwrap();
        }

        let _ = tcp.read_to_end(&mut Vec::new());
    });

    port
}

/// The target's greeting, sent by the proxy in the same write as its reply.
const NET_GREETING: &[u8] = b"* OK IMAP4rev1 ready\r\n";

#[test]
fn a_greeting_sent_with_the_http_proxy_reply_reaches_the_coroutine() {
    let request = "CONNECT imap.example.org:143 HTTP/1.1\r\nHost: imap.example.org:143\r\n\r\n";
    let mut reply = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
    reply.extend_from_slice(NET_GREETING);
    let port = serve_proxy(vec![(request.len(), reply)]);

    let proxy = Proxy::Http {
        host: "127.0.0.1".into(),
        port,
        auth: None,
    };
    let mut host = bounded(NetHost::new(Tls::default(), proxy));
    host.set_read_timeout(Some(NET_DEADLINE_BOUND));
    let endpoint = NetEndpoint::Tcp {
        host: "imap.example.org".into(),
        port: 143,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();

    assert_eq!(read_line(&mut host, handle).as_bytes(), NET_GREETING);
}

#[test]
fn a_greeting_sent_with_the_socks5_proxy_reply_reaches_the_coroutine() {
    let request = 3 + 2 + "imap.example.org".len() + 2;
    let mut reply = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    reply.extend_from_slice(NET_GREETING);
    let port = serve_proxy(vec![(3, vec![0x05, 0x00]), (request, reply)]);

    let proxy = Proxy::Socks5 {
        host: "127.0.0.1".into(),
        port,
        auth: None,
    };
    let mut host = bounded(NetHost::new(Tls::default(), proxy));
    host.set_read_timeout(Some(NET_DEADLINE_BOUND));
    let endpoint = NetEndpoint::Tcp {
        host: "imap.example.org".into(),
        port: 143,
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();

    assert_eq!(read_line(&mut host, handle).as_bytes(), NET_GREETING);
}

/// More bytes than the loopback socket buffers of both ends hold.
const NET_LARGE_WRITE: usize = 64 * 1024 * 1024;

#[test]
fn a_peer_not_reading_fails_a_large_write_within_the_deadline() {
    let port = serve_silent(false);

    let ((written, next), _) = within(move || {
        let mut host = bounded(NetHost::new(Tls::default(), Proxy::None));
        let endpoint = NetEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port,
        };
        let handle = host.connect(endpoint, NetProfile::default()).unwrap();
        let written = host.write(handle, &vec![b'x'; NET_LARGE_WRITE]);
        let next = host.write(handle, b"x");
        (written, next)
    });

    assert!(matches!(written, Err(NetError::TimedOut)), "{written:?}");
    assert!(matches!(next, Err(NetError::Failed(_))), "{next:?}");
}

/// Accepts one TLS session, then reads nothing for 30 s.
fn serve_tls_not_reading(pki: &Pki) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = pki.config.clone();

    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut conn = ServerConnection::new(config).unwrap();

        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }

        thread::sleep(Duration::from_secs(30));
        drop(tcp);
    });

    port
}

#[test]
fn a_tls_peer_not_reading_fails_a_large_write_within_the_deadline() {
    let pki = pki("write-deadline");
    let port = serve_tls_not_reading(&pki);
    let mut host = bounded(host(&pki, TlsProvider::Rustls));

    let ((written, next), _) = within(move || {
        let handle = host.connect(tls_endpoint(port), NetProfile::default());
        let handle = handle.unwrap();
        let written = host.write(handle, &vec![b'x'; NET_LARGE_WRITE]);
        let next = host.write(handle, b"x");
        (written, next)
    });

    assert!(matches!(written, Err(NetError::TimedOut)), "{written:?}");
    assert!(matches!(next, Err(NetError::Failed(_))), "{next:?}");
}

/// The size of a write that rustls cannot buffer in one go.
const NET_TLS_LARGE_WRITE: usize = 1024 * 1024;

/// Accepts one TLS session, reads [`NET_TLS_LARGE_WRITE`] bytes, then
/// answers a line.
fn serve_tls_counting(pki: &Pki) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = pki.config.clone();

    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = vec![0u8; NET_TLS_LARGE_WRITE];
        std::io::Read::read_exact(&mut tls, &mut buf).unwrap();
        tls.write_all(b"all read\r\n").unwrap();
        tls.flush().unwrap();
        thread::sleep(Duration::from_secs(1));
    });

    port
}

#[test]
fn a_large_write_reaches_the_tls_peer_whole() {
    let pki = pki("large-write");
    let port = serve_tls_counting(&pki);
    let mut host = host(&pki, TlsProvider::Rustls);

    let handle = host.connect(tls_endpoint(port), NetProfile::default());
    let handle = handle.unwrap();
    let written = host.write(handle, &vec![b'x'; NET_TLS_LARGE_WRITE]);

    assert!(written.is_ok(), "{written:?}");
    assert_eq!(read_line(&mut host, handle), "all read\r\n");
}

#[test]
fn without_deadlines_a_peer_reading_late_takes_the_whole_write() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    let (handle, peer) = plain_pair(&mut host);

    let reader = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        let mut count = 0;
        let mut peer = peer;
        let mut buf = vec![0u8; 64 * 1024];

        while let Ok(n @ 1..) = std::io::Read::read(&mut peer, &mut buf) {
            count += n;
        }

        count
    });

    let size = 16 * 1024 * 1024;
    host.write(handle, &vec![b'x'; size]).unwrap();
    host.close(handle).unwrap();

    assert_eq!(reader.join().unwrap(), size);
}

/// Accepts one TLS session and sends a line 300 ms after the handshake.
fn serve_tls_late(pki: &Pki) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = pki.config.clone();

    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);

        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }

        thread::sleep(Duration::from_millis(300));
        tls.write_all(b"late\r\n").unwrap();
        tls.flush().unwrap();
        thread::sleep(Duration::from_secs(1));
    });

    port
}

#[test]
fn the_connect_deadline_leaves_no_timeout_on_a_tls_stream() {
    let pki = pki("connect-deadline-gone");
    let port = serve_tls_late(&pki);
    let mut host = bounded(host(&pki, TlsProvider::Rustls));

    let handle = host.connect(tls_endpoint(port), NetProfile::default());
    let handle = handle.unwrap();

    assert_eq!(read_line(&mut host, handle), "late\r\n");
}

#[test]
fn a_read_asking_none_times_out_under_the_read_deadline() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    host.set_read_timeout(Some(NET_DEADLINE));
    let (handle, peer) = plain_pair(&mut host);

    let (read, elapsed) = within(move || {
        let read = host.read(handle, &mut [0u8; 8], None);
        drop(peer);
        read
    });

    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
    assert!(elapsed >= NET_DEADLINE, "answered after {elapsed:?}");
}

#[test]
fn a_read_asking_a_timeout_keeps_it_under_the_read_deadline() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    host.set_read_timeout(Some(Duration::from_secs(60)));
    let (handle, peer) = plain_pair(&mut host);

    let (read, _) = within(move || {
        let read = host.read(handle, &mut [0u8; 8], Some(NET_DEADLINE));
        drop(peer);
        read
    });

    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
}

#[test]
fn a_zero_timeout_read_waits_for_none_under_the_read_deadline() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    host.set_read_timeout(Some(NET_DEADLINE));
    let (handle, _peer) = plain_pair(&mut host);

    let elapsed = zero_reads(&mut host, handle);
    assert!(elapsed < NET_ZERO_READ_BOUND, "waited {elapsed:?}");
}

#[test]
fn the_read_deadline_leaves_no_timeout_on_the_stream() {
    let mut host = NetHost::new(Tls::default(), Proxy::None);
    host.set_read_timeout(Some(NET_DEADLINE));
    let (handle, mut peer) = plain_pair(&mut host);

    let mut buf = [0u8; 8];
    let read = host.read(handle, &mut buf, None);
    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");

    host.set_read_timeout(None);

    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        peer.write_all(b"late\r\n").unwrap();
        peer
    });

    assert_eq!(read_line(&mut host, handle), "late\r\n");
    drop(writer.join().unwrap());
}

#[test]
fn the_deadlines_leave_no_timeout_on_a_plain_stream() {
    let mut host = bounded(NetHost::new(Tls::default(), Proxy::None));
    let (handle, mut peer) = plain_pair(&mut host);

    host.write(handle, b"ping\r\n").unwrap();

    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        peer.write_all(b"late\r\n").unwrap();
        peer
    });

    assert_eq!(read_line(&mut host, handle), "late\r\n");
    drop(writer.join().unwrap());
}

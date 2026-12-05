//! The io-free network answers over real sockets, against an in-process
//! rustls server: implicit TLS, a STARTTLS upgrade keeping its handle, the
//! refusals, and Native TLS when compiled in.
//!
//! The certificates are generated per run, a throwaway CA signing a leaf
//! for `localhost`; the CA is the client's extra trust anchor.
#![cfg(all(feature = "net", feature = "rustls-ring"))]

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::PathBuf,
    sync::Arc,
    thread,
    time::Duration,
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
    let read = host.read(handle, &mut buf, Some(Duration::from_millis(50)));

    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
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

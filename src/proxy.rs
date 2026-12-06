//! How a connection reaches its target.
//!
//! [`Proxy`] selects it: directly, through a SOCKS5 proxy,
//! through an HTTP `CONNECT` proxy, or, the default, resolved from the
//! environment at connect time. Every transport (IMAP, SMTP, HTTP, ...)
//! funnels through [`Proxy::connect`], so proxy support is
//! uniform across protocols.
//!
//! Only the tunnel model is implemented: the target host and port stay
//! opaque to the proxy, TLS still terminates at the target, and
//! certificate validation stays bound to the target host (the connect
//! returns a plain [`TcpStream`] to the target; the caller upgrades it).
//! Plaintext HTTP forward proxying (absolute-URI request lines) is
//! intentionally unsupported: it would leak proxy awareness into the HTTP
//! layer, and every Pimalaya HTTP backend is HTTPS.
//!
//! The handshakes themselves live in the `io-proxy` crate (io-free
//! coroutines for SOCKS5 and HTTP `CONNECT`); this module only owns the
//! config concerns: resolving [`Proxy::System`] from the
//! environment, `no_proxy` bypass and URL parsing, and runs those
//! coroutines over the socket with io-proxy's blocking pump, which reads
//! one byte at a time so the socket starts at the tunnel's first byte.
//!
//! Logging follows the crate rules: debug marks the connect decision
//! (kind, proxy endpoint, source). Credentials never reach the logs.

use std::{
    env,
    ffi::OsString,
    io,
    net::{Ipv6Addr, TcpStream, ToSocketAddrs},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use io_proxy::{
    client::{HANDLE, IO, run},
    http::connect::{HttpCredentials, http_connect},
    socks::v5::{address::Socks5Address, auth::Socks5Credentials, connect::socks5_connect},
};
use log::debug;
use percent_encoding::percent_decode_str;
use secrecy::SecretString;
use url::Url;

/// Username/password credentials for a proxy.
///
/// The password is held in a [`SecretString`] and redacted from the
/// [`Debug`] output.
#[derive(Clone, Debug)]
pub struct ProxyAuth {
    /// Proxy username.
    pub user: String,
    /// Proxy password.
    pub pass: SecretString,
}

/// How a TCP connection reaches its target.
#[derive(Clone, Debug, Default)]
pub enum Proxy {
    /// Direct connection, no proxy.
    None,
    /// Tunnel through a SOCKS5 proxy (RFC 1928); the proxy resolves the
    /// target hostname (socks5h semantics).
    Socks5 {
        /// Proxy host.
        host: String,
        /// Proxy port.
        port: u16,
        /// Optional username/password authentication (RFC 1929).
        auth: Option<ProxyAuth>,
    },
    /// Tunnel through an HTTP proxy via the `CONNECT` method.
    Http {
        /// Proxy host.
        host: String,
        /// Proxy port.
        port: u16,
        /// Optional `Proxy-Authorization: Basic` credentials.
        auth: Option<ProxyAuth>,
    },
    /// Resolve from the environment at connect time (default).
    ///
    /// A `no_proxy` match (plus loopback, always) bypasses the proxy;
    /// otherwise `all_proxy` wins, then `https_proxy`. Both the lowercase
    /// and uppercase spellings are read, lowercase first, an empty value
    /// counting as unset. Only the first variable set is read: a value
    /// that is not a proxy URL ([`Self::from_url`]) fails the connect,
    /// naming the variable and the cause, rather than going on to the
    /// next variable or connecting directly.
    #[default]
    System,
}

impl Proxy {
    /// Parses a proxy URL such as `socks5://user:pass@host:1080` or
    /// `http://proxy.corp:3128`.
    ///
    /// `socks5`, `socks5h` and `socks` map to [`Self::Socks5`]; `http`
    /// maps to [`Self::Http`] (`CONNECT` tunnelling). `https` fails, with
    /// or without credentials: it means TLS between the client and the
    /// proxy, which this crate does not speak, and taking it as plain
    /// HTTP would send a `Proxy-Authorization` believed encrypted in
    /// clear. A proxy speaking plain HTTP is named `http://`.
    ///
    /// A username makes credentials, the password empty when absent. Both
    /// are percent-decoded as UTF-8, so `al%40ice` authenticates as
    /// `al@ice`. Credentials that could never authenticate fail here: a
    /// username or password that does not decode, SOCKS5 credentials
    /// outside the 1 to 255 bytes of RFC 1929 (a username without a
    /// password included), an HTTP username holding a colon, which RFC
    /// 7617 forbids.
    ///
    /// An error shows the scheme, host and port of the URL only, never
    /// its userinfo, path or query, which may hold credentials.
    pub fn from_url(raw: &str) -> Result<Self> {
        let url = Url::parse(raw).context("parse proxy url")?;

        if url.scheme() == "https" {
            bail!(
                "proxy url {} asks for TLS to the proxy, which is not supported: a \
                 proxy speaking plain HTTP is named `http://`",
                url_location(&url)
            );
        }

        let host = url
            .host_str()
            .with_context(|| format!("proxy url {} has no host", url_location(&url)))?
            .to_string();

        let auth = match url.username() {
            "" => None,
            user => {
                let user = percent_decode_str(user)
                    .decode_utf8()
                    .ok()
                    .with_context(|| {
                        let location = url_location(&url);
                        format!("proxy url {location} has a username that is not UTF-8")
                    })?;
                let pass = url.password().unwrap_or_default();
                let pass = percent_decode_str(pass)
                    .decode_utf8()
                    .ok()
                    .with_context(|| {
                        let location = url_location(&url);
                        format!("proxy url {location} has a password that is not UTF-8")
                    })?;

                Some(ProxyAuth {
                    user: user.into_owned(),
                    pass: SecretString::from(pass.into_owned()),
                })
            }
        };

        match url.scheme() {
            "socks5" | "socks5h" | "socks" => {
                if let Some(auth) = &auth {
                    Socks5Credentials::new(&auth.user, auth.pass.clone()).with_context(|| {
                        let location = url_location(&url);
                        format!("proxy url {location} has invalid SOCKS5 credentials")
                    })?;
                }

                let port = url_port(raw, &url).unwrap_or(1080);
                Ok(Self::Socks5 { host, port, auth })
            }
            "http" => {
                if auth.as_ref().is_some_and(|auth| auth.user.contains(':')) {
                    bail!(
                        "proxy url {} has a username holding a colon, which Basic \
                         authentication cannot carry",
                        url_location(&url)
                    );
                }

                let port = url_port(raw, &url).unwrap_or(8080);
                Ok(Self::Http { host, port, auth })
            }
            other => bail!(
                "unsupported proxy scheme `{other}` in {}",
                url_location(&url)
            ),
        }
    }

    /// Opens a plain [`TcpStream`] to `host:port`, tunnelling through
    /// this proxy.
    ///
    /// [`Self::System`] is resolved against the environment here (never
    /// before), so `no_proxy` sees the actual target. On success the
    /// returned stream is positioned at the start of the tunnel, ready
    /// for the caller's TLS handshake or plaintext protocol.
    ///
    /// [`Self::System`] fails when the first proxy variable set in the
    /// environment is not a proxy URL (an `https` one included), rather
    /// than connecting directly ([`Self::from_url`]).
    ///
    /// An IPv6 literal is taken with or without its URL brackets.
    pub fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        self.connect_within(host, port, None)
    }

    /// Opens a plain [`TcpStream`] as [`Self::connect`] does, each socket
    /// operation waiting `timeout` at most: the connect to each address
    /// `host` (or the proxy's host) resolves to, then the reads and
    /// writes of the proxy's handshake.
    ///
    /// The name resolution waits for ever whatever `timeout`. A proxied
    /// stream keeps `timeout` as its read and write timeouts, for the
    /// caller to remove once its own handshake is done.
    pub(crate) fn connect_within(
        &self,
        host: &str,
        port: u16,
        timeout: Option<Duration>,
    ) -> Result<TcpStream> {
        let literal = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));

        let host = match literal {
            Some(ip) if ip.parse::<Ipv6Addr>().is_ok() => ip,
            _ => host,
        };

        let (proxy, source) = match self {
            Self::System => Self::from_env(host)?,
            other => (other.clone(), "config"),
        };

        match &proxy {
            Self::None => {
                debug!("connect {host}:{port} directly (source: {source})");
                Ok(tcp_connect(host, port, timeout)
                    .with_context(|| format!("connect {host}:{port}"))?)
            }
            Self::Socks5 {
                host: phost,
                port: pport,
                auth,
            } => {
                debug!("connect {host}:{port} via socks5 proxy {phost}:{pport} (source: {source})");
                let mut tcp = tcp_connect(phost, *pport, timeout)
                    .with_context(|| format!("connect socks5 proxy {phost}:{pport}"))?;
                tcp_bound(&tcp, timeout)?;
                let target = Socks5Address::new(host, port)?;
                let credentials = match auth {
                    Some(auth) => Some(Socks5Credentials::new(&auth.user, auth.pass.clone())?),
                    None => None,
                };
                let handshake = socks5_connect(IO, HANDLE, &target, credentials.as_ref());
                run(&mut tcp, handshake)
                    .with_context(|| format!("socks5 handshake to {host}:{port}"))?;
                Ok(tcp)
            }
            Self::Http {
                host: phost,
                port: pport,
                auth,
            } => {
                debug!("connect {host}:{port} via http proxy {phost}:{pport} (source: {source})");
                let mut tcp = tcp_connect(phost, *pport, timeout)
                    .with_context(|| format!("connect http proxy {phost}:{pport}"))?;
                tcp_bound(&tcp, timeout)?;
                let credentials = auth
                    .as_ref()
                    .map(|auth| HttpCredentials::new(&auth.user, auth.pass.clone()));
                let handshake = http_connect(IO, HANDLE, host, port, credentials.as_ref());
                run(&mut tcp, handshake)
                    .with_context(|| format!("http connect to {host}:{port}"))?;
                Ok(tcp)
            }
            Self::System => unreachable!("System proxy resolved before match"),
        }
    }

    /// Resolves [`Self::System`] against the environment for
    /// `target_host`, returning the concrete proxy and a label naming
    /// the source (for logs).
    ///
    /// Fails as [`Self::from_vars`] does, a `no_proxy` match bypassing
    /// the variables unread.
    fn from_env(target_host: &str) -> Result<(Self, &'static str)> {
        if Self::bypasses(target_host) {
            return Ok((Self::None, "no_proxy"));
        }

        Self::from_vars(|name| env::var_os(name))
    }

    /// Resolves the proxy the first set of `all_proxy`, `ALL_PROXY`,
    /// `https_proxy` and `HTTPS_PROXY` names, `var` reading each
    /// variable, returning it with the variable's name (for logs), or
    /// [`Self::None`] when none is set. An empty value counts as unset.
    ///
    /// The first variable set is the only one read: when its value is
    /// not UTF-8 or not a proxy URL ([`Self::from_url`]), the resolution
    /// fails, naming the variable and the cause, never the credentials,
    /// rather than going on to the next variable or to a direct
    /// connection, so a typo never bypasses the proxy the user asked for.
    fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Result<(Self, &'static str)> {
        for name in ["all_proxy", "ALL_PROXY", "https_proxy", "HTTPS_PROXY"] {
            let Some(raw) = var(name).filter(|raw| !raw.is_empty()) else {
                continue;
            };

            let proxy = match raw.into_string() {
                Ok(raw) => Self::from_url(&raw),
                Err(_) => Err(anyhow!("value is not UTF-8")),
            };

            return Ok((proxy.with_context(|| format!("invalid {name}"))?, name));
        }

        Ok((Self::None, "direct"))
    }

    /// Whether `host` bypasses the proxy: loopback always, plus any
    /// `no_proxy` entry (suffix match, or `*` for everything).
    fn bypasses(host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();

        // NOTE: a proxy cannot reach the caller's own loopback
        if host == "localhost"
            || host.ends_with(".localhost")
            || host == "127.0.0.1"
            || host == "::1"
        {
            return true;
        }

        let Some(no_proxy) = Self::env_var("no_proxy") else {
            return false;
        };

        for entry in no_proxy.split(',') {
            let entry = entry
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();

            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                return true;
            }
            if host == entry || host.ends_with(&format!(".{entry}")) {
                return true;
            }
        }

        false
    }

    /// Reads an environment proxy variable, lowercase spelling first
    /// then uppercase, treating an empty value as unset.
    fn env_var(lower: &str) -> Option<String> {
        let non_empty = |v: String| if v.is_empty() { None } else { Some(v) };
        env::var(lower)
            .ok()
            .and_then(non_empty)
            .or_else(|| env::var(lower.to_uppercase()).ok().and_then(non_empty))
    }
}

/// The scheme, host and port of `url`, all an error or a log shows of
/// a proxy URL: its userinfo, path and query may hold credentials.
///
/// A URL with no host shows its scheme only when it is a proxy scheme: a
/// value written without one, `alice:secret@proxy:3128`, parses with the
/// username as its scheme.
fn url_location(url: &Url) -> String {
    let scheme = url.scheme();

    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) if matches!(scheme, "socks5" | "socks5h" | "socks" | "http" | "https") => {
            format!("{scheme}:")
        }
        (None, _) => String::from("without a `scheme://`"),
    }
}

/// The port the proxy URL `raw`, parsed as `url`, names, if any.
///
/// The URL parser drops a port equal to its scheme's default, so the
/// authority of `raw` tells an explicit `http://proxy:80` from a bare
/// `http://proxy`, which takes the proxy default instead.
fn url_port(raw: &str, url: &Url) -> Option<u16> {
    if let Some(port) = url.port() {
        return Some(port);
    }

    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.rsplit_once(']').map_or(host, |(_, port)| port);
    let (_, digits) = host.rsplit_once(':')?;

    if digits.trim().is_empty() {
        return None;
    }

    url.port_or_known_default()
}

/// Connects to `host:port`, trying each address it resolves to for
/// `timeout` at most, the last failure answering when none connects.
fn tcp_connect(host: &str, port: u16, timeout: Option<Duration>) -> io::Result<TcpStream> {
    let Some(timeout) = timeout else {
        return TcpStream::connect((host, port));
    };

    let mut last = None;

    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(err) => last = Some(err),
        }
    }

    Err(last.unwrap_or_else(|| {
        let err = "Could not resolve to any address";
        io::Error::new(io::ErrorKind::InvalidInput, err)
    }))
}

/// Bounds each read and write of `tcp` to `timeout`, when given.
fn tcp_bound(tcp: &TcpStream, timeout: Option<Duration>) -> Result<()> {
    if timeout.is_some() {
        tcp.set_read_timeout(timeout)?;
        tcp.set_write_timeout(timeout)?;
    }

    Ok(())
}

/// Whether `err` comes from a socket operation whose timeout passed: a
/// timeout reads as [`io::ErrorKind::TimedOut`] or, on Unix,
/// [`io::ErrorKind::WouldBlock`].
///
/// A proxy handshake's socket failure is in the chain too: io-proxy answers
/// it to the handshake as the source of its `NetError::Failed`, itself the
/// source of the handshake's `Net` error.
#[cfg(feature = "net")]
pub(crate) fn timed_out(err: &anyhow::Error) -> bool {
    err.chain().any(|err| {
        err.downcast_ref::<io::Error>().is_some_and(|err| {
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpListener},
        thread::{self, JoinHandle},
        time::Duration,
    };

    use io_proxy::{
        client::ProxyClientError, http::connect::HttpConnectError,
        socks::v5::connect::Socks5ConnectError,
    };
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn from_url_parses_socks5_with_auth() {
        let proxy = Proxy::from_url("socks5://alice:secret@10.0.0.1:1080").unwrap();
        match proxy {
            Proxy::Socks5 { host, port, auth } => {
                assert_eq!(host, "10.0.0.1");
                assert_eq!(port, 1080);
                let auth = auth.unwrap();
                assert_eq!(auth.user, "alice");
                assert_eq!(auth.pass.expose_secret(), "secret");
            }
            other => panic!("expected socks5, got {other:?}"),
        }
    }

    #[test]
    fn from_url_percent_decodes_credentials() {
        let proxy = Proxy::from_url("socks5://al%40ice:p%3Ass@host").unwrap();
        let Proxy::Socks5 { auth, .. } = proxy else {
            panic!("expected socks5, got {proxy:?}");
        };
        let auth = auth.unwrap();
        assert_eq!(auth.user, "al@ice");
        assert_eq!(auth.pass.expose_secret(), "p:ss");

        let proxy = Proxy::from_url("http://al%C3%AFce:p%20ss@host").unwrap();
        let Proxy::Http { auth, .. } = proxy else {
            panic!("expected http, got {proxy:?}");
        };
        let auth = auth.unwrap();
        assert_eq!(auth.user, "al\u{ef}ce");
        assert_eq!(auth.pass.expose_secret(), "p ss");
    }

    #[test]
    fn from_url_refuses_credentials_that_cannot_authenticate() {
        let err = Proxy::from_url("socks5://al%FFice:hunter2@proxy.corp").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url socks5://proxy.corp has a username that is not UTF-8"
        );

        let err = Proxy::from_url("socks5://alice:hunt%FFer2@proxy.corp").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url socks5://proxy.corp has a password that is not UTF-8"
        );

        let err = Proxy::from_url("socks5://alice@proxy.corp:1080").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url socks5://proxy.corp:1080 has invalid SOCKS5 credentials: \
             SOCKS5 password empty (min 1 byte)"
        );

        let err = Proxy::from_url("http://al%3Aice:hunter2@proxy.corp").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url http://proxy.corp has a username holding a colon, which \
             Basic authentication cannot carry"
        );
    }

    #[test]
    fn from_url_takes_http_user_without_password() {
        let proxy = Proxy::from_url("http://alice@proxy.corp").unwrap();
        let Proxy::Http { auth, .. } = proxy else {
            panic!("expected http, got {proxy:?}");
        };
        let auth = auth.unwrap();
        assert_eq!(auth.user, "alice");
        assert_eq!(auth.pass.expose_secret(), "");
    }

    #[test]
    fn from_url_defaults_http_port_and_no_auth() {
        let proxy = Proxy::from_url("http://proxy.corp").unwrap();
        match proxy {
            Proxy::Http { host, port, auth } => {
                assert_eq!(host, "proxy.corp");
                assert_eq!(port, 8080);
                assert!(auth.is_none());
            }
            other => panic!("expected http, got {other:?}"),
        }
    }

    /// The URL parser drops a port equal to its scheme's default: an
    /// explicit `:80` still names port 80, never the 8080 of no port.
    #[test]
    fn from_url_keeps_an_explicit_default_port() {
        for raw in [
            "http://proxy.corp:80",
            "http://alice:secret@proxy.corp:80/",
            "http://[::1]:80",
        ] {
            let proxy = Proxy::from_url(raw).unwrap();
            assert!(
                matches!(proxy, Proxy::Http { port: 80, .. }),
                "{raw}: {proxy:?}"
            );
        }

        let proxy = Proxy::from_url("http://[::1]").unwrap();
        assert!(matches!(proxy, Proxy::Http { port: 8080, .. }), "{proxy:?}");
        let proxy = Proxy::from_url("http://proxy.corp:/").unwrap();
        assert!(matches!(proxy, Proxy::Http { port: 8080, .. }), "{proxy:?}");
    }

    #[test]
    fn from_url_refuses_https_scheme() {
        let err = Proxy::from_url("https://proxy:3128").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url https://proxy:3128 asks for TLS to the proxy, which is not \
             supported: a proxy speaking plain HTTP is named `http://`"
        );

        let err = Proxy::from_url("https://alice:hunter2@proxy:3128").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "proxy url https://proxy:3128 asks for TLS to the proxy, which is not \
             supported: a proxy speaking plain HTTP is named `http://`"
        );
    }

    /// Reads the variables of `set` as [`Proxy::from_vars`] reads the
    /// environment, any other being unset.
    fn vars(set: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            set.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(*value))
        }
    }

    #[cfg(unix)]
    #[test]
    fn from_vars_fails_on_a_variable_that_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;

        let var = |name: &str| match name {
            "all_proxy" => Some(OsString::from_vec(
                b"socks5://al\xffice:hunter2@host".to_vec(),
            )),
            "https_proxy" => Some(OsString::from("http://proxy.corp:3128")),
            _ => None,
        };
        let err = Proxy::from_vars(var).unwrap_err();

        assert_eq!(format!("{err:#}"), "invalid all_proxy: value is not UTF-8");
    }

    #[test]
    fn from_vars_fails_on_an_https_proxy_rather_than_going_direct() {
        let var = vars(&[("https_proxy", "https://alice:hunter2@proxy.corp:3128")]);
        let err = Proxy::from_vars(var).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "invalid https_proxy: proxy url https://proxy.corp:3128 asks for TLS \
             to the proxy, which is not supported: a proxy speaking plain HTTP is \
             named `http://`"
        );

        let var = vars(&[
            ("all_proxy", "https://proxy.corp"),
            ("https_proxy", "http://proxy.corp:3128"),
        ]);
        let err = Proxy::from_vars(var).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("invalid all_proxy: proxy url https://proxy.corp "),
            "got {err:#}"
        );
    }

    #[test]
    fn from_vars_fails_on_a_malformed_variable_rather_than_trying_the_next_one() {
        let var = vars(&[
            ("all_proxy", "htp://proxy.corp:3128"),
            ("https_proxy", "http://proxy.corp:3128"),
        ]);
        let err = Proxy::from_vars(var).unwrap_err();

        assert_eq!(
            format!("{err:#}"),
            "invalid all_proxy: unsupported proxy scheme `htp` in htp://proxy.corp:3128"
        );
    }

    #[test]
    fn from_vars_fails_on_each_kind_of_malformed_variable_rather_than_going_direct() {
        let cases: [(&'static [(&'static str, &'static str)], &str); 8] = [
            (
                &[("all_proxy", "htp://proxy.corp:3128")],
                "invalid all_proxy: unsupported proxy scheme `htp` in htp://proxy.corp:3128",
            ),
            (
                &[("https_proxy", "sock5://proxy.corp")],
                "invalid https_proxy: unsupported proxy scheme `sock5` in sock5://proxy.corp",
            ),
            (
                &[("https_proxy", "proxy.corp:3128")],
                "invalid https_proxy: proxy url without a `scheme://` has no host",
            ),
            (
                &[("all_proxy", "http://proxy.corp:99999")],
                "invalid all_proxy: parse proxy url: invalid port number",
            ),
            (
                &[("https_proxy", "https://proxy corp:3128")],
                "invalid https_proxy: parse proxy url: invalid international domain name",
            ),
            (
                &[("all_proxy", "socks5://alice@proxy.corp:1080")],
                "invalid all_proxy: proxy url socks5://proxy.corp:1080 has invalid \
                 SOCKS5 credentials: SOCKS5 password empty (min 1 byte)",
            ),
            (
                &[("https_proxy", "http://al%FFice:hunter2@proxy.corp")],
                "invalid https_proxy: proxy url http://proxy.corp has a username \
                 that is not UTF-8",
            ),
            (
                &[("HTTPS_PROXY", "socks5://alice:hunt%FFer2@proxy.corp")],
                "invalid HTTPS_PROXY: proxy url socks5://proxy.corp has a password \
                 that is not UTF-8",
            ),
        ];

        for (set, expected) in cases {
            let err = Proxy::from_vars(vars(set)).unwrap_err();
            assert_eq!(format!("{err:#}"), expected);
        }
    }

    #[test]
    fn from_vars_takes_an_empty_variable_as_unset() {
        let var = vars(&[("all_proxy", ""), ("https_proxy", "http://proxy.corp:3128")]);
        let (proxy, source) = Proxy::from_vars(var).unwrap();
        assert!(
            matches!(proxy, Proxy::Http { port: 3128, .. }),
            "got {proxy:?}"
        );
        assert_eq!(source, "https_proxy");

        let var = vars(&[("all_proxy", ""), ("ALL_PROXY", "socks5://proxy.corp")]);
        let (proxy, source) = Proxy::from_vars(var).unwrap();
        assert!(
            matches!(proxy, Proxy::Socks5 { port: 1080, .. }),
            "got {proxy:?}"
        );
        assert_eq!(source, "ALL_PROXY");

        let var = vars(&[("all_proxy", ""), ("HTTPS_PROXY", "")]);
        let (proxy, source) = Proxy::from_vars(var).unwrap();
        assert!(matches!(proxy, Proxy::None), "got {proxy:?}");
        assert_eq!(source, "direct");
    }

    #[test]
    fn from_vars_reads_only_the_first_variable_set() {
        let var = vars(&[
            ("all_proxy", "socks5://proxy.corp"),
            ("https_proxy", "htp://alice:hunter2@proxy.corp:3128"),
        ]);
        let (proxy, source) = Proxy::from_vars(var).unwrap();
        assert!(matches!(proxy, Proxy::Socks5 { .. }), "got {proxy:?}");
        assert_eq!(source, "all_proxy");

        let var = vars(&[
            ("all_proxy", "http://proxy.corp:3128"),
            ("ALL_PROXY", "sock5://proxy.corp"),
        ]);
        let (proxy, source) = Proxy::from_vars(var).unwrap();
        assert!(matches!(proxy, Proxy::Http { .. }), "got {proxy:?}");
        assert_eq!(source, "all_proxy");

        let var = vars(&[
            ("all_proxy", "sock5://proxy.corp"),
            ("ALL_PROXY", "socks5://proxy.corp"),
        ]);
        let err = Proxy::from_vars(var).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "invalid all_proxy: unsupported proxy scheme `sock5` in sock5://proxy.corp"
        );
    }

    #[test]
    fn from_vars_fails_on_a_malformed_variable_without_its_credentials() {
        let values: [&'static [(&'static str, &'static str)]; 6] = [
            &[(
                "all_proxy",
                "htp://alice:hunter2@proxy.corp:3128/p?k=hunter2",
            )],
            &[("all_proxy", "http://alice:hunter2@proxy.corp:99999")],
            &[("all_proxy", "https://alice:hunter2@proxy.corp")],
            &[("all_proxy", "http://al%3Aice:hunter2@proxy.corp")],
            &[("all_proxy", "socks5://al%FFice:hunter2@proxy.corp")],
            &[("all_proxy", "alice:hunter2@proxy.corp:3128")],
        ];

        for set in values {
            let err = Proxy::from_vars(vars(set)).unwrap_err();
            let shown = format!("{err:#} {err:?}");
            assert!(shown.starts_with("invalid all_proxy: "), "got {shown}");
            assert!(!shown.contains("hunter2"), "got {shown}");
            assert!(!shown.contains("alice"), "got {shown}");
        }
    }

    #[test]
    fn from_url_rejects_unknown_scheme() {
        assert!(Proxy::from_url("ftp://proxy.corp:21").is_err());
    }

    #[test]
    fn from_url_errors_show_scheme_host_and_port_only() {
        let err = Proxy::from_url("htp://alice:hunter2@proxy.corp:3128/p?k=v").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "unsupported proxy scheme `htp` in htp://proxy.corp:3128"
        );

        let err = Proxy::from_url("socks5:alice:hunter2@proxy.corp").unwrap_err();
        assert_eq!(format!("{err:#}"), "proxy url socks5: has no host");

        let err = Proxy::from_url("http://alice:hunter2@proxy.corp:99999").unwrap_err();
        assert!(!format!("{err:#}").contains("hunter2"), "got {err:#}");
    }

    #[test]
    fn loopback_is_always_bypassed() {
        assert!(Proxy::bypasses("localhost"));
        assert!(Proxy::bypasses("127.0.0.1"));
        assert!(Proxy::bypasses("::1"));
        assert!(Proxy::bypasses("dev.localhost"));
    }

    /// Serves one connection as a proxy answering `reply` then closing its
    /// side, and hands back what the client wrote.
    fn fake_proxy(reply: &'static [u8]) -> (u16, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let proxy = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.write_all(reply).unwrap();
            tcp.shutdown(Shutdown::Write).unwrap();

            let mut written = Vec::new();
            let _ = tcp.read_to_end(&mut written);
            written
        });

        (port, proxy)
    }

    #[test]
    fn connect_sends_bracketed_ipv6_target_to_socks5_as_address() {
        // method selection (no auth), then a success reply bound to 0.0.0.0:0
        let (port, proxy) = fake_proxy(&[0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let socks5 = Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port,
            auth: None,
        };
        drop(socks5.connect("[2001:db8::1]", 993).unwrap());

        let mut request = vec![0x05, 0x01, 0x00, 0x04];
        request.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        request.extend_from_slice(&993u16.to_be_bytes());

        // the 3 first bytes are the greeting
        assert_eq!(proxy.join().unwrap()[3..], request);
    }

    #[test]
    fn connect_fails_when_socks5_stream_ends_during_handshake() {
        // method selection (no auth), then a reply without its bound address
        let (port, _) = fake_proxy(&[0x05, 0x00, 0x05, 0x00, 0x00, 0x01]);

        let socks5 = Proxy::Socks5 {
            host: "127.0.0.1".into(),
            port,
            auth: None,
        };
        let err = socks5.connect("imap.example.org", 993).unwrap_err();

        assert_eq!(err.to_string(), "socks5 handshake to imap.example.org:993");
        assert!(
            matches!(
                err.downcast_ref(),
                Some(ProxyClientError::Socks5(Socks5ConnectError::Eof))
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn connect_fails_when_http_stream_ends_during_handshake() {
        let (port, _) = fake_proxy(b"HTTP/1.1 200 Connection established\r\n");

        let http = Proxy::Http {
            host: "127.0.0.1".into(),
            port,
            auth: None,
        };
        let err = http.connect("imap.example.org", 993).unwrap_err();

        assert_eq!(err.to_string(), "http connect to imap.example.org:993");
        assert!(
            matches!(
                err.downcast_ref(),
                Some(ProxyClientError::Http(HttpConnectError::Eof))
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn connect_refuses_invalid_http_target_before_writing() {
        let (port, proxy) = fake_proxy(b"");

        let http = Proxy::Http {
            host: "127.0.0.1".into(),
            port,
            auth: None,
        };
        let err = http.connect("h\r\nX-Injected: 1", 993).unwrap_err();

        assert!(
            format!("{err:#}").ends_with("invalid target host"),
            "got {err:#}"
        );
        assert_eq!(proxy.join().unwrap(), b"");
    }
}

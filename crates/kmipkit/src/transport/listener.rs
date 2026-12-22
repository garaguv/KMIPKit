//! Accepting the connections a KMIP server opens to send its own requests
//! (*Server-to-Client Operations*), over TLS or HTTPS.
//!
//! A [`Listener`] waits on a port; each [`Connection`] it accepts is a
//! [`Responder`], which [`s2c::serve`](crate::s2c::serve) reads requests from
//! and answers on.
//!
//! The listener presents a certificate, like any TLS server, and accepts
//! only servers whose own certificate is signed by one of the authorities
//! given to it: what arrives here is key material to trust.
//!
//! ```no_run
//! use kmipkit::s2c;
//! use kmipkit::transport::Error;
//! use kmipkit::transport::listener::{self, Listener, ListenerConfig};
//! # struct Keys;
//! # impl s2c::Handler for Keys {
//! #     fn on_put(&mut self, _: kmipkit::protocol::operations::PutRequest) -> Result<(), s2c::Refusal> { Ok(()) }
//! #     fn on_notify(&mut self, _: kmipkit::protocol::operations::NotifyRequest) -> Result<(), s2c::Refusal> { Ok(()) }
//! # }
//! # let mut handler = Keys;
//!
//! let config = ListenerConfig::new()
//!     .identity_files("client-cert.pem", "client-key.pem")
//!     .ca_file("kms-ca.pem");
//! let listener = Listener::bind("0.0.0.0:5696", &config)?;
//! loop {
//!     let mut connection = match listener.accept() {
//!         Ok(connection) => connection,
//!         // Nobody connected in the accept timeout (5 minutes by default).
//!         Err(error) if listener::is_accept_timeout(&error) => continue,
//!         // `Listener::close`, from another thread: stop accepting.
//!         Err(Error::ListenerClosed) => break,
//!         Err(error) => return Err(error),
//!     };
//!     s2c::serve(&mut connection, &mut handler)?;
//! }
//! # Ok::<(), kmipkit::transport::Error>(())
//! ```
//!
//! [`Listener::close`] stops a listener from any thread: an
//! [`accept`](Listener::accept) that waits returns
//! [`Error::ListenerClosed`] within a few milliseconds, and so does every
//! `accept` after it.

use std::fmt;
use std::io::{BufRead, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use openssl::ssl::{SslAcceptor, SslMethod, SslStream, SslVerifyMode};
use zeroize::Zeroizing;

use super::encoding::Ahead;
use super::https::{DEFAULT_PATH, Rest, read_line};
use super::tls::{
    HANDSHAKE_IN_TIME, Identity, Pem, TlsVersion, handshake_failure, handshake_timed_out,
    minimum_version_and_ciphers, trust_store,
};
use super::{Encoding, Error, Responder};
use crate::codec::Naming;
use crate::ttlv::Limits;

/// How messages arrive on the connections of a listener.
#[derive(Clone)]
enum Framing {
    /// Straight over TLS, in one encoding.
    Tls(Encoding),
    /// As HTTP `POST` requests to this path, each in the encoding its
    /// `Content-Type` says.
    Https(String),
}

/// How to accept connections from servers: who we are, whom to accept.
///
/// The defaults are: messages in TTLV straight over TLS (1.2 or later,
/// with the cipher suites Mozilla recommends for servers), a
/// 30 second wait for each read and write on a connection and for its
/// whole TLS handshake, and
/// [`Listener::accept`] waiting at most 5 minutes
/// ([`DEFAULT_ACCEPT_TIMEOUT`]) for a server to connect.
#[derive(Clone)]
pub struct ListenerConfig {
    identity: Option<Identity>,
    key_passphrase: Option<Zeroizing<String>>,
    authorities: Vec<Pem>,
    verify: bool,
    framing: Framing,
    timeout: Option<Duration>,
    /// `None`: the same as `timeout`.
    handshake_timeout: Option<Option<Duration>>,
    accept_timeout: Option<Duration>,
    limits: Limits,
    names: Naming,
    minimum_version: TlsVersion,
    /// `None`: those of Mozilla's "intermediate" configuration.
    cipher_list: Option<String>,
    cipher_suites: Option<String>,
}

impl Default for ListenerConfig {
    fn default() -> ListenerConfig {
        ListenerConfig::new()
    }
}

impl ListenerConfig {
    /// The default settings. A certificate and an authority must be added.
    pub fn new() -> ListenerConfig {
        ListenerConfig {
            identity: None,
            key_passphrase: None,
            authorities: Vec::new(),
            verify: true,
            framing: Framing::Tls(Encoding::Ttlv),
            timeout: Some(Duration::from_secs(30)),
            handshake_timeout: None,
            accept_timeout: Some(DEFAULT_ACCEPT_TIMEOUT),
            limits: Limits::default(),
            names: Naming::default(),
            minimum_version: TlsVersion::Tls12,
            cipher_list: None,
            cipher_suites: None,
        }
    }

    /// Presents the certificate in a PEM file (followed by its chain, if
    /// any) with the private key in another. If the key is encrypted,
    /// [`key_passphrase`](ListenerConfig::key_passphrase) gives its
    /// passphrase.
    pub fn identity_files(
        mut self,
        certificates: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::Pem {
            certificates: Pem::File(certificates.into()),
            key: Pem::File(key.into()),
        });
        self
    }

    /// Like [`ListenerConfig::identity_files`], with the PEM data itself.
    pub fn identity_pem(
        mut self,
        certificates: impl Into<Vec<u8>>,
        key: impl Into<Vec<u8>>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::Pem {
            certificates: Pem::bytes(certificates),
            key: Pem::bytes(key),
        });
        self
    }

    /// Presents the certificate and key of a PKCS#12 archive.
    pub fn identity_pkcs12(
        mut self,
        archive: impl Into<Vec<u8>>,
        password: impl Into<String>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::pkcs12(archive, password));
        self
    }

    /// The passphrase of the private key of the PEM identity, when it is
    /// encrypted, as [`TlsConfig::key_passphrase`](super::tls::TlsConfig::key_passphrase)
    /// says: without it an encrypted key is an error of [`Listener::bind`],
    /// and nothing asks for it on the terminal.
    pub fn key_passphrase(mut self, passphrase: impl Into<String>) -> ListenerConfig {
        self.key_passphrase = Some(Zeroizing::new(passphrase.into()));
        self
    }

    /// Accepts servers whose certificate is signed by an authority in this
    /// PEM file. May be called several times.
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> ListenerConfig {
        self.authorities.push(Pem::File(path.into()));
        self
    }

    /// Accepts servers whose certificate is signed by an authority in this
    /// PEM data. May be called several times.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> ListenerConfig {
        self.authorities.push(Pem::bytes(pem));
        self
    }

    /// Accepts connections from anyone, with or without a certificate.
    /// Whoever can reach the port can then push keys to the application.
    /// Only for tests.
    pub fn insecure_accept_anyone(mut self) -> ListenerConfig {
        self.verify = false;
        self
    }

    /// Whether a client must show a certificate the authorities sign: true
    /// unless [`insecure_accept_anyone`](ListenerConfig::insecure_accept_anyone)
    /// was called.
    pub fn verifies_clients(&self) -> bool {
        self.verify
    }

    /// Expects messages in `encoding` instead of TTLV, straight over TLS.
    pub fn encoding(mut self, encoding: Encoding) -> ListenerConfig {
        self.framing = Framing::Tls(encoding);
        self
    }

    /// Expects each message as an HTTPS `POST` to `/kmip`, in the encoding
    /// its `Content-Type` says, instead of straight over TLS.
    pub fn https(self) -> ListenerConfig {
        self.https_path(DEFAULT_PATH)
    }

    /// Like [`ListenerConfig::https`], on another path.
    pub fn https_path(mut self, path: impl Into<String>) -> ListenerConfig {
        self.framing = Framing::Https(path.into());
        self
    }

    /// How long to wait for each read and write on a connection (so, also,
    /// for a server's next request); `None` waits for ever.
    pub fn timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.timeout = timeout;
        self
    }

    /// How long the whole TLS handshake with a server that connected may
    /// take, however its reads and writes are spread: past it, the
    /// handshake fails ([`Error::Handshake`]) and the connection is closed,
    /// so that whoever sends a byte now and then cannot hold it. Unless
    /// set, it is the [`timeout`](ListenerConfig::timeout); `None` waits
    /// for as long as each read and write is within that timeout.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.handshake_timeout = Some(timeout);
        self
    }

    /// How long [`Listener::accept`] waits for a server to connect before
    /// it fails with a timeout ([`is_accept_timeout`]): 5 minutes by
    /// default ([`DEFAULT_ACCEPT_TIMEOUT`]); `None` waits for as long as it
    /// takes. The timeout is not a failure: the listener is still usable,
    /// and a loop that serves servers calls `accept` again. It bounds how
    /// long a thread stays in `accept` with nothing to show for it, so that
    /// a program notices a listener nobody uses; stopping a listener does
    /// not need it ([`Listener::close`]).
    ///
    /// The handshake with a server that connected is not part of this
    /// time: it has its own
    /// ([`handshake_timeout`](ListenerConfig::handshake_timeout)).
    pub fn accept_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.accept_timeout = timeout;
        self
    }

    /// The largest request accepted (see [`Limits`]).
    pub fn limits(mut self, limits: Limits) -> ListenerConfig {
        self.limits = limits;
        self
    }

    /// How the responses are written in JSON and XML, how strictly the
    /// requests are read, and which vendors' names are understood
    /// ([`Naming`]): the forms of the standard unless told otherwise. To
    /// answer a server as the client talks to it, give the naming of the
    /// client's settings ([`Settings::naming`](crate::client::Settings::naming)).
    /// Nothing changes in TTLV.
    pub fn naming(mut self, names: Naming) -> ListenerConfig {
        self.names = names;
        self
    }

    /// The oldest version of TLS accepted from whoever connects: one that
    /// offers only older versions fails the handshake
    /// ([`Error::Handshake`]). The default, TLS 1.2, is the oldest KMIP
    /// allows.
    ///
    /// ```
    /// use kmipkit::transport::listener::ListenerConfig;
    /// use kmipkit::transport::tls::TlsVersion;
    ///
    /// // What KMIP Profiles 2.1 (3.1.2) asks of a server that takes only
    /// // TLS 1.3.
    /// let config = ListenerConfig::new()
    ///     .minimum_version(TlsVersion::Tls13)
    ///     .cipher_suites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
    /// # let _ = config;
    /// ```
    pub fn minimum_version(mut self, version: TlsVersion) -> ListenerConfig {
        self.minimum_version = version;
        self
    }

    /// The TLS 1.2 cipher suites accepted, in OpenSSL's cipher list format
    /// (for example `"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"`), as
    /// [`TlsConfig::cipher_list`](super::tls::TlsConfig::cipher_list) says
    /// for a client. Whoever connects and shares none of them fails the
    /// handshake ([`Error::Handshake`]); a list OpenSSL does not accept is
    /// an error of [`Listener::bind`]. The default is the list of Mozilla's
    /// "intermediate" configuration for servers (version 5): ECDHE and DHE
    /// with AES-GCM or ChaCha20-Poly1305. The suites of TLS 1.3 are another
    /// setting ([`cipher_suites`](ListenerConfig::cipher_suites)).
    pub fn cipher_list(mut self, list: impl Into<String>) -> ListenerConfig {
        self.cipher_list = Some(list.into());
        self
    }

    /// The TLS 1.3 cipher suites accepted, separated by colons (for example
    /// `"TLS_AES_256_GCM_SHA384"`), as
    /// [`TlsConfig::cipher_suites`](super::tls::TlsConfig::cipher_suites)
    /// says for a client. The default is
    /// `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`.
    /// The suites of TLS 1.2 are another setting
    /// ([`cipher_list`](ListenerConfig::cipher_list)).
    pub fn cipher_suites(mut self, suites: impl Into<String>) -> ListenerConfig {
        self.cipher_suites = Some(suites.into());
        self
    }

    fn acceptor(&self) -> Result<SslAcceptor, Error> {
        let invalid = |e: openssl::error::ErrorStack| super::tls::refused_settings(&e);
        // TLS 1.2 or later, with the cipher suites Mozilla recommends for
        // servers, unless the settings say otherwise.
        let mut builder =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(invalid)?;
        minimum_version_and_ciphers(
            &mut builder,
            self.minimum_version,
            self.cipher_list.as_deref(),
            self.cipher_suites.as_deref(),
        )?;
        let Some(identity) = &self.identity else {
            return Err(Error::Configuration(
                "a listener needs a certificate".into(),
            ));
        };
        identity.apply(
            &mut builder,
            self.key_passphrase.as_deref().map(String::as_str),
        )?;
        if self.verify {
            if self.authorities.is_empty() {
                return Err(Error::Configuration(
                    "a listener needs the certificate authority of the servers it accepts".into(),
                ));
            }
            builder.set_cert_store(trust_store(&self.authorities)?);
            builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        Ok(builder.build())
    }
}

impl fmt::Debug for ListenerConfig {
    /// Shows the settings, never keys or passwords.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerConfig")
            .field("identity", &self.identity.is_some())
            .field("key_passphrase", &self.key_passphrase.is_some())
            .field("authorities", &self.authorities.len())
            .field("verify", &self.verify)
            .field("timeout", &self.timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("accept_timeout", &self.accept_timeout)
            .field("limits", &self.limits)
            .field("names", &self.names)
            .field("minimum_version", &self.minimum_version)
            .field("cipher_list", &self.cipher_list)
            .field("cipher_suites", &self.cipher_suites)
            .finish_non_exhaustive()
    }
}

/// How long [`Listener::accept`] waits for a server to connect unless told
/// otherwise ([`ListenerConfig::accept_timeout`]): 5 minutes.
pub const DEFAULT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// A port on which servers may open connections.
///
/// Several threads can use it at once (share it in an `Arc`): one that
/// accepts and another that [closes](Listener::close) it, for instance.
pub struct Listener {
    tcp: TcpListener,
    acceptor: SslAcceptor,
    config: ListenerConfig,
    closed: AtomicBool,
}

impl Listener {
    /// Starts listening on `address`, such as `"0.0.0.0:5696"`.
    pub fn bind(address: impl ToSocketAddrs, config: &ListenerConfig) -> Result<Listener, Error> {
        let acceptor = config.acceptor()?;
        let tcp = TcpListener::bind(address)?;
        // The socket does not block, and `accept` polls it: the standard
        // library has no accept with a timeout, and nothing else can stop
        // an accept that blocks.
        tcp.set_nonblocking(true)?;
        crate::logging::log_line_of!(
            info,
            crate::logging::LISTENER,
            crate::logging::Ids::NONE,
            "listener started on {}",
            tcp.local_addr().map_or_else(
                |_| "an unknown address".to_string(),
                |address| address.to_string()
            )
        );
        Ok(Listener {
            acceptor,
            tcp,
            config: config.clone(),
            closed: AtomicBool::new(false),
        })
    }

    /// Stops accepting, from any thread: an [`accept`](Listener::accept)
    /// that waits for a server returns [`Error::ListenerClosed`] within a
    /// few milliseconds, and every `accept` after it returns that at once.
    /// Closing twice does nothing. A handshake already under way is
    /// finished first (it has its
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout)), and the
    /// connections already accepted are not
    /// touched. The port is released when the listener is dropped.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use kmipkit::transport::Error;
    /// use kmipkit::transport::listener::{Listener, ListenerConfig};
    ///
    /// # let config = ListenerConfig::new();
    /// let listener = Arc::new(Listener::bind("127.0.0.1:0", &config)?);
    /// let accepting = {
    ///     let listener = Arc::clone(&listener);
    ///     std::thread::spawn(move || listener.accept())
    /// };
    /// listener.close();
    /// assert!(matches!(accepting.join().unwrap(), Err(Error::ListenerClosed)));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            crate::logging::log_line_of!(
                info,
                crate::logging::LISTENER,
                crate::logging::Ids::NONE,
                "listener on {} stopped",
                self.tcp.local_addr().map_or_else(
                    |_| "an unknown address".to_string(),
                    |address| address.to_string()
                )
            );
        }
    }

    /// Whether [`close`](Listener::close) was called.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The address the listener is bound to (useful after binding to port
    /// 0).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.tcp.local_addr()?)
    }

    /// Waits for a server to connect and completes the TLS handshake with
    /// it. A server that is not accepted is [`Error::Handshake`]; no server
    /// in the [`accept_timeout`](ListenerConfig::accept_timeout) (5 minutes
    /// unless told otherwise) is an [`Error::Io`] of kind `TimedOut`
    /// ([`is_accept_timeout`]). The listener is still usable after either:
    /// a loop that serves servers accepts again. A listener that was
    /// [closed](Listener::close), before or while this waits, is
    /// [`Error::ListenerClosed`]: the end of accepting.
    pub fn accept(&self) -> Result<Connection, Error> {
        self.incoming()?.handshake()
    }

    /// Waits for a server to connect, as [`accept`](Listener::accept)
    /// does, and returns it before the TLS handshake: a program that serves
    /// many may look at who connected
    /// ([`peer_addr`](Incoming::peer_addr)) and make the handshake on a
    /// thread of the connection's own, so that a slow one holds no other.
    pub fn incoming(&self) -> Result<Incoming, Error> {
        let tcp = self.accept_within(self.config.accept_timeout)?;
        tcp.set_read_timeout(self.config.timeout)?;
        tcp.set_write_timeout(self.config.timeout)?;
        tcp.set_nodelay(true)?;
        Ok(Incoming {
            tcp,
            acceptor: self.acceptor.clone(),
            handshake_timeout: self.config.handshake_timeout.unwrap_or(self.config.timeout),
            framing: self.config.framing.clone(),
            limits: self.config.limits,
            names: self.config.names.clone(),
        })
    }

    /// Waits for a connection on the socket, which does not block, for at
    /// most `limit` (`None`: for as long as it takes), or until the
    /// listener is closed.
    fn accept_within(&self, limit: Option<Duration>) -> Result<TcpStream, Error> {
        let started = Instant::now();
        loop {
            if self.is_closed() {
                return Err(Error::ListenerClosed);
            }
            match self.tcp.accept() {
                Ok((tcp, _)) => {
                    // Some systems give the accepted socket the listening
                    // one's mode: the connection blocks, with its timeouts.
                    tcp.set_nonblocking(false)?;
                    return Ok(tcp);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            let mut pause = POLL_INTERVAL;
            if let Some(limit) = limit {
                let waited = started.elapsed();
                if waited >= limit {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        NoServerConnected(limit),
                    )));
                }
                pause = pause.min(limit - waited);
            }
            std::thread::sleep(pause);
        }
    }
}

/// How often a listener looks for a connection, and whether it was closed:
/// how long a [`Listener::close`] takes, at most, to reach an `accept`.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// What [`Listener::accept`] fails with when no server connected in the
/// time allowed: the inner error of its [`Error::Io`].
#[derive(Debug)]
struct NoServerConnected(Duration);

impl fmt::Display for NoServerConnected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no server connected in {}", crate::logging::Time(self.0))
    }
}

impl std::error::Error for NoServerConnected {}

/// Whether `error` is [`Listener::accept`] giving up because no server
/// connected within the [`accept_timeout`](ListenerConfig::accept_timeout):
/// nothing went wrong, and the listener can accept again. A loop that
/// serves servers calls `accept` again after it; it stops on
/// [`Error::ListenerClosed`].
///
/// ```
/// use kmipkit::transport::listener::is_accept_timeout;
/// use kmipkit::transport::Error;
///
/// let lost = Error::Io(std::io::ErrorKind::TimedOut.into());
/// assert!(!is_accept_timeout(&lost)); // a read that timed out, not accept
/// ```
pub fn is_accept_timeout(error: &Error) -> bool {
    match error {
        Error::Io(error) => is_accept_timeout_io(error),
        _ => false,
    }
}

/// Whether an I/O error is the accept timeout of a listener.
pub(crate) fn is_accept_timeout_io(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<NoServerConnected>())
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("address", &self.tcp.local_addr().ok())
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

/// A server that connected to a [`Listener`], before the TLS handshake
/// ([`Listener::incoming`]). Dropping it closes the connection.
pub struct Incoming {
    tcp: TcpStream,
    acceptor: SslAcceptor,
    handshake_timeout: Option<Duration>,
    framing: Framing,
    limits: Limits,
    names: Naming,
}

impl Incoming {
    /// Where the server connected from.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.tcp.peer_addr().ok()
    }

    /// Makes the TLS handshake, within the
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout) all told. A
    /// server that is not accepted, or not in time, is
    /// [`Error::Handshake`].
    pub fn handshake(self) -> Result<Connection, Error> {
        let mut socket = super::tls::Socket::new(self.tcp);
        socket.set_deadline(super::tls::deadline(self.handshake_timeout))?;
        let mut stream = self.acceptor.accept(socket).map_err(|e| {
            // Not the timeout of `accept`: a server did connect.
            Error::Handshake(match handshake_timed_out(&e) {
                true => HANDSHAKE_IN_TIME.into(),
                false => handshake_failure(&e),
            })
        })?;
        stream.get_mut().set_deadline(None)?;
        crate::logging::log_line_of!(
            debug,
            crate::logging::LISTENER,
            crate::logging::Ids::NONE,
            "a server connected from {}: {}",
            stream.get_ref().peer_addr().map_or_else(
                |_| "an unknown address".to_string(),
                |address| address.to_string()
            ),
            stream.ssl().version_str()
        );
        Ok(Connection {
            stream,
            ahead: Ahead::default(),
            framing: self.framing,
            limits: self.limits,
            names: self.names,
            pending: None,
            open: true,
        })
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("peer", &self.peer_addr())
            .finish_non_exhaustive()
    }
}

/// A connection a server opened.
pub struct Connection {
    stream: SslStream<super::tls::Socket>,
    /// What was read of the stream beyond the last request.
    ahead: Ahead,
    framing: Framing,
    limits: Limits,
    names: Naming,
    /// The HTTP request being answered: its encoding and whether the server
    /// keeps the connection open after the response.
    pending: Option<(Encoding, bool)>,
    open: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        super::tls::say_goodbye(&mut self.stream);
    }
}

impl Connection {
    /// The address of the server.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.stream.get_ref().peer_addr()?)
    }

    /// The certificate the server presented, in DER, to tell servers apart.
    pub fn peer_certificate(&self) -> Option<Vec<u8>> {
        let certificate = self.stream.ssl().peer_certificate()?;
        certificate.to_der().ok()
    }

    /// Reads HTTP requests until one carries a KMIP message, refusing the
    /// others with an HTTP status.
    fn receive_http(&mut self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        while self.open {
            let mut reader = self.ahead.over(&mut self.stream);
            match reader.fill_buf() {
                Ok([]) => break,
                Ok(_) => {}
                // The server closed the connection without saying so.
                Err(error) if super::tls::closed_without_notice(&error) => break,
                Err(error) => return Err(error.into()),
            }
            let request_line = read_line(&mut reader)?;
            let parts: Vec<&str> = request_line.split(' ').collect();
            let &[method, target, version @ ("HTTP/1.0" | "HTTP/1.1")] = parts.as_slice() else {
                return Err(Error::Http(format!(
                    "not an HTTP request: {request_line:?}"
                )));
            };
            let rest = Rest::read(&mut reader, version, false, &self.limits)?;
            let encoding = encoding_of(&rest.content_type);
            let refusal = match (method, target == path, encoding) {
                ("POST", true, Some(encoding)) => {
                    match encoding.read(rest.body, &self.limits, &self.names) {
                        Ok(message) => {
                            self.pending = Some((encoding, rest.keep_alive));
                            return Ok(Some(message));
                        }
                        Err(_) => "400 Bad Request",
                    }
                }
                (_, false, _) => "404 Not Found",
                ("POST", true, None) => "415 Unsupported Media Type",
                _ => "405 Method Not Allowed",
            };
            self.write_http(refusal, "text/plain", &[], rest.keep_alive)?;
        }
        Ok(None)
    }

    fn write_http(
        &mut self,
        status: &str,
        content_type: &str,
        body: &[u8],
        keep_alive: bool,
    ) -> Result<(), Error> {
        let connection = if keep_alive { "keep-alive" } else { "close" };
        let head = format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-cache\r\n\
             Connection: {connection}\r\n\r\n",
            body.len()
        );
        self.stream.write_all(head.as_bytes())?;
        self.stream.write_all(body)?;
        self.stream.flush()?;
        self.open = keep_alive;
        Ok(())
    }
}

/// The encoding a `Content-Type` names: its media type, before any
/// parameter (`; charset=utf-8`), compared without regard to case, as HTTP
/// says (RFC 9110 §8.3.1). `None` for any other.
fn encoding_of(content_type: &str) -> Option<Encoding> {
    let media_type = content_type.split(';').next().unwrap_or_default().trim();
    [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
        .into_iter()
        .find(|encoding| media_type.eq_ignore_ascii_case(encoding.content_type()))
}

impl Responder for Connection {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match self.framing.clone() {
            Framing::Tls(encoding) => {
                let request = encoding
                    .read_from_or_end(&mut self.ahead.over(&mut self.stream), &self.limits)?;
                request
                    .map(|request| encoding.read(request, &self.limits, &self.names))
                    .transpose()
            }
            Framing::Https(path) => self.receive_http(&path),
        }
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        match (&self.framing, self.pending.take()) {
            (Framing::Tls(encoding), _) => {
                let response = encoding.write(response, &self.names)?;
                self.stream.write_all(&response)?;
                Ok(self.stream.flush()?)
            }
            (Framing::Https(_), Some((encoding, keep_alive))) => {
                let body = encoding.write(response, &self.names)?;
                self.write_http("200 OK", encoding.content_type(), &body, keep_alive)
            }
            (Framing::Https(_), None) => Err(Error::Http("there is no request to answer".into())),
        }
    }

    fn limits(&self) -> Limits {
        self.limits
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("peer", &self.peer_addr().ok())
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_content_type_is_its_media_type_in_any_case() {
        assert_eq!(encoding_of("application/json"), Some(Encoding::Json));
        assert_eq!(encoding_of("Application/JSON"), Some(Encoding::Json));
        assert_eq!(
            encoding_of("application/json; charset=utf-8"),
            Some(Encoding::Json)
        );
        assert_eq!(encoding_of(" TEXT/XML ;charset=UTF-8"), Some(Encoding::Xml));
        assert_eq!(
            encoding_of("application/octet-stream"),
            Some(Encoding::Ttlv)
        );
        assert_eq!(encoding_of("application/json-patch"), None);
        assert_eq!(encoding_of("application/jsonx"), None);
        assert_eq!(encoding_of(""), None);
    }
}

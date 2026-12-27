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
//! `accept` after it. A connection already accepted is ended from any
//! thread too, with its [`Closer`].

use std::fmt;
use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use openssl::ssl::{
    SslAcceptor, SslMethod, SslOptions, SslSessionCacheMode, SslStream, SslVerifyMode,
};
use zeroize::Zeroizing;

use super::encoding::Ahead;
use super::https::{Asked, Body, DEFAULT_PATH, Rest, is_too_large};
use super::lines::without_query;
use super::tls::{
    HANDSHAKE_IN_TIME, Identity, Pem, TlsVersion, closed_without_notice, deadline,
    handshake_failure, handshake_timed_out, minimum_version_and_ciphers, trust_store,
};
use super::{Encoding, Error, Responder};
use crate::Secret;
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
/// whole TLS handshake, 120 seconds for each whole message
/// ([`DEFAULT_MESSAGE_TIMEOUT`]), and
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
    /// `None`: [`DEFAULT_MESSAGE_TIMEOUT`], or the `timeout` if it is longer.
    message_timeout: Option<Option<Duration>>,
    accept_timeout: Option<Duration>,
    limits: Limits,
    names: Naming,
    hand_over_unreadable: bool,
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
            message_timeout: None,
            accept_timeout: Some(DEFAULT_ACCEPT_TIMEOUT),
            limits: Limits::default(),
            names: Naming::default(),
            hand_over_unreadable: false,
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
    /// for a server's next request); `None` waits for ever. A whole message
    /// has a limit of its own
    /// ([`message_timeout`](ListenerConfig::message_timeout)).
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

    /// How long a whole message may take on a connection, however its bytes
    /// are spread: a request, from its first byte to its last, and the
    /// response to it, until the other end has taken it. Past it,
    /// [`receive`](Responder::receive) or [`reply`](Responder::reply) fails
    /// with a timeout ([`Error::Io`] of kind `TimedOut`) and the connection
    /// is closed, so that whoever sends or takes a byte now and then cannot
    /// hold it. In HTTPS the message is the whole HTTP request, with its
    /// head.
    ///
    /// The wait for the next request is not part of it: that is the
    /// [`timeout`](ListenerConfig::timeout), and the time a request takes to
    /// be performed is in neither. Unless set, it is
    /// [`DEFAULT_MESSAGE_TIMEOUT`], 120 seconds, or the `timeout` if that is
    /// longer: with none, there is no limit here either. `None` sets no
    /// bound beyond `timeout` for each read and write.
    pub fn message_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.message_timeout = Some(timeout);
        self
    }

    /// The time a whole message has: a program that lets the other end be
    /// silent for longer than the default is not cut before.
    fn message_limit(&self) -> Option<Duration> {
        self.message_timeout
            .unwrap_or_else(|| self.timeout.map(|each| each.max(DEFAULT_MESSAGE_TIMEOUT)))
    }

    /// A wait of zero is over before it starts: every connection would
    /// fail, and what the system says of it names no setting. The time of
    /// `accept` may be zero: it accepts who is already waiting.
    fn check_timeouts(&self) -> Result<(), Error> {
        for (name, timeout) in [
            ("timeout", self.timeout),
            ("handshake_timeout", self.handshake_timeout.flatten()),
            ("message_timeout", self.message_timeout.flatten()),
        ] {
            if timeout == Some(Duration::ZERO) {
                return Err(Error::Configuration(format!(
                    "the {name} is zero: to wait for as long as it takes, it is None"
                )));
            }
        }
        Ok(())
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

    /// Whether the program is told of a request over HTTPS whose JSON or XML
    /// cannot be read. Unless set, it is not: the other end is answered
    /// `400 Bad Request`, and [`receive`](Responder::receive) goes on to the
    /// next request. With `true`, `receive` gives
    /// [`Error::DecodeText`], as it does without HTTPS, and the connection
    /// goes on: the program answers with [`reply`](Responder::reply), with a
    /// failure of KMIP that goes in the encoding of the request, and receives
    /// again. [`serve`](crate::s2c::serve) ends with that error, unanswered.
    ///
    /// ```
    /// # use kmipkit::transport::listener::ListenerConfig;
    /// let config = ListenerConfig::new().https().hand_over_unreadable(true);
    /// ```
    pub fn hand_over_unreadable(mut self, hand_over: bool) -> ListenerConfig {
        self.hand_over_unreadable = hand_over;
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
        // Every connection makes a whole handshake: no session is kept and no
        // ticket given for one. In a session that is taken up again the
        // certificate is looked at against neither the authorities nor its
        // dates; and OpenSSL refuses who comes with a ticket and a certificate,
        // unless it is told what the session is for.
        builder.set_options(SslOptions::NO_TICKET);
        builder.set_num_tickets(0).map_err(invalid)?;
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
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
            .field("message_timeout", &self.message_timeout)
            .field("accept_timeout", &self.accept_timeout)
            .field("limits", &self.limits)
            .field("names", &self.names)
            .field("hand_over_unreadable", &self.hand_over_unreadable)
            .field("minimum_version", &self.minimum_version)
            .field("cipher_list", &self.cipher_list)
            .field("cipher_suites", &self.cipher_suites)
            .finish_non_exhaustive()
    }
}

/// How long [`Listener::accept`] waits for a server to connect unless told
/// otherwise ([`ListenerConfig::accept_timeout`]): 5 minutes.
pub const DEFAULT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a whole message may take on a listener's connection unless told
/// otherwise ([`ListenerConfig::message_timeout`]): 120 seconds, as an
/// exchange of a client
/// ([`DEFAULT_EXCHANGE_TIMEOUT`](super::tls::DEFAULT_EXCHANGE_TIMEOUT)).
pub const DEFAULT_MESSAGE_TIMEOUT: Duration = Duration::from_secs(120);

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
    ///
    /// A `timeout`, a `handshake_timeout` or a `message_timeout` of zero is
    /// an [`Error::Configuration`], from 1.4.0 on: no connection could be
    /// served.
    pub fn bind(address: impl ToSocketAddrs, config: &ListenerConfig) -> Result<Listener, Error> {
        config.check_timeouts()?;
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
    /// touched ([`Connection::closer`] ends one). The port is released when the listener is dropped.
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
        unless_refused(tcp.set_read_timeout(self.config.timeout))?;
        unless_refused(tcp.set_write_timeout(self.config.timeout))?;
        unless_refused(tcp.set_nodelay(true))?;
        Ok(Incoming {
            socket: super::tls::Socket::new(tcp),
            started: false,
            acceptor: self.acceptor.clone(),
            handshake_timeout: self.config.handshake_timeout.unwrap_or(self.config.timeout),
            message_timeout: self.config.message_limit(),
            framing: self.config.framing.clone(),
            limits: self.config.limits,
            names: self.config.names.clone(),
            hand_over_unreadable: self.config.hand_over_unreadable,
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

/// The result of setting an option of a connection just accepted, unless
/// the system refused it: a socket whose other end is already gone may
/// (macOS answers `EINVAL`), and that is no failure of the listener. The
/// handshake that follows says what is wrong with the connection
/// ([`Error::Handshake`]), and a loop that serves servers accepts again. An
/// option the system was never asked for (a timeout of zero) is still an
/// error.
fn unless_refused(set: std::io::Result<()>) -> std::io::Result<()> {
    match set {
        Err(error) if error.raw_os_error().is_some() => Ok(()),
        other => other,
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

/// What reading or writing a message fails with when it takes longer than
/// the [`message_timeout`](ListenerConfig::message_timeout): the inner error
/// of its [`Error::Io`].
#[derive(Debug)]
struct MessageTooSlow(Option<Duration>);

impl fmt::Display for MessageTooSlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a message took longer than ")?;
        match self.0 {
            Some(limit) => write!(f, "{}", crate::logging::Time(limit)),
            None => f.write_str("allowed"),
        }
    }
}

impl std::error::Error for MessageTooSlow {}

/// Whether an I/O error is a message that took longer than the
/// `message_timeout` of a listener.
pub(crate) fn is_message_too_slow(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<MessageTooSlow>())
}

/// What [`Incoming::read_exact`] fails with, and why: the inner error of its
/// [`Error::Io`].
#[derive(Debug)]
struct NotBeforeTls(std::io::Error);

impl fmt::Display for NotBeforeTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for NotBeforeTls {}

/// The error of [`Incoming::read_exact`].
fn not_before_tls(error: std::io::Error) -> Error {
    let kind = match error.kind() {
        // What some systems say of a read that timed out.
        std::io::ErrorKind::WouldBlock => std::io::ErrorKind::TimedOut,
        kind => kind,
    };
    let why = match kind {
        std::io::ErrorKind::TimedOut => kind.into(),
        _ => error,
    };
    Error::Io(std::io::Error::new(kind, NotBeforeTls(why)))
}

/// Whether an I/O error is of [`Incoming::read_exact`].
pub(crate) fn is_not_before_tls(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<NotBeforeTls>())
}

/// What a [`Connection`] fails with once its [`Closer`] closed it: the inner
/// error of its [`Error::Io`].
#[derive(Debug)]
struct ClosedHere;

impl fmt::Display for ClosedHere {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection was closed by this program")
    }
}

impl std::error::Error for ClosedHere {}

/// The error of a connection its [`Closer`] closed.
fn closed_here() -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        ClosedHere,
    ))
}

/// The error of a message that took longer than `limit`.
fn message_too_slow(limit: Option<Duration>) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        MessageTooSlow(limit),
    ))
}

/// The errors only a [`Connection`] gives, for the tests of `kmipkit-ffi`,
/// which list every hint. Not part of the API.
#[doc(hidden)]
pub fn errors_of_a_connection() -> [Error; 3] {
    [
        not_before_tls(std::io::ErrorKind::TimedOut.into()),
        closed_here(),
        message_too_slow(Some(DEFAULT_MESSAGE_TIMEOUT)),
    ]
}

/// Whether `error` is of a [`Connection`] that this program closed
/// ([`Closer::close`]): not a failure, the end that was asked for.
///
/// ```
/// use kmipkit::transport::listener::is_closed_here;
/// use kmipkit::transport::Error;
///
/// let lost = Error::Io(std::io::ErrorKind::ConnectionReset.into());
/// assert!(!is_closed_here(&lost)); // the other end closed it
/// ```
pub fn is_closed_here(error: &Error) -> bool {
    match error {
        Error::Io(error) => is_closed_here_io(error),
        _ => false,
    }
}

/// Whether an I/O error is of a connection its [`Closer`] closed.
pub(crate) fn is_closed_here_io(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ClosedHere>())
}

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
    socket: super::tls::Socket,
    /// Whether the time of the handshake is running.
    started: bool,
    acceptor: SslAcceptor,
    handshake_timeout: Option<Duration>,
    message_timeout: Option<Duration>,
    framing: Framing,
    limits: Limits,
    names: Naming,
    hand_over_unreadable: bool,
}

impl Incoming {
    /// Where the server connected from.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.socket.peer_addr().ok()
    }

    /// Fills `bytes` with what comes before the TLS handshake: the header by
    /// which a balancer tells who connected (the PROXY protocol). It takes from
    /// the connection as many bytes as `bytes` has, and none beyond. Call it as
    /// many times as the header needs, and ask for no byte that is not of it:
    /// ONE BYTE TOO MANY AND THE HANDSHAKE FAILS.
    ///
    /// The first of these reads starts the time of the handshake
    /// ([`handshake_timeout`](ListenerConfig::handshake_timeout)), which is for
    /// all of them and the handshake together. If the bytes do not come in it, or
    /// the other end closes the connection before, it is an [`Error::Io`], of kind
    /// `TimedOut` or `UnexpectedEof`: drop the connection. From 1.5.0 on.
    ///
    /// ```no_run
    /// # use kmipkit::transport::Error;
    /// # use kmipkit::transport::listener::Listener;
    /// # fn example(listener: &Listener) -> Result<(), Error> {
    /// let mut incoming = listener.incoming()?;
    /// // Version 2 of the PROXY protocol: 16 bytes, whose last two are the
    /// // length of the rest.
    /// let mut start = [0; 16];
    /// incoming.read_exact(&mut start)?;
    /// let length = usize::from(u16::from_be_bytes([start[14], start[15]]));
    /// if start[..12] != *b"\r\n\r\n\0\r\nQUIT\n" || length > 512 {
    ///     return Ok(()); // not the balancer: the connection is closed
    /// }
    /// let mut rest = vec![0; length];
    /// incoming.read_exact(&mut rest)?;
    /// let connection = incoming.handshake()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_exact(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.start()?;
        self.socket.read_exact(bytes).map_err(not_before_tls)
    }

    /// Starts the time of the handshake, if it is not running.
    fn start(&mut self) -> Result<(), Error> {
        if !std::mem::replace(&mut self.started, true) {
            self.socket.set_deadline(deadline(self.handshake_timeout))?;
        }
        Ok(())
    }

    /// The connection itself, for what comes before the TLS, if
    /// [`read_exact`](Incoming::read_exact) is not enough. Read no
    /// byte beyond that, or the handshake lacks it. Whoever sets another
    /// timeout on it puts back the one it had, which is that of the whole
    /// connection ([`timeout`](ListenerConfig::timeout)).
    pub fn stream(&self) -> &TcpStream {
        &self.socket
    }

    /// Makes the TLS handshake, within the
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout) all told. A
    /// server that is not accepted, or not in time, is
    /// [`Error::Handshake`].
    pub fn handshake(mut self) -> Result<Connection, Error> {
        self.start()?;
        let mut stream = self.acceptor.accept(self.socket).map_err(|e| {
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
            encoding: match self.framing {
                Framing::Tls(encoding) => encoding,
                Framing::Https(_) => Encoding::Ttlv,
            },
            stream,
            ahead: Ahead::default(),
            message_timeout: self.message_timeout,
            framing: self.framing,
            limits: self.limits,
            names: self.names,
            hand_over_unreadable: self.hand_over_unreadable,
            pending: None,
            unanswered: None,
            open: true,
            closed: Arc::default(),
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
    message_timeout: Option<Duration>,
    framing: Framing,
    limits: Limits,
    names: Naming,
    hand_over_unreadable: bool,
    /// [`Connection::encoding`].
    encoding: Encoding,
    /// The HTTP request being answered: its encoding and whether the server
    /// keeps the connection open after the response.
    pending: Option<(Encoding, bool)>,
    /// The request [`Connection::receive_http`] gave, until it is answered.
    unanswered: Option<Unanswered>,
    open: bool,
    /// Whether a [`Closer`] closed it.
    closed: Arc<AtomicBool>,
}

/// What the answer to a request of HTTP depends on.
struct Unanswered {
    /// Its method was `HEAD`: the answer has no body.
    head: bool,
    /// Whether the other end keeps the connection open after it.
    keep_alive: bool,
}

/// A request of HTTP, whatever it asks for ([`Connection::receive_http`]).
///
/// Its `{:?}` shows neither the headers, the query nor the body, which may
/// hold a credential.
pub struct HttpRequest {
    /// The method, as it was written: `GET`.
    pub method: String,
    /// What it asks for, as it was written, with nothing decoded: the path
    /// and, after a `?`, the query. It may have any character but a space
    /// and a line break.
    pub target: String,
    /// The headers in their order, one that is written twice, twice. The
    /// names are in lower case.
    pub headers: Vec<(String, String)>,
    /// The body, empty if it has none. It is erased when dropped.
    pub body: Secret<Vec<u8>>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("target", &without_query(&self.target))
            .field("headers", &self.headers.len())
            .field("body", &self.body.len())
            .finish()
    }
}

/// What came and cannot be read as a request of HTTP
/// ([`Connection::receive_http`]).
#[derive(Debug)]
pub struct HttpUnreadable {
    /// The status to answer it with: 413 if its body is larger than the
    /// [limit](ListenerConfig::limits), and 400 for anything else.
    pub status: u16,
    /// Why, for a log: it may quote what came.
    pub error: Error,
}

/// The first lines of an answer: its status, the headers of the program and
/// the ones that say how it ends. An error if a header could be read as
/// something else than one header, or is one of the library's.
fn http_head(
    status: u16,
    headers: &[(&str, &str)],
    length: usize,
    keep_alive: bool,
) -> Result<String, Error> {
    let wrong = |why: String| Err(Error::Configuration(why));
    // The library sends the interim ones (1xx) itself.
    if !(200..=599).contains(&status) {
        return wrong(format!("{status} is not the status of an answer"));
    }
    // Neither has a body, whatever it says (RFC 9110, 8.6 and 15.4.5).
    let has_body = !matches!(status, 204 | 304);
    if !has_body && length > 0 {
        return wrong(format!("an answer with the status {status} has no body"));
    }
    let mut head = format!("HTTP/1.1 {status} \r\n");
    let mut line = |name: &str, value: &str| {
        for part in [name, ": ", value, "\r\n"] {
            head.push_str(part);
        }
    };
    for (name, value) in headers {
        // The characters of a token (RFC 9110, 5.6.2).
        let is_token =
            |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
        if name.is_empty() || !name.bytes().all(is_token) {
            return wrong(format!("{name:?} is not the name of an HTTP header"));
        }
        let ours = ["content-length", "transfer-encoding", "connection"];
        if ours.iter().any(|ours| name.eq_ignore_ascii_case(ours)) {
            return wrong(format!("the library writes the header {name} itself"));
        }
        // Its value is not quoted: it may be a credential.
        let is_of_a_value = |byte: u8| byte == b'\t' || (b' '..=b'~').contains(&byte);
        if !value.bytes().all(is_of_a_value) {
            return wrong(format!(
                "the value of the header {name} has a character that is not printable ASCII"
            ));
        }
        line(name, value);
    }
    if has_body {
        line("Content-Length", &length.to_string());
    }
    line(
        "Connection",
        if keep_alive { "keep-alive" } else { "close" },
    );
    head.push_str("\r\n");
    Ok(head)
}

/// Ends a [`Connection`] from another thread ([`Connection::closer`]): what
/// a server needs to stop within a limit while its connections wait for
/// requests. It does not keep the connection open, and is of no effect once
/// the connection is dropped.
#[derive(Clone)]
pub struct Closer {
    tcp: Weak<TcpStream>,
    closed: Arc<AtomicBool>,
}

impl Closer {
    /// Closes the connection at once (on Windows, what waits in it finds out
    /// within a second), whatever it is doing: a
    /// [`receive`](Responder::receive), a [`reply`](Responder::reply) or a
    /// [`serve`](crate::s2c::serve) under way in another thread returns an
    /// error that [`is_closed_here`] recognizes, and so does every one after
    /// it. A handler that is performing a request is not interrupted: its
    /// answer is what is no longer sent. Closing twice does nothing.
    ///
    /// The other end sees the connection cut, without the notice of TLS that
    /// dropping the [`Connection`] gives.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Some(tcp) = self.tcp.upgrade() {
            let _ = tcp.shutdown(Shutdown::Both);
        }
    }
}

impl fmt::Debug for Closer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Closer")
            .field("closed", &self.closed.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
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

    /// The encoding of the last request [`receive`](Responder::receive)
    /// gave, or could not read: the one its response goes in. Over HTTPS it is
    /// the request's to choose, and TTLV before the first; without HTTPS it is
    /// the [listener's](ListenerConfig::encoding).
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// What ends this connection from another thread.
    ///
    /// ```no_run
    /// # use kmipkit::s2c;
    /// # use kmipkit::transport::Error;
    /// # use kmipkit::transport::listener::{self, Listener};
    /// # fn example(listener: &Listener, mut handler: impl s2c::Handler + Send + 'static) -> Result<(), Error> {
    /// let mut connection = listener.accept()?;
    /// let closer = connection.closer();
    /// let serving = std::thread::spawn(move || s2c::serve(&mut connection, &mut handler));
    /// // To stop:
    /// closer.close();
    /// match serving.join().unwrap() {
    ///     Err(error) if listener::is_closed_here(&error) => {} // by `close`
    ///     ended => println!("{ended:?}"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn closer(&self) -> Closer {
        Closer {
            tcp: self.stream.get_ref().shared(),
            closed: Arc::clone(&self.closed),
        }
    }

    /// Starts the time of the next message: at its first byte, which may
    /// have arrived with the message before.
    fn expect_message(&mut self) -> Result<(), Error> {
        let started = !self.ahead.bytes().is_empty() || self.stream.ssl().pending() > 0;
        let socket = self.stream.get_mut();
        if started {
            socket.set_deadline(deadline(self.message_timeout))?;
        } else {
            socket.set_deadline_from_next_byte(self.message_timeout)?;
        }
        Ok(())
    }

    /// The end of reading or writing a message: its time is over, and a
    /// failure that comes from this program, or from that time, says so.
    fn ended<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        let late = self.stream.get_ref().is_late();
        self.stream.get_mut().set_deadline(None)?;
        match result {
            Err(_) if self.closed.load(Ordering::SeqCst) => Err(closed_here()),
            // Of any kind: OpenSSL gives a write that has no time left as a
            // failure of its own.
            Err(Error::Io(_)) if late => {
                // Closed now: the goodbye of a connection whose other end
                // reads nothing would wait for it once more.
                let _ = self.stream.get_ref().shutdown(Shutdown::Both);
                Err(message_too_slow(self.message_timeout))
            }
            result => result,
        }
    }

    /// Reads a message straight over TLS, in `encoding`.
    fn receive_tls(&mut self, encoding: Encoding) -> Result<Option<Vec<u8>>, Error> {
        self.expect_message()?;
        let mut reader = self.ahead.over(&mut self.stream);
        // The line break that may end a text belongs to the message before:
        // it does not start the time of the next one.
        let blank = match reader.fill_buf() {
            Ok(read) if encoding.may_follow(read) => read.len(),
            Ok(_) => 0,
            Err(error) if closed_without_notice(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if blank > 0 {
            reader.consume(blank);
            self.expect_message()?;
        }
        encoding
            .read_from_or_end(&mut self.ahead.over(&mut self.stream), &self.limits)?
            .map(|request| encoding.read(request, &self.limits, &self.names))
            .transpose()
    }

    /// Reads HTTP requests until one carries a KMIP message, refusing the
    /// others with an HTTP status.
    fn receive_kmip_http(&mut self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        while self.open {
            self.expect_message()?;
            let accept = |asked: &mut Asked| {
                let encoding = encoding_of(&asked.head.content_type);
                match (asked.method.as_str(), asked.target == path, encoding) {
                    ("POST", true, Some(encoding)) => Ok(encoding),
                    (_, false, _) => Err("404 Not Found"),
                    ("POST", true, None) => Err("415 Unsupported Media Type"),
                    _ => Err("405 Method Not Allowed"),
                }
            };
            let (accepted, rest) = match self.read_http(false, accept) {
                Ok(Some(request)) => request,
                Ok(None) => break,
                Err(error) => {
                    // Where the next request starts is not known: the other
                    // end is told, if it still listens, and it is the last.
                    if matches!(error, Error::Http(_)) {
                        let status = match is_too_large(&error, &self.limits) {
                            true => "413 Content Too Large",
                            false => "400 Bad Request",
                        };
                        let _ = self.refuse_http(status, false);
                        self.open = false;
                    }
                    return Err(error);
                }
            };
            let refusal = match accepted {
                Ok(encoding) => {
                    self.encoding = encoding;
                    match encoding.read(rest.body, &self.limits, &self.names) {
                        Err(_) if !self.hand_over_unreadable => "400 Bad Request",
                        read => {
                            self.pending = Some((encoding, rest.keep_alive));
                            return read.map(Some);
                        }
                    }
                }
                Err(status) => status,
            };
            self.refuse_http(refusal, rest.keep_alive)?;
        }
        Ok(None)
    }

    /// Reads one HTTP request, with its headers if `keep`: what `accept`
    /// makes of its head, or the status that refuses it, and what follows its
    /// first line. `None` when the other end closed the connection before it.
    #[expect(
        clippy::type_complexity,
        reason = "its two callers take it apart at once"
    )]
    fn read_http<T>(
        &mut self,
        keep: bool,
        accept: impl FnOnce(&mut Asked) -> Result<T, &'static str>,
    ) -> Result<Option<(Result<T, &'static str>, Rest)>, Error> {
        let mut reader = self.ahead.over(&mut self.stream);
        match reader.fill_buf() {
            Ok([]) => return Ok(None),
            Ok(_) => {}
            // The server closed the connection without saying so.
            Err(error) if closed_without_notice(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let mut asked = Asked::read(&mut reader, keep, &self.limits)?;
        let accepted = accept(&mut asked);
        let Asked { head, ends, .. } = asked;
        // The other end sends the body once it is told to go on. If it is
        // refused instead, whether the body comes is not known: the answer is
        // the last of the connection.
        if head.waits && !matches!(ends, Body::Empty) {
            if accepted.is_err() {
                let rest = Rest {
                    body: Zeroizing::default(),
                    keep_alive: false,
                    cut: false,
                };
                return Ok(Some((accepted, rest)));
            }
            self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            self.stream.flush()?;
            reader = self.ahead.over(&mut self.stream);
        }
        let rest = Rest::read_body(&mut reader, head, &ends, &self.limits)?;
        Ok(Some((accepted, rest)))
    }

    /// Answers a request that carries no KMIP message to answer.
    fn refuse_http(&mut self, status: &str, keep_alive: bool) -> Result<(), Error> {
        crate::logging::log_line_of!(
            debug,
            crate::logging::LISTENER,
            crate::logging::Ids::NONE,
            "an HTTP request was refused: {status}"
        );
        self.write_http(status, "text/plain", &[], keep_alive)
    }

    /// Writes the answer to the request just received, as it arrived.
    fn write_reply(&mut self, response: &[u8]) -> Result<(), Error> {
        match (&self.framing, self.pending) {
            (Framing::Tls(encoding), _) => {
                let response = encoding.write(response, &self.names)?;
                self.stream.write_all(&response)?;
                Ok(self.stream.flush()?)
            }
            (Framing::Https(_), Some((encoding, keep_alive))) => {
                // One that cannot be written leaves the request to answer.
                let body = encoding.write(response, &self.names)?;
                self.pending = None;
                self.write_http("200 OK", encoding.content_type(), &body, keep_alive)
            }
            (Framing::Https(_), None) => Err(Error::Http("there is no request to answer".into())),
        }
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
        self.send_http(&head, body, keep_alive)
    }

    fn send_http(&mut self, head: &str, body: &[u8], keep_alive: bool) -> Result<(), Error> {
        self.stream.write_all(head.as_bytes())?;
        self.stream.write_all(body)?;
        self.stream.flush()?;
        self.open = keep_alive;
        Ok(())
    }

    /// Waits for the next request of HTTP, whatever it asks for: for a
    /// program that answers something else than KMIP over the same TLS, such
    /// as a page. `None` is that the other end closed the connection, or that
    /// the answer before was the last.
    ///
    /// It is read as [`receive`](Responder::receive) reads one over HTTPS,
    /// with the same [`limits`](ListenerConfig::limits) and the same refusals,
    /// and `Expect: 100-continue` is answered. But every answer is of the
    /// program: what cannot be read is given too, with the status that says
    /// so, and the answer to it is the last of the connection, because where
    /// the next request starts is not known.
    ///
    /// Two times apply, as there: the
    /// [`timeout`](ListenerConfig::timeout) is how long the connection may
    /// say nothing, before a request and within it, and the
    /// [`message_timeout`](ListenerConfig::message_timeout) how long one
    /// request may take from its first byte to its last, and its answer.
    ///
    /// ```no_run
    /// # use kmipkit::transport::Error;
    /// # use kmipkit::transport::listener::Listener;
    /// # fn example(listener: &Listener) -> Result<(), Error> {
    /// let mut connection = listener.accept()?;
    /// while let Some(request) = connection.receive_http()? {
    ///     let (status, body) = match &request {
    ///         Ok(request) if request.target == "/" => (200, "hello"),
    ///         Ok(_) => (404, ""),
    ///         Err(unreadable) => (unreadable.status, ""),
    ///     };
    ///     let headers = [("Content-Type", "text/plain")];
    ///     connection.reply_http(status, &headers, body.as_bytes(), true)?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn receive_http(&mut self) -> Result<Option<Result<HttpRequest, HttpUnreadable>>, Error> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_here());
        }
        if self.unanswered.is_some() {
            return Err(Error::Http("the request before has no answer yet".into()));
        }
        if !self.open {
            return Ok(None);
        }
        self.expect_message()?;
        let received = self.read_http(true, |asked| {
            Ok((
                std::mem::take(&mut asked.method),
                std::mem::take(&mut asked.target),
                asked.head.kept.take().unwrap_or_default(),
            ))
        });
        let (asked, mut rest) = match self.ended(received) {
            Ok(Some((Ok(asked), rest))) => (asked, rest),
            // The end this program made, not one of the other side.
            Ok(_) if self.closed.load(Ordering::SeqCst) => return Err(closed_here()),
            Ok(_) => return Ok(None),
            Err(error @ Error::Http(_)) => {
                self.unanswered = Some(Unanswered {
                    head: false,
                    keep_alive: false,
                });
                let status = match is_too_large(&error, &self.limits) {
                    true => 413,
                    false => 400,
                };
                return Ok(Some(Err(HttpUnreadable { status, error })));
            }
            Err(error) => return Err(error),
        };
        let (method, target, headers) = asked;
        self.unanswered = Some(Unanswered {
            head: method == "HEAD",
            keep_alive: rest.keep_alive,
        });
        Ok(Some(Ok(HttpRequest {
            method,
            target,
            headers,
            body: Secret::new(std::mem::take(&mut *rest.body)),
        })))
    }

    /// Answers the request [`receive_http`](Connection::receive_http) gave,
    /// with this status, these headers and this body. The connection stays
    /// open for another if `keep_open` and the other end wants it too.
    ///
    /// The library writes `Content-Length` and `Connection`, and refuses them,
    /// and `Transfer-Encoding`, among `headers`. To a `HEAD` it says the length
    /// of `body` and does not send it. A header with a character that could end
    /// it, a status that is not of an answer (200 to 599) and a body with 204
    /// or 304, which have none, are an [`Error::Configuration`]: nothing was
    /// sent, and the request can still be answered.
    pub fn reply_http(
        &mut self,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
        keep_open: bool,
    ) -> Result<(), Error> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_here());
        }
        let Some(asked) = &self.unanswered else {
            return Err(Error::Http("there is no request to answer".into()));
        };
        let keep_alive = keep_open && asked.keep_alive;
        let head = http_head(status, headers, body.len(), keep_alive)?;
        let body = if asked.head { &[] } else { body };
        self.unanswered = None;
        let limit = deadline(self.message_timeout);
        self.stream.get_mut().set_deadline(limit)?;
        let replied = self.send_http(&head, body, keep_alive);
        self.ended(replied)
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
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_here());
        }
        let received = match self.framing.clone() {
            Framing::Tls(encoding) => self.receive_tls(encoding),
            Framing::Https(path) => self.receive_kmip_http(&path),
        };
        match self.ended(received)? {
            // The end this program made, not one of the other side.
            None if self.closed.load(Ordering::SeqCst) => Err(closed_here()),
            received => Ok(received),
        }
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_here());
        }
        let limit = deadline(self.message_timeout);
        self.stream.get_mut().set_deadline(limit)?;
        let replied = self.write_reply(response);
        self.ended(replied)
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

    /// What macOS answers when the other end of a connection just accepted
    /// is gone already cannot be had on every system: this is what
    /// `incoming` does with it.
    #[test]
    fn an_option_the_system_refuses_does_not_fail_the_listener() {
        let (listener, peer) = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (listener.accept().unwrap().0, peer)
        };
        let refused = std::io::Error::from_raw_os_error(22);
        assert!(unless_refused(Err(refused)).is_ok());
        assert!(unless_refused(listener.set_nodelay(true)).is_ok());
        // Never asked of the system: the mistake of whoever set it.
        let zero = peer.set_read_timeout(Some(Duration::ZERO));
        assert!(unless_refused(zero).is_err());
    }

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

    #[test]
    fn a_message_has_as_long_as_the_timeout_if_that_is_longer() {
        let hour = Duration::from_secs(3600);
        let limit = |config: ListenerConfig| config.message_limit();
        let new = ListenerConfig::new;
        assert_eq!(limit(new()), Some(DEFAULT_MESSAGE_TIMEOUT));
        assert_eq!(limit(new().timeout(Some(hour))), Some(hour));
        assert_eq!(limit(new().timeout(None)), None);
        // One that is set is what it says.
        let second = Some(Duration::from_secs(1));
        assert_eq!(limit(new().timeout(None).message_timeout(second)), second);
        assert_eq!(limit(new().message_timeout(None)), None);
    }
}

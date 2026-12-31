//! Accepting the connections a KMIP server opens to send its own requests
//! (*Server-to-Client Operations*), over TLS or HTTPS.
//!
//! A [`Listener`] waits on a port; each [`Connection`] it accepts is a
//! [`Responder`], which [`s2c::serve`](crate::s2c::serve) reads requests from
//! and answers on.
//!
//! The listener presents a certificate, like any TLS server, and accepts
//! only who has a certificate signed by one of the authorities given to it:
//! what arrives here is key material to trust. EVERY certificate of those
//! authorities is accepted, also the one of another client of the KMS, unless
//! the listener is told the names of its servers
//! ([`ListenerConfig::server_name`]).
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
//!     .ca_file("kms-ca.pem")
//!     .server_name("kms.example.com");
//! let listener = Listener::bind("0.0.0.0:5696", &config)?;
//! loop {
//!     let mut connection = match listener.accept() {
//!         Ok(connection) => connection,
//!         // Nobody connected in the accept timeout (5 minutes by default).
//!         Err(error) if listener::is_accept_timeout(&error) => continue,
//!         // Who connected is not accepted, or did not finish its handshake
//!         // in time. The listener goes on.
//!         Err(Error::Handshake(why)) => {
//!             eprintln!("not accepted: {why}");
//!             continue;
//!         }
//!         // `Listener::close`, from another thread: stop accepting.
//!         Err(Error::ListenerClosed) => break,
//!         Err(error) => return Err(error),
//!     };
//!     // What fails here is this connection, not the listener.
//!     if let Err(error) = s2c::serve(&mut connection, &mut handler) {
//!         eprintln!("a connection failed: {error}");
//!     }
//! }
//! # Ok::<(), kmipkit::transport::Error>(())
//! ```
//!
//! [`Listener::close`] stops a listener from any thread: an
//! [`accept`](Listener::accept) that waits returns
//! [`Error::ListenerClosed`] within a few milliseconds, and so does every
//! `accept` after it. A connection already accepted is ended from any
//! thread too, with its [`Closer`].

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use openssl::ssl::{
    HandshakeError, MidHandshakeSslStream, Ssl, SslAcceptor, SslMethod, SslOptions,
    SslSessionCacheMode, SslStream, SslVerifyMode,
};
use zeroize::Zeroizing;

use super::encoding::Ahead;
use super::https::{Body, DEFAULT_PATH, Head, Rest, is_too_large, read_line};
use super::tls::{
    HANDSHAKE_IN_TIME, Identity, Pem, Socket, TlsVersion, closed_without_notice, deadline,
    handshake_failure, handshake_timed_out, minimum_version_and_ciphers, trust_store,
};
use super::{Encoding, Error, Responder};
use crate::codec::{Naming, quoted_value};
use crate::module;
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
/// whole TLS handshake ([`DEFAULT_HANDSHAKE_TIMEOUT`]), 64 handshakes at once
/// and 16 from one address ([`DEFAULT_MAX_HANDSHAKES`],
/// [`DEFAULT_MAX_HANDSHAKES_PER_ADDRESS`]), 120 seconds for each whole message
/// ([`DEFAULT_MESSAGE_TIMEOUT`]), and
/// [`Listener::accept`] waiting at most 5 minutes
/// ([`DEFAULT_ACCEPT_TIMEOUT`]) for a server to connect.
#[derive(Clone)]
pub struct ListenerConfig {
    identity: Option<Identity>,
    key_passphrase: Option<Zeroizing<String>>,
    authorities: Vec<Pem>,
    server_names: Vec<String>,
    allow_common_name: bool,
    revocation_lists: Vec<Pem>,
    verify: bool,
    framing: Framing,
    timeout: Option<Duration>,
    /// `None`: the `timeout`, and [`DEFAULT_HANDSHAKE_TIMEOUT`] at most.
    handshake_timeout: Option<Option<Duration>>,
    max_handshakes: usize,
    max_handshakes_per_address: usize,
    /// `None`: [`DEFAULT_MESSAGE_TIMEOUT`], or the `timeout` if it is longer.
    message_timeout: Option<Option<Duration>>,
    accept_timeout: Option<Duration>,
    /// `None`: not said.
    limits: Option<Limits>,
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
            server_names: Vec::new(),
            allow_common_name: false,
            revocation_lists: Vec::new(),
            verify: true,
            framing: Framing::Tls(Encoding::Ttlv),
            timeout: Some(Duration::from_secs(30)),
            handshake_timeout: None,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            max_handshakes_per_address: DEFAULT_MAX_HANDSHAKES_PER_ADDRESS,
            message_timeout: None,
            accept_timeout: Some(DEFAULT_ACCEPT_TIMEOUT),
            limits: None,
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
    /// PEM file. May be called several times. A revocation list in it is an
    /// error: it is given with [`crl_file`](ListenerConfig::crl_file).
    ///
    /// EVERY certificate of the authority is accepted: if it signs others than
    /// those of the servers, such as the ones of the clients of the KMS, whoever
    /// has one of them can push keys to this program. Say which servers are
    /// expected with [`server_name`](ListenerConfig::server_name).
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

    /// Accepts only servers whose certificate is for this name: a host name or
    /// an IP address, looked for as a client looks for the name of its server (in
    /// the *Subject Alternative Name*, unless
    /// [`allow_common_name`](ListenerConfig::allow_common_name) says otherwise).
    /// May be called several times: any of the names is enough. Whose certificate has none of them is not accepted, although an
    /// authority signed it ([`Error::Handshake`]).
    ///
    /// By default no name is looked for, and every certificate of the authorities
    /// is accepted: enough only if they sign nothing but the certificates of the
    /// servers. With
    /// [`insecure_accept_anyone`](ListenerConfig::insecure_accept_anyone) nothing
    /// is checked, and this neither. From 1.6.0 on.
    ///
    /// ```
    /// # use kmipkit::transport::listener::ListenerConfig;
    /// let config = ListenerConfig::new()
    ///     .ca_file("kms-ca.pem")
    ///     .server_name("kms-1.example.com")
    ///     .server_name("192.0.2.10");
    /// ```
    pub fn server_name(mut self, name: impl Into<String>) -> ListenerConfig {
        self.server_names.push(name.into());
        self
    }

    /// Looks for the names of [`server_name`](ListenerConfig::server_name) in the
    /// *Common Name* too, of a certificate that has no host name in its *Subject
    /// Alternative Name*, as
    /// [`TlsConfig::allow_common_name`](super::tls::TlsConfig::allow_common_name).
    /// By default it does not count. From 2.0.0 on.
    pub fn allow_common_name(mut self) -> ListenerConfig {
        self.allow_common_name = true;
        self
    }

    /// Checks that the certificate of whoever connects, and every one of its
    /// chain, was not revoked, against the certificate revocation lists (CRL) of
    /// a PEM file, as [`TlsConfig::crl_file`](super::tls::TlsConfig::crl_file)
    /// says for a client: the list of every authority of the chain, one after
    /// another. By default nothing is checked. May be called several times, and
    /// together with [`crl_pem`](ListenerConfig::crl_pem): every list counts.
    ///
    /// A file that cannot be used is an error of [`Listener::bind`]. It is read
    /// again for each connection, and the authorities with it, so a new list is
    /// used from the next one on. WHILE IT CANNOT BE USED, OR ITS *Next Update* HAS
    /// PASSED, NOBODY IS ACCEPTED: each connection is an [`Error::Handshake`] that
    /// says why. A connection already accepted is not checked again. From 1.6.0
    /// on.
    pub fn crl_file(mut self, path: impl Into<PathBuf>) -> ListenerConfig {
        self.revocation_lists.push(Pem::File(path.into()));
        self
    }

    /// Like [`crl_file`](ListenerConfig::crl_file), with the PEM data itself: one
    /// list or several, one after another. They are those of the listener while
    /// it lives: a program that gets new ones binds another. From 1.6.0 on.
    pub fn crl_pem(mut self, pem: impl Into<Vec<u8>>) -> ListenerConfig {
        self.revocation_lists.push(Pem::bytes(pem));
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
    /// set, it is the [`timeout`](ListenerConfig::timeout), and 30 seconds at
    /// most ([`DEFAULT_HANDSHAKE_TIMEOUT`]): a program that lets a server be
    /// silent for an hour between two requests does not wait so long for who has
    /// not said who it is. `None` waits for as long as each read and write is
    /// within that timeout, and then [`Listener::accept`] makes one handshake
    /// after another: a server that says nothing holds the rest.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.handshake_timeout = Some(timeout);
        self
    }

    /// The time a handshake has.
    fn handshake_limit(&self) -> Option<Duration> {
        self.handshake_timeout.unwrap_or_else(|| {
            let longest = DEFAULT_HANDSHAKE_TIMEOUT;
            Some(self.timeout.map_or(longest, |each| each.min(longest)))
        })
    }

    /// How many servers may be between connecting and the end of their TLS
    /// handshake at once ([`DEFAULT_MAX_HANDSHAKES`], 64, by default): those of
    /// [`Listener::accept`] and each [`Incoming`] until its handshake ends or it
    /// is dropped. Who connects past it is closed at once, and the listener goes
    /// on: whoever says nothing cannot take every descriptor and thread of the
    /// program. The connections accepted are not counted. Zero is the default,
    /// and [`usize::MAX`] no limit. From 1.6.0 on.
    pub fn max_handshakes(mut self, handshakes: usize) -> ListenerConfig {
        self.max_handshakes = match handshakes {
            0 => DEFAULT_MAX_HANDSHAKES,
            handshakes => handshakes,
        };
        self
    }

    /// How many of those [`max_handshakes`](ListenerConfig::max_handshakes) may
    /// come from one address, or from one network of 64 bits of IPv6
    /// ([`DEFAULT_MAX_HANDSHAKES_PER_ADDRESS`], 16, by default, and with zero): one
    /// machine cannot take them all. Behind a balancer or a NAT every server may
    /// come from the same address: raise it there. From 1.6.0 on.
    pub fn max_handshakes_per_address(mut self, handshakes: usize) -> ListenerConfig {
        self.max_handshakes_per_address = match handshakes {
            0 => DEFAULT_MAX_HANDSHAKES_PER_ADDRESS,
            handshakes => handshakes,
        };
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
    /// ([`handshake_timeout`](ListenerConfig::handshake_timeout)), and
    /// `accept` waits for it.
    pub fn accept_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.accept_timeout = timeout;
        self
    }

    /// The same settings, with `limits` unless the program said its own: for a
    /// central server of policies, whose clients send little.
    #[doc(hidden)]
    pub fn limits_unless_said(mut self, limits: Limits) -> ListenerConfig {
        self.limits.get_or_insert(limits);
        self
    }

    /// The same settings, with the default of each time that is zero: for a
    /// central server of policies, whose options at zero are not given.
    #[doc(hidden)]
    pub fn zero_is_the_default(mut self) -> ListenerConfig {
        let zero = Some(Duration::ZERO);
        let default = ListenerConfig::new();
        if self.timeout == zero {
            self.timeout = default.timeout;
        }
        if self.accept_timeout == zero {
            self.accept_timeout = default.accept_timeout;
        }
        self.handshake_timeout = self.handshake_timeout.filter(|each| *each != zero);
        self.message_timeout = self.message_timeout.filter(|each| *each != zero);
        self
    }

    /// The largest request accepted (see [`Limits`]).
    pub fn limits(mut self, limits: Limits) -> ListenerConfig {
        self.limits = Some(limits);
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
            if self.server_names.iter().any(|name| name.trim().is_empty()) {
                return Err(Error::Configuration(
                    "a server name of the listener is empty: no certificate is for it".into(),
                ));
            }
            builder.set_cert_store(trust_store(&self.authorities, &self.revocation_lists)?);
            let names = self.server_names.clone();
            let allowed = self.allow_common_name;
            builder.set_verify_callback(
                SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                move |accepted, chain| {
                    let named = |certificate| {
                        (names.iter()).any(|it| module::is_for(certificate, it, allowed))
                    };
                    // The certificate of who connected is the first of the chain.
                    let expected = names.is_empty()
                        || chain.error_depth() > 0
                        || chain.current_cert().is_some_and(named);
                    if accepted && !expected {
                        let why = module::of_another_name(chain.current_cert(), &names, allowed);
                        chain.set_error(why);
                    }
                    accepted && expected
                },
            );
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
            .field("server_names", &self.server_names)
            .field("allow_common_name", &self.allow_common_name)
            .field("revocation_lists", &self.revocation_lists.len())
            .field("verify", &self.verify)
            .field("timeout", &self.timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_handshakes", &self.max_handshakes)
            .field(
                "max_handshakes_per_address",
                &self.max_handshakes_per_address,
            )
            .field("message_timeout", &self.message_timeout)
            .field("accept_timeout", &self.accept_timeout)
            .field("limits", &self.limits.unwrap_or_default())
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

/// The longest a TLS handshake with a listener may take unless told otherwise
/// ([`ListenerConfig::handshake_timeout`]): 30 seconds.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many TLS handshakes of a listener may be under way at once unless told
/// otherwise ([`ListenerConfig::max_handshakes`]).
pub const DEFAULT_MAX_HANDSHAKES: usize = 64;

/// How many of them may be from one address unless told otherwise
/// ([`ListenerConfig::max_handshakes_per_address`]).
pub const DEFAULT_MAX_HANDSHAKES_PER_ADDRESS: usize = 16;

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
    config: Arc<ListenerConfig>,
    closed: AtomicBool,
    /// Whether the system had no descriptor for the last connection.
    short: AtomicBool,
    under_way: Arc<Mutex<UnderWay>>,
    /// The handshakes that `accept` makes. Whoever is in it takes all of them
    /// out, looks at each without the lock, for a line of the log may bring the
    /// program back here, gives the first that ends, and leaves the others.
    shaking: Mutex<Handshakes>,
    /// The connections whose handshake an `accept` waits in, for it has no time
    /// of its own: `close` ends them.
    waiting: Mutex<Vec<Weak<TcpStream>>>,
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
            config: Arc::new(config.clone()),
            closed: AtomicBool::new(false),
            short: AtomicBool::new(false),
            under_way: Arc::default(),
            shaking: Mutex::default(),
            waiting: Mutex::default(),
        })
    }

    /// Stops accepting, from any thread: an [`accept`](Listener::accept)
    /// that waits for a server returns [`Error::ListenerClosed`] within a
    /// few milliseconds, and every `accept` after it returns that at once.
    /// Closing twice does nothing. The servers whose handshake `accept` had not
    /// finished are closed. An [`Incoming`] is the program's to finish, and the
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
        let before = self.closed.swap(true, Ordering::SeqCst);
        // After the mark: with the lock, `accept` looks at it before it leaves any.
        locked(&self.shaking).all.clear();
        for tcp in locked(&self.waiting).iter().filter_map(Weak::upgrade) {
            let _ = tcp.shutdown(Shutdown::Both);
        }
        // The last: the program may wait in its logger for who was in `accept`.
        if !before {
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
    /// it. A server that is not accepted, or whose handshake does not end in the
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout), is
    /// [`Error::Handshake`]; no server
    /// in the [`accept_timeout`](ListenerConfig::accept_timeout) (5 minutes
    /// unless told otherwise) is an [`Error::Io`] of kind `TimedOut`
    /// ([`is_accept_timeout`]): one that connected in it is waited for until its
    /// handshake ends. THE LISTENER IS STILL USABLE AFTER EITHER:
    /// a loop that serves servers accepts again. A listener that was
    /// [closed](Listener::close), before or while this waits, is
    /// [`Error::ListenerClosed`]: the end of accepting.
    ///
    /// The handshakes of several servers go on beside each other, and the first
    /// that ends is the one returned: a server that connects and says nothing
    /// holds no other (from 1.6.0 on). Those that did not end wait for the next
    /// `accept`, and their time stops until then.
    ///
    /// A connection that its other end gave up before it was accepted is passed
    /// over. While the system has no descriptor for another connection this
    /// waits, and a line of the log says so.
    pub fn accept(&self) -> Result<Connection, Error> {
        // With no time of its own a handshake ends when one of its reads takes too
        // long, and for that they have to wait.
        let Some(limit) = self.config.handshake_limit() else {
            let incoming = self.incoming()?;
            let tcp = incoming.socket.shared();
            locked(&self.waiting).push(tcp.clone());
            // `close` marks it first: either this sees it, or it sees the connection.
            let ended = match self.is_closed() {
                true => Err(Error::ListenerClosed),
                false => incoming.shake(),
            };
            let closed = {
                let mut waiting = locked(&self.waiting);
                waiting.retain(|one| !one.ptr_eq(&tcp));
                self.is_closed()
            };
            // `close` may have shut it down, also one whose handshake ended.
            if closed {
                return Err(Error::ListenerClosed);
            }
            return ended.inspect(Connection::log_connected);
        };
        let started = Instant::now();
        let _accepting = Accepting::new(&self.shaking);
        loop {
            if self.is_closed() {
                return Err(Error::ListenerClosed);
            }
            let mut shaking = std::mem::take(&mut locked(&self.shaking).all);
            let looked = self.look(&mut shaking, limit);
            // They are waited for although the time of `accept` is over: they are of
            // servers that connected. It is no longer than one handshake may take,
            // since the first that ends, or whose time does, ends this.
            let going = !shaking.is_empty();
            let soon = shaking.iter().any(|one| one.took < JUST_BEGUN);
            {
                let mut shared = locked(&self.shaking);
                if !self.is_closed() {
                    shared.all.append(&mut shaking);
                }
            }
            match looked? {
                Looked::Ended(connection) => {
                    connection.log_connected();
                    return Ok(connection);
                }
                Looked::Another if going => {}
                Looked::Another => self.after_one_gone(started)?,
                Looked::Nobody if soon => std::thread::sleep(HANDSHAKE_INTERVAL),
                Looked::Nobody if going => std::thread::sleep(POLL_INTERVAL),
                Looked::Nobody => self.wait(started)?,
            }
        }
    }

    /// Goes on with the handshakes of `shaking`, up to the first that ends, or
    /// begins that of whoever connected.
    fn look(&self, shaking: &mut VecDeque<Shaking>, limit: Duration) -> Result<Looked, Error> {
        // Before taking another: one that ended leaves its place.
        for _ in 0..shaking.len() {
            let Some(oldest) = shaking.pop_front() else {
                break;
            };
            match oldest.go_on(limit) {
                ControlFlow::Break(ended) => return ended.map(Looked::Ended),
                ControlFlow::Continue(going) => shaking.push_back(going),
            }
        }
        Ok(match self.came()? {
            Came::Taken(incoming) => {
                shaking.push_back(incoming.shaking()?);
                Looked::Another
            }
            Came::Gone => Looked::Another,
            Came::Nobody => Looked::Nobody,
        })
    }

    /// Waits for a server to connect, as [`accept`](Listener::accept)
    /// does, and returns it before the TLS handshake: a program that serves
    /// many may look at who connected
    /// ([`peer_addr`](Incoming::peer_addr)) and make the handshake on a
    /// thread of the connection's own.
    pub fn incoming(&self) -> Result<Incoming, Error> {
        let started = Instant::now();
        loop {
            match self.came()? {
                Came::Taken(incoming) => return Ok(incoming),
                Came::Gone => self.after_one_gone(started)?,
                Came::Nobody => self.wait(started)?,
            }
        }
    }

    /// Whoever connected, if somebody did. What is wrong with one connection is no
    /// failure of the listener.
    fn came(&self) -> Result<Came, Error> {
        if self.is_closed() {
            return Err(Error::ListenerClosed);
        }
        let (tcp, from) = match self.tcp.accept() {
            Ok(came) => came,
            Err(error) if is_no_descriptor(&error) => {
                if !self.short.swap(true, Ordering::Relaxed) {
                    crate::logging::log_line_of!(
                        warn,
                        crate::logging::LISTENER,
                        crate::logging::Ids::NONE,
                        "a connection waits, for the system has no descriptor for it: {error}"
                    );
                }
                return Ok(Came::Nobody);
            }
            Err(error) => return came_to_nothing(error),
        };
        self.short.store(false, Ordering::Relaxed);
        let Some(place) = Place::take(&self.under_way, counted_by(from), &self.config) else {
            crate::logging::log_line_of!(
                debug,
                crate::logging::LISTENER,
                crate::logging::Ids::NONE,
                "a connection from {from} was closed: too many handshakes under way"
            );
            return Ok(Came::Gone);
        };
        // Some systems give the accepted socket the listening one's mode: the
        // connection blocks, with its timeouts.
        if tcp.set_nonblocking(false).is_err() {
            return Ok(Came::Gone);
        }
        unless_refused(tcp.set_read_timeout(self.config.timeout))?;
        unless_refused(tcp.set_write_timeout(self.config.timeout))?;
        unless_refused(tcp.set_nodelay(true))?;
        Ok(Came::Taken(Incoming {
            socket: Socket::new(tcp),
            started: false,
            acceptor: self.acceptor.clone(),
            config: Arc::clone(&self.config),
            place,
        }))
    }

    /// Waits before looking again for who connects, unless the time of
    /// `accept`, which `started` then, is over.
    fn wait(&self, started: Instant) -> Result<(), Error> {
        let left = self.left(started, Duration::ZERO)?;
        std::thread::sleep(POLL_INTERVAL.min(left));
        Ok(())
    }

    /// Whether to look at once for another after one that is gone, or was closed. An
    /// `accept` that does not wait passes over some too: who comes behind is there.
    fn after_one_gone(&self, started: Instant) -> Result<(), Error> {
        self.left(started, POLL_INTERVAL).map(drop)
    }

    /// What is left of the time of `accept`, which `started` then, and is `least` at
    /// least: its timeout if nothing is.
    fn left(&self, started: Instant, least: Duration) -> Result<Duration, Error> {
        let Some(limit) = self.config.accept_timeout else {
            return Ok(Duration::MAX);
        };
        let waited = started.elapsed();
        if waited >= limit.max(least) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                NoServerConnected(limit),
            )));
        }
        Ok(limit.saturating_sub(waited))
    }
}

/// What a look at the handshakes and at the port found.
enum Looked {
    Ended(Connection),
    /// Somebody connected: there may be more.
    Another,
    Nobody,
}

/// What a look at the port found.
enum Came {
    Nobody,
    /// One whose connection is over already, or was closed for want of a place.
    Gone,
    Taken(Incoming),
}

/// What an error of the system's `accept` means: nobody has connected, who did is
/// gone already, or the listening socket is of no use, the only failure.
fn came_to_nothing(error: std::io::Error) -> Result<Came, Error> {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset => Ok(Came::Gone),
        // Those of the network, which Linux gives with a connection. After them it
        // waits: another system may repeat them for as long as the network is down.
        ErrorKind::WouldBlock
        | ErrorKind::Interrupted
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::NetworkDown
        | ErrorKind::PermissionDenied
        | ErrorKind::TimedOut => Ok(Came::Nobody),
        _ => Err(error.into()),
    }
}

/// Whether the process or the system has no descriptor, or no memory, for another
/// connection, which waits in the queue of the system meanwhile.
fn is_no_descriptor(error: &std::io::Error) -> bool {
    // EMFILE, ENFILE and ENOBUFS, which the standard library gives no kind.
    let codes: &[i32] = if cfg!(windows) {
        &[10024, 10055]
    } else if cfg!(target_os = "linux") {
        &[24, 23, 105]
    } else {
        &[24, 23, 55]
    };
    error.kind() == std::io::ErrorKind::OutOfMemory
        || error.raw_os_error().is_some_and(|it| codes.contains(&it))
}

/// The handshakes under way of a listener: in all, and from each address.
#[derive(Default)]
struct UnderWay {
    all: usize,
    by_address: HashMap<IpAddr, usize>,
}

/// The place of one of them, free again when it is dropped.
struct Place {
    under_way: Arc<Mutex<UnderWay>>,
    from: IpAddr,
}

impl Place {
    /// A place for who comes from there, if there is one.
    fn take(
        under_way: &Arc<Mutex<UnderWay>>,
        from: IpAddr,
        config: &ListenerConfig,
    ) -> Option<Place> {
        let mut now = locked(under_way);
        let here = now.by_address.get(&from).copied().unwrap_or(0);
        if now.all >= config.max_handshakes || here >= config.max_handshakes_per_address {
            return None;
        }
        now.all += 1;
        now.by_address.insert(from, here + 1);
        Some(Place {
            under_way: Arc::clone(under_way),
            from,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut now = locked(&self.under_way);
        now.all -= 1;
        if let Some(here) = now.by_address.get_mut(&self.from) {
            *here -= 1;
            if *here == 0 {
                now.by_address.remove(&self.from);
            }
        }
    }
}

/// What the handshakes of a machine are counted by: its IPv4 address, or its
/// network of 64 bits of IPv6, where it may have any address it wants.
fn counted_by(address: SocketAddr) -> IpAddr {
    match address.ip().to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((ip.to_bits() >> 64 << 64).into()),
        ip => ip,
    }
}

fn locked<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The handshakes of [`Listener::accept`], and how many threads are in it.
#[derive(Default)]
struct Handshakes {
    all: VecDeque<Shaking>,
    accepting: usize,
}

/// While it is there, a thread is in `accept`. With none a handshake cannot go on,
/// and its time stops: it is not of who connected.
struct Accepting<'a>(&'a Mutex<Handshakes>);

impl Accepting<'_> {
    fn new(shaking: &Mutex<Handshakes>) -> Accepting<'_> {
        let mut now = locked(shaking);
        if now.accepting == 0 {
            for one in &mut now.all {
                one.seen = Instant::now();
            }
        }
        now.accepting += 1;
        Accepting(shaking)
    }
}

impl Drop for Accepting<'_> {
    fn drop(&mut self) {
        let mut now = locked(self.0);
        now.accepting -= 1;
        if now.accepting == 0 {
            now.all.iter_mut().for_each(Shaking::count);
        }
    }
}

/// A handshake that [`Listener::accept`] makes beside others: its socket does not
/// wait, and it goes on each time it is looked at.
struct Shaking {
    stage: Stage,
    /// How long it has taken, how much of it since a byte last came or went, and
    /// up to when that is counted.
    took: Duration,
    still: Duration,
    seen: Instant,
    config: Arc<ListenerConfig>,
    _place: Place,
}

enum Stage {
    New(Ssl, Socket),
    Going(MidHandshakeSslStream<Socket>),
}

impl Shaking {
    /// Counts the time that passed since it was last counted.
    fn count(&mut self) {
        let now = Instant::now();
        let passed = now - self.seen;
        self.took += passed;
        self.still += passed;
        self.seen = now;
    }

    /// Goes on with it as far as it goes without waiting.
    fn go_on(mut self, limit: Duration) -> ControlFlow<Result<Connection, Error>, Shaking> {
        let late = || ControlFlow::Break(Err(Error::Handshake(HANDSHAKE_IN_TIME.into())));
        self.count();
        if self.took >= limit {
            return late();
        }
        let shaken = match self.stage {
            Stage::New(ssl, socket) => ssl.accept(socket),
            Stage::Going(stream) => stream.handshake(),
        };
        if let Err(HandshakeError::WouldBlock(mut stream)) = shaken {
            // The time of each read and write, which a socket that waits has itself.
            if stream.get_mut().has_moved() {
                self.still = Duration::ZERO;
            } else if self.config.timeout.is_some_and(|each| self.still >= each) {
                return late();
            }
            self.stage = Stage::Going(stream);
            return ControlFlow::Continue(self);
        }
        ControlFlow::Break(Connection::shaken(shaken, &self.config))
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

/// How often it looks at its handshakes while one has [`JUST_BEGUN`]: each step
/// of it waits for the look.
const HANDSHAKE_INTERVAL: Duration = Duration::from_millis(1);

/// The time in which a server that has something to say ends its handshake: who
/// takes longer is looked at every [`POLL_INTERVAL`].
const JUST_BEGUN: Duration = Duration::from_secs(1);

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
    socket: Socket,
    /// Whether the time of the handshake is running.
    started: bool,
    acceptor: SslAcceptor,
    config: Arc<ListenerConfig>,
    /// Until its handshake ends.
    place: Place,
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
            self.socket
                .set_deadline(deadline(self.config.handshake_limit()))?;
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
    pub fn handshake(self) -> Result<Connection, Error> {
        self.shake().inspect(Connection::log_connected)
    }

    /// The same, without its line of the log.
    fn shake(mut self) -> Result<Connection, Error> {
        self.start()?;
        let ssl = self.session()?;
        Connection::shaken(ssl.accept(self.socket), &self.config)
    }

    /// The same connection, for [`Listener::accept`] to make its handshake.
    fn shaking(self) -> Result<Shaking, Error> {
        let ssl = self.session()?;
        self.socket
            .set_nonblocking(true)
            .map_err(|error| Error::Handshake(error.to_string()))?;
        Ok(Shaking {
            stage: Stage::New(ssl, self.socket),
            took: Duration::ZERO,
            still: Duration::ZERO,
            seen: Instant::now(),
            config: self.config,
            _place: self.place,
        })
    }

    /// Its TLS session, whose handshake is not made. The files of revocation
    /// lists are read now, and the authorities with them: those of the acceptor
    /// are as old as the listener.
    fn session(&self) -> Result<Ssl, Error> {
        let mut ssl = Ssl::new(self.acceptor.context())
            .map_err(|error| Error::Handshake(handshake_failure::<Socket>(&error.into())))?;
        let config = &self.config;
        let replaced = |list: &Pem| matches!(list, Pem::File(_));
        if config.verify && config.revocation_lists.iter().any(replaced) {
            // shortcut: every file is read for each connection, compare the date of the list if somebody measures that it costs.
            let store = trust_store(&config.authorities, &config.revocation_lists);
            // A failure of this connection: with the next one the file may be right.
            let unusable = |error: Error| match error {
                Error::Setting { reason, .. } => Error::Handshake(reason),
                other => other,
            };
            ssl.set_verify_cert_store(store.map_err(unusable)?)
                .map_err(|error| Error::Handshake(handshake_failure::<Socket>(&error.into())))?;
        }
        Ok(ssl)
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
    stream: SslStream<Socket>,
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
    open: bool,
    /// Whether a [`Closer`] closed it.
    closed: Arc<AtomicBool>,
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
    /// The connection of a handshake that ended.
    fn shaken(
        shaken: Result<SslStream<Socket>, HandshakeError<Socket>>,
        config: &ListenerConfig,
    ) -> Result<Connection, Error> {
        let mut stream = shaken.map_err(|e| {
            // Not the timeout of `accept`: a server did connect.
            Error::Handshake(match handshake_timed_out(&e) {
                true => HANDSHAKE_IN_TIME.into(),
                false => handshake_failure(&e),
            })
        })?;
        stream.get_mut().set_deadline(None)?;
        stream
            .get_ref()
            .set_nonblocking(false)
            .map_err(|error| Error::Handshake(error.to_string()))?;
        Ok(Connection {
            encoding: match config.framing {
                Framing::Tls(encoding) => encoding,
                Framing::Https(_) => Encoding::Ttlv,
            },
            stream,
            ahead: Ahead::default(),
            message_timeout: config.message_limit(),
            framing: config.framing.clone(),
            limits: config.limits.unwrap_or_default(),
            names: config.names.clone(),
            hand_over_unreadable: config.hand_over_unreadable,
            pending: None,
            open: true,
            closed: Arc::default(),
        })
    }

    /// Says that it was accepted: once the listener has nothing more to do with it,
    /// for the program may close the listener from its logger.
    fn log_connected(&self) {
        crate::logging::log_line_of!(
            debug,
            crate::logging::LISTENER,
            crate::logging::Ids::NONE,
            "a server connected from {}: {}",
            self.peer_addr().map_or_else(
                |_| "an unknown address".to_string(),
                |address| address.to_string()
            ),
            self.stream.ssl().version_str()
        );
    }

    /// The address of the server.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.stream.get_ref().peer_addr()?)
    }

    /// The certificate the server presented, in DER, to tell servers apart.
    pub fn peer_certificate(&self) -> Option<Vec<u8>> {
        let certificate = self.stream.ssl().peer_certificate()?;
        certificate.to_der().ok()
    }

    /// The limits of the next requests, in place of the
    /// [listener's](ListenerConfig::limits): for the central server of
    /// `kmipkit-agility`, which expects small ones except when it asked for more.
    /// Not part of the API.
    #[doc(hidden)]
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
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
    fn receive_http(&mut self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        while self.open {
            self.expect_message()?;
            let (accepted, rest) = match self.read_http(path) {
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

    /// Reads one HTTP request to `path`: the encoding its head says, or the
    /// status that refuses it, and what follows its first line. `None` when
    /// the other end closed the connection before it.
    #[expect(clippy::type_complexity, reason = "one caller, which takes it apart")]
    fn read_http(
        &mut self,
        path: &str,
    ) -> Result<Option<(Result<Encoding, &'static str>, Rest)>, Error> {
        let mut reader = self.ahead.over(&mut self.stream);
        match reader.fill_buf() {
            Ok([]) => return Ok(None),
            Ok(_) => {}
            // The server closed the connection without saying so.
            Err(error) if closed_without_notice(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let request_line = read_line(&mut reader)?;
        let parts: Vec<&str> = request_line.split(' ').collect();
        let &[method, target, version @ ("HTTP/1.0" | "HTTP/1.1")] = parts.as_slice() else {
            // It can be a message sent without HTTP, key and all: a long one is
            // not quoted.
            return Err(Error::Http(format!(
                "not an HTTP request: the line {}",
                quoted_value(&request_line)
            )));
        };
        let mut head = Head::read(&mut reader, version)?;
        let ends = head.body(false, &self.limits)?;
        let accepted = match (method, target == path, encoding_of(&head.content_type)) {
            ("POST", true, Some(encoding)) => Ok(encoding),
            (_, false, _) => Err("404 Not Found"),
            ("POST", true, None) => Err("415 Unsupported Media Type"),
            _ => Err("405 Method Not Allowed"),
        };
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
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_here());
        }
        let received = match self.framing.clone() {
            Framing::Tls(encoding) => self.receive_tls(encoding),
            Framing::Https(path) => self.receive_http(&path),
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
    fn a_handshake_has_thirty_seconds_at_most_unless_it_is_told() {
        let limit = |config: ListenerConfig| config.handshake_limit();
        let new = ListenerConfig::new;
        let (second, hour) = (Duration::from_secs(1), Duration::from_secs(3600));
        for (timeout, expected) in [
            (None, DEFAULT_HANDSHAKE_TIMEOUT),
            (Some(hour), DEFAULT_HANDSHAKE_TIMEOUT),
            (Some(second), second),
        ] {
            assert_eq!(limit(new().timeout(timeout)), Some(expected));
        }
        assert_eq!(limit(new().handshake_timeout(Some(hour))), Some(hour));
        assert_eq!(limit(new().handshake_timeout(None)), None);
        // Zero handshakes would let nobody in: it is the default.
        let zero = new().max_handshakes(0).max_handshakes_per_address(0);
        assert_eq!(
            (zero.max_handshakes, zero.max_handshakes_per_address),
            (DEFAULT_MAX_HANDSHAKES, DEFAULT_MAX_HANDSHAKES_PER_ADDRESS)
        );
    }

    /// What Windows and the BSD systems answer cannot be had on Linux.
    #[test]
    fn only_a_failure_of_the_port_is_one_of_accept() {
        use std::io::ErrorKind;
        let error = |kind: ErrorKind| came_to_nothing(kind.into());
        for kind in [ErrorKind::WouldBlock, ErrorKind::NetworkUnreachable] {
            assert!(matches!(error(kind), Ok(Came::Nobody)), "{kind}");
        }
        for kind in [ErrorKind::ConnectionAborted, ErrorKind::ConnectionReset] {
            assert!(matches!(error(kind), Ok(Came::Gone)), "{kind}");
        }
        assert!(matches!(error(ErrorKind::InvalidInput), Err(Error::Io(_))));
        // The system's words for "too many open files", whatever the system is.
        let code = if cfg!(windows) { 10024 } else { 24 };
        let short = std::io::Error::from_raw_os_error(code);
        assert!(is_no_descriptor(&short), "{short}");
        assert!(!is_no_descriptor(&ErrorKind::ConnectionReset.into()));
    }

    #[test]
    fn an_address_of_ipv6_counts_by_its_network() {
        let from = |text: &str| counted_by(text.parse().unwrap());
        assert_eq!(from("[2001:db8::1]:1"), from("[2001:db8::ffff:2]:2"));
        assert_ne!(from("[2001:db8::1]:1"), from("[2001:db8:0:1::1]:1"));
        assert_eq!(from("[::ffff:192.0.2.1]:1"), from("192.0.2.1:2"));
        assert_ne!(from("192.0.2.2:1"), from("192.0.2.1:1"));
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

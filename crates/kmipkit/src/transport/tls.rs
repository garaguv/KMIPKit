//! Messages straight over TLS: the transport every KMIP server offers, on
//! port 5696.
//!
//! Each message is written as it is; the receiver finds where it ends from
//! the length in the first eight bytes (KMIP *Message Encoding*, TTLV). With
//! [`TlsTransport::with_encoding`] the messages are JSON or XML instead, and
//! end where the document does.
//!
//! TLS is OpenSSL (see [decision 0008]). The connection always requires
//! TLS 1.2 or later and, unless [`TlsConfig::insecure_skip_verification`] is
//! called, a server certificate that chains to a trusted authority and
//! matches the server's name.
//!
//! [decision 0008]: https://github.com/garaguv/KMIPKit/blob/main/docs/decisions/0008-tls-with-openssl.md
//!
//! ```no_run
//! use kmipkit::transport::tls::{TlsConfig, TlsTransport};
//!
//! let config = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client-cert.pem", "client-key.pem");
//! let transport = TlsTransport::connect("kms.example.com", 5696, &config)?;
//! # Ok::<(), kmipkit::transport::Error>(())
//! ```

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use openssl::error::ErrorStack;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    HandshakeError, Ssl, SslConnector, SslContextBuilder, SslMethod, SslRef, SslStream,
    SslVerifyMode, SslVersion,
};
use openssl::x509::store::{X509Store, X509StoreBuilder, X509StoreBuilderRef};
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509, X509Crl, X509VerifyResult};
use zeroize::Zeroizing;

use super::encoding::Ahead;
use super::{Encoding, Error, Received, Responder, Transport, lines, sessions};
use crate::codec::Naming;
use crate::module;
use crate::ttlv::Limits;

/// The port KMIP servers listen on.
pub const DEFAULT_PORT: u16 = 5696;

/// How long a connection waits, unless told otherwise
/// ([`TlsConfig::timeout`]): 30 seconds.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a whole exchange may take, unless told otherwise
/// ([`TlsConfig::exchange_timeout`]): 120 seconds, four times
/// [`DEFAULT_TIMEOUT`]. A server that answers a few bytes at a time cannot
/// hold a call for longer.
pub const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(4 * DEFAULT_TIMEOUT.as_secs());

/// Every setting an [`Error::Setting`] can name: the options of the eight
/// languages, by their names in C (without `_ms`). `docs/tls-recipes.md` has the
/// same list.
pub(super) const SETTINGS: [&str; 21] = [
    "ca_file",
    "ca_pem",
    "certificate_file",
    "certificate_pem",
    "key_file",
    "key_pem",
    "key_passphrase",
    "pkcs12",
    "pkcs12_password",
    "server_name",
    "cipher_list",
    "cipher_suites",
    "groups",
    "signature_algorithms",
    "minimum_tls_version",
    "maximum_tls_version",
    "crl_file",
    "crl_pem",
    "timeout",
    "connect_timeout",
    "exchange_timeout",
];

/// PEM data, or the file to read it from when connecting.
///
/// The data can be a private key, so it is erased when dropped, in the
/// configuration and in every copy read from it.
#[derive(Clone)]
pub(super) enum Pem {
    File(PathBuf),
    Bytes(Zeroizing<Vec<u8>>),
}

impl Pem {
    pub(super) fn bytes(pem: impl Into<Vec<u8>>) -> Pem {
        Pem::Bytes(Zeroizing::new(pem.into()))
    }

    /// The setting it was given with: `file` or `pem`.
    fn setting(&self, file: &'static str, pem: &'static str) -> &'static str {
        match self {
            Pem::File(_) => file,
            Pem::Bytes(_) => pem,
        }
    }

    /// The data, read now if it is in a file. `setting` is what a file that
    /// cannot be read is said to be.
    fn read(&self, setting: &'static str) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Pem::Bytes(bytes) => Ok(bytes.clone()),
            Pem::File(path) => std::fs::read(path)
                .map(Zeroizing::new)
                .map_err(|e| Error::setting(setting, unreadable_file(path, &e))),
        }
    }
}

/// The certificate and private key the client presents to the server.
#[derive(Clone)]
pub(super) enum Identity {
    Pem {
        certificates: Pem,
        key: Pem,
    },
    Pkcs12 {
        archive: Zeroizing<Vec<u8>>,
        password: Zeroizing<String>,
    },
}

/// How to open a TLS connection: whom to trust, who we are, how long to wait.
///
/// The defaults are: trust the system's certificate authorities, present no
/// client certificate, verify the server's certificate and name, TLS 1.2 or
/// later with OpenSSL's default cipher suites, and a 30 second timeout.
///
/// ```
/// use kmipkit::transport::tls::{TlsConfig, TlsVersion};
///
/// // The usual one for a KMIP server: a private authority, and a client
/// // certificate that says who the client is.
/// let tls = TlsConfig::new()
///     .ca_file("ca.pem")
///     .identity_files("client.pem", "client.key");
///
/// // The certificate was issued for another name than the one connected to.
/// let tls = tls.server_name("kms.example.com");
///
/// // Only TLS 1.3.
/// let tls = tls.minimum_version(TlsVersion::Tls13);
/// # let _ = tls;
/// ```
///
/// The files are read when connecting, not here: a file that is missing or
/// is not PEM is an error of `connect()`, and of
/// [`check`](TlsConfig::check), which connects to nothing. A PEM private key that is
/// encrypted needs its passphrase
/// ([`key_passphrase`](TlsConfig::key_passphrase)); a PKCS#12 archive
/// carries its password ([`identity_pkcs12`](TlsConfig::identity_pkcs12)).
/// The library never asks for a passphrase on the terminal.
///
/// The key, the archive, the password and the passphrase are erased from
/// memory when the configuration is dropped, and `{:?}` shows none of them.
#[derive(Clone)]
pub struct TlsConfig {
    authorities: Vec<Pem>,
    identity: Option<Identity>,
    key_passphrase: Option<Zeroizing<String>>,
    server_name: Option<String>,
    verify: bool,
    require_subject_alt_name: bool,
    cipher_list: Option<String>,
    cipher_suites: Option<String>,
    groups: Option<String>,
    signature_algorithms: Option<String>,
    revocation_lists: Vec<Pem>,
    timeout: Option<Duration>,
    /// `None` until set: opening the connection then takes `timeout`.
    connect_timeout: Option<Option<Duration>>,
    /// How long a whole exchange may take ([`DEFAULT_EXCHANGE_TIMEOUT`]
    /// unless told otherwise); `None` sets no bound beyond `timeout` for
    /// each step.
    exchange_timeout: Option<Duration>,
    /// When opening the connection has to end, whatever the others say. It is of
    /// one opening: no connection keeps it.
    until: Option<Instant>,
    minimum_version: TlsVersion,
    maximum_version: Option<TlsVersion>,
    reuse_sessions: bool,
    limits: Limits,
    /// OpenSSL's context, made once and shared by the clones of this
    /// configuration, when a client builder asked for it
    /// ([`TlsConfig::sharing_its_context`]). `None`: made for each
    /// connection.
    context: Option<Arc<OnceLock<SslConnector>>>,
}

/// A version of TLS a connection may be required to use at least
/// ([`TlsConfig::minimum_version`]) or at most
/// ([`TlsConfig::maximum_version`]). KMIP does not allow any older than
/// 1.2, so none is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum TlsVersion {
    /// TLS 1.2.
    #[default]
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl Default for TlsConfig {
    fn default() -> TlsConfig {
        TlsConfig::new()
    }
}

impl TlsConfig {
    /// The default settings.
    pub fn new() -> TlsConfig {
        TlsConfig {
            authorities: Vec::new(),
            identity: None,
            key_passphrase: None,
            server_name: None,
            verify: true,
            require_subject_alt_name: false,
            cipher_list: None,
            cipher_suites: None,
            groups: None,
            signature_algorithms: None,
            revocation_lists: Vec::new(),
            timeout: Some(DEFAULT_TIMEOUT),
            connect_timeout: None,
            exchange_timeout: Some(DEFAULT_EXCHANGE_TIMEOUT),
            until: None,
            minimum_version: TlsVersion::Tls12,
            maximum_version: None,
            reuse_sessions: true,
            limits: Limits::default(),
            context: None,
        }
    }

    /// Trusts the certificate authorities in a PEM file, instead of the
    /// system's. May be called several times. A revocation list in it is an
    /// error: it is given with [`crl_file`](TlsConfig::crl_file).
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> TlsConfig {
        self.context = None;
        self.authorities.push(Pem::File(path.into()));
        self
    }

    /// Trusts the certificate authorities in PEM data, instead of the
    /// system's. May be called several times.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> TlsConfig {
        self.context = None;
        self.authorities.push(Pem::bytes(pem));
        self
    }

    /// Presents the client certificate in a PEM file (followed by its chain,
    /// if any) with the private key in another. If the key is encrypted,
    /// [`key_passphrase`](TlsConfig::key_passphrase) gives its passphrase.
    pub fn identity_files(
        mut self,
        certificates: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> TlsConfig {
        self.context = None;
        self.identity = Some(Identity::Pem {
            certificates: Pem::File(certificates.into()),
            key: Pem::File(key.into()),
        });
        self
    }

    /// Like [`TlsConfig::identity_files`], with the PEM data itself.
    pub fn identity_pem(
        mut self,
        certificates: impl Into<Vec<u8>>,
        key: impl Into<Vec<u8>>,
    ) -> TlsConfig {
        self.context = None;
        self.identity = Some(Identity::Pem {
            certificates: Pem::bytes(certificates),
            key: Pem::bytes(key),
        });
        self
    }

    /// Presents the client certificate and key of a PKCS#12 archive (a
    /// `.p12` or `.pfx` file's contents).
    pub fn identity_pkcs12(
        mut self,
        archive: impl Into<Vec<u8>>,
        password: impl Into<String>,
    ) -> TlsConfig {
        self.context = None;
        self.identity = Some(Identity::pkcs12(archive, password));
        self
    }

    /// The passphrase of the private key of
    /// [`identity_files`](TlsConfig::identity_files) or
    /// [`identity_pem`](TlsConfig::identity_pem), when the key is encrypted
    /// (`BEGIN ENCRYPTED PRIVATE KEY`, or `Proc-Type: 4,ENCRYPTED`). A key
    /// that is not encrypted ignores it, and so does a PKCS#12 archive,
    /// which has its own password.
    ///
    /// Without it, the default, an encrypted key is an error of
    /// `connect()` at once: OpenSSL is never left to ask for the passphrase
    /// on the terminal.
    pub fn key_passphrase(mut self, passphrase: impl Into<String>) -> TlsConfig {
        self.context = None;
        self.key_passphrase = Some(Zeroizing::new(passphrase.into()));
        self
    }

    /// The name the server's certificate must be for, when it is not the
    /// host name used to connect (connecting by IP address, for example).
    /// Without it, the host; an IPv6 address without its zone
    /// (`fe80::1%eth0` is checked as `fe80::1`), since the zone names an
    /// interface of this computer, not the server.
    pub fn server_name(mut self, name: impl Into<String>) -> TlsConfig {
        self.server_name = Some(name.into());
        self
    }

    /// The name given to [`server_name`](TlsConfig::server_name), if one
    /// was.
    pub fn expected_server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Accepts any server certificate. The connection is then encrypted but
    /// not authenticated: anyone able to intercept it can read and change
    /// every message. Only for tests against servers with throwaway
    /// certificates.
    pub fn insecure_skip_verification(mut self) -> TlsConfig {
        self.context = None;
        self.verify = false;
        self
    }

    /// Looks for the name of the server only in the *Subject Alternative Name*
    /// of its certificate, as RFC 9525 asks. Without this, the default, a
    /// certificate that has no host name there is taken by its *Common Name*,
    /// whatever the version of OpenSSL does by itself. With it, such a
    /// certificate is an [`Error::Handshake`] that says so. An address is
    /// never looked for in the *Common Name*.
    pub fn require_subject_alt_name(mut self) -> TlsConfig {
        self.context = None;
        self.require_subject_alt_name = true;
        self
    }

    /// The TLS 1.2 cipher suites to offer, in OpenSSL's cipher list format
    /// (for example `"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"`).
    pub fn cipher_list(mut self, list: impl Into<String>) -> TlsConfig {
        self.context = None;
        self.cipher_list = Some(list.into());
        self
    }

    /// The TLS 1.3 cipher suites to offer, separated by colons (for example
    /// `"TLS_AES_256_GCM_SHA384"`). One that this OpenSSL does not have,
    /// misspelt or of an algorithm its FIPS provider lacks, is an error that
    /// names it, before connecting.
    pub fn cipher_suites(mut self, suites: impl Into<String>) -> TlsConfig {
        self.context = None;
        self.cipher_suites = Some(suites.into());
        self
    }

    /// The key exchange groups to offer, in order of preference, separated
    /// by colons, in OpenSSL's syntax (for example
    /// `"X25519MLKEM768:x25519"`): those of TLS 1.3 and the curves of
    /// ECDHE in TLS 1.2. The names are those of the IANA registry of TLS
    /// Supported Groups, which [`TlsDetails::group`] gives back, and
    /// OpenSSL's aliases (`P-256`). A hybrid post-quantum group such as
    /// `X25519MLKEM768` needs OpenSSL 3.5 or later. With only such groups a
    /// server that has none of them refuses TLS 1.3, but TLS 1.2 can still
    /// agree on a key exchange without a group (RSA, finite-field
    /// Diffie-Hellman): to require a hybrid group, set
    /// [`minimum_version`](TlsConfig::minimum_version) to TLS 1.3 too, and
    /// check [`TlsDetails::group`]. The default is OpenSSL's list.
    pub fn groups(mut self, groups: impl Into<String>) -> TlsConfig {
        self.context = None;
        self.groups = Some(groups.into());
        self
    }

    /// The signature algorithms of the handshake, in order of preference,
    /// separated by colons, by the names OpenSSL gives them (for example
    /// `"ecdsa_secp384r1_sha384"`, `"rsa_pss_rsae_sha256"`, `"mldsa87"`).
    /// They are those the server may sign with, and those this client signs
    /// with if it has a certificate: a server or a client whose
    /// certificate has a key of another kind does not connect. TLS
    /// announces them for the signatures of the certificates too, so list
    /// those of the whole chain. `mldsa87` and its like need OpenSSL 3.5 or
    /// later. A name this OpenSSL does not have is an error when
    /// connecting, which says which. The default is OpenSSL's list.
    /// [`TlsDetails`] does not say which one was used.
    pub fn signature_algorithms(mut self, algorithms: impl Into<String>) -> TlsConfig {
        self.context = None;
        self.signature_algorithms = Some(algorithms.into());
        self
    }

    /// Checks that the certificate of the server, and every one of its
    /// chain, was not revoked, against the certificate revocation lists
    /// (CRL) of a PEM file. By default nothing is checked. May be called
    /// several times, and together with [`crl_pem`](TlsConfig::crl_pem): every
    /// list counts.
    ///
    /// The file has the list of every authority of the chain, the root's
    /// included, one after another. A certificate that is in a list does not
    /// connect, and neither does one whose authority has no list in the file, or
    /// has one whose *Next Update* has passed or that the authority did not sign.
    /// A file without a list, or with something in PEM that is not one, is an
    /// error: nobody would look at what was revoked.
    ///
    /// The file is read again for each connection that is opened, so a new
    /// list is used from the next one on. A connection already open is not
    /// checked again. The library never downloads a list: the program, or
    /// a task beside it, replaces the file (writing another and renaming
    /// it, so that no half of one is read).
    ///
    /// With [`insecure_skip_verification`](TlsConfig::insecure_skip_verification)
    /// nothing is checked, and this neither.
    pub fn crl_file(mut self, path: impl Into<PathBuf>) -> TlsConfig {
        self.context = None;
        self.revocation_lists.push(Pem::File(path.into()));
        self
    }

    /// Like [`crl_file`](TlsConfig::crl_file), with the PEM data itself: one
    /// list or several, one after another. They are those of this
    /// configuration for as long as it is used: a program that gets new ones
    /// makes another client with them.
    pub fn crl_pem(mut self, pem: impl Into<Vec<u8>>) -> TlsConfig {
        self.context = None;
        self.revocation_lists.push(Pem::bytes(pem));
        self
    }

    /// How long to wait for each read and write, and for the connection to
    /// open unless [`connect_timeout`](TlsConfig::connect_timeout) says
    /// otherwise; `None` waits for ever. The default is
    /// [`DEFAULT_TIMEOUT`], 30 seconds. Zero is refused when connecting.
    pub fn timeout(mut self, timeout: Option<Duration>) -> TlsConfig {
        self.timeout = timeout;
        self
    }

    /// How long to wait for the connection to open (each address the host
    /// has is given this long), when that is not the same as for reading
    /// and writing: usually less, to find out soon that a server is not
    /// there. `None` waits for as long as the system does. Unless set, it
    /// is the [`timeout`](TlsConfig::timeout).
    pub fn connect_timeout(mut self, timeout: Option<Duration>) -> TlsConfig {
        self.connect_timeout = Some(timeout);
        self
    }

    /// The longest a whole exchange may take: writing a request and reading
    /// its whole response. When it passes, the exchange fails with a
    /// timeout (`transport::Error::Io`, kind `TimedOut`) and the client
    /// closes the connection, as after any timeout.
    ///
    /// The default is [`DEFAULT_EXCHANGE_TIMEOUT`], 120 seconds: each read
    /// and each write waits at most [`timeout`](TlsConfig::timeout), so
    /// without this bound a server that sends its answer a few bytes at a
    /// time could make one exchange last as long as it liked. `None` sets
    /// no such bound, for an operation known to take longer (each read and
    /// write is still bounded by `timeout`). Opening the connection is not
    /// part of it ([`connect_timeout`](TlsConfig::connect_timeout)).
    pub fn exchange_timeout(mut self, timeout: Option<Duration>) -> TlsConfig {
        self.exchange_timeout = timeout;
        self
    }

    /// The oldest version of TLS accepted. The default, TLS 1.2, is the
    /// oldest KMIP allows.
    pub fn minimum_version(mut self, version: TlsVersion) -> TlsConfig {
        self.context = None;
        self.minimum_version = version;
        self
    }

    /// The newest version of TLS offered. By default, the newest OpenSSL
    /// has: a server is asked for an older one only to see whether it
    /// accepts it. Newer than [`minimum_version`](TlsConfig::minimum_version)
    /// or the same; older is an error when connecting.
    pub fn maximum_version(mut self, version: TlsVersion) -> TlsConfig {
        self.context = None;
        self.maximum_version = Some(version);
        self
    }

    /// Makes a whole handshake for every connection. By default the
    /// connections of a client, or of a pool, after the first to the same
    /// server offer it a TLS session of the ones before, and the handshake is
    /// shorter: neither side sends its certificate again.
    ///
    /// A session is offered only to the same host, port and
    /// [name](TlsConfig::server_name), by the clients of the same
    /// [`ClientBuilder`](crate::client::ClientBuilder), for five minutes from
    /// the whole handshake it comes from, and not once a certificate of the
    /// server's chain has ended. With revocation lists
    /// ([`crl_file`](TlsConfig::crl_file), [`crl_pem`](TlsConfig::crl_pem)) none
    /// is, since the certificate has to be looked up in them each time. A server
    /// that does not take it makes a whole handshake, and nobody notices. No
    /// data is ever sent before the handshake ends (0-RTT).
    ///
    /// A connection opened without a client
    /// ([`TlsTransport::connect`]) always makes a whole handshake.
    pub fn disable_session_reuse(mut self) -> TlsConfig {
        self.context = None;
        self.reuse_sessions = false;
        self
    }

    /// The largest response accepted (see [`Limits`]).
    pub fn limits(mut self, limits: Limits) -> TlsConfig {
        self.limits = limits;
        self
    }

    /// How long a whole exchange may take.
    pub(crate) fn time_for_exchange(&self) -> Option<Duration> {
        self.exchange_timeout
    }

    /// The same, to open a connection before `until`.
    pub(crate) fn opened_by(mut self, until: Option<Instant>) -> TlsConfig {
        self.until = until;
        self
    }

    /// How long opening the connection may take.
    pub(super) fn time_to_connect(&self) -> Option<Duration> {
        self.connect_timeout.unwrap_or(self.timeout)
    }

    /// A wait of zero is over before it starts: no connection could be
    /// opened, and what the system says of it names no setting.
    pub(super) fn check_timeouts(&self) -> Result<(), Error> {
        for (name, timeout) in [
            ("timeout", self.timeout),
            ("connect_timeout", self.time_to_connect()),
            ("exchange_timeout", self.exchange_timeout),
        ] {
            if timeout == Some(Duration::ZERO) {
                return Err(Error::setting(
                    name,
                    format!("the {name} is zero: to wait for as long as it takes, it is None"),
                ));
            }
        }
        Ok(())
    }

    /// Whether a connection can be prepared with these settings, without
    /// opening one: the files are read and OpenSSL is given everything, as for a
    /// connection, and the result is dropped. Nothing is sent, no name is
    /// looked up and nothing is kept: a connection opened later reads the files
    /// again.
    ///
    /// The error is [`Error::Setting`], which says which setting is wrong, with no
    /// secret in it. What only the server can tell is not checked:
    /// whether its certificate is of one of these authorities or is in a
    /// revocation list, and whether it accepts this client's.
    ///
    /// If OpenSSL reads the private key from a device, with a provider of
    /// its own (a PKCS#11 module), it is asked now, as when connecting: the
    /// module is loaded, and may open a session and log in.
    ///
    /// ```
    /// use kmipkit::transport::Error;
    /// use kmipkit::transport::tls::TlsConfig;
    ///
    /// let tls = TlsConfig::new().ca_file("no-such-file.pem");
    /// match tls.check() {
    ///     Err(Error::Setting { setting, .. }) => assert_eq!(setting, "ca_file"),
    ///     other => panic!("{other:?}"),
    /// }
    /// ```
    pub fn check(&self) -> Result<(), Error> {
        self.check_timeouts()?;
        // The host only stands for one: it is not a setting of this.
        self.session_of(&self.new_connector()?, "localhost")
            .map(drop)
    }

    /// The largest response accepted.
    pub(crate) fn response_limits(&self) -> Limits {
        self.limits
    }

    /// Opens a TCP connection to `host:port` and completes the TLS
    /// handshake on it.
    pub(super) fn open(&self, host: &str, port: u16) -> Result<SslStream<Socket>, Error> {
        let mut offered = true;
        let mut opened = self.open_once(host, port, &mut offered);
        // Whatever the failure is, one of time too: some servers never answer.
        if let (true, Err(error)) = (offered, &opened) {
            lines::whole_handshake(host, port, error);
            opened = self
                .open_once(host, port, &mut false)
                .inspect(|stream| sessions::offer_no_more(stream.ssl()));
        }
        opened.inspect_err(|error| lines::not_opened(host, port, error))
    }

    /// `offer` is whether a TLS session may be offered, and then whether one
    /// was.
    fn open_once(
        &self,
        host: &str,
        port: u16,
        offer: &mut bool,
    ) -> Result<SslStream<Socket>, Error> {
        let may_offer = std::mem::take(offer);
        check_address(host, port)?;
        self.check_timeouts()?;
        let mut session = self.session(host)?;
        let tcp = connect_tcp(host, port, self.time_to_connect(), self.until)?;
        tcp.set_read_timeout(self.timeout)?;
        tcp.set_write_timeout(self.timeout)?;
        tcp.set_nodelay(true)?;
        lines::handshaking(host, port, self.peer_name(host), self.verify);
        // As a whole, not for each read: a server that sends a byte now and
        // then does not hold the connection open.
        let mut socket = Socket::new(tcp);
        let ends = deadline(self.timeout);
        socket.set_deadline(ends.into_iter().chain(self.until).min())?;
        *offer = sessions::begin(&mut session, self.server(host, port), may_offer);
        let mut stream = session
            .connect(socket)
            .map_err(|e| match handshake_timed_out(&e) {
                true => super::opening(host, port, no_handshake_in_time()),
                false => Error::Handshake(handshake_failure(&e)),
            })?;
        stream.get_mut().set_deadline(None)?;
        lines::handshaken(host, port, stream.ssl());
        Ok(stream)
    }

    /// Logs that the TLS handshake of such a session starts.
    #[cfg(feature = "tokio")]
    pub(super) fn log_handshaking(&self, host: &str, port: u16) {
        lines::handshaking(host, port, self.peer_name(host), self.verify);
    }

    /// What a TLS session of a connection to `host:port` is only for.
    pub(super) fn server(&self, host: &str, port: u16) -> sessions::Server {
        sessions::Server {
            host: host.to_owned(),
            port,
            name: self.peer_name(host).to_owned(),
        }
    }

    /// The TLS session of a connection to `host` that is not open yet, with
    /// everything this configuration says.
    pub(super) fn session(&self, host: &str) -> Result<Ssl, Error> {
        check_host(host)?;
        self.session_of(&self.connector()?, host)
    }

    fn session_of(&self, connector: &SslConnector, host: &str) -> Result<Ssl, Error> {
        let mut settings = connector.configure().map_err(|e| refused_settings(&e))?;
        settings.set_verify_hostname(self.verify);
        let name = without_nul("server_name", self.peer_name(host))?;
        settings
            .into_ssl(name)
            .map_err(|e| match &self.server_name {
                Some(_) => invalid("server_name", "the server name is not one OpenSSL accepts")(e),
                None => refused_settings(&e),
            })
    }

    /// The name the server's certificate must be for, and the server name
    /// of the handshake: [`server_name`](TlsConfig::server_name), else the
    /// host. The zone of an IPv6 host (`fe80::1%eth0`) names an interface
    /// of this computer, not the server (RFC 4007 §11), and is in no
    /// certificate: the address is checked without it, as an IP address.
    fn peer_name<'a>(&'a self, host: &'a str) -> &'a str {
        match &self.server_name {
            Some(name) => name,
            None if is_ipv6(host) => host.split_once('%').map_or(host, |(address, _)| address),
            None => host,
        }
    }

    /// How long an operation on the connection may take.
    #[cfg(feature = "tokio")]
    pub(super) fn time_allowed(&self) -> Option<Duration> {
        self.timeout
    }

    /// This configuration, whose clones share one OpenSSL context: made on
    /// the first connection, from the files as they are then, and used by
    /// every connection after it. What a client builder does, so that a
    /// connection opened again, one per request, or one of a pool does not
    /// read the system's authorities and the files again (milliseconds
    /// each time). A setting that changes the context ends the sharing.
    ///
    /// With [`crl_file`](TlsConfig::crl_file) nothing is shared: a list is
    /// replaced many times in the life of a pool.
    // shortcut: every file is read for each connection then, compare the date of the list if somebody measures that it costs.
    pub(crate) fn sharing_its_context(mut self) -> TlsConfig {
        let replaced = |list: &Pem| matches!(list, Pem::File(_));
        self.context = (!self.revocation_lists.iter().any(replaced)).then(Arc::default);
        self
    }

    /// OpenSSL's context for a connection: the shared one if this
    /// configuration has it, made now otherwise. A failure is not kept: the
    /// next connection tries again.
    fn connector(&self) -> Result<SslConnector, Error> {
        let Some(shared) = &self.context else {
            return self.new_connector();
        };
        if let Some(connector) = shared.get() {
            return Ok(connector.clone());
        }
        let connector = self.new_connector()?;
        Ok(shared.get_or_init(|| connector).clone())
    }

    fn new_connector(&self) -> Result<SslConnector, Error> {
        let mut builder =
            SslConnector::builder(SslMethod::tls_client()).map_err(|e| not_started(&e))?;
        if let Some(maximum) = self.maximum_version {
            if maximum < self.minimum_version {
                return Err(Error::setting(
                    "maximum_tls_version",
                    format!(
                        "the maximum TLS version ({maximum:?}) is older than the minimum ({:?})",
                        self.minimum_version
                    ),
                ));
            }
            builder
                .set_max_proto_version(Some(maximum.openssl()))
                .map_err(invalid(
                    "maximum_tls_version",
                    "OpenSSL refused the maximum TLS version",
                ))?;
        }
        minimum_version_and_ciphers(
            &mut builder,
            self.minimum_version,
            self.cipher_list.as_deref(),
            self.cipher_suites.as_deref(),
        )?;
        if let Some(groups) = &self.groups {
            key_exchange_groups(&mut builder, groups)?;
        }
        if let Some(algorithms) = &self.signature_algorithms {
            signature_algorithms(&mut builder, algorithms)?;
        }
        if !self.authorities.is_empty() {
            // Replace the system's authorities, which the builder starts with.
            builder.set_cert_store(trust_store(&self.authorities, &[])?);
        }
        if !self.revocation_lists.is_empty() {
            check_revocation(builder.cert_store_mut(), &self.revocation_lists)?;
        }
        if let Some(identity) = &self.identity {
            identity.apply(
                &mut builder,
                self.key_passphrase.as_deref().map(String::as_str),
            )?;
        }
        module::look_for_the_name(&mut builder, self.require_subject_alt_name);
        if !self.verify {
            builder.set_verify(SslVerifyMode::NONE);
        }
        // Not with revocation lists: a handshake with a session shows no
        // certificate to look up in them.
        if self.context.is_some() && self.reuse_sessions && self.revocation_lists.is_empty() {
            sessions::keep_in(&mut builder);
        }
        Ok(builder.build())
    }
}

impl TlsVersion {
    fn openssl(self) -> SslVersion {
        match self {
            TlsVersion::Tls12 => SslVersion::TLS1_2,
            TlsVersion::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// Sets the oldest TLS version and, if given, the cipher suites of TLS 1.2
/// (`cipher_list`) and of TLS 1.3 (`cipher_suites`) of a context: the same
/// settings, refused in the same words, for a client and for a listener.
pub(super) fn minimum_version_and_ciphers(
    builder: &mut SslContextBuilder,
    minimum: TlsVersion,
    cipher_list: Option<&str>,
    cipher_suites: Option<&str>,
) -> Result<(), Error> {
    builder
        .set_min_proto_version(Some(minimum.openssl()))
        .map_err(invalid(
            "minimum_tls_version",
            "OpenSSL refused the minimum TLS version",
        ))?;
    if let Some(list) = cipher_list {
        builder
            .set_cipher_list(without_nul("cipher_list", list)?)
            .map_err(invalid(
                "cipher_list",
                "the cipher list is not one OpenSSL accepts",
            ))?;
    }
    match cipher_suites {
        Some(suites) => tls_1_3_suites(builder, suites),
        None => Ok(()),
    }
}

/// Sets the suites of TLS 1.3 of a context. Each is tried alone first: from a
/// list, OpenSSL takes out without a word a name it does not know and a suite
/// its providers do not have.
fn tls_1_3_suites(builder: &mut SslContextBuilder, suites: &str) -> Result<(), Error> {
    let setting = "cipher_suites";
    let suites = without_nul(setting, suites)?;
    for suite in suites.split(':').map(str::trim).filter(|it| !it.is_empty()) {
        let known = builder.set_ciphersuites(suite).is_ok();
        if !(known && module::ciphers(builder).iter().any(|it| it == suite)) {
            let why = format!("the TLS 1.3 cipher suite \"{suite}\" is not one this OpenSSL has");
            return Err(Error::setting(setting, why));
        }
    }
    builder.set_ciphersuites(suites).map_err(invalid(
        setting,
        "the TLS 1.3 cipher suites are not ones OpenSSL accepts",
    ))
}

/// Sets the signature algorithms of a context. OpenSSL does not say which name
/// it refused, so each is tried alone.
fn signature_algorithms(builder: &mut SslContextBuilder, algorithms: &str) -> Result<(), Error> {
    let setting = "signature_algorithms";
    let Err(error) = builder.set_sigalgs_list(without_nul(setting, algorithms)?) else {
        return Ok(());
    };
    let refused = algorithms
        .split(':')
        .find(|name| builder.set_sigalgs_list(name).is_err())
        .unwrap_or(algorithms);
    let what = format!("the signature algorithm \"{refused}\" is not one this OpenSSL has");
    Err(invalid(setting, &what)(error))
}

/// Sets the key exchange groups, and names the one that OpenSSL does not have:
/// its own error has the whole list.
fn key_exchange_groups(builder: &mut SslContextBuilder, groups: &str) -> Result<(), Error> {
    let setting = "groups";
    let Err(error) = builder.set_groups_list(without_nul(setting, groups)?) else {
        return Ok(());
    };
    // The marks of OpenSSL 3.5 before a name: offered first, taken out.
    let refused = groups
        .split([':', '/'])
        .map(|name| name.trim().trim_start_matches(['*', '-']))
        .find(|name| builder.set_groups_list(name).is_err());
    let what = match refused {
        Some(name) => format!("the key exchange group \"{name}\" is not one this OpenSSL has"),
        // Each is right alone: more shares of keys than it sends, or how it is written.
        None => "OpenSSL does not take this list of key exchange groups".to_string(),
    };
    Err(invalid(setting, &what)(error))
}

/// Has every certificate of a chain checked against these lists.
fn check_revocation(store: &mut X509StoreBuilderRef, given: &[Pem]) -> Result<(), Error> {
    let mut setting = "crl_file";
    for pem in given {
        setting = pem.setting("crl_file", "crl_pem");
        let of = match pem {
            Pem::File(path) => format!(" of {}", path.display()),
            Pem::Bytes(_) => String::new(),
        };
        let what = format!("cannot use the revocation lists{of}");
        for list in revocation_lists(&pem.read(setting)?, setting, &what)? {
            module::add_revocation_list(store, &list).map_err(invalid(setting, &what))?;
        }
    }
    store
        .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL)
        .map_err(invalid(
            setting,
            "OpenSSL refused to check what was revoked",
        ))
}

/// Every revocation list of a PEM, which has at least one and, in PEM,
/// nothing else: what is not read would be a check that nobody makes. What is
/// written between them, as `openssl crl -text` does, is passed over.
fn revocation_lists(pem: &[u8], setting: &'static str, what: &str) -> Result<Vec<X509Crl>, Error> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    let starts = |mark: &[u8]| {
        let found = pem.windows(mark.len()).enumerate();
        Vec::from_iter(found.filter(|(_, at)| *at == mark).map(|(index, _)| index))
    };
    let mut begins = starts(BEGIN);
    if begins.is_empty() {
        let why = format!("{what}: there is no list in PEM (BEGIN X509 CRL)");
        return Err(Error::setting(setting, why));
    }
    if starts(END).len() != begins.len() {
        let why = format!("{what}: one of them has no beginning or no end");
        return Err(Error::setting(setting, why));
    }
    begins.push(pem.len());
    let lists = begins
        .windows(2)
        .map(|at| X509Crl::from_pem(&pem[at[0]..at[1]]));
    lists.collect::<Result<_, _>>().map_err(invalid(
        setting,
        &format!("{what}: something in it is not a revocation list in PEM"),
    ))
}

/// Maps an OpenSSL error to the error of a setting that says what was being
/// set, with OpenSSL's errors as its detail.
fn invalid<'a>(setting: &'static str, what: &'a str) -> impl Fn(ErrorStack) -> Error + 'a {
    move |error| Error::setting(setting, super::with_detail(what, OpenSslErrors(&error)))
}

/// The text of a setting, which OpenSSL takes as a C text: the crate `openssl`
/// stops the program if it has a zero in it.
fn without_nul<'a>(setting: &'static str, text: &'a str) -> Result<&'a str, Error> {
    if text.contains('\0') {
        let why = format!("the text of {setting} contains a NUL character");
        return Err(Error::setting(setting, why));
    }
    Ok(text)
}

/// OpenSSL itself failed, whatever the settings are.
fn not_started(error: &ErrorStack) -> Error {
    Error::Configuration(super::with_detail(
        "cannot initialise OpenSSL",
        OpenSslErrors(error),
    ))
}

/// What OpenSSL refused of the TLS settings when a connection was being
/// prepared, with its errors as the detail.
pub(super) fn refused_settings(error: &ErrorStack) -> Error {
    Error::Configuration(super::with_detail(
        "OpenSSL refused the TLS settings",
        OpenSslErrors(error),
    ))
}

/// The text of a file that cannot be read: its path, and what the system
/// said, as the detail.
fn unreadable_file(path: &std::path::Path, error: &io::Error) -> String {
    let why = match error.kind() {
        io::ErrorKind::NotFound => " (it does not exist)",
        io::ErrorKind::PermissionDenied => " (permission denied)",
        _ => "",
    };
    super::with_detail(
        format!("cannot read the file {}{why}", path.display()),
        error,
    )
}

/// OpenSSL's errors as its own `ERR_error_string` writes each
/// (`error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed`),
/// followed by what some of them carry besides (`:SSL alert number 116`),
/// and separated by `, `. Unlike the `Display` of the `openssl` crate, it
/// leaves out the file and line of OpenSSL's source each was raised at
/// (`../ssl/statem/statem_clnt.c:2124`), which tell whoever reads the
/// message nothing: the code and the reason are what say what happened.
pub(super) struct OpenSslErrors<'a>(pub(super) &'a ErrorStack);

impl fmt::Display for OpenSslErrors<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let errors = self.0.errors();
        if errors.is_empty() {
            return f.write_str("OpenSSL error");
        }
        for (index, error) in errors.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "error:{:08X}:", error.code())?;
            match error.library() {
                Some(library) => f.write_str(library)?,
                None => write!(f, "lib({})", error.library_code())?,
            }
            // OpenSSL 3 no longer names the function: empty, as OpenSSL
            // writes it then.
            write!(f, ":{}:", error.function().unwrap_or(""))?;
            match error.reason() {
                Some(reason) => f.write_str(reason)?,
                None => write!(f, "reason({})", error.reason_code())?,
            }
            if let Some(data) = error.data().filter(|data| !data.is_empty()) {
                write!(f, ":{data}")?;
            }
        }
        Ok(())
    }
}

/// What went wrong on a TLS connection (in the handshake, a read, a
/// write), with OpenSSL's errors as [`OpenSslErrors`] writes them.
pub(super) fn tls_failure(error: &openssl::ssl::Error) -> String {
    match error.ssl_error() {
        Some(stack) => OpenSslErrors(stack).to_string(),
        None => error.to_string(),
    }
}

/// Why a handshake failed: a sentence for a person
/// ([`Error::Handshake`]) and, as the detail, OpenSSL's errors and, if the
/// certificate of the other end was not accepted, why (`self-signed
/// certificate in certificate chain`).
pub(super) fn handshake_failure<S>(error: &HandshakeError<S>) -> String {
    match error {
        HandshakeError::SetupFailure(stack) => super::with_detail(
            "OpenSSL could not prepare the handshake",
            OpenSslErrors(stack),
        ),
        HandshakeError::Failure(stream) | HandshakeError::WouldBlock(stream) => {
            with_verification(stream.error(), stream.ssl().verify_result())
        }
    }
}

/// What a handshake that had not ended when its time had passed fails with.
pub(super) fn no_handshake_in_time() -> Error {
    Error::Io(io::Error::new(io::ErrorKind::TimedOut, HANDSHAKE_IN_TIME))
}

/// What is said of it.
pub(super) const HANDSHAKE_IN_TIME: &str = "the TLS handshake did not end in time";

/// Whether a handshake failed because a read or a write of it took longer
/// than the socket was told to wait. OpenSSL says then that the call "would
/// have blocked", in the words of a socket that does not wait.
pub(super) fn handshake_timed_out<S>(error: &HandshakeError<S>) -> bool {
    match error {
        HandshakeError::SetupFailure(_) => false,
        HandshakeError::WouldBlock(_) => true,
        HandshakeError::Failure(stream) => stream.error().io_error().is_some_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )
        }),
    }
}

/// The text of a failed handshake ([`handshake_failure`]): what went wrong,
/// from why the certificate of the other end was not accepted if it was
/// not, else from the last of OpenSSL's errors; then the detail.
pub(super) fn with_verification(
    error: &openssl::ssl::Error,
    verification: X509VerifyResult,
) -> String {
    let failure = tls_failure(error);
    if verification != X509VerifyResult::OK {
        let why = match verification {
            X509VerifyResult::APPLICATION_VERIFICATION => NO_ALT_NAME,
            _ => verification.error_string(),
        };
        return super::with_detail(
            format!("the certificate of the other end was not accepted ({why})"),
            format!("{failure}: {why}"),
        );
    }
    let reason = error
        .ssl_error()
        .and_then(|stack| stack.errors().last())
        .and_then(|last| last.reason());
    let summary = match reason {
        Some(reason) if reason.contains("alert") => {
            format!("the other end refused it ({reason})")
        }
        Some(reason) => reason.to_string(),
        None => "the connection failed during the handshake".to_string(),
    };
    super::with_detail(summary, failure)
}

/// Why a certificate is not accepted that has no host name where
/// [`TlsConfig::require_subject_alt_name`] looks for it.
const NO_ALT_NAME: &str = "it has no host name in its Subject Alternative Name, and \
     require_subject_alt_name does not take the Common Name";

/// An error of a TLS connection as text without where in OpenSSL's source
/// it was raised ([`OpenSslErrors`]), of the same kind; any other error as
/// it is.
pub(super) fn without_source_lines(error: io::Error) -> io::Error {
    let failure = match error.get_ref() {
        Some(inner) => match inner.downcast_ref::<openssl::ssl::Error>() {
            Some(tls) => match tls.ssl_error() {
                Some(stack) => TlsFailure::of(stack),
                None => return error,
            },
            None => match inner.downcast_ref::<ErrorStack>() {
                Some(stack) => TlsFailure::of(stack),
                None => return error,
            },
        },
        None => return error,
    };
    io::Error::new(error.kind(), failure)
}

/// What OpenSSL said of a connection that was open: its errors, as text,
/// and a sentence for a person ([`super::io_summary`]).
#[derive(Debug)]
pub(super) struct TlsFailure {
    pub(super) summary: String,
    errors: String,
}

impl TlsFailure {
    fn of(stack: &ErrorStack) -> TlsFailure {
        let summary = match stack.errors().last().and_then(|last| last.reason()) {
            // With TLS 1.3 this is how a client learns that the server did
            // not take its certificate: once it reads.
            Some(reason) if reason.contains("alert") => {
                format!("the other end ended the TLS connection ({reason})")
            }
            Some(reason) => format!("the TLS connection failed ({reason})"),
            None => "the TLS connection failed".to_string(),
        };
        TlsFailure {
            summary,
            errors: OpenSslErrors(stack).to_string(),
        }
    }
}

impl fmt::Display for TlsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.errors)
    }
}

impl std::error::Error for TlsFailure {}

/// A certificate store with the authorities of these PEMs and no others, and
/// these revocation lists, if there is any.
pub(super) fn trust_store(
    authorities: &[Pem],
    revocation_lists: &[Pem],
) -> Result<X509Store, Error> {
    let mut store = X509StoreBuilder::new().map_err(|e| not_started(&e))?;
    for authority in authorities {
        let setting = authority.setting("ca_file", "ca_pem");
        let pem = authority.read(setting)?;
        if has(&pem, b"-----BEGIN X509 CRL-----") {
            let what = match authority {
                Pem::File(path) => format!("the CA file {}", path.display()),
                Pem::Bytes(_) => "the text of the CA certificates".into(),
            };
            return Err(Error::setting(
                setting,
                format!(
                    "{what} has a revocation list, which nobody would look at there: take it out, \
                     and give it with crl_file or crl_pem"
                ),
            ));
        }
        let certificates =
            X509::stack_from_pem(&pem).map_err(invalid(setting, NOT_A_CA_CERTIFICATE))?;
        if certificates.is_empty() {
            return Err(Error::setting(
                setting,
                "the CA file has no certificate in PEM".into(),
            ));
        }
        for certificate in certificates {
            store
                .add_cert(certificate)
                .map_err(invalid(setting, NOT_A_CA_CERTIFICATE))?;
        }
    }
    if !revocation_lists.is_empty() {
        check_revocation(&mut store, revocation_lists)?;
    }
    Ok(store.build())
}

impl Identity {
    pub(super) fn pkcs12(archive: impl Into<Vec<u8>>, password: impl Into<String>) -> Identity {
        Identity::Pkcs12 {
            archive: Zeroizing::new(archive.into()),
            password: Zeroizing::new(password.into()),
        }
    }

    /// Makes this the certificate and key a TLS context presents.
    /// `passphrase` is that of a PEM key, if it is encrypted.
    pub(super) fn apply(
        &self,
        builder: &mut SslContextBuilder,
        passphrase: Option<&str>,
    ) -> Result<(), Error> {
        match self {
            Identity::Pem { certificates, key } => {
                let of_certificate = certificates.setting("certificate_file", "certificate_pem");
                let of_key = key.setting("key_file", "key_pem");
                let chain =
                    X509::stack_from_pem(&certificates.read(of_certificate)?).map_err(invalid(
                        of_certificate,
                        "the client certificate cannot be read as PEM",
                    ))?;
                let key = private_key(&key.read(of_key)?, of_key, passphrase)?;
                set_identity(builder, chain, &key, of_certificate, of_key)
            }
            Identity::Pkcs12 { archive, password } => {
                if password.contains('\0') {
                    return Err(Error::setting(
                        "pkcs12_password",
                        "the password of the PKCS#12 archive contains a NUL character".into(),
                    ));
                }
                let unread = |setting| {
                    move |error: ErrorStack| match lacks_an_algorithm(&error) {
                        true => {
                            let what = format!("the PKCS#12 archive {ALGORITHM_NOT_THERE}");
                            invalid("pkcs12", &what)(error)
                        }
                        false => invalid(
                            setting,
                            "the PKCS#12 archive cannot be read, or its password is not the \
                             right one",
                        )(error),
                    }
                };
                // What is an archive and does not open has another password.
                let parsed = Pkcs12::from_der(archive)
                    .map_err(unread("pkcs12"))?
                    .parse2(password)
                    .map_err(unread("pkcs12_password"))?;
                let key = parsed.pkey.ok_or_else(|| {
                    Error::setting("pkcs12", "the PKCS#12 archive has no private key".into())
                })?;
                let mut chain = Vec::from_iter(parsed.cert);
                chain.extend(parsed.ca.into_iter().flatten());
                set_identity(builder, chain, &key, "pkcs12", "pkcs12")
            }
        }
    }
}

/// What a CA certificate that cannot be read says.
const NOT_A_CA_CERTIFICATE: &str = "the CA certificate cannot be read as PEM";

/// The start of the error for an encrypted PEM key given without its
/// passphrase; the hint of the error looks for it.
pub(crate) const ENCRYPTED_KEY_WITHOUT_PASSPHRASE: &str =
    "the private key is encrypted and no passphrase was given for it";

/// The start of the error for an encrypted PEM key its passphrase does not
/// decrypt; the hint of the error looks for it.
pub(crate) const KEY_NOT_DECRYPTED: &str = "cannot decrypt the private key with the passphrase";

/// What the error for a key or an archive says when what protects it is an
/// algorithm that no provider of OpenSSL in use has; the hint of the error
/// looks for it.
pub(crate) const ALGORITHM_NOT_THERE: &str =
    "is protected with an algorithm that the OpenSSL in use does not have";

/// Whether OpenSSL looked for an algorithm and no provider had it: MD5 or the
/// key derivation of PKCS#12 with the FIPS provider, RC2 without the legacy one.
pub(crate) fn lacks_an_algorithm(error: &ErrorStack) -> bool {
    // `ERR_R_UNSUPPORTED` of the library `ERR_LIB_EVP`. Other libraries raise
    // the same reason for a file they do not know.
    error
        .errors()
        .iter()
        .any(|error| error.code() == 0x0308_010C)
}

/// Whether a PEM private key is encrypted: PKCS #8 (`ENCRYPTED PRIVATE
/// KEY`, RFC 5958) or OpenSSL's older form, which says so in a header
/// (`Proc-Type: 4,ENCRYPTED`, RFC 1421).
fn is_encrypted(pem: &[u8]) -> bool {
    has(pem, b"-----BEGIN ENCRYPTED PRIVATE KEY-----") || has(pem, b"Proc-Type: 4,ENCRYPTED")
}

/// Whether this text is in the PEM.
fn has(pem: &[u8], text: &[u8]) -> bool {
    pem.windows(text.len()).any(|window| window == text)
}

/// Reads a PEM private key, decrypted with `passphrase` if it is encrypted.
///
/// OpenSSL always receives a passphrase, empty when there is none: given
/// none at all, it would ask for one on the terminal, which blocks a
/// program that has one and fails in one that has not. An encrypted key
/// without a passphrase is an error before OpenSSL is asked anything.
/// `setting` is what the key was given with.
fn private_key(
    pem: &[u8],
    setting: &'static str,
    passphrase: Option<&str>,
) -> Result<PKey<Private>, Error> {
    let encrypted = is_encrypted(pem);
    if encrypted && passphrase.is_none() {
        return Err(Error::setting(
            "key_passphrase",
            ENCRYPTED_KEY_WITHOUT_PASSPHRASE.to_string(),
        ));
    }
    let passphrase = passphrase.unwrap_or_default();
    if passphrase.contains('\0') {
        return Err(Error::setting(
            "key_passphrase",
            "the passphrase of the private key contains a NUL character".into(),
        ));
    }
    // The passphrase is written straight into OpenSSL's own buffer, which
    // OpenSSL cleanses: `private_key_from_pem_passphrase` would first copy
    // it into a `CString` that is freed without being erased.
    let read = PKey::private_key_from_pem_callback(pem, |buffer| {
        let bytes = passphrase.as_bytes();
        let room = buffer.get_mut(..bytes.len()).ok_or_else(ErrorStack::get)?;
        room.copy_from_slice(bytes);
        Ok(bytes.len())
    });
    read.map_err(|error| {
        if encrypted && lacks_an_algorithm(&error) {
            let what = format!("the encrypted private key {ALGORITHM_NOT_THERE}");
            invalid(setting, &what)(error)
        } else if encrypted {
            invalid("key_passphrase", KEY_NOT_DECRYPTED)(error)
        } else {
            invalid(setting, "the private key cannot be read as PEM")(error)
        }
    })
}

/// Uses the first certificate of `chain` as the one presented and sends the
/// rest with it. `of_certificate` and `of_key` are the settings they were
/// given with.
fn set_identity(
    builder: &mut SslContextBuilder,
    chain: Vec<X509>,
    key: &PKey<Private>,
    of_certificate: &'static str,
    of_key: &'static str,
) -> Result<(), Error> {
    let refused = |setting| {
        invalid(
            setting,
            "OpenSSL refused the certificate or the private key",
        )
    };
    let mut chain = chain.into_iter();
    let certificate = chain.next().ok_or_else(|| {
        Error::setting(
            of_certificate,
            "the certificate file has no certificate in PEM".into(),
        )
    })?;
    builder
        .set_certificate(&certificate)
        .map_err(refused(of_certificate))?;
    for intermediate in chain {
        builder
            .add_extra_chain_cert(intermediate)
            .map_err(refused(of_certificate))?;
    }
    let not_its_key = |e: ErrorStack| {
        let mismatch = |error: &openssl::error::Error| {
            error
                .reason()
                .is_some_and(|reason| reason.contains("mismatch"))
        };
        if e.errors().iter().any(mismatch) {
            invalid(of_key, "the private key is not the one of the certificate")(e)
        } else {
            refused(of_key)(e)
        }
    };
    builder.set_private_key(key).map_err(not_its_key)?;
    builder.check_private_key().map_err(not_its_key)
}

impl fmt::Debug for TlsConfig {
    /// Shows the settings, never keys or passwords.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("authorities", &self.authorities.len())
            .field("identity", &self.identity.is_some())
            .field("key_passphrase", &self.key_passphrase.is_some())
            .field("server_name", &self.server_name)
            .field("verify", &self.verify)
            .field("require_subject_alt_name", &self.require_subject_alt_name)
            .field("cipher_list", &self.cipher_list)
            .field("cipher_suites", &self.cipher_suites)
            .field("groups", &self.groups)
            .field("signature_algorithms", &self.signature_algorithms)
            .field("revocation_lists", &self.revocation_lists.len())
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.time_to_connect())
            .field("exchange_timeout", &self.exchange_timeout)
            .field("minimum_version", &self.minimum_version)
            .field("maximum_version", &self.maximum_version)
            .field("reuse_sessions", &self.reuse_sessions)
            .field("limits", &self.limits)
            .finish()
    }
}

/// Tells the other end that this one is closing the connection, as TLS
/// asks before closing it (the `close_notify` alert, RFC 8446, 6.1). It
/// does not wait for the other end's: the connection is being dropped, and
/// what could go wrong no longer matters.
pub(super) fn say_goodbye(stream: &mut SslStream<Socket>) {
    let _ = stream.shutdown();
}

/// What `still_open` reads at once, and how many times: the line break that
/// may end a text, if any, and then that there is nothing more.
pub(super) const LOOK: usize = 64;
pub(super) const LOOKS: usize = 2;

/// The most it takes: OpenSSL goes on for as long as the other end sends what is
/// not data.
pub(super) const LOOK_TIME: Duration = Duration::from_secs(1);

/// Whether the connection can carry another request, as far as can be seen
/// without waiting: it was not closed, and no bytes but those that
/// `encoding` lets follow a message wait on it. OpenSSL takes for itself
/// what is not data, such as the session tickets of TLS 1.3.
pub(super) fn still_open(stream: &mut SslStream<Socket>, encoding: Encoding) -> bool {
    still_open_within(stream, encoding, LOOK_TIME)
}

fn still_open_within(stream: &mut SslStream<Socket>, encoding: Encoding, limit: Duration) -> bool {
    let limit = deadline(Some(limit));
    if stream.get_ref().set_nonblocking(true).is_err()
        || stream.get_mut().set_deadline(limit).is_err()
    {
        return false;
    }
    let mut bytes = Zeroizing::new([0; LOOK]);
    let quiet = (0..LOOKS)
        .find_map(|_| match stream.read(&mut bytes[..]) {
            Err(error) => Some(error.kind() == io::ErrorKind::WouldBlock),
            Ok(read) if read > 0 && encoding.may_follow(&bytes[..read]) => None,
            Ok(_) => Some(false),
        })
        .unwrap_or(false);
    let given_back = stream.get_mut().set_deadline(None).is_ok()
        && stream.get_ref().set_nonblocking(false).is_ok();
    given_back && quiet
}

/// OpenSSL's number for its own part that speaks TLS (`ERR_LIB_SSL`), and
/// its reason for a connection that ended without the alert that says so
/// (`SSL_R_UNEXPECTED_EOF_WHILE_READING`).
const OPENSSL_TLS_LIBRARY: i32 = 20;
const OPENSSL_UNEXPECTED_EOF: i32 = 294;

/// Whether `error` is the other end closing the connection without saying
/// so in TLS first. Many do. OpenSSL reports it as the end of the stream or
/// as an error of its own depending on its version (4 always as an error),
/// and the library treats both alike.
///
/// A write can also find the connection closed, and the `openssl` crate
/// then gives a system call error without its cause, which prints as
/// "unexpected EOF": that is the same thing. A server that wants a client
/// certificate and was given none often ends that way, right after the
/// handshake.
pub(super) fn closed_without_notice(error: &std::io::Error) -> bool {
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<openssl::ssl::Error>())
    else {
        return false;
    };
    if tls.code() == openssl::ssl::ErrorCode::SYSCALL && tls.io_error().is_none() {
        return true;
    }
    tls.ssl_error().is_some_and(|stack| {
        stack.errors().iter().any(|error| {
            error.library_code() == OPENSSL_TLS_LIBRARY
                && error.reason_code() == OPENSSL_UNEXPECTED_EOF
        })
    })
}

/// An open TLS connection to a KMIP server.
pub struct TlsTransport {
    stream: SslStream<Socket>,
    /// What was read of the stream beyond the last message.
    ahead: Ahead,
    encoding: Encoding,
    names: Naming,
    /// [`Responder::set_naming`]: instead of `names`, for what the server
    /// asks.
    serving: Option<Naming>,
    limits: Limits,
    /// [`TlsConfig::exchange_timeout`].
    exchange_timeout: Option<Duration>,
    /// [`Transport::limit_next_exchange`].
    next_limit: Option<Option<Duration>>,
}

impl TlsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    pub fn connect(host: &str, port: u16, config: &TlsConfig) -> Result<TlsTransport, Error> {
        Ok(TlsTransport {
            stream: config.open(host, port)?,
            ahead: Ahead::default(),
            encoding: Encoding::Ttlv,
            names: Naming::default(),
            serving: None,
            limits: config.limits,
            exchange_timeout: config.exchange_timeout,
            next_limit: None,
        })
    }

    /// Writes and reads messages in `encoding` instead of TTLV, for servers
    /// that offer the JSON or XML profile on this port.
    pub fn with_encoding(mut self, encoding: Encoding) -> TlsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> TlsTransport {
        self.names = names;
        self
    }

    /// The TLS version in use, such as `"TLSv1.3"`.
    pub fn tls_version(&self) -> &'static str {
        self.stream.ssl().version_str()
    }

    /// The cipher suite in use, by its OpenSSL name.
    pub fn cipher_suite(&self) -> Option<&'static str> {
        self.stream
            .ssl()
            .current_cipher()
            .map(|cipher| cipher.name())
    }

    /// What TLS agreed on for this connection: version, cipher suite and
    /// key exchange group.
    pub fn details(&self) -> TlsDetails {
        TlsDetails::of(self.stream.ssl())
    }
}

/// What TLS agreed on for a connection: the version, the cipher suite and
/// the key exchange group. [`Client::tls_details`](crate::Client::tls_details)
/// gives it for the connection a client has open; a program checks with it
/// that a server accepted what was asked of it, such as a post-quantum
/// group.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsDetails {
    /// The version, as OpenSSL names it: `"TLSv1.3"`, `"TLSv1.2"`.
    pub version: String,
    /// The cipher suite, by its OpenSSL name (`"TLS_AES_256_GCM_SHA384"`,
    /// `"ECDHE-RSA-AES256-GCM-SHA384"`).
    pub cipher_suite: Option<String>,
    /// The key exchange group, by its name in the IANA registry of TLS
    /// Supported Groups, the name [`TlsConfig::groups`] takes:
    /// `"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`. A group the library
    /// has no name for is its number, `"0x11ee"`. `None` when the key
    /// exchange used no group (TLS 1.2 with RSA key transport or finite-field
    /// Diffie-Hellman).
    pub group: Option<String>,
}

impl TlsDetails {
    /// Those of a connection a program opened itself, for the
    /// [`Transport::tls_details`] of its own transport: the version alone.
    /// The other two are `None` until set.
    pub fn new(version: impl Into<String>) -> TlsDetails {
        TlsDetails {
            version: version.into(),
            cipher_suite: None,
            group: None,
        }
    }

    pub(crate) fn of(ssl: &SslRef) -> TlsDetails {
        // The crate openssl has no call for the negotiated group, and it
        // needs no unsafe code: OpenSSL (3.0 and later) writes it in
        // the session, as field [19] (kex_group), which is read from there.
        // The serialised session holds its secrets: wiped when dropped.
        let group = ssl
            .session()
            .and_then(|session| session.to_der().ok().map(Zeroizing::new))
            .and_then(|der| session_group(&der))
            .map(group_name);
        TlsDetails {
            version: ssl.version_str().to_owned(),
            cipher_suite: ssl.current_cipher().map(|cipher| cipher.name().to_owned()),
            group,
        }
    }
}

/// The key exchange group OpenSSL wrote in a session it serialised
/// (`i2d_SSL_SESSION`): a SEQUENCE whose element `[19] EXPLICIT INTEGER` is
/// the group's number. `None` if it is not there or the DER is not as
/// expected.
fn session_group(der: &[u8]) -> Option<u16> {
    /// The tag and the contents of the DER element at the start of `der`,
    /// and what follows it.
    fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = der.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let (bytes, rest) = rest.split_at(count);
            let length = bytes.iter().fold(0usize, |n, &b| n << 8 | usize::from(b));
            (length, rest)
        };
        (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
    }
    const SEQUENCE: u8 = 0x30;
    const INTEGER: u8 = 0x02;
    // Context-specific, constructed, number 19.
    const KEX_GROUP: u8 = 0xa0 | 19;
    let (SEQUENCE, mut fields, _) = element(der)? else {
        return None;
    };
    while !fields.is_empty() {
        let (tag, contents, rest) = element(fields)?;
        if tag == KEX_GROUP {
            let (INTEGER, number, _) = element(contents)? else {
                return None;
            };
            // A group number has two bytes, after the zero that keeps the
            // integer positive.
            let number = number.strip_prefix(&[0]).unwrap_or(number);
            return match *number {
                [low] => Some(u16::from(low)),
                [high, low] => Some(u16::from_be_bytes([high, low])),
                _ => None,
            }
            .filter(|&group| group != 0);
        }
        fields = rest;
    }
    None
}

/// The name of a key exchange group in the IANA registry of TLS Supported
/// Groups, or its number in hexadecimal if it is not one of those named
/// here.
fn group_name(group: u16) -> String {
    let name = match group {
        23 => "secp256r1",
        24 => "secp384r1",
        25 => "secp521r1",
        26 => "brainpoolP256r1",
        27 => "brainpoolP384r1",
        28 => "brainpoolP512r1",
        29 => "x25519",
        30 => "x448",
        31 => "brainpoolP256r1tls13",
        32 => "brainpoolP384r1tls13",
        33 => "brainpoolP512r1tls13",
        256 => "ffdhe2048",
        257 => "ffdhe3072",
        258 => "ffdhe4096",
        259 => "ffdhe6144",
        260 => "ffdhe8192",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        _ => return format!("{group:#06x}"),
    };
    name.to_owned()
}

/// A TCP connection whose reads and writes go on when a signal interrupts
/// them, so that neither OpenSSL nor the rest of the transport ever sees
/// the interruption.
///
/// A socket with a timeout does not restart by itself a call that a signal
/// interrupted, whatever the handler asked for, and the program that uses
/// the library may receive signals at any moment: the runtime of Go sends
/// them to its own threads, and so may a JVM or a profiler. Without this, a
/// connection waiting for the other side failed with "Interrupted system
/// call".
///
/// The timeout of the socket still holds: an interrupted call is repeated
/// only while that time has not passed since the first attempt.
///
/// It also keeps the deadline of an exchange
/// ([`TlsConfig::exchange_timeout`]) or of a message of a listener's
/// connection, if one is under way: each read and
/// write then waits at most what is left of it, and none starts after it.
#[derive(Debug)]
pub(super) struct Socket {
    /// Shared only with what ends a listener's connection from another
    /// thread, which does not keep it open.
    tcp: Arc<TcpStream>,
    /// The timeouts of the connection, given back after each exchange.
    read: Option<Duration>,
    write: Option<Duration>,
    deadline: Option<Deadline>,
    /// How long after the next byte that arrives the deadline is.
    from_next_byte: Option<Duration>,
    /// [`has_moved`](Socket::has_moved).
    moved: bool,
}

/// When the exchange under way must end, and the timeouts of each read and
/// write to give the socket back after it.
#[derive(Debug)]
struct Deadline {
    at: Instant,
    read: Option<Duration>,
    write: Option<Duration>,
}

/// The moment an exchange that starts now must end by, if it is bounded.
pub(super) fn deadline(limit: Option<Duration>) -> Option<Instant> {
    limit.and_then(|limit| Instant::now().checked_add(limit))
}

impl Socket {
    /// `tcp`, whose timeouts are already those of the connection: they are
    /// kept, to give back to the socket after each exchange.
    pub(super) fn new(tcp: TcpStream) -> Socket {
        let read = tcp.read_timeout().unwrap_or(None);
        let write = tcp.write_timeout().unwrap_or(None);
        Socket {
            tcp: Arc::new(tcp),
            read,
            write,
            deadline: None,
            from_next_byte: None,
            moved: false,
        }
    }

    /// Whether a byte came or went since this was last asked.
    pub(super) fn has_moved(&mut self) -> bool {
        std::mem::take(&mut self.moved)
    }

    /// The connection, for whoever may shut it down from another thread.
    pub(super) fn shared(&self) -> Weak<TcpStream> {
        Arc::downgrade(&self.tcp)
    }

    /// Bounds every read and write from now on by `at` as well as by the
    /// socket's timeouts, or, with `None`, by those alone again.
    ///
    /// The timeouts are changed on the socket with `setsockopt`, which a
    /// socket whose other end is gone may refuse (macOS answers `EINVAL`).
    /// That is not the failure to report: it is ignored, and the read or
    /// write that follows says what is wrong with the connection. The
    /// deadline itself is checked before every read and write whatever the
    /// socket said, so an exchange still ends at most one step after it.
    pub(super) fn set_deadline(&mut self, at: Option<Instant>) -> io::Result<()> {
        if self.deadline.take().is_some() {
            let _ = self.tcp.set_read_timeout(self.read);
            let _ = self.tcp.set_write_timeout(self.write);
        }
        self.from_next_byte = None;
        self.deadline = at.map(|at| Deadline {
            at,
            read: self.read,
            write: self.write,
        });
        Ok(())
    }

    /// Bounds every read and write by `limit` from the next byte that
    /// arrives, and until it does by the socket's timeouts alone. It counts
    /// from the bytes of the connection, not from those TLS gives: a TLS
    /// record is given only once it is whole, so that one sent a byte at a
    /// time would never start the time of its message.
    pub(super) fn set_deadline_from_next_byte(
        &mut self,
        limit: Option<Duration>,
    ) -> io::Result<()> {
        self.set_deadline(None)?;
        self.from_next_byte = limit;
        Ok(())
    }

    /// Whether the deadline, if there is one, has passed: a wait it bounds
    /// may end a moment before it.
    pub(super) fn is_late(&self) -> bool {
        self.deadline.as_ref().is_some_and(|deadline| {
            deadline.at.saturating_duration_since(Instant::now()) < Duration::from_millis(20)
        })
    }

    /// Before a read (`reading`) or a write: gives the socket what is left
    /// of the deadline as its timeout, if that is less than its own; fails
    /// if nothing is left. A socket that refuses the timeout is used as it
    /// is ([`set_deadline`](Socket::set_deadline) says why).
    fn within_deadline(&self, reading: bool) -> io::Result<()> {
        let Some(deadline) = &self.deadline else {
            return Ok(());
        };
        let left = deadline.at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let step = if reading {
            deadline.read
        } else {
            deadline.write
        };
        let limit = Some(step.map_or(left, |step| step.min(left)));
        let _ = if reading {
            self.tcp.set_read_timeout(limit)
        } else {
            self.tcp.set_write_timeout(limit)
        };
        Ok(())
    }

    /// Whether a wait must look now and then for the end another thread put
    /// to the connection ([`shared`](Socket::shared)): on Windows, shutting
    /// a socket down does not wake the read or the write that waits in it,
    /// and only those that come after fail.
    fn waits_in_steps(&self) -> bool {
        cfg!(windows) && Arc::weak_count(&self.tcp) > 0
    }

    /// Waits until a read would not. It peeks, because a read that Windows
    /// gives up may lose what it had read.
    fn wait_to_read(&self) -> io::Result<()> {
        let limit = self.tcp.read_timeout()?;
        let started = Instant::now();
        let ended = loop {
            let left = limit.map(|limit| limit.saturating_sub(started.elapsed()));
            if left.is_some_and(|left| left.is_zero()) {
                break Err(io::ErrorKind::TimedOut.into());
            }
            let step = left.map_or(READ_STEP, |left| left.min(READ_STEP));
            let _ = self.tcp.set_read_timeout(Some(step));
            match self.uninterrupted(TcpStream::read_timeout, |tcp| tcp.peek(&mut [0])) {
                Err(error) if gave_up(&error) => {}
                ended => break ended.map(drop),
            }
        };
        let _ = self.tcp.set_read_timeout(limit);
        ended
    }

    /// Writes what fits, waiting for room without being in a write.
    fn write_in_steps(&self, bytes: &[u8]) -> io::Result<usize> {
        let limit = self.tcp.write_timeout()?;
        let started = Instant::now();
        self.tcp.set_nonblocking(true)?;
        let written = loop {
            match (&*self.tcp).write(bytes) {
                Err(error) if gave_up(&error) => {}
                written => break written,
            }
            if limit.is_some_and(|limit| started.elapsed() >= limit) {
                break Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(WRITE_STEP);
        };
        self.tcp.set_nonblocking(false)?;
        written
    }

    fn uninterrupted<T>(
        &self,
        timeout: impl Fn(&TcpStream) -> io::Result<Option<Duration>>,
        mut call: impl FnMut(&TcpStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let started = Instant::now();
        loop {
            match call(&self.tcp) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    if let Ok(Some(limit)) = timeout(&self.tcp)
                        && started.elapsed() >= limit
                    {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                result => return result.map_err(as_timeout),
            }
        }
    }
}

/// How long a wait of [`Socket::wait_to_read`] is, to which Windows adds
/// about half a second.
const READ_STEP: Duration = Duration::from_millis(100);

/// How often [`Socket::write_in_steps`] looks for room.
const WRITE_STEP: Duration = Duration::from_millis(10);

/// `error`, as a timeout if it is what Windows gives a read whose bytes arrive
/// just as its time ends: `WSA_IO_PENDING`, "Overlapped I/O operation is in
/// progress". A read that takes the bytes loses them; one that peeks does not.
fn as_timeout(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(997) if cfg!(windows) => io::ErrorKind::TimedOut.into(),
        _ => error,
    }
}

/// Whether a step ended with nothing done.
fn gave_up(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

impl Deref for Socket {
    type Target = TcpStream;

    fn deref(&self) -> &TcpStream {
        &self.tcp
    }
}

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.within_deadline(true)?;
        if self.waits_in_steps() {
            self.wait_to_read()?;
        }
        let read = self.uninterrupted(TcpStream::read_timeout, |mut tcp| tcp.read(buffer))?;
        self.moved |= read > 0;
        if read > 0
            && let Some(limit) = self.from_next_byte
        {
            self.set_deadline(deadline(Some(limit)))?;
        }
        Ok(read)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.within_deadline(false)?;
        let written = match self.waits_in_steps() {
            true => self.write_in_steps(bytes),
            false => self.uninterrupted(TcpStream::write_timeout, |mut tcp| tcp.write(bytes)),
        }?;
        self.moved |= written > 0;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.within_deadline(false)?;
        self.uninterrupted(TcpStream::write_timeout, |mut tcp| tcp.flush())
    }
}

/// What the error of a host [`check_host`] refuses says, after the host.
pub(crate) const NOT_A_HOST: &str = "is not a host name";

/// [`check_host`], and that the port is one: nothing can listen on 0, which
/// asks the system to choose one.
pub(super) fn check_address(host: &str, port: u16) -> Result<(), Error> {
    check_host(host)?;
    if port == 0 {
        return Err(Error::Configuration(
            "the port is 0: a port is a number from 1 to 65535".into(),
        ));
    }
    Ok(())
}

/// Checks that `host` is what a connection can be opened to, and what the
/// name of the server's certificate and the `Host` of an HTTP request are
/// made from: a name, an IPv4 address or an IPv6 address (with its zone
/// after `%`, if it needs one). An IPv6 address is written without
/// brackets, and no host has a port: that is a setting of its own.
pub(super) fn check_host(host: &str) -> Result<(), Error> {
    let refuse = |why: &str| {
        Err(Error::Configuration(format!(
            "{host:?} {NOT_A_HOST}: {why}"
        )))
    };
    if host.is_empty() {
        return refuse("it is empty");
    }
    // Nothing may break the line of a request, or the name looked up.
    if let Some(bad) = host.chars().find(|c| c.is_control() || c.is_whitespace()) {
        return refuse(&format!("it has {bad:?}"));
    }
    if host.contains(':') {
        if is_ipv6(host) {
            return Ok(());
        }
        return refuse(
            "a host has a ':' only if it is an IPv6 address, written without brackets; \
             the port is a setting of its own",
        );
    }
    // What would end the host in a URL, or start a user name.
    if let Some(bad) = host.chars().find(|c| "/?#@[]\\%".contains(*c)) {
        return refuse(&format!("it has {bad:?}, which no host name has"));
    }
    Ok(())
}

/// Whether `host` is an IPv6 address, with or without a zone (`fe80::1%eth0`).
pub(super) fn is_ipv6(host: &str) -> bool {
    let (address, zone) = match host.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (host, None),
    };
    let zone_valid = zone.is_none_or(|zone| {
        !zone.is_empty()
            && zone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    });
    address.parse::<std::net::Ipv6Addr>().is_ok() && zone_valid
}

/// What finding the addresses of a host failed with, as an error of kind
/// `NotFound` that names the host: the system's own kind for it is not one
/// a program can test, and differs between systems.
pub(super) fn unresolved(host: &str, error: io::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot find the address of {host}: {error}"),
    )
}

/// Connects to the first address of `host` that accepts. A failure names
/// where it was connecting to ([`super::Opening`]).
/// `timeout` is for each address of the host, and `until` for them all.
fn connect_tcp(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
    until: Option<Instant>,
) -> Result<TcpStream, Error> {
    connect_tcp_once(host, port, timeout, until).map_err(|error| super::opening(host, port, error))
}

fn connect_tcp_once(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
    until: Option<Instant>,
) -> Result<TcpStream, Error> {
    let mut last_error = None;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| unresolved(host, error))?;
    for address in addresses {
        let left = until.map(|until| until.saturating_duration_since(Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return Err(Error::Io(std::io::ErrorKind::TimedOut.into()));
        }
        let timeout = timeout.into_iter().chain(left).min();
        let attempt = match timeout {
            Some(timeout) => TcpStream::connect_timeout(&address, timeout),
            None => TcpStream::connect(address),
        };
        match attempt {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(Error::Io(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host} has no address"),
        )
    })))
}

impl Drop for TlsTransport {
    fn drop(&mut self) {
        say_goodbye(&mut self.stream);
    }
}

impl TlsTransport {
    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    fn exchange_as(&mut self, request: &[u8], naming: Option<&Naming>) -> Result<Received, Error> {
        // Taken first: it is for this exchange, whatever happens to it.
        let limit = self.next_limit.take().unwrap_or(self.exchange_timeout);
        let names = naming.unwrap_or(&self.names);
        let request = self.encoding.write(request, names)?;
        // What came before the request is not its answer.
        self.ahead.forget();
        self.stream.get_mut().set_deadline(deadline(limit))?;
        self.stream.write_all(&request)?;
        self.stream.flush()?;
        lines::wrote(request.len(), self.encoding);
        let response = self
            .encoding
            .read_from(&mut self.ahead.over(&mut self.stream), &self.limits)?;
        self.stream.get_mut().set_deadline(None)?;
        lines::read(response.len(), self.encoding);
        self.encoding
            .read_keeping_text(response, &self.limits, names)
    }
}

impl Transport for TlsTransport {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        Some(self.details())
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let received = self.exchange_keeping_text(request)?;
        drop(received.text.map(|(_, text)| Zeroizing::new(text)));
        Ok(received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        self.exchange_as(request, None)
    }

    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        self.exchange_as(request, Some(naming))
    }

    fn responder(&mut self) -> Option<&mut dyn Responder> {
        Some(self)
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) -> bool {
        self.next_limit = Some(limit);
        true
    }

    fn can_be_reused(&mut self) -> bool {
        self.encoding.may_follow(self.ahead.bytes()) && still_open(&mut self.stream, self.encoding)
    }
}

impl Responder for TlsTransport {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let request = self
            .encoding
            .read_from_or_end(&mut self.ahead.over(&mut self.stream), &self.limits)?;
        let names = self.serving.as_ref().unwrap_or(&self.names);
        request
            .map(|request| self.encoding.read(request, &self.limits, names))
            .transpose()
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        let names = self.serving.as_ref().unwrap_or(&self.names);
        let response = self.encoding.write(response, names)?;
        self.stream.write_all(&response)?;
        Ok(self.stream.flush()?)
    }

    fn set_naming(&mut self, naming: Option<Naming>) {
        self.serving = naming;
    }

    fn limits(&self) -> Limits {
        self.limits
    }
}

impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTransport")
            .field("peer", &self.stream.get_ref().peer_addr().ok())
            .field("encoding", &self.encoding)
            .field("tls_version", &self.tls_version())
            .field("cipher_suite", &self.cipher_suite())
            .finish()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Bytes that arrive as a wait of Windows ends are not a failure of the
    /// connection: the wait goes on, and finds them.
    #[test]
    fn what_windows_says_of_bytes_that_arrive_late_is_a_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = Socket::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let ended = socket.uninterrupted(TcpStream::read_timeout, |_| {
            Err::<(), _>(io::Error::from_raw_os_error(997))
        });
        assert_eq!(gave_up(&ended.unwrap_err()), cfg!(windows));
    }

    /// A word that is the option of no language tells a program nothing.
    #[test]
    fn every_setting_of_an_error_is_an_option_of_the_eight_languages() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |path: &str| {
            let text = std::fs::read_to_string(root.join(path)).unwrap();
            text.replace("\r\n", "\n")
        };
        let page = read("docs/tls-recipes.md");
        let (_, page) = page.split_once("## Which setting is wrong\n").unwrap();
        let page = page.split("\n## ").next().unwrap();
        let (_, page) = page.split_once("\n| `setting` |").unwrap();
        // | `word` | its method in Rust | ... |
        let rows: Vec<(&str, &str)> = page
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split_once("` | `"))
            .map(|(word, rest)| (word, rest.split('`').next().unwrap()))
            .collect();
        assert_eq!(Vec::from_iter(rows.iter().map(|row| row.0)), SETTINGS);

        let rust = read("crates/kmipkit/src/transport/tls.rs");
        let header = read("crates/kmipkit-ffi/src/client.rs");
        // That of C++ has only the names that differ from C.
        let cpp = read("bindings/cpp/include/kmipkit/options.hpp");
        let (cpp, _) = cpp.split_once("struct ListenerOptions").unwrap();
        // The tables of the names of C in each binding, which their own tests
        // compare with what they have.
        let bindings = [
            "bindings/java/src/main/resources/io/github/kmipkit/c-names.txt",
            "bindings/csharp/src/KmipKit/Generated/c-names.txt",
            "bindings/python/src/kmipkit/_names.py",
            "bindings/go/hints_gen.go",
            "bindings/node/src/names.ts",
        ]
        .map(|path| (path, read(path)));
        for (word, method) in rows {
            assert!(
                rust.contains(&format!("pub fn {method}(")),
                "Rust: {method}"
            );
            let field = [word.to_string(), format!("{word}_ms")]
                .into_iter()
                .find(|field| header.contains(&format!("    pub {field}: ")))
                .unwrap_or_else(|| panic!("C: {word}"));
            assert!(cpp.contains(&format!("> {word}{{")), "C++: {word}");
            for (path, names) in &bindings {
                // Java takes the password with the archive, as Rust does.
                let field = match field.as_str() {
                    "pkcs12_password" if path.contains("/java/") => "pkcs12",
                    field => field,
                };
                let ends = ["\"", "'", "\t"].map(|end| format!("kmip_options.{field}{end}"));
                assert!(
                    ends.iter().any(|name| names.contains(name)),
                    "{path}: {field}"
                );
            }
        }
    }

    /// One end of a connection without certificates: a key that both have.
    pub(in crate::transport) fn with_a_key(method: SslMethod) -> Ssl {
        const KEY: [u8; 16] = [7; 16];
        let mut context = SslContextBuilder::new(method).unwrap();
        context
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        context.set_cipher_list("PSK-AES128-GCM-SHA256").unwrap();
        context.set_psk_server_callback(|_, _, key| {
            key[..KEY.len()].copy_from_slice(&KEY);
            Ok(KEY.len())
        });
        context.set_psk_client_callback(|_, _, name, key| {
            name[..2].copy_from_slice(b"a\0");
            key[..KEY.len()].copy_from_slice(&KEY);
            Ok(KEY.len())
        });
        Ssl::new(&context.build()).unwrap()
    }

    /// The records that are not data are read by OpenSSL, as many as there are:
    /// what ends the look is the time of the reads.
    #[test]
    fn a_look_at_a_connection_has_a_time() {
        let connected = || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let accepted = listener.accept().unwrap().0;
            let server = with_a_key(SslMethod::tls_server());
            let serving = std::thread::spawn(move || server.accept(accepted).unwrap());
            let client = with_a_key(SslMethod::tls_client());
            let client = client.connect(Socket::new(tcp)).unwrap();
            (client, serving.join().unwrap())
        };

        let (mut client, server) = connected();
        assert!(still_open(&mut client, Encoding::Ttlv));
        // The time of a look is not left on the connection.
        assert!(client.get_ref().deadline.is_none());
        assert!(still_open(&mut client, Encoding::Ttlv));
        drop(server);
        // The end of the other side can take a moment to arrive, as on macOS.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while still_open(&mut client, Encoding::Ttlv) {
            assert!(std::time::Instant::now() < until, "still open");
            std::thread::sleep(Duration::from_millis(5));
        }

        // One that runs out of time ends the connection for OpenSSL 4, and whoever
        // looks does not use it any more.
        let (mut client, _server) = connected();
        assert!(!still_open_within(
            &mut client,
            Encoding::Ttlv,
            Duration::ZERO
        ));
        assert!(client.get_ref().deadline.is_none());
    }

    /// The group is read from field [19] of the session, wherever it is,
    /// and nothing else is taken for it.
    #[test]
    fn the_group_is_read_from_the_session() {
        // SEQUENCE { INTEGER 1, [5] { INTEGER 18 }, [19] { INTEGER 0x11ec } }
        let hybrid = [
            0x30, 0x0f, 0x02, 0x01, 0x01, 0xa5, 0x03, 0x02, 0x01, 0x12, 0xb3, 0x05, 0x02, 0x03,
            0x00, 0x11, 0xec,
        ];
        assert_eq!(session_group(&hybrid), Some(0x11ec));
        assert_eq!(group_name(0x11ec), "X25519MLKEM768");
        let classic = [0x30, 0x08, 0x02, 0x01, 0x01, 0xb3, 0x03, 0x02, 0x01, 0x1d];
        assert_eq!(
            session_group(&classic).map(group_name).as_deref(),
            Some("x25519")
        );
        assert_eq!(group_name(0x11ee), "0x11ee");
        // Without the field, with a group of 0 (none), cut short, or not a
        // SEQUENCE: no group.
        assert_eq!(session_group(&[0x30, 0x03, 0x02, 0x01, 0x01]), None);
        assert_eq!(
            session_group(&[0x30, 0x05, 0xb3, 0x03, 0x02, 0x01, 0x00]),
            None
        );
        assert_eq!(session_group(&classic[..9]), None);
        assert_eq!(session_group(&[0x31, 0x00]), None);
        // A length in the long form.
        let long = [0x30, 0x81, 0x05, 0xb3, 0x03, 0x02, 0x01, 0x17];
        assert_eq!(
            session_group(&long).map(group_name).as_deref(),
            Some("secp256r1")
        );
    }

    #[test]
    fn the_zone_of_an_ipv6_host_is_not_the_name_of_the_server() {
        let tls = TlsConfig::new();
        assert_eq!(tls.peer_name("fe80::1%eth0"), "fe80::1");
        assert_eq!(tls.peer_name("fe80::1"), "fe80::1");
        assert_eq!(tls.peer_name("kms.example.com"), "kms.example.com");
        assert_eq!(tls.peer_name("192.0.2.1"), "192.0.2.1");
        let named = TlsConfig::new().server_name("kms.example.com");
        assert_eq!(named.peer_name("fe80::1%eth0"), "kms.example.com");
    }

    /// An IP address is never sent as the server name of the handshake
    /// (RFC 6066 §3), with a zone or without.
    #[cfg(feature = "tokio")]
    #[test]
    fn an_ipv6_host_with_a_zone_sends_no_server_name() {
        use openssl::ssl::NameType;
        let tls = TlsConfig::new();
        for host in ["fe80::1%eth0", "fe80::1"] {
            let session = tls.session(host).unwrap();
            assert_eq!(session.servername(NameType::HOST_NAME), None, "{host}");
        }
        let session = tls.session("kms.example.com").unwrap();
        assert_eq!(
            session.servername(NameType::HOST_NAME),
            Some("kms.example.com")
        );
    }
}

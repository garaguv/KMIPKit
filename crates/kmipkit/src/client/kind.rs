//! The kinds of error, as numbers that do not change.
//!
//! [`Error`] says everything about a failure, and a Rust program reads it
//! with `match`. A program in another language, behind the C interface,
//! cannot: it gets a number. This is that number, defined here once so that
//! every language has the same.

use std::fmt;
use std::io;

use super::Error;
use crate::transport;

/// What kind of failure an [`Error`] is: the first thing a program asks
/// about one, to decide what to do.
///
/// Each kind has a number ([`ErrorKind::code`]) that is part of the
/// interface of the library: it is never reused for another kind nor
/// changed, and a new kind gets a new number. Zero is never an error.
///
/// ```
/// use kmipkit::{Error, ErrorKind};
///
/// let error = Error::NotPerformed;
/// assert_eq!(error.kind(), ErrorKind::NotPerformed);
/// assert_eq!(error.kind().code(), 9);
/// assert_eq!(ErrorKind::from_code(9), Some(ErrorKind::NotPerformed));
///
/// // Such a request never left. Of a whole call, ask `Error::nothing_was_sent`.
/// assert!(ErrorKind::Tls.nothing_was_sent());
/// assert!(!ErrorKind::Timeout.nothing_was_sent());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum ErrorKind {
    /// A setting cannot be used: a certificate or key that cannot be read,
    /// a cipher list that is refused. Nothing was sent.
    Configuration = 1,
    /// The connection could not be opened, or was lost while in use. The
    /// server may or may not have received the request
    /// ([`ClientBuilder::retry`](super::ClientBuilder::retry)).
    Connection = 2,
    /// The server did not answer in the time allowed
    /// ([`ClientBuilder::timeout`](super::ClientBuilder::timeout)). It may
    /// have received the request. For a listener: no server connected
    /// within its accept timeout, which is not a failure; accept again.
    Timeout = 3,
    /// The TLS handshake failed: a certificate was not accepted by one of
    /// the two ends, or they share no version or cipher suite. Nothing was
    /// sent.
    Tls = 4,
    /// The request is not one KMIP allows in the version the connection
    /// speaks, is too large, cannot be written in the connection's encoding
    /// (XML cannot hold some control characters), or uses something the
    /// declared product does not have. Nothing was sent.
    InvalidRequest = 5,
    /// What the server answered is not a valid KMIP response to the
    /// request: not valid TTLV, JSON or XML that arrived whole but is not
    /// KMIP, or attributes not as KMIP defines them. The server may have
    /// done what was asked.
    InvalidResponse = 6,
    /// The server understood the request and refused or failed to do it:
    /// [`Error::Server`] has its *Result Status*, *Result Reason* and
    /// *Result Message*.
    Server = 7,
    /// The server accepted the request and is doing it asynchronously
    /// ([`Error::Pending`]). Not a failure: ask for the result later.
    Pending = 8,
    /// The server did not perform this request of a batch because an
    /// earlier one failed ([`Error::NotPerformed`]).
    NotPerformed = 9,
    /// Every connection of the pool was in use for as long as the pool was
    /// told to wait. Nothing was sent.
    PoolTimeout = 10,
    /// The server speaks none of the KMIP versions the client does.
    NoCommonVersion = 11,
    /// The server did not answer the HTTPS request with a KMIP message: an
    /// HTTP status other than 200 (a wrong path, a proxy that wants
    /// credentials), or something that is not HTTP.
    Http = 12,
    /// The listener was closed (`Listener::close`) before or while
    /// `accept` waited for a server: not a failure, the end of accepting.
    /// Nothing was sent.
    ListenerClosed = 13,
    /// The request hook the program gave the client
    /// ([`ClientBuilder::request_hook`](super::ClientBuilder::request_hook))
    /// refused the request, or gave back one that changes what the program
    /// wrote ([`Error::Refused`]). Nothing was sent.
    Refused = 14,
    /// Sealed data of envelope encryption does not open: it was changed, or
    /// the context or the key is not the one it was sealed with, or it is
    /// not sealed data of a format this library reads. From 1.1.0 on.
    Integrity = 15,
    /// What a plan says is not so any more ([`Error::PlanChanged`]). Nothing was
    /// touched: make another plan. From 2.0.0 on.
    PlanChanged = 16,
}

impl ErrorKind {
    /// Every kind, in the order of its number.
    pub const ALL: &[ErrorKind] = &[
        ErrorKind::Configuration,
        ErrorKind::Connection,
        ErrorKind::Timeout,
        ErrorKind::Tls,
        ErrorKind::InvalidRequest,
        ErrorKind::InvalidResponse,
        ErrorKind::Server,
        ErrorKind::Pending,
        ErrorKind::NotPerformed,
        ErrorKind::PoolTimeout,
        ErrorKind::NoCommonVersion,
        ErrorKind::Http,
        ErrorKind::ListenerClosed,
        ErrorKind::Refused,
        ErrorKind::Integrity,
        ErrorKind::PlanChanged,
    ];

    /// The number of this kind: the same in every version of the library
    /// and in every language. Never zero.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The kind with this number, if there is one.
    pub fn from_code(code: u32) -> Option<ErrorKind> {
        ErrorKind::ALL
            .iter()
            .copied()
            .find(|kind| kind.code() == code)
    }

    /// The name of this kind, as other languages spell it in their
    /// constants: `INVALID_REQUEST`.
    pub const fn name(self) -> &'static str {
        match self {
            ErrorKind::Configuration => "CONFIGURATION",
            ErrorKind::Connection => "CONNECTION",
            ErrorKind::Timeout => "TIMEOUT",
            ErrorKind::Tls => "TLS",
            ErrorKind::InvalidRequest => "INVALID_REQUEST",
            ErrorKind::InvalidResponse => "INVALID_RESPONSE",
            ErrorKind::Server => "SERVER",
            ErrorKind::Pending => "PENDING",
            ErrorKind::NotPerformed => "NOT_PERFORMED",
            ErrorKind::PoolTimeout => "POOL_TIMEOUT",
            ErrorKind::NoCommonVersion => "NO_COMMON_VERSION",
            ErrorKind::Http => "HTTP",
            ErrorKind::ListenerClosed => "LISTENER_CLOSED",
            ErrorKind::Refused => "REFUSED",
            ErrorKind::Integrity => "INTEGRITY",
            ErrorKind::PlanChanged => "PLAN_CHANGED",
        }
    }

    /// Where an error of this kind comes from ([`Origin`]): the server's
    /// KMIP answer ([`Origin::Server`]: [`Server`](ErrorKind::Server),
    /// [`Pending`](ErrorKind::Pending), [`NotPerformed`](ErrorKind::NotPerformed)),
    /// or the library, when there is no KMIP answer to act on
    /// ([`Origin::Library`]: every other kind, network, TLS and timeouts
    /// included).
    ///
    /// ```
    /// use kmipkit::{ErrorKind, Origin};
    ///
    /// assert_eq!(ErrorKind::Server.origin(), Origin::Server);
    /// assert_eq!(ErrorKind::Timeout.origin(), Origin::Library);
    /// ```
    pub const fn origin(self) -> Origin {
        match self {
            ErrorKind::Server | ErrorKind::Pending | ErrorKind::NotPerformed => Origin::Server,
            ErrorKind::Configuration
            | ErrorKind::Connection
            | ErrorKind::Timeout
            | ErrorKind::Tls
            | ErrorKind::InvalidRequest
            | ErrorKind::InvalidResponse
            | ErrorKind::PoolTimeout
            | ErrorKind::NoCommonVersion
            | ErrorKind::Http
            | ErrorKind::ListenerClosed
            | ErrorKind::Refused
            | ErrorKind::Integrity
            | ErrorKind::PlanChanged => Origin::Library,
        }
    }

    /// Whether a request that failed with an error of this kind never left. It
    /// knows the kind and not the call, which may have sent other requests
    /// before that one ([`Client::retire`](super::Client::retire)): to
    /// decide whether to make a call again, ask the error
    /// ([`Error::nothing_was_sent`]).
    pub const fn nothing_was_sent(self) -> bool {
        matches!(
            self,
            ErrorKind::Configuration
                | ErrorKind::Tls
                | ErrorKind::InvalidRequest
                | ErrorKind::PoolTimeout
                | ErrorKind::ListenerClosed
                | ErrorKind::Refused
        )
    }
}

/// Where an error comes from: the first of the two questions a program asks
/// about a failed call ([`Error::origin`]).
///
/// - [`Library`](Origin::Library): there is no KMIP answer to act on. The
///   library refused the request, could not reach the server (network, TLS,
///   timeouts), or received something that is not a valid KMIP answer.
/// - [`Server`](Origin::Server): the server answered in KMIP, and its
///   answer is not a success: it refused or failed the request
///   ([`ErrorKind::Server`]), is doing it asynchronously
///   ([`ErrorKind::Pending`]), or skipped it in a batch
///   ([`ErrorKind::NotPerformed`]).
///
/// A call that works is not an error: it returns its value. The numbers
/// ([`Origin::code`]) are those of the C ABI, `KMIP_ORIGIN_LIBRARY` and
/// `KMIP_ORIGIN_SERVER`, and never change.
///
/// ```no_run
/// # fn example(client: &mut kmipkit::Client) {
/// use kmipkit::Origin;
///
/// match client.get("an-identifier").send() {
///     Ok(got) => println!("{:?}", got.object_type),
///     Err(error) => match error.origin() {
///         // The server answered in KMIP and refused: its reason and message.
///         Origin::Server => eprintln!("{error}"),
///         // No KMIP answer: the library, its settings or the network.
///         _ => {
///             eprintln!("{error}");
///             if let Some(detail) = error.detail() {
///                 eprintln!("detail: {detail}");
///             }
///         }
///     },
/// }
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum Origin {
    /// No KMIP answer: KMIPKit's own code, its settings, or the network.
    Library = 1,
    /// A KMIP answer of the server that is not a success.
    Server = 2,
}

impl Origin {
    /// The number of this origin, the same in every language: 1 for the
    /// library, 2 for the server. Never zero.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The name of this origin, as other languages spell it: `LIBRARY`,
    /// `SERVER`.
    pub const fn name(self) -> &'static str {
        match self {
            Origin::Library => "LIBRARY",
            Origin::Server => "SERVER",
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Error {
    /// What kind of failure this is ([`ErrorKind`]): what a program that
    /// cannot look inside the error, or does not need to, decides by.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::Transport(error) => match error {
                transport::Error::Configuration(_) | transport::Error::Setting { .. } => {
                    ErrorKind::Configuration
                }
                transport::Error::Io(error) => match error.kind() {
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ErrorKind::Timeout,
                    _ => ErrorKind::Connection,
                },
                transport::Error::Handshake(_) => ErrorKind::Tls,
                // The request cannot be written in the connection's
                // encoding: nothing was sent.
                transport::Error::Encoding(_) => ErrorKind::InvalidRequest,
                transport::Error::Framing(_) | transport::Error::DecodeText { .. } => {
                    ErrorKind::InvalidResponse
                }
                transport::Error::Http(_) => ErrorKind::Http,
                transport::Error::ListenerClosed => ErrorKind::ListenerClosed,
            },
            Error::InvalidRequest(_) | Error::Encode(_) | Error::NotInProduct { .. } => {
                ErrorKind::InvalidRequest
            }
            Error::InvalidResponse(_)
            | Error::UnreadableAttributes { .. }
            | Error::Decode { .. }
            | Error::DecodeText { .. }
            | Error::UnexpectedResponse(_)
            | Error::IdentifierMismatch { .. } => ErrorKind::InvalidResponse,
            Error::Server { .. } => ErrorKind::Server,
            Error::Pending(_) => ErrorKind::Pending,
            Error::NotPerformed => ErrorKind::NotPerformed,
            Error::PoolTimeout { .. } => ErrorKind::PoolTimeout,
            Error::NoCommonVersion { .. } => ErrorKind::NoCommonVersion,
            Error::Refused(_) => ErrorKind::Refused,
            Error::Stopped(kind, _) => *kind,
            Error::Integrity(_) => ErrorKind::Integrity,
            Error::PlanChanged(_) => ErrorKind::PlanChanged,
            Error::PoolClosed
            | Error::Closed
            | Error::File(_)
            | Error::Envelope(_)
            | Error::Key(_)
            | Error::Transfer(_) => ErrorKind::Configuration,
            Error::Interrupted(of) => of.error.kind(),
            Error::LaterRequest(error) => error.kind(),
        }
    }

    /// Where the error comes from ([`Origin`]): the origin of its
    /// [`kind`](Error::kind).
    pub fn origin(&self) -> Origin {
        self.kind().origin()
    }

    /// Whether the error is a KMIP answer of the server that is not a
    /// success ([`Origin::Server`]).
    pub fn is_server(&self) -> bool {
        self.origin() == Origin::Server
    }

    /// Whether the error comes from the library, with no KMIP answer to act
    /// on ([`Origin::Library`]): its own refusal, its settings, the network.
    pub fn is_library(&self) -> bool {
        self.origin() == Origin::Library
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers are part of the interface. This test is the list that
    /// must not change: a kind is added at the end, with the next number.
    #[test]
    fn the_numbers_of_the_kinds_never_change() {
        let numbers: Vec<(u32, &str)> = ErrorKind::ALL
            .iter()
            .map(|kind| (kind.code(), kind.name()))
            .collect();
        assert_eq!(
            numbers,
            [
                (1, "CONFIGURATION"),
                (2, "CONNECTION"),
                (3, "TIMEOUT"),
                (4, "TLS"),
                (5, "INVALID_REQUEST"),
                (6, "INVALID_RESPONSE"),
                (7, "SERVER"),
                (8, "PENDING"),
                (9, "NOT_PERFORMED"),
                (10, "POOL_TIMEOUT"),
                (11, "NO_COMMON_VERSION"),
                (12, "HTTP"),
                (13, "LISTENER_CLOSED"),
                (14, "REFUSED"),
                (15, "INTEGRITY"),
                (16, "PLAN_CHANGED"),
            ]
        );
        for &kind in ErrorKind::ALL {
            assert_eq!(ErrorKind::from_code(kind.code()), Some(kind));
        }
        assert_eq!(ErrorKind::from_code(0), None);
        assert_eq!(ErrorKind::from_code(17), None);
    }

    /// The origin of every kind: what ADR 0032 decides. The C ABI and every
    /// binding have the same table.
    #[test]
    fn every_kind_has_its_origin() {
        let server = [
            ErrorKind::Server,
            ErrorKind::Pending,
            ErrorKind::NotPerformed,
        ];
        for &kind in ErrorKind::ALL {
            let expected = if server.contains(&kind) {
                Origin::Server
            } else {
                Origin::Library
            };
            assert_eq!(kind.origin(), expected, "{kind}");
        }
        assert_eq!(Origin::Library.code(), 1);
        assert_eq!(Origin::Server.code(), 2);
        assert_eq!(Origin::Server.to_string(), "SERVER");
        assert!(Error::NotPerformed.is_server());
        assert!(!Error::NotPerformed.is_library());
        let refused = Error::Transport(transport::Error::Io(
            io::ErrorKind::ConnectionRefused.into(),
        ));
        assert!(refused.is_library());
    }

    #[test]
    fn every_error_has_its_kind() {
        let timed_out = Error::Transport(transport::Error::Io(io::ErrorKind::TimedOut.into()));
        assert_eq!(timed_out.kind(), ErrorKind::Timeout);
        let refused = Error::Transport(transport::Error::Io(
            io::ErrorKind::ConnectionRefused.into(),
        ));
        assert_eq!(refused.kind(), ErrorKind::Connection);
        assert!(refused.is_connection_failure());
        let handshake = Error::Transport(transport::Error::Handshake("no".into()));
        assert_eq!(handshake.kind(), ErrorKind::Tls);
        assert!(handshake.kind().nothing_was_sent());
        assert_eq!(Error::NotPerformed.kind().to_string(), "NOT_PERFORMED");
        assert!(!ErrorKind::InvalidResponse.nothing_was_sent());

        // A request XML cannot hold never left; a response that is not
        // KMIP in its encoding is one that cannot be read, however it is
        // reached.
        let unwritten = Error::Transport(transport::Error::Encoding("U+0001".into()));
        assert_eq!(unwritten.kind(), ErrorKind::InvalidRequest);
        assert!(unwritten.nothing_was_sent());
        let unread = || crate::codec::Error {
            path: "ResponseMessage".into(),
            message: "unknown value".into(),
        };
        let encoding = transport::Encoding::Json;
        let lifted = Error::from(transport::Error::DecodeText {
            encoding,
            error: unread(),
            answer: None,
        });
        assert!(matches!(lifted, Error::DecodeText { .. }), "{lifted:?}");
        assert_eq!(lifted.kind(), ErrorKind::InvalidResponse);
        let wrapped = Error::Transport(transport::Error::DecodeText {
            encoding,
            error: unread(),
            answer: None,
        });
        assert_eq!(wrapped.kind(), ErrorKind::InvalidResponse);
    }
}

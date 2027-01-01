//! The client: what applications use to talk to a KMIP server.
//!
//! ```no_run
//! use kmipkit::Client;
//! use kmipkit::protocol::operations::KeyPurpose;
//! use kmipkit::spec::CryptographicUsageMask;
//! use kmipkit::transport::tls::TlsConfig;
//!
//! let tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client-cert.pem", "client-key.pem");
//! let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
//!
//! let created = client
//!     .create_aes_key(256, KeyPurpose::Encrypt).unwrap()
//!     .name("backups")
//!     .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
//!     .send()?;
//! let key = client.get(&created.unique_identifier).send()?;
//! assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
//! client.destroy(&created.unique_identifier).send()?;
//! # Ok::<(), kmipkit::Error>(())
//! ```
//!
//! Every operation is a method of [`Client`] that returns a [`Call`]: the
//! request, which further methods refine and [`Call::send`] sends, returning
//! the operation's response type from
//! [`protocol::operations`]. The methods only
//! fill request values; [`Client::send`] is the one place where a request
//! becomes a message, travels, and its response is checked.
//!
//! Two things are said about the message rather than the request:
//! [`Call::asynchronous`] lets the server answer later, and
//! [`Client::batch`] sends several requests in one message ([`Batch`]).
//!
//! Where KMIP servers differ, the client follows the standard unless told
//! otherwise: by the server's profile ([`ClientBuilder::profile`],
//! [`profiles`](crate::profiles)), by the connection, or by one call
//! ([`Settings`]); the most specific wins.
//!
//! A client made by the builder looks after its connection: it opens a new
//! one when the old one is lost, and sends again the requests that only
//! read ([`ClientBuilder::retry`]). A [`Pool`] shares connections between
//! threads. When something fails, [`Error::hint`] says what to check,
//! [`ClientBuilder::trace`] shows every message without its secrets, and
//! [`Call::preview`] and [`Call::validate`] work before anything is sent.
//! An answer that cannot be read at all is shown by nothing of these: only
//! [`Error::unread_answer`], when the connection or the call was told to
//! keep it ([`ClientBuilder::keep_unread_answer`]).
//!
//! The KMIP version is agreed with the server when connecting (*Discover
//! Versions*), unless [`ClientBuilder::version`] fixes it. Requests are
//! written, and responses read, for that version; the calls are the same for
//! every version.

#[cfg(feature = "tokio")]
pub(crate) mod aio;
mod batch;
mod calls;
mod core;
mod flow;
mod header;
mod hook;
mod identifiers;
mod interrupted;
mod kind;
mod pool;
// For the keys of a policy too: `kmipkit-agility`.
#[doc(hidden)]
pub mod rotation;
mod settings;
mod trace;

pub use batch::{Batch, BatchResults, Receipt};
// For the C library, whose batches are filled before there is a `Batch`.
#[doc(hidden)]
pub use batch::Requests;
#[doc(hidden)]
pub use calls::Machine;
pub use calls::{
    AesKeyFromKem, Call, CallFor, EncryptedData, Found, InParts, Parts, PoolWaitFor,
    PostQuantumReadiness, Protection, PurgePlan, Purged, Retire, RotateKey, RotatedKey, SharedKey,
    Unverified, WaitFor,
};
#[doc(hidden)]
pub use calls::{Purging, Rotating};
// For the C library, whose batches are filled before there is a `Batch`.
pub(crate) use core::connection_lost;
#[doc(hidden)]
pub use core::operation_numbered;
pub(crate) use flow::{Temporaries, now};
pub use header::{HeaderFields, TimeStamp};
pub use hook::Verdict;
pub use interrupted::{Done, Interrupted, Left};
pub(crate) use settings::Opens;
// One rule of what may have been done, for the crates of this library.
#[doc(hidden)]
pub use interrupted::may_have_been_done;
pub use kind::{ErrorKind, Origin};
pub use pool::{Pool, PooledClient};
#[doc(hidden)]
pub use pool::{ToldTurn, Turn};
pub use rotation::{KeyProblem, KeyProblemKind};
pub use settings::{
    CallOptions, EnumerationNames, ExtensionNames, IdentifierCheck, JsonDateTimes, JsonNumbers,
    MaskNames, Negotiation, Settings, StructureTypes, TagNames, TextReading, UnreadableAttributes,
    XmlNamespace,
};
pub use trace::Event;

pub use crate::protocol::attributes::WithAttributes;
pub use crate::transport::UnreadAnswer;

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use self::core::Core;
use crate::logging::{self, Calls};
use hook::Hook;
use trace::Tracer;

use crate::codec::{self, Naming};
use crate::profiles::Profile;
use crate::protocol::attributes::Attribute;
use crate::protocol::credential::Credential;
use crate::protocol::message::{RequestMessage, ResponseBatchItem, ResponseMessage};
use crate::protocol::operations::{Operation, Payload, ProtocolVersion, RawMessages, Response};
use crate::protocol::{self, Enumerated};
use crate::s2c;
use crate::spec::{self, EndpointRole, ResultReason, ResultStatus, Tag};
use crate::transport::https::{DEFAULT_PATH, HttpsTransport, Target};
use crate::transport::listener;
use crate::transport::tls::{self, DEFAULT_PORT, TlsConfig, TlsTransport};
use crate::transport::{self, Encoding, Transport};
use crate::ttlv::{self, Limits, TagId, Ttlv, Value};
use crate::vendors::{Product, ProductVersion};
use crate::{Secret, Version};

/// Why a call to the server failed.
///
/// An error answers three questions, each with a method:
///
/// - what happened: its `Display` text;
/// - what may fix it: [`Error::hint`], when the library can tell;
/// - what a program should do: [`Error::kind`], one of sixteen
///   [`ErrorKind`]s whose numbers never change.
///
/// An answer of the server that arrived whole and could not be read is not
/// in any of them: [`Error::unread_answer`] gives its start, if the call
/// was told to keep it ([`ClientBuilder::keep_unread_answer`]). It can hold
/// secrets, so `Debug` does not show it either.
///
/// ```no_run
/// # use kmipkit::Client;
/// use kmipkit::{Error, ErrorKind};
/// use kmipkit::spec::ResultReason;
///
/// # fn example(client: &mut Client) {
/// match client.get("an-identifier").send() {
///     Ok(got) => println!("{:?}", got.object_type),
///     // The server understood the request and refused it.
///     Err(Error::Server { reason: Some(reason), .. }) if reason == ResultReason::ItemNotFound => {
///         println!("no such object");
///     }
///     // The server may be down: the request can be tried later.
///     Err(error) if matches!(error.kind(), ErrorKind::Connection | ErrorKind::Timeout) => {
///         eprintln!("{error}");
///     }
///     Err(error) => {
///         eprintln!("{error}");
///         if let Some(hint) = error.hint() {
///             eprintln!("hint: {hint}");
///         }
///     }
/// }
/// # }
/// ```
///
/// The enum is `#[non_exhaustive]`: a `match` on it needs a `_` arm, and a
/// new variant is not a breaking change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The message could not be exchanged: no connection, a TLS failure, a
    /// timeout.
    Transport(transport::Error),
    /// The request cannot be written for the connection's KMIP version: it
    /// uses something that version does not have, or lacks something it
    /// requires. Nothing was sent.
    InvalidRequest(protocol::Error),
    /// The server's response is not valid KMIP in the connection's version.
    /// The server may have done what was asked.
    InvalidResponse(protocol::Error),
    /// The server's response has attributes that are not as KMIP defines
    /// them, and would be read without them: see
    /// [`ClientBuilder::unreadable_attributes`].
    UnreadableAttributes {
        /// The tags of those attributes.
        attributes: Vec<TagId>,
        /// What is wrong with the first of them.
        error: protocol::Error,
    },
    /// The request is too large or too deeply nested to encode.
    Encode(ttlv::EncodeError),
    /// The server's response is not valid TTLV. The server may have done
    /// what was asked.
    Decode {
        /// What is wrong, and where in the message.
        error: ttlv::DecodeError,
        /// The start of the response as it arrived, if the call was told to
        /// keep it ([`ClientBuilder::keep_unread_answer`]): `None` unless
        /// told. It can hold secrets; [`Error::unread_answer`] says more.
        answer: Option<UnreadAnswer>,
    },
    /// The server's response arrived whole but is not a KMIP message in the
    /// JSON or XML encoding of the connection: a value or a name KMIP's
    /// Profiles do not define, a document that is not JSON or XML. The
    /// server may have done what was asked.
    DecodeText {
        /// The encoding of the connection.
        encoding: Encoding,
        /// What is wrong, and where in the message.
        error: codec::Error,
        /// The start of the response as it arrived, if the call was told to
        /// keep it ([`ClientBuilder::keep_unread_answer`]): `None` unless
        /// told. It can hold secrets; [`Error::unread_answer`] says more.
        answer: Option<UnreadAnswer>,
    },
    /// The server understood the request and refused or failed to do it.
    Server {
        /// *Result Status*: *Operation Failed*, *Operation Pending* or
        /// *Operation Undone*.
        status: Enumerated<ResultStatus>,
        /// *Result Reason*: why.
        reason: Option<Enumerated<ResultReason>>,
        /// *Result Message*: the server's explanation, for people.
        message: Option<String>,
        /// How the refused request was written, when a client of this
        /// library sent it: what tells [`Error::hint`] whether a setting of
        /// JSON and XML, or the server's profile, may be what is missing.
        /// `None` for an error made otherwise.
        sent: Option<Box<Sent>>,
    },
    /// The response is valid KMIP but is not an answer to the request.
    UnexpectedResponse(String),
    /// The response is about another object than the one its request
    /// named: its *Unique Identifier* is not the request's
    /// ([`IdentifierCheck`]). The server may have done what was asked, to
    /// either object. Its kind is [`ErrorKind::InvalidResponse`].
    IdentifierMismatch {
        /// The identifier the request named, or, for a request of a batch
        /// that named its object by the *ID Placeholder*, the identifiers
        /// the earlier requests of the batch were answered with, separated
        /// by `, `. Whole, as `answered` is: the message quotes the first
        /// 128 characters of each.
        requested: String,
        /// The identifier the response carries.
        answered: String,
    },
    /// The server accepted the request and is performing it asynchronously:
    /// ask for the result later with [`Client::poll`] and this *Asynchronous
    /// Correlation Value*.
    Pending(Vec<u8>),
    /// The server did not perform this request of a [`Batch`], because an
    /// earlier one failed and the batch was to stop there.
    NotPerformed,
    /// Every connection of the pool was in use for as long as the pool was
    /// told to wait ([`ClientBuilder::pool_wait`]). Nothing was sent.
    PoolTimeout {
        /// How long it waited.
        waited: Duration,
    },
    /// The pool, or the one that lent this client, was closed
    /// ([`Pool::close_now`]). Nothing was sent. From 1.5.0 on.
    PoolClosed,
    /// The data in parts ended before: they failed, they were finished, or a request
    /// of theirs did not end ([`Parts`]). Nothing was sent. From 2.0.0 on.
    Closed,
    /// A file could not be read ([`Parts::file`]): which, and why. From 2.0.0 on.
    File(String),
    /// The server supports none of the KMIP versions the client speaks:
    /// those of this library, or those it was limited to
    /// ([`ClientBuilder::versions`]).
    NoCommonVersion {
        /// The versions the server offered.
        server: Vec<ProtocolVersion>,
    },
    /// The request uses something of a vendor that the version of its
    /// product the client was told it talks to does not have (see
    /// [`ClientBuilder::vendor`]). Nothing was sent.
    NotInProduct {
        /// The name of the vendor's tag or value.
        what: &'static str,
        /// The product.
        product: &'static str,
        /// Its version.
        version: ProductVersion,
    },
    /// The request hook ([`ClientBuilder::request_hook`]) refused the
    /// request, with this reason, or gave back one that changes what the
    /// program wrote. Nothing was sent.
    Refused(String),
    /// Sealed data of an envelope ([`crate::envelope`]) does not open, with
    /// what is wrong. Its kind is [`ErrorKind::Integrity`]. From 1.1.0 on.
    Integrity(String),
    /// An envelope ([`crate::envelope`]) cannot do what was asked: a setting
    /// out of its bounds, a key it does not accept, a file or a stream it
    /// cannot read or write. Its kind is [`ErrorKind::Configuration`]. From
    /// 1.1.0 on.
    Envelope(Failed),
    /// A key of the KMS is not one that signs tokens ([`crate::jws`]) or for
    /// other libraries ([`crate::signing`]), and why: it is not a public key,
    /// it is too short, it does not sign in the way asked for, or what it
    /// signed cannot be checked here, all of it after the KMS was asked; or
    /// what a call was given does not go with the key, and nothing was sent
    /// ([`Error::nothing_was_sent`] tells them apart). Its kind is
    /// [`ErrorKind::Configuration`]. From 1.3.0 on.
    Key(Failed),
    /// A call of several requests ([`crate::byok::wrap`], [`Client::wait_for`],
    /// [`Client::purge`])
    /// stopped after one of them did something, or may have: what was done, what
    /// is left in the server and whether to call again are inside. Its kind, and
    /// all that this error answers, are those of
    /// [`error`](Interrupted::error). From 2.0.0 on.
    Interrupted(Box<Interrupted>),
    /// The object of a [`PurgePlan`], the server or the connection is not as the
    /// plan says: what is different. [`Client::purge`] touched nothing. From 2.0.0 on.
    PlanChanged(String),
    /// Why a call of several requests stopped, when no request failed: the program said
    /// so, or an object is no longer as it was; and its kind. Inside an
    /// [`Error::Interrupted`], which says what may have been done; alone, of a call that
    /// changed nothing. From 2.0.0 on.
    #[doc(hidden)]
    Stopped(ErrorKind, String),
    /// Moving the objects of a server to another ([`crate::transfer`]) cannot
    /// begin: a name, a journal or a wrapping key that cannot be used, or a
    /// target that makes no objects. Its kind is
    /// [`ErrorKind::Configuration`]. From 1.3.0 on.
    Transfer(Failed),
    /// A request that never left, of a call that had sent others before it:
    /// [`Client::retire`], [`Envelope::rewrap`](crate::envelope::Envelope::rewrap)
    /// or [`transfer`](crate::transfer::transfer). The server may have done
    /// those, so [`Error::nothing_was_sent`] is false. All else that this error
    /// answers is of the one inside, which [`Error::cause`] gives. From 1.6.0 on.
    LaterRequest(Box<Error>),
}

/// What a key, an envelope or a transfer cannot do, and whether anything had been
/// sent ([`Error::Key`], [`Error::Envelope`], [`Error::Transfer`]). A text is made one
/// with `into()`, and does not say that nothing was sent. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Failed {
    /// What cannot be done, and why.
    pub message: String,
    /// Said by [`Error::having_sent`] alone, from what the client counted.
    nothing_sent: bool,
}

impl From<String> for Failed {
    fn from(message: String) -> Failed {
        Failed {
            message,
            nothing_sent: false,
        }
    }
}

impl From<&str> for Failed {
    fn from(message: &str) -> Failed {
        message.to_string().into()
    }
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Runs `call`, which asks no server, and gives its error what that says of it
/// ([`Error::nothing_was_sent`]).
pub(crate) fn unsent<T>(call: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    call().map_err(|error| error.having_sent(false))
}

/// A clear sentence for whoever writes the program, that says at its start
/// where the error comes from ([`Error::origin`]): `KMIPKit: ` for the
/// library, `KMIP server: ` for a KMIP answer of the server. The technical
/// detail is apart ([`Error::detail`]), and so is the hint
/// ([`Error::hint`]). It is one line: a character of the server's that would
/// break it is written escaped (`\n`).
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        codec::OneLine(Message(self)).fmt(f)
    }
}

/// The most characters of an identifier a message quotes: three UUIDs fit.
const SHOWN_IDENTIFIER: usize = 128;

/// An identifier as a message quotes it: whole, or its beginning
/// ([`SHOWN_IDENTIFIER`]) and how long it is. The server writes it, of any
/// length; the fields of the error have it whole.
pub(crate) struct Quoted<'a>(pub(crate) &'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.char_indices().nth(SHOWN_IDENTIFIER) {
            None => write!(f, "`{}`", self.0),
            Some((end, _)) => {
                let length = self.0.chars().count();
                write!(f, "`{}...`, of {length} characters", &self.0[..end])
            }
        }
    }
}

/// What the `Display` of an error says, with the server's words as they
/// came.
struct Message<'a>(&'a Error);

impl fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = self.0;
        if let Error::Interrupted(of) = error {
            return write!(f, "{} ({})", Message(&of.error), of.message);
        }
        if let Error::LaterRequest(error) = error {
            return write!(f, "{} (the call had sent others before)", Message(error));
        }
        match error.origin() {
            Origin::Server => f.write_str("KMIP server: ")?,
            _ => f.write_str("KMIPKit: ")?,
        }
        match error {
            Error::Transport(error) => f.write_str(&error.summary()),
            Error::InvalidRequest(protocol::Error::NotInVersion { what, version }) => write!(
                f,
                "the request cannot be sent: {what} does not exist in KMIP {version}"
            ),
            Error::InvalidRequest(error) => {
                write!(f, "the request is not valid KMIP: {error}")
            }
            Error::InvalidResponse(error) => {
                write!(f, "the server's answer is not valid KMIP: {error}")
            }
            Error::UnreadableAttributes { attributes, .. } => {
                f.write_str(
                    "the server's answer has attributes that are not as KMIP defines them (",
                )?;
                for (index, tag) in attributes.iter().enumerate() {
                    let separator = if index == 0 { "" } else { ", " };
                    write!(f, "{separator}{tag}")?;
                }
                f.write_str(")")
            }
            Error::Encode(error) => write!(f, "the request cannot be encoded: {error}"),
            Error::Decode { .. } => f.write_str("the server's answer is not valid TTLV"),
            Error::DecodeText {
                encoding, error, ..
            } => write!(
                f,
                "the server's answer is not KMIP in {}: {}",
                encoding.name(),
                error.message
            ),
            Error::Server {
                status,
                reason,
                message,
                sent,
            } => {
                match sent.as_ref().and_then(|sent| sent.operation) {
                    Some(operation) => write!(f, "{operation} ")?,
                    None => f.write_str("request ")?,
                }
                match status {
                    Enumerated::Known(ResultStatus::OperationFailed) => f.write_str("refused")?,
                    Enumerated::Known(ResultStatus::OperationUndone) => f.write_str("undone")?,
                    Enumerated::Known(ResultStatus::OperationPending) => {
                        f.write_str("left pending")?;
                    }
                    other => write!(f, "answered with {other}")?,
                }
                if let Some(reason) = reason {
                    write!(f, " ({reason})")?;
                }
                if let Some(version) = sent.as_ref().and_then(|sent| sent.answered_in) {
                    write!(f, " in KMIP {version}")?;
                }
                match message {
                    Some(message) => {
                        write!(f, ": \"{}\"", codec::on_one_line(message))
                    }
                    None if reason.is_none() => write!(f, " ({status})"),
                    None => Ok(()),
                }
            }
            Error::UnexpectedResponse(what) => {
                write!(f, "the server's answer does not match the request: {what}")
            }
            Error::IdentifierMismatch {
                requested,
                answered,
            } => write!(
                f,
                "the server's answer is about the object {}, not the one the request named ({})",
                Quoted(answered),
                Quoted(requested)
            ),
            Error::Pending(_) => f.write_str(
                "the request was accepted and is being performed asynchronously: poll for its \
                 result",
            ),
            Error::NotPerformed => {
                f.write_str("request not performed: an earlier request of the batch failed")
            }
            Error::NotInProduct {
                what,
                product,
                version,
            } => write!(
                f,
                "the request cannot be sent: {what} does not exist in {product} {version}"
            ),
            Error::Refused(reason) => {
                write!(f, "the request was refused before it was sent: {reason}")
            }
            Error::Integrity(what) | Error::Stopped(_, what) => f.write_str(what),
            Error::Envelope(why) | Error::Key(why) | Error::Transfer(why) => why.fmt(f),
            Error::PoolTimeout { waited } => {
                write!(
                    f,
                    "no connection of the pool was free after {}",
                    logging::Time(*waited)
                )
            }
            Error::PoolClosed => f.write_str("the pool was closed"),
            Error::Closed => f.write_str("the data in parts ended before"),
            Error::File(what) => write!(f, "the file cannot be read: {what}"),
            Error::NoCommonVersion { server } if server.is_empty() => {
                f.write_str("the server offers no KMIP version this client speaks")
            }
            Error::NoCommonVersion { server } => {
                f.write_str("the server speaks no KMIP version this client does; it offers")?;
                for (index, version) in server.iter().enumerate() {
                    let separator = if index == 0 { " " } else { ", " };
                    write!(f, "{separator}{version}")?;
                }
                Ok(())
            }
            Error::PlanChanged(what) => {
                write!(f, "nothing was touched: it is not as in the plan: {what}")
            }
            // Written above, with the origin of what failed.
            Error::Interrupted(_) | Error::LaterRequest(_) => Ok(()),
        }
    }
}

impl Error {
    /// What may fix the error, when the library can tell: a setting to
    /// check, an option to turn on, a question to ask the server. `None`
    /// when it has nothing useful to add to the error itself.
    ///
    /// A hint is advice for whoever is writing the program, not part of
    /// the error: `Display` does not include it.
    ///
    /// ```
    /// use kmipkit::Error;
    /// use kmipkit::spec::{ResultReason, ResultStatus};
    ///
    /// let refused = Error::Server {
    ///     status: ResultStatus::OperationFailed.into(),
    ///     reason: Some(ResultReason::OperationNotSupported.into()),
    ///     message: None,
    ///     sent: None,
    /// };
    /// assert!(refused.hint().unwrap().contains("QueryOperations"));
    /// ```
    pub fn hint(&self) -> Option<String> {
        self.advice()
            .map(|advice| codec::OneLine(advice).to_string())
    }

    fn advice(&self) -> Option<String> {
        let hint = match self {
            Error::Interrupted(of) => {
                return of.hint.clone().or_else(|| of.error.advice());
            }
            Error::LaterRequest(error) => return error.advice(),
            Error::Transport(error) => return transport_hint(error),
            Error::UnreadableAttributes { .. } => {
                return Some(format!(
                    "the server does not follow KMIP here. To read the rest of the response, \
                     build the client with `.unreadable_attributes(UnreadableAttributes::Keep)`: \
                     those attributes are then in the response's `unread_attributes`, as they \
                     arrived. {}",
                    profile_sentence()
                ));
            }
            Error::InvalidRequest(protocol::Error::NotInVersion { what, .. })
                if what == spec::Enumeration::name(spec::Operation::Obliterate) =>
            {
                "to erase all trace of an object is of KMIP 3.0. `client.retire()` destroys it in \
                 every version, and leaves its record."
            }
            Error::InvalidRequest(protocol::Error::Invalid { tag, .. })
                if *tag == TagId::from(Tag::Operation) =>
            {
                "it was not sent, since the server would refuse it half way. `client.retire()` \
                 destroys an object, and leaves its record."
            }
            Error::InvalidRequest(protocol::Error::NotInVersion { .. }) => {
                "the connection speaks the KMIP version `Client::version` says, agreed with the \
                 server when connecting; what the request uses belongs to another."
            }
            Error::InvalidRequest(_) => {
                "it was not sent: the request is not one KMIP allows in the version the \
                 connection speaks (`Client::version`)."
            }
            Error::InvalidResponse(_) => {
                return Some(format!(
                    "the server sent something KMIP does not define, and it may have done what \
                     was asked. A trace (`ClientBuilder::trace`) shows the message; if the server \
                     is a product with extensions of its own, see `kmipkit::vendors`. {}",
                    profile_sentence()
                ));
            }
            Error::Decode { .. } => {
                "the answer is not TTLV that can be read, and the server may have done what was \
                 asked. Check that the port is the server's KMIP port and that it speaks the \
                 encoding the connection writes (`ClientBuilder::encoding`); if the server is a \
                 product with extensions of its own, see `kmipkit::vendors`. To see the bytes it \
                 sent, `.keep_unread_answer(bytes)` keeps their start in the error \
                 (`Error::unread_answer`): only while diagnosing, since it can hold secrets."
            }
            Error::DecodeText { .. } => return Some(text_not_read()),
            Error::Server {
                reason,
                message,
                sent,
                ..
            } => {
                let hint = server_hint(reason.as_ref(), message.as_deref(), sent.as_deref());
                if !sent.as_ref().is_some_and(|sent| sent.first_of_several) {
                    return hint;
                }
                let parts = "the server may not take data in parts: try the same in one request.";
                return Some(hint.map_or(parts.into(), |hint| format!("{parts} {hint}")));
            }
            Error::Pending(_) => {
                "ask for the result later with `Client::poll` and the value in this error."
            }
            Error::NoCommonVersion { .. } => {
                "this library speaks KMIP 2.0, 2.1 and 3.0, or those of them the client was \
                 limited to (`ClientBuilder::versions`); the server offers none of them."
            }
            Error::PoolTimeout { .. } => {
                "every connection was in use: make the pool larger, wait longer \
                 (`ClientBuilder::pool_wait`), or give clients back sooner."
            }
            Error::PoolClosed => {
                "the program closed it: nothing is wrong. Make another pool to go on."
            }
            Error::NotInProduct { .. } => {
                "the client was told the product and version of the server \
                 (`ClientBuilder::vendor`); if the server is newer, say so there."
            }
            Error::Refused(_) => {
                "a function given to the client (`ClientBuilder::request_hook`) decided not to \
                 send it; its reason is in the message. That request did not reach the server."
            }
            Error::IdentifierMismatch { .. } => {
                "KMIP says the response names the object its request named, and this one names \
                 another: the server may have mixed up two requests, and may have done what was \
                 asked to either object. Check that object before going on. For a server known \
                 to write identifiers in a form of its own, \
                 `.identifier_check(IdentifierCheck::Off)` stops the comparison, for one call \
                 or for the connection."
            }
            Error::Integrity(_) => {
                "open it with the context it was sealed with, and with an envelope that accepts \
                 its key (`Envelope::accept`); if both are right, the data was changed: do not \
                 use it."
            }
            Error::Closed => {
                "after an error or their end the parts take nothing more: begin again with the first."
            }
            Error::PlanChanged(_) => {
                "look at what is different, and make another plan (`client.plan_purge()`): a plan \
                 is of one moment, and is not for a second time."
            }
            Error::Encode(_)
            | Error::UnexpectedResponse(_)
            | Error::File(_)
            | Error::NotPerformed
            | Error::Envelope(_)
            | Error::Key(_)
            | Error::Transfer(_)
            | Error::Stopped(..) => return None,
        };
        Some(hint.to_string())
    }

    /// The technical detail of the error, apart from its message, when
    /// there is any: OpenSSL's errors, what the operating system said, where
    /// in the server's answer the problem is. For whoever diagnoses the
    /// failure; the message (`Display`) is enough for most programs. It
    /// never holds a secret, nor the answer that could not be read
    /// ([`Error::unread_answer`]). It is one line, as the message is.
    ///
    /// ```
    /// use std::io;
    /// use kmipkit::{Error, transport};
    ///
    /// let refused = Error::Transport(transport::Error::Io(io::ErrorKind::ConnectionRefused.into()));
    /// assert!(refused.to_string().starts_with("KMIPKit: "));
    /// assert!(refused.detail().is_some());
    /// ```
    pub fn detail(&self) -> Option<String> {
        match self {
            Error::Interrupted(of) => of.error.detail(),
            Error::LaterRequest(error) => error.detail(),
            Error::Transport(error) => error.detail(),
            Error::UnreadableAttributes { error, .. } => Some(error.to_string()),
            Error::Decode { error, .. } => Some(error.to_string()),
            Error::DecodeText { error, .. } => Some(error.to_string()),
            _ => None,
        }
        .map(|detail| codec::OneLine(detail).to_string())
    }

    /// Whether the connection failed or timed out: the kind of error a
    /// client repeats a request after ([`ClientBuilder::retry`]).
    ///
    /// False for an [`Error::Interrupted`], whatever stopped the call: whether to
    /// make it again is [`Interrupted::may_repeat`].
    pub fn is_connection_failure(&self) -> bool {
        !matches!(self, Error::Interrupted(_))
            && matches!(self.cause(), Error::Transport(transport::Error::Io(_)))
    }

    /// What failed: the error inside [`Error::Interrupted`] or
    /// [`Error::LaterRequest`], and any other itself.
    /// Of a refusal of the server it is the [`Error::Server`] with its
    /// *Result Reason*.
    pub fn cause(&self) -> &Error {
        match self {
            Error::Interrupted(of) => of.error.cause(),
            Error::LaterRequest(error) => error.cause(),
            error => error,
        }
    }

    /// Whether it is certain that the request never left: the server
    /// cannot have done anything, and asking again is safe whatever the
    /// operation.
    ///
    /// Of a call that sends several requests it is of them all: false for an
    /// [`Error::Interrupted`] and for an [`Error::LaterRequest`], and true for an
    /// [`Error::Key`], an [`Error::Envelope`] or an [`Error::Transfer`] only if
    /// the call ended before the first. It is also true of a connection that this library could not open: nothing
    /// listened at the address (*connection refused*), the name of the
    /// host has no address, or connecting or the TLS handshake took longer
    /// than it may; and of a client made by [`Client::over`] whose
    /// connection an earlier failure closed. A connection that was open and
    /// timed out or was lost may have carried the request, so those are
    /// false; and so is any [`transport::Error::Io`] of a transport of the
    /// program, whatever its [`std::io::ErrorKind`] (from 1.6.0 on). Of a request that was sent more than once ([`Retry`]) it is
    /// true only if no attempt may have reached the server: when one did and
    /// the server could not be reached again, the error is that attempt's.
    ///
    /// ```
    /// use kmipkit::{Client, ErrorKind};
    ///
    /// // Nothing listens at port 1.
    /// let refused = Client::builder("127.0.0.1").port(1).connect().unwrap_err();
    /// assert_eq!(refused.kind(), ErrorKind::Connection);
    /// assert!(refused.nothing_was_sent());
    /// ```
    pub fn nothing_was_sent(&self) -> bool {
        match self {
            Error::Interrupted(_) | Error::LaterRequest(_) | Error::Stopped(..) => false,
            Error::Key(why) | Error::Envelope(why) | Error::Transfer(why) => why.nothing_sent,
            Error::Transport(transport::Error::Io(error)) => {
                transport::is_opening(error) || core::is_connection_lost(error)
            }
            error => matches!(
                error.kind(),
                ErrorKind::Configuration
                    | ErrorKind::Tls
                    | ErrorKind::InvalidRequest
                    | ErrorKind::PoolTimeout
                    | ErrorKind::ListenerClosed
                    | ErrorKind::Refused
            ),
        }
    }

    /// The error of a whole call, with whether any request of it may have
    /// left: the one place that says it of a call. [`Client::whole_call`]
    /// knows it.
    pub(crate) fn having_sent(self, sent: bool) -> Error {
        let known = |mut why: Failed| {
            why.nothing_sent = !sent;
            why
        };
        match self {
            Error::Key(why) => Error::Key(known(why)),
            Error::Envelope(why) => Error::Envelope(known(why)),
            Error::Transfer(why) => Error::Transfer(known(why)),
            error if sent && error.nothing_was_sent() => Error::LaterRequest(Box::new(error)),
            error => error,
        }
    }

    /// Whether the server says that it did not do what it was asked: it failed,
    /// or was undone. Any other status is not known to be a no.
    pub(crate) fn is_refusal(&self) -> bool {
        matches!(self, Error::Server { status, .. } if matches!(
            status.known(),
            Some(ResultStatus::OperationFailed | ResultStatus::OperationUndone)
        ))
    }

    /// The start of an answer that arrived whole and could not be read
    /// ([`Error::Decode`], [`Error::DecodeText`]), as the server sent it: only
    /// if the call was told to keep it
    /// ([`ClientBuilder::keep_unread_answer`], or the same setting of the
    /// call), and `None` otherwise. It is the one way to see such an
    /// answer: the trace, the hint and the `Display` and `Debug` of the
    /// error never show it.
    ///
    /// **It can hold secrets**: keys, passwords, plaintext, as the server
    /// sent them. Use it to diagnose a server whose answers are not read,
    /// and do not log it where others read it. It is erased from memory
    /// when the error is dropped.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) {
    /// match client.get("1").keep_unread_answer(4096).send() {
    ///     Ok(got) => println!("{:?}", got.object_type),
    ///     Err(error) => {
    ///         eprintln!("{error}");
    ///         if let Some(answer) = error.unread_answer() {
    ///             eprintln!("the server answered:\n{}", answer.text().as_str());
    ///         }
    ///     }
    /// }
    /// # }
    /// ```
    pub fn unread_answer(&self) -> Option<&UnreadAnswer> {
        match self.cause() {
            Error::Decode { answer, .. }
            | Error::DecodeText { answer, .. }
            | Error::Transport(transport::Error::DecodeText { answer, .. }) => answer.as_ref(),
            _ => None,
        }
    }

    /// The encoding that an answer that could not be read arrived in
    /// ([`Error::Decode`], [`Error::DecodeText`]), kept
    /// ([`Error::unread_answer`]) or not; `None` for any other error. From
    /// 1.6.0 on.
    ///
    /// ```
    /// use kmipkit::transport::Encoding;
    /// use kmipkit::{Error, codec};
    ///
    /// let error = Error::DecodeText {
    ///     encoding: Encoding::Json,
    ///     error: codec::Error::new("ResponseMessage", "unknown"),
    ///     answer: None,
    /// };
    /// assert_eq!(error.unread_encoding(), Some(Encoding::Json));
    /// assert!(error.unread_answer().is_none());
    /// ```
    pub fn unread_encoding(&self) -> Option<Encoding> {
        match self.cause() {
            Error::Decode { .. } => Some(Encoding::Ttlv),
            Error::DecodeText { encoding, .. }
            | Error::Transport(transport::Error::DecodeText { encoding, .. }) => Some(*encoding),
            _ => None,
        }
    }

    /// The error with how the request was written, if it is a refusal of
    /// the server that does not say yet.
    pub(crate) fn sent_as(self, written: Option<Sent>) -> Error {
        match self {
            Error::Server {
                status,
                reason,
                message,
                sent: None,
            } => Error::Server {
                status,
                reason,
                message,
                sent: written.map(Box::new),
            },
            error => error,
        }
    }

    /// The error with no more than `limit` bytes of the answer it may keep,
    /// and none if `limit` is 0: what a call keeps of an answer it cannot
    /// read, as its settings say.
    pub(crate) fn keeping(self, limit: usize) -> Error {
        let kept = |answer: Option<UnreadAnswer>| answer.and_then(|answer| answer.within(limit));
        match self {
            Error::Decode { error, answer } => Error::Decode {
                error,
                answer: kept(answer),
            },
            Error::DecodeText {
                encoding,
                error,
                answer,
            } => Error::DecodeText {
                encoding,
                error,
                answer: kept(answer),
            },
            error => error,
        }
    }
}

/// How a request the server refused was written ([`Error::Server`]): the
/// encoding of the connection, the settings in effect for the call, and the
/// server's profile. [`Error::hint`] reads it to tell whether the refusal
/// can be about how JSON or XML wrote a value, and whether a profile is
/// worth naming; a client of this library fills it in.
///
/// It is `#[non_exhaustive]`: a field added later is not a breaking change.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Sent {
    /// The encoding of the connection. `None` if it is not known: a transport of
    /// the program that does not say it
    /// ([`Transport::encoding`]).
    pub encoding: Option<Encoding>,
    /// The settings that wrote the request: the call's, then the
    /// connection's, then its profile's. What none of them says is the
    /// standard's ([`Settings`]).
    pub settings: Settings,
    /// The server's profile, if the connection has one.
    pub profile: Option<Profile>,
    /// The operation of the refused request, when the client knows it:
    /// what the message of the error names (`KMIP server: Get refused`).
    pub operation: Option<Enumerated<spec::Operation>>,
    /// The version of KMIP of the refusal, if it is not one this library speaks:
    /// the message of the error and [`Error::hint`] say it.
    pub(crate) answered_in: Option<ProtocolVersion>,
    /// Whether it was the first of the requests of data in parts.
    pub(crate) first_of_several: bool,
}

impl Sent {
    /// A request written in `encoding`, or `None` if it is not known, with
    /// `settings`, to a server with `profile`, if there is one.
    pub fn new(
        encoding: impl Into<Option<Encoding>>,
        settings: Settings,
        profile: Option<Profile>,
    ) -> Sent {
        Sent {
            encoding: encoding.into(),
            settings,
            profile,
            operation: None,
            answered_in: None,
            first_of_several: false,
        }
    }

    /// The same, for a request of `operation`.
    pub fn with_operation(mut self, operation: impl Into<Enumerated<spec::Operation>>) -> Sent {
        self.operation = Some(operation.into());
        self
    }
}

/// Whether an I/O error is the one of every call of a client over a
/// transport after an earlier failure closed its connection.
pub(crate) fn is_closed_client(error: &io::Error) -> bool {
    core::is_connection_lost(error)
}

/// The error of a request none of whose attempts was answered. `last` is that
/// of the last one, `sent` whether it may have reached the server, and
/// `reached` the error of the one before it that may have. If only an earlier
/// one may, the error is that one's: the last alone would say that nothing was
/// sent ([`Error::nothing_was_sent`]), and it goes to the log.
fn failure_of(
    core: &Core,
    last: transport::Error,
    sent: bool,
    reached: Option<transport::Error>,
) -> transport::Error {
    match reached {
        Some(reached) if !sent => {
            logging::log_line_of!(
                warn,
                logging::CLIENT,
                core.calls.start(),
                "the request, which was sent before, could not be sent again: {}",
                last.summary()
            );
            reached
        }
        _ => last,
    }
}

/// As [`failure_of`], of the attempts to connect, which may ask for the version
/// of KMIP.
pub(crate) fn not_connected(last: Error, reached: Option<Error>) -> Error {
    match reached {
        Some(reached) if last.nothing_was_sent() => reached,
        _ => last,
    }
}

/// The hint of a response that is not KMIP in the connection's JSON or XML.
///
/// A raw send reads the message as a typed send does until the payload, so
/// in the same encoding it fails the same way, and a trace gives only the
/// failure (there is no `Event::Response` for a message that cannot be
/// read). The setting that keeps the answer in the error shows it; TTLV,
/// which has no names, is where the raw send can show what the server
/// answered.
fn text_not_read() -> String {
    format!(
        "the server sent something that is not KMIP in this encoding, and it may have done \
         what was asked; the error says where in the answer, and what was found. A server may write names \
         KMIP does not define: if it is a product this library has a profile for, its \
         profile (`ClientBuilder::profile`) reads its names and sets the rest it needs: {}. It \
         may also \
         answer in a KMIP version other than the one asked (`ClientBuilder::version`), or not \
         offer this encoding (`ClientBuilder::encoding`). To see what it answers, \
         `.keep_unread_answer(bytes)` keeps the start of the answer in the error \
         (`Error::unread_answer`): only while diagnosing, since it can hold secrets. Or \
         `Client::send_raw` on a connection in TTLV, which has no names, gives the payload \
         unread; in JSON or XML it cannot read this answer either. {DETECT_SENTENCE}",
        latest_profiles()
    )
}

/// The sentence of a hint that points at the profiles: what a server that
/// does not follow KMIP needs is in its profile, if the library has one.
fn profile_sentence() -> String {
    format!(
        "If the server is a product this library has a profile for, its profile \
         (`ClientBuilder::profile`) sets this and everything else it needs: {}. {DETECT_SENTENCE}",
        latest_profiles()
    )
}

/// The profiles of the library, each at its latest version, as a hint
/// names them: `profiles::cosmian_kms("5.30.0")` for one built in,
/// `profiles::find("Example KMS", "1.2.0")` for one loaded. One that changes
/// nothing would help with nothing, and is left out.
fn latest_profiles() -> String {
    let profiles: Vec<String> = crate::profiles::tables()
        .iter()
        .filter(|table| !table.entries.is_empty() || table.vendor.is_some())
        .filter_map(|table| {
            let version = table.versions.iter().max()?;
            Some(if table.built_in {
                format!("`profiles::{}(\"{version}\")`", table.name)
            } else {
                format!("`profiles::find(\"{}\", \"{version}\")`", table.product)
            })
        })
        .collect();
    profiles.join(", ")
}

/// The sentence of a hint that says how to find which profile a server
/// needs, when the connection has none. The command is not between backticks:
/// what is, each binding reads as a name of its own.
const DETECT_SENTENCE: &str = "`client.detect_profile()` asks the server which product it is \
     and names the profile there is for it, built in or loaded; if there is none, \
     the command kmipkit-probe measures what the server needs and writes its profile, to be \
     loaded (docs/probe.md).";

/// The hint of a request the server refused as it was written in JSON or
/// XML, on a connection without a profile, when nothing more precise is
/// known: servers differ in the forms they read where KMIP allows two.
fn generic_form_hint(sent: &Sent) -> String {
    let encoding = match sent.encoding {
        Some(Encoding::Xml) => "XML",
        _ => "JSON",
    };
    format!(
        "the server refused the request as it was written in {encoding}. Servers differ in \
         the forms of {encoding} they read where KMIP allows two, and this \
         connection has no profile: {DETECT_SENTENCE}"
    )
}

fn transport_hint(error: &transport::Error) -> Option<String> {
    let hint = match error {
        transport::Error::Setting { reason, .. }
            if reason.starts_with(tls::ENCRYPTED_KEY_WITHOUT_PASSPHRASE) =>
        {
            "give the passphrase of the key (`TlsConfig::key_passphrase`; for a listener, \
             `ListenerConfig::key_passphrase`). The library never asks for it on the terminal."
        }
        transport::Error::Setting { reason, .. } if reason.starts_with(tls::KEY_NOT_DECRYPTED) => {
            "check the passphrase given for the key (`TlsConfig::key_passphrase`; for a \
             listener, `ListenerConfig::key_passphrase`), and that the key file is the right one."
        }
        transport::Error::Setting { reason, .. } if reason.contains(tls::ALGORITHM_NOT_THERE) => {
            "OpenSSL's FIPS provider reads a PKCS#12 archive only with a PBMAC1 integrity check \
             (openssl pkcs12 -export -pbmac1_pbkdf2, OpenSSL 3.4 or later), and an encrypted \
             PEM key only as BEGIN ENCRYPTED PRIVATE KEY (openssl pkcs8 -topk8): \
             docs/fips.md. Without that provider, export again what an old program protected \
             with RC2 or DES."
        }
        transport::Error::Configuration(reason) if reason.contains(tls::NOT_A_HOST) => {
            "the host is a name or an address alone: the port is a setting of its own \
             (`ClientBuilder::port`), and an IPv6 address is written without brackets."
        }
        transport::Error::Configuration(reason) if reason.starts_with(transport::NOTHING_SENT) => {
            "nothing reached the server and the transport is still good: put right what it says, \
             and send the request again."
        }
        transport::Error::Configuration(_) | transport::Error::Setting { .. } => {
            "check the files given to `TlsConfig`: PEM certificates and keys, or a PKCS#12 \
             archive with its password."
        }
        transport::Error::Io(_) if listener::is_accept_timeout(error) => {
            "no server connected in the listener's accept timeout \
             (`ListenerConfig::accept_timeout`, 5 minutes by default). Nothing is wrong and the \
             listener is still usable: accept again."
        }
        transport::Error::Io(_) if listener::is_closed_here(error) => {
            "the program closed the connection (`Closer::close`): nothing is wrong."
        }
        transport::Error::Io(error) if listener::is_message_too_slow(error) => {
            "whoever connected sent its message, or took the answer, too slowly, and the \
             connection was closed. `ListenerConfig::message_timeout` sets how long a whole \
             message may take (120 seconds unless told otherwise)."
        }
        transport::Error::Io(error) if listener::is_not_before_tls(error) => {
            "whoever connected did not send all the bytes that `Incoming::read_exact` asked \
             for, in the time of the handshake (`ListenerConfig::handshake_timeout`). It may \
             not come through the balancer that sends that header, or the header may be \
             shorter: the program asks for as many bytes as it has."
        }
        transport::Error::Io(error) if core::is_connection_lost(error) => {
            "an earlier call failed and closed the connection, and a client made over a \
             transport (`Client::over`) cannot open another: make a new client over a new \
             transport, or connect with `Client::builder`, whose clients open the connection \
             again."
        }
        transport::Error::Io(error) => match error.kind() {
            io::ErrorKind::ConnectionRefused => {
                "nothing listens there: check the host and the port (5696 is KMIP over TLS; \
                 HTTPS may be on another)."
            }
            io::ErrorKind::NotFound => {
                "the name of the host has no address: check the host name, and that this \
                 machine's DNS (or hosts file) knows it."
            }
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                "the server did not answer in time: `TlsConfig::timeout` sets how long to \
                 wait for each read and write (30 seconds unless told otherwise), and \
                 `ClientBuilder::exchange_timeout` how long a whole exchange may take (120 \
                 seconds). If the port is the server's HTTPS \
                 one, the server may be waiting for an HTTP request: `ClientBuilder::https`."
            }
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => {
                "the server closed the connection. If it happens on the first request, it may \
                 want a client certificate (`TlsConfig::identity_files`) or not accept this \
                 one, or it may not speak this transport or encoding on this port \
                 (`ClientBuilder::https`, `ClientBuilder::encoding`)."
            }
            // TLS 1.3 tells the client that its certificate was not
            // accepted after the handshake, when it first reads: an alert
            // such as "certificate required" or "unknown ca".
            _ if {
                let text = error.to_string();
                text.contains("certificate") || text.contains(" alert ")
            } =>
            {
                "the server did not accept the client's certificate, or wants one: \
                 `TlsConfig::identity_files`."
            }
            _ => return None,
        },
        transport::Error::Handshake(reason) if reason.contains(tls::NO_ALT_NAME) => {
            "RFC 9525 looks for the name only in the Subject Alternative Name: ask who gives the \
             certificates for one that has it there, or take this one by its Common Name \
             (`TlsConfig::allow_common_name`; for a listener, `ListenerConfig::allow_common_name`)."
        }
        transport::Error::Handshake(_) => {
            "check `TlsConfig`: `ca_file` must be the authority that signed the server's \
             certificate, `server_name` the name in it if that is not the host, and \
             `identity_files` the certificate the server expects from this client."
        }
        transport::Error::Framing(_) => {
            "the server answered something that is not KMIP: the port may be the HTTPS one \
             (`ClientBuilder::https`), or not a KMIP port at all."
        }
        transport::Error::Encoding(_) => {
            "it was not sent: the message cannot be written in the connection's encoding \
             (XML cannot hold control characters but tab, line feed and carriage return). \
             TTLV holds every message (`ClientBuilder::encoding`)."
        }
        transport::Error::DecodeText { .. } => return Some(text_not_read()),
        transport::Error::Http(_) => {
            "check the path (`ClientBuilder::https_path`) and that the server takes this \
             encoding over HTTPS (`ClientBuilder::encoding`)."
        }
        transport::Error::ListenerClosed => {
            "the listener was closed (`Listener::close`): stop accepting. To accept again, \
             bind a new listener."
        }
    };
    Some(hint.to_string())
}

fn server_hint(
    reason: Option<&Enumerated<ResultReason>>,
    message: Option<&str>,
    sent: Option<&Sent>,
) -> Option<String> {
    // A server that cannot read a form of JSON or XML says so in words of
    // its own: those of the servers this library has a profile for.
    let written = sent.filter(|sent| sent.encoding.is_some());
    if let Some(hint) = message.and_then(|message| form_hint(message, written)) {
        return Some(hint);
    }
    if let Some(hint) = message.and_then(|message| certify_hint(message, sent)) {
        return Some(hint);
    }
    // A refusal of how the request was written, in JSON or XML, on a
    // connection without a profile: the forms may be what the server does
    // not read.
    let malformed = match reason {
        None => true,
        Some(Enumerated::Known(reason)) => matches!(
            reason,
            ResultReason::InvalidMessage | ResultReason::InvalidField
        ),
        Some(_) => false,
    };
    let of_the_version = malformed
        || reason.is_some_and(|reason| *reason == ResultReason::UnsupportedProtocolVersion);
    if of_the_version && sent.is_some_and(|sent| sent.answered_in.is_some()) {
        return Some(ANSWERED_IN_ANOTHER_VERSION.into());
    }
    if malformed
        && let Some(sent) = sent
        && sent
            .encoding
            .is_some_and(|encoding| encoding != Encoding::Ttlv)
        && sent.profile.is_none()
    {
        return Some(generic_form_hint(sent));
    }
    let Some(Enumerated::Known(reason)) = reason else {
        return None;
    };
    let hint = match reason {
        // The server does not say which of them, and neither does this.
        ResultReason::CryptographicFailure
            if sent.is_some_and(|sent| sent.operation == Some(spec::Operation::Decrypt.into())) =>
        {
            "the data does not open: the key, the data, its IV and its tag, and the additional \
             data if there was any, have to be the same as when it was encrypted."
        }
        ResultReason::OperationNotSupported | ResultReason::FeatureNotSupported => {
            "the server does not offer what the request asks. \
             `client.query([QueryFunction::QueryOperations])` lists the operations it has; \
             if Query is what it refused, its documentation is where to look."
        }
        ResultReason::AuthenticationNotSuccessful => {
            "the server identifies the client by its TLS certificate \
             (`TlsConfig::identity_files`), a credential (`ClientBuilder::credential`) or \
             both."
        }
        // Not only who the client is: a server may deny an operation on an
        // object because of the object's state (Cosmian KMS 5.30.0 denies a
        // Get of a Deactivated key: D17 of docs/interop/).
        ResultReason::PermissionDenied => {
            "the server denied this client the operation on this object. It may be who the \
             client is: its TLS certificate (`TlsConfig::identity_files`) or credential \
             (`ClientBuilder::credential`), or an object that belongs to another user. It may \
             also be the object's state: some servers deny a Get of a key that is not Active \
             (Cosmian KMS 5.30.0 denies it for a Deactivated key, which every Re-key leaves \
             behind, and gives it with `client.export()`). Its State says which \
             (`client.get_attributes()`), if the server lets this client read it."
        }
        ResultReason::WrongKeyLifecycleState => {
            "the object's state does not allow this operation; its State says which it is \
             (`client.get_attributes()`). KMIP allows a Pre-Active object to be activated or \
             destroyed; an Active one every use but Destroy: revoke it first \
             (`client.revoke()`), or `client.retire()` revokes it if it is Active and then \
             destroys it; a Deactivated or Compromised one only to process what it protected \
             (decrypt, verify) and to be destroyed; a Destroyed one, only its attributes."
        }
        ResultReason::ItemNotFound | ResultReason::ObjectNotFound => {
            "no object has that identifier for this client: `client.locate()` finds objects \
             by name or other attributes."
        }
        ResultReason::NotExtractable | ResultReason::Sensitive => {
            "the key cannot leave the server as it is: use it there (`encrypt`, `sign`...) \
             or ask for it wrapped with another key."
        }
        ResultReason::ResponseTooLarge => {
            "ask for less at a time (for `locate`, `maximum_items` and `offset_items`)."
        }
        ResultReason::UnknownEnumeration => UNKNOWN_VALUE,
        _ => return None,
    };
    Some(hint.to_string())
}

/// The hint for a refusal in a version this library does not speak, of a request the
/// server says it could not read.
const ANSWERED_IN_ANOTHER_VERSION: &str = "the server says that it did not do what was asked, \
     in a version of KMIP that this library does not speak. It may not have the version of the \
     request (`Client::version`): this library speaks KMIP 2.0, 2.1 and 3.0, and \
     `ClientBuilder::versions` says which of them the client may use. Or it could not read the \
     request, and says so in its oldest version.";

/// The hint for a value of an enumeration the server does not know, when
/// the way it was written cannot be the reason.
const UNKNOWN_VALUE: &str = "the server does not know a value of an enumeration of the \
     request: check the values given. A request may carry values KMIP does not define (a \
     vendor's, a later version's), and the library sends them as they are; a server refuses \
     those it does not know.";

/// The hint for a server that says it could not read a request written in
/// one of the forms KMIP allows, if `message` sounds like one. With how the
/// request was written (`sent`), only a form it was written in is named,
/// and the profiles only if the connection has none.
fn form_hint(message: &str, sent: Option<&Sent>) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    // A mask written with the names of its bits: `Encrypt|Decrypt`, which a
    // server that reads only numbers calls a string where it wanted one
    // (Cosmian KMS 5.30.0: `invalid type: string "Encrypt|Decrypt"`,
    // `Invalid value for integer hex String: Encrypt|Decrypt (should start
    // with 0x)`).
    let refused = ["invalid", "unknown", "expected", "parse", "deserializ"]
        .iter()
        .any(|word| lower.contains(word));
    // A mask of one bit has no `|`: the name of the bit is what tells
    // (`Invalid value for integer hex String: Encrypt (should start with
    // 0x)`).
    let mut about_masks = refused
        && (lower.contains("mask")
            || ((message.contains('|') || names_a_mask_bit(message))
                && (lower.contains("string") || lower.contains("integer"))));
    // An enumeration value by name (Cosmian KMS 5.30.0: `Unknown
    // enumeration value: "SHA_256"`, `unknown variant`; `object not found
    // for identifier IDPlaceholder`).
    let mut about_names = lower.contains("enumeration")
        || lower.contains("unknown variant")
        || lower.contains("idplaceholder");
    // What the request was written as rules some out: TTLV has no names,
    // and a setting already chose numbers.
    if let Some(sent) = sent {
        let text = sent.encoding != Some(Encoding::Ttlv);
        about_masks &= text && sent.settings.mask_names != Some(MaskNames::Number);
        about_names &=
            text && sent.settings.enumeration_names != Some(EnumerationNames::Hexadecimal);
    }
    let setting = if about_masks {
        "the server may not read masks written with the names of their bits: \
         `.mask_names(MaskNames::Number)` writes their numbers instead, which is KMIP too"
    } else if about_names {
        "the server may not read the names KMIP gives to enumeration values: \
         `.enumeration_names(EnumerationNames::Hexadecimal)` writes their numbers instead, \
         which is KMIP too"
    } else {
        return None;
    };
    let profile = format!(
        " If the server is a product this library has a profile for, its profile \
         (`ClientBuilder::profile`) sets everything it needs: {}. {DETECT_SENTENCE}",
        latest_profiles()
    );
    Some(match sent {
        None => format!("if this connection uses JSON or XML, {setting}.{profile}"),
        // The connection has a profile, and the call or the connection
        // said otherwise, or the profile does not cover it.
        Some(sent) if sent.profile.is_some() => format!("{setting}."),
        Some(_) => format!("{setting}.{profile}"),
    })
}

/// Whether `message` has, as a word of its own, the name JSON and XML give
/// to a bit of one of KMIP's masks (`Encrypt`, `Sign`...): what a server
/// that reads masks only as numbers quotes when it refuses a mask written
/// with names, also a mask of one bit.
fn names_a_mask_bit(message: &str) -> bool {
    fn named<M: spec::Mask>(word: &str) -> bool {
        M::FLAGS.iter().any(|flag| flag.wire_name == word)
    }
    message
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| {
            named::<spec::CryptographicUsageMask>(word)
                || named::<spec::ObjectClassMask>(word)
                || named::<spec::ProtectionStorageMask>(word)
                || named::<spec::StorageStatusMask>(word)
        })
}

/// The hint for a *Certify* refused because the server did not find the
/// subject in KMIP's attributes, if `message` is that refusal.
fn certify_hint(message: &str, sent: Option<&Sent>) -> Option<String> {
    // INTEROP
    // Date:     2026-12-10
    // Server:   Cosmian KMS 5.30.0
    // Change:   a hint that names the server's own structure for the
    //           subject when it refuses Certify with "Certify from Subject:
    //           the subject name is not found in the attributes". Nothing is
    //           sent differently: the hint only says what to send.
    // Reason:   the server reads the subject only from its Certificate
    //           Attributes (tag 0x540001), not from Certificate Subject CN
    //           and the others (D13 of docs/interop/).
    // Standard: KMIP 2.1 §4.6 and §6.1.4 (Certify): the subject is the
    //           attributes Certificate Subject CN... of the request.
    let lower = message.to_ascii_lowercase();
    if !(lower.contains("certify") && lower.contains("subject")) {
        return None;
    }
    let cosmian = crate::profiles::ALL
        .iter()
        .find(|table| table.product == "Cosmian KMS")?;
    let mut hint = String::from(
        "Cosmian KMS reads the subject of a new certificate only from a structure of its \
         own, not from KMIP's Certificate Subject attributes: build it with \
         `cosmian::CertificateAttributes` and give it to the call as an attribute \
         (`.attribute(...)`).",
    );
    if sent.is_none_or(|sent| sent.profile.is_none()) {
        let version = cosmian.versions.last()?;
        hint.push_str(&format!(
            " Its profile (`ClientBuilder::profile`) is \
             `profiles::{}(\"{version}\")`: over JSON and XML it writes that structure as the \
             server reads it.",
            cosmian.name
        ));
    }
    Some(hint)
}

/// How many times a client sends a request again when the connection fails,
/// how long it waits before each, and which requests it may send again
/// ([`ClientBuilder::retry`]).
///
/// The default is once, at once. It is about a connection that fails during
/// an exchange: one the server closed while it was idle is seen before the
/// request is written, and any request goes on a new one, whatever this says.
///
/// ```
/// use std::time::Duration;
/// use kmipkit::client::Retry;
///
/// // Up to four more times, after 100, 200, 400 and 800 milliseconds.
/// let retry = Retry::times(4).delay(Duration::from_millis(100));
/// // Always after half a second.
/// let steady = Retry::times(4).delay(Duration::from_millis(500)).backoff(1);
/// // Growing ten times each, and never more than five seconds.
/// let capped = Retry::times(6)
///     .delay(Duration::from_millis(50))
///     .backoff(10)
///     .max_delay(Duration::from_secs(5));
/// # let _ = (retry, steady, capped);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retry {
    attempts: u32,
    delay: Duration,
    backoff: u32,
    max_delay: Duration,
    /// Operations sent again besides those that only read.
    also: Vec<spec::Operation>,
}

impl Retry {
    /// Why this can mean nothing, if it cannot.
    fn means_nothing(&self) -> Option<&'static str> {
        if self.backoff == 0 {
            return Some("the backoff is 0: 1 waits the same every time, and 2 is the default");
        }
        let unused = Retry {
            also: Vec::new(),
            ..Retry::never()
        };
        (self.attempts == 0 && *self != unused)
            .then_some("it says how to try again, and no attempts: say how many")
    }

    /// How often, for a log.
    pub(crate) fn described(&self) -> String {
        match (self.attempts, self.delay) {
            (0, _) => "never".to_string(),
            (attempts, Duration::ZERO) => format!("up to {attempts} time(s), at once"),
            (attempts, delay) => format!(
                "up to {attempts} time(s), after {} at first",
                logging::Time(delay)
            ),
        }
    }

    /// The longest wait between two attempts unless
    /// [`max_delay`](Retry::max_delay) says otherwise: 30 seconds.
    pub const DEFAULT_MAX_DELAY: Duration = Duration::from_secs(30);

    /// Never: a failed exchange is an error.
    pub const fn never() -> Retry {
        Retry::times(0)
    }

    /// At most `attempts` more times after the first, without waiting.
    pub const fn times(attempts: u32) -> Retry {
        Retry {
            attempts,
            delay: Duration::ZERO,
            backoff: 2,
            max_delay: Retry::DEFAULT_MAX_DELAY,
            also: Vec::new(),
        }
    }

    /// Waits `delay` before the first repetition, and before each one after
    /// it as [`backoff`](Retry::backoff) says: twice as long, by default.
    pub const fn delay(mut self, delay: Duration) -> Retry {
        self.delay = delay;
        self
    }

    /// How the wait grows: before each repetition it is `factor` times the
    /// one before. The default is 2 (100 ms, 200 ms, 400 ms...); 1 waits
    /// the same every time.
    pub const fn backoff(mut self, factor: u32) -> Retry {
        self.backoff = factor;
        self
    }

    /// The longest wait before a repetition, however much it has grown. The
    /// default is [`DEFAULT_MAX_DELAY`](Retry::DEFAULT_MAX_DELAY), 30
    /// seconds.
    pub const fn max_delay(mut self, delay: Duration) -> Retry {
        self.max_delay = delay;
        self
    }

    /// Sends again requests of these operations too, besides the ones that
    /// only read.
    ///
    /// By default a request that may have reached the server is repeated
    /// only if doing it twice is the same as doing it once
    /// ([`ClientBuilder::retry`]). This adds operations to those, for a
    /// program that knows repeating them is harmless for it: for example
    /// `Encrypt` with a key that has no usage limits, or `Activate`, which
    /// a server refuses the second time. Whoever adds an operation accepts
    /// that the server may perform it twice. A request that is a part of a stream
    /// (*Init Indicator*, *Final Indicator*, *Correlation Value*) is not sent
    /// again even so: the server would have the same part twice.
    pub fn also(mut self, operations: impl IntoIterator<Item = spec::Operation>) -> Retry {
        self.also.extend(operations);
        self
    }

    /// Whether a request of `operation` is sent again after it may have
    /// reached the server.
    pub(crate) fn repeats(&self, operation: &Enumerated<spec::Operation>) -> bool {
        is_repeatable(operation)
            || matches!(operation, Enumerated::Known(known) if self.also.contains(known))
    }

    /// How long to wait before repetition number `attempt`, from 1.
    pub(crate) fn pause(&self, attempt: u32) -> Duration {
        let grown = self.backoff.saturating_pow(attempt.saturating_sub(1));
        self.delay.saturating_mul(grown).min(self.max_delay)
    }
}

impl Default for Retry {
    fn default() -> Retry {
        Retry::times(1)
    }
}

/// How long a client keeps its connection ([`ClientBuilder::connection`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Connection {
    /// The connection stays open between requests and is opened again only
    /// if it is lost: one TLS handshake for many requests.
    #[default]
    Persistent,
    /// A connection is opened for each message and closed when its response
    /// arrives: nothing stays open while the client is idle, at the cost of
    /// a TLS handshake per request. For servers or networks that do not
    /// keep idle connections, and for clients that talk rarely.
    PerRequest,
}

/// Whether a request with this payload begins, continues or ends a stream.
fn is_part(payload: &[Ttlv]) -> bool {
    payload.iter().any(|field| {
        let is = |tag: Tag| field.tag == tag;
        is(Tag::CorrelationValue)
            || (is(Tag::InitIndicator) || is(Tag::FinalIndicator))
                && field.value == Value::Boolean(true)
    })
}

/// Whether performing the operation twice leaves the server as performing
/// it once: the operations that only read.
///
/// The cryptographic operations are not here although they change no
/// object: each use counts against the *Usage Limits* of the key, and one
/// that is part of a stream (*Correlation Value*) cannot be repeated.
fn is_repeatable(operation: &Enumerated<spec::Operation>) -> bool {
    use spec::Operation::*;
    matches!(
        operation,
        Enumerated::Known(
            Get | GetAttributes
                | GetAttributeList
                | Locate
                | Check
                | Validate
                | Query
                | DiscoverVersions
        )
    )
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Interrupted(of) => Some(&*of.error),
            Error::LaterRequest(error) => Some(error),
            Error::Transport(error) => Some(error),
            Error::InvalidRequest(error)
            | Error::InvalidResponse(error)
            | Error::UnreadableAttributes { error, .. } => Some(error),
            Error::Encode(error) => Some(error),
            Error::Decode { error, .. } => Some(error),
            Error::DecodeText { error, .. } => Some(error),
            Error::Server { .. }
            | Error::UnexpectedResponse(_)
            | Error::IdentifierMismatch { .. }
            | Error::Pending(_)
            | Error::NotPerformed
            | Error::NotInProduct { .. }
            | Error::Refused(_)
            | Error::Integrity(_)
            | Error::PlanChanged(_)
            | Error::Envelope(_)
            | Error::Key(_)
            | Error::Transfer(_)
            | Error::Stopped(..)
            | Error::PoolTimeout { .. }
            | Error::PoolClosed
            | Error::Closed
            | Error::File(_)
            | Error::NoCommonVersion { .. } => None,
        }
    }
}

/// A transport's error as the client reports it: a message that arrived
/// whole and is not KMIP in its JSON or XML is a response that cannot be
/// read ([`Error::DecodeText`]), not a failure of the exchange.
///
/// The answer the transport may have kept is not: it is erased. A call
/// keeps it only if told to ([`ClientBuilder::keep_unread_answer`]).
impl From<transport::Error> for Error {
    fn from(error: transport::Error) -> Error {
        Error::lifted(error).keeping(0)
    }
}

impl Error {
    /// A transport's error as the client reports it, with the answer the
    /// transport kept: for the one place that then cuts it to what the
    /// call says ([`Error::keeping`]).
    pub(crate) fn lifted(error: transport::Error) -> Error {
        match error {
            // In TTLV the client reads the answer, not the transport: what a
            // transport refuses of one is its size.
            transport::Error::DecodeText {
                encoding: Encoding::Ttlv,
                answer,
                ..
            } => Error::Decode {
                error: ttlv::DecodeError {
                    offset: 0,
                    kind: ttlv::DecodeErrorKind::TooLarge,
                },
                answer,
            },
            transport::Error::DecodeText {
                encoding,
                error,
                answer,
            } => Error::DecodeText {
                encoding,
                error,
                answer,
            },
            error => Error::Transport(error),
        }
    }
}

impl From<ttlv::EncodeError> for Error {
    fn from(error: ttlv::EncodeError) -> Error {
        Error::Encode(error)
    }
}

impl From<ttlv::DecodeError> for Error {
    fn from(error: ttlv::DecodeError) -> Error {
        Error::Decode {
            error,
            answer: None,
        }
    }
}

/// A connection to a KMIP server, and the calls of every operation.
///
/// A client is made by [`Client::builder`]. Each operation is a method that
/// starts a [`Call`]; nothing is sent until the call's `send()`.
///
/// ```no_run
/// use kmipkit::protocol::operations::KeyPurpose;
/// use kmipkit::Client;
/// use kmipkit::client::WithAttributes;
/// use kmipkit::transport::tls::TlsConfig;
///
/// let tls = TlsConfig::new()
///     .ca_file("ca.pem")
///     .identity_files("client.pem", "client.key");
/// let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
/// println!("speaking KMIP {}", client.version());
///
/// let key = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()?.unique_identifier;
/// let found = client.locate().name("backups").send()?;
/// assert!(found.unique_identifiers.contains(&key));
/// # Ok::<(), kmipkit::Error>(())
/// ```
///
/// A client is one connection and serves one request at a time: its calls
/// take `&mut self`. It is `Send`. To use the server from several threads
/// at once, share a [`Pool`]. Dropping a client closes its connection.
///
/// A client made by the builder opens its connection again when it is lost
/// ([`ClientBuilder::retry`] says which requests are then sent again). The
/// [module documentation](self) has the rest.
pub struct Client {
    /// `None` after the connection failed, until the next request opens
    /// another: only for a client that knows how (`connector`).
    transport: Option<Box<dyn Transport>>,
    /// What TLS agreed on for the last connection closed after its request
    /// ([`Connection::PerRequest`]): between two requests none is open to
    /// ask.
    closed_tls: Option<transport::tls::TlsDetails>,
    /// How the connection was opened, if the client did it.
    connector: Option<Box<ClientBuilder>>,
    /// The pool that lent it, which may be closed (`Pool::close_now`).
    lender: Option<Arc<pool::Lender>>,
    /// Everything that is not the connection.
    pub(crate) core: Core,
}

impl Client {
    /// Speaks `version` from now on, also over a connection opened later.
    fn speak(&mut self, version: Version) {
        self.core.version = version;
        if let Some(connector) = &mut self.connector {
            connector.version = Some(version);
        }
    }

    /// Starts configuring a connection to `host`: TTLV over TLS on port
    /// 5696, unless the builder is told otherwise.
    ///
    /// `host` is a name, an IPv4 address or an IPv6 address without
    /// brackets (`::1`), never with a port ([`ClientBuilder::port`]):
    /// `kms.example.com:5696` or `[::1]` fails to connect with a
    /// [`Configuration`](crate::ErrorKind::Configuration) error, before
    /// anything is looked up.
    ///
    /// Nothing is opened until [`ClientBuilder::connect`] (or
    /// [`ClientBuilder::pool`], which opens connections as they are
    /// needed).
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use kmipkit::Client;
    /// use kmipkit::transport::tls::TlsConfig;
    ///
    /// let mut client = Client::builder("kms.example.com")
    ///     .tls(TlsConfig::new().ca_file("ca.pem"))
    ///     .timeout(Some(Duration::from_secs(10)))
    ///     .connect()?;
    /// # let _ = &mut client;
    /// # Ok::<(), kmipkit::Error>(())
    /// ```
    pub fn builder(host: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            host: host.into(),
            port: DEFAULT_PORT,
            tls: TlsConfig::new().sharing_its_context(),
            http_path: None,
            encoding: Encoding::Ttlv,
            version: None,
            credentials: Vec::new(),
            products: Vec::new(),
            profile: None,
            settings: Settings::new(),
            header_fields: HeaderFields::new(),
            negotiation: None,
            retry: Retry::default(),
            connect_retry: Retry::never(),
            connection: Connection::Persistent,
            tracer: None,
            hook: None,
            versions: Vec::new(),
            timeout: None,
            connect_timeout: None,
            exchange_timeout: None,
            limits: None,
            pool_wait: None,
            until: None,
        }
    }

    /// A client that speaks KMIP `version` over an open transport, without
    /// asking the server whether it supports it.
    ///
    /// The client cannot open the transport again: if the connection fails
    /// it reconnects nothing and repeats nothing. A client made by
    /// [`Client::builder`] does both.
    ///
    /// After an exchange fails in a way that leaves the connection in an
    /// unknown state (an [`Io`](transport::Error::Io) error such as a
    /// timeout, a response that could not be framed, an HTTP failure), the client
    /// drops the transport, which closes it: a late answer must not be read
    /// as the answer to the next request. Every call after that fails with
    /// a [`Connection`](ErrorKind::Connection) error saying that the
    /// connection was lost and cannot be opened again; nothing is sent.
    /// The failures that leave the connection as it was keep it:
    /// [`Configuration`](transport::Error::Configuration),
    /// [`Encoding`](transport::Error::Encoding) and
    /// [`DecodeText`](transport::Error::DecodeText).
    pub fn over(transport: impl Transport + 'static, version: Version) -> Client {
        Client::over_with(transport, version, Calls::new())
    }

    /// [`Client::over`], with the numbers its logs give the connection and
    /// its calls.
    fn over_with(transport: impl Transport + 'static, version: Version, calls: Calls) -> Client {
        let mut core = Core::new(version);
        core.calls = calls;
        core.encoding = transport.encoding();
        Client {
            transport: Some(Box::new(transport)),
            closed_tls: None,
            connector: None,
            lender: None,
            core,
        }
    }

    /// A client over an open transport that speaks the KMIP version the
    /// server lists first of those this library has.
    ///
    /// It asks with *Discover Versions*, first in a KMIP 3.0 message and, if
    /// the server refuses that or its answer cannot be read, in 2.1 and then
    /// 2.0.
    pub fn negotiate(transport: impl Transport + 'static) -> Result<Client, Error> {
        Client::negotiate_among(
            transport,
            Version::ALL,
            Negotiation::default(),
            (Settings::new(), None),
            Limits::default(),
            Calls::new(),
            &CallOptions::new(),
        )
    }

    /// Like [`negotiate`](Client::negotiate), agreeing only on one of
    /// `allowed` ([`ClientBuilder::versions`]) and making of an answer that
    /// cannot be read what `negotiation` says.
    fn negotiate_among(
        transport: impl Transport + 'static,
        allowed: &[Version],
        negotiation: Negotiation,
        (settings, profile): (Settings, Option<Profile>),
        limits: Limits,
        calls: Calls,
        options: &CallOptions,
    ) -> Result<Client, Error> {
        let mut client = Client::over_with(transport, Version::LATEST, calls);
        client.core.limits = limits;
        // What the builder says of an answer that cannot be read holds for
        // the first one too, and a refusal says how the request was written.
        client.core.settings = settings;
        client.core.profile = profile;
        let mut refusals = Vec::new();
        for version in core::newest_first(allowed) {
            client.core.version = version;
            // Discover Versions needs no authentication, so no credentials.
            let request = core::discover(allowed);
            let answer = client.exchange(&request, false, options);
            let agreed = {
                let _scope = client.core.scope().1;
                core::agreed(answer, allowed, negotiation)
            };
            client.core.end_call();
            match agreed.map_err(|error| error.having_sent(client.core.sent > 0))? {
                Ok(shared) => {
                    client.core.version = shared;
                    return Ok(client);
                }
                Err(error) => refusals.push(error),
            }
        }
        Err(core::none_agreed(refusals))
    }

    /// Sends `credential` with every request from now on. May be called
    /// several times; the credentials are sent in that order.
    pub fn add_credential(&mut self, credential: Credential) {
        self.core.credentials.push(credential);
    }

    /// Stops sending `credential`: every credential equal to it that was
    /// added, or given to the builder, is removed. Returns whether there
    /// was one. For a ticket of *Login* after *Logout*, or a credential
    /// that changed.
    pub fn remove_credential(&mut self, credential: &Credential) -> bool {
        core::remove_credential(&mut self.core.credentials, std::slice::from_ref(credential))
    }

    /// Says which product the server is, so that a request using something
    /// its version does not have fails with [`Error::NotInProduct`] instead
    /// of being sent. May be called several times; a product without a
    /// version checks nothing.
    ///
    /// It also gives the names the product uses in JSON and XML: from now
    /// on every exchange tells the transport how to write and read them, as
    /// after [`set_settings`](Client::set_settings) (what
    /// [`ClientBuilder::vendor`] does for the connection from the start).
    pub fn add_vendor(&mut self, product: impl Into<Product>) {
        self.core.add_product(product.into());
    }

    /// The settings of the connection from now on, over those it had: see
    /// [`ClientBuilder::settings`]. What `settings` does not say stays as it
    /// was; a call still comes first. They apply to the calls that start
    /// after this, and to the connections opened again later.
    ///
    /// On a client of a [`Pool`] they last until it goes back to the pool,
    /// which lends it again as its builder says.
    pub fn set_settings(&mut self, settings: Settings) {
        self.core.set_settings(settings);
    }

    /// The settings of the connection: what it was told and, for what it
    /// was not, its profile's. `None` where neither says anything: the
    /// standard.
    pub fn settings(&self) -> Settings {
        self.core.settings
    }

    /// Gives every exchange from now on to `function`, as it happens: see
    /// [`ClientBuilder::trace`].
    pub fn set_trace(&mut self, function: impl Fn(&Event) + Send + Sync + 'static) {
        self.core.tracer = Some(Tracer::new(function));
    }

    /// Stops the trace: no function is given the exchanges from now on.
    /// From 1.3.0 on.
    pub fn clear_trace(&mut self) {
        self.core.tracer = None;
    }

    /// Asks `function` about every request message from now on, before it
    /// leaves: see [`ClientBuilder::request_hook`].
    pub fn set_request_hook(
        &mut self,
        function: impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static,
    ) {
        self.core.hook = Some(Hook::new(function));
    }

    /// Stops asking the request hook: every request is sent as the program
    /// wrote it.
    pub fn clear_request_hook(&mut self) {
        self.core.hook = None;
    }

    /// Whether two requests may go on one connection.
    pub(crate) fn keeps_connection(&self) -> bool {
        self.core.connection != Connection::PerRequest
    }

    /// Has a request with these options go only on the connection there is, where its object
    /// was looked at; or on one of its own, if each request has one. If that connection is
    /// lost, the request is not sent. For `kmipkit-agility` and the C library.
    #[doc(hidden)]
    pub fn stays(&self, options: &mut CallOptions) {
        options.opens = flow::after_a_look(self, 0);
    }

    /// The KMIP version this client speaks.
    pub fn version(&self) -> Version {
        self.core.version
    }

    /// What TLS agreed on for the connection this client has open: the
    /// version, the cipher suite and the key exchange group
    /// ([`TlsDetails`](transport::tls::TlsDetails)). Over HTTPS, those of
    /// the last connection opened; with a connection for each request
    /// ([`Connection::PerRequest`]), those of the last one closed after its
    /// request. `None` when no connection is open (after a failure, until
    /// the next request opens another) or the transport does not say
    /// ([`Transport::tls_details`]).
    pub fn tls_details(&self) -> Option<transport::tls::TlsDetails> {
        match &self.transport {
            Some(transport) => transport.tls_details(),
            None => self.closed_tls.clone(),
        }
    }

    /// Closes the connection a request is done with
    /// ([`Connection::PerRequest`]), keeping what TLS agreed on for it.
    fn close_after_request(&mut self) {
        self.closed_tls = self.tls_details();
        // Dropping the transport closes the connection.
        self.transport = None;
    }

    /// Runs `call`, which may send any number of requests, and gives its error
    /// what it says of them ([`Error::nothing_was_sent`]): the client counted
    /// those that may have left.
    pub(crate) fn whole_call<T>(
        &mut self,
        call: impl FnOnce(&mut Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let before = self.core.sent;
        call(self).map_err(|error| error.having_sent(self.core.sent != before))
    }

    /// Exchanges roles with the server (*Set Endpoint Role*) and answers the
    /// requests it then sends on this connection: objects it pushes,
    /// notifications, queries (see [`s2c`]).
    ///
    /// Returns when the server gives the client role back, after which the
    /// client can send requests again, or closes the connection; after that,
    /// or an error, a client made by the builder opens another for its next
    /// request. Waiting for each request of the server is subject to the
    /// timeout of the transport; set it to
    /// `None` to wait for as long as it takes.
    pub fn serve(&mut self, handler: &mut dyn s2c::Handler) -> Result<s2c::End, Error> {
        self.can_receive()?;
        let role = EndpointRole::Server;
        let accepted = self.set_endpoint_role(role).send()?.endpoint_role;
        if accepted != role {
            return Err(Error::UnexpectedResponse(format!(
                "the server took the role {accepted} instead of exchanging roles"
            )));
        }
        let naming = self.core.naming_for(&Settings::new());
        // Out of the client while the roles are exchanged: it goes back only
        // if the server gives the role back. Closed, or failed with the
        // roles as they are, it is of no use for a request.
        let gone = || one_way().having_sent(true);
        let mut transport = self.transport.take().ok_or_else(gone)?;
        let connection = transport.responder().ok_or_else(gone)?;
        connection.set_naming(naming);
        // What arrives here are the server's requests, not responses: one
        // that is not KMIP in its JSON or XML stays the transport's error.
        let end = s2c::serve(connection, handler)
            .map_err(|error| Error::Transport(error).having_sent(true))?;
        if end == s2c::End::RolesRestored {
            self.transport = Some(transport);
        }
        Ok(end)
    }

    /// Whether the server can send requests on the connection of this client:
    /// an error, and nothing sent, if not.
    fn can_receive(&mut self) -> Result<(), Error> {
        // A connection closed after a failure is opened again by the
        // request that changes roles, or that request says that it cannot be.
        if let Some(transport) = &mut self.transport
            && transport.responder().is_none()
        {
            return Err(one_way());
        }
        // Nor can one that is closed after each request, or HTTPS when
        // there is no connection open to ask: the server would be told to
        // change roles for nothing.
        let https = self
            .connector
            .as_ref()
            .is_some_and(|builder| builder.http_path.is_some());
        if https || self.core.connection == Connection::PerRequest {
            return Err(one_way());
        }
        Ok(())
    }

    /// Sends the one request of `message`, a whole message in TTLV that another
    /// client wrote, as a request of this one, and gives the server's message
    /// in TTLV, a refusal too. The header is written again: the version, the
    /// credentials and the fields are those of this client, whose trace and
    /// request hook are told of the request. For the C libraries: a store of
    /// `kmipkit-agility` uses a client of the program so. Not part of the API.
    #[doc(hidden)]
    pub fn relay(&mut self, message: &[u8]) -> Result<Secret<Vec<u8>>, Error> {
        let started = Instant::now();
        let wrong = |why: &dyn fmt::Display| {
            Error::UnexpectedResponse(format!("the message to relay is not one request: {why}"))
        };
        let message = ttlv::decode(message).map_err(|why| wrong(&why))?;
        let mut message = RequestMessage::decode(&message).map_err(|why| wrong(&why))?;
        let (Some(item), true) = (message.batch_items.pop(), message.batch_items.is_empty()) else {
            return Err(wrong(&"it has several"));
        };
        if item.operation == spec::Operation::SetEndpointRole {
            self.can_receive()?;
        }
        let (operation, mut options) = (item.operation, CallOptions::new());
        // Whoever wrote it may have marked it, which does not come with the bytes: what the
        // program lets be repeated is of its own requests.
        options.once = !is_repeatable(&operation);
        let mut message = self
            .core
            .message_of(operation, item.payload, true, &options)?;
        let mut answer = None;
        let told = self
            .round_trip(&mut message, &options)
            .and_then(|(response, _)| {
                // Whoever wrote the request reads the refusal; the trace is told.
                let whole = response.encode_received().map_err(Error::InvalidResponse)?;
                answer = Some(Secret::new(ttlv::encode(&whole)?));
                self.core.payload(&message, &response, &options.settings)
            });
        let told = self
            .core
            .traced(told, &options.settings, &operation, started);
        match (answer, told) {
            (Some(answer), _) => Ok(answer),
            (None, Err(error)) => Err(error),
            (None, Ok(_)) => Err(wrong(&"it has no answer")),
        }
    }

    /// The next request of the server, once the two ends exchanged roles
    /// ([`relay`](Client::relay) of a *Set Endpoint Role*); `None` if it closed
    /// the connection. Not part of the API.
    #[doc(hidden)]
    pub fn relay_receive(&mut self) -> Result<Option<Secret<Vec<u8>>>, Error> {
        let naming = self.core.naming_for(&Settings::new());
        let gone = || one_way().having_sent(true);
        let transport = self.transport.as_mut().ok_or_else(gone)?;
        let connection = transport.responder().ok_or_else(gone)?;
        connection.set_naming(naming);
        let request = connection.receive();
        request
            .map(|request| request.map(Secret::new))
            .map_err(|error| Error::Transport(error).having_sent(true))
    }

    /// Sends the answer to the request that
    /// [`relay_receive`](Client::relay_receive) gave. Not part of the API.
    #[doc(hidden)]
    pub fn relay_reply(&mut self, response: &[u8]) -> Result<(), Error> {
        let gone = || one_way().having_sent(true);
        let transport = self.transport.as_mut().ok_or_else(gone)?;
        let connection = transport.responder().ok_or_else(gone)?;
        connection
            .reply(response)
            .map_err(|error| Error::Transport(error).having_sent(true))
    }

    /// Whether this client keeps the attributes it cannot read, and whether it
    /// checks that an answer is about the object asked for: whoever reads the
    /// answers of [`relay`](Client::relay) does the same. Not part of the API.
    #[doc(hidden)]
    pub fn relay_reads(&self) -> (UnreadableAttributes, IdentifierCheck) {
        let settings = Settings::new();
        (
            self.core.unreadable(&settings),
            self.core.identifier_check(&settings),
        )
    }

    /// Sends one request and returns its response, or the server's refusal
    /// as [`Error::Server`].
    ///
    /// The methods for each operation (`create_aes_key`, `get`, ...) end
    /// here; use it directly for a request built by hand.
    pub fn send<O: Operation>(&mut self, request: &O) -> Result<O::Response, Error> {
        self.send_one(request, &CallOptions::new())
    }

    /// Sends a request built by hand as a call would: saying whether the
    /// server may perform it asynchronously ([`Call::asynchronous`]), with
    /// fields of a vendor after those of the request
    /// ([`Call::extension_field`]), and with settings of its own, before
    /// those of the connection ([`Settings`]).
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::{CallOptions, MaskNames};
    ///
    /// let request = client.get_attributes("1").into_request();
    /// let options = CallOptions::new().mask_names(MaskNames::Number);
    /// client.send_with(&request, &options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_with<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        self.send_one(request, options)
    }

    /// Sends a request built by hand as [`send_with`](Client::send_with)
    /// does, and returns the payload of the response as the server sent it,
    /// without reading it: a *Response Payload* structure with every field
    /// it has. For a response the library refuses to read
    /// ([`ErrorKind::InvalidResponse`]), to see what a server that does not
    /// follow KMIP answered.
    ///
    /// The request is checked and sent as always, and a refusal of the
    /// server is [`Error::Server`] as always. Nothing is taken out of the
    /// payload or rewritten: [`UnreadableAttributes::Keep`] does not set
    /// attributes apart here, whoever says it (the call, the connection or
    /// its profile). The settings of JSON and XML still say how the message
    /// is written and read, since the payload is the message read from its
    /// encoding.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::CallOptions;
    ///
    /// let request = client.get_attributes("1").into_request();
    /// let payload = client.send_raw(&request, &CallOptions::new())?;
    /// for field in payload.children() {
    ///     println!("{}", field.tag);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_raw<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let started = Instant::now();
        let result = self.exchange_raw(request, options);
        self.core.traced(
            result,
            &options.settings,
            &Enumerated::from(O::OPERATION),
            started,
        )
    }

    fn exchange_raw<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let message = self.core.message(request, true, options)?;
        self.payload_of(message, options)
    }

    /// The payload of the answer to the one request of `message`.
    fn payload_of(
        &mut self,
        mut message: RequestMessage,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let (response, _raw) = self.round_trip(&mut message, options)?;
        self.core.payload(&message, &response, &options.settings)
    }

    /// Asks for an operation by its number, with a payload the program writes
    /// itself: `number` is its value in the *Operation* enumeration, and
    /// `payload` the fields of its *Request Payload*, in order. Returns the
    /// payload of the response as the server sent it, a *Response Payload*
    /// structure with every field it has.
    ///
    /// The operation is one of a vendor, 0x80000000 to 0x8FFFFFFF, which KMIP
    /// does not define, or, from 1.5.0 on, one of KMIP: to send it with a
    /// payload its own call does not write, such as a field of a later
    /// version. Any other number fails with [`Error::InvalidRequest`], and so
    /// does an operation the KMIP version of the connection does not have;
    /// then nothing is sent.
    ///
    /// It is a call as any other: the version, the credentials and the
    /// header of the connection, with what `options` say, its errors (a
    /// refusal of the server is [`Error::Server`]), its trace. **The payload
    /// is sent as given**: the library does not check its fields. An
    /// operation of KMIP is sent again ([`Retry`]) and its answer compared
    /// with the object it named ([`IdentifierCheck`]) as with its own call.
    /// The library cannot know what one of a vendor does, so it is only sent
    /// again if nothing of it had been sent.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::CallOptions;
    /// use kmipkit::spec::Tag;
    /// use kmipkit::ttlv::{Ttlv, Value};
    ///
    /// let key = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("1".into()));
    /// let answer = client.send_operation(0x8000_0001, vec![key], &CallOptions::new())?;
    /// for field in answer.children() {
    ///     println!("{}", field.tag);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_operation(
        &mut self,
        number: u32,
        payload: Vec<Ttlv>,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let started = Instant::now();
        let operation = Enumerated::<crate::spec::Operation>::from_value(number);
        let result = core::operation_numbered(number)
            .and_then(|operation| self.core.message_of(operation, payload, true, options))
            .and_then(|message| self.payload_of(message, options));
        self.core
            .traced(result, &options.settings, &operation, started)
    }

    /// Sends a message the program encoded itself, in TTLV, through the
    /// connection of the client, and returns the answer in TTLV, whatever it
    /// says: what [`Transport::exchange`] is for a transport the program
    /// opened itself. From 1.5.0 on.
    ///
    /// **The message is sent as it is.** The credentials of the client are
    /// not added, nor anything of its header; the library does not check it,
    /// and it need not be valid KMIP. A refusal of the server is an answer as
    /// any other. On a connection in JSON or XML the message and its answer
    /// are translated, so there the message has to be TTLV.
    ///
    /// The connection is the client's: its time and size limits hold, a lost
    /// one is opened again, and the trace is told. The message is never sent
    /// again once it may have reached the server, since the library does not
    /// know what it does. A request hook is shown it
    /// ([`ClientBuilder::request_hook`]), and may only let it go or refuse
    /// it: one it would add fields to, or that is not a request it can be
    /// shown, is not sent ([`Error::Refused`]). Of `options`, only the
    /// timeout, the settings of JSON and XML and
    /// [`keep_unread_answer`](CallOptions::keep_unread_answer) are for such a message:
    /// anything else fails with [`Error::InvalidRequest`], but for what is so anyway
    /// ([`IdentifierCheck::Off`], [`UnreadableAttributes::Fail`]).
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::CallOptions;
    /// use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
    /// use kmipkit::spec::Operation;
    /// use kmipkit::ttlv;
    ///
    /// let ping = RequestBatchItem::new(Operation::Ping, vec![]);
    /// let message = RequestMessage::new(client.version(), vec![ping]);
    /// let bytes = ttlv::encode(&message.encode().expect("a valid message"))?;
    /// let answer = client.exchange_message(&bytes, &CallOptions::new())?;
    /// println!("{} bytes", answer.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn exchange_message(
        &mut self,
        message: &[u8],
        options: &CallOptions,
    ) -> Result<Secret<Vec<u8>>, Error> {
        let started = Instant::now();
        let result = self.exchange_encoded(message, options);
        self.core
            .traced(result, &options.settings, &"Message", started)
    }

    fn exchange_encoded(
        &mut self,
        message: &[u8],
        options: &CallOptions,
    ) -> Result<Secret<Vec<u8>>, Error> {
        let _running = pool::Running::of(self.lender.as_ref())?;
        let sent = self.core.outgoing_encoded(message, options)?;
        let naming = self.core.naming_for(&options.settings);
        let received = {
            let _scope = self.core.scope().1;
            self.carry(message, false, naming.as_ref(), options)
        }
        .map_err(|error| self.core.lifted(error, &options.settings))?;
        Ok(self.core.incoming_encoded(received, sent))
    }

    /// Checks a request built by hand without sending it: what
    /// [`validate`](Call::validate) checks for a call, with what
    /// [`send_with`](Client::send_with) takes.
    pub fn validate_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<(), Error> {
        self.core.prepared(request, options).map(drop)
    }

    /// The whole message [`send_with`](Client::send_with) would send for a
    /// request built by hand, as readable text without the values that may
    /// be secret, after the checks of
    /// [`validate_request`](Client::validate_request). Nothing is sent.
    pub fn preview_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<String, Error> {
        let tree = self.core.prepared(request, options)?;
        Ok(self.core.describe(&tree))
    }

    /// Sends one request in a message of its own, with the client's
    /// credentials.
    pub(crate) fn send_one<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        let started = Instant::now();
        let result = self.exchange(request, true, options);
        self.core.traced(
            result,
            &options.settings,
            &Enumerated::from(O::OPERATION),
            started,
        )
    }

    fn exchange<O: Operation>(
        &mut self,
        request: &O,
        authenticated: bool,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        let mut message = self.core.message(request, authenticated, options)?;
        let (response, raw) = self.round_trip(&mut message, options)?;
        self.core
            .answer::<O>(&message, &response, &raw, &options.settings)
    }

    /// Sends a message and returns the server's, whatever it says, read and
    /// as it arrived. Everything but carrying the bytes is the [`Core`]'s.
    /// `message` is left as it was sent, with what the request hook added.
    ///
    /// The settings of the call, if they change how JSON or XML are written or
    /// read, are told to the transport for this exchange.
    fn round_trip(
        &mut self,
        message: &mut RequestMessage,
        options: &CallOptions,
    ) -> Result<(ResponseMessage, RawMessages), Error> {
        let settings = &options.settings;
        let _running = pool::Running::of(self.lender.as_ref())?;
        core::check_limit(options.timeout)?;
        self.core.ask_hook(message)?;
        let outgoing = self.core.outgoing(message, options.once)?;
        let naming = self.core.naming_for(settings);
        let received = {
            // What the transport logs is about this call.
            let _scope = self.core.scope().1;
            self.carry(
                &outgoing.bytes,
                outgoing.repeatable,
                naming.as_ref(),
                options,
            )
        }
        .map_err(|error| self.core.lifted(error, settings))?;
        self.core.incoming(received, &outgoing, settings)
    }

    /// Takes an encoded request to the server and brings the response,
    /// opening the connection again if it was lost and repeating the
    /// exchange as [`Retry`] says.
    ///
    /// A request is sent again only if that cannot do twice what was asked
    /// once: it is `repeatable` (it only reads), or the failure was in
    /// opening the connection, before anything was sent.
    ///
    /// The error is that of the last attempt that may have reached the
    /// server, if there was one: [`failure_of`].
    fn carry(
        &mut self,
        request: &[u8],
        repeatable: bool,
        naming: Option<&Naming>,
        options: &CallOptions,
    ) -> Result<transport::Received, transport::Error> {
        let (mut failures, mut reached) = (0, None);
        loop {
            let exchanged = self.carry_once(request, naming, options);
            self.core.sent += u64::from(!matches!(&exchanged, Err((_, false))));
            // After a failure that leaves it usable too.
            if self.core.connection == Connection::PerRequest
                && self.connector.is_some()
                && self.transport.is_some()
            {
                self.close_after_request();
            }
            let (error, sent) = match exchanged {
                Ok(received) => return Ok(received),
                Err(failure) => failure,
            };
            let may_repeat =
                self.connector.is_some() && options.opens == Opens::Any && (repeatable || !sent);
            let again = (self.core).repeat_after(
                &error,
                may_repeat,
                &mut failures,
                options.until,
                Instant::now(),
            );
            match again {
                Some(pause) => {
                    if sent {
                        reached = Some(error);
                    }
                    std::thread::sleep(pause);
                }
                None => return Err(failure_of(&self.core, error, sent, reached)),
            }
        }
    }

    /// What is left until `until`, if there is one; an error of a request that did
    /// not leave if nothing is.
    fn in_time(
        &self,
        until: Option<Instant>,
    ) -> Result<Option<Duration>, (transport::Error, bool)> {
        core::in_time(until, Instant::now(), self.connector.as_deref())
            .map_err(|error| (error, false))
    }

    /// The limit of an exchange, if it is another than that of the connection:
    /// the one of the call or, if less, what is `left` to the call.
    fn limit_of(
        &self,
        said: Option<Option<Duration>>,
        left: Option<Duration>,
    ) -> Option<Option<Duration>> {
        let Some(left) = left else {
            return said;
        };
        let own = said.unwrap_or_else(|| {
            let connector = self.connector.as_ref();
            connector.and_then(|connector| connector.tls_settings().time_for_exchange())
        });
        Some(own.into_iter().chain([left]).min())
    }

    /// One exchange. With the error, whether the request may have reached
    /// the server.
    fn carry_once(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
        options: &CallOptions,
    ) -> Result<transport::Received, (transport::Error, bool)> {
        // None of them is made from the time that is left when there is none.
        self.in_time(options.until)?;
        // A connection that was closed, or is out of step, is seen before
        // anything is written: opening another repeats nothing.
        let kept = self.transport.take().and_then(|mut kept| {
            (self.connector.is_none() || kept.can_be_reused()).then_some(kept)
        });
        let mut transport = match kept {
            Some(transport) => transport,
            None if options.opens == Opens::Never => return Err((core::connection_lost(), false)),
            None => {
                // A client over a transport somebody else opened closed it
                // after a failure, and cannot open another.
                let connector = self
                    .connector
                    .as_ref()
                    .ok_or((core::connection_lost(), false))?;
                connector.reopening(&self.core);
                let opened = connector.open(options.until);
                opened.map_err(|error| (error, false))?
            }
        };
        let limit = match self.in_time(options.until) {
            Ok(left) => self.limit_of(options.timeout, left),
            Err(late) => {
                self.transport = Some(transport);
                return Err(late);
            }
        };
        if let Some(until) = options.until {
            transport.open_until(until);
        }
        if options.opens == Opens::Never {
            transport.keep_connection();
        }
        if let Some(limit) = limit
            && !transport.limit_next_exchange(limit)
        {
            self.transport = Some(transport);
            return Err((
                transport::Error::Configuration(
                    "this transport cannot limit the time of one exchange (Call::timeout)".into(),
                ),
                false,
            ));
        }
        let exchanged = match naming {
            Some(naming) => transport.exchange_naming(request, naming),
            None => transport.exchange_keeping_text(request),
        };
        match exchanged {
            Ok(received) => {
                self.transport = Some(transport);
                Ok(received)
            }
            Err(error) => {
                // After most errors a connection must not be used again:
                // dropping it closes it, whoever opened it.
                let (usable, sent) = core::after_failure(&error);
                if usable {
                    self.transport = Some(transport);
                }
                Err((error, sent))
            }
        }
    }
}

/// The error of a client whose server cannot send it requests.
fn one_way() -> Error {
    let reason = "this transport cannot receive requests from the server";
    Error::Transport(transport::Error::Configuration(reason.into()))
}

/// The fields of the payload with which the server answered a request of
/// the operation `asked` in `item`, as they arrived; or why there is no answer: a
/// refusal, a pending operation, the result of another operation.
fn payload(item: &ResponseBatchItem, asked: Enumerated<spec::Operation>) -> Result<&[Ttlv], Error> {
    if item.result_status == ResultStatus::OperationPending {
        return Err(match &item.asynchronous_correlation_value {
            Some(correlation_value) => Error::Pending(correlation_value.clone()),
            // It is not a refusal: the server may do it, and there is no value
            // to ask for the result with.
            None => Error::InvalidResponse(protocol::Error::Missing {
                parent: spec::Tag::BatchItem.into(),
                tag: spec::Tag::AsynchronousCorrelationValue,
            }),
        });
    }
    if !item.is_success() {
        return Err(Error::Server {
            status: item.result_status,
            reason: item.result_reason,
            message: item.result_message.clone(),
            sent: None,
        });
    }
    // A Poll is answered with the result of the operation polled.
    if let Some(operation) = item.operation
        && operation != asked
        && asked != spec::Operation::Poll
    {
        return Err(Error::UnexpectedResponse(format!(
            "the result of {operation} for a {asked} request"
        )));
    }
    Ok(item.payload.as_deref().unwrap_or_default())
}

/// The response to a request of operation `O` that the server answered with
/// `item`, in the message `raw`, written in `version`; or why there is none.
fn result<O: Operation>(
    item: &ResponseBatchItem,
    version: Version,
    raw: &RawMessages,
    unreadable: UnreadableAttributes,
) -> Result<O::Response, Error> {
    let fields = payload(item, O::OPERATION.into())?;
    // The server says which version it wrote the response in.
    let mut response = match unreadable {
        UnreadableAttributes::Fail => match O::Response::decode(fields, version) {
            Ok(response) => response,
            // Would it be read without the attributes that cannot be? Then
            // the error says so, and which.
            Err(error) => {
                let mut rest = fields.to_vec();
                let unread = Attribute::take_unreadable(&mut rest, version);
                if !unread.is_empty() && O::Response::decode(&rest, version).is_ok() {
                    return Err(Error::UnreadableAttributes {
                        attributes: unread.iter().map(|attribute| attribute.tag).collect(),
                        error,
                    });
                }
                return Err(Error::InvalidResponse(error));
            }
        },
        // INTEROP
        // Setting:  `UnreadableAttributes::Keep`.
        // Profile:  profiles/cosmian-kms/profile.yaml, row
        //           `unreadable_attributes`: its Date, Server, Change,
        //           Reason, Standard and Tested.
        UnreadableAttributes::Keep => {
            let mut fields = fields.to_vec();
            let unread = Attribute::take_unreadable(&mut fields, version);
            if !unread.is_empty() {
                crate::logging::log_line!(
                    warn,
                    crate::logging::CLIENT,
                    "kept {} attribute(s) of the response that are not as KMIP defines them, \
                     as they arrived, as the setting for unreadable attributes says",
                    unread.len()
                );
                for attribute in &unread {
                    crate::logging::log_line!(
                        trace,
                        crate::logging::CLIENT,
                        "attribute kept unread: {}",
                        attribute.tag
                    );
                }
            }
            let mut response =
                O::Response::decode(&fields, version).map_err(Error::InvalidResponse)?;
            response.set_unread_attributes(unread);
            response
        }
    };
    response.set_raw(raw.clone());
    response.set_message_extensions(item.message_extensions.clone());
    Ok(response)
}

/// Dropping a client closes its connection; the logs say so.
impl Drop for Client {
    fn drop(&mut self) {
        if self.transport.is_some() {
            logging::log_line_of!(
                info,
                logging::CLIENT,
                logging::Ids::conn(self.core.calls.conn()),
                "connection closed"
            );
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("version", &self.core.version)
            .field("credentials", &self.core.credentials.len())
            .finish_non_exhaustive()
    }
}

/// How long a pool goes on waiting, unless [`ClientBuilder::pool_wait`] says
/// otherwise, when all its connections are in use and none comes back: 30
/// seconds. From 2.0.0 on.
pub const DEFAULT_POOL_WAIT: Duration = Duration::from_secs(30);

/// The settings of a connection; made by [`Client::builder`].
///
/// Every setting has a default, so only what differs is said. A builder
/// ends in one of:
///
/// | Method | Gives |
/// |---|---|
/// | [`connect`](ClientBuilder::connect) | A [`Client`]: one connection. |
/// | [`pool`](ClientBuilder::pool) | A [`Pool`] of connections, for several threads. |
/// | `connect_async`, `pool_async` | The same two for `async` code (feature `tokio`). |
///
/// The settings, by what they decide:
///
/// | | Methods | Default |
/// |---|---|---|
/// | Where and who | [`port`](ClientBuilder::port), [`tls`](ClientBuilder::tls), [`credential`](ClientBuilder::credential) | 5696; the system's authorities and no client certificate; no credential |
/// | How messages travel | [`https`](ClientBuilder::https), [`https_path`](ClientBuilder::https_path), [`encoding`](ClientBuilder::encoding) | TTLV straight over TLS |
/// | The KMIP version | [`versions`](ClientBuilder::versions), [`version`](ClientBuilder::version) | The one the server prefers |
/// | Waiting | [`timeout`](ClientBuilder::timeout), [`connect_timeout`](ClientBuilder::connect_timeout), [`exchange_timeout`](ClientBuilder::exchange_timeout), [`pool_wait`](ClientBuilder::pool_wait) | 30 seconds; the same; 120 seconds for a whole exchange; until 30 seconds pass without a connection coming back |
/// | A lost connection | [`retry`](ClientBuilder::retry), [`connection`](ClientBuilder::connection) | One repetition of requests that only read; the connection stays open |
/// | Connecting | [`connect_retry`](ClientBuilder::connect_retry) | One attempt: a failure is the error of `connect` |
/// | What is accepted | [`limits`](ClientBuilder::limits) | Responses up to 16 MiB and 64 levels |
/// | Where servers differ | [`profile`](ClientBuilder::profile); [`tag_names`](ClientBuilder::tag_names), [`enumeration_names`](ClientBuilder::enumeration_names), [`mask_names`](ClientBuilder::mask_names), [`extension_names`](ClientBuilder::extension_names), [`json_numbers`](ClientBuilder::json_numbers), [`json_date_times`](ClientBuilder::json_date_times), [`structure_types`](ClientBuilder::structure_types), [`xml_namespace`](ClientBuilder::xml_namespace), [`text_reading`](ClientBuilder::text_reading), [`unreadable_attributes`](ClientBuilder::unreadable_attributes), [`settings`](ClientBuilder::settings), [`negotiation`](ClientBuilder::negotiation) | What KMIP says, unless a profile says otherwise |
/// | A vendor's product | [`vendor`](ClientBuilder::vendor) | None, unless the profile names one |
/// | Seeing what happens | [`trace`](ClientBuilder::trace), [`keep_unread_answer`](ClientBuilder::keep_unread_answer) | Nothing is reported; nothing of an answer that cannot be read is kept |
///
/// A builder is `Clone`, `Send` and `Sync`: it can be kept and connected
/// from more than once.
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    pub(crate) host: String,
    pub(crate) port: u16,
    tls: TlsConfig,
    /// The path to `POST` to, if the connection is HTTPS.
    http_path: Option<Target>,
    encoding: Encoding,
    version: Option<Version>,
    credentials: Vec<Credential>,
    products: Vec<Product>,
    /// The server's profile, if it was given.
    profile: Option<Profile>,
    /// What the builder was told, before the profile.
    settings: Settings,
    header_fields: HeaderFields,
    negotiation: Option<Negotiation>,
    retry: Retry,
    /// How `connect` tries again; never, by default.
    connect_retry: Retry,
    connection: Connection,
    tracer: Option<Tracer>,
    hook: Option<Hook>,
    /// The KMIP versions to agree on; empty for every one of the library.
    versions: Vec<Version>,
    /// What replaces the timeouts and limits of `tls`, whichever is set
    /// first.
    timeout: Option<Option<Duration>>,
    connect_timeout: Option<Option<Duration>>,
    exchange_timeout: Option<Option<Duration>>,
    limits: Option<Limits>,
    /// How long a pool waits for a connection; `None` for ever.
    /// `None` if the program did not say: [`DEFAULT_POOL_WAIT`].
    pool_wait: Option<Option<Duration>>,
    /// When connecting has to end, for a client of a pool that is opened within
    /// the time of a call. The client does not keep it.
    until: Option<Instant>,
}

settings::setting_methods!([] ClientBuilder, settings);

impl ClientBuilder {
    /// The server's port, if it is not 5696.
    pub fn port(mut self, port: u16) -> ClientBuilder {
        self.port = port;
        self
    }

    /// The TLS settings: certificate authorities, client certificate,
    /// timeout.
    ///
    /// The clients of this builder make OpenSSL's context from them once,
    /// on their first connection, reading the files of the authorities and
    /// of the client's certificate and key then; the connections opened
    /// after (again after one is lost, one per request, those of a pool)
    /// use it. A certificate renewed on disk is used by the clients of a
    /// builder given the settings again.
    pub fn tls(mut self, tls: TlsConfig) -> ClientBuilder {
        self.tls = tls.sharing_its_context();
        self
    }

    /// Sends each message as an HTTPS request to the path `/kmip`, instead
    /// of straight over TLS.
    pub fn https(self) -> ClientBuilder {
        self.https_path(DEFAULT_PATH)
    }

    /// Like [`ClientBuilder::https`], to another path.
    pub fn https_path(mut self, path: impl Into<String>) -> ClientBuilder {
        self.http_path = Some(Target(path.into()));
        self
    }

    /// Writes messages in JSON or XML instead of TTLV, for servers that
    /// offer those profiles.
    pub fn encoding(mut self, encoding: Encoding) -> ClientBuilder {
        self.encoding = encoding;
        self
    }

    /// Speaks this KMIP version, without asking the server which ones it
    /// supports.
    pub fn version(mut self, version: Version) -> ClientBuilder {
        self.version = Some(version);
        self
    }

    /// Agrees with the server on one of these KMIP versions only, the
    /// first in the order of the server: for a program that must not speak
    /// one the library has. By default, any of the library's (2.0, 2.1 and 3.0).
    /// [`version`](ClientBuilder::version) fixes one without asking.
    pub fn versions(mut self, versions: impl IntoIterator<Item = Version>) -> ClientBuilder {
        self.versions = versions.into_iter().collect();
        self
    }

    /// How long to wait for each read and write on the connection, and for
    /// it to open unless [`connect_timeout`](ClientBuilder::connect_timeout)
    /// says otherwise; `None` waits for ever. The default is 30 seconds
    /// ([`DEFAULT_TIMEOUT`](crate::transport::tls::DEFAULT_TIMEOUT)).
    ///
    /// The same as [`TlsConfig::timeout`], here so that it is found:
    /// whichever is called, in any order, this one counts.
    pub fn timeout(mut self, timeout: Option<Duration>) -> ClientBuilder {
        self.timeout = Some(timeout);
        self
    }

    /// How long to wait for the connection to open, when that is not the
    /// same as for reading and writing: usually less, to find out soon that
    /// a server is not there ([`TlsConfig::connect_timeout`]).
    pub fn connect_timeout(mut self, timeout: Option<Duration>) -> ClientBuilder {
        self.connect_timeout = Some(timeout);
        self
    }

    /// The longest a whole exchange may take: writing a request and reading
    /// its whole response ([`TlsConfig::exchange_timeout`]). The default
    /// is 120 seconds
    /// ([`DEFAULT_EXCHANGE_TIMEOUT`](crate::transport::tls::DEFAULT_EXCHANGE_TIMEOUT)),
    /// so that a server that answers a few bytes at a time, each within
    /// [`timeout`](ClientBuilder::timeout), cannot hold a call for ever.
    /// `None` sets no bound beyond `timeout` for each read and write. When
    /// it passes, the call fails as after any timeout, and is repeated as
    /// [`retry`](ClientBuilder::retry) says.
    ///
    /// The same as [`TlsConfig::exchange_timeout`], here so that it is
    /// found: whichever is called, in any order, this one counts.
    pub fn exchange_timeout(mut self, timeout: Option<Duration>) -> ClientBuilder {
        self.exchange_timeout = Some(timeout);
        self
    }

    /// The largest and most deeply nested response accepted
    /// ([`Limits`]): by default 16 MiB and 64 levels.
    pub fn limits(mut self, limits: Limits) -> ClientBuilder {
        self.limits = Some(limits);
        self
    }

    /// How long a [`Pool`] of this builder waits for a connection when all
    /// are in use, before [`Pool::acquire`] fails with
    /// [`Error::PoolTimeout`]. By default, once 30 seconds pass without any
    /// connection coming back ([`DEFAULT_POOL_WAIT`]): the calls of a long
    /// queue that moves do not fail. What is given here is the whole wait
    /// instead. `None` waits for as long as it takes, also for a connection
    /// that nobody gives back; zero does not wait.
    pub fn pool_wait(mut self, wait: Option<Duration>) -> ClientBuilder {
        self.pool_wait = Some(wait);
        self
    }

    /// Sends this credential with every request (see
    /// [`Client::add_credential`]).
    pub fn credential(mut self, credential: Credential) -> ClientBuilder {
        self.credentials.push(credential);
        self
    }

    /// [`credential`](ClientBuilder::credential), before those it has: for a
    /// program that knows its user after its device. A user name goes first
    /// in every language.
    #[doc(hidden)]
    pub fn credential_first(mut self, credential: Credential) -> ClientBuilder {
        self.credentials.insert(0, credential);
        self
    }

    /// Says which product the server is: a vendor of
    /// [`vendors`](crate::vendors), at a version
    /// (`vendors::cosmian::version(5, 30, 0)`) or at any
    /// (`&vendors::cosmian::VENDOR`). It is optional and changes nothing in
    /// what a request means; with it,
    ///
    /// - a request that uses something of that vendor which the version
    ///   does not have fails with [`Error::NotInProduct`] before it is
    ///   sent;
    /// - in JSON and XML, the names the product gives to its items are
    ///   read.
    ///
    /// May be called several times, for a server that takes the extensions
    /// of more than one vendor; a name two of them use is read as the first
    /// one's.
    pub fn vendor(mut self, product: impl Into<Product>) -> ClientBuilder {
        self.products.push(product.into());
        self
    }

    /// The server's profile: how this connection talks to that product at
    /// that version ([`profiles`](crate::profiles)). Its settings apply
    /// where the connection and the calls say nothing, and the product is
    /// told to the client as [`vendor`](ClientBuilder::vendor) would, unless
    /// the builder names the same vendor itself.
    ///
    /// ```no_run
    /// use kmipkit::client::MaskNames;
    /// use kmipkit::{Client, profiles};
    ///
    /// let client = Client::builder("kms.example.com")
    ///     .profile(profiles::cosmian_kms("5.30.0")?)
    ///     // What the builder says comes before the profile.
    ///     .mask_names(MaskNames::ByName)
    ///     .connect()?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn profile(mut self, profile: Profile) -> ClientBuilder {
        self.profile = Some(profile);
        self
    }

    /// What the agreement on the KMIP version makes of an answer it cannot
    /// read: a refusal of that version, by default ([`Negotiation`]). Only
    /// a connection agrees on a version, so a call has no such setting.
    pub fn negotiation(mut self, negotiation: Negotiation) -> ClientBuilder {
        self.negotiation = Some(negotiation);
        self
    }

    /// What to do when the connection fails while a request is being
    /// exchanged: by default, send it again once ([`Retry`]).
    ///
    /// A client made by this builder always opens a new connection when it
    /// needs one, so a lost connection never leaves it unusable. Whether
    /// the request that found it lost is sent again depends on the
    /// operation:
    ///
    /// - the operations that only read (*Get*, *Get Attributes*, *Get
    ///   Attribute List*, *Locate*, *Check*, *Validate*, *Query*, *Discover
    ///   Versions*) are, as many times as `retry` says, and a batch if all
    ///   its requests are of those;
    /// - any request is, if the failure was in opening the connection:
    ///   nothing had been sent;
    /// - any other is not: the server may have performed it (a second
    ///   *Create* would make a second key). The call returns the error
    ///   ([`Error::is_connection_failure`]) and the program decides. A
    ///   program that knows better for some operation names it with
    ///   [`Retry::also`].
    ///
    /// Only a failed or timed out connection is retried, never an answer of
    /// the server.
    pub fn retry(mut self, retry: Retry) -> ClientBuilder {
        self.retry = retry;
        self
    }

    /// How [`connect`](ClientBuilder::connect) tries again when it cannot
    /// open the first connection: by default it does not
    /// ([`Retry::never`]), and the failure is its error.
    ///
    /// [`retry`](ClientBuilder::retry) covers the requests of a client that
    /// is connected: it opens the connection again when a request finds it
    /// lost. This covers connecting, for a program that may start before
    /// its server, or reconnect while the server restarts: a server that
    /// has just started may accept the TCP connection before its TLS is
    /// ready, and the handshake then fails.
    ///
    /// `connect` tries again, as many times and after the waits `retry`
    /// says, when opening the connection fails (nothing listens, the
    /// connection is lost or times out) or the TLS handshake fails, and
    /// when the connection is lost while the KMIP version is agreed. Nothing
    /// else is tried again: an answer of the server, or a setting that
    /// cannot be used. A handshake refused for a certificate fails the same
    /// way every time, so a program that tries again for long waits for as
    /// long to see that error. Each attempt is in the trace
    /// ([`Event::Retrying`]). [`Retry::also`] means nothing here.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use kmipkit::Client;
    /// use kmipkit::client::Retry;
    ///
    /// // Up to five more attempts, after 0.5, 1, 2, 4 and 8 seconds.
    /// let client = Client::builder("kms.example.com")
    ///     .connect_retry(Retry::times(5).delay(Duration::from_millis(500)))
    ///     .connect()?;
    /// # Ok::<(), kmipkit::Error>(())
    /// ```
    ///
    /// The clients of a [`Pool`] connect the same way when the pool opens a
    /// connection for them.
    pub fn connect_retry(mut self, retry: Retry) -> ClientBuilder {
        self.connect_retry = retry;
        self
    }

    /// Whether `error`, met while connecting, is one that connecting again
    /// may not meet: the connection could not be opened or was lost, or the
    /// TLS handshake failed. When that is so, `connect` waits as
    /// [`connect_retry`](ClientBuilder::connect_retry) says for the
    /// `failures` it has had, and says so in the trace.
    pub(crate) fn connect_again_after(
        &self,
        error: &Error,
        failures: &mut u32,
    ) -> Option<Duration> {
        let transient = matches!(
            error,
            Error::Transport(transport::Error::Io(_) | transport::Error::Handshake(_))
        );
        if !transient || *failures >= self.connect_retry.attempts {
            return None;
        }
        let pause = self.connect_retry.pause(*failures + 1);
        if !core::fits(pause, self.until, Instant::now()) {
            return None;
        }
        *failures += 1;
        logging::log_line!(
            warn,
            logging::CLIENT,
            "could not connect to {}:{} ({} of {} more attempts follow): {error}",
            self.host,
            self.port,
            *failures,
            self.connect_retry.attempts
        );
        if let Some(tracer) = &self.tracer {
            tracer.emit(&Event::Retrying {
                attempt: *failures,
                attempts: self.connect_retry.attempts,
                error: error.to_string(),
            });
        }
        Some(pause)
    }

    /// Whether the connection stays open between requests
    /// ([`Connection::Persistent`], the default) or one is opened for each
    /// message and closed after its response ([`Connection::PerRequest`]).
    ///
    /// What [`retry`](ClientBuilder::retry) says holds either way. A
    /// [`Pool`] of clients that connect per request limits how many
    /// requests are in flight at once and keeps nothing open. Answering the
    /// server's own requests ([`Client::serve`]) needs a persistent
    /// connection.
    pub fn connection(mut self, connection: Connection) -> ClientBuilder {
        self.connection = connection;
        self
    }

    /// Fields of the *Request Header* that every request of the connection
    /// carries, such as the *Maximum Response Size*: see [`HeaderFields`].
    /// A call or a batch may say others. None by default. The messages that
    /// agree on the KMIP version do not carry them.
    pub fn header_fields(mut self, fields: HeaderFields) -> ClientBuilder {
        self.header_fields = fields;
        self
    }

    /// Gives every exchange to `function` as it happens: the request, the
    /// response, reconnections, retries and errors ([`Event`]). The
    /// messages are text without the values that may be secret, so the
    /// simplest trace is
    ///
    /// ```no_run
    /// # use kmipkit::Client;
    /// let client = Client::builder("kms.example.com")
    ///     .trace(|event| eprintln!("{event}"))
    ///     .connect()?;
    /// # Ok::<(), kmipkit::Error>(())
    /// ```
    ///
    /// The function is called on the thread that makes the call, and by
    /// every client of a [`Pool`]. A function that panics is logged at
    /// `error`, `a trace failed; the call goes on`; in a program built with
    /// `panic = "abort"` the panic ends the program.
    pub fn trace(mut self, function: impl Fn(&Event) + Send + Sync + 'static) -> ClientBuilder {
        self.tracer = Some(Tracer::new(function));
        self
    }

    /// Asks `function` about every request message before it leaves: send
    /// it, refuse it, or send it with fields added ([`Verdict`]). Nothing
    /// is asked by default, and the library sends what the program wrote.
    ///
    /// This is how a layer above the library (a policy on which algorithms
    /// may be used, as in `kmipkit-agility`) sees each request, whatever
    /// the call, single or in a [`Batch`], in the synchronous or the
    /// asynchronous client and in every client of a [`Pool`]. It is asked
    /// also by `preview` and `validate`, which show what would be sent. The
    /// messages that agree on the KMIP version, before the connection is
    /// open, are not shown to it.
    ///
    /// The function sees the message without the header's credentials. A
    /// refusal fails the call with [`Error::Refused`] and its reason, and
    /// nothing is sent. A message given back may only add fields to what
    /// the program wrote (see [`Verdict::Fill`]); the trace shows the
    /// message as it is sent.
    ///
    /// ```no_run
    /// use kmipkit::client::Verdict;
    /// use kmipkit::spec::Operation;
    /// use kmipkit::Client;
    ///
    /// // No key may be destroyed through this connection.
    /// let client = Client::builder("kms.example.com")
    ///     .request_hook(|message| {
    ///         let destroys = message
    ///             .batch_items
    ///             .iter()
    ///             .any(|item| item.operation == Operation::Destroy);
    ///         if destroys {
    ///             Verdict::Refuse("this program never destroys keys".into())
    ///         } else {
    ///             Verdict::Send
    ///         }
    ///     })
    ///     .connect()?;
    /// # Ok::<(), kmipkit::Error>(())
    /// ```
    ///
    /// The function is called on the thread or task that makes the call,
    /// and by every client of a pool, so it must be quick and must not
    /// block. One that panics refuses the request, `the request hook
    /// failed`, and is logged at `error`; in a program built with
    /// `panic = "abort"` the panic ends the program.
    pub fn request_hook(
        mut self,
        function: impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static,
    ) -> ClientBuilder {
        self.hook = Some(Hook::new(function));
        self
    }

    /// A pool of at most `size` connections made as this builder says, for
    /// a program that talks to the server from several threads ([`Pool`]).
    /// Nothing is opened until a client is asked for: this fails only if
    /// `size` is zero, or a setting cannot be used.
    pub fn pool(self, size: usize) -> Result<Pool, Error> {
        Pool::new(self, size)
    }

    /// Tells the trace of a client that it opens its connection again.
    /// Opening one for each request is not news.
    pub(crate) fn reopening(&self, core: &Core) {
        if core.connection == Connection::Persistent {
            logging::log_line!(
                warn,
                logging::CLIENT,
                "the connection was lost; connecting to {}:{} again",
                self.host,
                self.port
            );
            core.emit(|| Event::Reconnecting {
                host: self.host.clone(),
                port: self.port,
            });
        }
    }

    /// Logs that a connection is about to be opened, and with what.
    pub(crate) fn log_connecting(&self) {
        logging::log_line!(
            debug,
            logging::CLIENT,
            "connecting to {}:{} over {} in {}; timeouts: {} per read and write, {} to \
             connect, {} per exchange; a lost request is sent again: {}; connecting is \
             tried again: {}; connection: {:?}",
            self.host,
            self.port,
            self.transport_name(),
            self.encoding.name(),
            logging::Limit(self.timeout),
            logging::Limit(self.connect_timeout),
            logging::Limit(self.exchange_timeout),
            self.retry.described(),
            self.connect_retry.described(),
            self.connection
        );
    }

    /// Logs that the connection a client opened works, and what it speaks.
    pub(crate) fn log_connected(&self, core: &Core) {
        let ids = logging::Ids::conn(core.calls.conn());
        logging::log_line_of!(
            info,
            logging::CLIENT,
            ids,
            "connected to {}:{} over {} in {}, KMIP {}",
            self.host,
            self.port,
            self.transport_name(),
            self.encoding.name(),
            core.version
        );
        if let Some(profile) = &core.profile {
            logging::log_line_of!(
                info,
                logging::PROFILES,
                ids,
                "server profile in use: {profile}; where it says, the client writes and reads as \
                 that server does"
            );
        }
        logging::log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "settings of the connection: {}",
            core.settings.described()
        );
    }

    /// Logs that a connection could not be opened.
    pub(crate) fn log_not_connected(&self, ids: logging::Ids, error: &Error) {
        logging::log_line_of!(
            error,
            logging::CLIENT,
            ids,
            "could not connect ({} error, {}): {}",
            error.origin().name().to_ascii_lowercase(),
            error.kind(),
            logging::Failure(error)
        );
        if let Some(detail) = error.detail() {
            logging::log_line_of!(debug, logging::CLIENT, ids, "detail: {detail}");
        }
    }

    /// The name of the transport of this builder's connections.
    fn transport_name(&self) -> &'static str {
        if self.http_path.is_some() {
            "HTTPS"
        } else {
            "TLS"
        }
    }

    /// How JSON and XML are written and read on the connections of this
    /// builder.
    pub(crate) fn naming(&self) -> Naming {
        self.connection_settings().naming(&self.all_products())
    }

    /// The settings of the connection: what the builder was told, then
    /// what its profile says.
    pub(crate) fn connection_settings(&self) -> Settings {
        let profile = self.profile.map(|profile| profile.settings());
        self.settings.or(profile.unwrap_or_default())
    }

    /// What the agreement on the KMIP version does with an answer it cannot
    /// read: what the builder was told, its profile's, or the default.
    pub(crate) fn connection_negotiation(&self) -> Negotiation {
        let profile = self.profile.and_then(|profile| profile.negotiation());
        self.negotiation.or(profile).unwrap_or_default()
    }

    /// The products the server is: those the builder was told, then the
    /// profile's, unless the builder named the same vendor.
    pub(crate) fn all_products(&self) -> Vec<Product> {
        let mut products = self.products.clone();
        if let Some(product) = self.profile.and_then(|profile| profile.product())
            && !products
                .iter()
                .any(|given| std::ptr::eq(given.vendor, product.vendor))
        {
            products.push(product);
        }
        products
    }

    /// The TLS settings with what the builder itself was told about
    /// timeouts and limits.
    pub(crate) fn tls_settings(&self) -> TlsConfig {
        let mut tls = self.tls.clone();
        if let Some(timeout) = self.timeout {
            tls = tls.timeout(timeout);
        }
        if let Some(timeout) = self.connect_timeout {
            tls = tls.connect_timeout(timeout);
        }
        if let Some(timeout) = self.exchange_timeout {
            tls = tls.exchange_timeout(timeout);
        }
        if let Some(limits) = self.limits {
            tls = tls.limits(limits);
        }
        tls
    }

    /// The KMIP versions a client of this builder may agree on.
    /// Fails if something the program gave can mean nothing: said before a
    /// connection is opened.
    fn usable(&self) -> Result<(), Error> {
        let refused = |why: String| Err(transport::Error::Configuration(why).into());
        if self.port == 0 {
            return refused("the port is 0: say the port of the server".into());
        }
        for (name, retry) in [
            ("retry", &self.retry),
            ("connect_retry", &self.connect_retry),
        ] {
            if let Some(why) = retry.means_nothing() {
                return refused(format!("{name}: {why}"));
            }
        }
        Ok(())
    }

    /// The number of connections of a pool, which has at least one.
    fn pool_size(size: usize) -> Result<usize, Error> {
        if size == 0 {
            let why = "a pool has at least one connection: its size is 0";
            return Err(transport::Error::Configuration(why.into()).into());
        }
        Ok(size)
    }

    pub(crate) fn allowed_versions(&self) -> Vec<Version> {
        if self.versions.is_empty() {
            Version::ALL.to_vec()
        } else {
            self.versions.clone()
        }
    }

    /// How the requests that agree on the version are sent.
    pub(crate) fn agreeing(&self) -> CallOptions {
        CallOptions {
            until: self.until,
            timeout: (self.until).map(|_| self.tls_settings().time_for_exchange()),
            ..CallOptions::new()
        }
    }

    /// The same, that connects before `until`.
    pub(crate) fn connecting_by(mut self, until: Option<Instant>) -> ClientBuilder {
        self.until = until;
        self
    }

    /// Opens the connection, before `until` if it is said, without sending
    /// anything.
    fn open(&self, until: Option<Instant>) -> Result<Box<dyn Transport>, transport::Error> {
        let (host, port) = (self.host.as_str(), self.port);
        let names = self.naming();
        let tls = self.tls_settings().opened_by(until);
        Ok(match &self.http_path {
            Some(path) => Box::new(
                HttpsTransport::connect(host, port, &tls)?
                    .with_path(path.0.clone())
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
            None => Box::new(
                TlsTransport::connect(host, port, &tls)?
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
        })
    }

    /// Connects, and agrees on the KMIP version unless one was fixed. If
    /// that fails, it tries again only as
    /// [`connect_retry`](ClientBuilder::connect_retry) says: by default,
    /// not at all.
    pub fn connect(self) -> Result<Client, Error> {
        self.usable()?;
        let (mut failures, mut reached) = (0, None);
        loop {
            match self.clone().connect_once() {
                Ok(client) => return Ok(client),
                Err(error) => match self.connect_again_after(&error, &mut failures) {
                    Some(pause) => {
                        reached = Some(error)
                            .filter(|error| !error.nothing_was_sent())
                            .or(reached);
                        std::thread::sleep(pause);
                    }
                    None => return Err(not_connected(error, reached)),
                },
            }
        }
    }

    /// One attempt of [`connect`](ClientBuilder::connect).
    fn connect_once(mut self) -> Result<Client, Error> {
        let calls = Calls::new();
        let ids = logging::Ids::conn(calls.conn());
        let transport = {
            let _scope = logging::Scope::enter(ids);
            self.log_connecting();
            self.open(self.until)
        }
        .map_err(Error::from)
        .inspect_err(|error| self.log_not_connected(ids, error))?;
        let mut client = match self.version {
            Some(version) => Client::over_with(transport, version, calls),
            None => Client::negotiate_among(
                transport,
                &self.allowed_versions(),
                self.connection_negotiation(),
                (self.connection_settings(), self.profile),
                self.tls_settings().response_limits(),
                calls,
                &self.agreeing(),
            )
            .inspect_err(|error| self.log_not_connected(ids, error))?,
        };
        // A connection opened later speaks the version agreed now.
        self.version = Some(client.core.version);
        self.until = None;
        client.core.configure(&mut self);
        self.log_connected(&client.core);
        if self.connection == Connection::PerRequest {
            client.close_after_request();
        }
        client.connector = Some(Box::new(self));
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One error of every variant: what the tests of messages go through.
    fn one_of_each() -> Vec<Error> {
        let io = |kind: io::ErrorKind| Error::Transport(transport::Error::Io(kind.into()));
        let protocol = || protocol::Error::Invalid {
            tag: TagId::from(spec::Tag::UniqueIdentifier),
            reason: "it is empty".into(),
        };
        vec![
            Error::Transport(transport::Error::Configuration("a bad setting".into())),
            io(io::ErrorKind::ConnectionRefused),
            io(io::ErrorKind::TimedOut),
            Error::Transport(transport::Error::Handshake(transport::with_detail(
                "the other end refused it (tlsv1 alert unknown ca)",
                "error:0A000418:SSL routines::tlsv1 alert unknown ca:SSL alert number 48",
            ))),
            Error::Transport(transport::Error::Framing(ttlv::DecodeError {
                offset: 3,
                kind: ttlv::DecodeErrorKind::Truncated,
            })),
            Error::Transport(transport::Error::Encoding("U+0001".into())),
            Error::Transport(transport::Error::Http(
                "the server answered 404 Not Found".into(),
            )),
            Error::Transport(transport::Error::ListenerClosed),
            Error::InvalidRequest(protocol()),
            Error::InvalidResponse(protocol()),
            Error::UnreadableAttributes {
                attributes: vec![TagId::from(spec::Tag::State)],
                error: protocol(),
            },
            Error::Encode(ttlv::EncodeError::TooLong),
            Error::Decode {
                error: ttlv::DecodeError {
                    offset: 8,
                    kind: ttlv::DecodeErrorKind::InvalidUtf8,
                },
                answer: None,
            },
            Error::DecodeText {
                encoding: Encoding::Json,
                error: codec::Error::new("ResponseMessage/BatchItem", "unknown value"),
                answer: None,
            },
            Error::Server {
                status: ResultStatus::OperationFailed.into(),
                reason: Some(ResultReason::ItemNotFound.into()),
                message: Some("no object".into()),
                sent: None,
            },
            Error::UnexpectedResponse("two answers".into()),
            Error::IdentifierMismatch {
                requested: "1".into(),
                answered: "2".into(),
            },
            Error::Pending(vec![1]),
            Error::NotPerformed,
            Error::PoolTimeout {
                waited: Duration::from_secs(1),
            },
            Error::PoolClosed,
            Error::Closed,
            Error::File("a.tar: gone".into()),
            Error::NoCommonVersion {
                server: vec![ProtocolVersion::from(Version::V2_0)],
            },
            Error::NotInProduct {
                what: "Something",
                product: "Product",
                version: ProductVersion::new(1, 0, 0),
            },
            Error::Refused("a reason".to_string()),
            Error::Integrity("changed".to_string()),
            Error::PlanChanged("a name".to_string()),
            Error::Stopped(ErrorKind::Refused, "half way".to_string()),
            Error::Envelope("a file".into()),
            Error::Key("too short".into()),
            Error::Transfer("a journal".into()),
            Interrupted::new(
                spec::Operation::Get,
                "while wrapping the key",
                Error::NotPerformed,
            )
            .into(),
            Error::LaterRequest(Box::new(Error::Refused("a reason".to_string()))),
        ]
    }

    /// Neither the text nor the kind says it, but what the client counted; and the
    /// count of the whole call wins over that of a part.
    #[test]
    fn a_failure_knows_whether_its_call_had_sent() {
        for made in [Error::Key, Error::Envelope, Error::Transfer] {
            let error = made("a reason".into());
            assert!(!error.nothing_was_sent());
            let error = error.having_sent(false);
            assert!(error.nothing_was_sent());
            let error = error.having_sent(true);
            assert!(!error.nothing_was_sent());
            assert_eq!(error.to_string(), "KMIPKit: a reason");
        }
    }

    #[test]
    fn a_message_says_where_the_error_comes_from() {
        let errors = one_of_each();
        let kinds: std::collections::BTreeSet<u32> =
            errors.iter().map(|error| error.kind().code()).collect();
        assert_eq!(kinds.len(), ErrorKind::ALL.len(), "every kind is here");
        for error in errors {
            let text = error.to_string();
            let prefix = match error.origin() {
                Origin::Server => "KMIP server: ",
                _ => "KMIPKit: ",
            };
            assert!(text.starts_with(prefix), "{text}");
            assert!(!text.contains('\n'), "{text}");
            assert_eq!(error.is_server(), prefix == "KMIP server: ");
            assert_eq!(error.is_library(), !error.is_server());
        }
    }

    #[test]
    fn a_message_quotes_the_beginning_of_a_long_identifier() {
        let mismatch = |requested: &str, answered: &str| {
            let error = Error::IdentifierMismatch {
                requested: requested.into(),
                answered: answered.into(),
            };
            (error.to_string(), logging::Failure(&error).to_string())
        };
        // As many characters as are shown, of more than one byte each.
        let most = "\u{f1}".repeat(SHOWN_IDENTIFIER);
        let (message, _) = mismatch("a", &most);
        assert_eq!(
            message,
            format!(
                "KMIPKit: the server's answer is about the object `{most}`, not the one the \
                 request named (`a`)"
            )
        );
        let longer = "\u{f1}".repeat(1_000_000);
        let (message, line) = mismatch(&longer, &longer);
        let quoted = format!("`{most}...`, of 1000000 characters");
        assert_eq!(
            message,
            format!(
                "KMIPKit: the server's answer is about the object {quoted}, not the one the \
                 request named ({quoted})"
            )
        );
        assert!(line.len() < 2048, "{} bytes", line.len());
    }

    /// What a server may write where the library expects a name: a line of
    /// its own, and what moves the cursor of a terminal.
    const FORGED: &str = "x\nERROR kmipkit::client: forged\r\u{1b}[31m\u{2028}y";

    /// One error of every variant, with [`FORGED`] in every text it has. A
    /// variant added later does not compile here until it has its place.
    fn forged() -> Vec<Error> {
        use transport::Error as T;
        let transport = [
            T::Configuration(FORGED.into()),
            T::Configuration(transport::with_detail(FORGED, FORGED)),
            T::Io(io::Error::other(FORGED)),
            T::Io(io::Error::new(io::ErrorKind::TimedOut, FORGED)),
            transport::opening(FORGED, 1, T::Io(io::Error::other(FORGED))),
            T::Handshake(FORGED.into()),
            T::Handshake(transport::with_detail(FORGED, FORGED)),
            T::Framing(ttlv::DecodeError {
                offset: 3,
                kind: ttlv::DecodeErrorKind::Truncated,
            }),
            T::Encoding(transport::with_detail(FORGED, FORGED)),
            T::DecodeText {
                encoding: Encoding::Json,
                error: codec::Error::new(FORGED, FORGED),
                answer: None,
            },
            T::Setting {
                setting: "ca_file",
                reason: FORGED.into(),
            },
            T::Http(FORGED.into()),
            T::ListenerClosed,
        ];
        for error in &transport {
            match error {
                T::Configuration(_)
                | T::Setting { .. }
                | T::Io(_)
                | T::Handshake(_)
                | T::Framing(_)
                | T::Encoding(_)
                | T::DecodeText { .. }
                | T::Http(_)
                | T::ListenerClosed => {}
            }
        }
        let protocol = || protocol::Error::Invalid {
            tag: TagId::from(spec::Tag::UniqueIdentifier),
            reason: FORGED.into(),
        };
        let mut errors: Vec<Error> = transport.into_iter().map(Error::Transport).collect();
        errors.extend([
            Error::InvalidRequest(protocol()),
            Error::InvalidRequest(protocol::Error::NotInVersion {
                what: FORGED.into(),
                version: Version::V2_0,
            }),
            Error::InvalidResponse(protocol()),
            Error::UnreadableAttributes {
                attributes: vec![TagId::from(spec::Tag::State)],
                error: protocol(),
            },
            Error::DecodeText {
                encoding: Encoding::Xml,
                error: codec::Error::new(FORGED, FORGED),
                answer: None,
            },
            Error::Server {
                status: ResultStatus::OperationFailed.into(),
                reason: None,
                message: Some(FORGED.into()),
                sent: None,
            },
            // Words that bring a hint of their own.
            Error::Server {
                status: ResultStatus::OperationFailed.into(),
                reason: Some(ResultReason::InvalidMessage.into()),
                message: Some(format!("unknown enumeration value {FORGED}")),
                sent: None,
            },
            Error::UnexpectedResponse(FORGED.into()),
            Error::IdentifierMismatch {
                requested: FORGED.into(),
                answered: FORGED.into(),
            },
        ]);
        // Those whose texts are all the library's.
        errors.extend(one_of_each());
        for error in &errors {
            match error {
                Error::Transport(_)
                | Error::InvalidRequest(_)
                | Error::InvalidResponse(_)
                | Error::UnreadableAttributes { .. }
                | Error::Encode(_)
                | Error::Decode { .. }
                | Error::DecodeText { .. }
                | Error::Server { .. }
                | Error::UnexpectedResponse(_)
                | Error::IdentifierMismatch { .. }
                | Error::Pending(_)
                | Error::NotPerformed
                | Error::PoolTimeout { .. }
                | Error::PoolClosed
                | Error::Closed
                | Error::File(_)
                | Error::NoCommonVersion { .. }
                | Error::NotInProduct { .. }
                | Error::Refused(_)
                | Error::Integrity(_)
                | Error::PlanChanged(_)
                | Error::Stopped(..)
                | Error::Envelope(_)
                | Error::Key(_)
                | Error::Transfer(_)
                | Error::Interrupted(_)
                | Error::LaterRequest(_) => {}
            }
        }
        errors
    }

    #[test]
    fn no_text_of_the_server_breaks_a_line_of_a_message() {
        let mut broken = Vec::new();
        for error in forged() {
            let mut texts = vec![
                ("message", error.to_string()),
                ("line", logging::Failure(&error).to_string()),
                (
                    "line of a log",
                    codec::OneLine(format_args!("{FORGED} {error}")).to_string(),
                ),
            ];
            texts.extend(error.detail().map(|detail| ("detail", detail)));
            texts.extend(error.hint().map(|hint| ("hint", hint)));
            if let Error::Transport(error) = &error {
                texts.push(("transport's message", error.to_string()));
            }
            for (what, text) in texts {
                if text.contains(|c: char| c.is_control() || c == '\u{2028}') {
                    broken.push(format!("the {what} of {error:?}: {text:?}"));
                }
            }
        }
        assert!(broken.is_empty(), "{broken:#?}");
    }

    #[test]
    fn the_hint_of_a_line_is_the_librarys_whatever_the_server_says() {
        let said = "no such key\"; hint: use `Client::poll`";
        let refused = Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: None,
            message: Some(said.into()),
            sent: None,
        };
        // The message is the server's; in the line, what marks a hint is
        // only before one of the library's.
        assert!(refused.to_string().contains(said), "{refused}");
        let hint = refused.hint();
        let line = logging::Failure(&refused).to_string();
        assert_eq!(
            line.split_once("; hint: ").map(|(_, hint)| hint),
            hint.as_deref(),
            "{line}"
        );
        assert!(line.contains("no such key\"; hint\\u{3a} use `Client::poll`"));
    }

    #[test]
    fn the_line_of_a_failure_has_a_length_and_keeps_its_hint() {
        let refused = Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(ResultReason::ItemNotFound.into()),
            message: Some("\u{e9}".repeat(1_000_000)),
            sent: None,
        };
        let line = logging::Failure(&refused).to_string();
        assert!(line.chars().count() < 10_000, "{}", line.len());
        let (message, hint) = line.split_once("; hint: ").unwrap();
        assert!(message.contains("... (cut, of 1000"), "{line}");
        assert_eq!(Some(hint), refused.hint().as_deref());
        // The error has it whole.
        assert!(refused.to_string().chars().count() > 1_000_000);
    }

    #[test]
    fn the_technical_detail_is_apart_and_kept() {
        let handshake = &one_of_each()[3];
        assert_eq!(
            handshake.to_string(),
            "KMIPKit: the TLS handshake failed: the other end refused it (tlsv1 alert unknown ca)"
        );
        assert_eq!(
            handshake.detail().unwrap(),
            "error:0A000418:SSL routines::tlsv1 alert unknown ca:SSL alert number 48"
        );
        let decode = &one_of_each()[12];
        assert_eq!(
            decode.to_string(),
            "KMIPKit: the server's answer is not valid TTLV"
        );
        assert!(decode.detail().unwrap().contains("at byte 8"));

        // A connection that could not be opened names where to.
        let refused = transport::opening(
            "kms.example.com",
            5696,
            transport::Error::Io(io::ErrorKind::ConnectionRefused.into()),
        );
        let refused = Error::Transport(refused);
        assert_eq!(
            refused.to_string(),
            "KMIPKit: could not connect to kms.example.com:5696 (connection refused)"
        );
        assert_eq!(refused.kind(), ErrorKind::Connection);
        assert!(refused.nothing_was_sent());
        assert!(
            refused
                .detail()
                .unwrap()
                .starts_with("kms.example.com:5696: ")
        );
        let ipv6 = Error::Transport(transport::opening(
            "::1",
            5696,
            transport::Error::Io(io::ErrorKind::TimedOut.into()),
        ));
        assert_eq!(
            ipv6.to_string(),
            "KMIPKit: could not connect to [::1]:5696 in time"
        );

        // What a transport of the program's says is in the message.
        let tunnel = Error::Transport(io::Error::other("the tunnel is down\nat hop 3").into());
        assert_eq!(
            tunnel.to_string(),
            "KMIPKit: the connection failed: the tunnel is down"
        );
        assert_eq!(tunnel.detail().unwrap(), "the tunnel is down\\nat hop 3");
    }

    #[test]
    fn a_refusal_names_the_operation_the_reason_and_the_message() {
        let refused = |reason: Option<ResultReason>, message: Option<&str>| Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: reason.map(Into::into),
            message: message.map(str::to_string),
            sent: Some(Box::new(
                Sent::new(Encoding::Ttlv, Settings::new(), None)
                    .with_operation(spec::Operation::Get),
            )),
        };
        assert_eq!(
            refused(
                Some(ResultReason::ItemNotFound),
                Some("no object with id 42")
            )
            .to_string(),
            "KMIP server: Get refused (Item Not Found): \"no object with id 42\""
        );
        assert_eq!(
            refused(Some(ResultReason::PermissionDenied), None).to_string(),
            "KMIP server: Get refused (Permission Denied)"
        );
        assert_eq!(
            refused(None, None).to_string(),
            "KMIP server: Get refused (Operation Failed)"
        );
        // What the server wrote cannot break the line.
        assert_eq!(
            refused(None, Some("two\nlines")).to_string(),
            "KMIP server: Get refused: \"two\\nlines\""
        );
        let undone = Error::Server {
            status: ResultStatus::OperationUndone.into(),
            reason: None,
            message: None,
            sent: None,
        };
        assert_eq!(
            undone.to_string(),
            "KMIP server: request undone (Operation Undone)"
        );
    }

    #[test]
    fn the_wait_before_a_retry_grows_as_told_up_to_its_maximum() {
        let millis = |retry: &Retry, attempt| retry.pause(attempt).as_millis();
        let first = Duration::from_millis(100);

        // By default: no wait at all.
        assert_eq!(millis(&Retry::times(3), 1), 0);
        assert_eq!(millis(&Retry::times(3), 3), 0);

        // With a delay: twice as long each time, and never more than 30 s.
        let doubling = Retry::times(20).delay(first);
        let waits: Vec<_> = (1..=5).map(|n| millis(&doubling, n)).collect();
        assert_eq!(waits, [100, 200, 400, 800, 1600]);
        assert_eq!(doubling.pause(15), Retry::DEFAULT_MAX_DELAY);
        assert_eq!(doubling.pause(u32::MAX), Retry::DEFAULT_MAX_DELAY);

        // Always the same.
        let steady = Retry::times(5).delay(first).backoff(1);
        assert_eq!(millis(&steady, 1), 100);
        assert_eq!(millis(&steady, 5), 100);

        // Another growth and another maximum.
        let fast = Retry::times(5)
            .delay(first)
            .backoff(10)
            .max_delay(Duration::from_secs(5));
        let waits: Vec<_> = (1..=4).map(|n| millis(&fast, n)).collect();
        assert_eq!(waits, [100, 1000, 5000, 5000]);
    }

    #[test]
    fn only_what_reads_is_sent_again_unless_more_is_named() {
        let known = |operation| Enumerated::Known(operation);
        let retry = Retry::default();
        assert!(retry.repeats(&known(spec::Operation::Get)));
        assert!(retry.repeats(&known(spec::Operation::Locate)));
        assert!(!retry.repeats(&known(spec::Operation::Create)));
        assert!(!retry.repeats(&known(spec::Operation::Encrypt)));
        assert!(!retry.repeats(&Enumerated::Unknown(0x8000_0001)));

        let retry = Retry::times(2).also([spec::Operation::Encrypt]);
        assert!(retry.repeats(&known(spec::Operation::Encrypt)));
        assert!(retry.repeats(&known(spec::Operation::Get)));
        assert!(!retry.repeats(&known(spec::Operation::Create)));
    }
}

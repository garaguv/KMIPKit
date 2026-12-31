//! Connections: the options of one, the client, the pool, and a transport
//! of the caller's own.

use std::ffi::{CString, c_char, c_void};
use std::io;
use std::ptr;
use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

use kmipkit::client::{
    ClientBuilder, Connection, EnumerationNames, ErrorKind, Event, ExtensionNames, HeaderFields,
    IdentifierCheck, JsonDateTimes, JsonNumbers, MaskNames, Negotiation, Pool, PooledClient, Retry,
    Settings, StructureTypes, TagNames, TextReading, TimeStamp, ToldTurn, Turn,
    UnreadableAttributes, Verdict, XmlNamespace,
};
use kmipkit::codec::Naming;
use kmipkit::profiles;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::spec::{self, Enumeration};
use kmipkit::transport::tls::{TlsConfig, TlsDetails, TlsVersion};
use kmipkit::transport::{self, Encoding, Received, Responder, Transport};
use kmipkit::ttlv::{self, DecodeError, Limits, TagId};
use kmipkit::vendors::{self, Product, ProductVersion, Vendor};
use kmipkit::{Client, Secret, Version};

use crate::item::{self, kmip_item, kmip_naming};
use crate::memory::{self, kmip_bytes, kmip_list};
use crate::parts::{self, Lent};
use crate::relay::{KMIP_LOADED_PROFILE, KMIP_LOADED_VENDOR, also_loaded};
use crate::status::{
    Failure, guard, guard_pointer, guard_value, guard_void, kmip_error, kmip_status,
};

/// A connection to a server (or one lent by a pool). Used by one thread at
/// a time, but for `kmip_client_version` and `kmip_batch_new`, which any thread
/// may call, also while another uses it.
pub struct kmip_client {
    /// That of `client`, which does not change: what is read without it.
    version: Version,
    client: Connected,
    /// That of the last data in parts, whose stream may be open (`kmip_parts_new`).
    lent: Option<Lent>,
}

impl Drop for kmip_client {
    fn drop(&mut self) {
        // A part under way ends first; what comes after finds no client.
        if let Some(lent) = &self.lent {
            parts::close(lent);
        }
    }
}

enum Connected {
    /// The caller's own.
    Own(Box<Client>),
    /// One of a pool, which gets it back when it is freed.
    Pooled(Box<PooledClient>),
}

impl kmip_client {
    fn own(client: Client) -> Self {
        Self {
            version: client.version(),
            client: Connected::Own(Box::new(client)),
            lent: None,
        }
    }

    fn pooled(client: PooledClient) -> Self {
        Self {
            version: client.version(),
            client: Connected::Pooled(Box::new(client)),
            lent: None,
        }
    }

    /// The client behind a pointer of the caller, to send with it: an error if data in
    /// parts goes through it.
    ///
    /// # Safety
    /// `client` is null or a client this library returned, not freed and
    /// not in use by another thread.
    pub(crate) unsafe fn of<'a>(client: *mut kmip_client) -> Result<&'a mut Client, Failure> {
        // SAFETY: the caller's promise. Only of this field.
        let lent = (!client.is_null()).then(|| unsafe { &(*client).lent });
        if lent.is_some_and(|lent| lent.as_ref().is_some_and(parts::is_open)) {
            return Err(Failure::argument(
                "data in parts goes through this client: finish it, or free it, before the \
                 client sends anything else",
            ));
        }
        // SAFETY: the caller's promise.
        unsafe { kmip_client::of_stream(client) }
    }

    /// The parts of `lent` go through the client.
    ///
    /// # Safety
    /// `client` is a client of the caller that `of` gave.
    pub(crate) unsafe fn lend(client: *mut kmip_client, lent: &Lent) {
        // SAFETY: the caller's promise.
        unsafe { (*client).lent = Some(Lent::clone(lent)) };
    }

    /// The client behind a pointer of the caller, for what sends nothing, and for the
    /// data in parts itself.
    ///
    /// # Safety
    /// As [`kmip_client::of`]; and nobody else uses it, as the cell of the parts says.
    pub(crate) unsafe fn of_stream<'a>(
        client: *mut kmip_client,
    ) -> Result<&'a mut Client, Failure> {
        if client.is_null() {
            return Err(Failure::argument("client is required"));
        }
        // SAFETY: the caller's promise. Only of this field: another thread may
        // be reading the other.
        match unsafe { &mut (*client).client } {
            Connected::Own(client) => Ok(client),
            Connected::Pooled(client) => Ok(client),
        }
    }

    /// The version of KMIP it speaks, if it is not null.
    ///
    /// # Safety
    /// `client` is null or a client this library returned, not freed.
    pub(crate) unsafe fn version_of(client: *const kmip_client) -> Option<Version> {
        // SAFETY: the caller's promise. Only this field, which is never written.
        (!client.is_null()).then(|| unsafe { (*client).version })
    }
}

/// When to send a request again after the connection failed.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_retry {
    /// `sizeof` this structure, from its `_INIT` macro: the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// How many times more, at most. 0: never; with any other field given it is
    /// refused, with `KMIP_STATUS_INVALID_ARGUMENT`.
    pub attempts: u32,
    /// How long to wait before the first, in milliseconds.
    pub delay_ms: u64,
    /// By how much the wait is multiplied each time. 0: the default, 2.
    pub backoff: u32,
    /// The longest wait, in milliseconds. 0: the default, 30 s.
    pub max_delay_ms: u64,
    /// Operations (`KMIP_OPERATION_*`) to repeat besides the ones that
    /// only read.
    pub also: kmip_list<u32>,
}

/// Fields of the *Request Header* that only a program can say, for every
/// request of a connection (`kmip_options.header_fields`) or for one call or
/// batch (`kmip_call.header_fields`), whose fields come before the
/// connection's one by one. The library writes none by itself, but the *Time
/// Stamp* of a *Put* or a *Notify*. The rest of the header is not the
/// program's: the version, the credentials and the number of requests are the
/// library's to write.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_header_fields {
    /// `sizeof(kmip_header_fields)`: set by `KMIP_HEADER_FIELDS_INIT`.
    pub size: usize,
    /// *Maximum Response Size*: the most bytes of TTLV the program is able
    /// to receive in the response. A server that would answer with more
    /// refuses instead, with *Response Too Large*
    /// (`KMIP_RESULT_REASON_RESPONSE_TOO_LARGE`). It is never said from
    /// `kmip_options.max_message_size`, which is what the library reads and
    /// not what the server writes. 0: not said.
    pub maximum_response_size: i32,
    /// *Attestation Capable Indicator*: whether the client is able to
    /// produce an attestation, should the server ask for one. Null: not
    /// said.
    pub attestation_capable: *const bool,
    /// *Attestation Type* (`KMIP_ATTESTATION_TYPE_*`): the kinds of
    /// attestation the client supports. Empty: not said.
    pub attestation_types: kmip_list<u32>,
    /// *Server Correlation Value*: the text a server gave for its logs, in a
    /// request that goes with an earlier answer of it. Null: not said.
    pub server_correlation_value: *const c_char,
    /// `KMIP_TIME_STAMP_*`: whether the header has a *Time Stamp*. 0: not
    /// said, which is none but in a *Put* or a *Notify*, where KMIP requires
    /// it.
    pub time_stamp: u32,
    /// The time of `KMIP_TIME_STAMP_AT`, in seconds since the Unix epoch.
    pub time_stamp_at: i64,
}

/// The header has no *Time Stamp*.
pub const KMIP_TIME_STAMP_OMITTED: u32 = 1;
/// The *Time Stamp* is the time of this machine when the message is made.
pub const KMIP_TIME_STAMP_NOW: u32 = 2;
/// The *Time Stamp* is `time_stamp_at`.
pub const KMIP_TIME_STAMP_AT: u32 = 3;

/// The header fields of a call or of the options; none if null.
///
/// # Safety
/// `given` is null or points to a `kmip_header_fields` that keeps the rules
/// of the header.
pub(crate) unsafe fn header_fields_of(
    given: *const kmip_header_fields,
) -> Result<HeaderFields, Failure> {
    let mut fields = HeaderFields::new();
    if given.is_null() {
        return Ok(fields);
    }
    let at = |failure: Failure| failure.at("header_fields");
    // SAFETY: the caller's promise.
    let given = unsafe { memory::sized(given) }.map_err(at)?;
    if given.maximum_response_size != 0 {
        fields = fields.maximum_response_size(given.maximum_response_size);
    }
    // SAFETY: null or a value of the caller.
    fields.attestation_capable = unsafe { given.attestation_capable.as_ref() }.copied();
    // SAFETY: a list of the caller.
    for number in unsafe { given.attestation_types.values() }
        .map_err(|failure| failure.at("attestation_types"))
        .map_err(at)?
    {
        fields = fields.attestation_type(Enumerated::from_value(*number));
    }
    // SAFETY: null or C text of the caller.
    fields.server_correlation_value =
        unsafe { memory::text(given.server_correlation_value) }.map_err(at)?;
    fields.time_stamp = match given.time_stamp {
        0 => None,
        KMIP_TIME_STAMP_OMITTED => Some(TimeStamp::Omitted),
        KMIP_TIME_STAMP_NOW => Some(TimeStamp::Now),
        KMIP_TIME_STAMP_AT => Some(TimeStamp::At(given.time_stamp_at)),
        _ => {
            return Err(Failure::argument(
                "header_fields.time_stamp is not one of KMIP_TIME_STAMP_*",
            ));
        }
    };
    Ok(fields)
}

/// A product of a vendor the server is, so that its extensions have names.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_vendor {
    /// `sizeof` this structure, from its `_INIT` macro (each element of a list
    /// too, alike): the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// The product: `"Cosmian KMS"`, or its first word.
    pub product: *const c_char,
    /// Whether the version below is given.
    pub versioned: bool,
    /// The version of the product.
    pub major: u16,
    /// The version of the product.
    pub minor: u16,
    /// The version of the product.
    pub patch: u16,
}

/// What a client does, told to the trace function. The library makes it
/// and lends it for the call; a later release may add fields at its end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_event {
    /// `sizeof(kmip_event)` of the library that made it: a field that does
    /// not fit in it is not there (a program built with a newer header than
    /// the library reads a field only if `offsetof` it is below `size`).
    pub size: usize,
    /// `KMIP_EVENT_*`.
    pub kind: u32,
    /// The event as text for a log: what Rust's trace prints. Its first
    /// line says what happened; a request or a response follows on the next
    /// lines, and a hint on a line of its own.
    pub text: *const c_char,
    /// The message sent or received, as text for a person (secrets masked).
    pub message: *const c_char,
    /// How long the server took, in microseconds (`KMIP_EVENT_RESPONSE`).
    pub elapsed_us: u64,
    /// Where it connects again (`KMIP_EVENT_RECONNECTING`).
    pub host: *const c_char,
    /// Where it connects again.
    pub port: u16,
    /// Which attempt this is (`KMIP_EVENT_RETRYING`).
    pub attempt: u32,
    /// How many attempts there may be.
    pub attempts: u32,
    /// The error (`KMIP_EVENT_RETRYING`, `KMIP_EVENT_FAILED`).
    pub error: *const c_char,
    /// What may fix it (`KMIP_EVENT_FAILED`), or null.
    pub hint: *const c_char,
    /// The operation of the call, as KMIP names it, `Batch` for a batch,
    /// `Message` for a message already encoded (`KMIP_EVENT_CALL`). From 1.2.0
    /// on.
    pub operation: *const c_char,
    /// How long the whole call took (`KMIP_EVENT_CALL`), or how long it
    /// waited for a connection (`KMIP_EVENT_POOL_WAITED`), in microseconds.
    /// From 1.2.0 on.
    pub duration_us: u64,
    /// `KMIP_STATUS_*`, the kind of error the call failed with; 0 if it
    /// succeeded (`KMIP_EVENT_CALL`). From 1.2.0 on.
    pub error_kind: u32,
    /// The server's *Result Reason* as KMIP names it (`Item Not Found`),
    /// or null (`KMIP_EVENT_CALL`). From 1.2.0 on.
    pub result_reason: *const c_char,
    /// The request of an asynchronous pool the event is of: the `user`
    /// given with its completion function (`kmip_async_send`,
    /// `kmip_async_batch_send`...), in every event of that request, its
    /// wait for a connection included. Null in the events of a client,
    /// which the thread that makes the call is told. What the program keeps
    /// by that `user` until the completion function is called says which
    /// request it was: where it was made, and under which span. From 1.4.0
    /// on.
    pub call_user: *mut c_void,
    /// Of a call that was cancelled (`KMIP_EVENT_CALL`, with an `error_kind` of
    /// `KMIP_STATUS_CANCELLED`): whether it is certain that nothing of it was
    /// sent, as `kmip_error_nothing_was_sent` says of its error. False: the
    /// server may have done it. In every other event it is false, and says
    /// nothing. From 1.6.0 on.
    pub nothing_was_sent: bool,
}

/// The trace function: called with the `trace_user` given with it and an
/// event that lives only during the call, by the thread that uses the
/// client. The clients of a pool each call it, perhaps at the same time;
/// those of an asynchronous pool call it on the thread of the pool. The
/// function and its `user` must stay valid as long as the client or the
/// pool they were given to; `kmip_async_pool_set_trace` says when those it
/// replaces are no longer used.
pub type kmip_trace_function = Option<unsafe extern "C" fn(*mut c_void, *const kmip_event)>;

/// What a request hook says of a request message, lent to the hook for its
/// call: the message is sent as it is unless the hook calls
/// `kmip_verdict_refuse` or `kmip_verdict_fill` on it
/// (`kmip_request_hook_answered` is for a hook that must say it).
pub struct kmip_verdict {
    said: Verdict,
}

/// A request hook: asked about every request message before it leaves,
/// with the `request_hook_user` given with it, the message in TTLV
/// (without the credentials of its header; the bytes live only during the
/// call), and the verdict to fill. It is not asked about the messages that
/// agree on the KMIP version. It is called by the thread that makes the
/// call; the clients of a pool each call it, perhaps at the same time, and
/// those of an asynchronous pool call it on the thread of the pool, except
/// `kmip_async_request_validate` and `kmip_async_request_preview`, which call
/// it on the thread that calls them, perhaps at the same time. So it must be
/// quick, must not block, and must lock what it shares. The function and its
/// `user` must stay valid as long as the client or the pool they were
/// given to; `kmip_async_pool_set_request_hook` says when those it replaces
/// are no longer used. `kmipkit-agility` gives one; a program can write its own.
pub type kmip_request_hook =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut kmip_verdict)>;

/// Everything that can be said of a connection. Only `host` is required:
/// what is zero or null is the default of the library.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_options {
    /// `sizeof(kmip_options)`: set by `KMIP_OPTIONS_INIT`.
    pub size: usize,
    /// The server: a name, an IPv4 address or an IPv6 address without
    /// brackets, never with a port (`port`).
    pub host: *const c_char,
    /// Its port. 0: 5696.
    pub port: u16,
    /// A file with the CA certificates to trust, in PEM.
    pub ca_file: *const c_char,
    /// The same, in memory.
    pub ca_pem: kmip_bytes,
    /// The client's certificate (and its chain), a PEM file.
    pub certificate_file: *const c_char,
    /// The client's private key, a PEM file. If it is encrypted,
    /// `key_passphrase` is required.
    pub key_file: *const c_char,
    /// The client's certificate, in memory.
    pub certificate_pem: kmip_bytes,
    /// The client's private key, in memory.
    pub key_pem: kmip_bytes,
    /// The client's certificate and key as a PKCS #12 archive.
    pub pkcs12: kmip_bytes,
    /// The password of the archive.
    pub pkcs12_password: *const c_char,
    /// The name the server's certificate must have, if not `host` (an IPv6
    /// `host` without its zone).
    pub server_name: *const c_char,
    /// Do not verify the server's certificate. For tests only.
    pub insecure_skip_verification: bool,
    /// The TLS 1.2 ciphers, in OpenSSL's syntax.
    pub cipher_list: *const c_char,
    /// The TLS 1.3 cipher suites, in OpenSSL's syntax.
    pub cipher_suites: *const c_char,
    /// `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. 0: TLS 1.2.
    pub minimum_tls_version: u32,
    /// Send the messages in HTTPS POST requests instead of over TLS.
    pub https: bool,
    /// The path of those requests: it turns `https` on by itself. Null: `/kmip`.
    pub https_path: *const c_char,
    /// `KMIP_ENCODING_*`. 0: TTLV.
    pub encoding: u32,
    /// The versions of KMIP to agree on with the server (`KMIP_VERSION_*`),
    /// which is asked which of them it has, also if there is one. None: every
    /// one of the library. `version` asks nothing.
    pub versions: kmip_list<u32>,
    /// How long to wait for each read and each write (writing a request, each
    /// part of reading its response), for the whole TLS handshake, and for the
    /// connection to open unless `connect_timeout_ms` is set, in milliseconds. A
    /// limit on each wait, not on a whole call. 0: the default, 30 seconds;
    /// negative: for ever.
    pub timeout_ms: i64,
    /// How long to wait for the connection to open (each address of the
    /// host is given this long), in milliseconds; then `timeout_ms` applies.
    /// 0: the default, as long as `timeout_ms` says; negative: for ever.
    pub connect_timeout_ms: i64,
    /// The largest message accepted, in bytes. 0: the default, 16 MiB.
    pub max_message_size: usize,
    /// The deepest nesting accepted. 0: the default, 64 levels. At most
    /// 128: more is taken as 128, so that no message can overflow the stack
    /// of the thread that reads it.
    pub max_depth: usize,
    /// How long a pool makes a caller wait for a connection, in
    /// milliseconds. 0: until 30 seconds pass without any coming back;
    /// negative: for as long as it takes. `KMIP_NO_WAIT`, from 1.5.0 on: it
    /// does not wait, and fails at once.
    pub pool_wait_ms: i64,
    /// *Username* of a credential sent with every request.
    pub username: *const c_char,
    /// Its *Password*.
    pub password: *const c_char,
    /// The products the server is.
    pub vendors: kmip_list<kmip_vendor>,
    /// `KMIP_EXTENSION_NAMES_*`.
    pub extension_names: u32,
    /// `KMIP_ENUMERATION_NAMES_*`.
    pub enumeration_names: u32,
    /// `KMIP_UNREADABLE_ATTRIBUTES_*`.
    pub unreadable_attributes: u32,
    /// When to send again. Null: once, the operations that only read.
    pub retry: *const kmip_retry,
    /// `KMIP_CONNECTION_*`.
    pub connection: u32,
    /// A function told what the client does.
    pub trace: kmip_trace_function,
    /// What that function is given as its first argument.
    pub trace_user: *mut c_void,
    /// The passphrase of the private key of `key_file` or `key_pem`, if it
    /// is encrypted. Null, the default: an encrypted key fails with
    /// `KMIP_STATUS_CONFIGURATION`; the library never asks for it on the
    /// terminal. A PKCS #12 archive has `pkcs12_password` instead.
    pub key_passphrase: *const c_char,
    /// `KMIP_TAG_NAMES_*`: how the tags of KMIP are written in JSON and
    /// XML. 0: what the profile says, or by name.
    pub tag_names: u32,
    /// `KMIP_MASK_NAMES_*`: how masks are written in JSON and XML. 0: what
    /// the profile says, or by the names of their bits.
    pub mask_names: u32,
    /// `KMIP_JSON_NUMBERS_*`: how numbers are written in JSON. 0: what the
    /// profile says, or as JSON numbers.
    pub json_numbers: u32,
    /// `KMIP_JSON_DATE_TIMES_*`: how Date-Time values are written in JSON.
    /// 0: what the profile says, or as text.
    pub json_date_times: u32,
    /// `KMIP_STRUCTURE_TYPES_*`: whether structures are written with their
    /// type in JSON and XML. 0: what the profile says, or without.
    pub structure_types: u32,
    /// `KMIP_XML_NAMESPACE_*`: whether an XML message is in KMIP's
    /// namespace. 0: what the profile says, or not.
    pub xml_namespace: u32,
    /// `KMIP_TEXT_READING_*`: how strictly a response in JSON or XML is
    /// read. 0: what the profile says, or leniently.
    pub text_reading: u32,
    /// `KMIP_NEGOTIATION_*`: what the agreement on the version of KMIP
    /// makes of an answer it cannot read. 0: what the profile says, or a
    /// refusal of that version.
    pub negotiation: u32,
    /// The server's profile: the product (`"Cosmian KMS"`), with
    /// `profile_version`. Its settings apply where these options say
    /// nothing (0), and the product is told as `vendors` would. Null: no
    /// profile, the standard. See `kmip_profile_check`.
    pub profile_product: *const c_char,
    /// The version of the product of `profile_product`: `"5.30.0"`. A
    /// version the profile was not prepared for fails with
    /// `KMIP_STATUS_INVALID_ARGUMENT`, naming the versions it knows.
    pub profile_version: *const c_char,
    /// Keeps the start of an answer that arrived whole and cannot be read
    /// (TTLV that is not valid, JSON or XML that is not KMIP) in the error,
    /// where `kmip_error_unread_answer` gives it: up to this many bytes
    /// (never more than `KMIP_UNREAD_ANSWER_MAX`, 1 MiB). 0, the default,
    /// or negative: nothing, unless a call (`kmip_call`) says otherwise; no
    /// profile sets it. The answer can hold secrets (keys, passwords): for
    /// diagnosing a server only.
    pub keep_unread_answer: i64,
    /// How `kmip_connect` tries again when it cannot open the first
    /// connection (nothing listens yet, the TLS handshake fails, the
    /// connection is lost while the version is agreed), and how long it
    /// waits before each attempt; `also` means nothing here. Null, the
    /// default: it does not try again, and the failure is its error. A
    /// pool's clients connect the same way. `retry` covers the requests of
    /// a client that is connected.
    pub connect_retry: *const kmip_retry,
    /// The longest a whole exchange may take, in milliseconds: writing a
    /// request and reading its whole response. 0: the default, 120 seconds,
    /// so that a server that answers a few bytes at a time, each within
    /// `timeout_ms`, cannot hold a call for ever. Negative: no bound beyond
    /// `timeout_ms` for each read and write. When it passes, the call fails
    /// with `KMIP_STATUS_TIMEOUT`, and is sent again as `retry` says.
    pub exchange_timeout_ms: i64,
    /// `KMIP_IDENTIFIER_CHECK_*`: whether a response must be about the
    /// object its request named. 0: the default, it must; no profile sets
    /// it.
    pub identifier_check: u32,
    /// `KMIP_TLS_1_2` or `KMIP_TLS_1_3`: the newest TLS offered, to see
    /// whether a server accepts an older one. 0: the newest OpenSSL has.
    /// Older than `minimum_tls_version` fails with
    /// `KMIP_STATUS_CONFIGURATION` when connecting.
    pub maximum_tls_version: u32,
    /// A function asked about every request message before it leaves: to
    /// send it, refuse it (the call fails with `KMIP_STATUS_REFUSED` and
    /// nothing is sent) or send it with fields added. Null, the default:
    /// nothing is asked, and what the program wrote is sent. Every client
    /// of a pool asks it. See `kmip_request_hook`.
    pub request_hook: kmip_request_hook,
    /// What that function is given as its first argument.
    pub request_hook_user: *mut c_void,
    /// The key exchange groups to offer, in order of preference, in
    /// OpenSSL's syntax: `"X25519MLKEM768:x25519"`. Null: OpenSSL's list.
    /// A hybrid post-quantum group needs OpenSSL 3.5 or later; one this
    /// OpenSSL does not have fails with `KMIP_STATUS_CONFIGURATION` when
    /// connecting. `kmip_client_copy_tls_detail` says which one TLS agreed
    /// on.
    pub groups: *const c_char,
    /// More credentials sent with every request, after that of `username`:
    /// *Credential* structures built with `kmip_item_*`, of any type
    /// (device, attestation, one-time password, ticket...). Every
    /// connection has them: those of a pool, synchronous or asynchronous,
    /// and those opened again. They are copied, and the copies erased when
    /// freed; the caller frees its items. One that is not a credential of
    /// any version of `versions` fails with `KMIP_STATUS_INVALID_ARGUMENT`.
    pub credentials: kmip_list<*const kmip_item>,
    /// Fields of the header of every request, but those that agree on the
    /// version. Null: none. It is copied.
    pub header_fields: *const kmip_header_fields,
    /// The signature algorithms of the TLS handshake, in order of
    /// preference, by the names OpenSSL gives them:
    /// `"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"`. They are those the
    /// server may sign with, and those this client signs with if it has a
    /// certificate; TLS announces them for the signatures of the
    /// certificates too. Null: OpenSSL's list. `mldsa87` and its like need
    /// OpenSSL 3.5 or later; a name this OpenSSL does not have fails with
    /// `KMIP_STATUS_CONFIGURATION` when connecting, and the message says
    /// which.
    pub signature_algorithms: *const c_char,
    /// A PEM file with the certificate revocation lists (CRL) that say
    /// whether the server's certificate, or one of its chain, was revoked:
    /// one of each authority of the chain, the root's included, one after
    /// another. Null: nothing is checked. With a file, a certificate that
    /// was revoked does not connect, and neither does one whose authority
    /// has no list in it, or one out of date or signed by somebody else. The file
    /// is read again for each connection that is opened; the library never
    /// downloads a list. A file that cannot be read, or that has no list, or
    /// something else in PEM, fails with `KMIP_STATUS_CONFIGURATION` when connecting. With
    /// `insecure_skip_verification` nothing is checked.
    pub crl_file: *const c_char,
    /// The version of KMIP to speak (`KMIP_VERSION_*`), without asking the
    /// server whether it has it: one that does not refuses the first request.
    /// 0: one of `versions` is agreed on. With this, `versions` does nothing.
    /// From 1.5.0 on.
    pub version: u32,
    /// More files with certificate authorities, in PEM: those of all of them, of
    /// `ca_file` and of `ca_pem` are trusted. None by default. A null text in the
    /// list is refused. From 1.5.0 on.
    pub ca_files: kmip_list<*const c_char>,
    /// The revocation lists of `crl_file` as PEM bytes: one or several, one after
    /// another. With `crl_file` too, the lists of both count. They are those of
    /// the client, or of the pool, for as long as it lives: with new ones the program
    /// makes another. From 1.5.0 on.
    pub crl_pem: kmip_bytes,
    /// The most items a message may have, counting each structure and each
    /// field: an item takes 8 bytes of a message and up to some 180 of memory
    /// once it is read. 0: the default, 262,144, or one for each 64 bytes of
    /// `max_message_size` if that is more. From 1.6.0 on.
    pub max_message_items: usize,
    /// Make a whole TLS handshake for every connection. false: the
    /// connections of a client, or of a pool, after the first offer the server a
    /// TLS session of the ones before, for five minutes at most, and the
    /// handshake is shorter. A session is only for the same server and these
    /// same options, and with a list of revoked certificates none is offered. From
    /// 1.6.0 on.
    pub disable_tls_session_reuse: bool,
    /// Look for the name of the server only in the *Subject Alternative Name*
    /// of its certificate, as RFC 9525 asks. `false`: a certificate that has no
    /// host name there is taken by its *Common Name*. With it, such a certificate
    /// fails with `KMIP_STATUS_TLS`, and the message says so. From 1.6.0 on.
    pub require_subject_alt_name: bool,
    /// More files with revocation lists, in PEM, each read again when the client
    /// connects: those of all of them, of `crl_file` and of `crl_pem` count. None by
    /// default. A null text in the list is refused. From 1.6.0 on.
    pub crl_files: kmip_list<*const c_char>,
}

/// KMIP 2.0.
pub const KMIP_VERSION_2_0: u32 = 0x0200;
/// KMIP 2.1.
pub const KMIP_VERSION_2_1: u32 = 0x0201;
/// KMIP 3.0.
pub const KMIP_VERSION_3_0: u32 = 0x0300;

/// Do not wait: for a wait in milliseconds where 0 is one not given and any
/// other negative number is for as long as it takes. Only the settings whose
/// documentation names it take it so. From 1.5.0 on.
pub const KMIP_NO_WAIT: i64 = i64::MIN;
/// As long as it takes, in the times of a `kmip_wait`, where a negative is a time that
/// has ended. From 2.0.0 on.
pub const KMIP_NO_LIMIT: i64 = i64::MAX;

/// TLS 1.2.
pub const KMIP_TLS_1_2: u32 = 12;
/// TLS 1.3.
pub const KMIP_TLS_1_3: u32 = 13;

/// A vendor's tags and values are written by name in JSON and XML.
pub const KMIP_EXTENSION_NAMES_BY_NAME: u32 = 1;
/// A vendor's tags and values are written as numbers (the default: what
/// the profiles say).
pub const KMIP_EXTENSION_NAMES_HEXADECIMAL: u32 = 2;

/// Enumeration values are written by name in JSON and XML (the default).
pub const KMIP_ENUMERATION_NAMES_BY_NAME: u32 = 1;
/// Enumeration values are written as numbers.
pub const KMIP_ENUMERATION_NAMES_HEXADECIMAL: u32 = 2;

/// The tags of KMIP are written by name in JSON and XML (the default).
pub const KMIP_TAG_NAMES_BY_NAME: u32 = 1;
/// The tags of KMIP are written as numbers, in hexadecimal.
pub const KMIP_TAG_NAMES_HEXADECIMAL: u32 = 2;

/// Masks are written by the names of their bits in JSON and XML (the
/// default).
pub const KMIP_MASK_NAMES_BY_NAME: u32 = 1;
/// Masks are written as their numbers.
pub const KMIP_MASK_NAMES_NUMBER: u32 = 2;

/// Numbers are JSON numbers and booleans (the default).
pub const KMIP_JSON_NUMBERS_NUMBER: u32 = 1;
/// Numbers are hexadecimal strings in JSON.
pub const KMIP_JSON_NUMBERS_HEXADECIMAL: u32 = 2;

/// Date-Time values are ISO 8601 text in JSON (the default).
pub const KMIP_JSON_DATE_TIMES_TEXT: u32 = 1;
/// Date-Time values are hexadecimal strings in JSON.
pub const KMIP_JSON_DATE_TIMES_HEXADECIMAL: u32 = 2;

/// Structures are written without their type (the default).
pub const KMIP_STRUCTURE_TYPES_OMITTED: u32 = 1;
/// Structures are written with their type.
pub const KMIP_STRUCTURE_TYPES_WRITTEN: u32 = 2;

/// XML messages are in no namespace (the default).
pub const KMIP_XML_NAMESPACE_OMITTED: u32 = 1;
/// XML messages are in KMIP's namespace, `urn:oasis:tc:kmip:xmlns`.
pub const KMIP_XML_NAMESPACE_WRITTEN: u32 = 2;

/// JSON and XML are read with two forms the Profiles do not define: names
/// that differ only in underscores or in upper and lower case, and short
/// hexadecimal numbers (the default).
pub const KMIP_TEXT_READING_LENIENT: u32 = 1;
/// JSON and XML are read only in the forms the Profiles define.
pub const KMIP_TEXT_READING_STRICT: u32 = 2;

/// An answer to Discover Versions that cannot be read is a refusal of its
/// version, and the next one is tried (the default).
pub const KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL: u32 = 1;
/// Only a refusal is: an answer that cannot be read ends the agreement.
pub const KMIP_NEGOTIATION_ONLY_REFUSALS: u32 = 2;

/// The most bytes of an answer that cannot be read an error keeps
/// (`keep_unread_answer` of `kmip_options`, `kmip_call`, `kmip_settings`):
/// 1 MiB. A larger number keeps this many.
pub const KMIP_UNREAD_ANSWER_MAX: u32 = 1048576;

/// A response about another object than the one its request named (its
/// *Unique Identifier* is not the request's) fails with
/// `KMIP_STATUS_INVALID_RESPONSE` (the default): what KMIP says the
/// responses to Get, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign and
/// the other operations on one object are. Nothing changes on the wire.
pub const KMIP_IDENTIFIER_CHECK_MATCH: u32 = 1;
/// The identifier of a response is not compared, for a server known to
/// write identifiers in a form of its own.
pub const KMIP_IDENTIFIER_CHECK_OFF: u32 = 2;

/// A response with an attribute the library cannot read is an error (the
/// default).
pub const KMIP_UNREADABLE_ATTRIBUTES_FAIL: u32 = 1;
/// Such attributes are set apart in `unread_attributes` and the rest is
/// read.
pub const KMIP_UNREADABLE_ATTRIBUTES_KEEP: u32 = 2;

/// One connection, kept open between requests (the default).
pub const KMIP_CONNECTION_PERSISTENT: u32 = 1;
/// A new connection for each request.
pub const KMIP_CONNECTION_PER_REQUEST: u32 = 2;

/// The client sent a request.
pub const KMIP_EVENT_REQUEST: u32 = 1;
/// The client received a response.
pub const KMIP_EVENT_RESPONSE: u32 = 2;
/// The client connects again.
pub const KMIP_EVENT_RECONNECTING: u32 = 3;
/// The client sends a request again, or tries again to connect
/// (`kmip_options.connect_retry`).
pub const KMIP_EVENT_RETRYING: u32 = 4;
/// An operation failed.
pub const KMIP_EVENT_FAILED: u32 = 5;
/// A call ended, well or not: one for each call, after its
/// `KMIP_EVENT_FAILED` if it failed. From 1.2.0 on.
pub const KMIP_EVENT_CALL: u32 = 6;
/// A call waited for a connection of a pool that had them all in use.
/// From 1.2.0 on.
pub const KMIP_EVENT_POOL_WAITED: u32 = 7;

/// The version a number of the header (`KMIP_VERSION_*`) names.
pub(crate) fn version(number: u32) -> Result<Version, Failure> {
    Version::from_parts((number >> 8) as i32, (number & 0xff) as i32)
        .ok_or_else(|| Failure::argument("the version is not one of KMIP_VERSION_*"))
}

/// The number of the header for a version.
pub(crate) fn version_number(version: Version) -> u32 {
    ((version.major() as u32) << 8) | version.minor() as u32
}

/// 0: leave the default; negative: none; positive: that many milliseconds.
pub(crate) fn wait(milliseconds: i64) -> Option<Option<Duration>> {
    match milliseconds {
        0 => None,
        negative if negative < 0 => Some(None),
        positive => Some(Some(Duration::from_millis(positive as u64))),
    }
}

/// [`wait`], where `KMIP_NO_WAIT` is none at all.
pub(crate) fn pool_wait(milliseconds: i64) -> Option<Option<Duration>> {
    match milliseconds {
        KMIP_NO_WAIT => Some(Some(Duration::ZERO)),
        _ => wait(milliseconds),
    }
}

/// What `connection` says, or `None` if it says nothing.
pub(crate) fn connection_of(options: &kmip_options) -> Result<Option<Connection>, Failure> {
    match options.connection {
        0 => Ok(None),
        KMIP_CONNECTION_PERSISTENT => Ok(Some(Connection::Persistent)),
        KMIP_CONNECTION_PER_REQUEST => Ok(Some(Connection::PerRequest)),
        _ => Err(Failure::argument(
            "connection is not one of KMIP_CONNECTION_*",
        )),
    }
}

/// The *Credential* of an item of the caller, in KMIP `version`.
pub(crate) fn credential(
    credential: *const kmip_item,
    version: Version,
) -> Result<Credential, Failure> {
    Credential::decode(item::required(credential)?, version)
        .map_err(|error| Failure::detailed(&error))
}

/// What `item` is as a credential in each version of KMIP that reads it, for
/// one to stop sending: one of the options was read before a version was
/// agreed on, and may be another value in the version of the connection. If
/// none reads it, why `version` does not.
pub(crate) fn readings(
    item: *const kmip_item,
    version: Version,
) -> Result<Vec<Credential>, Failure> {
    let readings: Vec<Credential> = Version::ALL
        .into_iter()
        .filter_map(|version| credential(item, version).ok())
        .collect();
    match readings.is_empty() {
        true => credential(item, version).map(|one| vec![one]),
        false => Ok(readings),
    }
}

/// The product a `kmip_vendor` of the caller names.
///
/// # Safety
/// `vendor` is null or points to a `kmip_vendor` that starts with its size.
pub(crate) unsafe fn vendor_given(vendor: *const kmip_vendor) -> Result<Product, Failure> {
    if vendor.is_null() {
        return Err(Failure::argument("vendor is required"));
    }
    // SAFETY: the caller's promise.
    product(&unsafe { memory::sized(vendor) }?)
}

/// One of `KMIP_UNREADABLE_ATTRIBUTES_*`; 0 is the default.
pub(crate) fn unreadable(number: u32) -> Result<UnreadableAttributes, Failure> {
    match number {
        0 | KMIP_UNREADABLE_ATTRIBUTES_FAIL => Ok(UnreadableAttributes::Fail),
        KMIP_UNREADABLE_ATTRIBUTES_KEEP => Ok(UnreadableAttributes::Keep),
        _ => Err(Failure::argument("not one of KMIP_UNREADABLE_ATTRIBUTES_*")),
    }
}

/// The settings a `kmip_settings` of the caller says.
///
/// # Safety
/// `settings` is null or points to a `kmip_settings` that starts with its
/// size.
pub(crate) unsafe fn settings_given(settings: *const kmip_settings) -> Result<Settings, Failure> {
    // SAFETY: the caller's promise.
    unsafe { memory::sized(settings) }?.numbers().settings()
}

/// Fills a `kmip_settings` of the caller.
///
/// # Safety
/// As [`settings_given`].
pub(crate) unsafe fn write_settings(
    place: *mut kmip_settings,
    settings: &Settings,
) -> Result<(), Failure> {
    // SAFETY: the caller's promise.
    unsafe { memory::write_sized(place, &kmip_settings::of(settings)) }
}

fn product(vendor: &kmip_vendor) -> Result<Product, Failure> {
    // SAFETY: null or C text (kmipkit.h).
    let name = unsafe { memory::required_text(vendor.product) }?;
    let known = vendors::find(&name).ok_or_else(|| {
        Failure::argument(format!("the library knows no product called `{name}`"))
    })?;
    Ok(if vendor.versioned {
        Product::at(
            known,
            ProductVersion::new(vendor.major, vendor.minor, vendor.patch),
        )
    } else {
        Product::from(known)
    })
}

thread_local! {
    /// The `user` of the request of an asynchronous pool this thread works
    /// for now; null outside one.
    static CALL_USER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// While it lives, the events this thread tells are of the request given
/// with `user`.
#[cfg(feature = "async")]
struct OfRequest(usize);

#[cfg(feature = "async")]
impl OfRequest {
    fn enter(user: usize) -> OfRequest {
        OfRequest(CALL_USER.replace(user))
    }
}

#[cfg(feature = "async")]
impl Drop for OfRequest {
    fn drop(&mut self) {
        CALL_USER.set(self.0);
    }
}

/// `work`, the request of an asynchronous pool given with the `user` of
/// this address: every event it makes says so (`kmip_event.call_user`),
/// those of dropping it too.
#[cfg(feature = "async")]
pub(crate) fn of_request<W: Future>(user: usize, work: W) -> impl Future<Output = W::Output> {
    struct Scoped<W>(usize, Option<std::pin::Pin<Box<W>>>);

    impl<W: Future> Future for Scoped<W> {
        type Output = W::Output;

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<W::Output> {
            let _request = OfRequest::enter(self.0);
            let work = self.1.as_mut().expect("polled after it ended");
            let done = work.as_mut().poll(context);
            if done.is_ready() {
                self.1 = None;
            }
            done
        }
    }

    impl<W> Drop for Scoped<W> {
        fn drop(&mut self) {
            let _request = OfRequest::enter(self.0);
            self.1 = None;
        }
    }

    Scoped(user, Some(Box::pin(work)))
}

/// What a trace function of C needs to be called from a closure.
struct Tracer {
    function: unsafe extern "C" fn(*mut c_void, *const kmip_event),
    user: *mut c_void,
}

// SAFETY: the header asks for a function, and a `user`, that can be used
// from whichever thread uses the client.
unsafe impl Send for Tracer {}
// SAFETY: as above.
unsafe impl Sync for Tracer {}

impl Tracer {
    fn tell(&self, event: &Event) {
        // A hint names Rust's functions: a C program knows the header's. The
        // rest is as it is: it may be the server's words.
        let in_c = match event {
            Event::Failed {
                error,
                hint: Some(hint),
            } => Some(Event::Failed {
                error: error.clone(),
                hint: Some(crate::status::in_c(hint)),
            }),
            _ => None,
        };
        let event = in_c.as_ref().unwrap_or(event);
        let text = memory::c_string(&event.to_string());
        let optional = |text: Option<&str>| text.map(memory::c_string);
        let pointer = |text: &Option<CString>| text.as_ref().map_or(ptr::null(), |t| t.as_ptr());
        let (mut message, mut host, mut error, mut hint) = (None, None, None, None);
        let (mut operation, mut reason) = (None, None);
        let mut told = kmip_event {
            size: size_of::<kmip_event>(),
            kind: 0,
            text: text.as_ptr(),
            message: ptr::null(),
            elapsed_us: 0,
            host: ptr::null(),
            port: 0,
            attempt: 0,
            attempts: 0,
            error: ptr::null(),
            hint: ptr::null(),
            operation: ptr::null(),
            duration_us: 0,
            error_kind: 0,
            result_reason: ptr::null(),
            call_user: ptr::with_exposed_provenance_mut(CALL_USER.get()),
            nothing_was_sent: false,
        };
        match event {
            Event::Request { message: sent } => {
                told.kind = KMIP_EVENT_REQUEST;
                message = optional(Some(sent));
            }
            Event::Response {
                message: received,
                elapsed,
            } => {
                told.kind = KMIP_EVENT_RESPONSE;
                message = optional(Some(received));
                told.elapsed_us = elapsed.as_micros() as u64;
            }
            Event::Reconnecting { host: to, port } => {
                told.kind = KMIP_EVENT_RECONNECTING;
                host = optional(Some(to));
                told.port = *port;
            }
            Event::Retrying {
                attempt,
                attempts,
                error: why,
            } => {
                told.kind = KMIP_EVENT_RETRYING;
                told.attempt = *attempt;
                told.attempts = *attempts;
                error = optional(Some(why));
            }
            Event::Failed {
                error: why,
                hint: advice,
            } => {
                told.kind = KMIP_EVENT_FAILED;
                error = optional(Some(why));
                hint = optional(advice.as_deref());
            }
            Event::Call {
                operation: called,
                duration,
                error: kind,
                reason: why,
            } => {
                told.kind = KMIP_EVENT_CALL;
                operation = optional(Some(called));
                told.duration_us = duration.as_micros() as u64;
                told.error_kind = kind.map_or(0, kmipkit::ErrorKind::code);
                reason = optional(why.as_deref());
            }
            // What C calls a request that was cancelled.
            Event::Cancelled {
                operation: called,
                duration,
                sent,
            } => {
                told.kind = KMIP_EVENT_CALL;
                operation = optional(Some(called));
                told.duration_us = duration.as_micros() as u64;
                told.error_kind = crate::status::KMIP_STATUS_CANCELLED;
                told.nothing_was_sent = !sent;
            }
            Event::PoolWaited { waited } => {
                told.kind = KMIP_EVENT_POOL_WAITED;
                told.duration_us = waited.as_micros() as u64;
            }
            // An event newer than this code: its text is all it can say.
            _ => {}
        }
        told.message = pointer(&message);
        told.host = pointer(&host);
        told.error = pointer(&error);
        told.hint = pointer(&hint);
        told.operation = pointer(&operation);
        told.result_reason = pointer(&reason);
        // SAFETY: the function the caller gave, with the user it gave.
        unsafe { (self.function)(self.user, &told) };
    }
}

/// The `Retry` a `kmip_retry` of the caller says, or `None` if `given` is
/// null; `field` names it in an error.
///
/// # Safety
/// `given` is null or points to a `kmip_retry` that starts with its size.
unsafe fn retry_of(given: *const kmip_retry, field: &str) -> Result<Option<Retry>, Failure> {
    if given.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller's promise.
    let given = unsafe { memory::sized(given) }.map_err(|failure| failure.at(field))?;
    let mut retry = Retry::times(given.attempts).delay(Duration::from_millis(given.delay_ms));
    if given.backoff != 0 {
        retry = retry.backoff(given.backoff);
    }
    if given.max_delay_ms != 0 {
        retry = retry.max_delay(Duration::from_millis(given.max_delay_ms));
    }
    // SAFETY: a list of the caller.
    for operation in
        unsafe { given.also.values() }.map_err(|failure| failure.at(&format!("{field}.also")))?
    {
        let operation = spec::Operation::from_value(*operation).ok_or_else(|| {
            Failure::argument(format!("{field}.also: not one of KMIP_OPERATION_*"))
        })?;
        retry = retry.also([operation]);
    }
    if given.attempts == 0 && retry != Retry::never() {
        return Err(Failure::argument(format!(
            "{field}: it says how to try again, and attempts is 0: say how many"
        )));
    }
    Ok(Some(retry))
}

/// What a request hook of C needs to be called from a closure.
struct RequestHook {
    function: unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut kmip_verdict),
    user: *mut c_void,
}

// SAFETY: the header asks for a function, and a `user`, that can be used
// from whichever thread uses the client.
unsafe impl Send for RequestHook {}
// SAFETY: as above.
unsafe impl Sync for RequestHook {}

impl RequestHook {
    fn ask(&self, message: &RequestMessage) -> Verdict {
        let bytes = match message.encode().map(|tree| ttlv::encode(&tree)) {
            Ok(Ok(bytes)) => Zeroizing::new(bytes),
            // The core encodes the same message right after: its error says
            // what is wrong, and the hook has nothing to judge.
            _ => return Verdict::Send,
        };
        let mut verdict = kmip_verdict {
            said: Verdict::Send,
        };
        // SAFETY: the function the caller gave, with the user it gave; the
        // bytes and the verdict live until it returns.
        unsafe { (self.function)(self.user, bytes.as_ptr(), bytes.len(), &mut verdict) };
        verdict.said
    }
}

/// A request hook of the caller as Rust's; `None` if it is null.
pub(crate) fn request_hook(
    function: kmip_request_hook,
    user: *mut c_void,
) -> Option<impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static> {
    let hook = RequestHook {
        function: function?,
        user,
    };
    Some(move |message: &RequestMessage| hook.ask(message))
}

/// Sends the request a request hook was asked about as it is. It is what a
/// hook that says nothing means, unless `kmip_request_hook_answered` called it,
/// which takes that for a refusal. Only during the call of the hook.
///
/// # Safety
/// `verdict` is the one the hook was given; `error` is null or a place for a
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_verdict_send(
    verdict: *mut kmip_verdict,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the verdict the library lent the hook (kmipkit.h).
        let verdict =
            unsafe { verdict.as_mut() }.ok_or_else(|| Failure::argument("verdict is required"))?;
        verdict.said = Verdict::Send;
        Ok(())
    })
}

/// A request hook (`kmip_request_hook`) that asks another one and refuses the
/// request if that one says nothing: it has to call `kmip_verdict_send`,
/// `kmip_verdict_refuse` or `kmip_verdict_fill`. For a hook written in a
/// language where a function that C calls can end before its first line, as
/// with the exception of a signal: the request would be sent without having
/// been judged.
///
/// It is given in place of the hook, with a `user` that points to the hook,
/// which is called with that same `user`: a structure whose first field is the
/// `kmip_request_hook` has the rest of what it needs. It must stay valid as
/// long as the hook. From 1.6.0 on.
///
/// # Safety
/// `user` is null or points to a `kmip_request_hook`; the rest is what the
/// library gives a hook.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_request_hook_answered(
    user: *mut c_void,
    message: *const u8,
    len: usize,
    verdict: *mut kmip_verdict,
) {
    guard_void(|| {
        // SAFETY: the verdict the library lent the hook (kmipkit.h).
        let Some(lent) = (unsafe { verdict.as_mut() }) else {
            return;
        };
        lent.said = Verdict::Refuse(
            "the request hook ended without saying what to do with the request".to_string(),
        );
        // SAFETY: the caller's promise.
        let hook = unsafe { user.cast::<kmip_request_hook>().as_ref() };
        if let Some(hook) = hook.copied().flatten() {
            // SAFETY: what the library gives a hook, with the user it asks for.
            unsafe { hook(user, message, len, verdict) };
        }
    });
}

/// Refuses the request a request hook was asked about: the call fails with
/// `KMIP_STATUS_REFUSED`, whose message carries `reason` (UTF-8, required),
/// and nothing is sent. Only during the call of the hook.
///
/// # Safety
/// `verdict` is the one the hook was given; `reason` is null or C text;
/// `error` is null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_verdict_refuse(
    verdict: *mut kmip_verdict,
    reason: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the verdict the library lent the hook (kmipkit.h).
        let verdict =
            unsafe { verdict.as_mut() }.ok_or_else(|| Failure::argument("verdict is required"))?;
        // A reason that cannot be read still refuses: a hook that meant to
        // refuse never lets the request through by mistake.
        verdict.said = Verdict::Refuse(
            "the request hook refused it, with a reason that could not be read".to_string(),
        );
        // SAFETY: the caller's promise: null or C text.
        let reason = unsafe { memory::text(reason) }?
            .ok_or_else(|| Failure::argument("reason is required"))?;
        verdict.said = Verdict::Refuse(reason);
        Ok(())
    })
}

/// Sends, in place of the request a request hook was asked about, the
/// request message `message` (TTLV, `len` bytes, read before this returns):
/// the same message with fields added. Only its batch items are taken, and
/// they may only add to what the program wrote; anything else fails the
/// call with `KMIP_STATUS_REFUSED`. A message that is not a KMIP request
/// fails here with `KMIP_STATUS_INVALID_ARGUMENT`, and the request is then
/// refused, not sent as it was. Only during the call of the hook.
///
/// # Safety
/// `verdict` is the one the hook was given; `message` points to `len`
/// bytes; `error` is null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_verdict_fill(
    verdict: *mut kmip_verdict,
    message: *const u8,
    len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the verdict the library lent the hook (kmipkit.h).
        let verdict =
            unsafe { verdict.as_mut() }.ok_or_else(|| Failure::argument("verdict is required"))?;
        // Until the message is read, the request is refused: a fill that
        // fails never sends the message as it was.
        verdict.said = Verdict::Refuse(
            "the request hook gave back a message that could not be read".to_string(),
        );
        // SAFETY: the caller's promise: `len` bytes at `message`.
        let bytes = unsafe { (kmip_bytes { data: message, len }).read() }?
            .map(Zeroizing::new)
            .ok_or_else(|| Failure::argument("message is required"))?;
        // Why, and what the failure knows of it as values.
        let read = ttlv::decode(&bytes)
            .map_err(|e| Box::new((e.to_string(), Failure::detailed(&e))))
            .and_then(|tree| {
                RequestMessage::decode(&tree)
                    .map_err(|e| Box::new((e.to_string(), Failure::detailed(&e))))
            });
        match read {
            Ok(filled) => {
                verdict.said = Verdict::Fill(filled);
                Ok(())
            }
            Err(said) => {
                let (why, failure) = *said;
                verdict.said = Verdict::Refuse(format!(
                    "the request hook gave back a message that is not a KMIP request: {why}"
                ));
                Err(failure.at("message is not a KMIP request message"))
            }
        }
    })
}

/// A trace function of the caller as Rust's; `None` if it is null.
pub(crate) fn tracer(
    function: kmip_trace_function,
    user: *mut c_void,
) -> Option<impl Fn(&Event) + Send + Sync + 'static> {
    let tracer = Tracer {
        function: function?,
        user,
    };
    Some(move |event: &Event| tracer.tell(event))
}

/// One of two choices a structure of the ABI names by number: 1 the first,
/// 2 the second, 0 none.
fn choice<T>(
    number: u32,
    field: &str,
    constants: &str,
    [first, second]: [T; 2],
) -> Result<Option<T>, Failure> {
    match number {
        0 => Ok(None),
        1 => Ok(Some(first)),
        2 => Ok(Some(second)),
        _ => Err(Failure::argument(format!(
            "{field} is not one of {constants}_*"
        ))),
    }
}

/// The settings of a `kmip_options` or a `kmip_call`, by their numbers: 0
/// says nothing about it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SettingNumbers {
    pub(crate) tag_names: u32,
    pub(crate) enumeration_names: u32,
    pub(crate) mask_names: u32,
    pub(crate) extension_names: u32,
    pub(crate) json_numbers: u32,
    pub(crate) json_date_times: u32,
    pub(crate) structure_types: u32,
    pub(crate) xml_namespace: u32,
    pub(crate) text_reading: u32,
    pub(crate) unreadable_attributes: u32,
    pub(crate) keep_unread_answer: i64,
    pub(crate) identifier_check: u32,
}

/// `keep_unread_answer` of a structure of the ABI: 0 says nothing, a
/// negative number keeps nothing.
pub(crate) fn keep_unread_answer(number: i64) -> Option<usize> {
    match number {
        0 => None,
        negative if negative < 0 => Some(0),
        positive => Some(usize::try_from(positive).unwrap_or(usize::MAX)),
    }
}

/// The number of `keep_unread_answer` for a structure of the ABI.
fn keep_unread_answer_number(bytes: Option<usize>) -> i64 {
    match bytes {
        None => 0,
        Some(0) => -1,
        Some(bytes) => i64::try_from(bytes).unwrap_or(i64::MAX),
    }
}

impl SettingNumbers {
    /// The settings the numbers say.
    pub(crate) fn settings(self) -> Result<Settings, Failure> {
        use EnumerationNames as E;
        use ExtensionNames as X;
        let mut settings = Settings::new();
        settings.tag_names = choice(
            self.tag_names,
            "tag_names",
            "KMIP_TAG_NAMES",
            [TagNames::ByName, TagNames::Hexadecimal],
        )?;
        settings.enumeration_names = choice(
            self.enumeration_names,
            "enumeration_names",
            "KMIP_ENUMERATION_NAMES",
            [E::ByName, E::Hexadecimal],
        )?;
        settings.mask_names = choice(
            self.mask_names,
            "mask_names",
            "KMIP_MASK_NAMES",
            [MaskNames::ByName, MaskNames::Number],
        )?;
        settings.extension_names = choice(
            self.extension_names,
            "extension_names",
            "KMIP_EXTENSION_NAMES",
            [X::ByName, X::Hexadecimal],
        )?;
        settings.json_numbers = choice(
            self.json_numbers,
            "json_numbers",
            "KMIP_JSON_NUMBERS",
            [JsonNumbers::Number, JsonNumbers::Hexadecimal],
        )?;
        settings.json_date_times = choice(
            self.json_date_times,
            "json_date_times",
            "KMIP_JSON_DATE_TIMES",
            [JsonDateTimes::Text, JsonDateTimes::Hexadecimal],
        )?;
        settings.structure_types = choice(
            self.structure_types,
            "structure_types",
            "KMIP_STRUCTURE_TYPES",
            [StructureTypes::Omitted, StructureTypes::Written],
        )?;
        settings.xml_namespace = choice(
            self.xml_namespace,
            "xml_namespace",
            "KMIP_XML_NAMESPACE",
            [XmlNamespace::Omitted, XmlNamespace::Written],
        )?;
        settings.text_reading = choice(
            self.text_reading,
            "text_reading",
            "KMIP_TEXT_READING",
            [TextReading::Lenient, TextReading::Strict],
        )?;
        settings.unreadable_attributes = choice(
            self.unreadable_attributes,
            "unreadable_attributes",
            "KMIP_UNREADABLE_ATTRIBUTES",
            [UnreadableAttributes::Fail, UnreadableAttributes::Keep],
        )?;
        settings.keep_unread_answer = keep_unread_answer(self.keep_unread_answer);
        settings.identifier_check = choice(
            self.identifier_check,
            "identifier_check",
            "KMIP_IDENTIFIER_CHECK",
            [IdentifierCheck::Match, IdentifierCheck::Off],
        )?;
        Ok(settings)
    }
}

/// The profile `product` at `version`, both C text.
///
/// # Safety
/// Both are null or C text.
unsafe fn profile(
    product: *const c_char,
    version: *const c_char,
) -> Result<Option<profiles::Profile>, Failure> {
    // SAFETY: the caller's promise.
    let (product, version) = unsafe { (memory::text(product)?, memory::text(version)?) };
    match (product, version) {
        (None, None) => Ok(None),
        (Some(product), Some(version)) => profiles::find(&product, &version)
            .map(Some)
            .map_err(|error| Failure::detailed(&error)),
        _ => Err(Failure::argument(
            "a profile is a product and its version: both are required",
        )),
    }
}

/// Whether the library has a profile for `product` (`"Cosmian KMS"`) at
/// `version` (`"5.30.0"`): `KMIP_STATUS_OK` if it has, an error that names
/// the products or the versions it knows if not. For a program that reads
/// which server it talks to from its configuration, to say so before it
/// connects; `kmip_options.profile_product` and `profile_version` use it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_check(
    product: *const c_char,
    version: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if product.is_null() || version.is_null() {
            return Err(Failure::argument("product and version are required"));
        }
        // SAFETY: C text of the caller (kmipkit.h).
        unsafe { profile(product, version) }.map(drop)
    })
}

/// The settings of a connection, a call or a profile as one value: what a
/// program reads from its configuration, gives to a client already
/// connected (`kmip_client_set_settings`) or reads back
/// (`kmip_client_settings`, `kmip_profile_settings`). Each field is the field
/// of `kmip_options` and `kmip_call` of the same name, with the same
/// constants; 0 says nothing about it, and the next level decides (a call,
/// then the connection, then its profile, then the standard:
/// docs/profiles.md). The agreement on the version (`negotiation`) is not
/// here: it is made once, when the connection opens. `keep_unread_answer`
/// is for diagnosing, not for a server: no profile sets it.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct kmip_settings {
    /// `sizeof(kmip_settings)`: set by `KMIP_SETTINGS_INIT`. In a structure
    /// the library fills, it writes only the fields that fit in it.
    pub size: usize,
    /// `KMIP_TAG_NAMES_*`.
    pub tag_names: u32,
    /// `KMIP_ENUMERATION_NAMES_*`.
    pub enumeration_names: u32,
    /// `KMIP_MASK_NAMES_*`.
    pub mask_names: u32,
    /// `KMIP_EXTENSION_NAMES_*`.
    pub extension_names: u32,
    /// `KMIP_JSON_NUMBERS_*`.
    pub json_numbers: u32,
    /// `KMIP_JSON_DATE_TIMES_*`.
    pub json_date_times: u32,
    /// `KMIP_STRUCTURE_TYPES_*`.
    pub structure_types: u32,
    /// `KMIP_XML_NAMESPACE_*`.
    pub xml_namespace: u32,
    /// `KMIP_TEXT_READING_*`.
    pub text_reading: u32,
    /// `KMIP_UNREADABLE_ATTRIBUTES_*`.
    pub unreadable_attributes: u32,
    /// The most bytes of an answer that cannot be read kept in the error
    /// (`kmip_error_unread_answer`); negative: none. It can hold secrets.
    pub keep_unread_answer: i64,
    /// `KMIP_IDENTIFIER_CHECK_*`.
    pub identifier_check: u32,
}

impl kmip_settings {
    fn numbers(&self) -> SettingNumbers {
        SettingNumbers {
            tag_names: self.tag_names,
            enumeration_names: self.enumeration_names,
            mask_names: self.mask_names,
            extension_names: self.extension_names,
            json_numbers: self.json_numbers,
            json_date_times: self.json_date_times,
            structure_types: self.structure_types,
            xml_namespace: self.xml_namespace,
            text_reading: self.text_reading,
            unreadable_attributes: self.unreadable_attributes,
            keep_unread_answer: self.keep_unread_answer,
            identifier_check: self.identifier_check,
        }
    }

    /// The numbers of `settings`: 0 for what they do not say.
    pub(crate) fn of(settings: &Settings) -> kmip_settings {
        // The first of the two choices of each is 1, the second 2.
        fn number<T: PartialEq>(value: Option<T>, first: T) -> u32 {
            match value {
                None => 0,
                Some(value) if value == first => 1,
                Some(_) => 2,
            }
        }
        kmip_settings {
            size: size_of::<kmip_settings>(),
            tag_names: number(settings.tag_names, TagNames::ByName),
            enumeration_names: number(settings.enumeration_names, EnumerationNames::ByName),
            mask_names: number(settings.mask_names, MaskNames::ByName),
            extension_names: number(settings.extension_names, ExtensionNames::ByName),
            json_numbers: number(settings.json_numbers, JsonNumbers::Number),
            json_date_times: number(settings.json_date_times, JsonDateTimes::Text),
            structure_types: number(settings.structure_types, StructureTypes::Omitted),
            xml_namespace: number(settings.xml_namespace, XmlNamespace::Omitted),
            text_reading: number(settings.text_reading, TextReading::Lenient),
            unreadable_attributes: number(
                settings.unreadable_attributes,
                UnreadableAttributes::Fail,
            ),
            keep_unread_answer: keep_unread_answer_number(settings.keep_unread_answer),
            identifier_check: number(settings.identifier_check, IdentifierCheck::Match),
        }
    }
}

/// A server profile: one product at one version, and the settings that make
/// the client work with it: built into the library, or loaded from a file
/// (`kmip_profile_load_file`). The library never frees one: a pointer to one
/// (`kmip_profile_at`, `kmip_profile_find`, `kmip_profile_load_file`) stays
/// valid for as long as the program runs, from any thread.
pub struct kmip_profile {
    pub(crate) profile: profiles::Profile,
    version: CString,
    entries: Vec<kmip_profile_entry>,
}

// SAFETY: what the pointers of its entries point to is text that is never
// freed nor changed.
unsafe impl Send for kmip_profile {}
// SAFETY: as above; nothing in it changes after it is made.
unsafe impl Sync for kmip_profile {}

/// One setting of a profile, with why the profile sets it: the fields of the
/// note of `INTEROP` the library keeps with it (docs/interop.md). The
/// library makes it, and every text in it, once, and never frees them; a
/// later release may add fields at its end.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_profile_entry {
    /// `sizeof(kmip_profile_entry)` of the library that made it: a field
    /// that does not fit in it is not there (a program built with a newer
    /// header than the library reads a field only if `offsetof` it is below
    /// `size`).
    pub size: usize,
    /// The setting, as `kmip_options` and docs/profiles.md name it:
    /// `"mask_names"`, `"negotiation"`...
    pub setting: *const c_char,
    /// The value the profile gives it: the constant of that setting
    /// (`KMIP_MASK_NAMES_NUMBER`).
    pub value: u32,
    /// The name of that value, as docs/profiles.md writes it: `"Number"`.
    pub value_name: *const c_char,
    /// The first version of the product that needs it: `"5.30.0"`.
    pub since: *const c_char,
    /// The last version that needs it, or null if the later ones the
    /// profile knows need it too.
    pub until: *const c_char,
    /// When the behaviour of the server was observed, `YYYY-MM-DD`.
    pub date: *const c_char,
    /// What the client does with the setting that it would not do without.
    pub change: *const c_char,
    /// What the server does, as observed.
    pub reason: *const c_char,
    /// What the specification or the KMIP Profiles say, with the section.
    pub standard: *const c_char,
    /// What shows it: the test that shows what the setting does without the
    /// server, or the request that measured it.
    pub tested: *const c_char,
}

/// How a request was written that the server refused (`kmip_error_sent`):
/// what tells whether a setting of the connection may be why. The library
/// makes it, and it belongs to the error; a later release may add fields at
/// its end.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_sent {
    /// `sizeof(kmip_sent)` of the library that made it: a field that does not
    /// fit in it is not there.
    pub size: usize,
    /// The operation refused (`KMIP_OPERATION_*`, or the number of a
    /// vendor's); 0 if it is not known.
    pub operation: u32,
    /// The encoding of the connection (`KMIP_ENCODING_*`).
    pub encoding: u32,
    /// The settings that wrote the request: the call's, then the
    /// connection's, then its profile's. 0 where none says anything: the
    /// standard's.
    pub settings: *const kmip_settings,
    /// The profile of the connection, or null if it has none.
    pub profile: *const kmip_profile,
}

/// A `kmip_sent` and the settings it points to, in a vector for the pointer to
/// stay good when this moves.
pub(crate) struct Sent {
    c: kmip_sent,
    _settings: Vec<kmip_settings>,
}

// SAFETY: the pointers are to what the same value keeps and to a profile that is
// never freed, and nothing changes them.
unsafe impl Send for Sent {}
// SAFETY: as above.
unsafe impl Sync for Sent {}

impl Sent {
    pub(crate) fn of(sent: &kmipkit::client::Sent) -> Sent {
        let settings = vec![kmip_settings::of(&sent.settings)];
        let profile = (sent.profile).and_then(|profile| profile_of(profile).ok());
        Sent {
            c: kmip_sent {
                size: size_of::<kmip_sent>(),
                operation: sent.operation.map_or(0, |operation| operation.value()),
                encoding: (sent.encoding)
                    .map_or(item::KMIP_ENCODING_UNKNOWN, item::encoding_number),
                settings: settings.as_ptr(),
                profile: profile.map_or(ptr::null(), ptr::from_ref),
            },
            _settings: settings,
        }
    }
}

impl std::fmt::Debug for Sent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sent").finish_non_exhaustive()
    }
}

/// How the request that the server refused was written: its operation, the
/// encoding, the settings in use and the profile. Null if the error is not a
/// refusal of the server (`KMIP_STATUS_SERVER`), or if the library did not
/// write the request. It belongs to the error. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_sent(error: *const kmip_error) -> *const kmip_sent {
    guard_value(std::ptr::null(), || {
        crate::status::details(error)
            .and_then(|error| error.sent.as_ref())
            .map_or(ptr::null(), |sent| ptr::from_ref(&sent.c))
    })
}

/// The number of a setting of a profile (1 the first choice, 2 the second)
/// and the name of that value.
fn setting_number(setting: profiles::Setting) -> (u32, &'static str) {
    use profiles::Setting as S;
    fn pick<T: PartialEq>(
        value: T,
        first: (T, &'static str),
        second: &'static str,
    ) -> (u32, &'static str) {
        if value == first.0 {
            (1, first.1)
        } else {
            (2, second)
        }
    }
    match setting {
        S::TagNames(v) => pick(v, (TagNames::ByName, "ByName"), "Hexadecimal"),
        S::EnumerationNames(v) => pick(v, (EnumerationNames::ByName, "ByName"), "Hexadecimal"),
        S::MaskNames(v) => pick(v, (MaskNames::ByName, "ByName"), "Number"),
        S::ExtensionNames(v) => pick(v, (ExtensionNames::ByName, "ByName"), "Hexadecimal"),
        S::JsonNumbers(v) => pick(v, (JsonNumbers::Number, "Number"), "Hexadecimal"),
        S::JsonDateTimes(v) => pick(v, (JsonDateTimes::Text, "Text"), "Hexadecimal"),
        S::StructureTypes(v) => pick(v, (StructureTypes::Omitted, "Omitted"), "Written"),
        S::XmlNamespace(v) => pick(v, (XmlNamespace::Omitted, "Omitted"), "Written"),
        S::TextReading(v) => pick(v, (TextReading::Lenient, "Lenient"), "Strict"),
        S::UnreadableAttributes(v) => pick(v, (UnreadableAttributes::Fail, "Fail"), "Keep"),
        S::Negotiation(v) => pick(
            v,
            (Negotiation::UnreadableIsRefusal, "UnreadableIsRefusal"),
            "OnlyRefusals",
        ),
        // A setting newer than this code: none it does not know is made.
        _ => (0, ""),
    }
}

impl kmip_profile {
    fn new(profile: profiles::Profile) -> kmip_profile {
        // The versions the entries point to, leaked: a profile is never
        // freed, and nothing that owns the text moves once the pointer is
        // taken.
        let keep = |text: String| memory::leaked_text(&text).as_ptr();
        let entries = profile
            .entries()
            .map(|entry| {
                let (value, value_name) = setting_number(entry.setting);
                let note = &entry.note;
                kmip_profile_entry {
                    size: size_of::<kmip_profile_entry>(),
                    setting: memory::static_text(entry.setting.name()),
                    value,
                    value_name: memory::static_text(value_name),
                    since: keep(entry.since.to_string()),
                    until: entry
                        .until
                        .map_or(ptr::null(), |until| keep(until.to_string())),
                    date: memory::static_text(note.date),
                    change: memory::static_text(note.change),
                    reason: memory::static_text(note.reason),
                    standard: memory::static_text(note.standard),
                    tested: memory::static_text(note.tested),
                }
            })
            .collect();
        kmip_profile {
            version: memory::c_string(&profile.version().to_string()),
            profile,
            entries,
        }
    }
}

/// Every profile of the library, product by product and version by version:
/// those built in, then those loaded, in the order they were loaded. A
/// profile keeps its place: one loaded later only adds to the end. Each is
/// made once and never freed.
pub(crate) fn all_profiles() -> Vec<&'static kmip_profile> {
    static ALL: Mutex<Vec<&'static kmip_profile>> = Mutex::new(Vec::new());
    let mut all = ALL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    for table in profiles::tables() {
        for version in table.versions {
            let Ok(profile) = table.at(&version.to_string()) else {
                continue;
            };
            if !all.iter().any(|known| known.profile == profile) {
                all.push(Box::leak(Box::new(kmip_profile::new(profile))));
            }
        }
    }
    all.clone()
}

/// The `kmip_profile` of a profile of the library.
pub(crate) fn profile_of(profile: profiles::Profile) -> Result<&'static kmip_profile, Failure> {
    all_profiles()
        .into_iter()
        .find(|known| known.profile == profile)
        .ok_or_else(|| Failure::argument("the library has no such profile"))
}

/// [`all_profiles`] as a program sees them: one per product and version. One that was
/// loaded has the place of the built-in one that it wins over.
fn listed_profiles() -> Vec<&'static kmip_profile> {
    let mut listed: Vec<&'static kmip_profile> = Vec::new();
    for one in all_profiles() {
        let of = |known: &&kmip_profile| (known.profile.name(), known.profile.version());
        match listed.iter().position(|known| of(known) == of(&one)) {
            Some(place) => listed[place] = one,
            None => listed.push(one),
        }
    }
    listed
}

/// How many profiles the library has, built in and loaded: one per
/// product and version each was prepared for.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_count() -> usize {
    guard_value(0, || listed_profiles().len())
}

/// The profile at `index` (from 0 to `kmip_profile_count() - 1`), or null
/// beyond. For a program that lists them, or shows what each sets and why.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_at(index: usize) -> *const kmip_profile {
    guard_value(std::ptr::null(), || {
        listed_profiles()
            .get(index)
            .map_or(ptr::null(), |profile| ptr::from_ref(*profile))
    })
}

/// The profile of `product` (`"Cosmian KMS"`, in any case, or its name,
/// in lower case with `_` between its words, `"cosmian_kms"`) at `version` (`"5.30.0"`), as
/// `kmip_profile_check` finds it: `profile` receives it, or the error names
/// the products or the versions the library knows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_find(
    product: *const c_char,
    version: *const c_char,
    profile_out: *mut *const kmip_profile,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if product.is_null() || version.is_null() {
            return Err(Failure::argument("product and version are required"));
        }
        if profile_out.is_null() {
            return Err(Failure::argument("the place for the result is required"));
        }
        // SAFETY: C text of the caller (kmipkit.h).
        let found = unsafe { profile(product, version) }?
            .ok_or_else(|| Failure::argument("the library has no such profile"))?;
        let found = profile_of(found)?;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { profile_out.write(found) };
        Ok(())
    })
}

/// A profile of the caller: null, or one the library gave.
pub(crate) fn known<'a>(profile: *const kmip_profile) -> Option<&'a kmip_profile> {
    // SAFETY: null or a profile of `all_profiles`, which lives for ever.
    unsafe { profile.as_ref() }
}

/// The product of the profile, as people call it: `"Cosmian KMS"`. Null if
/// `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_product(profile: *const kmip_profile) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(profile).map_or(ptr::null(), |p| {
            memory::static_text(p.profile.product_name())
        })
    })
}

/// The product's name in lower case with `_` between its words, which
/// `kmip_profile_find` also accepts, and which is the name of the
/// profile's function in Rust if it is built in: `"cosmian_kms"`. Null if
/// `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_name(profile: *const kmip_profile) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(profile).map_or(ptr::null(), |p| memory::static_text(p.profile.name()))
    })
}

/// The version of the product: `"5.30.0"`. Null if `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_version(profile: *const kmip_profile) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(profile).map_or(ptr::null(), |p| p.version.as_ptr())
    })
}

/// The product whose extensions a connection with this profile is told, as
/// `kmip_vendor.product` names it (`"Cosmian KMS"`), at the profile's
/// version; null if the library has no extensions of the product, or if
/// `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_vendor(profile: *const kmip_profile) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(profile)
            .and_then(|p| p.profile.product())
            .map_or(ptr::null(), |product| {
                memory::static_text(product.vendor.product)
            })
    })
}

/// How many settings the profile sets; 0 if `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_entry_count(profile: *const kmip_profile) -> usize {
    guard_value(0, || known(profile).map_or(0, |p| p.entries.len()))
}

/// The setting at `index` (from 0 to `kmip_profile_entry_count - 1`), with
/// why the profile sets it, or null beyond. It lives as long as the
/// program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_entry_at(
    profile: *const kmip_profile,
    index: usize,
) -> *const kmip_profile_entry {
    guard_value(std::ptr::null(), || {
        known(profile)
            .and_then(|p| p.entries.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// Where what the profile sets was measured: the `source` of its file, as
/// its author wrote it (for Cosmian KMS, the reports of its verification).
/// Null if `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_source(profile: *const kmip_profile) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(profile).map_or(ptr::null(), |p| {
            memory::static_text(p.profile.table().source)
        })
    })
}

/// Whether the profile is built into the library (true) or was loaded from
/// a file or a text (`kmip_profile_load_file`); false if `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_built_in(profile: *const kmip_profile) -> bool {
    guard_value(false, || {
        known(profile).is_some_and(|p| p.profile.table().built_in)
    })
}

/// The version of the product is the *Server Version* the server gives,
/// `major.minor.patch`.
pub const KMIP_VERSION_FROM_SERVER_VERSION: u32 = 1;

/// How a server says it is the product of a profile, in its answer to
/// *Query* (`kmip_profile_identifies`): what `kmip_profile_detect` compares,
/// each text without regard to case. A later release may add fields at its
/// end.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_profile_identity {
    /// `sizeof(kmip_profile_identity)`: set by `KMIP_PROFILE_IDENTITY_INIT`.
    /// The library writes only the fields that fit in it.
    pub size: usize,
    /// The *Vendor Identification* the server gives: `"cosmian"`.
    pub vendor_identification: *const c_char,
    /// The *Server Name* of its *Server Information*, or null if the profile
    /// does not compare it: `"Cosmian KMS"`.
    pub server_name: *const c_char,
    /// The *Product Name* of its *Server Information*, or null if the
    /// profile does not compare it.
    pub product_name: *const c_char,
    /// Where the version of the product is read (`KMIP_VERSION_FROM_*`).
    pub version_from: u32,
}

/// Fills `identity` (from `KMIP_PROFILE_IDENTITY_INIT`) with how a server
/// says it is the product of `profile`, with texts that live as long as the
/// program. False, and `identity` as it was, if the profile does not say
/// (it cannot be detected), or if `profile` or `identity` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_identifies(
    profile: *const kmip_profile,
    identity: *mut kmip_profile_identity,
) -> bool {
    guard_value(false, || {
        let Some(identifies) = known(profile).and_then(|p| p.profile.table().identifies) else {
            return false;
        };
        if identity.is_null() {
            return false;
        }
        let optional = |text: Option<&'static str>| text.map_or(ptr::null(), memory::static_text);
        let value = kmip_profile_identity {
            size: size_of::<kmip_profile_identity>(),
            vendor_identification: memory::static_text(identifies.vendor_identification),
            server_name: optional(identifies.server_name),
            product_name: optional(identifies.product_name),
            version_from: match identifies.version_from {
                profiles::VersionFrom::ServerVersion => KMIP_VERSION_FROM_SERVER_VERSION,
                // A way this header has no number for.
                _ => 0,
            },
        };
        // SAFETY: a structure of the caller that starts with its size.
        unsafe { memory::write_sized(identity, &value) }.is_ok()
    })
}

/// The version a profile is loaded at, read before anything is loaded: an
/// argument that is wrong (a version that is not UTF-8, or one without a
/// place for the profile) loads nothing.
///
/// # Safety
/// `version` is null or C text.
unsafe fn version_to_load(
    version: *const c_char,
    profile_out: *mut *const kmip_profile,
) -> Result<Option<String>, Failure> {
    // SAFETY: the caller's promise.
    let version = unsafe { memory::text(version) }?;
    if version.is_some() && profile_out.is_null() {
        return Err(Failure::argument(
            "the place for the profile is required with a version",
        ));
    }
    Ok(version)
}

/// What loading a profile gives: the profile at `version`, if one was
/// asked for (`version_to_load`).
///
/// # Safety
/// `profile_out` is a place for one pointer if `version` is given.
unsafe fn loaded_at(
    table: &'static profiles::Table,
    version: Option<String>,
    profile_out: *mut *const kmip_profile,
) -> Result<(), Failure> {
    let Some(version) = version else {
        return Ok(());
    };
    let profile = table.at(&version)?;
    let profile = profile_of(profile)?;
    // SAFETY: the caller's promise.
    unsafe { profile_out.write(profile) };
    Ok(())
}

/// Loads the server profile in the file `path` (docs/profiles/format.md),
/// for the rest of the program: from then on `kmip_profile_find`,
/// `kmip_profile_at`, `kmip_options.profile_product`, the detection and the
/// hints know it. With `version` (`"1.2.0"`), `profile` receives the
/// profile at that version, which lives as long as the program; with null,
/// it is only loaded and `profile` may be null.
///
/// The same profile loaded again is the one loaded first. The file is
/// refused, with its line and key in the message of the error
/// (`KMIP_STATUS_INVALID_ARGUMENT`), if it is not in the format, if it sets
/// what a profile never sets (TLS, credentials, the server's address,
/// `identifier_check`, `keep_unread_answer`), if it says something else
/// than a profile the library has for the same product and version (but for
/// a built-in one that sets nothing: the one loaded wins), or if
/// the program has loaded as many as it may (256). A `version` the file
/// does not have fails with the same status, and leaves the profile loaded
/// at the versions it has; a `version` that is not UTF-8, or one with
/// `profile` null, fails with it before anything is loaded. Safe from any
/// thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_load_file(
    path: *const c_char,
    version: *const c_char,
    profile: *mut *const kmip_profile,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let path =
            unsafe { memory::text(path) }?.ok_or_else(|| Failure::argument("path is required"))?;
        // SAFETY: C text of the caller (kmipkit.h).
        let version = unsafe { version_to_load(version, profile) }?;
        let (table, text) = profiles::load_file_and_text(path)?;
        also_loaded(KMIP_LOADED_PROFILE, table, &text);
        // SAFETY: the caller's promise (kmipkit.h).
        unsafe { loaded_at(table, version, profile) }
    })
}

/// Loads a server profile from its text, as `kmip_profile_load_file` does
/// from a file: for a program that keeps its profiles elsewhere.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_load_text(
    text: *const c_char,
    version: *const c_char,
    profile: *mut *const kmip_profile,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let text =
            unsafe { memory::text(text) }?.ok_or_else(|| Failure::argument("text is required"))?;
        // SAFETY: C text of the caller (kmipkit.h).
        let version = unsafe { version_to_load(version, profile) }?;
        let table = profiles::load_str(&text)?;
        also_loaded(KMIP_LOADED_PROFILE, table, &text);
        // SAFETY: the caller's promise (kmipkit.h).
        unsafe { loaded_at(table, version, profile) }
    })
}

/// Checks the text of a profile as `kmip_profile_load_text` would, without
/// loading it: `KMIP_STATUS_OK`, or the error says where and what is
/// wrong. It does not compare it with the profiles the library has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_validate(
    text: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let text =
            unsafe { memory::text(text) }?.ok_or_else(|| Failure::argument("text is required"))?;
        Ok(profiles::validate(&text)?)
    })
}

/// Fills `settings` (from `KMIP_SETTINGS_INIT`) with what the profile sets:
/// 0 where it says nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_settings(
    profile: *const kmip_profile,
    settings: *mut kmip_settings,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let profile = known(profile).ok_or_else(|| Failure::argument("profile is required"))?;
        // SAFETY: a structure of the caller that starts with its size.
        unsafe { memory::write_sized(settings, &kmip_settings::of(&profile.profile.settings())) }
    })
}

/// Fills `naming` with how a client with these settings writes and reads JSON
/// and XML, for a codec (`kmip_item_encode_naming`...) or a listener
/// (`kmip_listener_options.naming`) that should do as it does: `settings` are
/// those of the client (`kmip_client_settings`), and what they do not say is
/// the standard's. All of `naming` is written but its `vendors`, which stay as
/// they were: the products are not in the settings. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_settings_naming(
    settings: *const kmip_settings,
    naming: *mut kmip_naming,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: a structure of the caller that starts with its size.
        let settings = unsafe { memory::sized(settings) }
            .and_then(|settings| settings.numbers().settings())
            .map_err(|failure| failure.at("settings"))?;
        // SAFETY: as above.
        let given = unsafe { memory::sized(naming) }.map_err(|failure| failure.at("naming"))?;
        let filled = given.with(&settings.naming(&[]));
        // SAFETY: as above.
        unsafe { memory::write_sized(naming, &filled) }
    })
}

/// What the profile says of the agreement on the version of KMIP
/// (`KMIP_NEGOTIATION_*`); 0 if it says nothing, or if `profile` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_negotiation(profile: *const kmip_profile) -> u32 {
    guard_value(0, || {
        known(profile)
            .and_then(|p| p.profile.negotiation())
            .map_or(0, |negotiation| match negotiation {
                Negotiation::UnreadableIsRefusal => KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL,
                Negotiation::OnlyRefusals => KMIP_NEGOTIATION_ONLY_REFUSALS,
                // A choice of a later library that this header has no number for.
                _ => 0,
            })
    })
}

/// What the options say of TLS: whom to trust, who the client is, and the
/// versions and ciphers. Not the waiting, which each caller applies.
///
/// # Safety
/// The texts and the bytes of `options` keep the rules of the header.
pub(crate) unsafe fn tls_of(options: &kmip_options) -> Result<TlsConfig, Failure> {
    // SAFETY: every text of the options is null or C text.
    let text = |pointer| unsafe { memory::text(pointer) };
    // SAFETY: every bytes of the options is null or that many bytes.
    let bytes = |bytes: kmip_bytes| unsafe { bytes.read() };
    // SAFETY: the same; a key is erased when dropped, on every path.
    let secret = |bytes: kmip_bytes| unsafe { bytes.secret() };

    let mut tls = TlsConfig::new();
    if let Some(path) = text(options.ca_file)? {
        tls = tls.ca_file(path);
    }
    // SAFETY: that many pointers, each null or C text (kmipkit.h).
    for path in unsafe { memory::texts(&options.ca_files) }.map_err(|f| f.at("ca_files"))? {
        tls = tls.ca_file(path);
    }
    if let Some(pem) = bytes(options.ca_pem).map_err(|f| f.at("ca_pem"))? {
        tls = tls.ca_pem(pem);
    }
    match (text(options.certificate_file)?, text(options.key_file)?) {
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        (None, None) => {}
        _ => {
            return Err(Failure::argument(
                "certificate_file and key_file go together",
            ));
        }
    }
    match (
        bytes(options.certificate_pem).map_err(|f| f.at("certificate_pem"))?,
        secret(options.key_pem).map_err(|f| f.at("key_pem"))?,
    ) {
        (Some(certificate), Some(mut key)) => {
            tls = tls.identity_pem(certificate, std::mem::take(&mut *key));
        }
        (None, None) => {}
        _ => return Err(Failure::argument("certificate_pem and key_pem go together")),
    }
    if let Some(mut archive) = secret(options.pkcs12).map_err(|f| f.at("pkcs12"))? {
        let password = text(options.pkcs12_password)?.unwrap_or_default();
        tls = tls.identity_pkcs12(std::mem::take(&mut *archive), password);
    }
    if let Some(passphrase) = text(options.key_passphrase)? {
        tls = tls.key_passphrase(passphrase);
    }
    if let Some(name) = text(options.server_name)? {
        tls = tls.server_name(name);
    }
    if options.insecure_skip_verification {
        tls = tls.insecure_skip_verification();
    }
    if options.require_subject_alt_name {
        tls = tls.require_subject_alt_name();
    }
    if let Some(list) = text(options.cipher_list)? {
        tls = tls.cipher_list(list);
    }
    if let Some(suites) = text(options.cipher_suites)? {
        tls = tls.cipher_suites(suites);
    }
    if let Some(groups) = text(options.groups)? {
        tls = tls.groups(groups);
    }
    if let Some(algorithms) = text(options.signature_algorithms)? {
        tls = tls.signature_algorithms(algorithms);
    }
    if let Some(path) = text(options.crl_file)? {
        tls = tls.crl_file(path);
    }
    // SAFETY: that many pointers, each null or C text (kmipkit.h).
    for path in unsafe { memory::texts(&options.crl_files) }.map_err(|f| f.at("crl_files"))? {
        tls = tls.crl_file(path);
    }
    if let Some(pem) = bytes(options.crl_pem).map_err(|f| f.at("crl_pem"))? {
        tls = tls.crl_pem(pem);
    }
    if options.disable_tls_session_reuse {
        tls = tls.disable_session_reuse();
    }
    tls = match options.minimum_tls_version {
        0 => tls,
        KMIP_TLS_1_2 => tls.minimum_version(TlsVersion::Tls12),
        KMIP_TLS_1_3 => tls.minimum_version(TlsVersion::Tls13),
        _ => {
            return Err(Failure::argument(
                "minimum_tls_version is not one of KMIP_TLS_*",
            ));
        }
    };
    match options.maximum_tls_version {
        0 => Ok(tls),
        KMIP_TLS_1_2 => Ok(tls.maximum_version(TlsVersion::Tls12)),
        KMIP_TLS_1_3 => Ok(tls.maximum_version(TlsVersion::Tls13)),
        _ => Err(Failure::argument(
            "maximum_tls_version is not one of KMIP_TLS_*",
        )),
    }
}

/// Checks the TLS settings of `options` without connecting: it reads the files
/// and gives everything to OpenSSL, as `kmip_connect` would, and keeps
/// nothing. `KMIP_STATUS_OK`, or `KMIP_STATUS_CONFIGURATION` with which one is wrong in
/// `kmip_error_values.setting`; or `KMIP_STATUS_INVALID_ARGUMENT`, and no `setting`, for
/// what these functions do not take: a certificate without its key, a number that is not
/// one of `KMIP_TLS_*`. Nothing is sent and no name is looked up: `host` and
/// the fields that are not of TLS are not looked at. Whether the server accepts them only
/// connecting says. A private key that OpenSSL reads from a device, with a provider
/// of its own, is asked for: its module is loaded, and may log in. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_options_check_tls(
    options: *const kmip_options,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: options of the caller that keep the rules of kmipkit.h.
        let options: kmip_options = unsafe { memory::sized(options) }?;
        // SAFETY: the same.
        Ok(unsafe { tls_of(&options) }?.check()?)
    })
}

/// The credentials of the options: the user name and password, if any, and
/// then those of `credentials`.
///
/// # Safety
/// The texts of `options` are null or C text, and its lists point to as many
/// values as they say.
pub(crate) unsafe fn credentials_of(options: &kmip_options) -> Result<Vec<Credential>, Failure> {
    // SAFETY: the caller's promise.
    let text = |pointer| unsafe { memory::text(pointer) };
    let mut credentials = Vec::new();
    match text(options.username)? {
        Some(username) => credentials.push(Credential::UsernameAndPassword {
            username,
            password: text(options.password)?.map(Secret::new),
        }),
        None if options.password.is_null() => {}
        None => return Err(Failure::argument("password needs username")),
    }
    // SAFETY: the caller's promise.
    let mut versions = unsafe { versions_said(options) }?;
    if versions.is_empty() {
        versions = Version::ALL.to_vec();
    }
    // SAFETY: the caller's promise.
    for item in
        unsafe { options.credentials.values() }.map_err(|failure| failure.at("credentials"))?
    {
        // The version is not agreed yet: one of those it can be will do.
        let mut read = Err(Failure::argument("no version"));
        for version in &versions {
            read = credential(*item, *version);
            if read.is_ok() {
                break;
            }
        }
        credentials.push(read.map_err(|failure| failure.at("credentials"))?);
    }
    Ok(credentials)
}

/// The server of the options: the one thing they must say.
///
/// # Safety
/// `options.host` is null or C text.
pub(crate) unsafe fn host_of(options: &kmip_options) -> Result<String, Failure> {
    // SAFETY: the caller's promise.
    unsafe { memory::text(options.host) }
        .map_err(|failure| failure.at("host"))?
        .ok_or_else(|| Failure::argument("host is required"))
}

/// The versions of KMIP of a list of the caller.
///
/// # Safety
/// `versions` points to as many numbers as it says.
unsafe fn versions_of(versions: &kmip_list<u32>) -> Result<Vec<Version>, Failure> {
    // SAFETY: the caller's promise.
    unsafe { versions.values() }
        .map_err(|failure| failure.at("versions"))?
        .iter()
        .map(|number| version(*number))
        .collect()
}

/// The versions the connection may speak: that of `version`, those of
/// `versions`, or none for every one of the library.
///
/// # Safety
/// The list of the options keeps the rules of the header.
pub(crate) unsafe fn versions_said(options: &kmip_options) -> Result<Vec<Version>, Failure> {
    if options.version != 0 {
        return Ok(vec![version(options.version)?]);
    }
    // SAFETY: the caller's promise.
    unsafe { versions_of(&options.versions) }
}

/// The builder the options describe.
///
/// # Safety
/// `options` is null or points to a `kmip_options` that keeps the rules of
/// the header.
pub(crate) unsafe fn builder(options: *const kmip_options) -> Result<ClientBuilder, Failure> {
    // SAFETY: the caller's promise.
    let options: kmip_options = unsafe { memory::sized(options) }?;
    // SAFETY: every text of the options is null or C text.
    let text = |pointer| unsafe { memory::text(pointer) };
    let named = |name: &str, failure: Failure| failure.at(name);

    // SAFETY: the caller's promise, of every one of these.
    let host = unsafe { host_of(&options) }?;
    // SAFETY: the same.
    let tls = unsafe { tls_of(&options) }?;

    let mut builder = Client::builder(host).tls(tls);
    if options.port != 0 {
        builder = builder.port(options.port);
    }
    // A path is of HTTPS requests: it turns them on, as in Rust.
    builder = match text(options.https_path)? {
        Some(path) => builder.https_path(path),
        None if options.https => builder.https(),
        None => builder,
    };
    builder = builder.encoding(item::encoding(options.encoding)?);
    if options.version != 0 {
        builder = builder.version(version(options.version)?);
    } else {
        // SAFETY: a list of the caller.
        let versions = unsafe { versions_of(&options.versions) }?;
        if !versions.is_empty() {
            builder = builder.versions(versions);
        }
    }
    if let Some(timeout) = wait(options.timeout_ms) {
        builder = builder.timeout(timeout);
    }
    if let Some(timeout) = wait(options.connect_timeout_ms) {
        builder = builder.connect_timeout(timeout);
    }
    // 0 says nothing: the default. Negative is no bound.
    if let Some(timeout) = wait(options.exchange_timeout_ms) {
        builder = builder.exchange_timeout(timeout);
    }
    if options.max_message_size != 0 || options.max_depth != 0 || options.max_message_items != 0 {
        let mut limits = limits(options.max_message_size, options.max_depth);
        limits.max_message_items = options.max_message_items;
        builder = builder.limits(limits);
    }
    if let Some(patience) = pool_wait(options.pool_wait_ms) {
        builder = builder.pool_wait(patience);
    }
    // SAFETY: the texts and the lists of the options are the caller's.
    for credential in unsafe { credentials_of(&options) }? {
        builder = builder.credential(credential);
    }
    // SAFETY: a list of the caller, of structures that start with their size.
    for vendor in
        unsafe { memory::sized_values(&options.vendors) }.map_err(|f| named("vendors", f))?
    {
        builder = builder.vendor(product(&vendor).map_err(|f| named("vendors", f))?);
    }
    // SAFETY: the texts of the options are null or C text.
    if let Some(profile) = unsafe { profile(options.profile_product, options.profile_version) }
        .map_err(|f| named("profile_product", f))?
    {
        builder = builder.profile(profile);
    }
    let numbers = SettingNumbers {
        tag_names: options.tag_names,
        enumeration_names: options.enumeration_names,
        mask_names: options.mask_names,
        extension_names: options.extension_names,
        json_numbers: options.json_numbers,
        json_date_times: options.json_date_times,
        structure_types: options.structure_types,
        xml_namespace: options.xml_namespace,
        text_reading: options.text_reading,
        unreadable_attributes: options.unreadable_attributes,
        keep_unread_answer: options.keep_unread_answer,
        identifier_check: options.identifier_check,
    };
    builder = builder.settings(numbers.settings()?);
    if let Some(negotiation) = choice(
        options.negotiation,
        "negotiation",
        "KMIP_NEGOTIATION",
        [Negotiation::UnreadableIsRefusal, Negotiation::OnlyRefusals],
    )? {
        builder = builder.negotiation(negotiation);
    }
    // SAFETY: null or a `kmip_retry` of the caller, which starts with its
    // size (kmipkit.h).
    if let Some(retry) = unsafe { retry_of(options.retry, "retry") }? {
        builder = builder.retry(retry);
    }
    // SAFETY: the same.
    if let Some(retry) = unsafe { retry_of(options.connect_retry, "connect_retry") }? {
        builder = builder.connect_retry(retry);
    }
    if let Some(connection) = connection_of(&options)? {
        builder = builder.connection(connection);
    }
    if let Some(trace) = tracer(options.trace, options.trace_user) {
        builder = builder.trace(trace);
    }
    if let Some(hook) = request_hook(options.request_hook, options.request_hook_user) {
        builder = builder.request_hook(hook);
    }
    // SAFETY: null or fields of the caller, which start with their size.
    let header_fields = unsafe { header_fields_of(options.header_fields) }?;
    Ok(builder.header_fields(header_fields))
}

/// Refuses a null place for a result: checked before anything is opened
/// or sent, so that the refusal means nothing was.
pub(crate) fn place_for<T>(out: *mut *mut T) -> Result<(), Failure> {
    if out.is_null() {
        return Err(Failure::argument("the place for the result is required"));
    }
    Ok(())
}

pub(crate) fn hand_over<T>(out: *mut *mut T, value: T) -> Result<(), Failure> {
    place_for(out)?;
    // SAFETY: the caller gave a place for one pointer (kmipkit.h).
    unsafe { out.write(Box::into_raw(Box::new(value))) };
    Ok(())
}

/// Connects to a server: TLS, and unless the options name one version, the
/// agreement on the version of KMIP. `client` receives the connection, to
/// free with `kmip_client_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connect(
    options: *const kmip_options,
    client: *mut *mut kmip_client,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(client)?;
        // SAFETY: the caller's promise (kmipkit.h).
        let connected = unsafe { builder(options) }?.connect()?;
        hand_over(client, kmip_client::own(connected))
    })
}

/// Closes a connection, or gives it back to its pool. Null is accepted.
///
/// What was changed on a client of a pool (`kmip_client_set_trace`,
/// `kmip_client_add_credential`, `kmip_client_add_vendor`,
/// `kmip_client_set_unreadable_attributes`, `kmip_client_set_settings`)
/// ends here: the pool lends the
/// connection again as it makes them, and a trace function set on it is not
/// called after this returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_free(client: *mut kmip_client) {
    guard_void(|| {
        if !client.is_null() {
            // SAFETY: a client this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(client) });
        }
    })
}

/// The version of KMIP the client speaks (`KMIP_VERSION_*`); 0 if `client`
/// is null. Any thread may call it, also while another uses the client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_version(client: *mut kmip_client) -> u32 {
    guard_value(0, || {
        // SAFETY: the caller's promise (kmipkit.h).
        unsafe { kmip_client::version_of(client) }.map_or(0, version_number)
    })
}

/// The TLS version of the connection, as OpenSSL names it (`"TLSv1.3"`):
/// for `kmip_client_copy_tls_detail`.
pub const KMIP_TLS_DETAIL_VERSION: u32 = 1;
/// The cipher suite, by its OpenSSL name (`"TLS_AES_256_GCM_SHA384"`).
pub const KMIP_TLS_DETAIL_CIPHER_SUITE: u32 = 2;
/// The key exchange group, by its name in the IANA registry of TLS
/// Supported Groups (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`), the
/// name `kmip_options.groups` takes; a group without a name there is its
/// number (`"0x11ee"`).
pub const KMIP_TLS_DETAIL_GROUP: u32 = 3;

/// What TLS agreed on for the connection the client has open, as text for
/// the caller to free with `kmip_string_free`: `detail` is one of
/// `KMIP_TLS_DETAIL_*`. Over HTTPS, that of the last connection opened;
/// with `KMIP_CONNECTION_PER_REQUEST`, that of the last one closed after its
/// request.
/// Null when no connection is open (after a failure, until the next request
/// opens another), when the transport is not TLS, when the key exchange used
/// no group (TLS 1.2 with RSA key transport or finite-field Diffie-Hellman),
/// or when `detail` is not one of those.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_copy_tls_detail(
    client: *mut kmip_client,
    detail: u32,
) -> *mut c_char {
    guard_pointer(|| {
        // SAFETY: the caller's promise (kmipkit.h).
        tls_detail(
            &unsafe { kmip_client::of_stream(client) }
                .ok()?
                .tls_details()?,
            detail,
        )
    })
}

/// One of `KMIP_TLS_DETAIL_*` of `details`, as text the caller frees.
pub(crate) fn tls_detail(details: &TlsDetails, detail: u32) -> Option<*mut c_char> {
    let text = match detail {
        KMIP_TLS_DETAIL_VERSION => &details.version,
        KMIP_TLS_DETAIL_CIPHER_SUITE => details.cipher_suite.as_ref()?,
        KMIP_TLS_DETAIL_GROUP => details.group.as_ref()?,
        _ => return None,
    };
    Some(memory::owned_text(text))
}

/// What TLS agreed on for the connection the client has open, all of it at
/// once: its version, cipher suite and key exchange group, as
/// `kmip_client_copy_tls_detail` says each. The three are of one connection:
/// asked for one by one, a transport of the caller that connects again between
/// two of them may answer of two. Each text is for the caller to free with
/// `kmip_string_free`, and null when it is not known (a key exchange may use no
/// group); a place that is null is not written. False, with the three null,
/// when no connection is open, when the transport is not TLS or if `client` is
/// null. From 1.6.0 on.
///
/// # Safety
/// `client` is null or a live client; each place is null or can hold a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_copy_tls_details(
    client: *mut kmip_client,
    version: *mut *mut c_char,
    cipher_suite: *mut *mut c_char,
    group: *mut *mut c_char,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promises.
        unsafe {
            tls_details([version, cipher_suite, group], || {
                kmip_client::of_stream(client).ok()?.tls_details()
            })
        }
    })
}

/// Writes the version, the cipher suite and the group of what `agreed` gives in
/// `places`, which are null first; false if it gives nothing.
///
/// # Safety
/// Each of `places` is null or can hold a pointer.
pub(crate) unsafe fn tls_details(
    places: [*mut *mut c_char; 3],
    agreed: impl FnOnce() -> Option<TlsDetails>,
) -> bool {
    for place in places.into_iter().filter(|place| !place.is_null()) {
        // SAFETY: the caller's promise.
        unsafe { place.write(ptr::null_mut()) };
    }
    let Some(details) = agreed() else {
        return false;
    };
    let which = [
        KMIP_TLS_DETAIL_VERSION,
        KMIP_TLS_DETAIL_CIPHER_SUITE,
        KMIP_TLS_DETAIL_GROUP,
    ];
    for (place, detail) in places.into_iter().zip(which) {
        if !place.is_null() {
            // SAFETY: the caller's promise.
            unsafe { place.write(tls_detail(&details, detail).unwrap_or(ptr::null_mut())) };
        }
    }
    true
}

/// Adds a credential sent with every request from now on: a *Credential*
/// structure built with `kmip_item_*`. For one the program has from the
/// start, `credentials` of `kmip_options`; this is for one it gets later,
/// such as the ticket of a *Login*.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_add_credential(
    client: *mut kmip_client,
    credential: *const kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        let credential = self::credential(credential, client.version())?;
        client.add_credential(credential);
        Ok(())
    })
}

/// Stops sending a credential added with `kmip_client_add_credential` or
/// given in `kmip_options`: every one equal to `credential` is removed.
/// `removed`, if not null, receives whether there was one. For the ticket of
/// a *Login* after *Logout*, or a credential that changed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_remove_credential(
    client: *mut kmip_client,
    credential: *const kmip_item,
    removed: *mut bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        let mut was = false;
        for reading in readings(credential, client.version())? {
            was |= client.remove_credential(&reading);
        }
        if !removed.is_null() {
            // SAFETY: the caller gave a place for one bool.
            unsafe { removed.write(was) };
        }
        Ok(())
    })
}

/// Tells the client one more product the server is, so that a request
/// using something its version does not have fails without being sent.
/// It also gives the names the product uses in JSON and XML: from now on
/// every exchange writes and reads them so, as a vendor of `kmip_options`
/// does from the start.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_add_vendor(
    client: *mut kmip_client,
    vendor: *const kmip_vendor,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        // SAFETY: a `kmip_vendor` of the caller, which starts with its size.
        client.add_vendor(unsafe { vendor_given(vendor) }?);
        Ok(())
    })
}

/// Changes what the client does with attributes it cannot read
/// (`KMIP_UNREADABLE_ATTRIBUTES_*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_set_unreadable_attributes(
    client: *mut kmip_client,
    unreadable_attributes: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        client.set_unreadable_attributes(unreadable(unreadable_attributes)?);
        Ok(())
    })
}

/// Changes the settings of the connection from now on: what `settings` says
/// over what the client had (its `kmip_options`, their profile, and what it
/// was told since); a field that is 0 leaves that setting as it was. A call
/// (`kmip_call`) still comes before them. They apply to the requests that
/// start after this returns, and to the connections the client opens again.
///
/// Like every function that takes a client, not while another thread uses
/// it. On a client of a pool (`kmip_pool_get`) they last until it is freed:
/// the pool lends the connection again with its own options. A `kmip_pool`
/// has no settings to change once made: its threads share them; a request
/// that needs others says so in its `kmip_call`. Those of an asynchronous
/// pool are changed with `kmip_async_pool_set_settings`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_set_settings(
    client: *mut kmip_client,
    settings: *const kmip_settings,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        // SAFETY: a structure of the caller that starts with its size.
        client.set_settings(unsafe { settings_given(settings) }?);
        Ok(())
    })
}

/// Fills `settings` (from `KMIP_SETTINGS_INIT`) with the settings of the
/// connection: what it was told, and what its profile says where it was not
/// told anything; 0 where neither says anything, which is the standard.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_settings(
    client: *mut kmip_client,
    settings: *mut kmip_settings,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        // SAFETY: a structure of the caller that starts with its size.
        unsafe { write_settings(settings, &client.settings()) }
    })
}

/// Sets the function told what the client does from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_set_trace(
    client: *mut kmip_client,
    trace: kmip_trace_function,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        match tracer(trace, user) {
            Some(trace) => client.set_trace(trace),
            None => client.clear_trace(),
        }
        Ok(())
    })
}

/// Sets the function asked about every request message from now on
/// (`kmip_options.request_hook`); null stops asking, and every request is
/// sent as the program wrote it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_set_request_hook(
    client: *mut kmip_client,
    hook: kmip_request_hook,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        match request_hook(hook, user) {
            Some(hook) => client.set_request_hook(hook),
            None => client.clear_request_hook(),
        }
        Ok(())
    })
}

// --- A pool -------------------------------------------------------------------

/// Connections to one server shared by several threads. Unlike a client, a
/// pool can be used by many threads at once.
pub struct kmip_pool(Pool);

/// A pool of at most `size` connections, opened as they are needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_new(
    options: *const kmip_options,
    size: usize,
    pool: *mut *mut kmip_pool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if size == 0 {
            return Err(Failure::argument("a pool has at least one connection"));
        }
        place_for(pool)?;
        // SAFETY: the caller's promise (kmipkit.h).
        let builder = unsafe { builder(options) }?;
        hand_over(pool, kmip_pool(builder.pool(size)?))
    })
}

pub(crate) fn pool<'a>(pool: *const kmip_pool) -> Result<&'a Pool, Failure> {
    // SAFETY: null or a pool this library returned (kmipkit.h).
    match unsafe { pool.as_ref() } {
        Some(pool) => Ok(&pool.0),
        None => Err(Failure::argument("pool is required")),
    }
}

/// Takes a connection of the pool, waiting for one if all are in use (as
/// long as `pool_wait_ms` says). It is a client like any other; freeing it
/// gives it back.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_get(
    pool_pointer: *const kmip_pool,
    client: *mut *mut kmip_client,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(client)?;
        let lent = pool(pool_pointer)?.get()?;
        hand_over(client, kmip_client::pooled(lent))
    })
}

/// The same without waiting: if every connection is in use, `client`
/// receives null and the call succeeds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_try_get(
    pool_pointer: *const kmip_pool,
    client: *mut *mut kmip_client,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if client.is_null() {
            return Err(Failure::argument("client is required"));
        }
        match pool(pool_pointer)?.try_get() {
            Some(lent) => hand_over(client, kmip_client::pooled(lent?)),
            None => {
                // SAFETY: the caller gave a place for one pointer.
                unsafe { client.write(ptr::null_mut()) };
                Ok(())
            }
        }
    })
}

/// Called when what a `kmip_pool_turn` waits for has come, with the `user` given
/// with it.
pub type kmip_turn_told = Option<unsafe extern "C" fn(*mut c_void)>;

/// The turn of a call that waits for a connection of a pool. It must not outlive the
/// pool. The calls on one turn are made one at a time, `kmip_pool_turn_take` and
/// `kmip_pool_turn_free` too, and neither of these two is called inside its own `told`.
pub struct kmip_pool_turn(Turn);

struct TurnTold(unsafe extern "C" fn(*mut c_void), *mut c_void);

// SAFETY: the header asks for a function, and a `user`, that can be used from any
// thread.
unsafe impl Send for TurnTold {}

impl TurnTold {
    fn tell(&self) {
        // SAFETY: the function of the caller, with its `user` (kmipkit.h).
        unsafe { (self.0)(self.1) }
    }
}

/// `kmip_pool_get` in two parts, for a program with a loop of its own, which must not
/// wait in a thread: this takes a turn, in the same queue as every other call, and does
/// not wait. When `kmip_pool_turn_left_ms` gives 0, `kmip_pool_turn_take` has a connection
/// for it, or its error. Ask it at once, and when `told` is called or that time passes.
///
/// `told` may be null. It is called from any thread, and not once
/// `kmip_pool_turn_take` or `kmip_pool_turn_free` have returned; it must not block nor
/// use the pool. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_turn_new(
    pool_pointer: *const kmip_pool,
    told: kmip_turn_told,
    user: *mut c_void,
    turn: *mut *mut kmip_pool_turn,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let told = told.map(|function| {
            let told = TurnTold(function, user);
            Box::new(move || told.tell()) as ToldTurn
        });
        place_for(turn)?;
        hand_over(turn, kmip_pool_turn(pool(pool_pointer)?.turn(None, told)))
    })
}

/// How many milliseconds the call may still wait: 0 once it has a connection or an
/// error, negative if it has no limit. 0 if `turn` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_turn_left_ms(turn: *const kmip_pool_turn) -> i64 {
    guard_value(0, || {
        // SAFETY: null or a turn this library returned (kmipkit.h).
        let left = unsafe { turn.as_ref() }.map_or(Some(Duration::ZERO), |turn| turn.0.left());
        // Up, so as not to ask before the time is over.
        let whole = |left: Duration| left.as_nanos().div_ceil(1_000_000);
        left.map_or(-1, |left| i64::try_from(whole(left)).unwrap_or(i64::MAX))
    })
}

/// The connection of the turn, as `kmip_pool_get` gives it, which may have to open it;
/// or its error. If it is not its turn yet, it waits. It frees the turn, whatever it
/// returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_turn_take(
    turn: *mut kmip_pool_turn,
    client: *mut *mut kmip_client,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if turn.is_null() {
            return Err(Failure::argument("turn is required"));
        }
        // SAFETY: a turn this library returned, freed once (kmipkit.h).
        let turn = unsafe { Box::from_raw(turn) };
        place_for(client)?;
        hand_over(client, kmip_client::pooled(turn.0.take()?))
    })
}

/// Leaves the queue: a turn that is not to be taken. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_turn_free(turn: *mut kmip_pool_turn) {
    guard_void(|| {
        if !turn.is_null() {
            // SAFETY: a turn this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(turn) });
        }
    })
}

/// How many connections the pool may have.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_size(pool_pointer: *const kmip_pool) -> usize {
    guard_value(0, || pool(pool_pointer).map_or(0, Pool::size))
}

/// How many connections nobody is using. One that was closed, after a failure, a cancelled
/// request or each request, counts too: its next request opens it again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_idle(pool_pointer: *const kmip_pool) -> usize {
    guard_value(0, || pool(pool_pointer).map_or(0, Pool::idle))
}

/// How many connections the pool has lent and not had back. From 1.2.0
/// on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_in_use(pool_pointer: *const kmip_pool) -> usize {
    guard_value(0, || pool(pool_pointer).map_or(0, Pool::in_use))
}

/// Closes the pool and the clients it lent, each after the call it is in,
/// which ends as it would have. May be called from any thread.
///
/// Then `kmip_pool_get`, one that waits for a connection too, and every call
/// of a client lent before fail with `KMIP_STATUS_CONFIGURATION`, and nothing
/// is sent. The connections nobody uses are closed now, and that of each
/// client lent when it is freed. The clients and the pool are still to be
/// freed. Closing twice does nothing. Null is accepted. It does not wait for
/// the calls under way: `kmip_pool_close_and_wait` does. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_close(pool_pointer: *const kmip_pool) {
    guard_void(|| {
        if let Ok(pool) = pool(pool_pointer) {
            pool.close();
        }
    })
}

/// `kmip_pool_close`, and waits until no request of the clients it lent is
/// under way. It does not wait for those clients to be freed. Not to be called
/// from a function that a request waits for (a trace, a request hook, a
/// `kmip_transport`): it would wait for itself. Null is accepted. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_close_and_wait(pool_pointer: *const kmip_pool) {
    guard_void(|| {
        if let Ok(pool) = pool(pool_pointer) {
            pool.close_and_wait();
        }
    })
}

/// Whether the pool was closed (`kmip_pool_close`, `kmip_pool_close_and_wait`).
/// True if `pool` is null. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_is_closed(pool_pointer: *const kmip_pool) -> bool {
    guard_value(true, || pool(pool_pointer).map_or(true, Pool::is_closed))
}

/// Closes the pool, as `kmip_pool_close` does, and frees it. No other call may
/// be using the pool: where another thread may be, call `kmip_pool_close` first,
/// and this once that thread is done. A client it lent may be freed before or
/// after; until then its calls fail with `KMIP_STATUS_CONFIGURATION`. Null is
/// accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_free(pool: *mut kmip_pool) {
    guard_void(|| {
        if !pool.is_null() {
            // SAFETY: a pool this library returned, freed once (kmipkit.h).
            let pool = unsafe { Box::from_raw(pool) };
            pool.0.close();
        }
    })
}

// --- A transport of the caller ----------------------------------------------------

/// Why an exchange failed, if its function does not say.
const NO_RESPONSE: &str = "the transport gave no response";

/// Where a transport of the caller leaves the answer to a request. The
/// answer can carry a key: a copy given and then replaced, or left over
/// after a failure, is erased.
#[derive(Debug)]
pub struct kmip_reply {
    message: Option<Answered>,
    failure: Option<transport::Error>,
    /// The largest message taken, in bytes.
    most: usize,
}

/// A message the caller's transport gives: a copy, or, if it is over the
/// limit, how many bytes it says it has.
pub(crate) type Answered = Result<Zeroizing<Vec<u8>>, usize>;

/// `None` if `data` is null. Over the limit, nothing is read nor copied.
///
/// # Safety
/// `data` is null or points to `len` readable bytes.
pub(crate) unsafe fn answered(data: *const u8, len: usize, most: usize) -> Option<Answered> {
    if data.is_null() {
        return None;
    }
    if len > most {
        return Some(Err(len));
    }
    // SAFETY: the caller's promise.
    let answer = unsafe { (kmip_bytes { data, len }).secret() };
    answer.ok().flatten().map(Ok)
}

/// Gives the answer: one whole message, in TTLV or in the encoding the
/// transport says (`kmip_transport.encoding`). Without bytes
/// (`data` null) there is no answer, also if one was given before, and the
/// exchange fails.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_reply_set(reply: *mut kmip_reply, data: *const u8, len: usize) {
    guard_void(|| {
        // SAFETY: the reply given to the function of the transport; bytes of
        // the caller (kmipkit.h).
        if let Some(reply) = unsafe { reply.as_mut() } {
            // An answer given before is erased as it is replaced.
            // SAFETY: as above.
            reply.message = unsafe { answered(data, len, reply.most) };
        }
    })
}

/// Says why there is no answer: the exchange fails, also if an answer was
/// given, with `KMIP_STATUS_CONNECTION`, and the transport is closed.
/// `message` is copied, and may be null. If nothing was sent and the
/// connection is as it was, `kmip_reply_fail_unsent`; to say another kind of
/// error, `kmip_reply_fail_with`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_reply_fail(reply: *mut kmip_reply, message: *const c_char) {
    guard_void(|| {
        // SAFETY: the reply given to the function of the transport; C text.
        if let Some(reply) = unsafe { reply.as_mut() } {
            // SAFETY: as above.
            let message = unsafe { memory::reason(message) };
            reply.failure = Some(failed(message));
        }
    })
}

/// `kmip_reply_fail` with the kind of error the call fails with, as those of the
/// library's own connections: `KMIP_STATUS_TIMEOUT` (the time of
/// `limit_next_exchange` was over), `KMIP_STATUS_TLS` (the TLS handshake
/// failed, so that nothing was sent), `KMIP_STATUS_HTTP` or
/// `KMIP_STATUS_INVALID_RESPONSE`. Any other `status` is
/// `KMIP_STATUS_CONNECTION`. The transport is closed. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_reply_fail_with(
    reply: *mut kmip_reply,
    status: kmip_status,
    message: *const c_char,
) {
    guard_void(|| {
        // SAFETY: the reply given to the function of the transport; C text.
        if let Some(reply) = unsafe { reply.as_mut() } {
            // SAFETY: as above.
            let message = unsafe { memory::reason(message) };
            reply.failure = Some(failed_with(status, message));
        }
    })
}

/// Says that nothing was sent, why, and that the connection is as it was: the
/// call fails with `KMIP_STATUS_CONFIGURATION`, `kmip_error_nothing_was_sent`
/// is true, and the transport is not closed, so that the next call uses it.
/// For what the transport finds wrong before it writes. `message` is copied,
/// and may be null. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_reply_fail_unsent(reply: *mut kmip_reply, message: *const c_char) {
    guard_void(|| {
        // SAFETY: the reply given to the function of the transport; C text.
        if let Some(reply) = unsafe { reply.as_mut() } {
            // SAFETY: as above.
            let message = unsafe { memory::reason(message) };
            reply.failure = Some(unsent(message));
        }
    })
}

/// Where the `tls_details` of a transport of the caller says what TLS agreed
/// on for its connection. From 1.5.0 on.
#[derive(Debug, Default)]
pub struct kmip_tls_details(Option<TlsDetails>);

/// Gives the details: the version of TLS (`"TLSv1.3"`), its cipher suite and
/// its key exchange group, as `KMIP_TLS_DETAIL_*` say them. They are copied.
/// `cipher_suite` and `group` may be null; a null `version` says that there
/// are none. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tls_details_set(
    details: *mut kmip_tls_details,
    version: *const c_char,
    cipher_suite: *const c_char,
    group: *const c_char,
) {
    guard_void(|| {
        // SAFETY: what was given to the function of the transport; C text.
        if let Some(details) = unsafe { details.as_mut() } {
            // SAFETY: as above.
            details.0 = unsafe {
                memory::reason(version).map(|version| {
                    let mut said = TlsDetails::new(version);
                    said.cipher_suite = memory::reason(cipher_suite);
                    said.group = memory::reason(group);
                    said
                })
            };
        }
    })
}

/// A way of the caller's own to carry messages (a tunnel, a test double...).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_transport {
    /// `sizeof` this structure, from its `_INIT` macro: the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// Given to the functions as their first argument.
    pub user: *mut c_void,
    /// Sends one request message (in TTLV, or in `encoding`) and leaves the
    /// response, written in the same, in `reply`
    /// with `kmip_reply_set`, or the reason there is none with
    /// `kmip_reply_fail` or `kmip_reply_fail_with`. If its connection is lost it
    /// fails, and does not open another by itself: the library cannot see that,
    /// and `kmip_purge` would destroy an object through a connection on which
    /// nobody looked at it.
    pub exchange: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut kmip_reply)>,
    /// Called once: when the client is freed; when an exchange fails (the
    /// function said `kmip_reply_fail`, or gave no answer), since a late
    /// answer must not be read as the answer to the next request; an answer
    /// given with `kmip_reply_set` keeps the transport even when it cannot
    /// be read, and so does `kmip_reply_fail_unsent`; or by
    /// `kmip_client_over` itself when it fails after taking the transport
    /// (agreeing on the version, for one). Not called
    /// when this structure is refused (a `size` not set, no `exchange`).
    /// May be null.
    pub close: Option<unsafe extern "C" fn(*mut c_void)>,
    /// `KMIP_ENCODING_*`: what the messages are written in. 0: TTLV. With
    /// JSON or XML, `exchange` and `reply` are given the message as that
    /// text, and what `exchange` and `receive` give is read as it: the
    /// library translates, with the names and settings of the client. From
    /// 1.4.0 on, as every field that follows: an earlier library does not
    /// look at them, and gives TTLV.
    pub encoding: u32,
    /// The version of TLS of the connection the messages travel on, for
    /// `kmip_client_copy_tls_detail` (`KMIP_TLS_DETAIL_VERSION`), if the
    /// program opened one: `"TLSv1.3"`. Copied, as the two that follow.
    /// Null: not TLS, or not said, and those two mean nothing. For a
    /// connection that changes, `tls_details`.
    pub tls_version: *const c_char,
    /// Its cipher suite (`KMIP_TLS_DETAIL_CIPHER_SUITE`). May be null.
    pub tls_cipher_suite: *const c_char,
    /// Its key exchange group (`KMIP_TLS_DETAIL_GROUP`). May be null.
    pub tls_group: *const c_char,
    /// Called before `exchange` for a call with a time limit of its own
    /// (`kmip_call.exchange_timeout_ms`): the milliseconds the next
    /// exchange, and only that one, may take; negative is no limit. The
    /// transport keeps it: the library cannot interrupt `exchange`. False:
    /// it cannot, and the call fails with `KMIP_STATUS_CONFIGURATION`,
    /// nothing sent. Null: the same as false.
    pub limit_next_exchange: Option<unsafe extern "C" fn(*mut c_void, i64) -> bool>,
    /// Waits for the next request message of the server, once the two ends
    /// exchanged roles, and leaves it in `reply` with `kmip_reply_set`; or
    /// why it cannot with `kmip_reply_fail`. Neither: the server closed the
    /// connection. With this and `reply`, `kmip_client_serve` works over
    /// the transport; without either it fails with
    /// `KMIP_STATUS_CONFIGURATION`, nothing sent.
    pub receive: Option<unsafe extern "C" fn(*mut c_void, *mut kmip_reply)>,
    /// Sends the response message to the request just received. If it
    /// cannot, it says why with `kmip_reply_fail`; nothing else is read of
    /// `failure`.
    pub reply: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut kmip_reply)>,
    /// What TLS agreed on for the connection there is now, given with
    /// `kmip_tls_details_set`: called each time `kmip_client_copy_tls_detail`
    /// asks, on its thread. The three texts above are then not looked at.
    /// Null: they are what is said. From 1.5.0 on, as every field that
    /// follows: an earlier library does not look at them.
    pub tls_details: Option<unsafe extern "C" fn(*mut c_void, *mut kmip_tls_details)>,
    /// The largest message `receive` may give, in bytes. 0: the default, 16
    /// MiB.
    pub max_message_size: usize,
    /// The deepest nesting of such a message. 0: the default, 64 levels. At
    /// most 128: more is taken as 128.
    pub max_depth: usize,
    /// The most items of such a message, counting each structure and each
    /// field. 0: the default, 262,144, or one for each 64 bytes of
    /// `max_message_size` if that is more. From 1.6.0 on: an earlier library
    /// does not look at it.
    pub max_message_items: usize,
}

/// How the messages of a transport of the caller are written, and what it
/// says of its TLS.
pub(crate) struct Carried {
    pub(crate) encoding: Encoding,
    pub(crate) tls: Option<TlsDetails>,
}

impl Carried {
    /// From the fields of a `kmip_transport` or `kmip_async_transport`.
    ///
    /// # Safety
    /// The texts are null or C text of the caller.
    pub(crate) unsafe fn of(
        encoding: u32,
        version: *const c_char,
        cipher_suite: *const c_char,
        group: *const c_char,
    ) -> Result<Carried, Failure> {
        // SAFETY: the caller's promise.
        let (version, cipher_suite, group) = unsafe {
            (
                memory::text(version)?,
                memory::text(cipher_suite)?,
                memory::text(group)?,
            )
        };
        Ok(Carried {
            encoding: item::encoding(encoding).map_err(|failure| failure.at("encoding"))?,
            tls: version.map(|version| {
                let mut details = TlsDetails::new(version);
                details.cipher_suite = cipher_suite;
                details.group = group;
                details
            }),
        })
    }

    /// The answer of the caller's transport, in TTLV and as it was written.
    pub(crate) fn read(
        &self,
        answer: Answered,
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        self.encoding
            .read_keeping_text(self.whole(answer)?, &Limits::default(), naming)
    }

    /// The message, unless it was over the limit. The transport goes on, as
    /// with any other message that cannot be read.
    fn whole(&self, message: Answered) -> Result<Zeroizing<Vec<u8>>, transport::Error> {
        message.map_err(|len| self.encoding.over_limit(len, &Limits::default()))
    }
}

/// A time as the caller's transport is told it: negative is no limit.
pub(crate) fn milliseconds(limit: Option<Duration>) -> i64 {
    limit.map_or(-1, |limit| {
        i64::try_from(limit.as_millis()).unwrap_or(i64::MAX)
    })
}

/// What a transport of the caller says of its TLS now, if it has a function
/// for it.
pub(crate) fn tls_now(
    function: Option<unsafe extern "C" fn(*mut c_void, *mut kmip_tls_details)>,
    user: *mut c_void,
    fixed: &Option<TlsDetails>,
) -> Option<TlsDetails> {
    let Some(function) = function else {
        return fixed.clone();
    };
    let mut details = kmip_tls_details::default();
    // SAFETY: the function the caller gave, with the user it gave.
    unsafe { function(user, &mut details) };
    details.0
}

/// The limits the caller gives, where 0 is the default.
pub(crate) fn limits(max_message_size: usize, max_depth: usize) -> Limits {
    let mut limits = Limits::default();
    if max_message_size != 0 {
        limits.max_message_size = max_message_size;
    }
    if max_depth != 0 {
        limits.max_depth = max_depth;
    }
    limits
}

struct Foreign {
    transport: kmip_transport,
    carried: Carried,
    /// Of the requests of the server.
    limits: Limits,
    /// How the requests of the server are read, and answered.
    serving: Naming,
}

impl Foreign {
    /// One exchange, writing and reading JSON and XML as `naming` says.
    fn exchange_as(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        let request = self.carried.encoding.write(request, naming)?;
        let answer = asked(&Limits::default(), |reply| {
            if let Some(exchange) = self.transport.exchange {
                // SAFETY: the function the caller gave, with the user it gave.
                unsafe { exchange(self.transport.user, request.as_ptr(), request.len(), reply) };
            }
        })?;
        self.carried
            .read(answer.ok_or_else(|| failed(None))?, naming)
    }
}

/// What a function of the caller's transport leaves in its reply.
fn asked(
    limits: &Limits,
    call: impl FnOnce(*mut kmip_reply),
) -> Result<Option<Answered>, transport::Error> {
    let mut reply = kmip_reply {
        message: None,
        failure: None,
        most: limits.max_message_size,
    };
    call(&mut reply);
    match reply.failure {
        Some(why) => Err(why),
        None => Ok(reply.message),
    }
}

pub(crate) fn failed(why: Option<String>) -> transport::Error {
    transport::Error::Io(io::Error::other(why.unwrap_or_else(|| NO_RESPONSE.into())))
}

/// The error of a transport that says its kind, which decides that of the call.
pub(crate) fn failed_with(status: kmip_status, why: Option<String>) -> transport::Error {
    const TIMEOUT: u32 = ErrorKind::Timeout.code();
    const TLS: u32 = ErrorKind::Tls.code();
    const HTTP: u32 = ErrorKind::Http.code();
    const INVALID_RESPONSE: u32 = ErrorKind::InvalidResponse.code();
    let said = |why: Option<String>| why.unwrap_or_else(|| NO_RESPONSE.into());
    match status {
        TIMEOUT => transport::Error::Io(io::Error::new(io::ErrorKind::TimedOut, said(why))),
        TLS => transport::Error::Handshake(said(why)),
        HTTP => transport::Error::Http(said(why)),
        INVALID_RESPONSE => transport::Error::Framing(DecodeError::other(said(why))),
        _ => failed(why),
    }
}

/// The error of a transport that sent nothing and can be used again.
pub(crate) fn unsent(why: Option<String>) -> transport::Error {
    transport::Error::Configuration(match why {
        Some(why) => format!("{}: {why}", transport::NOTHING_SENT),
        None => transport::NOTHING_SENT.to_string(),
    })
}

// SAFETY: the header asks for functions, and a `user`, that can be used
// from whichever thread uses the client.
unsafe impl Send for Foreign {}

impl Transport for Foreign {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.carried.encoding)
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        tls_now(
            self.transport.tls_details,
            self.transport.user,
            &self.carried.tls,
        )
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let received = self.exchange_keeping_text(request)?;
        drop(received.text.map(|(_, text)| Zeroizing::new(text)));
        Ok(received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, transport::Error> {
        self.exchange_as(request, &Naming::default())
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        self.exchange_as(request, naming)
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) -> bool {
        let milliseconds = milliseconds(limit);
        self.transport.limit_next_exchange.is_some_and(|limit| {
            // SAFETY: the function the caller gave, with the user it gave.
            unsafe { limit(self.transport.user, milliseconds) }
        })
    }

    fn responder(&mut self) -> Option<&mut dyn Responder> {
        (self.transport.receive.is_some() && self.transport.reply.is_some())
            .then_some(self as &mut dyn Responder)
    }
}

impl Responder for Foreign {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
        let limits = self.limits;
        let request = asked(&limits, |reply| {
            if let Some(receive) = self.transport.receive {
                // SAFETY: the function the caller gave, with the user it gave.
                unsafe { receive(self.transport.user, reply) };
            }
        })?;
        request
            .map(|request| {
                let encoding = self.carried.encoding;
                let request = request.map_err(|_| encoding.request_over_limit(&limits))?;
                encoding.read(request, &limits, &self.serving)
            })
            .transpose()
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), transport::Error> {
        let response = self.carried.encoding.write(response, &self.serving)?;
        asked(&Limits::default(), |failure| {
            if let Some(reply) = self.transport.reply {
                // SAFETY: the function the caller gave, with the user it gave.
                unsafe {
                    reply(
                        self.transport.user,
                        response.as_ptr(),
                        response.len(),
                        failure,
                    )
                };
            }
        })
        .map(drop)
    }

    fn limits(&self) -> Limits {
        self.limits
    }

    fn set_naming(&mut self, naming: Option<Naming>) {
        self.serving = naming.unwrap_or_default();
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        if let Some(close) = self.transport.close {
            // SAFETY: the function the caller gave, called once.
            unsafe { close(self.transport.user) };
        }
    }
}

/// A client over a transport of the caller. `version` is the version of
/// KMIP to speak (`KMIP_VERSION_*`), or 0 to ask the server which.
///
/// The client cannot open the transport again, and repeats nothing: once
/// an exchange has failed and the transport is closed (its `close`), every
/// later call fails with `KMIP_STATUS_CONNECTION` without sending
/// anything. Make a new client over a new transport then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_over(
    transport: *const kmip_transport,
    version_number: u32,
    client: *mut *mut kmip_client,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(client)?;
        if transport.is_null() {
            return Err(Failure::argument(
                "a transport with an exchange function is required",
            ));
        }
        // SAFETY: a `kmip_transport` of the caller, which starts with its
        // size.
        let transport = unsafe { memory::sized_known(transport) }?;
        if transport.exchange.is_none() {
            return Err(Failure::argument(
                "a transport with an exchange function is required",
            ));
        }
        // SAFETY: C text of the caller (kmipkit.h).
        let carried = unsafe {
            Carried::of(
                transport.encoding,
                transport.tls_version,
                transport.tls_cipher_suite,
                transport.tls_group,
            )
        }?;
        let mut limits = limits(transport.max_message_size, transport.max_depth);
        limits.max_message_items = transport.max_message_items;
        let transport = Foreign {
            transport,
            carried,
            limits,
            serving: Naming::default(),
        };
        let connected = match version_number {
            0 => Client::negotiate(transport)?,
            number => Client::over(transport, version(number)?),
        };
        hand_over(client, kmip_client::own(connected))
    })
}

// --- The names of a vendor --------------------------------------------------------

pub(crate) fn vendor(product_name: *const c_char) -> Option<&'static Vendor> {
    let vendor = kmip_vendor {
        size: size_of::<kmip_vendor>(),
        product: product_name,
        versioned: false,
        major: 0,
        minor: 0,
        patch: 0,
    };
    product(&vendor).ok().map(|product| product.vendor)
}

/// The full name of a product the library has the extensions of
/// (`"Cosmian KMS"` for `"cosmian"`), or null if it knows none called so:
/// what `kmip_vendor.product` accepts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_product(name: *const c_char) -> *const c_char {
    guard_value(std::ptr::null(), || {
        vendor(name).map_or(ptr::null(), |vendor| memory::static_text(vendor.product))
    })
}

/// Loads what a vendor's product adds to KMIP from the file `path`, a
/// `vendor.yaml` (vendors/README.md), for the rest of the program: for a
/// product the library does not have. From then on the library takes its name
/// wherever it takes one (`kmip_vendor.product`, `kmip_vendor_tag`...).
/// `product`, which may be null, receives that name, which lives as long as
/// the program.
///
/// The same table loaded again is the one loaded first. The file is refused,
/// with all that is wrong in the message of the error, each with its line and
/// key (`KMIP_STATUS_INVALID_ARGUMENT`; as values, `kmip_error_problem_at`), if it is not in the format, if it uses a
/// number or a name KMIP does not leave to vendors, if it says something else
/// than the table the library has of that product, or if the program has
/// loaded as many as it may (256). Its `attributes` are checked and not kept:
/// a vendor attribute is asked for with its two texts. Safe from any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_load_file(
    path: *const c_char,
    product: *mut *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let path =
            unsafe { memory::text(path) }?.ok_or_else(|| Failure::argument("path is required"))?;
        let (vendor, text) = vendors::load_file_and_text(path).map_err(profiles::Error::Load)?;
        also_loaded(KMIP_LOADED_VENDOR, vendor, &text);
        // SAFETY: the caller's promise (kmipkit.h).
        unsafe { vendor_loaded(vendor, product) }
    })
}

/// Loads what a vendor's product adds to KMIP from the text of a
/// `vendor.yaml`, as `kmip_vendor_load_file` does from a file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_load_text(
    text: *const c_char,
    product: *mut *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let text =
            unsafe { memory::text(text) }?.ok_or_else(|| Failure::argument("text is required"))?;
        let vendor = vendors::load_str(&text).map_err(profiles::Error::Load)?;
        also_loaded(KMIP_LOADED_VENDOR, vendor, &text);
        // SAFETY: the caller's promise (kmipkit.h).
        unsafe { vendor_loaded(vendor, product) }
    })
}

/// Checks the text of a `vendor.yaml` without loading it, as the command
/// `kmipkit vendor check` does: `KMIP_STATUS_OK`, or the error has all that is
/// wrong (`kmip_error_problem_at`). It is stricter than `kmip_vendor_load_text`
/// in one thing: the file has to be in the format of now, and one of KMIPKit
/// 1.5.0, without `format`, is refused. It is not compared with the tables the
/// library has of that product. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_validate(
    text: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: C text of the caller (kmipkit.h).
        let text =
            unsafe { memory::text(text) }?.ok_or_else(|| Failure::argument("text is required"))?;
        Ok(vendors::check(&text).map_err(profiles::Error::Load)?)
    })
}

/// Gives the name of a product loaded.
///
/// # Safety
/// `product` is null or a place to write a pointer.
unsafe fn vendor_loaded(
    vendor: &'static Vendor,
    product: *mut *const c_char,
) -> Result<(), Failure> {
    if !product.is_null() {
        // SAFETY: the caller's promise.
        unsafe { product.write(memory::static_text(vendor.product)) };
    }
    Ok(())
}

/// How many products the library has the extensions of: those built into it,
/// then those loaded (`kmip_vendor_load_file`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_product_count() -> usize {
    guard_value(0, || vendors::all().len())
}

/// The full name of the product at `index` (from 0 to
/// `kmip_vendor_product_count() - 1`), or null beyond.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_product_at(index: usize) -> *const c_char {
    guard_value(std::ptr::null(), || {
        vendors::all()
            .get(index)
            .map_or(ptr::null(), |vendor| memory::static_text(vendor.product))
    })
}

/// One tag, or one enumeration value, that a vendor's product adds to KMIP.
/// The library makes it, and every text in it, once, and never frees them; a
/// later release may add fields at its end.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_vendor_entry {
    /// `sizeof(kmip_vendor_entry)` of the library that made it: a field that
    /// does not fit in it is not there (a program built with a newer header
    /// than the library reads a field only if `offsetof` it is below
    /// `size`).
    pub size: usize,
    /// The number of the tag, or of the value.
    pub value: u32,
    /// The type of a tag's value (`KMIP_ITEM_TYPE_*`); 0 for an enumeration
    /// value.
    pub item_type: u32,
    /// A name for people: `"Certificate Attributes"`.
    pub name: *const c_char,
    /// The name the product uses in JSON and XML, which `kmip_vendor_tag`
    /// and `kmip_vendor_value` take. Null if the product's name is one KMIP
    /// gives to something else: it is always written in hexadecimal.
    pub wire_name: *const c_char,
    /// The name of the enumeration in the specification (`"Block Cipher
    /// Mode"`), or that of the vendor's tag it is of; null for a tag.
    pub enumeration: *const c_char,
    /// The standard tags whose values are of that enumeration; empty for a
    /// tag, and for an enumeration of the vendor's own.
    pub tags: kmip_list<u32>,
    /// The first version of the product known to have it: `"5.30.0"`;
    /// `"0.0.0"` if its file says none.
    pub since: *const c_char,
    /// Whether the product introduced it in `since`. If not, `since` is the
    /// oldest version checked, and whether earlier ones have it is not
    /// known.
    pub introduced: bool,
    /// The last version that has it, or null while it is still there.
    pub until: *const c_char,
}

// SAFETY: what its pointers point to is never freed nor changed.
unsafe impl Send for kmip_vendor_entry {}
// SAFETY: as above.
unsafe impl Sync for kmip_vendor_entry {}

/// What a vendor adds, as C reads it: the tags, then the values.
type VendorEntries = [Vec<kmip_vendor_entry>; 2];

fn vendor_entries(product: *const c_char) -> Option<&'static VendorEntries> {
    // One for each product asked about, made once.
    static ENTRIES: Mutex<Vec<(&str, &VendorEntries)>> = Mutex::new(Vec::new());
    let vendor = vendor(product)?;
    let mut all = ENTRIES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, entries)) = all.iter().find(|(product, _)| *product == vendor.product) {
        return Some(entries);
    }
    let entries: &'static VendorEntries = Box::leak(Box::new(entries_of(vendor)));
    all.push((vendor.product, entries));
    Some(entries)
}

fn entries_of(vendor: &vendors::Vendor) -> VendorEntries {
    let keep =
        |version: vendors::ProductVersion| memory::leaked_text(&version.to_string()).as_ptr();
    let optional = |text: &'static str| {
        if text.is_empty() {
            ptr::null()
        } else {
            memory::static_text(text)
        }
    };
    let entry = |value, name, wire_name, life: vendors::Life| kmip_vendor_entry {
        size: size_of::<kmip_vendor_entry>(),
        value,
        item_type: 0,
        name: memory::static_text(name),
        wire_name: optional(wire_name),
        enumeration: ptr::null(),
        tags: kmip_list {
            items: ptr::null(),
            count: 0,
        },
        since: keep(life.since),
        introduced: life.since_is == vendors::Since::Introduced,
        until: life.until.map_or(ptr::null(), keep),
    };
    let tags = vendor.tags.iter().map(|tag| kmip_vendor_entry {
        item_type: tag.item_type.value(),
        ..entry(tag.value, tag.name, tag.wire_name, tag.life)
    });
    let values = vendor.values.iter().map(|value| {
        // Leaked, as the texts are: made once.
        let tags: &'static [u32] = Vec::leak(value.tags.iter().map(|tag| tag.value()).collect());
        kmip_vendor_entry {
            enumeration: memory::static_text(value.enumeration),
            tags: kmip_list::of(tags),
            ..entry(value.value, value.name, value.wire_name, value.life)
        }
    });
    [tags.collect(), values.collect()]
}

/// How many tags a vendor's product adds, from its name; 0 if the product is
/// not known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_tag_count(product: *const c_char) -> usize {
    guard_value(0, || {
        vendor_entries(product).map_or(0, |[tags, _]| tags.len())
    })
}

/// The tag at `index` (from 0 to `kmip_vendor_tag_count - 1`) of those the
/// product adds, or null beyond. It lives as long as the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_tag_at(
    product: *const c_char,
    index: usize,
) -> *const kmip_vendor_entry {
    guard_value(ptr::null(), || {
        vendor_entries(product)
            .and_then(|[tags, _]| tags.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// How many values a vendor's product adds to the enumerations of KMIP, from
/// its name; 0 if the product is not known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_value_count(product: *const c_char) -> usize {
    guard_value(0, || {
        vendor_entries(product).map_or(0, |[_, values]| values.len())
    })
}

/// The value at `index` (from 0 to `kmip_vendor_value_count - 1`) of those
/// the product adds, or null beyond. It lives as long as the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_value_at(
    product: *const c_char,
    index: usize,
) -> *const kmip_vendor_entry {
    guard_value(ptr::null(), || {
        vendor_entries(product)
            .and_then(|[_, values]| values.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// The number of a tag of a vendor from the name of its product and the
/// name the vendor writes the tag with in JSON and XML
/// (`kmip_vendor_tag("Cosmian KMS", "CertificateAttributes")`); 0 if the
/// product or the name is not known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_tag(product: *const c_char, name: *const c_char) -> u32 {
    guard_value(0, || {
        // SAFETY: C text (kmipkit.h).
        let Ok(Some(name)) = (unsafe { memory::text(name) }) else {
            return 0;
        };
        vendor(product)
            .and_then(|vendor| vendor.tag_named(&name))
            .map_or(0, |entry| entry.value)
    })
}

/// The number of a value a vendor adds to the enumeration of the tag `tag`,
/// from its name; 0 if it is not known. The tag is one of the standard or, for
/// an enumeration of the vendor's own, one of the vendor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_vendor_value(
    product: *const c_char,
    tag: u32,
    name: *const c_char,
) -> u32 {
    guard_value(0, || {
        // SAFETY: C text (kmipkit.h).
        let (Ok(Some(name)), Ok(tag)) = (unsafe { memory::text(name) }, TagId::new(tag)) else {
            return 0;
        };
        vendor(product)
            .and_then(|vendor| vendor.value_of_named(tag, &name))
            .map_or(0, |entry| entry.value)
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::sync::Mutex;

    use super::*;

    static TOLD: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// The profile and the settings are those of the connection.
    #[test]
    fn a_refusal_says_the_profile_the_request_was_written_with() {
        let profile = profiles::cosmian_kms("5.30.0").unwrap();
        let settings = Settings::new().mask_names(MaskNames::Number);
        let sent = kmipkit::client::Sent::new(Encoding::Json, settings, Some(profile))
            .with_operation(spec::Operation::Get);
        let sent = Sent::of(&sent);
        // SAFETY: what `sent` keeps, and a profile that is never freed.
        let (settings, profile) = unsafe { (&*sent.c.settings, &*sent.c.profile) };
        assert_eq!(settings.mask_names, KMIP_MASK_NAMES_NUMBER);
        assert_eq!(settings.tag_names, 0);
        assert_eq!(profile.profile.product_name(), "Cosmian KMS");
        assert_eq!(sent.c.operation, spec::Operation::Get.value());
    }

    /// 0 leaves the default, and only a negative has no limit.
    #[test]
    fn how_long_a_pool_waits() {
        let said = |pool_wait_ms: i64| {
            // SAFETY: all of it zeros and nulls is what `KMIP_OPTIONS_INIT` is.
            let mut options: kmip_options = unsafe { std::mem::zeroed() };
            options.size = size_of::<kmip_options>();
            options.host = c"localhost".as_ptr();
            options.pool_wait_ms = pool_wait_ms;
            // SAFETY: the options, and their text, of this test.
            let builder = unsafe { builder(&options) }.ok().unwrap();
            let shown = format!("{builder:?}");
            let from = shown.find("pool_wait: ").unwrap() + "pool_wait: ".len();
            shown[from..].split(", ").next().unwrap().to_string()
        };
        assert_eq!(said(0), "None");
        assert_eq!(said(-1), "Some(None)");
        assert_eq!(said(KMIP_NO_WAIT), "Some(Some(0ns))");
        assert_eq!(said(250), "Some(Some(250ms))");
    }

    /// A transport that gives an answer and then says that it failed, or
    /// gives none after all, did not answer.
    #[test]
    fn an_answer_taken_back_is_a_failure() {
        type Then = unsafe fn(*mut kmip_reply);
        unsafe extern "C" fn exchange(
            then: *mut c_void,
            _: *const u8,
            _: usize,
            reply: *mut kmip_reply,
        ) {
            // SAFETY: the reply of this exchange, and the `user` given below.
            unsafe {
                kmip_reply_set(reply, b"old".as_ptr(), 3);
                (*then.cast::<Then>())(reply);
            }
        }
        // SAFETY (of the five): the reply of the exchange above.
        let cases: [(Then, &str); 5] = [
            (
                |reply| unsafe { kmip_reply_fail_unsent(reply, c"not sent".as_ptr()) },
                "not sent",
            ),
            (
                |reply| unsafe { kmip_reply_fail(reply, ptr::null()) },
                NO_RESPONSE,
            ),
            (
                |reply| unsafe { kmip_reply_fail(reply, c"why".as_ptr()) },
                "why",
            ),
            (
                |reply| unsafe { kmip_reply_fail(reply, c"r\xe9seau".as_ptr()) },
                "r\u{fffd}seau",
            ),
            (
                |reply| unsafe { kmip_reply_set(reply, ptr::null(), 0) },
                NO_RESPONSE,
            ),
        ];
        for (mut then, why) in cases {
            // SAFETY: valid when all its bytes are zero, as every structure
            // of the ABI.
            let given: kmip_transport = unsafe { std::mem::zeroed() };
            let mut transport = Foreign {
                transport: kmip_transport {
                    user: ptr::from_mut(&mut then).cast(),
                    exchange: Some(exchange),
                    ..given
                },
                carried: Carried {
                    encoding: Encoding::Ttlv,
                    tls: None,
                },
                serving: Naming::default(),
                limits: Limits::default(),
            };
            let failure = transport.exchange(b"request").unwrap_err();
            let unsent = matches!(&failure, transport::Error::Configuration(_));
            assert_eq!(unsent, why == "not sent");
            let failure = failure.to_string();
            assert!(failure.contains(why), "{failure}");
        }
    }

    /// The texts of a profile's entries, and those of `static_text`, stay
    /// where they are for as long as the program runs: also once the texts
    /// the library keeps have grown. Under Miri (`cargo +nightly miri test
    /// -p kmipkit-ffi --lib texts_of_profiles`), also that nothing that owns
    /// them moved after the pointers were taken.
    #[test]
    fn texts_of_profiles_stay_where_they_are() {
        let read = |text: *const c_char| {
            assert!(!text.is_null());
            // SAFETY: C text the library never frees.
            unsafe { CStr::from_ptr(text) }
                .to_str()
                .unwrap()
                .to_string()
        };
        let named = memory::static_text("a name the library knows");
        let mut seen = Vec::new();
        for profile in all_profiles() {
            for entry in &profile.entries {
                seen.push((entry.since, read(entry.since)));
                if !entry.until.is_null() {
                    seen.push((entry.until, read(entry.until)));
                }
                seen.push((entry.setting, read(entry.setting)));
            }
        }
        assert!(!seen.is_empty());
        // Enough new texts for the map of `static_text` to grow.
        for number in 0..100 {
            let text: &'static str = Box::leak(format!("text {number}").into_boxed_str());
            memory::static_text(text);
        }
        assert_eq!(read(named), "a name the library knows");
        for (pointer, text) in seen {
            assert_eq!(read(pointer), text);
        }
    }

    unsafe extern "C" fn keep(_: *mut c_void, event: *const kmip_event) {
        // SAFETY: the event the tracer gives, valid during the call.
        let event = unsafe { &*event };
        let mut told = TOLD.lock().unwrap();
        for text in [event.text, event.hint] {
            // SAFETY: null or C text of the tracer.
            told.push(
                unsafe { CStr::from_ptr(text) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    /// A trace tells a C program the header's names, as its errors do.
    #[test]
    fn a_trace_names_what_the_header_has() {
        let tracer = Tracer {
            function: keep,
            user: ptr::null_mut(),
        };
        tracer.tell(&Event::Failed {
            error: "KMIP server: request refused: \"`Client::poll`?\"".into(),
            hint: Some("is it HTTPS? use `ClientBuilder::https`".into()),
        });
        let told = TOLD.lock().unwrap();
        assert_eq!(told.len(), 2);
        for text in told.iter() {
            assert!(!text.contains("ClientBuilder"), "{text}");
        }
        assert!(told[1].contains("kmip_options.https"), "{}", told[1]);
        assert!(
            told[0].contains("\"`Client::poll`?\""),
            "the server's words"
        );
    }

    /// A verdict answered with arguments that cannot be used refuses: a
    /// hook that meant to refuse, or to fill, never lets the request
    /// through as it was by mistake.
    #[test]
    fn a_verdict_given_bad_arguments_refuses() {
        use crate::status::KMIP_STATUS_INVALID_ARGUMENT;

        let refused = |verdict: &kmip_verdict| matches!(verdict.said, Verdict::Refuse(_));
        let mut verdict = kmip_verdict {
            said: Verdict::Send,
        };
        // SAFETY: a verdict of this test; a null reason; no error asked for.
        let status =
            unsafe { kmip_verdict_refuse(&mut verdict, std::ptr::null(), std::ptr::null_mut()) };
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
        assert!(refused(&verdict), "a null reason");

        let mut verdict = kmip_verdict {
            said: Verdict::Send,
        };
        let latin1 = b"cl\xe9\0";
        // SAFETY: C text that is not UTF-8.
        let status = unsafe {
            kmip_verdict_refuse(&mut verdict, latin1.as_ptr().cast(), std::ptr::null_mut())
        };
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
        assert!(refused(&verdict), "a reason that is not UTF-8");

        let mut verdict = kmip_verdict {
            said: Verdict::Send,
        };
        // SAFETY: a null message.
        let status =
            unsafe { kmip_verdict_fill(&mut verdict, std::ptr::null(), 0, std::ptr::null_mut()) };
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
        assert!(refused(&verdict), "no message");

        let mut verdict = kmip_verdict {
            said: Verdict::Send,
        };
        let junk = [1u8, 2, 3];
        // SAFETY: three bytes that are not TTLV.
        let status = unsafe {
            kmip_verdict_fill(
                &mut verdict,
                junk.as_ptr(),
                junk.len(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
        assert!(refused(&verdict), "not a message");
    }

    /// Under `kmip_request_hook_answered` a hook that says nothing refuses.
    #[test]
    fn a_hook_that_has_to_answer_and_does_not_refuses() {
        #[repr(C)]
        struct Asked {
            hook: kmip_request_hook,
            sends: bool,
        }
        unsafe extern "C" fn hook(
            user: *mut c_void,
            message: *const u8,
            len: usize,
            verdict: *mut kmip_verdict,
        ) {
            // SAFETY: what this test gives.
            unsafe {
                assert_eq!(std::slice::from_raw_parts(message, len), [1, 2, 3]);
                if (*user.cast::<Asked>()).sends {
                    kmip_verdict_send(verdict, std::ptr::null_mut());
                }
            }
        }
        let ask = |asked: *mut Asked| {
            let mut verdict = kmip_verdict {
                said: Verdict::Send,
            };
            // SAFETY: null, or a structure that starts with the hook.
            unsafe {
                kmip_request_hook_answered(asked.cast(), [1, 2, 3].as_ptr(), 3, &mut verdict);
            }
            verdict.said
        };
        let mut asked = Asked {
            hook: Some(hook),
            sends: true,
        };
        assert!(matches!(ask(&mut asked), Verdict::Send));
        asked.sends = false;
        assert!(matches!(ask(&mut asked), Verdict::Refuse(why) if why.contains("without saying")));
        asked.hook = None;
        assert!(matches!(ask(&mut asked), Verdict::Refuse(_)));
        assert!(matches!(ask(std::ptr::null_mut()), Verdict::Refuse(_)));
        // SAFETY: a null verdict, which is refused or left alone.
        unsafe {
            kmip_request_hook_answered(
                std::ptr::null_mut(),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            );
            let status = kmip_verdict_send(std::ptr::null_mut(), std::ptr::null_mut());
            assert_eq!(status, crate::status::KMIP_STATUS_INVALID_ARGUMENT);
        }
    }
}

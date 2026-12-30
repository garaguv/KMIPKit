//! The other direction: a server that sends requests to the client (*Put*,
//! *Notify*, *Query*), over a connection it opens to a listener of the
//! client or over the client's own after exchanging roles.

use std::ffi::{CString, c_char, c_void};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Version;
use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, NotifyRequest, PutRequest, QueryRequest,
    QueryResponse, SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit::protocol::{self, Enumerated, Item};
use kmipkit::s2c::{self, End, Handler, Refusal};
use kmipkit::spec::{Enumeration, Operation, ResultReason, Tag};
use kmipkit::transport::listener::{Closer, Connection, Incoming, Listener, ListenerConfig};
use kmipkit::transport::tls::TlsVersion;
use kmipkit::transport::{self, Responder};

use crate::client::{self, KMIP_NO_WAIT, KMIP_TLS_1_2, KMIP_TLS_1_3, kmip_client};
use crate::convert::Context;
use crate::generated::discover_versions::{
    kmip_discover_versions_request, kmip_discover_versions_response,
};
use crate::generated::notify::kmip_notify_request;
use crate::generated::put::kmip_put_request;
use crate::generated::query::{kmip_query_request, kmip_query_response};
use crate::generated::set_endpoint_role::{
    kmip_set_endpoint_role_request, kmip_set_endpoint_role_response,
};
use crate::item::{self, kmip_item, kmip_naming};
use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list, kmip_owner};
use crate::operations::Structure;
use crate::status::{
    Failure, guard, guard_pointer, guard_value, guard_void, kmip_error, kmip_status,
};

/// Where a function of the handler says why it refuses a request.
#[derive(Debug, Default)]
pub struct kmip_refusal {
    message: Option<String>,
    accepted: bool,
}

/// Says that the request is accepted: what a 0 needs beside it when the
/// `confirms` of the handler is set. Nothing without it. Null is accepted. From
/// 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_refusal_accept(refusal: *mut kmip_refusal) {
    guard_void(|| {
        // SAFETY: null or the refusal given to the function of the handler.
        if let Some(refusal) = unsafe { refusal.as_mut() } {
            refusal.accepted = true;
        }
    });
}

/// Sets the *Result Message* of a refusal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_refusal_set_message(
    refusal: *mut kmip_refusal,
    message: *const c_char,
) {
    guard_void(|| {
        // SAFETY: the refusal given to the function of the handler; C text.
        if let (Some(refusal), Ok(message)) = (unsafe { refusal.as_mut() }, unsafe {
            memory::text(message)
        }) {
            refusal.message = message;
        }
    })
}

/// What to do with what a server sends. Each function returns 0 to accept
/// the request or the *Result Reason* (`KMIP_RESULT_REASON_*`) it is refused
/// with; what the structures point to lives only during the call.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_handler {
    /// `sizeof` this structure, from its `_INIT` macro: the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// Given to the functions as their first argument.
    pub user: *mut c_void,
    /// A *Put*: the server gives an object. Null: refused as not supported.
    pub on_put: Option<
        unsafe extern "C" fn(*mut c_void, *const kmip_put_request, *mut kmip_refusal) -> u32,
    >,
    /// A *Notify*: the server tells of a change. Null: refused.
    pub on_notify: Option<
        unsafe extern "C" fn(*mut c_void, *const kmip_notify_request, *mut kmip_refusal) -> u32,
    >,
    /// A *Query*: the server asks what the client supports. The response
    /// arrives filled with the library's answer; the function changes what
    /// it wants. What it sets is read after it returns: it must live
    /// until the request has been answered (`kmip_connection_serve`
    /// returns, or the next function of the handler is called). Null: the
    /// library's answer.
    pub on_query: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const kmip_query_request,
            u32,
            *mut kmip_query_response,
            *mut kmip_refusal,
        ) -> u32,
    >,
    /// Called with the version of KMIP (`KMIP_VERSION_*`) of each message
    /// the server sends, before the functions above are called for its
    /// requests: what they receive is written in that version. Null: not
    /// told.
    pub on_message: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    /// The *Message Extensions* of a request, what vendors add to it, all at
    /// once: called for each request that has any, before any request of the
    /// message is performed.
    /// It is given the operation of the request (`KMIP_OPERATION_*`), a
    /// structure whose items are the extensions, in their order
    /// (`kmip_item_count` and `kmip_item_at`, and
    /// `kmip_message_extension_from_item` for each), the version of KMIP of the
    /// message, and an empty structure for the *Message Extensions* to put in
    /// the response, added with `kmip_item_add`. Both structures are the
    /// library's.
    ///
    /// It returns 0 if it understood every one that is critical. It returns
    /// `KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION` if it did not, or if it
    /// understands none: they are ignored if none is critical, and the whole
    /// message is refused if one is, as KMIP asks, with the words of the library
    /// if the refusal has no message or an empty one. Any other reason refuses
    /// the whole message: nothing of it is performed. Null: none is
    /// understood. From 1.5.0 on.
    pub on_message_extensions: Option<
        unsafe extern "C" fn(
            *mut c_void,
            u32,
            *const kmip_item,
            u32,
            *mut kmip_item,
            *mut kmip_refusal,
        ) -> u32,
    >,
    /// Whether what a function returns counts only if it said it before: a 0
    /// with `kmip_refusal_accept`, and a reason with
    /// `kmip_refusal_set_message`, whose message may be empty. Without it the
    /// request is refused with *General Failure*. It is for a language whose
    /// runtime may end a function before its first line and leave anything as
    /// what it returned, 0 too, as Python does when a signal arrives: the server
    /// is not told that a key was taken by a program that never saw it, nor a
    /// reason that nobody gave. False: what it returns is enough. From 1.6.0 on.
    pub confirms: bool,
    /// A *Discover Versions* from the server. The response arrives filled with
    /// the library's default intersection; the function may modify it in place
    /// (keeping any pointed-to memory alive until the next callback or the end
    /// of serving). Null: the library's default answer.
    pub on_discover_versions: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const kmip_discover_versions_request,
            u32,
            *mut kmip_discover_versions_response,
            *mut kmip_refusal,
        ) -> u32,
    >,
    /// A *Set Endpoint Role* from the server. The response arrives filled with
    /// the library's default echoed role; the function may modify it or refuse
    /// the transition. Null: the library's default answer.
    pub on_set_endpoint_role: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const kmip_set_endpoint_role_request,
            u32,
            *mut kmip_set_endpoint_role_response,
            *mut kmip_refusal,
        ) -> u32,
    >,
}

struct Foreign {
    handler: kmip_handler,
    /// The version of the request being answered.
    version: Version,
}

/// Fails if what a function returned counts only once it said it, and it did not.
fn confirmed(reason: u32, refusal: &kmip_refusal, confirms: bool) -> Result<(), Refusal> {
    let said = match reason {
        0 => refusal.accepted,
        _ => refusal.message.is_some(),
    };
    if confirms && !said {
        return Err(Refusal::new(
            ResultReason::GeneralFailure,
            "the client did not finish handling the request",
        ));
    }
    Ok(())
}

fn refused(reason: u32, refusal: kmip_refusal, confirms: bool) -> Result<(), Refusal> {
    confirmed(reason, &refusal, confirms)?;
    if reason == 0 {
        return Ok(());
    }
    let reason = ResultReason::from_value(reason).unwrap_or(ResultReason::GeneralFailure);
    Err(Refusal::new(reason, refusal.message.unwrap_or_default()))
}

fn unsupported() -> Refusal {
    Refusal::new(
        ResultReason::OperationNotSupported,
        "the client does not handle this operation",
    )
}

/// What the library cannot hand to C is not the server's fault.
fn unwritable(failure: Failure) -> Refusal {
    Refusal::new(ResultReason::GeneralFailure, format!("{failure:?}"))
}

impl Foreign {
    fn context(&self) -> Context {
        Context {
            version: self.version,
        }
    }

    /// The C structure of `request`, with the owner of what it points to.
    fn given<S: Structure>(&self, request: &S::Rust) -> Result<(S, kmip_owner), Refusal> {
        let mut owner = kmip_owner::default();
        let mut structure = S::empty();
        let written = structure.write(request, &mut owner, self.context());
        written.map_err(unwritable)?;
        Ok((structure, owner))
    }
}

impl Handler for Foreign {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        let function = self.handler.on_put.ok_or_else(unsupported)?;
        let (structure, _owner) = self.given::<kmip_put_request>(&put)?;
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe { function(self.handler.user, &structure, &mut refusal) };
        refused(reason, refusal, self.handler.confirms)
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        let function = self.handler.on_notify.ok_or_else(unsupported)?;
        let (structure, _owner) = self.given::<kmip_notify_request>(&notification)?;
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe { function(self.handler.user, &structure, &mut refusal) };
        refused(reason, refusal, self.handler.confirms)
    }

    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        self.version = version;
        let default = s2c::default_query(&query, version);
        let Some(function) = self.handler.on_query else {
            return Ok(default);
        };
        let (request, _request_owner) = self.given::<kmip_query_request>(&query)?;
        let (mut response, _response_owner) = self.given::<kmip_query_response>(&default)?;
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe {
            function(
                self.handler.user,
                &request,
                client::version_number(version),
                &mut response,
                &mut refusal,
            )
        };
        refused(reason, refusal, self.handler.confirms)?;
        response.read(self.context()).map_err(unwritable)
    }

    fn on_discover_versions(
        &mut self,
        request: DiscoverVersionsRequest,
        version: Version,
    ) -> Result<DiscoverVersionsResponse, Refusal> {
        self.version = version;
        let default = s2c::default_discover_versions(&request);
        let Some(function) = self.handler.on_discover_versions else {
            return Ok(default);
        };
        let (req, _req_owner) = self.given::<kmip_discover_versions_request>(&request)?;
        let (mut resp, _resp_owner) = self.given::<kmip_discover_versions_response>(&default)?;
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe {
            function(
                self.handler.user,
                &req,
                client::version_number(version),
                &mut resp,
                &mut refusal,
            )
        };
        refused(reason, refusal, self.handler.confirms)?;
        resp.read(self.context()).map_err(unwritable)
    }

    fn on_set_endpoint_role(
        &mut self,
        request: SetEndpointRoleRequest,
        version: Version,
    ) -> Result<SetEndpointRoleResponse, Refusal> {
        self.version = version;
        let Some(function) = self.handler.on_set_endpoint_role else {
            return s2c::default_set_endpoint_role(&request);
        };
        let default = s2c::default_set_endpoint_role(&request).unwrap_or(SetEndpointRoleResponse {
            endpoint_role: request.endpoint_role,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        });
        let (req, _req_owner) = self.given::<kmip_set_endpoint_role_request>(&request)?;
        let (mut resp, _resp_owner) = self.given::<kmip_set_endpoint_role_response>(&default)?;
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe {
            function(
                self.handler.user,
                &req,
                client::version_number(version),
                &mut resp,
                &mut refusal,
            )
        };
        refused(reason, refusal, self.handler.confirms)?;
        resp.read(self.context()).map_err(unwritable)
    }

    fn on_message_extensions(
        &mut self,
        operation: Enumerated<Operation>,
        extensions: &[MessageExtension],
        version: Version,
    ) -> Result<Vec<MessageExtension>, Refusal> {
        let unwritable =
            |error: protocol::Error| Refusal::new(ResultReason::GeneralFailure, error.to_string());
        let Some(function) = self.handler.on_message_extensions else {
            return s2c::default_message_extensions(extensions);
        };
        let given = extensions
            .iter()
            .map(|extension| extension.encode(Tag::MessageExtension, version))
            .collect::<Result<Vec<_>, _>>()
            .map_err(unwritable)?;
        let given = kmip_item::structure(Tag::BatchItem, given);
        let mut answers = kmip_item::structure(Tag::BatchItem, Vec::new());
        let mut refusal = kmip_refusal::default();
        // SAFETY: the function the caller gave, with the user it gave.
        let reason = unsafe {
            function(
                self.handler.user,
                operation.value(),
                &given,
                client::version_number(version),
                &mut answers,
                &mut refusal,
            )
        };
        confirmed(reason, &refusal, self.handler.confirms)?;
        if reason == ResultReason::UnknownMessageExtension.value()
            && refusal.message.as_deref().is_none_or(str::is_empty)
        {
            return s2c::default_message_extensions(extensions);
        }
        if reason == ResultReason::UnknownMessageExtension.value()
            && !extensions
                .iter()
                .any(|extension| extension.criticality_indicator)
        {
            return Ok(Vec::new());
        }
        refused(reason, refusal, self.handler.confirms)?;
        item::required(&answers)
            .map_err(self::unwritable)?
            .children()
            .iter()
            .map(|answer| MessageExtension::decode(answer, Tag::MessageExtension, version))
            .collect::<Result<_, _>>()
            .map_err(unwritable)
    }

    /// What the functions receive is written in the version of the message.
    fn on_message(&mut self, version: Version) {
        self.version = version;
        if let Some(function) = self.handler.on_message {
            // SAFETY: the function the caller gave, with the user it gave.
            unsafe { function(self.handler.user, client::version_number(version)) };
        }
    }
}

fn handler(handler: *const kmip_handler, version: Version) -> Result<Foreign, Failure> {
    if handler.is_null() {
        return Err(Failure::argument("handler is required"));
    }
    // SAFETY: a `kmip_handler` of the caller (kmipkit.h), which starts with
    // its size.
    let handler = unsafe { memory::sized_known(handler) }?;
    Ok(Foreign { handler, version })
}

fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// The server closed the connection.
pub const KMIP_SERVE_END_CLOSED: u32 = 1;
/// The server gave the roles back: the connection is the client's again.
pub const KMIP_SERVE_END_ROLES_RESTORED: u32 = 2;

fn end(out: *mut u32, end: End) {
    if !out.is_null() {
        let number = match end {
            End::Closed => KMIP_SERVE_END_CLOSED,
            End::RolesRestored => KMIP_SERVE_END_ROLES_RESTORED,
            // An end of a later Rust library that the header has no number for.
            _ => 0,
        };
        // SAFETY: the caller gave a place for one number.
        unsafe { out.write(number) };
    }
}

/// Exchanges roles with the server (*Set Endpoint Role*) and answers what
/// it sends over this same connection until it closes it or gives the
/// roles back; `how` (may be null) receives which, a `KMIP_SERVE_END_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_serve(
    client: *mut kmip_client,
    handler_pointer: *const kmip_handler,
    how: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        let mut handler = handler(handler_pointer, client.version())?;
        end(how, client.serve(&mut handler)?);
        Ok(())
    })
}

/// The answer to one request message of a server, for whoever carries the
/// messages on its own: `request` is the message in TTLV, `reply` (from
/// `KMIP_BUFFER_INIT`) receives the response (to free with
/// `kmip_buffer_free`) and `role` (may be null) the role the client has
/// after it, a `KMIP_ENDPOINT_ROLE_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_respond(
    handler_pointer: *const kmip_handler,
    request: kmip_bytes,
    reply: *mut kmip_buffer,
    role: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promise, which is the same.
    unsafe {
        kmip_respond_with(
            handler_pointer,
            request,
            std::ptr::null(),
            0,
            0,
            reply,
            role,
            error,
        )
    }
}

/// `kmip_respond`, with a time and limits of the caller's own. `time_stamp` is
/// the *Time Stamp* of the response, in seconds since 1970; null is the time
/// of the system. `max_message_size`, in bytes, and `max_depth`, in levels, are
/// the largest request and the deepest nesting read; 0 is the default, 16 MiB
/// and 64 levels. The most items of the request is the default, 262,144, or one
/// for each 64 bytes of `max_message_size` if that is more. A request over them
/// is answered with an *Invalid Message* failure. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_respond_with(
    handler_pointer: *const kmip_handler,
    request: kmip_bytes,
    time_stamp: *const i64,
    max_message_size: usize,
    max_depth: usize,
    reply: *mut kmip_buffer,
    role: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promise, which is the same.
    unsafe {
        kmip_respond_within(
            handler_pointer,
            request,
            time_stamp,
            max_message_size,
            max_depth,
            0,
            reply,
            role,
            error,
        )
    }
}

/// `kmip_respond_with`, with the most items of the request too:
/// `max_message_items`, counting each structure and each field, as that of
/// `kmip_listener_options`; 0 is the default. From 1.6.0 on.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kmip_respond_within(
    handler_pointer: *const kmip_handler,
    request: kmip_bytes,
    time_stamp: *const i64,
    max_message_size: usize,
    max_depth: usize,
    max_message_items: usize,
    reply: *mut kmip_buffer,
    role: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let mut handler = handler(handler_pointer, Version::LATEST)?;
        // Erased when dropped, as `kmip_connection_serve` does: a Put
        // carries an object.
        // SAFETY: bytes of the caller (kmipkit.h).
        let request =
            unsafe { request.secret() }?.ok_or_else(|| Failure::argument("request is required"))?;
        if reply.is_null() {
            return Err(Failure::argument("reply is required"));
        }
        // Nothing is answered into a buffer that cannot hold the answer.
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { memory::check_size(reply, size_of::<kmip_buffer>()) }
            .map_err(|failure| failure.at("reply"))?;
        // SAFETY: null or a number of the caller (kmipkit.h).
        let time_stamp = unsafe { time_stamp.as_ref() }.copied().unwrap_or_else(now);
        let mut limits = client::limits(max_message_size, max_depth);
        limits.max_message_items = max_message_items;
        let answered = s2c::respond_with(&mut handler, &request, time_stamp, &limits);
        // SAFETY: as above, and `role` is null or a place for a number.
        unsafe {
            kmip_buffer::give(reply, answered.message)?;
            if !role.is_null() {
                role.write(answered.role.value());
            }
        }
        Ok(())
    })
}

// --- A listener -------------------------------------------------------------------

/// Where servers connect to: what `kmip_listener_bind` needs to know.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_listener_options {
    /// `sizeof(kmip_listener_options)`: set by `KMIP_LISTENER_OPTIONS_INIT`.
    pub size: usize,
    /// The address to listen at: `"0.0.0.0:5697"`, `"127.0.0.1:0"`...
    pub address: *const c_char,
    /// The listener's certificate (and its chain), a PEM file.
    pub certificate_file: *const c_char,
    /// Its private key, a PEM file. If it is encrypted, `key_passphrase` is
    /// required.
    pub key_file: *const c_char,
    /// The certificate, in memory.
    pub certificate_pem: kmip_bytes,
    /// The private key, in memory.
    pub key_pem: kmip_bytes,
    /// Certificate and key as a PKCS #12 archive.
    pub pkcs12: kmip_bytes,
    /// The password of the archive.
    pub pkcs12_password: *const c_char,
    /// A file with the CAs whose servers are accepted, in PEM. EVERY certificate
    /// of those CAs is accepted, also the one of another client of the KMS,
    /// unless `server_names` says which. A revocation list in it is refused: it
    /// goes in `crl_file`.
    pub ca_file: *const c_char,
    /// The same, in memory.
    pub ca_pem: kmip_bytes,
    /// Accept whoever connects, with or without a certificate. For tests.
    pub insecure_accept_anyone: bool,
    /// `KMIP_ENCODING_*`. 0: TTLV.
    pub encoding: u32,
    /// Expect the messages in HTTPS POST requests.
    pub https: bool,
    /// The path of those requests: it turns `https` on by itself. Null: `/kmip`.
    pub https_path: *const c_char,
    /// How long to wait for a server to speak, in milliseconds. 0: the default,
    /// 30 seconds; negative: for ever. Its TLS handshake has another limit
    /// (`handshake_timeout_ms`).
    pub timeout_ms: i64,
    /// The largest message accepted, in bytes. 0: the default, 16 MiB.
    pub max_message_size: usize,
    /// The deepest nesting accepted. 0: the default, 64 levels. At most
    /// 128: more is taken as 128, so that no message can overflow the stack
    /// of the thread that reads it.
    pub max_depth: usize,
    /// The passphrase of the private key of `key_file` or `key_pem`, if it
    /// is encrypted. Null, the default: an encrypted key fails with
    /// `KMIP_STATUS_CONFIGURATION`; the library never asks for it on the
    /// terminal.
    pub key_passphrase: *const c_char,
    /// How long `kmip_listener_accept` waits for a server to connect, in
    /// milliseconds, before it returns `KMIP_STATUS_TIMEOUT`, after which
    /// the listener is still usable: accept again. 0: the default, 5
    /// minutes; `KMIP_NO_WAIT`, from 1.5.0 on: it does not wait, and takes who
    /// has already connected; another negative: for as long as it takes.
    /// `kmip_listener_close` interrupts the wait either way.
    pub accept_timeout_ms: i64,
    /// How the responses are written in JSON and XML, how strictly the
    /// requests are read, and which products' names are understood
    /// (`kmip_naming`, from `KMIP_NAMING_INIT`). Null: the forms of the
    /// standard, as KMIP's names only.
    pub naming: *const kmip_naming,
    /// How long the whole TLS handshake with a server that connected may
    /// take, in milliseconds, however its reads and writes are spread: past
    /// it, the handshake fails and the connection is closed. 0: the
    /// default, `timeout_ms` and 30 seconds at most; negative: no bound beyond
    /// `timeout_ms` for each read and write, and then `kmip_listener_accept`
    /// makes one handshake after another: a server that says nothing holds the
    /// rest.
    pub handshake_timeout_ms: i64,
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax. Null: the
    /// default, those of Mozilla's "intermediate" configuration for servers
    /// (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305). Whoever connects
    /// and shares none fails the handshake; a list OpenSSL does not accept
    /// fails `kmip_listener_bind` with `KMIP_STATUS_CONFIGURATION`.
    pub cipher_list: *const c_char,
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax. Null: the
    /// default, `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`.
    pub cipher_suites: *const c_char,
    /// The oldest TLS accepted: `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. 0: TLS
    /// 1.2.
    pub minimum_tls_version: u32,
    /// How long a whole message may take on a connection, in milliseconds,
    /// however its bytes are spread: a request, from its first byte to its
    /// last, and the response to it, until the other end has taken it. Past
    /// it, `kmip_connection_serve` returns `KMIP_STATUS_TIMEOUT` and the
    /// connection is closed, so that whoever sends a byte now and then
    /// cannot hold it. The wait for the next request is not part of it
    /// (`timeout_ms`). 0: 120 seconds, or `timeout_ms` if that is longer or
    /// for ever; negative: no bound beyond `timeout_ms` for each read and
    /// write.
    pub message_timeout_ms: i64,
    /// More files with certificate authorities, in PEM: those of all of them, of
    /// `ca_file` and of `ca_pem` are accepted. None by default. A null text in the
    /// list is refused. From 1.5.0 on.
    pub ca_files: kmip_list<*const c_char>,
    /// Whether the program is told of a request over HTTPS whose JSON or XML
    /// cannot be read. False: it is not, and whoever sent it is answered `400
    /// Bad Request`. True: `kmip_connection_receive` fails with
    /// `KMIP_STATUS_INVALID_RESPONSE`, as it does without HTTPS, and THE
    /// CONNECTION GOES ON: the program answers with `kmip_connection_reply`,
    /// which writes in the encoding of the request, and receives again.
    /// `kmip_connection_serve` ends with that error, unanswered. From 1.5.0 on.
    pub hand_over_unreadable: bool,
    /// The names of the servers accepted, host names or IP addresses: only one
    /// whose certificate is for any of them is, as a client looks for the name of
    /// its server (in the *Subject Alternative Name*, or in the *Common Name* of
    /// a certificate that has no host name there). The rest fail the handshake,
    /// although a CA of `ca_file` signed their certificate. None by default: every
    /// certificate of those CAs is accepted, which is enough only if they sign
    /// nothing but the certificates of the servers. A null or empty text in the
    /// list is refused. From 1.6.0 on.
    pub server_names: kmip_list<*const c_char>,
    /// A PEM file with the revocation lists (CRL) that the certificate of whoever
    /// connects, and every one of its chain, is looked for in: the list of each
    /// CA of the chain, one after another, as the `crl_file` of
    /// `kmip_options`. It is read again for each connection, and the CAs with
    /// it. WHILE IT CANNOT BE USED, OR ITS *Next Update* HAS PASSED, NOBODY IS
    /// ACCEPTED: each handshake fails, and says why. Null: nothing is checked.
    /// From 1.6.0 on.
    pub crl_file: *const c_char,
    /// The same lists, in memory: those of the listener while it lives. With both,
    /// every list counts. From 1.6.0 on.
    pub crl_pem: kmip_bytes,
    /// How many servers may be between connecting and the end of their TLS
    /// handshake at once: those of `kmip_listener_accept`, and each
    /// `kmip_incoming` until its handshake ends or it is freed. Who connects past
    /// it is closed at once. 0: the default, 64; `SIZE_MAX`: no limit. From 1.6.0
    /// on.
    pub max_handshakes: usize,
    /// How many of them may come from one address, or from one network of 64 bits
    /// of IPv6. Behind a balancer or a NAT every server may come from the same:
    /// raise it there. 0: the default, 16; `SIZE_MAX`: no limit. From 1.6.0 on.
    pub max_handshakes_per_address: usize,
    /// The most items a request may have, counting each structure and each field.
    /// 0: the default, 262,144, or one for each 64 bytes of `max_message_size` if
    /// that is more. From 1.6.0 on.
    pub max_message_items: usize,
    /// More files with revocation lists, in PEM, each read again as `crl_file` is:
    /// those of all of them, of `crl_file` and of `crl_pem` count. None by default. A
    /// null text in the list is refused. From 1.6.0 on.
    pub crl_files: kmip_list<*const c_char>,
}

/// A port servers connect to. Can be used by several threads at once.
pub struct kmip_listener(Arc<Listening>);

/// A listener, and how many threads wait in `kmip_listener_accept` with it:
/// `kmip_listener_free` waits for them to leave. Each holds the `Arc`, so
/// that what it touches on its way out lives until it is done.
struct Listening {
    listener: Listener,
    accepting: Mutex<usize>,
    left: Condvar,
}

impl Listening {
    fn accepting(&self) -> std::sync::MutexGuard<'_, usize> {
        self.accepting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A thread in `kmip_listener_accept`, counted while it lives.
struct Accepting<'a>(&'a Listening);

impl<'a> Accepting<'a> {
    fn new(listening: &'a Listening) -> Accepting<'a> {
        *listening.accepting() += 1;
        Accepting(listening)
    }
}

impl Drop for Accepting<'_> {
    fn drop(&mut self) {
        // Told while the lock is held: `kmip_listener_free` cannot go on
        // before this thread has let go of it.
        let mut accepting = self.0.accepting();
        *accepting -= 1;
        self.0.left.notify_all();
    }
}

/// A server that connected. Used by one thread at a time, but for
/// `kmip_connection_close`, `kmip_connection_peer`,
/// `kmip_connection_peer_certificate` and `kmip_connection_encoding`, which any
/// thread may call, also while `kmip_connection_serve` runs or in a function of
/// its handler (the second and the third since 1.3.0).
pub struct kmip_connection {
    connection: Connection,
    /// Read when it connected: `kmip_connection_serve` has the connection for
    /// itself.
    peer: Option<CString>,
    certificate: Option<Vec<u8>>,
    /// Apart, for another thread to use while one uses the connection.
    closer: Closer,
    /// `KMIP_ENCODING_*` of the last request, apart as well.
    encoding: AtomicU32,
}

/// The connection, which says the encoding of each request as it receives it.
struct Telling<'a> {
    connection: &'a mut Connection,
    encoding: &'a AtomicU32,
}

impl Responder for Telling<'_> {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
        let received = self.connection.receive();
        let encoding = item::encoding_number(self.connection.encoding());
        self.encoding.store(encoding, Ordering::Release);
        received
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), transport::Error> {
        self.connection.reply(response)
    }

    fn limits(&self) -> kmipkit::ttlv::Limits {
        self.connection.limits()
    }

    fn set_naming(&mut self, naming: Option<kmipkit::codec::Naming>) {
        self.connection.set_naming(naming);
    }
}

impl kmip_connection {
    fn new(accepted: Connection) -> kmip_connection {
        kmip_connection {
            encoding: AtomicU32::new(item::encoding_number(accepted.encoding())),
            closer: accepted.closer(),
            peer: (accepted.peer_addr().ok())
                .and_then(|address| CString::new(address.to_string()).ok()),
            certificate: accepted.peer_certificate(),
            connection: accepted,
        }
    }
}

/// A server that connected, before the TLS handshake
/// (`kmip_listener_incoming`). Used by one thread at a time, which need not
/// be the one that accepted it.
pub struct kmip_incoming(Incoming);

/// The socket of the connection, for an option of it that this library has no
/// setting for: a file descriptor or, on Windows, a `SOCKET`. It is the
/// library's: do not close it, read from it or write to it, nor use it once
/// `incoming` is freed or given to `kmip_incoming_handshake`. A time limit set on
/// it is that of the whole connection (`timeout_ms`). -1 if `incoming` is null.
/// From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_incoming_socket(incoming: *const kmip_incoming) -> i64 {
    guard_value(-1, || {
        // SAFETY: null or what this library returned (kmipkit.h).
        unsafe { incoming.as_ref() }.map_or(-1, |incoming| {
            #[cfg(windows)]
            let socket = std::os::windows::io::AsRawSocket::as_raw_socket(incoming.0.stream());
            #[cfg(not(windows))]
            let socket = std::os::fd::AsRawFd::as_raw_fd(incoming.0.stream());
            socket as i64
        })
    })
}

/// Starts listening.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_bind(
    options: *const kmip_listener_options,
    listener: *mut *mut kmip_listener,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // Checked before the port is taken.
        if listener.is_null() {
            return Err(Failure::argument("listener is required"));
        }
        // SAFETY: the caller's promise (kmipkit.h).
        let options: kmip_listener_options = unsafe { memory::sized(options) }?;
        // SAFETY: every text of the options is null or C text.
        let text = |pointer| unsafe { memory::text(pointer) };
        // SAFETY: every bytes of the options is null or that many bytes.
        let bytes = |bytes: kmip_bytes| unsafe { bytes.read() };
        // SAFETY: as above; these are erased when dropped, on every path.
        let secret = |bytes: kmip_bytes| unsafe { bytes.secret() };
        let address =
            text(options.address)?.ok_or_else(|| Failure::argument("address is required"))?;
        let mut config = ListenerConfig::new();
        // The same pairs as `kmip_connect`: one half of an identity is a
        // mistake, said as such, not an identity left out.
        match (text(options.certificate_file)?, text(options.key_file)?) {
            (Some(certificate), Some(key)) => config = config.identity_files(certificate, key),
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
                config = config.identity_pem(certificate, std::mem::take(&mut *key));
            }
            (None, None) => {}
            _ => return Err(Failure::argument("certificate_pem and key_pem go together")),
        }
        if let Some(mut archive) = secret(options.pkcs12).map_err(|f| f.at("pkcs12"))? {
            let password = text(options.pkcs12_password)?.unwrap_or_default();
            config = config.identity_pkcs12(std::mem::take(&mut *archive), password);
        }
        if let Some(passphrase) = text(options.key_passphrase)? {
            config = config.key_passphrase(passphrase);
        }
        if let Some(path) = text(options.ca_file)? {
            config = config.ca_file(path);
        }
        // SAFETY: that many pointers, each null or C text (kmipkit.h).
        for path in unsafe { memory::texts(&options.ca_files) }.map_err(|f| f.at("ca_files"))? {
            config = config.ca_file(path);
        }
        if let Some(pem) = bytes(options.ca_pem).map_err(|f| f.at("ca_pem"))? {
            config = config.ca_pem(pem);
        }
        // SAFETY: as above.
        let names = unsafe { memory::texts(&options.server_names) };
        for name in names.map_err(|f| f.at("server_names"))? {
            config = config.server_name(name);
        }
        if let Some(path) = text(options.crl_file)? {
            config = config.crl_file(path);
        }
        // SAFETY: as above.
        for path in unsafe { memory::texts(&options.crl_files) }.map_err(|f| f.at("crl_files"))? {
            config = config.crl_file(path);
        }
        if let Some(pem) = bytes(options.crl_pem).map_err(|f| f.at("crl_pem"))? {
            config = config.crl_pem(pem);
        }
        config = config
            .max_handshakes(options.max_handshakes)
            .max_handshakes_per_address(options.max_handshakes_per_address);
        if options.insecure_accept_anyone {
            config = config.insecure_accept_anyone();
        }
        config = config.encoding(item::encoding(options.encoding)?);
        // SAFETY: null or a `kmip_naming` of the caller (kmipkit.h).
        let names = unsafe { item::naming(options.naming) }.map_err(|f| f.at("naming"))?;
        config = config.naming(names);
        // A path is of HTTPS requests: it turns them on, as in Rust.
        config = match text(options.https_path)? {
            Some(path) => config.https_path(path),
            None if options.https => config.https(),
            None => config,
        };
        config = match options.timeout_ms {
            0 => config,
            negative if negative < 0 => config.timeout(None),
            positive => config.timeout(Some(std::time::Duration::from_millis(positive as u64))),
        };
        config = match options.handshake_timeout_ms {
            0 => config,
            negative if negative < 0 => config.handshake_timeout(None),
            positive => {
                config.handshake_timeout(Some(std::time::Duration::from_millis(positive as u64)))
            }
        };
        config = match options.message_timeout_ms {
            0 => config,
            negative if negative < 0 => config.message_timeout(None),
            positive => {
                config.message_timeout(Some(std::time::Duration::from_millis(positive as u64)))
            }
        };
        config = match options.accept_timeout_ms {
            0 => config,
            KMIP_NO_WAIT => config.accept_timeout(Some(std::time::Duration::ZERO)),
            negative if negative < 0 => config.accept_timeout(None),
            positive => {
                config.accept_timeout(Some(std::time::Duration::from_millis(positive as u64)))
            }
        };
        if let Some(list) = text(options.cipher_list)? {
            config = config.cipher_list(list);
        }
        if let Some(suites) = text(options.cipher_suites)? {
            config = config.cipher_suites(suites);
        }
        config = match options.minimum_tls_version {
            0 => config,
            KMIP_TLS_1_2 => config.minimum_version(TlsVersion::Tls12),
            KMIP_TLS_1_3 => config.minimum_version(TlsVersion::Tls13),
            _ => {
                return Err(Failure::argument(
                    "minimum_tls_version is not one of KMIP_TLS_*",
                ));
            }
        };
        let mut limits = client::limits(options.max_message_size, options.max_depth);
        limits.max_message_items = options.max_message_items;
        config = config.limits(limits);
        config = config.hand_over_unreadable(options.hand_over_unreadable);
        let bound = Listener::bind(address.as_str(), &config)?;
        let made = kmip_listener(Arc::new(Listening {
            listener: bound,
            accepting: Mutex::new(0),
            left: Condvar::new(),
        }));
        // SAFETY: the caller gave a place for one pointer.
        unsafe { listener.write(Box::into_raw(Box::new(made))) };
        Ok(())
    })
}

fn listening(listener: *const kmip_listener) -> Result<Arc<Listening>, Failure> {
    // SAFETY: null or a listener this library returned (kmipkit.h).
    match unsafe { listener.as_ref() } {
        Some(listener) => Ok(Arc::clone(&listener.0)),
        None => Err(Failure::argument("listener is required")),
    }
}

/// The port it listens at (useful when the address asked for port 0); 0 if
/// it cannot be known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_port(listener_pointer: *const kmip_listener) -> u16 {
    guard_value(0, || {
        listening(listener_pointer)
            .ok()
            .and_then(|listening| listening.listener.local_addr().ok())
            .map_or(0, |address| address.port())
    })
}

/// The whole address it listens at, `"127.0.0.1:5697"` (`"[::1]:5697"` for
/// IPv6), with the port the system chose if the options asked for port 0. To
/// free with `kmip_string_free`. Null if it cannot be known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_address(
    listener_pointer: *const kmip_listener,
) -> *mut c_char {
    guard_pointer(|| {
        let address = listening(listener_pointer)
            .ok()?
            .listener
            .local_addr()
            .ok()?;
        CString::new(address.to_string())
            .ok()
            .map(CString::into_raw)
    })
}

/// Whether the listener was closed (`kmip_listener_close`): no
/// `kmip_listener_accept` nor `kmip_listener_incoming` gives a server any
/// more. Any thread may ask. True for null, with which none does either.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_is_closed(listener_pointer: *const kmip_listener) -> bool {
    guard_value(true, || {
        listening(listener_pointer).map_or(true, |listening| listening.listener.is_closed())
    })
}

/// Whether a listener with these options asks whoever connects for a
/// certificate that its authorities sign: true unless
/// `insecure_accept_anyone` is set. True for null, and for options that are
/// not a `kmip_listener_options` (`kmip_listener_bind` refuses those).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_options_verifies_clients(
    options: *const kmip_listener_options,
) -> bool {
    guard_value(true, || {
        // SAFETY: null or options of the caller (kmipkit.h).
        let anyone = unsafe { memory::sized::<kmip_listener_options>(options) }
            .is_ok_and(|options| options.insecure_accept_anyone);
        let config = ListenerConfig::new();
        if anyone {
            config.insecure_accept_anyone().verifies_clients()
        } else {
            config.verifies_clients()
        }
    })
}

/// Waits for a server to connect, as `kmip_listener_accept` does (its time
/// limit, its statuses, and how closing the listener ends it), and gives it
/// before the TLS handshake: `incoming` receives it. A program that serves
/// many can look at who connected (`kmip_incoming_peer`) and make the
/// handshake (`kmip_incoming_handshake`) in a thread of the connection's
/// own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_incoming(
    listener_pointer: *const kmip_listener,
    incoming: *mut *mut kmip_incoming,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if incoming.is_null() {
            return Err(Failure::argument("incoming is required"));
        }
        let listening = listening(listener_pointer)?;
        let came = {
            // As in `kmip_listener_accept`.
            let _accepting = Accepting::new(&listening);
            listening.listener.incoming()
        }?;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { incoming.write(Box::into_raw(Box::new(kmip_incoming(came)))) };
        Ok(())
    })
}

/// The address the server connected from (`"192.0.2.1:40312"`), to free with
/// `kmip_string_free`. Null if it cannot be known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_incoming_peer(incoming: *const kmip_incoming) -> *mut c_char {
    guard_pointer(|| {
        // SAFETY: null or what this library returned (kmipkit.h).
        let address = unsafe { incoming.as_ref() }?.0.peer_addr()?;
        CString::new(address.to_string())
            .ok()
            .map(CString::into_raw)
    })
}

/// Fills `data` with the next `length` bytes of what comes before the TLS
/// handshake: the header by which a balancer tells who connected (the PROXY
/// protocol). It takes that many from the connection, and none beyond; 0 does
/// nothing. Call it as many times as the header needs, and ask for no byte that
/// is not of it: ONE BYTE TOO MANY AND THE HANDSHAKE FAILS. A length that comes
/// in the header is of whoever sent it: put a bound on it first.
///
/// The first of these reads starts the time of the handshake
/// (`handshake_timeout_ms` of the listener's options), which is for all of them
/// and the handshake together: past it, this is `KMIP_STATUS_TIMEOUT`. If the
/// other end closes the connection before, it is `KMIP_STATUS_CONNECTION`. After
/// either the connection is of no use: `kmip_incoming_free`. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_incoming_read_exactly(
    incoming: *mut kmip_incoming,
    data: *mut u8,
    length: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or what this library returned (kmipkit.h).
        let incoming = unsafe { incoming.as_mut() }
            .ok_or_else(|| Failure::argument("incoming is required"))?;
        if length == 0 {
            return Ok(());
        }
        if data.is_null() {
            return Err(Failure::argument("data is required"));
        }
        if isize::try_from(length).is_err() {
            return Err(Failure::argument("length is more than any memory has"));
        }
        // SAFETY: the caller gave a place for that many bytes, which may have
        // nothing yet: they are written before they are borrowed.
        let bytes = unsafe {
            data.write_bytes(0, length);
            std::slice::from_raw_parts_mut(data, length)
        };
        Ok(incoming.0.read_exact(bytes)?)
    })
}

/// Makes the TLS handshake with a server that connected, within the
/// `handshake_timeout_ms` of the listener's options. `connection` receives
/// the connection, to free with `kmip_connection_free`. It takes `incoming`,
/// whether it fails or not: do not use it nor free it after. A server that
/// is not accepted, or not in time, is `KMIP_STATUS_TLS`. The listener may be
/// closed, or freed, meanwhile.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_incoming_handshake(
    incoming: *mut kmip_incoming,
    connection: *mut *mut kmip_connection,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if incoming.is_null() {
            return Err(Failure::argument("incoming is required"));
        }
        // SAFETY: one this library returned, given away here (kmipkit.h).
        let incoming = unsafe { Box::from_raw(incoming) };
        if connection.is_null() {
            return Err(Failure::argument("connection is required"));
        }
        let accepted = kmip_connection::new(incoming.0.handshake()?);
        // SAFETY: the caller gave a place for one pointer.
        unsafe { connection.write(Box::into_raw(Box::new(accepted))) };
        Ok(())
    })
}

/// Closes the connection of a server whose handshake was not made. Null is
/// accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_incoming_free(incoming: *mut kmip_incoming) {
    guard_void(|| {
        if !incoming.is_null() {
            // SAFETY: one this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(incoming) });
        }
    })
}

/// Waits for a server to connect and does the TLS handshake with it.
/// `connection` receives it, to free with `kmip_connection_free`.
///
/// A server that is not accepted, or whose handshake does not end in time
/// (`handshake_timeout_ms` of the options), is `KMIP_STATUS_TLS`: anybody who
/// reaches the port can cause it, and THE LISTENER IS STILL USABLE: a loop that
/// serves servers calls this again. The handshakes of several servers go on
/// beside each other, and the first that ends is the one given: a server that
/// connects and says nothing holds no other (from 1.6.0 on). Those that did not
/// end wait for the next call.
///
/// It waits for as long as `accept_timeout_ms` of the options says (5
/// minutes unless told otherwise), and then returns `KMIP_STATUS_TIMEOUT`
/// (no other failure of this function has that status). That is not a
/// failure: the listener is still usable, and a loop that serves servers
/// calls this again. Once the listener is closed (`kmip_listener_close`,
/// or `kmip_listener_free` from another thread), a call that waits returns
/// `KMIP_STATUS_LISTENER_CLOSED` within a few milliseconds, and so does
/// every call after it: the end of accepting. The servers whose handshake was
/// under way are closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_accept(
    listener_pointer: *const kmip_listener,
    connection: *mut *mut kmip_connection,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if connection.is_null() {
            return Err(Failure::argument("connection is required"));
        }
        let listening = listening(listener_pointer)?;
        let accepted = {
            // Counted until it is dropped, even by a panic in `accept`:
            // `kmip_listener_free` waits for the count to reach 0.
            let _accepting = Accepting::new(&listening);
            listening.listener.accept()
        };
        let accepted = kmip_connection::new(accepted?);
        // SAFETY: the caller gave a place for one pointer.
        unsafe { connection.write(Box::into_raw(Box::new(accepted))) };
        Ok(())
    })
}

/// Closes the listener without freeing it: a `kmip_listener_accept` that
/// waits, in any thread, returns `KMIP_STATUS_LISTENER_CLOSED` within a few
/// milliseconds, and every call after it returns that at once. The
/// connections already accepted are not touched
/// (`kmip_connection_close` ends one). Closing twice does
/// nothing; null is accepted. The port is released by `kmip_listener_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_close(listener_pointer: *const kmip_listener) {
    guard_void(|| {
        if let Ok(listening) = listening(listener_pointer) {
            listening.listener.close();
        }
    })
}

/// Stops listening and frees the listener. A thread waiting in
/// `kmip_listener_accept` with it is interrupted first (that call returns
/// `KMIP_STATUS_LISTENER_CLOSED`), and this waits for it to return. No
/// thread may start `kmip_listener_accept` with the listener once this is
/// called: to stop a thread that accepts in a loop, `kmip_listener_close`,
/// then wait for the thread, then free. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_listener_free(listener: *mut kmip_listener) {
    guard_void(|| {
        if listener.is_null() {
            return;
        }
        // SAFETY: a listener this library returned, freed once (kmipkit.h).
        let listener = unsafe { Box::from_raw(listener) };
        let listening = &listener.0;
        listening.listener.close();
        let mut accepting = listening.accepting();
        while *accepting != 0 {
            accepting = listening
                .left
                .wait(accepting)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(accepting);
        // A thread that left lets go of the listener right after: the port is
        // released here, not later in that thread.
        while Arc::strong_count(listening) > 1 {
            std::thread::yield_now();
        }
        drop(listener);
    })
}

fn connection<'a>(connection: *mut kmip_connection) -> Result<Telling<'a>, Failure> {
    if connection.is_null() {
        return Err(Failure::argument("connection is required"));
    }
    // SAFETY: a connection this library returned (kmipkit.h). Only this field
    // is borrowed by `&mut`: other threads may read the others at the same time.
    Ok(unsafe {
        Telling {
            connection: &mut (*connection).connection,
            encoding: &(*connection).encoding,
        }
    })
}

/// Ends the connection from any thread, without freeing it: a
/// `kmip_connection_serve` under way in another thread returns
/// `KMIP_STATUS_CONNECTION` at once, or within a second on Windows, and so
/// does every one after it: `kmip_error_closed_here` is true of its error.
/// A function of the handler
/// that is running is not interrupted: its answer is what is no longer
/// sent. It may call this itself. It is how a server stops within a limit: close the listener, close
/// each connection, wait for the threads that serve them, and free. The
/// connection must not be freed while this runs. Closing twice does
/// nothing; null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_close(connection: *const kmip_connection) {
    guard_void(|| {
        if !connection.is_null() {
            // SAFETY: a connection this library returned (kmipkit.h). Only
            // this field is borrowed, never by `&mut`: another thread may be
            // using the connection itself.
            unsafe { &(*connection).closer }.close();
        }
    })
}

/// The address of the server (`"192.0.2.1:40312"`), for the caller to free
/// with `kmip_string_free`; null if it cannot be known.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_peer(
    connection_pointer: *mut kmip_connection,
) -> *mut c_char {
    guard_value(std::ptr::null_mut(), || {
        if connection_pointer.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: a connection this library returned (kmipkit.h). Only this
        // field is borrowed, never by `&mut`: it may be serving.
        let peer = unsafe { &(*connection_pointer).peer };
        peer.clone().map_or(std::ptr::null_mut(), CString::into_raw)
    })
}

/// The certificate the server presented, in DER, to tell servers apart;
/// `out` (from `KMIP_BUFFER_INIT`, to free with `kmip_buffer_free`) is left
/// empty if it gave none, and as it was if its `size` is not set or too small.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_peer_certificate(
    connection_pointer: *mut kmip_connection,
    out: *mut kmip_buffer,
) {
    guard_void(|| {
        if out.is_null() {
            return;
        }
        let certificate = if connection_pointer.is_null() {
            None
        } else {
            // SAFETY: as in `kmip_connection_peer`.
            unsafe { &(*connection_pointer).certificate }.clone()
        };
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT); one whose
        // size is not set, or too small, is left as it is.
        unsafe {
            let _ = match certificate {
                Some(certificate) => kmip_buffer::give(out, certificate),
                None => memory::check_size(out, size_of::<kmip_buffer>())
                    .and_then(|_| memory::write_sized(out, &kmip_buffer::EMPTY)),
            };
        }
    })
}

/// The encoding (`KMIP_ENCODING_*`) of the last request that was received, or
/// that could not be read: the one its response goes in. Over HTTPS each request
/// chooses it, and it is TTLV before the first; without HTTPS it is that of the
/// listener's options. Any thread may ask, as may a function of the handler. TTLV
/// for null. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_encoding(
    connection_pointer: *const kmip_connection,
) -> u32 {
    guard_value(item::KMIP_ENCODING_TTLV, || {
        if connection_pointer.is_null() {
            return item::KMIP_ENCODING_TTLV;
        }
        // SAFETY: as in `kmip_connection_peer`.
        unsafe { &(*connection_pointer).encoding }.load(Ordering::Acquire)
    })
}

/// Answers what the server sends until it closes the connection or gives
/// the roles back; `how` (may be null) receives which, a `KMIP_SERVE_END_*`.
///
/// With `hand_over_unreadable` in the listener's options, a request over HTTPS
/// that cannot be read ends it with `KMIP_STATUS_INVALID_RESPONSE`, unanswered.
/// The connection goes on: `kmip_connection_reply` answers it, and this can be
/// called again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_serve(
    connection_pointer: *mut kmip_connection,
    handler_pointer: *const kmip_handler,
    how: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let mut connection = connection(connection_pointer)?;
        let mut handler = handler(handler_pointer, Version::LATEST)?;
        // Each request is read within the limits of the listener, and
        // erased once answered; the handler learns the version of each.
        end(how, s2c::serve(&mut connection, &mut handler)?);
        Ok(())
    })
}

/// Waits for the next request of the server, for a program that answers them
/// one by one instead of with `kmip_connection_serve`: with `kmip_respond_with`
/// and `kmip_connection_reply`. `request` (from `KMIP_BUFFER_INIT`, to free with
/// `kmip_buffer_free`) receives the message, in TTLV whatever the encoding of
/// the connection; its `data` is null if the server closed the connection.
///
/// The times and the limits are those of the listener's options. After an
/// error the connection is of no more use, but for a request that cannot be read
/// with `hand_over_unreadable`: `kmip_connection_reply` answers that one. Over
/// HTTPS, one whose head cannot be read, or that is too large, is answered `400
/// Bad Request` or `413 Content Too Large` before this fails with
/// `KMIP_STATUS_HTTP`; the next call says that the connection ended. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_receive(
    connection_pointer: *mut kmip_connection,
    request: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let mut connection = connection(connection_pointer)?;
        if request.is_null() {
            return Err(Failure::argument("request is required"));
        }
        // No request is taken for a buffer that cannot hold it.
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { memory::check_size(request, size_of::<kmip_buffer>()) }
            .map_err(|failure| failure.at("request"))?;
        // SAFETY: as above.
        unsafe {
            match connection.receive()? {
                Some(message) => kmip_buffer::give(request, message),
                None => memory::write_sized(request, &kmip_buffer::EMPTY),
            }
        }
    })
}

/// Sends the response to the request `kmip_connection_receive` gave: `response`
/// is the message in TTLV, written in the encoding of the connection. What
/// `role` of `kmip_respond_with` says after it is for the program to follow:
/// with `KMIP_ENDPOINT_ROLE_CLIENT` the server sends no more. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_reply(
    connection_pointer: *mut kmip_connection,
    response: kmip_bytes,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let mut connection = connection(connection_pointer)?;
        // SAFETY: bytes of the caller (kmipkit.h).
        let response =
            unsafe { response.lent() }?.ok_or_else(|| Failure::argument("response is required"))?;
        Ok(connection.reply(response)?)
    })
}

/// Closes the connection. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_connection_free(connection: *mut kmip_connection) {
    guard_void(|| {
        if !connection.is_null() {
            // SAFETY: a connection this library returned, freed once.
            drop(unsafe { Box::from_raw(connection) });
        }
    })
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::message::{
        MessageExtension, RequestBatchItem, RequestMessage, ResponseMessage,
    };
    use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
    use kmipkit::protocol::operations::Payload;
    use kmipkit::spec::{Operation, PutFunction};
    use kmipkit::ttlv;

    use super::*;

    unsafe extern "C" fn count(
        user: *mut c_void,
        _: *const kmip_put_request,
        _: *mut kmip_refusal,
    ) -> u32 {
        // SAFETY: the counter of the test, which outlives the handler.
        unsafe { *user.cast::<u32>() += 1 };
        0
    }

    #[test]
    fn a_critical_extension_never_reaches_the_functions_of_c() {
        let mut puts = 0u32;
        let mut foreign = Foreign {
            handler: kmip_handler {
                size: size_of::<kmip_handler>(),
                user: (&raw mut puts).cast(),
                on_put: Some(count),
                on_notify: None,
                on_query: None,
                on_message: None,
                on_message_extensions: None,
                confirms: false,
                on_discover_versions: None,
                on_set_endpoint_role: None,
            },
            version: Version::V2_1,
        };
        let put = PutRequest {
            unique_identifier: "key-1".into(),
            put_function: PutFunction::New.into(),
            replaced_unique_identifier: None,
            object: ManagedObject::OpaqueObject(OpaqueObject {
                opaque_data_type: 0x8000_0001,
                opaque_data_value: kmipkit::Secret::new(vec![1]),
            }),
            attributes: None,
        };
        let mut reason = |critical: bool| {
            let mut item =
                RequestBatchItem::new(Operation::Put, put.encode(Version::V2_1).unwrap());
            item.message_extensions.push(MessageExtension {
                vendor_identification: "example".into(),
                criticality_indicator: critical,
                vendor_extension: Vec::new(),
            });
            let request = RequestMessage::new(Version::V2_1, vec![item]);
            let request = ttlv::encode(&request.encode().unwrap()).unwrap();
            let reply = s2c::respond(&mut foreign, &request, 0);
            let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
            response.batch_items[0].result_reason
        };
        assert_eq!(
            reason(true),
            Some(ResultReason::UnknownMessageExtension.into())
        );
        assert_eq!(reason(false), None);
        assert_eq!(puts, 1, "only the one that is not critical");
    }

    /// What a function returns, and whether it says so.
    unsafe extern "C" fn confirm(
        user: *mut c_void,
        _: *const kmip_put_request,
        refusal: *mut kmip_refusal,
    ) -> u32 {
        // SAFETY: what the test gives, and the refusal this was given.
        unsafe {
            let (returns, says) = *user.cast::<(u32, bool)>();
            match returns {
                _ if !says => {}
                0 => kmip_refusal_accept(refusal),
                _ => kmip_refusal_set_message(refusal, c"".as_ptr()),
            }
            returns
        }
    }

    #[test]
    fn what_nobody_confirmed_is_a_refusal_without_a_reason() {
        let invalid = ResultReason::InvalidField;
        for (confirms, returns, says, reason) in [
            (false, 0, false, None),
            (false, invalid.value(), false, Some(invalid)),
            (true, 0, false, Some(ResultReason::GeneralFailure)),
            (true, 0, true, None),
            (
                true,
                invalid.value(),
                false,
                Some(ResultReason::GeneralFailure),
            ),
            (true, invalid.value(), true, Some(invalid)),
        ] {
            let mut accepts = (returns, says);
            let mut foreign = Foreign {
                handler: kmip_handler {
                    size: size_of::<kmip_handler>(),
                    user: (&raw mut accepts).cast(),
                    on_put: Some(confirm),
                    on_notify: None,
                    on_query: None,
                    on_message: None,
                    on_message_extensions: None,
                    confirms,
                    on_discover_versions: None,
                    on_set_endpoint_role: None,
                },
                version: Version::V2_1,
            };
            let answered = foreign.on_put(PutRequest {
                unique_identifier: "key-1".into(),
                put_function: PutFunction::New.into(),
                replaced_unique_identifier: None,
                object: ManagedObject::OpaqueObject(OpaqueObject {
                    opaque_data_type: 0x8000_0001,
                    opaque_data_value: kmipkit::Secret::new(vec![1]),
                }),
                attributes: None,
            });
            assert_eq!(answered.err().map(|refusal| refusal.reason), reason);
        }
    }

    /// [`confirm`], of the extensions of a message.
    unsafe extern "C" fn confirm_extensions(
        user: *mut c_void,
        _: u32,
        _: *const kmip_item,
        _: u32,
        _: *mut kmip_item,
        refusal: *mut kmip_refusal,
    ) -> u32 {
        // SAFETY: what this was given.
        unsafe { confirm(user, std::ptr::null(), refusal) }
    }

    #[test]
    fn extensions_that_nobody_confirmed_refuse_the_message() {
        let unknown = ResultReason::UnknownMessageExtension.value();
        let failure = Some(ResultReason::GeneralFailure);
        for (confirms, returns, says, reason) in [
            (false, unknown, false, None),
            (true, unknown, true, None),
            (true, unknown, false, failure),
            (true, 0, false, failure),
            (true, 0, true, None),
        ] {
            let mut accepts = (returns, says);
            let mut foreign = Foreign {
                handler: kmip_handler {
                    size: size_of::<kmip_handler>(),
                    user: (&raw mut accepts).cast(),
                    on_put: None,
                    on_notify: None,
                    on_query: None,
                    on_message: None,
                    on_message_extensions: Some(confirm_extensions),
                    confirms,
                    on_discover_versions: None,
                    on_set_endpoint_role: None,
                },
                version: Version::V2_1,
            };
            let extension = MessageExtension {
                vendor_identification: "example".into(),
                criticality_indicator: false,
                vendor_extension: Vec::new(),
            };
            let answered =
                foreign.on_message_extensions(Operation::Put.into(), &[extension], Version::V2_1);
            assert_eq!(answered.err().map(|refusal| refusal.reason), reason);
        }
        // Without words of its own, not even with an empty message, the refusal has the library's.
        for confirms in [false, true] {
            let mut accepts = (unknown, confirms);
            let mut foreign = Foreign {
                handler: kmip_handler {
                    size: size_of::<kmip_handler>(),
                    user: (&raw mut accepts).cast(),
                    on_put: None,
                    on_notify: None,
                    on_query: None,
                    on_message: None,
                    on_message_extensions: Some(confirm_extensions),
                    confirms,
                    on_discover_versions: None,
                    on_set_endpoint_role: None,
                },
                version: Version::V2_1,
            };
            let critical = [MessageExtension {
                vendor_identification: "example".into(),
                criticality_indicator: true,
                vendor_extension: Vec::new(),
            }];
            let answered =
                foreign.on_message_extensions(Operation::Put.into(), &critical, Version::V2_1);
            let words = s2c::default_message_extensions(&critical).unwrap_err();
            assert_eq!(answered.unwrap_err().message, words.message);
        }
    }

    /// The answer of the program is any item, also one deeper than the stack.
    unsafe extern "C" fn bottomless(
        _: *mut c_void,
        _: u32,
        _: *const kmip_item,
        _: u32,
        answers: *mut kmip_item,
        _: *mut kmip_refusal,
    ) -> u32 {
        let new = |tag: Tag| unsafe { item::kmip_item_structure(tag.value()) };
        // SAFETY: items of this function, given once, and the place given.
        unsafe {
            let extension = new(Tag::MessageExtension);
            let vendor = item::kmip_item_text(Tag::VendorIdentification.value(), c"a".as_ptr());
            assert!(item::kmip_item_add(extension, vendor));
            let critical = item::kmip_item_boolean(Tag::CriticalityIndicator.value(), false);
            assert!(item::kmip_item_add(extension, critical));
            assert!(item::kmip_item_add(extension, new(Tag::VendorExtension)));
            assert!(item::kmip_item_add(answers, extension));
            let mut inside = item::kmip_item_at_mut(item::kmip_item_at_mut(answers, 0), 2);
            for _ in 0..50_000 {
                assert!(item::kmip_item_add(inside, new(Tag::VendorExtension)));
                inside = item::kmip_item_at_mut(inside, 0);
            }
        }
        0
    }

    #[test]
    fn an_extension_nested_without_limit_is_a_failure() {
        let mut foreign = Foreign {
            handler: kmip_handler {
                size: size_of::<kmip_handler>(),
                user: std::ptr::null_mut(),
                on_put: None,
                on_notify: None,
                on_query: None,
                on_message: None,
                on_message_extensions: Some(bottomless),
                confirms: false,
                on_discover_versions: None,
                on_set_endpoint_role: None,
            },
            version: Version::V2_1,
        };
        let asked = MessageExtension {
            vendor_identification: "a".into(),
            criticality_indicator: false,
            vendor_extension: Vec::new(),
        };
        let refusal = foreign
            .on_message_extensions(Operation::Put.into(), &[asked], Version::V2_1)
            .unwrap_err();
        assert_eq!(refusal.reason, ResultReason::GeneralFailure);
    }

    /// No certificate to give (here, no connection either): a buffer too
    /// small for a pointer and a length is left as it was, not half empty.
    #[test]
    fn a_short_buffer_is_left_as_it_was() {
        let mut byte = 0;
        for (size, left) in [
            (size_of::<kmip_buffer>(), false),
            (2 * size_of::<usize>(), true),
        ] {
            let mut out = kmip_buffer {
                size,
                data: &mut byte,
                len: 1,
            };
            // SAFETY: a buffer of at least `size` bytes, and no connection.
            unsafe { kmip_connection_peer_certificate(std::ptr::null_mut(), &mut out) };
            assert_eq!((out.data.is_null(), out.len), (!left, usize::from(left)));
        }
    }

    unsafe extern "C" fn custom_discover(
        user: *mut c_void,
        _: *const kmip_discover_versions_request,
        _: u32,
        response: *mut kmip_discover_versions_response,
        _: *mut kmip_refusal,
    ) -> u32 {
        // SAFETY: counter and valid response pointer from Foreign.
        unsafe {
            *user.cast::<u32>() += 1;
            (*response).protocol_versions.count = 0;
            (*response).protocol_versions.items = std::ptr::null();
        }
        0
    }

    unsafe extern "C" fn refuse_role(
        user: *mut c_void,
        _: *const kmip_set_endpoint_role_request,
        _: u32,
        _: *mut kmip_set_endpoint_role_response,
        refusal: *mut kmip_refusal,
    ) -> u32 {
        // SAFETY: counter and valid refusal pointer from Foreign.
        unsafe {
            *user.cast::<u32>() += 1;
            kmip_refusal_set_message(refusal, c"role switch denied".as_ptr());
        }
        ResultReason::PermissionDenied.value()
    }

    #[test]
    fn phase_4b_c_handler_supports_discover_versions_and_set_endpoint_role() {
        let mut called = 0u32;
        let mut foreign = Foreign {
            handler: kmip_handler {
                size: size_of::<kmip_handler>(),
                user: (&raw mut called).cast(),
                on_put: None,
                on_notify: None,
                on_query: None,
                on_message: None,
                on_message_extensions: None,
                confirms: false,
                on_discover_versions: Some(custom_discover),
                on_set_endpoint_role: Some(refuse_role),
            },
            version: Version::V3_0,
        };
        let dv_item = RequestBatchItem::new(
            Operation::DiscoverVersions,
            DiscoverVersionsRequest::default()
                .encode(Version::V3_0)
                .unwrap(),
        );
        let req = RequestMessage::new(Version::V3_0, vec![dv_item]);
        let wire = ttlv::encode(&req.encode().unwrap()).unwrap();
        let reply = s2c::respond(&mut foreign, &wire, 0);
        let decoded = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
        assert!(decoded.batch_items[0].is_success());
        let dv_resp = DiscoverVersionsResponse::decode(
            decoded.batch_items[0].payload.as_deref().unwrap_or(&[]),
            Version::V3_0,
        )
        .unwrap();
        assert!(dv_resp.protocol_versions.is_empty());

        let ser_item = RequestBatchItem::new(
            Operation::SetEndpointRole,
            SetEndpointRoleRequest {
                endpoint_role: kmipkit::spec::EndpointRole::Client.into(),
            }
            .encode(Version::V3_0)
            .unwrap(),
        );
        let req2 = RequestMessage::new(Version::V3_0, vec![ser_item]);
        let wire2 = ttlv::encode(&req2.encode().unwrap()).unwrap();
        let reply2 = s2c::respond(&mut foreign, &wire2, 0);
        let decoded2 = ResponseMessage::decode(&ttlv::decode(&reply2.message).unwrap()).unwrap();
        assert_eq!(
            decoded2.batch_items[0].result_reason,
            Some(ResultReason::PermissionDenied.into())
        );
        assert_eq!(called, 2);
    }
}

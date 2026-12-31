//! What a client is apart from its connection: the KMIP version it speaks,
//! what it sends with every request, and every decision about what to send
//! and what an answer means.
//!
//! Nothing here does I/O. The synchronous [`Client`](super::Client) and the
//! asynchronous one (`aio::Client`) each have a [`Core`] and differ only in
//! how they carry the bytes it prepares.

#[cfg(feature = "tokio")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::header::HeaderFields;
use super::hook::Hook;
use super::trace::Tracer;
use super::{
    CallOptions, ClientBuilder, Connection, Error, Event, IdentifierCheck, Negotiation, Retry,
    Sent, Settings, identifiers, is_part, result,
};
use crate::codec;
use crate::logging::{self, Calls, Ids, Scope, log_line_of, log_message_of};
use crate::profiles::Profile;
use crate::protocol::credential::Credential;
use crate::protocol::fields;
use crate::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseMessage,
};
use crate::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, Operation, ProtocolVersion, Raw, RawMessages,
};
use crate::protocol::{self, Enumerated};
use crate::s2c;
use crate::spec::{self, Tag};
use crate::transport::{self, Encoding, Received, UnreadAnswer};
use crate::ttlv::{self, Limits, Ttlv};
use crate::vendors::Product;
use crate::{Secret, Version};

/// An asynchronous call under way. Dropped before it [`ended`](Begun::ended),
/// its future was dropped, and the trace is told [`Event::Cancelled`].
#[cfg(feature = "tokio")]
pub(crate) struct Begun {
    started: Instant,
    /// Who to tell, and of which operation: nothing without a trace.
    trace: Option<(Tracer, String)>,
    /// The client's, false when the call began: whether this call was sent.
    sent: Arc<AtomicBool>,
    /// What it said before, which it says again: the C library asks it of
    /// several calls together.
    sent_before: bool,
}

#[cfg(feature = "tokio")]
impl Begun {
    /// The call returned: when it started, for [`Core::traced`].
    pub(crate) fn ended(mut self) -> Instant {
        self.trace = None;
        self.started
    }
}

#[cfg(feature = "tokio")]
impl Drop for Begun {
    fn drop(&mut self) {
        let sent = self.sent.fetch_or(self.sent_before, Ordering::Relaxed);
        let Some((tracer, operation)) = self.trace.take() else {
            return;
        };
        // Not while a panic unwinds: a trace that panicked again would end
        // the process, and the panic says more than the event.
        if !std::thread::panicking() {
            tracer.emit(&Event::Cancelled {
                operation,
                duration: self.started.elapsed(),
                sent,
            });
        }
    }
}

/// The part of a client that does not depend on how messages travel.
pub(crate) struct Core {
    pub(crate) retry: Retry,
    pub(crate) connection: Connection,
    pub(crate) tracer: Option<Tracer>,
    /// The function that sees each request before it leaves, if any.
    pub(crate) hook: Option<Hook>,
    pub(crate) version: Version,
    pub(crate) credentials: Vec<Credential>,
    pub(crate) products: Vec<Product>,
    /// The settings of the connection: the builder's, then its profile's.
    pub(crate) settings: Settings,
    /// What the header of every request says, but what a call says itself.
    pub(crate) header_fields: HeaderFields,
    /// Whether how JSON and XML are written was changed after the
    /// transport was made (`set_settings`, `add_vendor`): every exchange then tells the
    /// transport, which otherwise writes as it was told when it was made.
    pub(crate) text_changed: bool,
    pub(crate) limits: Limits,
    /// The encoding of the connection: what its transport says
    /// ([`Transport::encoding`](crate::transport::Transport::encoding)),
    /// which may be nothing.
    pub(crate) encoding: Option<Encoding>,
    /// The server's profile, if the connection was given one.
    pub(crate) profile: Option<Profile>,
    /// The number of the connection and of its calls, for the logs.
    pub(crate) calls: Calls,
    /// How many times a message may have left: counted where it leaves
    /// (`carry`), and what the error of a call of several requests is told by.
    pub(crate) sent: u64,
}

/// A request message ready to travel.
pub(crate) struct Outgoing {
    /// The message in TTLV. Erased when dropped: it can carry a key.
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    /// Whether sending it twice cannot do twice what was asked once.
    pub(crate) repeatable: bool,
    /// When it was made, to say how long the answer took.
    pub(crate) started: Instant,
    /// What it asks for, in order.
    asked: Vec<Enumerated<spec::Operation>>,
}

impl Core {
    /// The core of a client over a transport somebody else opened: nothing
    /// is repeated, nothing is sent with the requests.
    pub(crate) fn new(version: Version) -> Core {
        Core {
            retry: Retry::never(),
            connection: Connection::Persistent,
            tracer: None,
            hook: None,
            version,
            credentials: Vec::new(),
            products: Vec::new(),
            settings: Settings::new(),
            header_fields: HeaderFields::new(),
            text_changed: false,
            limits: Limits::default(),
            encoding: None,
            profile: None,
            calls: Calls::new(),
            sent: 0,
        }
    }

    /// A message as text for people (traces, previews), with the items of
    /// the client's vendors by their names.
    pub(crate) fn describe(&self, tree: &crate::ttlv::Ttlv) -> String {
        let names = codec::Naming {
            vendors: self.products.iter().map(|product| product.vendor).collect(),
            ..codec::Naming::default()
        };
        codec::describe_naming(tree, &names)
    }

    /// Takes from the builder what it says about a client, once the
    /// connection is open and the version agreed.
    pub(crate) fn configure(&mut self, builder: &mut ClientBuilder) {
        self.credentials = std::mem::take(&mut builder.credentials);
        self.products = builder.all_products();
        self.settings = builder.connection_settings();
        self.header_fields = builder.header_fields.clone();
        self.text_changed = false;
        self.retry = builder.retry.clone();
        self.limits = builder.tls_settings().response_limits();
        self.connection = builder.connection;
        self.tracer = builder.tracer.take();
        self.hook = builder.hook.take();
        self.profile = builder.profile;
    }

    /// How the transport writes and reads one exchange whose call has
    /// `settings`: `None` if neither they nor a later change of the
    /// connection's say anything about JSON and XML, so that the transport
    /// does as it was told when it was made.
    pub(crate) fn naming_for(&self, settings: &Settings) -> Option<codec::Naming> {
        (settings.changes_text() || self.text_changed)
            .then(|| settings.or(self.settings).naming(&self.products))
    }

    /// The settings of the connection from now on, over those it had.
    pub(crate) fn set_settings(&mut self, settings: Settings) {
        self.text_changed |= settings.changes_text();
        self.settings = settings.or(self.settings);
    }

    /// How a request with the call's `settings` is written: what a refusal
    /// of the server carries for [`Error::hint`]. `None` if the encoding is
    /// not known (a transport somebody else opened that does not say).
    pub(crate) fn sent(&self, settings: &Settings) -> Option<Sent> {
        Some(Sent::new(
            self.encoding?,
            settings.or(self.settings),
            self.profile,
        ))
    }

    /// Tells the trace about the error of a call, if it failed, after
    /// giving a refusal of the server how the call's request was written
    /// (`settings` are those of the call).
    ///
    /// `operation` and `started` are for the event of the call
    /// ([`Event::Call`]): what it was, and when it started.
    pub(crate) fn traced<T>(
        &self,
        result: Result<T, Error>,
        settings: &Settings,
        operation: &dyn std::fmt::Display,
        started: Instant,
    ) -> Result<T, Error> {
        let result = result.map_err(|error| error.sent_as(self.sent(settings)));
        let ids = self.calls.end();
        if let Err(error) = &result {
            log_failure(ids, error);
            self.emit(|| Event::Failed {
                error: error.to_string(),
                hint: error.hint(),
            });
        }
        self.emit(|| Event::Call {
            operation: operation.to_string(),
            duration: started.elapsed(),
            error: result.as_ref().err().map(Error::kind),
            reason: match &result {
                Err(Error::Server {
                    reason: Some(reason),
                    ..
                }) => Some(reason.to_string()),
                _ => None,
            },
        });
        result
    }

    /// A call that begins now and may never end: an asynchronous one, whose
    /// future the program may drop. [`Begun::ended`] before
    /// [`traced`](Core::traced).
    #[cfg(feature = "tokio")]
    pub(crate) fn begun(&self, operation: &dyn std::fmt::Display, sent: &Arc<AtomicBool>) -> Begun {
        Begun {
            started: Instant::now(),
            trace: self
                .tracer
                .clone()
                .map(|tracer| (tracer, operation.to_string())),
            sent_before: sent.swap(false, Ordering::Relaxed),
            sent: Arc::clone(sent),
        }
    }

    /// The ids of the call in progress, for the logs, and the scope in which
    /// the layers under the client log with them.
    pub(crate) fn scope(&self) -> (Ids, Scope) {
        let ids = self.calls.start();
        (ids, Scope::enter(ids))
    }

    /// Ends the call in progress without an error to tell: one exchange of
    /// the agreement on the version, which is not a call of the program.
    pub(crate) fn end_call(&self) {
        self.calls.end();
    }

    /// Gives an event to the trace, if there is one. The event is only
    /// made if somebody listens.
    pub(crate) fn emit(&self, event: impl FnOnce() -> Event) {
        if let Some(tracer) = &self.tracer {
            tracer.emit(&event());
        }
    }

    /// The message that asks for one request, with what `options` add and,
    /// if `authenticated`, the client's credentials and header fields.
    pub(crate) fn message<O: Operation>(
        &self,
        request: &O,
        authenticated: bool,
        options: &CallOptions,
    ) -> Result<RequestMessage, Error> {
        let fields = written(
            request,
            self.version,
            options.values_as_given,
            options.texts_as_given,
        )?;
        self.message_of(O::OPERATION.into(), fields, authenticated, options)
    }

    /// What [`Core::message`] makes, of an operation and the fields of its
    /// payload.
    pub(crate) fn message_of(
        &self,
        operation: Enumerated<spec::Operation>,
        mut fields: Vec<Ttlv>,
        authenticated: bool,
        options: &CallOptions,
    ) -> Result<RequestMessage, Error> {
        fields.extend_from_slice(&options.extensions);
        let mut item = RequestBatchItem::new(operation, fields);
        item.message_extensions = options.message_extensions.clone();
        let mut message = RequestMessage::new(self.version, vec![item]);
        message.header.asynchronous_indicator = options.asynchronous.map(Into::into);
        message.header.client_correlation_value = options.client_correlation_value.clone();
        if authenticated {
            self.write_header(&mut message, &options.header_fields)?;
        }
        Ok(message)
    }

    /// Writes in the header of `message` the credentials of the client and
    /// the fields a program says: `own`, those of the call or the batch,
    /// before the connection's.
    pub(crate) fn write_header(
        &self,
        message: &mut RequestMessage,
        own: &HeaderFields,
    ) -> Result<(), Error> {
        message.header.credentials = self.credentials.clone();
        let of_a_server = message.batch_items.iter().any(|item| {
            item.operation == spec::Operation::Put || item.operation == spec::Operation::Notify
        });
        let header = &mut message.header;
        own.clone()
            .or(&self.header_fields)
            .write(header, of_a_server)?;
        for (tag, text) in [
            (
                Tag::ClientCorrelationValue,
                &header.client_correlation_value,
            ),
            (
                Tag::ServerCorrelationValue,
                &header.server_correlation_value,
            ),
        ] {
            fields::no_zero_in(tag, text.as_deref().unwrap_or_default())
                .map_err(Error::InvalidRequest)?;
        }
        Ok(())
    }

    /// A message as the tree that would be sent, after every check that
    /// needs no server: it can be written in the connection's KMIP version
    /// and uses nothing the declared products do not have.
    fn checked(&self, message: &RequestMessage) -> Result<ttlv::Ttlv, Error> {
        for extension in (message.batch_items.iter()).flat_map(|item| &item.message_extensions) {
            fields::no_zero_in(Tag::VendorIdentification, &extension.vendor_identification)
                .map_err(Error::InvalidRequest)?;
        }
        let tree = message.encode().map_err(Error::InvalidRequest)?;
        for product in &self.products {
            if let (Some(what), Some(version)) = (product.missing_in(&tree), product.version) {
                return Err(Error::NotInProduct {
                    what,
                    product: product.vendor.product,
                    version,
                });
            }
        }
        Ok(tree)
    }

    /// The message to send in place of `message`: what the request hook,
    /// if there is one, says of it ([`ClientBuilder::request_hook`]).
    fn hooked<'m>(
        &self,
        message: &'m RequestMessage,
    ) -> Result<std::borrow::Cow<'m, RequestMessage>, Error> {
        match &self.hook {
            Some(hook) => hook.apply(message),
            None => Ok(std::borrow::Cow::Borrowed(message)),
        }
    }

    /// Asks the request hook, if there is one, about a message to send. What
    /// it adds is added to `message`: the answer is about the request that
    /// was sent.
    pub(crate) fn ask_hook(&self, message: &mut RequestMessage) -> Result<(), Error> {
        let (_ids, _scope) = self.scope();
        if let std::borrow::Cow::Owned(filled) = self.hooked(message)? {
            *message = filled;
        }
        Ok(())
    }

    /// What `Call::preview` and `Call::validate` do: the message of one
    /// request, checked and encoded, without sending it.
    pub(crate) fn prepared<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<ttlv::Ttlv, Error> {
        check_limit(options.timeout)?;
        let message = self.message(request, true, options)?;
        let message = self.hooked(&message)?;
        let tree = self.checked(&message)?;
        // The size and depth limits of TTLV are checked by encoding.
        drop(Zeroizing::new(ttlv::encode(&tree)?));
        Ok(tree)
    }

    /// The first half of the exchange of a message the program encoded
    /// itself: told to the request hook, the logs and the trace, and sent as
    /// it is. With its answer, [`Core::incoming_encoded`].
    pub(crate) fn outgoing_encoded(
        &self,
        message: &[u8],
        options: &CallOptions,
    ) -> Result<Instant, Error> {
        let (ids, _scope) = self.scope();
        check_limit(options.timeout)?;
        let sent_as_it_is = CallOptions {
            settings: Settings {
                // Of an answer nobody reads: only what is done with it anyway.
                identifier_check: options
                    .settings
                    .identifier_check
                    .filter(|check| *check == IdentifierCheck::Off),
                unreadable_attributes: options
                    .settings
                    .unreadable_attributes
                    .filter(|what| *what == super::UnreadableAttributes::Fail),
                ..options.settings
            },
            timeout: options.timeout,
            // The C library says it in every call.
            texts_as_given: options.texts_as_given,
            // It is not sent again anyway.
            once: options.once,
            until: options.until,
            ..CallOptions::new()
        };
        if *options != sent_as_it_is {
            return Err(Error::InvalidRequest(crate::protocol::Error::Invalid {
                tag: Tag::RequestMessage.into(),
                reason: "a message already encoded is sent as it is: of the options of a call, \
                         only the timeout, how JSON and XML are written and read, and \
                         keep_unread_answer are for it"
                    .into(),
            }));
        }
        let tree = ttlv::decode(message).ok();
        if let Some(hook) = &self.hook {
            let refused = |why: &str| Error::Refused(why.to_string());
            let request = tree
                .as_ref()
                .and_then(|tree| RequestMessage::decode(tree).ok())
                .ok_or_else(|| {
                    refused("the request hook cannot be shown a message that is not a request")
                })?;
            if *hook.apply(&request)? != request {
                return Err(refused(
                    "the request hook adds fields to it, and a message already encoded is sent as \
                     it is",
                ));
            }
        }
        log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "request: a message already encoded ({} bytes of TTLV)",
            message.len()
        );
        self.tell_encoded(ids, "request", tree.as_ref(), message.len(), |message| {
            Event::Request { message }
        });
        Ok(Instant::now())
    }

    /// The second half: the answer in TTLV, whatever it says.
    pub(crate) fn incoming_encoded(&self, received: Received, started: Instant) -> Secret<Vec<u8>> {
        let (ids, _scope) = self.scope();
        let ttlv = Secret::new(received.ttlv);
        // The text the connection carried is not given: it is erased.
        drop(received.text.map(|(_, text)| Zeroizing::new(text)));
        log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "response after {}: {} bytes of TTLV",
            logging::Time(started.elapsed()),
            ttlv.len()
        );
        let tree = ttlv::decode_with(&ttlv, &self.limits).ok();
        let elapsed = started.elapsed();
        self.tell_encoded(ids, "response", tree.as_ref(), ttlv.len(), |message| {
            Event::Response { message, elapsed }
        });
        ttlv
    }

    /// Gives the logs and the trace a message nobody checked: as every other,
    /// or its size if it is not TTLV.
    fn tell_encoded(
        &self,
        ids: Ids,
        name: &str,
        tree: Option<&Ttlv>,
        len: usize,
        event: impl FnOnce(String) -> Event,
    ) {
        let text = || match tree {
            Some(tree) => self.describe(tree),
            None => format!("{len} bytes that are not a message of KMIP"),
        };
        log_message_of!(logging::CLIENT, ids, name, text());
        self.emit(|| event(text()));
    }

    /// The first half of an exchange: a message checked, encoded and told
    /// to the trace. With [`Core::incoming`], the one place where messages
    /// are encoded and decoded.
    ///
    /// The request hook is asked before ([`Core::ask_hook`]).
    ///
    /// With `once` it is not sent again if it may have reached the server.
    pub(crate) fn outgoing(&self, message: &RequestMessage, once: bool) -> Result<Outgoing, Error> {
        let (ids, _scope) = self.scope();
        let tree = self.checked(message)?;
        let bytes = Zeroizing::new(ttlv::encode(&tree)?);
        log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "request: {} in KMIP {} ({} bytes of TTLV)",
            Operations(message),
            message.header.version,
            bytes.len()
        );
        log_message_of!(logging::CLIENT, ids, "request", self.describe(&tree));
        self.emit(|| Event::Request {
            message: self.describe(&tree),
        });
        let repeatable = message
            .batch_items
            .iter()
            .all(|item| !once && self.retry.repeats(&item.operation) && !is_part(&item.payload));
        Ok(Outgoing {
            bytes,
            repeatable,
            started: Instant::now(),
            asked: (message.batch_items.iter())
                .map(|item| item.operation)
                .collect(),
        })
    }

    /// The second half: the server's message, whatever it says, read and as
    /// it arrived, for a call with `settings`.
    pub(crate) fn incoming(
        &self,
        received: Received,
        &Outgoing {
            started, ref asked, ..
        }: &Outgoing,
        settings: &Settings,
    ) -> Result<(ResponseMessage, RawMessages), Error> {
        let (ids, _scope) = self.scope();
        // Erased when dropped, like the tree it is converted to: a response
        // can carry a key.
        let ttlv = Secret::new(received.ttlv);
        let text = received
            .text
            .map(|(encoding, text)| (encoding, Raw::new(text)));
        let tree = ttlv::decode_with(&ttlv, &self.limits).map_err(|error| Error::Decode {
            error,
            answer: UnreadAnswer::keep(Encoding::Ttlv, &ttlv, self.unread_limit(settings)),
        })?;
        log_message_of!(logging::CLIENT, ids, "response", self.describe(&tree));
        self.emit(|| Event::Response {
            message: self.describe(&tree),
            elapsed: started.elapsed(),
        });
        let mut another = None;
        let response = ResponseMessage::decode(&tree).or_else(|error| {
            let protocol::Error::UnsupportedVersion { major, minor } = error else {
                return Err(Error::InvalidResponse(error));
            };
            let version = ProtocolVersion { major, minor };
            another = Some(version);
            ResponseMessage::refusal_in_another_version(&tree, version, asked)
                .ok_or(Error::InvalidResponse(error))
        })?;
        // "The receiver SHALL reject the entire message" (KMIP 2.1 §9.13).
        for item in &response.batch_items {
            s2c::default_message_extensions(&item.message_extensions)
                .map_err(|refusal| Error::UnexpectedResponse(refusal.message))?;
        }
        log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "response after {}: {} ({} bytes of TTLV{})",
            logging::Time(started.elapsed()),
            Results(&response),
            ttlv.len(),
            match &text {
                Some((encoding, text)) => {
                    format!(", {} bytes of {}", text.bytes().len(), encoding.name())
                }
                None => String::new(),
            }
        );
        if let (Some(version), Some(item)) = (another, response.batch_items.first()) {
            let only = match asked[..] {
                [operation] => Some(operation),
                _ => None,
            };
            return Err(Error::Server {
                status: item.result_status,
                reason: item.result_reason,
                message: item.result_message.clone(),
                sent: Some(Box::new(Sent {
                    operation: item.operation.or(only),
                    answered_in: Some(version),
                    ..Sent::new(self.encoding, settings.or(self.settings), self.profile)
                })),
            });
        }
        // A refusal of the version, and the answer that agrees on one, are
        // in the server's version: no news. A result read in another
        // version than asked is.
        let read_otherwise = response.batch_items.iter().any(|item| {
            item.is_success()
                && item.operation != Some(crate::spec::Operation::DiscoverVersions.into())
        });
        if response.header.version != self.version && read_otherwise {
            log_line_of!(
                warn,
                logging::CLIENT,
                ids,
                "the server answered in KMIP {} a request in KMIP {}: the response is read in \
                 the version it says",
                response.header.version,
                self.version
            );
        }

        // The response as it arrived: in the encoding of the connection,
        // and only in that one.
        let mut raw = RawMessages::default();
        match text {
            None | Some((Encoding::Ttlv, _)) => raw.ttlv = Raw::new(ttlv),
            Some((Encoding::Json, text)) => raw.json = text,
            Some((Encoding::Xml, text)) => raw.xml = text,
        }
        Ok((response, raw))
    }

    /// How many bytes of an answer that cannot be read a call with
    /// `settings` keeps in its error: 0, none, unless told.
    pub(crate) fn unread_limit(&self, settings: &Settings) -> usize {
        settings.or(self.settings).unread_limit()
    }

    /// A transport's error as a call with `settings` reports it: an answer
    /// that cannot be read is kept as far as they say, and erased beyond.
    pub(crate) fn lifted(&self, error: transport::Error, settings: &Settings) -> Error {
        Error::lifted(error).keeping(self.unread_limit(settings))
    }

    /// What to do with the attributes of a response that cannot be read,
    /// for a call with `settings`.
    pub(crate) fn unreadable(&self, settings: &Settings) -> super::UnreadableAttributes {
        settings.or(self.settings).unreadable()
    }

    /// What the answer to a batch with `settings` is read with.
    pub(crate) fn reading(&self, settings: &Settings) -> super::batch::Reading {
        super::batch::Reading {
            unreadable_attributes: self.unreadable(settings),
            identifier_check: self.identifier_check(settings),
            sent: self.sent(settings),
        }
    }

    /// Whether a call with `settings` checks that a response is about the
    /// object its request named.
    pub(crate) fn identifier_check(&self, settings: &Settings) -> IdentifierCheck {
        settings.or(self.settings).identifiers()
    }

    /// The response to the one request of `request`, from the server's
    /// message, for a call with `settings`.
    pub(crate) fn answer<O: Operation>(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
        raw: &RawMessages,
        settings: &Settings,
    ) -> Result<O::Response, Error> {
        let _scope = self.scope().1;
        let item = only_item(response)?;
        self.about_its_object(request, item, settings)?;
        result::<O>(
            item,
            response.header.version,
            raw,
            self.unreadable(settings),
        )
        .map_err(|error| self.refused(error, item, O::OPERATION.into(), settings))
    }

    /// A refusal of the server with how the request was written and its
    /// operation, which the message of the error names: the one the answer
    /// says, or `asked`.
    fn refused(
        &self,
        error: Error,
        item: &ResponseBatchItem,
        asked: Enumerated<spec::Operation>,
        settings: &Settings,
    ) -> Error {
        let operation = item.operation.unwrap_or(asked);
        error.sent_as(
            self.sent(settings)
                .map(|sent| sent.with_operation(operation)),
        )
    }

    /// The payload of the answer to the one request of `request`, as the
    /// server sent it: no setting takes anything out of it or rewrites it
    /// (`Client::send_raw`, `Client::send_operation`).
    pub(crate) fn payload(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
        settings: &Settings,
    ) -> Result<Ttlv, Error> {
        let item = only_item(response)?;
        self.about_its_object(request, item, settings)?;
        let asked = request.batch_items[0].operation;
        super::payload(item, asked)
            .map_err(|error| self.refused(error, item, asked, settings))
            .map(as_structure)
    }

    /// Checks that a successful answer to the one request of `request` is
    /// about the object it named, unless `settings` say not to. A request
    /// alone that names its object by the *ID Placeholder* has nothing to
    /// compare with.
    fn about_its_object(
        &self,
        request: &RequestMessage,
        item: &ResponseBatchItem,
        settings: &Settings,
    ) -> Result<(), Error> {
        if self.identifier_check(settings) == IdentifierCheck::Off {
            return Ok(());
        }
        let Some(asked) = request.batch_items.first() else {
            return Ok(());
        };
        let Ok(fields) = super::payload(item, asked.operation) else {
            return Ok(());
        };
        let named = identifiers::named(asked.operation.known(), &asked.payload);
        identifiers::same_object(&named, fields, Vec::new)
    }

    /// Whether an exchange that failed with `error` is tried again, and
    /// after how long. `failures` counts the ones before this.
    ///
    /// Only a lost connection is a reason, and only if `may_repeat`: the
    /// client can open another, and sending the request again cannot do
    /// twice what was asked once (it only reads, or nothing was sent).
    pub(crate) fn repeat_after(
        &self,
        error: &transport::Error,
        may_repeat: bool,
        failures: &mut u32,
        until: Option<Instant>,
        now: Instant,
    ) -> Option<Duration> {
        let lost = matches!(error, transport::Error::Io(_));
        if !(lost && may_repeat && *failures < self.retry.attempts) {
            return None;
        }
        let pause = self.retry.pause(*failures + 1);
        if !fits(pause, until, now) {
            return None;
        }
        *failures += 1;
        log_line_of!(
            warn,
            logging::CLIENT,
            self.calls.start(),
            "sending the request again ({} of {}) after: {}",
            *failures,
            self.retry.attempts,
            error.summary()
        );
        self.emit(|| Event::Retrying {
            attempt: *failures,
            attempts: self.retry.attempts,
            error: error.to_string(),
        });
        Some(pause)
    }

    /// Says which product the server is, from now on. The names it uses in
    /// JSON and XML change how messages are written: every exchange then
    /// tells the transport, as after `set_settings`.
    pub(crate) fn add_product(&mut self, product: Product) {
        self.products.push(product);
        self.text_changed = true;
    }
}

/// Whether a pause that begins `now` ends before `until`.
pub(crate) fn fits(pause: Duration, until: Option<Instant>, now: Instant) -> bool {
    until.is_none_or(|until| {
        let after = now.checked_add(pause);
        after.is_some_and(|after| after <= until)
    })
}

/// What is left `now` until `until`, if there is one. If nothing is, the error of a
/// connection that was not opened: nothing was sent.
pub(crate) fn in_time(
    until: Option<Instant>,
    now: Instant,
    connector: Option<&ClientBuilder>,
) -> Result<Option<Duration>, transport::Error> {
    let left = until.map(|until| until.saturating_duration_since(now));
    if left.is_some_and(|left| left.is_zero()) {
        let (host, port) = connector.map_or(("this connection", 0), |connector| {
            (connector.host.as_str(), connector.port)
        });
        let late = std::io::Error::new(std::io::ErrorKind::TimedOut, transport::Late);
        return Err(transport::opening(host, port, transport::Error::Io(late)));
    }
    Ok(left)
}

/// The time limit of one call or batch: one of zero is over before anything
/// is sent, and is refused as it is when connecting.
pub(crate) fn check_limit(limit: Option<Option<Duration>>) -> Result<(), Error> {
    if limit == Some(Some(Duration::ZERO)) {
        return Err(Error::Transport(transport::Error::Configuration(
            "the timeout of the call is zero: for no limit, it is None".into(),
        )));
    }
    Ok(())
}

/// The payload of `request` in `version`; `as_given`, the values of its
/// enumerations are not checked ([`CallOptions::values_as_given`]), and with
/// `texts_as_given` neither are its texts, for the C library.
pub(crate) fn written<O: Operation>(
    request: &O,
    version: Version,
    as_given: bool,
    texts_as_given: bool,
) -> Result<Vec<Ttlv>, Error> {
    let payload = if as_given {
        crate::protocol::as_received(|| request.encode(version))
    } else {
        request.encode(version)
    }
    .map_err(Error::InvalidRequest)?;
    crate::protocol::operations::check_seed(&payload).map_err(Error::InvalidRequest)?;
    if !texts_as_given {
        fields::no_zero(&payload).map_err(Error::InvalidRequest)?;
    }
    Ok(payload)
}

/// The fields of a response's payload as the structure they came in.
pub(crate) fn as_structure(fields: &[Ttlv]) -> Ttlv {
    Ttlv::structure(Tag::ResponsePayload, fields.to_vec())
}

/// The operation with this number, if it is one: of KMIP, in any version, or
/// of a vendor ("Extensions 8XXXXXXX" in the *Operation* enumeration of every
/// version). Writing the message checks that its version has the first.
pub fn operation_numbered(number: u32) -> Result<Enumerated<spec::Operation>, Error> {
    let operation = Enumerated::from_value(number);
    if matches!(operation, Enumerated::Unknown(_)) && number >> 28 != 0x8 {
        return Err(Error::InvalidRequest(crate::protocol::Error::Invalid {
            tag: Tag::Operation.into(),
            reason: format!(
                "{number:#010X} is not an operation of KMIP, nor of a vendor, which are 0x80000000 \
                 to 0x8FFFFFFF"
            ),
        }));
    }
    Ok(operation)
}

/// Logs the error a call returns: at `error`, but a request the server
/// performs asynchronously, which is not a failure (`info`).
fn log_failure(ids: Ids, error: &Error) {
    if log::max_level() == log::LevelFilter::Off {
        return;
    }
    if matches!(error, Error::Pending(_)) {
        log_line_of!(info, logging::CLIENT, ids, "{error}");
    } else {
        log_line_of!(
            error,
            logging::CLIENT,
            ids,
            "call failed ({} error, {}): {}",
            error.origin().name().to_ascii_lowercase(),
            error.kind(),
            logging::Failure(error)
        );
    }
    if let Some(detail) = error.detail() {
        log_line_of!(
            debug,
            logging::CLIENT,
            ids,
            "detail: {}",
            logging::cut(detail)
        );
    }
}

/// The operations of a request message, for a log: `Get`, or `Create,
/// Activate (2 requests)`.
struct Operations<'a>(&'a RequestMessage);

impl std::fmt::Display for Operations<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let items = &self.0.batch_items;
        for (index, item) in items.iter().enumerate() {
            let separator = if index == 0 { "" } else { ", " };
            write!(f, "{separator}{}", item.operation)?;
        }
        if items.len() > 1 {
            write!(f, " ({} requests)", items.len())?;
        }
        Ok(())
    }
}

/// The results of a response message, for a log: `Get: Success`.
struct Results<'a>(&'a ResponseMessage);

impl std::fmt::Display for Results<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, item) in self.0.batch_items.iter().enumerate() {
            let separator = if index == 0 { "" } else { ", " };
            f.write_str(separator)?;
            if let Some(operation) = item.operation {
                write!(f, "{operation}: ")?;
            }
            write!(f, "{}", item.result_status)?;
            if let Some(reason) = item.result_reason {
                write!(f, " ({reason})")?;
            }
        }
        Ok(())
    }
}

/// Takes out of `credentials` every one equal to one of `gone`. Whether
/// there was one.
pub(crate) fn remove_credential(credentials: &mut Vec<Credential>, gone: &[Credential]) -> bool {
    let before = credentials.len();
    credentials.retain(|kept| !gone.contains(kept));
    credentials.len() != before
}

/// The core of a client `builder` makes, speaking `version` (the one a pool
/// agreed on), or, before any was agreed, the version the builder names or
/// the newest it allows: for checking requests without a connection.
pub(crate) fn of_builder(builder: &ClientBuilder, version: Option<Version>) -> Core {
    let version = version
        .or(builder.version)
        .or_else(|| newest_first(&builder.allowed_versions()).next())
        .unwrap_or(Version::LATEST);
    let mut core = Core::new(version);
    core.configure(&mut builder.clone());
    core
}

/// What an exchange that failed with `error` says of the connection:
/// whether it can still be used, and whether the request may have reached
/// the server.
///
/// A setting that cannot be used and a message the encoding cannot hold
/// (nothing was sent), and an answer that arrived whole but could not be
/// read, leave the connection as it was. Any other failure leaves it in an
/// unknown state: half a request written, or an answer partly read.
///
/// A transport raises a [`Configuration`](transport::Error::Configuration)
/// error only before it writes anything (the head of an HTTP request, the
/// TLS settings of a connection it opens again), as the
/// [`Transport`](transport::Transport) contract requires of an error after
/// which the connection is as it was. Nor had it written anything if what
/// failed was opening the connection again, as HTTPS does after an answer
/// that closed it.
pub(crate) fn after_failure(error: &transport::Error) -> (bool, bool) {
    let usable = matches!(
        error,
        transport::Error::Configuration(_)
            | transport::Error::Setting { .. }
            | transport::Error::Encoding(_)
            | transport::Error::DecodeText { .. }
    );
    let sent = match error {
        transport::Error::Configuration(_)
        | transport::Error::Setting { .. }
        | transport::Error::Encoding(_)
        | transport::Error::Handshake(_) => false,
        transport::Error::Io(error) => !transport::is_opening(error) && !is_connection_lost(error),
        _ => true,
    };
    (usable, sent)
}

/// Why a client over a transport somebody else opened
/// ([`Client::over`](super::Client::over)) has no connection: an earlier
/// exchange failed and the client closed it, and it cannot open another.
#[derive(Debug)]
struct ConnectionLost;

impl std::fmt::Display for ConnectionLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the connection was closed after an earlier failure, and a client made over a \
             transport (`Client::over`) cannot open another",
        )
    }
}

impl std::error::Error for ConnectionLost {}

/// The error of every call of a client over a transport after its
/// connection was closed ([`ConnectionLost`]). Nothing was sent.
pub(crate) fn connection_lost() -> transport::Error {
    transport::Error::Io(std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        ConnectionLost,
    ))
}

/// Whether `error` is [`connection_lost`]'s.
pub(crate) fn is_connection_lost(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ConnectionLost>())
}

/// The one batch item of the answer to a message of one request.
fn only_item(response: &ResponseMessage) -> Result<&ResponseBatchItem, Error> {
    match response.batch_items.as_slice() {
        [item] => Ok(item),
        items => Err(Error::UnexpectedResponse(format!(
            "{} batch items for one request",
            items.len()
        ))),
    }
}

/// The versions a client offers when it negotiates, in the order it tries
/// them: those of `allowed` the library has, the newest first.
pub(crate) fn newest_first(allowed: &[Version]) -> impl Iterator<Item = Version> + '_ {
    Version::ALL
        .iter()
        .copied()
        .rev()
        .filter(|version| allowed.contains(version))
}

/// Whether `error` refuses the version of a question: *Unsupported Protocol Version* is the
/// reason KMIP has for it, and *Invalid Message* in a version this library does not speak
/// is how a server of KMIP 1.x refuses the major version. Any other reason (who the client
/// is) is the server's to say.
fn refuses_the_version(error: &Error) -> bool {
    matches!(error, Error::Server { reason: Some(reason), .. }
        if *reason == spec::ResultReason::UnsupportedProtocolVersion
            || (*reason == spec::ResultReason::InvalidMessage && answered_in(error).is_some()))
}

/// The version of KMIP of a refusal, if this library does not speak it.
fn answered_in(error: &Error) -> Option<ProtocolVersion> {
    match error {
        Error::Server { sent, .. } => sent.as_ref()?.answered_in,
        _ => None,
    }
}

/// The error of a negotiation in which no version was agreed, from what was answered to
/// each question, in order: the last, unless it only refuses the version. Then it is what
/// the server refused before for another reason, if it did, and that there is no version
/// in common if it did not and said a version of its own.
pub(crate) fn none_agreed(mut refusals: Vec<Error>) -> Error {
    let Some(last) = refusals.pop() else {
        return Error::NoCommonVersion { server: Vec::new() };
    };
    if !refuses_the_version(&last) {
        return last;
    }
    let other =
        |error: &Error| matches!(error, Error::Server { .. }) && !refuses_the_version(error);
    if let Some(at) = refusals.iter().rposition(other) {
        return refusals.swap_remove(at);
    }
    let said = answered_in(&last).or_else(|| refusals.iter().rev().find_map(answered_in));
    let Some(version) = said else {
        return last;
    };
    logging::log_line!(
        warn,
        logging::CLIENT,
        "the server refused every KMIP version it was asked in, and answered in KMIP \
         {version}: {last}"
    );
    Error::NoCommonVersion {
        server: vec![version],
    }
}

/// The *Discover Versions* request of a negotiation.
pub(crate) fn discover(allowed: &[Version]) -> DiscoverVersionsRequest {
    DiscoverVersionsRequest {
        protocol_versions: newest_first(allowed).map(ProtocolVersion::from).collect(),
    }
}

/// What the answer to [`discover`], asked in one KMIP version, means for
/// the negotiation: the version agreed (`Ok(Ok)`), that the server does
/// not speak the version the question was asked in, so the next is tried
/// (`Ok(Err)`), or that the negotiation failed (`Err`). What an answer that
/// cannot be read means is what `negotiation` says.
pub(crate) fn agreed(
    answer: Result<DiscoverVersionsResponse, Error>,
    allowed: &[Version],
    negotiation: Negotiation,
) -> Result<Result<Version, Error>, Error> {
    match answer {
        Ok(response) => {
            let server = response.protocol_versions;
            let shared = server
                .iter()
                .filter_map(|listed| listed.supported())
                .find(|version| allowed.contains(version));
            match shared {
                Some(shared) => Ok(Ok(shared)),
                None => Err(Error::NoCommonVersion { server }),
            }
        }
        // A server that does not speak this version refuses the
        // request (`Error::Server`).
        //
        Err(error @ Error::Server { .. }) => Ok(Err(error)),
        // INTEROP
        // Setting:  `Negotiation::UnreadableIsRefusal` (the default) also
        //           takes an answer that cannot be read as a refusal;
        //           `Negotiation::OnlyRefusals` does not.
        // Profile:  profiles/cosmian-kms/profile.yaml, row `negotiation`:
        //           its Date, Server, Change, Reason, Standard and Tested.
        Err(
            error @ (Error::InvalidResponse(_)
            | Error::Decode { .. }
            | Error::DecodeText { .. }
            | Error::Transport(transport::Error::DecodeText { .. })),
        ) if negotiation == Negotiation::UnreadableIsRefusal => {
            logging::log_line!(
                warn,
                logging::CLIENT,
                "the answer to Discover Versions cannot be read; taken as a refusal of this \
                 KMIP version, as the negotiation setting says: {error}"
            );
            Ok(Err(error))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second panic while the first unwinds would end the process, and
    /// this test with it.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_call_dropped_by_a_panic_does_not_call_the_trace() {
        let told = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&told);
        let begun = move || Begun {
            started: Instant::now(),
            trace: Some((
                Tracer::new({
                    let count = std::sync::Arc::clone(&count);
                    move |_| {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        panic!("a trace that panics");
                    }
                }),
                "Get".into(),
            )),
            sent: Arc::default(),
            sent_before: false,
        };
        let unwinding = begun();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _dropped_while_it_unwinds = unwinding;
            panic!("the call panics");
        }));
        assert!(panicked.is_err());
        assert_eq!(told.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Dropped by the program, the trace is told, once; ended, it is not.
        drop(begun());
        assert_eq!(told.load(std::sync::atomic::Ordering::SeqCst), 1);
        begun().ended();
        assert_eq!(told.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn what_a_failure_says_of_the_connection_and_the_request() {
        use transport::Error as E;
        let io = || std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        // Usable, nothing sent: raised before anything is written.
        assert_eq!(
            after_failure(&E::Configuration("a bad host".into())),
            (true, false)
        );
        assert_eq!(
            after_failure(&E::Encoding("too deep".into())),
            (true, false)
        );
        // The answer arrived whole: the request was sent.
        let unreadable = E::DecodeText {
            encoding: transport::Encoding::Json,
            error: crate::codec::Error::new("", "not JSON"),
            answer: None,
        };
        assert_eq!(after_failure(&unreadable), (true, true));
        // The connection is in an unknown state.
        assert_eq!(after_failure(&E::Io(io())), (false, true));
        assert_eq!(after_failure(&E::Http("500".into())), (false, true));
        // The transport could not open it again: nothing was sent.
        let opening = transport::opening("kms.example.com", 9998, E::Io(io()));
        assert_eq!(after_failure(&opening), (false, false));
        assert_eq!(after_failure(&E::Handshake("x".into())), (false, false));
    }

    #[test]
    fn a_refusal_carries_how_the_request_was_written() {
        let refused = || -> Result<(), Error> {
            Err(Error::Server {
                status: crate::spec::ResultStatus::OperationFailed.into(),
                reason: None,
                message: None,
                sent: None,
            })
        };
        let mut core = Core::new(Version::V2_1);
        // A transport somebody else opened that does not say its encoding.
        let Err(Error::Server { sent, .. }) =
            core.traced(refused(), &Settings::new(), &"Get", Instant::now())
        else {
            panic!("a refusal stays one");
        };
        assert!(sent.is_none());
        core.encoding = Some(Encoding::Json);
        core.profile = Some(crate::profiles::cosmian_kms("5.30.0").unwrap());
        core.settings = Settings::new().mask_names(super::super::MaskNames::Number);
        let call = Settings::new().enumeration_names(super::super::EnumerationNames::Hexadecimal);
        let Err(Error::Server {
            sent: Some(sent), ..
        }) = core.traced(refused(), &call, &"Get", Instant::now())
        else {
            panic!("the client says how it wrote the request");
        };
        assert_eq!(sent.encoding, Some(Encoding::Json));
        assert!(sent.profile.is_some());
        // The call's settings, then the connection's.
        assert_eq!(
            sent.settings.mask_names,
            Some(super::super::MaskNames::Number)
        );
        assert_eq!(
            sent.settings.enumeration_names,
            Some(super::super::EnumerationNames::Hexadecimal)
        );
    }

    #[test]
    fn an_unreadable_answer_is_a_refusal_unless_told_otherwise() {
        let unreadable = || {
            Err(Error::DecodeText {
                encoding: Encoding::Json,
                error: codec::Error {
                    path: String::new(),
                    message: "x".into(),
                },
                answer: None,
            })
        };
        let allowed = Version::ALL;
        let refusal = agreed(unreadable(), allowed, Negotiation::UnreadableIsRefusal);
        assert!(matches!(refusal, Ok(Err(_))), "the next version is tried");
        let failure = agreed(unreadable(), allowed, Negotiation::OnlyRefusals);
        assert!(failure.is_err(), "the agreement ends");
        // A refusal is one either way.
        let refused = || {
            Err(Error::Server {
                status: crate::spec::ResultStatus::OperationFailed.into(),
                reason: None,
                message: None,
                sent: None,
            })
        };
        for negotiation in [Negotiation::UnreadableIsRefusal, Negotiation::OnlyRefusals] {
            assert!(matches!(
                agreed(refused(), allowed, negotiation),
                Ok(Err(_))
            ));
        }
    }
}

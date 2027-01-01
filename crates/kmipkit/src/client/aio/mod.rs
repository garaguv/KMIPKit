//! The asynchronous client: see [`crate::aio`].

mod pool;

pub use pool::{Pool, PooledClient};

use std::fmt;
use std::io;
use std::mem::take;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use zeroize::Zeroizing;

#[cfg(doc)]
use super::Retry;
use super::Verdict;
use super::batch::Sealed;
use super::core::{self, Core};
use super::hook::Hook;
use super::trace::Tracer;
use super::{Batch, BatchResults, Call, ClientBuilder, Connection, Error, Event, Requests};
use super::{CallOptions, Negotiation, Opens, Settings};
use super::{failure_of, not_connected};
use crate::codec::Naming;
use crate::logging::{self, Calls};
use crate::profiles::Profile;
use crate::protocol::credential::Credential;
use crate::protocol::message::{RequestMessage, ResponseMessage};
use crate::protocol::operations::{Operation, RawMessages};
use crate::transport::aio::{AsyncHttpsTransport, AsyncTlsTransport, AsyncTransport};
use crate::transport::{self, Received};
use crate::ttlv::{Limits, Ttlv};
use crate::vendors::Product;
use crate::{Secret, Version};

/// A connection to a KMIP server that does not block a thread while it
/// waits: the asynchronous [`Client`](crate::Client).
///
/// See the [module documentation](crate::aio).
pub struct Client {
    /// `None` after the connection failed, until the next request opens
    /// another: only for a client that knows how (`connector`).
    transport: Option<Box<dyn AsyncTransport>>,
    /// What TLS agreed on for the last connection closed after its request
    /// ([`Connection::PerRequest`]).
    closed_tls: Option<crate::transport::tls::TlsDetails>,
    /// How the connection was opened, if the client did it.
    connector: Option<Box<ClientBuilder>>,
    /// Set when a message is given to the transport.
    sent: Arc<AtomicBool>,
    /// The pool that lent it, if one did.
    lent: Option<Arc<Lender>>,
    /// Whether the pool has counted its request already (`Pool::send`).
    taken: bool,
    /// Everything that is not the connection: the same as the synchronous
    /// client's.
    pub(crate) core: Core,
}

impl Client {
    /// Closes the connection, if one is open, telling the server first.
    async fn close(&mut self) {
        if let Some(mut transport) = self.transport.take() {
            transport.close().await;
        }
    }

    /// Closes the connection a request is done with
    /// ([`Connection::PerRequest`]), keeping what TLS agreed on for it.
    async fn close_after_request(&mut self) {
        self.closed_tls = self.tls_details();
        self.close().await;
    }

    /// Says, from now on, whether something was sent: for the C library, which
    /// drops a cancelled call and has to say it.
    #[doc(hidden)]
    pub fn watch_sent(&mut self) -> Arc<AtomicBool> {
        self.sent = Arc::default();
        Arc::clone(&self.sent)
    }

    /// Speaks `version` from now on, also over a connection opened later.
    fn speak(&mut self, version: Version) {
        self.core.version = version;
        if let Some(connector) = &mut self.connector {
            connector.version = Some(version);
        }
    }

    /// Starts configuring a connection to `host`: the builder of the
    /// synchronous client ([`Client::builder`](crate::Client::builder)),
    /// to finish with [`ClientBuilder::connect_async`].
    pub fn builder(host: impl Into<String>) -> ClientBuilder {
        super::Client::builder(host)
    }

    /// A client that speaks KMIP `version` over an open transport, without
    /// asking the server whether it supports it.
    ///
    /// The client cannot open the transport again: if the connection fails
    /// it reconnects nothing and repeats nothing. A client made by the
    /// builder does both. After a failure that leaves the connection in an
    /// unknown state, or a call whose future was dropped during its exchange,
    /// the client drops the transport and every later call fails: see
    /// [`Client::over`](crate::Client::over).
    ///
    /// An exchange that is not answered in the time its call says
    /// ([`Call::timeout`](crate::client::Call::timeout)), or in 120 seconds
    /// ([`AsyncTransport::exchange_timeout`]), is ended.
    pub fn over(transport: impl AsyncTransport + 'static, version: Version) -> Client {
        Client::over_with(transport, version, Calls::new())
    }

    /// [`Client::over`], with the numbers its logs give the connection and
    /// its calls.
    fn over_with(
        transport: impl AsyncTransport + 'static,
        version: Version,
        calls: Calls,
    ) -> Client {
        let mut core = Core::new(version);
        core.calls = calls;
        core.encoding = transport.encoding();
        Client {
            transport: Some(Box::new(transport)),
            closed_tls: None,
            connector: None,
            sent: Arc::default(),
            lent: None,
            taken: false,
            core,
        }
    }

    /// A client over an open transport that speaks the KMIP version the
    /// server lists first of those this library has: what
    /// [`Client::negotiate`](crate::Client::negotiate) does.
    pub async fn negotiate(transport: impl AsyncTransport + 'static) -> Result<Client, Error> {
        Client::negotiate_among(
            transport,
            Version::ALL,
            Negotiation::default(),
            (Settings::new(), None),
            Limits::default(),
            Calls::new(),
        )
        .await
    }

    /// Like [`negotiate`](Client::negotiate), agreeing only on one of
    /// `allowed` ([`ClientBuilder::versions`]) as `negotiation` says.
    async fn negotiate_among(
        transport: impl AsyncTransport + 'static,
        allowed: &[Version],
        negotiation: Negotiation,
        (settings, profile): (Settings, Option<Profile>),
        limits: Limits,
        calls: Calls,
    ) -> Result<Client, Error> {
        let mut client = Client::over_with(transport, Version::LATEST, calls);
        client.core.limits = limits;
        // What the builder says of an answer that cannot be read holds for
        // the first one too, and a refusal says how the request was written.
        client.core.settings = settings;
        client.core.profile = profile;
        let options = CallOptions::new();
        let mut refusals = Vec::new();
        for version in core::newest_first(allowed) {
            client.core.version = version;
            // Discover Versions needs no authentication, so no credentials.
            let request = core::discover(allowed);
            let answer = client.exchange(&request, false, &options).await;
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

    /// Says which product the server is: see
    /// [`Client::add_vendor`](crate::Client::add_vendor).
    pub fn add_vendor(&mut self, product: impl Into<Product>) {
        self.core.add_product(product.into());
    }

    /// The settings of the connection from now on, over those it had: see
    /// [`Client::set_settings`](crate::Client::set_settings).
    pub fn set_settings(&mut self, settings: Settings) {
        self.core.set_settings(settings);
    }

    /// The settings of the connection: see
    /// [`Client::settings`](crate::Client::settings).
    pub fn settings(&self) -> Settings {
        self.core.settings
    }

    /// Gives every exchange from now on to `function`, as it happens: see
    /// [`ClientBuilder::trace`]. The function is called from the task that
    /// makes the call and must not block.
    pub fn set_trace(&mut self, function: impl Fn(&Event) + Send + Sync + 'static) {
        self.core.tracer = Some(Tracer::new(function));
    }

    /// Stops the trace: see
    /// [`Client::clear_trace`](crate::Client::clear_trace). From 1.3.0 on.
    pub fn clear_trace(&mut self) {
        self.core.tracer = None;
    }

    /// Asks `function` about every request message from now on, before it
    /// leaves: see [`ClientBuilder::request_hook`]. The function is called
    /// from the task that makes the call and must not block.
    pub fn set_request_hook(
        &mut self,
        function: impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static,
    ) {
        self.core.hook = Some(Hook::new(function));
    }

    /// Stops asking the request hook: see
    /// [`Client::clear_request_hook`](crate::Client::clear_request_hook).
    pub fn clear_request_hook(&mut self) {
        self.core.hook = None;
    }

    /// Has a request with these options go only on the connection there is, where its object
    /// was looked at; or on one of its own, if each request has one. If that connection is
    /// lost, the request is not sent. For `kmipkit-agility` and the C library.
    #[doc(hidden)]
    pub fn stays(&self, options: &mut CallOptions) {
        options.opens = crate::client::flow::after_a_look(self, 0);
    }

    /// The KMIP version this client speaks.
    pub fn version(&self) -> Version {
        self.core.version
    }

    /// What TLS agreed on for the connection this client has open: what
    /// [`Client::tls_details`](crate::Client::tls_details) is for the
    /// synchronous client.
    pub fn tls_details(&self) -> Option<crate::transport::tls::TlsDetails> {
        match &self.transport {
            Some(transport) => transport.tls_details(),
            None => self.closed_tls.clone(),
        }
    }

    /// Starts a batch: several requests sent in one message and performed
    /// in order. See [`Batch`].
    pub fn batch(&mut self) -> Batch<'_, Client> {
        let version = self.core.version;
        Batch::new(self, version)
    }

    /// Sends one request and returns its response, or the server's refusal
    /// as [`Error::Server`].
    ///
    /// The methods for each operation (`create_aes_key`, `get`, ...) end
    /// here; use it directly for a request built by hand.
    pub async fn send<O: Operation>(&mut self, request: &O) -> Result<O::Response, Error> {
        self.send_one(request, &CallOptions::new()).await
    }

    /// Sends a request built by hand as a call would: what
    /// [`Client::send_with`](crate::Client::send_with) of the synchronous
    /// client does.
    pub async fn send_with<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        self.send_one(request, options).await
    }

    /// Sends a request built by hand and returns the payload of the
    /// response as the server sent it, without reading it: what
    /// [`Client::send_raw`](crate::Client::send_raw) of the synchronous
    /// client does, with the same guarantee. The payload is a *Response
    /// Payload* structure with every field the server put in it: nothing is
    /// taken out or rewritten, and [`UnreadableAttributes::Keep`](super::UnreadableAttributes::Keep) does not
    /// set attributes apart here, whoever says it (the call, the connection
    /// or its profile). Only the encoding is read: the settings of JSON and
    /// XML still say how the message is written and read. The request is
    /// checked and sent as always, and a refusal of the server is
    /// [`Error::Server`] as always.
    ///
    /// ```no_run
    /// # async fn example(client: &mut kmipkit::aio::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::CallOptions;
    /// use kmipkit::protocol::operations::GetAttributesRequest;
    /// use kmipkit::protocol::Identifier;
    ///
    /// let request = GetAttributesRequest::default()
    ///     .with(|request| request.unique_identifier = Some(Identifier::from("1")));
    /// let payload = client.send_raw(&request, &CallOptions::new()).await?;
    /// for field in payload.children() {
    ///     println!("{}", field.tag);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_raw<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let operation = crate::protocol::Enumerated::from(O::OPERATION);
        let begun = self.core.begun(&operation, &self.sent);
        let result = self.exchange_raw(request, options).await;
        self.core
            .traced(result, &options.settings, &operation, begun.ended())
    }

    async fn exchange_raw<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let message = self.core.message(request, true, options)?;
        self.payload_of(message, options).await
    }

    /// The payload of the answer to the one request of `message`.
    async fn payload_of(
        &mut self,
        mut message: RequestMessage,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let (response, _raw) = self.round_trip(&mut message, options).await?;
        self.core.payload(&message, &response, &options.settings)
    }

    /// Asks for an operation by its number, of a vendor or of KMIP, with the
    /// fields of its payload as the program writes them, and returns the
    /// payload of the response as the server sent it: what
    /// [`Client::send_operation`](crate::Client::send_operation) of the
    /// synchronous client does.
    pub async fn send_operation(
        &mut self,
        number: u32,
        payload: Vec<Ttlv>,
        options: &CallOptions,
    ) -> Result<Ttlv, Error> {
        let operation = crate::protocol::Enumerated::<crate::spec::Operation>::from_value(number);
        let begun = self.core.begun(&operation, &self.sent);
        let message = core::operation_numbered(number)
            .and_then(|operation| self.core.message_of(operation, payload, true, options));
        let result = match message {
            Ok(message) => self.payload_of(message, options).await,
            Err(error) => Err(error),
        };
        self.core
            .traced(result, &options.settings, &operation, begun.ended())
    }

    /// Sends a message the program encoded itself, in TTLV, and returns the
    /// answer in TTLV, whatever it says: what
    /// [`Client::exchange_message`](crate::Client::exchange_message) of the
    /// synchronous client does. The credentials of the client are not added.
    /// From 1.5.0 on.
    pub async fn exchange_message(
        &mut self,
        message: &[u8],
        options: &CallOptions,
    ) -> Result<Secret<Vec<u8>>, Error> {
        // As in `send_one`: whoever cancels can do it before it is sent.
        tokio::task::yield_now().await;
        let begun = self.core.begun(&"Message", &self.sent);
        let result = self.exchange_encoded(message, options).await;
        self.core
            .traced(result, &options.settings, &"Message", begun.ended())
    }

    async fn exchange_encoded(
        &mut self,
        message: &[u8],
        options: &CallOptions,
    ) -> Result<Secret<Vec<u8>>, Error> {
        // A call whose future was dropped did not end its number.
        self.core.calls.forget();
        let _running = Running::of(self.lent.as_ref(), self.taken)?;
        let asked = self.core.outgoing_encoded(message, options);
        // As in `round_trip`: a hook may cancel its request.
        if self.core.hook.is_some() {
            tokio::task::yield_now().await;
        }
        let sent = asked?;
        let naming = self.core.naming_for(&options.settings);
        let ids = self.core.scope().0;
        let carrying = self.carry(message, false, naming.as_ref(), options);
        let received = logging::scoped(ids, carrying)
            .await
            .map_err(|error| self.core.lifted(error, &options.settings))?;
        Ok(self.core.incoming_encoded(received, sent))
    }

    /// Checks a request built by hand without sending it: what
    /// [`Client::validate_request`](crate::Client::validate_request) of the
    /// synchronous client does.
    pub fn validate_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<(), Error> {
        self.core.prepared(request, options).map(drop)
    }

    /// The message that would be sent for a request built by hand: what
    /// [`Client::preview_request`](crate::Client::preview_request) of the
    /// synchronous client does.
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
    async fn send_one<O: Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        // Whoever cancels a call of several requests can do it here, before
        // each begins: an answer that is ready at once gives no other chance.
        tokio::task::yield_now().await;
        let operation = crate::protocol::Enumerated::from(O::OPERATION);
        let begun = self.core.begun(&operation, &self.sent);
        let result = self.exchange(request, true, options).await;
        self.core
            .traced(result, &options.settings, &operation, begun.ended())
    }

    async fn exchange<O: Operation>(
        &mut self,
        request: &O,
        authenticated: bool,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        let mut message = self.core.message(request, authenticated, options)?;
        let (response, raw) = self.round_trip(&mut message, options).await?;
        self.core
            .answer::<O>(&message, &response, &raw, &options.settings)
    }

    /// Sends a message and returns the server's, whatever it says, read and
    /// as it arrived. Everything but carrying the bytes is the [`Core`]'s.
    /// `settings` are those of the call.
    async fn round_trip(
        &mut self,
        message: &mut RequestMessage,
        options: &CallOptions,
    ) -> Result<(ResponseMessage, RawMessages), Error> {
        let settings = &options.settings;
        // A call whose future was dropped did not end its number.
        self.core.calls.forget();
        let _running = Running::of(self.lent.as_ref(), self.taken)?;
        core::check_limit(options.timeout)?;
        let asked = self.core.ask_hook(message);
        // A hook may cancel its request, which then has not left, whatever
        // the hook said of it.
        if self.core.hook.is_some() {
            tokio::task::yield_now().await;
        }
        asked?;
        let outgoing = self.core.outgoing(message, options.once)?;
        let naming = self.core.naming_for(settings);
        // What the transport logs is about this call.
        let ids = self.core.scope().0;
        let carrying = self.carry(
            &outgoing.bytes,
            outgoing.repeatable,
            naming.as_ref(),
            options,
        );
        let received = logging::scoped(ids, carrying)
            .await
            .map_err(|error| self.core.lifted(error, settings))?;
        self.core.incoming(received, &outgoing, settings)
    }

    /// Takes an encoded request to the server and brings the response,
    /// opening the connection again if it was lost and repeating the
    /// exchange as [`Retry`] says: the rules are those of the synchronous
    /// client ([`ClientBuilder::retry`]), and the waiting does not block.
    async fn carry(
        &mut self,
        request: &[u8],
        repeatable: bool,
        naming: Option<&Naming>,
        options: &CallOptions,
    ) -> Result<Received, transport::Error> {
        let (mut failures, mut reached) = (0, None);
        loop {
            let exchanged = self.carry_once(request, naming, options).await;
            self.core.sent += u64::from(!matches!(&exchanged, Err((_, false))));
            // After a failure that leaves it usable too.
            let closes = self.core.connection == Connection::PerRequest
                && self.connector.is_some()
                && self.transport.is_some();
            let (error, sent) = match exchanged {
                Ok(Received { ttlv, text }) => {
                    // Erased if the future is dropped while the connection
                    // closes.
                    let mut ttlv = Zeroizing::new(ttlv);
                    let mut text = text.map(|(encoding, text)| (encoding, Zeroizing::new(text)));
                    if closes {
                        self.close_after_request().await;
                    }
                    return Ok(Received {
                        ttlv: take(&mut ttlv),
                        text: text
                            .as_mut()
                            .map(|(encoding, text)| (*encoding, take(&mut **text))),
                    });
                }
                Err(failure) => {
                    if closes {
                        self.close_after_request().await;
                    }
                    failure
                }
            };
            let may_repeat =
                self.connector.is_some() && options.opens == Opens::Any && (repeatable || !sent);
            let again =
                (self.core).repeat_after(&error, may_repeat, &mut failures, options.until, now());
            match again {
                Some(pause) => {
                    if sent {
                        reached = Some(error);
                    }
                    tokio::time::sleep(pause).await;
                }
                None => return Err(failure_of(&self.core, error, sent, reached)),
            }
        }
    }

    /// An error of a request that did not leave, if it is late.
    fn in_time(&self, until: Option<Instant>) -> Result<(), (transport::Error, bool)> {
        let left = core::in_time(until, now(), self.connector.as_deref());
        left.map(drop).map_err(|error| (error, false))
    }

    /// One exchange. With the error, whether the request may have reached
    /// the server.
    async fn carry_once(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
        options: &CallOptions,
    ) -> Result<Received, (transport::Error, bool)> {
        let limit = options.timeout;
        self.in_time(options.until)?;
        // The connection is out of the client while the exchange is under
        // way, and goes back only once the exchange ends in a known state.
        // If the future is dropped half way (a timeout, `select!`), the
        // connection is dropped with it, half-written or half-read, and
        // closed: the client opens another for its next call. Left in the
        // client, its next call would read this call's answer.
        //
        // A connection that was closed, or is out of step, is seen before
        // anything is written: opening another repeats nothing.
        let kept = match self.transport.take() {
            Some(mut kept) => {
                (self.connector.is_none() || kept.can_be_reused().await).then_some(kept)
            }
            None => None,
        };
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
                // In a box: it is seldom needed, and is most of what the future of every
                // request would hold.
                let opened = Box::pin(connector.open_async_by(options.until));
                opened.await.map_err(|error| (error, false))?
            }
        };
        // It may have taken all the time to open it.
        if let Err(late) = self.in_time(options.until) {
            self.transport = Some(transport);
            return Err(late);
        }
        if let Some(limit) = limit {
            transport.limit_next_exchange(limit);
        }
        if options.opens == Opens::Never {
            transport.keep_connection();
        }
        // The connections the client opens limit themselves; a transport of
        // the program may not.
        let limit = match self.connector {
            Some(_) => None,
            None => limit.unwrap_or_else(|| transport.exchange_timeout()),
        };
        self.sent.store(true, Ordering::Relaxed);
        let exchange = match naming {
            Some(naming) => transport.exchange_naming(request, naming),
            None => transport.exchange_keeping_text(request),
        };
        let ends = limit.and_then(|limit| now().checked_add(limit));
        let ends = ends.into_iter().chain(options.until).min();
        let exchanged = match ends {
            Some(ends) => tokio::time::timeout_at(ends.into(), exchange)
                .await
                .unwrap_or_else(|_| Err(transport::Error::Io(io::ErrorKind::TimedOut.into()))),
            None => exchange.await,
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

/// The clock of what does not block: that of its timers.
pub(super) fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// What a client knows of the pool that lent it.
#[derive(Default)]
struct Lender {
    closed: AtomicBool,
    /// Whether it takes no more requests, and is closed when those it has end.
    closing: AtomicBool,
    /// The requests not finished: those running, and the tasks waiting for a
    /// connection.
    running: AtomicUsize,
    /// Told when there is none.
    none: tokio::sync::Notify,
    /// The clients the program has: those it took, and not those of a request.
    kept: AtomicUsize,
}

/// A client that the program has, counted until it is dropped.
struct Kept(Arc<Lender>);

impl Kept {
    fn one_more(lender: &Arc<Lender>) -> Kept {
        lender.kept.fetch_add(1, Ordering::SeqCst);
        // Whoever closes the pool looks at this too.
        lender.none.notify_waiters();
        Kept(Arc::clone(lender))
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.0.kept.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A request of a pool, counted while it is not finished.
struct Running(Arc<Lender>);

impl Running {
    /// One more, unless the pool was closed. `None` for a client of no pool, and
    /// for a request that is counted already (`taken`): that one goes on while the
    /// pool closes.
    fn of(lender: Option<&Arc<Lender>>, taken: bool) -> Result<Option<Running>, Error> {
        let Some(lender) = lender else {
            return Ok(None);
        };
        // Counted first: whoever closes the pool and then finds none knows that
        // no other is sent.
        let running = (!taken).then(|| {
            lender.running.fetch_add(1, Ordering::SeqCst);
            Running(Arc::clone(lender))
        });
        if lender.closed.load(Ordering::SeqCst) || (!taken && lender.closing.load(Ordering::SeqCst))
        {
            return Err(Error::PoolClosed);
        }
        Ok(running)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.running.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.none.notify_waiters();
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("aio::Client")
            .field("version", &self.core.version)
            .field("credentials", &self.core.credentials.len())
            .finish_non_exhaustive()
    }
}

impl<O: Operation> Call<'_, O, Client> {
    /// Sends the request and returns the server's response.
    pub async fn send(self) -> Result<O::Response, Error> {
        self.client.send_one(&self.request, &self.options).await
    }

    /// Checks, without sending anything, everything about the request that
    /// needs no server: what [`Call::validate`](Call#method.validate) of
    /// the synchronous client does.
    pub fn validate(&self) -> Result<(), Error> {
        self.client
            .core
            .prepared(&self.request, &self.options)
            .map(drop)
    }

    /// The whole message [`send`](Call#method.send-1) would send, as
    /// readable text without the values that may be secret, after the
    /// checks of `validate`. Nothing is sent.
    pub fn preview(&self) -> Result<String, Error> {
        let tree = self.client.core.prepared(&self.request, &self.options)?;
        Ok(self.client.core.describe(&tree))
    }
}

impl Batch<'_, Client> {
    /// Sends the batch, with the client's credentials, and returns the
    /// answer to each request: what [`Batch::send`](Batch#method.send) of
    /// the synchronous client does.
    /// Its future dropped before anything was sent leaves the batch as it was
    /// too.
    pub async fn send(&mut self) -> Result<BatchResults, Error> {
        self.client.send_requests(&mut self.requests).await
    }
}

impl Client {
    /// [`Batch::send`](Batch#method.send-1).
    #[doc(hidden)]
    pub async fn send_requests(&mut self, requests: &mut Requests) -> Result<BatchResults, Error> {
        let begun = self.core.begun(&"Batch", &self.sent);
        let settings = requests.settings;
        let results = match requests.seal(self.core.hook.is_some()) {
            Ok(sealed) => self.send_sealed(sealed, &settings).await,
            Err(error) => Err(error),
        };
        self.core
            .traced(results, &settings, &"Batch", begun.ended())
    }

    async fn send_sealed(
        &mut self,
        mut sealed: Sealed<'_>,
        settings: &Settings,
    ) -> Result<BatchResults, Error> {
        self.core
            .write_header(&mut sealed.message, &sealed.header_fields)?;
        self.sent.store(false, Ordering::Relaxed);
        // Looked at if this future is dropped too.
        let mut sending = Sending(sealed, Arc::clone(&self.sent));
        let sealed = &mut sending.0;
        let options = CallOptions {
            settings: *settings,
            timeout: sealed.timeout,
            once: sealed.once,
            ..CallOptions::new()
        };
        let answer = self.round_trip(&mut sealed.message, &options).await;
        if matches!(&answer, Err(error) if error.nothing_was_sent()) {
            self.sent.store(false, Ordering::Relaxed);
        }
        let (response, raw) = answer?;
        sealed.results(response, raw, self.core.reading(settings))
    }
}

/// A batch on its way, and whether it left.
struct Sending<'r>(Sealed<'r>, Arc<AtomicBool>);

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        if self.1.load(Ordering::Relaxed) {
            self.0.gone();
        }
    }
}

impl ClientBuilder {
    /// [`open_async`](ClientBuilder::open_async), before `until` if it is said.
    async fn open_async_by(
        &self,
        until: Option<Instant>,
    ) -> Result<Box<dyn AsyncTransport>, transport::Error> {
        let Some(until) = until else {
            return self.open_async().await;
        };
        let opened = tokio::time::timeout_at(until.into(), self.open_async()).await;
        opened.unwrap_or_else(|_| {
            let late = transport::Error::Io(io::ErrorKind::TimedOut.into());
            Err(transport::opening(&self.host, self.port, late))
        })
    }

    /// Opens the connection for an asynchronous client, without sending
    /// anything.
    async fn open_async(&self) -> Result<Box<dyn AsyncTransport>, transport::Error> {
        let (host, port) = (self.host.as_str(), self.port);
        let names = self.naming();
        let tls = self.tls_settings();
        Ok(match &self.http_path {
            Some(path) => Box::new(
                AsyncHttpsTransport::connect(host, port, &tls)
                    .await?
                    .with_path(path.0.clone())
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
            None => Box::new(
                AsyncTlsTransport::connect(host, port, &tls)
                    .await?
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
        })
    }

    /// [`connect_async`](ClientBuilder::connect_async), before `until` if it is said.
    async fn connect_async_by(self, until: Option<Instant>) -> Result<Client, Error> {
        let Some(until) = until else {
            return self.connect_async().await;
        };
        let (host, port) = (self.host.clone(), self.port);
        let connected = tokio::time::timeout_at(until.into(), self.connect_async()).await;
        connected.unwrap_or_else(|_| {
            let late = transport::Error::Io(io::ErrorKind::TimedOut.into());
            Err(transport::opening(&host, port, late).into())
        })
    }

    /// Connects an asynchronous client ([`aio::Client`](Client)), and
    /// agrees on the KMIP version unless one was fixed: what
    /// [`connect`](ClientBuilder::connect) does for the synchronous one,
    /// with every option of the builder meaning the same. Needs the tokio
    /// runtime.
    ///
    /// It tries again as [`connect_retry`](ClientBuilder::connect_retry)
    /// says, waiting without blocking the runtime.
    pub async fn connect_async(self) -> Result<Client, Error> {
        self.usable()?;
        let (mut failures, mut reached) = (0, None);
        loop {
            match self.clone().connect_async_once().await {
                Ok(client) => return Ok(client),
                Err(error) => match self.connect_again_after(&error, &mut failures) {
                    Some(pause) => {
                        reached = Some(error)
                            .filter(|error| !error.nothing_was_sent())
                            .or(reached);
                        tokio::time::sleep(pause).await;
                    }
                    None => return Err(not_connected(error, reached)),
                },
            }
        }
    }

    /// One attempt of [`connect_async`](ClientBuilder::connect_async).
    async fn connect_async_once(mut self) -> Result<Client, Error> {
        let calls = Calls::new();
        let ids = logging::Ids::conn(calls.conn());
        {
            let _scope = logging::Scope::enter(ids);
            self.log_connecting();
        }
        let transport = logging::scoped(ids, self.open_async())
            .await
            .map_err(Error::from)
            .inspect_err(|error| self.log_not_connected(ids, error))?;
        let mut client = match self.version {
            Some(version) => Client::over_with(transport, version, calls),
            None => {
                let negotiation = self.connection_negotiation();
                let written = (self.connection_settings(), self.profile);
                let allowed = self.allowed_versions();
                let limits = self.tls_settings().response_limits();
                Client::negotiate_among(transport, &allowed, negotiation, written, limits, calls)
                    .await
                    .inspect_err(|error| self.log_not_connected(ids, error))?
            }
        };
        // A connection opened later speaks the version agreed now.
        self.version = Some(client.core.version);
        client.core.configure(&mut self);
        self.log_connected(&client.core);
        if self.connection == Connection::PerRequest {
            client.close_after_request().await;
        }
        client.connector = Some(Box::new(self));
        Ok(client)
    }

    /// A pool of at most `size` asynchronous connections made as this
    /// builder says, for a program that talks to the server from several
    /// tasks ([`aio::Pool`](Pool)). The first connection is opened now.
    pub async fn pool_async(self, size: usize) -> Result<Pool, Error> {
        Pool::new(self, size).await
    }
}

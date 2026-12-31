//! Several asynchronous connections to one server, shared between tasks.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
// The clock of the timers, and not another.
use tokio::time::Instant as Now;

use super::{Client, Kept, Lender, Running};
use crate::Version;
use crate::client::core::{self as client_core, Core};
use crate::client::hook::Hook;
use crate::client::pool::patience;
use crate::client::trace::Tracer;
use crate::client::{CallOptions, ClientBuilder, Error, Event, Settings, Verdict};
use crate::logging::{self, Ids, log_line_of};
use crate::protocol::credential::Credential;
use crate::protocol::message::RequestMessage;
use crate::protocol::operations::Operation;
use crate::transport::aio::AsyncTransport;
use crate::transport::tls::TlsDetails;
use crate::vendors::Product;

/// Up to a number of asynchronous connections to one server, shared between
/// tasks: what [`Pool`](crate::client::Pool) is for threads. The first is
/// opened when the pool is made, and the others when they are first needed.
///
/// An [`aio::Client`](Client) is one connection and serves one request at a
/// time. A program that talks to the server from several tasks gives each
/// of them a clone of the pool (clones share the connections) and takes a
/// client for as long as it needs one:
///
/// ```no_run
/// # async fn example() -> Result<(), kmipkit::Error> {
/// use kmipkit::protocol::operations::KeyPurpose;
/// use kmipkit::Client;
///
/// let pool = Client::builder("kms.example.com").pool_async(4).await?;
/// let mut tasks = Vec::new();
/// for _ in 0..8 {
///     let pool = pool.clone();
///     tasks.push(tokio::spawn(async move {
///         let mut client = pool.acquire().await?; // waits if the four are in use
///         client.create_aes_key(256, KeyPurpose::Encrypt)?.send().await?;
///         Ok::<(), kmipkit::Error>(()) // the connection goes back here
///     }));
/// }
/// for task in tasks {
///     task.await.expect("the task ran")?;
/// }
/// # Ok(())
/// # }
/// ```
///
/// Waiting for a connection does not block a thread. The KMIP version is
/// agreed with the server when the pool is made, and the other connections
/// speak it without asking. A connection that fails, or whose call was cancelled, is
/// not thrown away: its client opens another when it is next used.
///
/// What the pool says of its connections can be changed while it is used,
/// from any task: credentials, vendors, settings, the trace and the request
/// hook
/// ([`add_credential`](Pool::add_credential),
/// [`set_settings`](Pool::set_settings), ...). A change holds for every
/// client taken after it ([`acquire`](Pool::acquire)), over a connection already
/// open or a new one, in every clone of the pool. A client already lent
/// keeps what it had until it goes back.
#[derive(Clone)]
pub struct Pool {
    shared: Arc<Shared>,
}

struct Shared {
    /// The number of the pool, for the logs.
    id: u64,
    size: usize,
    /// One permit for each client that may be in use at once.
    permits: Arc<Semaphore>,
    /// What each client lent knows of the pool.
    lender: Arc<Lender>,
    state: Mutex<State>,
}

struct State {
    /// What the pool says of its connections now: every client is given it
    /// when it is lent.
    builder: ClientBuilder,
    /// Whether how JSON and XML are written was changed after the pool was
    /// made: the transports opened before were told otherwise.
    text_changed: bool,
    /// The clients nobody is using.
    idle: Vec<Client>,
    /// The version the first connection agreed on.
    version: Option<Version>,
    /// What TLS agreed on for the connection seen last, for when all are in
    /// use.
    tls: Option<TlsDetails>,
    /// Who the only client goes back to, in a pool of [`Pool::kept`].
    lent: Option<PooledClient>,
    /// When the last connection came back.
    came_back: Option<Now>,
}

/// Closing a pool closes its idle connections; the logs say so.
impl Drop for Shared {
    fn drop(&mut self) {
        if self.lender.closed.load(Ordering::SeqCst) {
            return;
        }
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut lent) = state.lent.take() {
            // The client goes back to the pool it was taken from.
            lent.client = state.idle.pop();
            return;
        }
        let idle = state.idle.len();
        self.log_closed(idle);
    }
}

impl Shared {
    fn log_closed(&self, idle: usize) {
        log_line_of!(
            info,
            logging::POOL,
            Ids::NONE,
            "pool={} closed, with {idle} idle connections",
            self.id
        );
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // The state is consistent even if a task panicked while holding it.
        // It is never held across an await, nor while a function of the
        // program runs (its trace or request hook, or what dropping one
        // runs): that function may use the pool.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Pool {
    /// A pool of at most `size` connections made as `builder` says.
    ///
    /// The first is opened now, to agree with the server on the version of
    /// KMIP: a server that cannot be reached, or a setting that is wrong, is
    /// known when the program starts and not at its first request. A `size`
    /// of zero is refused, and so is one no semaphore of tokio can have.
    pub async fn new(builder: ClientBuilder, size: usize) -> Result<Pool, Error> {
        let size = ClientBuilder::pool_size(size)?;
        if size > Semaphore::MAX_PERMITS {
            let why = format!("a pool has at most {} connections", Semaphore::MAX_PERMITS);
            return Err(crate::transport::Error::Configuration(why).into());
        }
        let id = logging::next_id();
        log_line_of!(
            info,
            logging::POOL,
            Ids::NONE,
            "pool={id} made: up to {size} asynchronous connections to {}:{}",
            builder.host,
            builder.port
        );
        let pool = Pool::made(id, builder, size, None);
        drop(pool.acquire().await?);
        Ok(pool)
    }

    /// A pool of one connection, `transport`, that speaks KMIP `version`
    /// without asking the server whether it supports it: for a program that
    /// carries the messages itself and wants to share the connection
    /// between tasks.
    ///
    /// The pool cannot open the transport again: after a failure that
    /// leaves the connection in an unknown state, or a call whose future was
    /// dropped during its exchange, every later call fails, as with
    /// [`aio::Client::over`](Client::over).
    pub fn over(transport: impl AsyncTransport + 'static, version: Version) -> Pool {
        Pool::of(Client::over(transport, version))
    }

    /// [`Pool::over`], speaking the KMIP version the server lists first of
    /// those this library has: what [`aio::Client::negotiate`](Client::negotiate)
    /// does.
    pub async fn negotiate(transport: impl AsyncTransport + 'static) -> Result<Pool, Error> {
        Ok(Pool::of(Client::negotiate(transport).await?))
    }

    /// The pool of one client over a transport.
    fn of(client: Client) -> Pool {
        let id = logging::next_id();
        log_line_of!(
            info,
            logging::POOL,
            Ids::conn(client.core.calls.conn()),
            "pool={id} made: one asynchronous connection, over a transport of the program"
        );
        // Its builder never opens anything: the only client there may be
        // exists already. It holds what is sent with the requests.
        Pool::made(id, Client::builder(""), 1, Some(client))
    }

    /// A client taken from a pool, as a pool of one: for the C library, whose
    /// calls take a pool. It is the connection of `client`, with what its
    /// pool says now; what is changed lasts until every clone of this is
    /// dropped, and then the client goes back to its pool.
    #[doc(hidden)]
    pub fn kept(mut client: PooledClient) -> Pool {
        let (mut builder, text_changed) = {
            let state = client.shared.state();
            (state.builder.clone(), state.text_changed)
        };
        // Waiting for a call of its own is not waiting for a connection.
        builder.pool_wait = Some(None);
        let tls = client.shared.state().tls.clone();
        let pool = Pool::made(client.shared.id, builder, 1, client.client.take());
        {
            let mut state = pool.shared.state();
            state.text_changed = text_changed;
            state.tls = tls;
            state.lent = Some(client);
        }
        pool
    }

    fn made(id: u64, builder: ClientBuilder, size: usize, open: Option<Client>) -> Pool {
        Pool {
            shared: Arc::new(Shared {
                id,
                size,
                permits: Arc::new(Semaphore::new(size)),
                lender: Arc::default(),
                state: Mutex::new(State {
                    builder,
                    text_changed: false,
                    version: open.as_ref().map(Client::version),
                    idle: open.into_iter().collect(),
                    tls: None,
                    lent: None,
                    came_back: None,
                }),
            }),
        }
    }

    /// A client of the pool, for this task alone until it is dropped.
    ///
    /// If every connection is in use and the pool is at its size, waits for
    /// one to come back. Fails only if a new connection cannot be opened, or
    /// if the pool was closed ([`close_now`](Pool::close_now)).
    ///
    /// Once 30 seconds pass without any coming back, or what the builder said
    /// ([`ClientBuilder::pool_wait`]), it fails with [`Error::PoolTimeout`].
    pub async fn acquire(&self) -> Result<PooledClient, Error> {
        let _running = Running::of(Some(&self.shared.lender), false)?;
        let mut lent = self.get_until(None, None).await?;
        lent.kept = Some(Kept::one_more(&self.shared.lender));
        Ok(lent)
    }

    /// [`acquire`](Pool::acquire), for a request already counted, and before `until` if it
    /// is said: waiting for a connection and opening one. It does not wait for one that
    /// is in use after `gives_up`.
    pub(crate) async fn get_until(
        &self,
        until: Option<Instant>,
        gives_up: Option<Instant>,
    ) -> Result<PooledClient, Error> {
        // A permit free now is taken without waiting, and without telling
        // the trace.
        if let Ok(permit) = Arc::clone(&self.shared.permits).try_acquire_owned() {
            return self.lend_with(permit, until).await;
        }
        let started = Now::now();
        let left = until.into_iter().chain(gives_up).min();
        let left = left.map(|until| until.saturating_duration_since(started.into_std()));
        // Always the same one, which keeps its turn.
        let mut free = std::pin::pin!(Arc::clone(&self.shared.permits).acquire_owned());
        let (said, tracer) = {
            let state = self.shared.state();
            (state.builder.pool_wait, state.builder.tracer.clone())
        };
        let waited = || {
            if let Some(tracer) = &tracer {
                tracer.emit(&crate::client::Event::PoolWaited {
                    waited: started.elapsed(),
                });
            }
        };
        let limit = || {
            let last = self.shared.state().came_back;
            let moved = last.map_or_else(Default::default, |last| last.duration_since(started));
            patience(said, moved).into_iter().chain(left).min()
        };
        let permit = loop {
            let Some(wait) = limit() else {
                break free.as_mut().await;
            };
            // One that no clock has is for ever.
            let Some(ends) = started.checked_add(wait) else {
                break free.as_mut().await;
            };
            let given = tokio::time::timeout_at(ends, free.as_mut()).await;
            if matches!(given, Ok(Err(_))) || self.closed() {
                waited();
                return Err(Error::PoolClosed);
            }
            // One may have come back meanwhile, for another call; and one that is
            // given when the time is over is for another too.
            let late = limit().filter(|wait| *wait <= started.elapsed());
            let Some(wait) = late else {
                match given {
                    Ok(permit) => break permit,
                    Err(_) => continue,
                }
            };
            drop(given);
            log_line_of!(
                warn,
                logging::POOL,
                Ids::NONE,
                "pool={} had no free connection after {}",
                self.shared.id,
                logging::Time(wait)
            );
            waited();
            return Err(Error::PoolTimeout { waited: wait });
        };
        waited();
        // Closing the pool closes its semaphore.
        let permit = permit.map_err(|_| Error::PoolClosed)?;
        self.lend_with(permit, until).await
    }

    /// A client of the pool for the one who holds `permit`: an idle
    /// connection, or a new one.
    async fn lend_with(
        &self,
        permit: OwnedSemaphorePermit,
        until: Option<Instant>,
    ) -> Result<PooledClient, Error> {
        let idle = {
            let mut state = self.shared.state();
            // Closed since it was given the permit: it opens no connection.
            if self.closed() {
                return Err(Error::PoolClosed);
            }
            state.idle.pop()
        };
        let opened = idle.is_none();
        let mut client = match idle {
            Some(client) => client,
            None => {
                let (builder, version) = {
                    let state = self.shared.state();
                    (state.builder.clone(), state.version)
                };
                let builder = match version {
                    Some(version) => builder.version(version),
                    None => builder,
                };
                // If this fails the permit is dropped, and whoever waits
                // may open the connection this one could not.
                // In a box, as in the requests of a client.
                let mut client = Box::pin(builder.connect_async_by(until)).await?;
                // The first of several opened at once decides for them all.
                let first = client.version();
                let version = *self.shared.state().version.get_or_insert(first);
                client.speak(version);
                client
            }
        };
        if self.closed() {
            return Err(Error::PoolClosed);
        }
        // A pool of `kept` lends a client that another pool lent before.
        let lender = || Arc::clone(&self.shared.lender);
        client.lent.get_or_insert_with(lender);
        // Read now, and not before the connection was opened: the pool may
        // have been changed meanwhile.
        let (mut builder, text_changed) = {
            let state = self.shared.state();
            (state.builder.clone(), state.text_changed)
        };
        client.core.configure(&mut builder);
        client.core.text_changed = text_changed;
        // Made first: if the logger panics, dropping it gives the
        // connection back.
        let lent = PooledClient {
            conn: client.core.calls.conn(),
            client: Some(client),
            shared: Arc::clone(&self.shared),
            kept: None,
            _permit: permit,
        };
        if opened || self.shared.state().tls.is_none() {
            // Not under the lock: a transport of the program may answer it.
            let details = lent.tls_details();
            self.shared.state().tls = details;
        }
        log_line_of!(
            debug,
            logging::POOL,
            Ids::conn(lent.core.calls.conn()),
            "pool={} lends this connection",
            self.shared.id
        );
        Ok(lent)
    }

    /// Sends one request through a client of the pool, taken for it with
    /// [`acquire`](Pool::acquire) and given back at the end:
    /// [`aio::Client::send`](Client::send). From 1.5.0 on.
    pub async fn send<O: Operation>(&self, request: &O) -> Result<O::Response, Error> {
        self.send_with(request, &CallOptions::new()).await
    }

    /// [`send`](Pool::send) with what the request is sent with besides its
    /// fields: [`aio::Client::send_with`](Client::send_with). From 1.5.0 on.
    pub async fn send_with<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        // One request, also while it waits: `close_and_wait` lets it end.
        let _running = Running::of(Some(&self.shared.lender), false)?;
        let mut client = self.get_until(options.until, None).await?;
        client.taken = true;
        client.send_with(request, options).await
    }

    /// Closes the pool, for every clone of it, and the clients it lent, each
    /// after the call it is in, which ends as it would have.
    ///
    /// Then [`acquire`](Pool::acquire), one that waits for a connection too, and
    /// every call of a client lent before fail with [`Error::PoolClosed`],
    /// and nothing is sent. The connections nobody uses are closed now, and
    /// that of each client lent when it is dropped. It does not wait
    /// ([`close_and_wait`](Pool::close_and_wait) does). Closing
    /// twice does nothing.
    ///
    /// Dropping every clone of a pool closes it too, but a client it lent
    /// goes on working until it is dropped. It was `close` before 2.0.0.
    pub fn close_now(&self) {
        if let Some(idle) = self.end() {
            self.shared.log_closed(idle);
        }
    }

    /// Closes the connection of a client that was [`kept`](Pool::kept), whose pool is
    /// closed and has no request under way: it does not wait for whoever still has it.
    #[doc(hidden)]
    pub fn close_kept(&self) {
        self.end();
    }

    /// Closes the connections nobody uses, and says how many; `None` if it was closed.
    fn end(&self) -> Option<usize> {
        let mut state = self.shared.state();
        if self.shared.lender.closed.swap(true, Ordering::SeqCst) {
            return None;
        }
        // Dropped without the lock: a transport of the program is told.
        let idle = std::mem::take(&mut state.idle);
        drop(state);
        self.shared.permits.close();
        Some(idle.len())
    }

    /// Closes the pool once the requests given to it have ended: those of
    /// [`send`](Pool::send) that wait for a connection are sent too. Every other
    /// fails with [`Error::PoolClosed`] from the moment this is called, those of a
    /// client lent before included. It does not wait for those clients to be
    /// dropped: while they are all the connections there are, what waits for one
    /// fails so too.
    ///
    /// Nothing happens until it is awaited. If its future is dropped, or if
    /// [`close_now`](Pool::close_now) is not to wait any more, that one closes the pool at
    /// once. Not to be awaited by what a request waits for (a transport). From
    /// 1.6.0 on.
    pub async fn close_and_wait(&self) {
        let lender = &self.shared.lender;
        lender.closing.store(true, Ordering::SeqCst);
        loop {
            // Made before it looks, so as not to miss the last.
            let none = lender.none.notified();
            if self.in_flight() == 0 {
                break;
            }
            // The program has every connection: those that wait for one would wait
            // for whoever waits here.
            if lender.kept.load(Ordering::SeqCst) >= self.shared.size {
                self.lend_no_more();
            }
            none.await;
        }
        self.close_now();
    }

    /// Ends with [`Error::PoolClosed`] every [`acquire`](Pool::acquire), also one that
    /// waits, and leaves the rest as it is: for the C library, which closes
    /// the pool once its requests have ended.
    #[doc(hidden)]
    pub fn lend_no_more(&self) {
        self.shared.permits.close();
    }

    /// Whether it is closed, or being closed ([`close_now`](Pool::close_now),
    /// [`close_and_wait`](Pool::close_and_wait)). From 1.5.0 on.
    pub fn is_closed(&self) -> bool {
        self.shared.lender.closing.load(Ordering::SeqCst) || self.closed()
    }

    /// Whether it lends no connection any more.
    fn closed(&self) -> bool {
        self.shared.lender.closed.load(Ordering::SeqCst)
    }

    /// The version of KMIP the pool speaks: the one its first connection
    /// agreed on. From 1.4.0 on.
    pub fn version(&self) -> Version {
        self.core().version
    }

    /// The most connections the pool opens.
    pub fn size(&self) -> usize {
        self.shared.size
    }

    /// How many connections the pool has opened and nobody is using now. One that
    /// was closed, after a failure, a call whose future was dropped or each request
    /// ([`Connection::PerRequest`](crate::client::Connection::PerRequest)), counts too: its
    /// next request opens it again.
    pub fn idle(&self) -> usize {
        self.shared.state().idle.len()
    }

    /// How many connections are lent now: taken with [`acquire`](Pool::acquire)
    /// and not given back yet. 0 once it is closed. From 1.2.0 on.
    pub fn in_use(&self) -> usize {
        if self.closed() {
            return 0;
        }
        self.shared.size - self.shared.permits.available_permits()
    }

    /// How many requests are not finished: the calls of the clients lent
    /// that are running, a batch being one, and the tasks that wait for a
    /// connection. From 1.5.0 on.
    pub fn in_flight(&self) -> usize {
        self.shared.lender.running.load(Ordering::SeqCst)
    }

    /// What TLS agreed on for the pool's connection used last: what
    /// [`aio::Client::tls_details`](Client::tls_details) says of the one a
    /// client has. While all are in use it is that of the last one seen,
    /// which there is from the moment the pool is made. `None` when it is
    /// not TLS.
    ///
    /// The connection is taken for the moment this lasts: a
    /// [`acquire`](Pool::acquire) at the same time may wait for it, and
    /// [`in_use`](Pool::in_use) counts it.
    pub fn tls_details(&self) -> Option<TlsDetails> {
        let now = self.idle_tls_details();
        let mut state = self.shared.state();
        if now.is_some() {
            state.tls = now;
        }
        state.tls.clone()
    }

    /// What [`tls_details`](Pool::tls_details) knows without asking a connection: for the
    /// C library, whose pool is being freed.
    #[doc(hidden)]
    pub fn last_tls_details(&self) -> Option<TlsDetails> {
        self.shared.state().tls.clone()
    }

    fn idle_tls_details(&self) -> Option<TlsDetails> {
        // Taken out and put back: a transport of the program may answer this,
        // and none of its functions runs with the state locked.
        let permit = Arc::clone(&self.shared.permits).try_acquire_owned().ok()?;
        let client = self.shared.state().idle.pop()?;
        // Lent: if that function panics, dropping it gives the connection
        // back.
        let lent = PooledClient {
            conn: client.core.calls.conn(),
            client: Some(client),
            shared: Arc::clone(&self.shared),
            kept: None,
            _permit: permit,
        };
        lent.tls_details()
    }

    /// Where the pool is: what tells it from any other alive.
    #[cfg(feature = "opentelemetry")]
    pub(crate) fn address(&self) -> usize {
        Arc::as_ptr(&self.shared) as usize
    }

    /// What [`Pool::usage`](crate::client::Pool) of the synchronous pool
    /// gives, for this one.
    #[cfg(feature = "opentelemetry")]
    pub(crate) fn usage(&self) -> impl Fn() -> Option<[usize; 3]> + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            let pool = Pool {
                shared: shared.upgrade()?,
            };
            (!pool.is_closed()).then(|| [pool.in_use(), pool.idle(), pool.size()])
        }
    }

    /// Sends `credential` with every request of the clients taken from now
    /// on, after those the pool has: what
    /// [`aio::Client::add_credential`](Client::add_credential) does.
    pub fn add_credential(&self, credential: Credential) {
        self.shared.state().builder.credentials.push(credential);
    }

    /// Stops sending `credential` with the requests of the clients taken
    /// from now on: every credential equal to it that was added, or given to
    /// the builder, is removed. Returns whether there was one.
    pub fn remove_credential(&self, credential: &Credential) -> bool {
        self.remove_credentials(std::slice::from_ref(credential))
    }

    /// [`remove_credential`](Pool::remove_credential) of several at once: no
    /// request takes a connection with some of them removed and others not. For
    /// the C library. Not part of the API.
    #[doc(hidden)]
    pub fn remove_credentials(&self, credentials: &[Credential]) -> bool {
        client_core::remove_credential(&mut self.shared.state().builder.credentials, credentials)
    }

    /// Says which product the server is, for the clients taken from now on:
    /// see [`Client::add_vendor`](crate::Client::add_vendor).
    pub fn add_vendor(&self, product: impl Into<Product>) {
        let product = product.into();
        let mut state = self.shared.state();
        // The profile's product stays, even if this is the same vendor, as
        // it does in a client.
        let mut products = state.builder.all_products();
        products.push(product);
        state.builder.products = products;
        state.text_changed = true;
    }

    /// The settings of the clients taken from now on, over those the pool
    /// had: see [`Client::set_settings`](crate::Client::set_settings).
    pub fn set_settings(&self, settings: Settings) {
        let mut state = self.shared.state();
        state.text_changed |= settings.changes_text();
        state.builder.settings = settings.or(state.builder.settings);
    }

    /// How long a call that begins to wait for a connection from now on waits
    /// ([`ClientBuilder::pool_wait`]), `None` for ever: also of a pool over a
    /// transport of the program ([`over`](Pool::over)), which has no builder. From
    /// 2.0.0 on.
    pub fn set_pool_wait(&self, wait: Option<Duration>) {
        self.shared.state().builder.pool_wait = Some(wait);
    }

    /// The settings a client taken now has: see
    /// [`Client::settings`](crate::Client::settings).
    pub fn settings(&self) -> Settings {
        self.shared.state().builder.connection_settings()
    }

    /// Gives every exchange of the clients taken from now on to `function`,
    /// as it happens, instead of to the one the pool had: see
    /// [`ClientBuilder::trace`]. It is called from the tasks that make the
    /// calls, perhaps from several at once, and must not block. The clients
    /// already lent, and connections being opened, go on with the one they
    /// had; it is dropped when the last of them is done.
    pub fn set_trace(&self, function: impl Fn(&Event) + Send + Sync + 'static) {
        self.replace_trace(Some(Tracer::new(function)));
    }

    /// Stops the trace, for the clients taken from now on: those already
    /// lent, and connections being opened, go on with the one they had. From
    /// 1.3.0 on.
    pub fn clear_trace(&self) {
        self.replace_trace(None);
    }

    fn replace_trace(&self, tracer: Option<Tracer>) {
        let old = std::mem::replace(&mut self.shared.state().builder.tracer, tracer);
        // Not under the lock: it may run code of the program.
        drop(old);
    }

    /// Asks `function` about every request message of the clients taken from
    /// now on, before it leaves, instead of the one the pool had: see
    /// [`ClientBuilder::request_hook`]. It is called from the tasks that make
    /// the calls, perhaps from several at once, and must not block; and by
    /// [`validate_request`](Pool::validate_request) and
    /// [`preview_request`](Pool::preview_request). The clients already lent,
    /// and those calls in progress, go on with the one they had, so no
    /// request is sent unjudged because of the change; it is dropped when the
    /// last of them is done.
    pub fn set_request_hook(
        &self,
        function: impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static,
    ) {
        self.replace_hook(Some(Hook::new(function)));
    }

    /// Stops asking the request hook, for the clients taken from now on:
    /// their requests are sent as the program wrote them.
    pub fn clear_request_hook(&self) {
        self.replace_hook(None);
    }

    fn replace_hook(&self, hook: Option<Hook>) {
        let old = std::mem::replace(&mut self.shared.state().builder.hook, hook);
        // Not under the lock: it may run code of the program.
        drop(old);
    }

    /// Checks a request built by hand without sending it, as
    /// [`aio::Client::validate_request`](Client::validate_request) does on
    /// a client of the pool, without taking one: no connection is opened or
    /// waited for, so it does not need to be awaited.
    ///
    /// The request is checked for the KMIP version the pool speaks
    /// ([`version`](Pool::version)).
    pub fn validate_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<(), Error> {
        self.core().prepared(request, options).map(drop)
    }

    /// The whole message a client of the pool would send for a request
    /// built by hand, as readable text without the values that may be
    /// secret, after the checks of [`validate_request`](Pool::validate_request).
    /// Nothing is sent, and no connection is opened or waited for.
    pub fn preview_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<String, Error> {
        let core = self.core();
        let tree = core.prepared(request, options)?;
        Ok(core.describe(&tree))
    }

    /// What a client of the pool knows apart from its connection, as the
    /// pool would lend it now.
    fn core(&self) -> Core {
        let (builder, version) = {
            let state = self.shared.state();
            (state.builder.clone(), state.version)
        };
        client_core::of_builder(&builder, version)
    }
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("aio::Pool")
            .field("size", &self.shared.size)
            .field(
                "in_use",
                &(self.shared.size - self.shared.permits.available_permits()),
            )
            .field("idle", &self.idle())
            .finish()
    }
}

/// An [`aio::Client`](Client) taken from a [`Pool`]: use it like one. It
/// goes back to the pool when dropped.
///
/// What is changed on it (`set_trace`, `set_request_hook`, `add_credential`,
/// `add_vendor`, `set_settings`) lasts until then: the next
/// to take the connection gets it as the pool says. What is to last is
/// changed on the [`Pool`], which has the same methods.
///
/// A call on it whose future is dropped before it ends (a timeout,
/// `select!`) costs the connection: the client closes it, and opens another
/// when it is next used. The pool never lends a connection with an exchange
/// half done.
pub struct PooledClient {
    client: Option<Client>,
    /// The number of the client lent: another put in its place
    /// (`std::mem::swap`) may be of another server, and is not taken back.
    conn: u64,
    shared: Arc<Shared>,
    /// Whether the program has it, and not a request.
    kept: Option<Kept>,
    /// Given back after the client is: fields drop in this order.
    _permit: OwnedSemaphorePermit,
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client.as_ref().expect("present until dropped")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Client {
        self.client.as_mut().expect("present until dropped")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        if let Some(mut client) = self.client.take()
            && client.core.calls.conn() == self.conn
        {
            // The next one gets it as the pool says then (`Pool::acquire`). What
            // this one sent and told is not kept until then.
            client.core.tracer = None;
            client.core.hook = None;
            client.core.credentials.clear();
            client.taken = false;
            let mut state = self.shared.state();
            if self.shared.lender.closed.load(Ordering::SeqCst) {
                // `client`, and its connection, end here, after the lock.
                drop(state);
                return;
            }
            state.idle.push(client);
            state.came_back = Some(Now::now());
        }
    }
}

impl fmt::Debug for PooledClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::aio::Exchange;

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// A transport that carries nothing: these tests only lend it.
    struct Nothing;

    impl AsyncTransport for Nothing {
        fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
            unreachable!("nothing is sent")
        }
    }

    type Waits = tokio::task::JoinHandle<(Duration, Result<PooledClient, Error>)>;

    /// A call that waits for a connection already, and how long it waits.
    async fn waits(pool: &Pool) -> Waits {
        let pool = pool.clone();
        let call = tokio::spawn(async move {
            let started = Now::now();
            let lent = pool.acquire().await;
            (started.elapsed(), lent)
        });
        tokio::task::yield_now().await;
        assert!(!call.is_finished());
        call
    }

    /// Two wait for the only connection, which comes back at 25 seconds and is for
    /// the first. When the second ends, and how.
    async fn second_of_two(wait: Option<Option<Duration>>) -> (Duration, Result<(), Error>) {
        let pool = Pool::over(Nothing, Version::V2_1);
        if let Some(wait) = wait {
            pool.set_pool_wait(wait);
        }
        let lent = pool.acquire().await.unwrap();
        let (first, second) = (waits(&pool).await, waits(&pool).await);
        tokio::time::sleep(S(25)).await;
        drop(lent);
        let _lent = first.await.unwrap().1.unwrap();
        let (after, lent) = second.await.unwrap();
        (after, lent.map(drop))
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_begins_again_when_a_connection_comes_back() {
        let of = |wait: u64| move |error: &Error| matches!(error, Error::PoolTimeout { waited } if *waited == S(wait));
        let (after, why) = second_of_two(None).await;
        assert!(after.as_secs() == 55 && of(55)(&why.unwrap_err()));
        // What the program said is the whole wait.
        let (after, why) = second_of_two(Some(Some(S(40)))).await;
        assert!(after.as_secs() == 40 && of(40)(&why.unwrap_err()));
    }

    /// One that does not wait any more leaves its turn, and what was not lent does
    /// not come back.
    #[tokio::test(start_paused = true)]
    async fn a_wait_that_is_dropped_and_a_connection_that_is_not_opened() {
        let pool = Pool::over(Nothing, Version::V2_1);
        let lent = pool.acquire().await.unwrap();
        let (first, second) = (waits(&pool).await, waits(&pool).await);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(pool.shared.state().came_back.is_none());
        tokio::time::sleep(S(5)).await;
        drop(lent);
        second.await.unwrap().1.unwrap();
        let pool = Pool::made(1, crate::Client::builder("localhost").port(1), 1, None);
        // Its place is for the call that waits, and gives that one no more time.
        let lent = Arc::clone(&pool.shared.permits)
            .try_acquire_owned()
            .unwrap();
        let next = waits(&pool).await;
        drop(lent);
        assert!(matches!(next.await.unwrap().1, Err(Error::Transport(_))));
        assert!(matches!(pool.acquire().await, Err(Error::Transport(_))));
        assert!(pool.shared.state().came_back.is_none() && pool.in_use() == 0);
    }

    /// The program has the only connection: closing does not wait for it, nor for
    /// what waits for it.
    #[tokio::test(start_paused = true)]
    async fn closing_does_not_wait_for_a_call_that_nobody_will_end() {
        let pool = Pool::over(Nothing, Version::V2_1);
        pool.set_pool_wait(None);
        let lent = pool.acquire().await.unwrap();
        let queued = waits(&pool).await;
        let started = Now::now();
        pool.close_and_wait().await;
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(matches!(queued.await.unwrap().1, Err(Error::PoolClosed)));
        drop(lent);
    }
}

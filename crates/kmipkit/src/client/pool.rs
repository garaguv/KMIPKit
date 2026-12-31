//! Several connections to one server, shared between threads.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::core::{self as client_core, Core};
use super::{CallOptions, Client, ClientBuilder, Error, Event};
use crate::Version;
use crate::logging::{self, Ids, log_line_of};
use crate::protocol::operations::Operation;

/// Up to a number of connections to one server, opened when they are first
/// needed and shared between threads.
///
/// A [`Client`] is one connection and serves one request at a time. A
/// program that talks to the server from several threads gives each of
/// them a clone of the pool (clones share the connections) and takes a
/// client for as long as it needs one:
///
/// ```no_run
/// use kmipkit::Client;
///
/// let pool = Client::builder("kms.example.com").pool(4)?;
/// let workers: Vec<_> = (0..8)
///     .map(|_| {
///         let pool = pool.clone();
///         std::thread::spawn(move || -> Result<(), kmipkit::Error> {
///             let mut client = pool.get()?; // waits if the four are in use
///             client.create_aes_key(256).send()?;
///             Ok(()) // the connection goes back to the pool here
///         })
///     })
///     .collect();
/// for worker in workers {
///     worker.join().expect("the thread ran")?;
/// }
/// # Ok::<(), kmipkit::Error>(())
/// ```
///
/// The KMIP version is agreed with the server by the first connection, and
/// the others speak it without asking. A connection that fails is not
/// thrown away: its client opens another when it is next used
/// ([`ClientBuilder::retry`]).
#[derive(Clone)]
pub struct Pool {
    shared: Arc<Shared>,
}

struct Shared {
    /// The number of the pool, for the logs.
    id: u64,
    builder: ClientBuilder,
    size: usize,
    state: Mutex<State>,
    returned: Condvar,
    /// Set by `Pool::close`, with the state locked; each client lent has it.
    /// What each client lent knows of the pool.
    lender: Arc<Lender>,
}

/// What a client knows of the pool that lent it.
#[derive(Default)]
pub(super) struct Lender {
    closed: AtomicBool,
    /// How many requests are under way.
    running: Mutex<usize>,
    /// Told when there is none.
    none: Condvar,
}

impl Lender {
    fn running(&self) -> MutexGuard<'_, usize> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A request of a client a pool lent, counted while it is under way.
pub(super) struct Running(Arc<Lender>);

impl Running {
    /// One more, unless the pool was closed. `None` for a client of no pool.
    pub(super) fn of(lender: Option<&Arc<Lender>>) -> Result<Option<Running>, Error> {
        let Some(lender) = lender else {
            return Ok(None);
        };
        // Counted first: whoever closes the pool and then finds none under way
        // knows that no other is sent.
        *lender.running() += 1;
        let running = Running(Arc::clone(lender));
        if lender.closed.load(Ordering::SeqCst) {
            return Err(Error::PoolClosed);
        }
        Ok(Some(running))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut running = self.0.running();
        *running -= 1;
        if *running == 0 {
            self.0.none.notify_all();
        }
    }
}

struct State {
    /// The clients nobody is using.
    idle: Vec<Client>,
    /// How many clients exist, in use or not.
    open: usize,
    /// The version the first connection agreed on.
    version: Option<Version>,
}

impl Pool {
    /// A pool of at most `size` connections made as `builder` says. None is
    /// opened yet: this fails only if `size` is zero, or a setting cannot be
    /// used ([`ErrorKind::Configuration`](super::ErrorKind::Configuration)).
    pub fn new(builder: ClientBuilder, size: usize) -> Result<Pool, Error> {
        let size = ClientBuilder::pool_size(size)?;
        builder.usable()?;
        let id = logging::next_id();
        log_line_of!(
            info,
            logging::POOL,
            Ids::NONE,
            "pool={id} made: up to {} connections to {}:{}",
            size,
            builder.host,
            builder.port
        );
        Ok(Pool {
            shared: Arc::new(Shared {
                id,
                builder,
                size,
                state: Mutex::new(State {
                    idle: Vec::new(),
                    open: 0,
                    version: None,
                }),
                returned: Condvar::new(),
                lender: Arc::default(),
            }),
        })
    }

    /// A client of the pool, for this thread alone until it is dropped.
    ///
    /// If every connection is in use and the pool is at its size, waits for
    /// one to come back. Fails only if a new connection cannot be opened, or
    /// if the pool was closed ([`close`](Pool::close)).
    ///
    /// It waits for as long as it takes unless the builder said otherwise
    /// ([`ClientBuilder::pool_wait`]); then, after that long, it fails with
    /// [`Error::PoolTimeout`].
    pub fn get(&self) -> Result<PooledClient, Error> {
        self.get_until(None, None)
    }

    /// [`get`](Pool::get) before `until`, if it is said: waiting for a connection
    /// and opening one. While it waits, `asked` is asked each so often whether to give
    /// up, which is a [`Error::PoolTimeout`] too.
    pub(crate) fn get_until(
        &self,
        until: Option<Instant>,
        mut asked: Option<(Duration, &mut dyn FnMut() -> bool)>,
    ) -> Result<PooledClient, Error> {
        let started = Instant::now();
        let mut waited = false;
        let mut state = self.lock();
        let builder = loop {
            match self.next(&mut state) {
                Next::Idle(client) => {
                    drop(state);
                    let waited = waited.then(|| started.elapsed());
                    let lent = self.lend(*client);
                    self.waited(waited);
                    return Ok(lent);
                }
                Next::Open(builder) => break builder.connecting_by(until),
                Next::Closed => return Err(Error::PoolClosed),
                Next::Full => {
                    waited = true;
                    if let Some((_, gives_up)) = &mut asked {
                        // A function of the program: without the lock.
                        drop(state);
                        if gives_up() {
                            let waited = started.elapsed();
                            self.waited(Some(waited));
                            return Err(Error::PoolTimeout { waited });
                        }
                        state = self.lock();
                        // One may have come back meanwhile, and nobody was told.
                        if state.open < self.shared.size || !state.idle.is_empty() {
                            continue;
                        }
                    }
                    let left = until.map(|until| until.saturating_duration_since(started));
                    let limit = self.shared.builder.pool_wait.into_iter().chain(left).min();
                    let elapsed = started.elapsed();
                    if let Some(limit) = limit.filter(|limit| *limit <= elapsed) {
                        drop(state);
                        log_line_of!(
                            warn,
                            logging::POOL,
                            Ids::NONE,
                            "pool={} had no free connection after {}",
                            self.shared.id,
                            logging::Time(limit)
                        );
                        self.waited(Some(elapsed));
                        return Err(Error::PoolTimeout { waited: limit });
                    }
                    let step = asked.as_ref().map(|(step, _)| *step);
                    let returned = &self.shared.returned;
                    let now = limit
                        .map(|limit| limit - elapsed)
                        .into_iter()
                        .chain(step)
                        .min();
                    state = match now {
                        None => returned.wait(state),
                        Some(now) => returned
                            .wait_timeout(state, now)
                            .map(|(state, _)| state)
                            .map_err(|poisoned| {
                                std::sync::PoisonError::new(poisoned.into_inner().0)
                            }),
                    }
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        };
        drop(state);
        self.open(builder, waited.then(|| started.elapsed()))
    }

    /// Tells the trace how long a call waited for a connection, if it did.
    /// Called when something already gives the connection back on a panic of
    /// the trace.
    fn waited(&self, waited: Option<Duration>) {
        if let (Some(waited), Some(tracer)) = (waited, &self.shared.builder.tracer) {
            tracer.emit(&Event::PoolWaited { waited });
        }
    }

    /// Like [`get`](Pool::get), without waiting: `None` if every connection
    /// is in use and the pool is at its size.
    pub fn try_get(&self) -> Option<Result<PooledClient, Error>> {
        // The lock is let go of at once: lending and opening log.
        let next = self.next(&mut self.lock());
        match next {
            Next::Idle(client) => Some(Ok(self.lend(*client))),
            Next::Open(builder) => Some(self.open(*builder, None)),
            Next::Closed => Some(Err(Error::PoolClosed)),
            Next::Full => None,
        }
    }

    /// Sends one request through a client of the pool, taken for it with
    /// [`get`](Pool::get) and given back at the end: [`Client::send`].
    ///
    /// ```no_run
    /// # fn example(pool: &kmipkit::client::Pool) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::GetRequest;
    ///
    /// let request = GetRequest {
    ///     unique_identifier: Some("the-key-id".into()),
    ///     ..GetRequest::default()
    /// };
    /// let key = pool.send(&request)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// For several calls one after another take a client. From 1.5.0 on.
    pub fn send<O: Operation>(&self, request: &O) -> Result<O::Response, Error> {
        self.get()?.send(request)
    }

    /// [`send`](Pool::send) with what the request is sent with besides its
    /// fields: [`Client::send_with`]. From 1.5.0 on.
    pub fn send_with<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        self.get()?.send_with(request, options)
    }

    /// Closes the pool, for every clone of it, and the clients it lent, each
    /// after the call it is in, which ends as it would have.
    ///
    /// Then [`get`](Pool::get), one that waits for a connection too, and
    /// every call of a client lent before fail with [`Error::PoolClosed`],
    /// and nothing is sent. The connections nobody uses are closed now, and
    /// that of each client lent when it is dropped. Closing twice does
    /// nothing.
    ///
    /// Dropping every clone of a pool closes it too, but a client it lent
    /// goes on working until it is dropped. It does not wait for the calls under
    /// way: [`close_and_wait`](Pool::close_and_wait) does. From 1.5.0 on.
    pub fn close(&self) {
        let mut state = self.lock();
        if self.shared.lender.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let idle = std::mem::take(&mut state.idle);
        state.open -= idle.len();
        drop(state);
        self.shared.returned.notify_all();
        self.shared.log_closed(idle.len());
    }

    /// [`close`](Pool::close), and waits until no request of the clients it
    /// lent is under way. It does not wait for those clients to be dropped. Not
    /// to be called by what a request waits for (a trace, a request hook, a
    /// transport): it would wait for itself. From 1.6.0 on.
    pub fn close_and_wait(&self) {
        self.close();
        let mut running = self.shared.lender.running();
        while *running > 0 {
            let none = &self.shared.lender.none;
            running = none.wait(running).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Whether it was closed ([`close`](Pool::close),
    /// [`close_and_wait`](Pool::close_and_wait)). From 1.5.0 on.
    pub fn is_closed(&self) -> bool {
        self.shared.lender.closed.load(Ordering::SeqCst)
    }

    /// The most connections the pool opens.
    pub fn size(&self) -> usize {
        self.shared.size
    }

    /// How many connections the pool has opened and nobody is using now. One that
    /// was closed, after a failure or after each request
    /// ([`Connection::PerRequest`](super::Connection::PerRequest)), counts too: its next
    /// request opens it again.
    pub fn idle(&self) -> usize {
        self.lock().idle.len()
    }

    /// How many connections are lent now: taken with [`get`](Pool::get)
    /// and not given back yet. From 1.2.0 on.
    pub fn in_use(&self) -> usize {
        let state = self.lock();
        state.open - state.idle.len()
    }

    /// Where the pool is: what tells it from any other alive.
    #[cfg(feature = "opentelemetry")]
    pub(crate) fn address(&self) -> usize {
        Arc::as_ptr(&self.shared) as usize
    }

    /// A function that reads, while the pool lives, its connections in use,
    /// idle, and its size; `None` once it is closed or dropped. It does not keep the
    /// pool alive: for gauges that outlive it.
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

    /// The version of KMIP [`validate_request`](Pool::validate_request)
    /// checks for: for the C library, which reads the request in it first.
    #[doc(hidden)]
    pub fn checked_version(&self) -> Version {
        self.core().version
    }

    /// Checks a request built by hand without sending it, as
    /// [`Client::validate_request`] does on a client of the pool, without
    /// taking one: no connection is opened or waited for.
    ///
    /// The request is checked for the KMIP version the pool speaks: the one
    /// its first connection agreed on. Before the pool has opened one, it is
    /// the version the builder names
    /// ([`ClientBuilder::version`](super::ClientBuilder::version)) or, if it
    /// allows several, the newest of them, which is the one the agreement
    /// asks for first.
    pub fn validate_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<(), Error> {
        self.core().prepared(request, options).map(drop)
    }

    /// The whole message [`Client::send_with`] would send for a request
    /// built by hand through a client of the pool, as readable text without
    /// the values that may be secret, after the checks of
    /// [`validate_request`](Pool::validate_request). Nothing is sent, and no
    /// connection is opened or waited for.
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
        let version = self.lock().version;
        client_core::of_builder(&self.shared.builder, version)
    }

    /// The state of the pool, for a moment: no function of the program (its
    /// logger, its trace) is called while it is held, since it may use the
    /// pool, or wait for a thread that does.
    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is counters and a list: it is consistent even if a
        // thread panicked while holding it.
        self.shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// What a thread that wants a client does next. `Open` has already
    /// counted the connection it is about to open.
    fn next(&self, state: &mut State) -> Next {
        if self.is_closed() {
            return Next::Closed;
        }
        if let Some(client) = state.idle.pop() {
            return Next::Idle(Box::new(client));
        }
        if state.open >= self.shared.size {
            return Next::Full;
        }
        state.open += 1;
        let builder = self.shared.builder.clone();
        Next::Open(Box::new(match state.version {
            Some(version) => builder.version(version),
            None => builder,
        }))
    }

    /// Opens a connection already counted. Called without the lock, so
    /// that the other threads do not wait for the handshake.
    fn open(
        &self,
        builder: ClientBuilder,
        waited: Option<Duration>,
    ) -> Result<PooledClient, Error> {
        // Until the client exists, the count is given back when this
        // returns: on an error, and on a panic unwinding through here (a
        // trace function that panics while the connection is opened).
        let slot = Slot(Some(&self.shared));
        self.waited(waited);
        let mut client = builder.connect()?;
        client.lender = Some(Arc::clone(&self.shared.lender));
        if self.is_closed() {
            return Err(Error::PoolClosed);
        }
        slot.filled();
        // The first of several opened at once decides for them all.
        let version = *self.lock().version.get_or_insert(client.version());
        client.speak(version);
        Ok(self.lend(client))
    }

    fn lend(&self, client: Client) -> PooledClient {
        // Made first: if the logger panics, dropping it gives the
        // connection back.
        let lent = PooledClient {
            conn: client.core.calls.conn(),
            client: Some(client),
            shared: Arc::clone(&self.shared),
        };
        log_line_of!(
            debug,
            logging::POOL,
            Ids::conn(lent.core.calls.conn()),
            "pool={} lends this connection",
            self.shared.id
        );
        lent
    }
}

/// A connection [`Pool::next`] counted and [`Pool::open`] has not opened
/// yet, or that did not come back: dropping it takes it off the count,
/// unless [`Slot::filled`] has said that the connection is open.
struct Slot<'a>(Option<&'a Shared>);

impl Slot<'_> {
    /// The connection is open: it stays counted.
    fn filled(mut self) {
        self.0 = None;
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let Some(shared) = self.0 else {
            return;
        };
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.open -= 1;
        drop(state);
        // Whoever waits may open the connection this one could not.
        shared.returned.notify_one();
    }
}

/// What [`Pool::next`] decides. The client is boxed, as the builder is:
/// the enum lives only until it is matched.
/// Closing a pool closes its idle connections; the logs say so.
impl Drop for Shared {
    fn drop(&mut self) {
        if self.lender.closed.load(Ordering::SeqCst) {
            return;
        }
        let idle = match self.state.get_mut() {
            Ok(state) => state.idle.len(),
            Err(mut poisoned) => poisoned.get_mut().idle.len(),
        };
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
}

enum Next {
    Idle(Box<Client>),
    Open(Box<ClientBuilder>),
    Full,
    Closed,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("Pool")
            .field("size", &self.shared.size)
            .field("open", &state.open)
            .field("idle", &state.idle.len())
            .finish()
    }
}

/// A [`Client`] taken from a [`Pool`]: use it like one. It goes back to
/// the pool when dropped.
///
/// What is changed on it (`set_trace`, `set_request_hook`,
/// `add_credential`, `add_vendor`, `set_unreadable_attributes`,
/// `set_settings`) lasts until then: the next
/// to take the connection gets it as the pool's builder says. The pool
/// itself has no settings to change: they are its builder's, which every
/// thread shares, and a call that needs others says so itself.
pub struct PooledClient {
    client: Option<Client>,
    /// The number of the client lent: another put in its place
    /// (`std::mem::swap`) may be of another server, and is not taken back.
    conn: u64,
    shared: Arc<Shared>,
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
        if let Some(mut client) = self.client.take() {
            if client.core.calls.conn() != self.conn {
                // The connection lent is elsewhere: another may be opened.
                drop(Slot(Some(&self.shared)));
                return;
            }
            // What its borrower changed on it (a trace, a credential, a
            // vendor) was the borrower's: the next one gets a client as the
            // pool makes them.
            client.core.configure(&mut self.shared.builder.clone());
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.shared.lender.closed.load(Ordering::SeqCst) {
                state.open -= 1;
                drop(state);
                // `client`, and its connection, end here.
                return;
            }
            state.idle.push(client);
            drop(state);
            self.shared.returned.notify_one();
        }
    }
}

impl fmt::Debug for PooledClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}

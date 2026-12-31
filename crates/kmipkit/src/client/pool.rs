//! Several connections to one server, shared between threads.

use std::collections::VecDeque;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::core::{self as client_core, Core};
use super::{CallOptions, Client, ClientBuilder, DEFAULT_POOL_WAIT, Error, Event};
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
/// use kmipkit::protocol::operations::KeyPurpose;
/// use kmipkit::Client;
///
/// let pool = Client::builder("kms.example.com").pool(4)?;
/// let workers: Vec<_> = (0..8)
///     .map(|_| {
///         let pool = pool.clone();
///         std::thread::spawn(move || -> Result<(), kmipkit::Error> {
///             let mut client = pool.acquire()?; // waits if the four are in use
///             client.create_aes_key(256, KeyPurpose::Encrypt)?.send()?;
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
    #[cfg(test)]
    ahead: Mutex<Duration>,
    /// Set by `Pool::close_now`, with the state locked; each client lent has it.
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

/// How long a call waits in all for a connection of a pool, blocking or
/// asynchronous, `None` for ever: what the program `said`, or until
/// [`DEFAULT_POOL_WAIT`] passes without a connection coming back. The last came
/// back when the call had waited `moved`; zero, none since it waits. One that comes
/// back after that time gives more to an asynchronous call whose timer the machine
/// has not run yet: what is promised is that it does not wait when none comes.
pub(super) fn patience(said: Option<Option<Duration>>, moved: Duration) -> Option<Duration> {
    said.unwrap_or(Some(moved + DEFAULT_POOL_WAIT))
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
    /// When the last connection came back.
    came_back: Option<Instant>,
    /// The calls that wait for a connection, in their order. While there is one, the
    /// pool has no place that is free ([`Shared::serve`]).
    queue: VecDeque<Arc<Ticket>>,
}

/// A connection for a call: one nobody uses, or the place of one to open, counted
/// already. Boxed: it lives until it is taken.
enum Place {
    Idle(Box<Client>),
    Open,
}

/// A call that waits.
struct Ticket {
    began: Instant,
    until: Option<Instant>,
    given: Mutex<Given>,
    /// Told, with the state of the pool, when something is given.
    come: Condvar,
    /// The same, for a call that does not wait in a thread; `None` once its turn is
    /// over.
    told: Mutex<Option<ToldTurn>>,
}

/// What a call that does not wait in a thread is told with.
#[doc(hidden)]
pub type ToldTurn = Box<dyn Fn() + Send>;

enum Given {
    Nothing,
    Place(Place),
    /// Its time was over when its turn came: that time.
    Late(Duration),
}

impl Ticket {
    fn given(&self) -> MutexGuard<'_, Given> {
        self.given.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The turn of a call in the queue of a pool: dropping it leaves the queue. For the C
/// library, whose callers may wait without a thread: it is not part of the API.
#[doc(hidden)]
pub struct Turn {
    pool: Pool,
    ticket: Arc<Ticket>,
    /// Whether there was no connection when it came.
    queued: bool,
}

/// How often to ask, while a call waits, whether it gives up, and what to ask.
type Asked<'a> = Option<(Duration, &'a mut dyn FnMut() -> bool)>;

impl Turn {
    /// How long it may still wait: zero once it has a connection or an error,
    /// `None` for ever.
    pub fn left(&self) -> Option<Duration> {
        let shared = &self.pool.shared;
        let state = self.pool.lock();
        if self.pool.is_closed() || !matches!(*self.ticket.given(), Given::Nothing) {
            return Some(Duration::ZERO);
        }
        let elapsed = shared.now().duration_since(self.ticket.began);
        let limit = shared.limit(&state, &self.ticket);
        limit.map(|limit| limit.saturating_sub(elapsed))
    }

    /// The connection, opened if it has to be; or the error of a pool that is closed
    /// or of a wait that is over. It waits if it is not its turn yet.
    pub fn take(self) -> Result<PooledClient, Error> {
        self.taken(None)
    }

    fn taken(self, mut asked: Asked<'_>) -> Result<PooledClient, Error> {
        let shared = &self.pool.shared;
        let elapsed = || shared.now().duration_since(self.ticket.began);
        let place = loop {
            let state = self.pool.lock();
            if self.pool.is_closed() {
                return Err(Error::PoolClosed);
            }
            let late = match std::mem::replace(&mut *self.ticket.given(), Given::Nothing) {
                Given::Place(place) => break place,
                Given::Late(limit) => Some(limit),
                Given::Nothing => None,
            };
            let (limit, waited) = (shared.limit(&state, &self.ticket), elapsed());
            if let Some(limit) = late.or(limit.filter(|limit| *limit <= waited)) {
                drop(state);
                return Err(self.pool.late(limit, elapsed()));
            }
            let left = limit.map(|limit| limit - waited);
            let step = asked.as_ref().map(|(step, _)| *step);
            let come = &self.ticket.come;
            drop(match left.into_iter().chain(step).min() {
                None => come.wait(state).unwrap_or_else(PoisonError::into_inner),
                Some(left) => {
                    let woken = come.wait_timeout(state, left);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
            });
            // A function of the program: without the lock, and before it takes one.
            if asked.as_mut().is_some_and(|(_, gives_up)| gives_up()) {
                let waited = elapsed();
                self.pool.waited(Some(waited));
                return Err(Error::PoolTimeout { waited });
            }
        };
        let waited = self.queued.then(elapsed);
        match place {
            Place::Idle(client) => {
                let lent = self.pool.lend(*client);
                self.pool.waited(waited);
                Ok(lent)
            }
            Place::Open => self.pool.open(self.ticket.until, waited),
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let told = self.ticket.told.lock();
        *told.unwrap_or_else(PoisonError::into_inner) = None;
        let shared = &self.pool.shared;
        let mut state = self.pool.lock();
        state
            .queue
            .retain(|other| !Arc::ptr_eq(other, &self.ticket));
        let given = std::mem::replace(&mut *self.ticket.given(), Given::Nothing);
        let client = match given {
            Given::Place(Place::Idle(client)) if !self.pool.is_closed() => {
                state.idle.push(*client);
                None
            }
            Given::Place(place) => {
                state.open -= 1;
                Some(place)
            }
            _ => None,
        };
        let told = shared.serve(&mut state);
        drop(state);
        tell(told);
        drop(client);
    }
}

/// Tells those that have something now. Without the lock: it may be a function of the
/// program.
fn tell(told: Vec<Arc<Ticket>>) {
    for ticket in told {
        // Held meanwhile: whoever ends the turn waits for this.
        let told = ticket.told.lock();
        if let Some(told) = &*told.unwrap_or_else(PoisonError::into_inner) {
            told();
        }
    }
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
                    came_back: None,
                    queue: VecDeque::new(),
                }),
                #[cfg(test)]
                ahead: Mutex::default(),
                lender: Arc::default(),
            }),
        })
    }

    /// A client of the pool, for this thread alone until it is dropped.
    ///
    /// If every connection is in use and the pool is at its size, waits for
    /// one to come back. Fails only if a new connection cannot be opened, or
    /// if the pool was closed ([`close_now`](Pool::close_now)).
    ///
    /// Once 30 seconds pass without any coming back, or what the builder said
    /// ([`ClientBuilder::pool_wait`]), it fails with [`Error::PoolTimeout`].
    pub fn acquire(&self) -> Result<PooledClient, Error> {
        self.get_until(None, None)
    }

    /// [`acquire`](Pool::acquire) before `until`, if it is said: waiting for a connection
    /// and opening one. While it waits, `asked` is asked each so often whether to give
    /// up, which is a [`Error::PoolTimeout`] too.
    pub(crate) fn get_until(
        &self,
        until: Option<Instant>,
        asked: Asked<'_>,
    ) -> Result<PooledClient, Error> {
        self.turn(until, None).taken(asked)
    }

    /// A turn for a call: at once if there is a connection for it, and in the queue if
    /// not. `told` is called when what it waits for has come, from any thread, and
    /// not once the turn is over.
    #[doc(hidden)]
    pub fn turn(&self, until: Option<Instant>, told: Option<ToldTurn>) -> Turn {
        let mut state = self.lock();
        let place = match self.is_closed() {
            true => None,
            false => self.shared.place(&mut state),
        };
        let queued = place.is_none();
        let ticket = Arc::new(Ticket {
            began: self.shared.now(),
            until,
            given: Mutex::new(place.map_or(Given::Nothing, Given::Place)),
            come: Condvar::new(),
            told: Mutex::new(told),
        });
        if queued && !self.is_closed() {
            state.queue.push_back(Arc::clone(&ticket));
        }
        drop(state);
        Turn {
            pool: self.clone(),
            ticket,
            queued,
        }
    }

    /// The error of a call that waited until its `limit`.
    fn late(&self, limit: Duration, elapsed: Duration) -> Error {
        log_line_of!(
            warn,
            logging::POOL,
            Ids::NONE,
            "pool={} had no free connection after {}",
            self.shared.id,
            logging::Time(limit)
        );
        self.waited(Some(elapsed));
        Error::PoolTimeout { waited: limit }
    }

    /// Tells the trace how long a call waited for a connection, if it did.
    /// Called when something already gives the connection back on a panic of
    /// the trace.
    fn waited(&self, waited: Option<Duration>) {
        if let (Some(waited), Some(tracer)) = (waited, &self.shared.builder.tracer) {
            tracer.emit(&Event::PoolWaited { waited });
        }
    }

    /// Like [`acquire`](Pool::acquire), without waiting: `None` if every connection
    /// is in use and the pool is at its size.
    pub fn try_acquire(&self) -> Option<Result<PooledClient, Error>> {
        let place = {
            // With the lock: the pool is not closed between the two.
            let mut state = self.lock();
            if self.is_closed() {
                return Some(Err(Error::PoolClosed));
            }
            self.shared.place(&mut state)?
        };
        Some(match place {
            Place::Idle(client) => Ok(self.lend(*client)),
            Place::Open => self.open(None, None),
        })
    }

    /// Sends one request through a client of the pool, taken for it with
    /// [`acquire`](Pool::acquire) and given back at the end: [`Client::send`].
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
        self.acquire()?.send(request)
    }

    /// [`send`](Pool::send) with what the request is sent with besides its
    /// fields: [`Client::send_with`]. From 1.5.0 on.
    pub fn send_with<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<O::Response, Error> {
        self.acquire()?.send_with(request, options)
    }

    /// Closes the pool, for every clone of it, and the clients it lent, each
    /// after the call it is in, which ends as it would have.
    ///
    /// Then [`acquire`](Pool::acquire), one that waits for a connection too, and
    /// every call of a client lent before fail with [`Error::PoolClosed`],
    /// and nothing is sent. The connections nobody uses are closed now, and
    /// that of each client lent when it is dropped. Closing twice does
    /// nothing.
    ///
    /// Dropping every clone of a pool closes it too, but a client it lent
    /// goes on working until it is dropped. It does not wait for the calls under
    /// way: [`close_and_wait`](Pool::close_and_wait) does. It was `close` before
    /// 2.0.0.
    pub fn close_now(&self) {
        let mut state = self.lock();
        if self.shared.lender.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let idle = std::mem::take(&mut state.idle);
        state.open -= idle.len();
        let waiting: Vec<_> = state.queue.drain(..).collect();
        drop(state);
        for ticket in &waiting {
            ticket.come.notify_one();
        }
        tell(waiting);
        self.shared.log_closed(idle.len());
    }

    /// [`close_now`](Pool::close_now), and waits until no request of the clients it
    /// lent is under way. It does not wait for those clients to be dropped. Not
    /// to be called by what a request waits for (a trace, a request hook, a
    /// transport): it would wait for itself. From 1.6.0 on.
    pub fn close_and_wait(&self) {
        self.close_now();
        let mut running = self.shared.lender.running();
        while *running > 0 {
            let none = &self.shared.lender.none;
            running = none.wait(running).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Whether it was closed ([`close_now`](Pool::close_now),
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

    /// How many connections are lent now: taken with [`acquire`](Pool::acquire)
    /// and not given back yet. 0 once it is closed. From 1.2.0 on.
    pub fn in_use(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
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

    /// Opens a connection already counted. Called without the lock, so
    /// that the other threads do not wait for the handshake.
    fn open(
        &self,
        until: Option<Instant>,
        waited: Option<Duration>,
    ) -> Result<PooledClient, Error> {
        // Until the client exists, the count is given back when this
        // returns: on an error, and on a panic unwinding through here (a
        // trace function that panics while the connection is opened).
        let slot = Slot(Some(&self.shared));
        self.waited(waited);
        let builder = self.shared.builder.clone().connecting_by(until);
        let version = self.lock().version;
        let builder = match version {
            Some(version) => builder.version(version),
            None => builder,
        };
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

/// A connection [`Shared::place`] counted and [`Pool::open`] has not opened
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
        // Whoever waits may open the connection this one could not.
        let told = shared.serve(&mut state);
        drop(state);
        tell(told);
    }
}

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
    /// The clock of the waits. A test moves it.
    fn now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now = now + *self.ahead.lock().unwrap();
        now
    }

    /// A connection for a call, if there is one, or the place to open it.
    fn place(&self, state: &mut State) -> Option<Place> {
        if let Some(client) = state.idle.pop() {
            return Some(Place::Idle(Box::new(client)));
        }
        if state.open >= self.size {
            return None;
        }
        state.open += 1;
        Some(Place::Open)
    }

    /// How long a call waits in all, `None` for ever.
    fn limit(&self, state: &State, ticket: &Ticket) -> Option<Duration> {
        let since = |time: Instant| time.saturating_duration_since(ticket.began);
        let moved = state.came_back.map_or(Duration::ZERO, since);
        let patience = patience(self.builder.pool_wait, moved);
        patience.into_iter().chain(ticket.until.map(since)).min()
    }

    /// Gives the calls that wait, in their order, the connections there are; those
    /// whose time is over have none. Whom to [`tell`], without the lock.
    fn serve(&self, state: &mut State) -> Vec<Arc<Ticket>> {
        let mut told = Vec::new();
        while let Some(ticket) = state.queue.pop_front() {
            let waited = self.now().duration_since(ticket.began);
            let over = self.limit(state, &ticket).filter(|limit| *limit <= waited);
            let given = match over {
                Some(limit) => Given::Late(limit),
                None => match self.place(state) {
                    Some(place) => Given::Place(place),
                    None => {
                        state.queue.push_front(ticket);
                        break;
                    }
                },
            };
            *ticket.given() = given;
            ticket.come.notify_one();
            told.push(ticket);
        }
        told
    }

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
/// `add_credential`, `add_vendor`, `set_settings`) lasts until then: the next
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
            // Those whose time was over before it came back stay so.
            let mut told = self.shared.serve(&mut state);
            state.came_back = Some(self.shared.now());
            state.idle.push(client);
            told.extend(self.shared.serve(&mut state));
            drop(state);
            tell(told);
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

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// A transport that carries nothing: these tests only lend it.
    struct Nothing;

    impl crate::transport::Transport for Nothing {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, crate::transport::Error> {
            unreachable!("nothing is sent")
        }
    }

    /// A pool of one connection that is open.
    fn of_one(wait: Option<Option<Duration>>) -> Pool {
        let mut builder = Client::builder("localhost").port(1);
        if let Some(wait) = wait {
            builder = builder.pool_wait(wait);
        }
        let pool = builder.pool(1).unwrap();
        let mut state = pool.lock();
        state.idle.push(Client::over(Nothing, Version::V2_1));
        state.open = 1;
        drop(state);
        pool
    }

    /// Moves the clock of the pool.
    fn passes(pool: &Pool, time: Duration) {
        *pool.shared.ahead.lock().unwrap() += time;
    }

    const MS: Duration = Duration::from_millis(1);
    /// More than these tests take, and less than what they ask about.
    const ABOUT: Duration = Duration::from_secs(1);

    /// Of two that wait for the only connection, one has it at 25 seconds. The other
    /// waits still a moment before `end`, and then no more.
    fn second_of_two(wait: Option<Option<Duration>>, end: u64) {
        let pool = of_one(wait);
        let lent = pool.acquire().unwrap();
        let (first, second) = (pool.turn(None, None), pool.turn(None, None));
        passes(&pool, S(25));
        assert!(!first.left().unwrap().is_zero());
        drop(lent);
        assert_eq!(first.left(), Some(Duration::ZERO));
        let _lent = first.take().unwrap();
        passes(&pool, S(end - 25) - ABOUT);
        let left = second.left().unwrap();
        assert!(!left.is_zero() && left <= ABOUT, "{left:?}");
        passes(&pool, ABOUT);
        assert_eq!(second.left(), Some(Duration::ZERO));
        let Err(Error::PoolTimeout { waited }) = second.take() else {
            panic!("it has a connection")
        };
        let waited = waited.checked_sub(S(end)).expect("its whole time");
        assert!(waited < ABOUT);
    }

    #[test]
    fn a_wait_begins_again_when_a_connection_comes_back() {
        second_of_two(None, 55);
        // What the program said is the whole wait.
        second_of_two(Some(Some(S(40))), 40);
    }

    /// One that comes back when the time of a call is over is not for that call, and
    /// gives it no more time.
    #[test]
    fn a_connection_that_comes_back_late_is_for_another() {
        for wait in [None, Some(Some(S(30)))] {
            let pool = of_one(wait);
            let lent = pool.acquire().unwrap();
            let late = pool.turn(None, None);
            passes(&pool, S(20));
            let other = pool.turn(None, None);
            passes(&pool, S(11));
            drop(lent);
            assert!(matches!(late.take(), Err(Error::PoolTimeout { waited }) if waited == S(30)));
            other.take().unwrap();
        }
    }

    /// The place of each connection is kept before it is opened, so that a call does
    /// not wait for another to open its own; and one that is left is for the next.
    #[test]
    fn a_turn_keeps_its_place_and_leaves_it() {
        let told = Arc::new(Mutex::new(0));
        let pool = Client::builder("localhost").port(1).pool(2).unwrap();
        let turn = || {
            let told = Arc::clone(&told);
            pool.turn(None, Some(Box::new(move || *told.lock().unwrap() += 1)))
        };
        let [first, second, third, fourth] = [turn(), turn(), turn(), turn()];
        let now = |turn: &Turn| turn.left() == Some(Duration::ZERO);
        assert!(now(&first) && now(&second) && !now(&third) && !now(&fourth));
        assert_eq!((pool.in_use(), *told.lock().unwrap()), (2, 0));
        assert!(pool.try_acquire().is_none());
        // It is left, for the one that waits first.
        drop(first);
        assert!(now(&third) && !now(&fourth));
        // Nobody listens there. It is not one that comes back.
        assert!(matches!(second.take(), Err(Error::Transport(_))));
        assert!(now(&fourth) && pool.lock().came_back.is_none());
        assert_eq!(*told.lock().unwrap(), 2);
        // One that leaves the queue is given nothing.
        let (fifth, sixth) = (turn(), turn());
        drop(fifth);
        drop(third);
        assert!(now(&sixth));
        pool.close_now();
        assert!(now(&fourth));
        assert!(matches!(fourth.take(), Err(Error::PoolClosed)));
        assert!(matches!(turn().take(), Err(Error::PoolClosed)));
        drop(sixth);
        assert_eq!(pool.in_use(), 0);
    }

    /// A call that comes just as a connection is given back does not take it from the
    /// one that waits: two that take it again and again have it one time each.
    #[test]
    fn calls_that_come_again_and_again_take_turns() {
        let pool = of_one(None);
        let mut lent = pool.acquire().unwrap();
        let mut waits = pool.turn(None, None);
        for _ in 0..4 {
            drop(lent);
            let again = pool.turn(None, None);
            assert_eq!(waits.left(), Some(Duration::ZERO));
            assert_ne!(again.left(), Some(Duration::ZERO));
            lent = waits.take().unwrap();
            waits = again;
        }
    }

    /// Another client in the place of what was lent does not come back.
    #[test]
    fn only_a_connection_that_is_there_again_comes_back() {
        let pool = of_one(None);
        let mut lent = pool.acquire().unwrap();
        *lent = Client::over(Nothing, Version::V2_1);
        drop(lent);
        assert!(pool.lock().came_back.is_none());
        // Its place is for one that is opened now: nobody listens there.
        assert!(matches!(pool.acquire(), Err(Error::Transport(_))));
        assert!(pool.lock().came_back.is_none() && pool.lock().open == 0);
    }

    /// A call that waits in a thread already, and what it ends with.
    fn waits(
        pool: &Pool,
        asked: impl FnMut() -> bool + Send + 'static,
    ) -> std::sync::mpsc::Receiver<Result<PooledClient, Error>> {
        let (ended, end) = std::sync::mpsc::channel();
        let (other, mut asked) = (pool.clone(), asked);
        std::thread::spawn(move || {
            let end = other.get_until(None, Some((MS, &mut asked)));
            ended.send(end).is_ok()
        });
        while pool.lock().queue.is_empty() {
            std::thread::sleep(MS);
        }
        end
    }

    /// Those that wait in a thread see the clock, the connection, and who tells them
    /// to stop, before they take one.
    #[test]
    fn a_thread_that_waits_ends_with_what_comes() {
        const LONG: Duration = Duration::from_secs(30);
        let pool = of_one(None);
        let lent = pool.acquire().unwrap();
        let call = waits(&pool, || false);
        passes(&pool, S(29));
        assert!(call.recv_timeout(MS * 50).is_err());
        passes(&pool, S(1));
        let late = call.recv_timeout(LONG).unwrap();
        assert!(matches!(late, Err(Error::PoolTimeout { .. })));
        let call = waits(&pool, || false);
        drop(lent);
        let lent = call.recv_timeout(LONG).unwrap().unwrap();
        // It is told to stop, and the connection is there already.
        let (stops, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(())));
        let held = asked.lock().unwrap();
        let call = waits(&pool, {
            let (stops, asked) = (Arc::clone(&stops), Arc::clone(&asked));
            move || {
                drop(asked.lock().unwrap());
                stops.load(Ordering::SeqCst)
            }
        });
        stops.store(true, Ordering::SeqCst);
        drop(lent);
        drop(held);
        let stopped = call.recv_timeout(LONG).unwrap();
        assert!(matches!(stopped, Err(Error::PoolTimeout { .. })));
        assert_eq!(pool.idle(), 1);
    }

    #[test]
    fn a_wait_without_limit_and_one_of_none() {
        for wait in [None, Some(Duration::MAX)] {
            let pool = of_one(Some(wait));
            let lent = pool.acquire().unwrap();
            let turn = pool.turn(None, None);
            passes(&pool, S(1_000_000));
            assert!(turn.left().is_none_or(|left| !left.is_zero()));
            drop(lent);
            turn.take().unwrap();
        }
        let pool = of_one(Some(Some(Duration::ZERO)));
        let lent = pool.acquire().unwrap();
        assert!(matches!(pool.acquire(), Err(Error::PoolTimeout { .. })));
        drop(lent);
        pool.acquire().unwrap();
    }
}

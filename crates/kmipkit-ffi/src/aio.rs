//! Requests that do not block the caller: the asynchronous client of
//! `kmipkit`, for a language that has no futures.
//!
//! An asynchronous pool has one thread of its own, on which every request
//! in flight advances, however many there are. A request is given with a
//! function, and the function is called on that thread when the answer
//! arrives; the call that gave it returns at once.

use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::thread;
use std::time::Duration;

use kmipkit::aio::{AsyncTransport, Exchange, Pool, PooledClient};
use kmipkit::codec::Naming;
use kmipkit::protocol::operations::{Operation, Response};
use kmipkit::transport::tls::TlsDetails;
use kmipkit::transport::{self, Encoding, Received};
use kmipkit::ttlv::{Limits, Ttlv};
use kmipkit::{Error, Version};
use tokio::runtime::{Builder, Handle};
use tokio::sync::oneshot;

use crate::batch::{self, kmip_batch, kmip_batch_results};
use crate::client::{
    self, Carried, kmip_options, kmip_request_hook, kmip_settings, kmip_tls_details,
    kmip_trace_function, kmip_vendor,
};
use crate::convert::{Context, get, kmip_id};
use crate::item::kmip_item;
use crate::memory::{self, kmip_bytes, kmip_owner};
use crate::operations::{self, Asked, Structure, Visitor, kmip_call, kmip_wait};
use crate::purge::{kmip_purge_plan, kmip_purged};
use crate::status::{
    Failure, KMIP_STATUS_OK, guard, guard_value, guard_void, kmip_error, kmip_status,
};

/// Called when a request is answered, on the thread of the pool, with the
/// `user` given with the request: `status` says how it went; if it went
/// well `response` points to the response structure of the operation (a
/// `const kmip_item *`, the payload, for `kmip_async_send_raw` and
/// `kmip_async_send_operation`; a `const kmip_bytes *`, the answer, for
/// `kmip_async_exchange`; a
/// `const kmip_detected *` for `kmip_async_detect_profile`; a
/// `const kmip_readiness *` for `kmip_async_post_quantum_readiness`), and if not
/// `error` has the details. Both live only during the call: what is
/// to be kept is copied (`kmip_item_clone` for a payload,
/// `kmip_error_clone` for the error), and nothing is freed. A response
/// structure has its `size` set by the library. `user` must stay valid
/// until the function has been called.
pub type kmip_completion =
    Option<unsafe extern "C" fn(*mut c_void, kmip_status, *const c_void, *const kmip_error)>;

/// Called when a batch is answered, on the thread of the pool. `results`
/// lives only during the call; the response structures got from it with
/// `kmip_batch_get` are freed as always.
pub type kmip_batch_completion = Option<
    unsafe extern "C" fn(*mut c_void, kmip_status, *const kmip_batch_results, *const kmip_error),
>;

/// Called when there is a client for a `kmip_async_pool_acquire`, on the thread of
/// the pool. Unlike what other completion functions are given, `client` is
/// **the caller's from then on**, to free with `kmip_async_client_free`, also
/// if nobody waits for it any more; null if there is none, and `error` says why.
pub type kmip_async_client_completion = Option<
    unsafe extern "C" fn(*mut c_void, kmip_status, *mut kmip_async_client, *const kmip_error),
>;

/// The requests in flight, and a way to wait until there is none.
struct InFlight {
    /// The number of the pool, which no other has: from 1 on.
    pool: usize,
    requests: Mutex<Requests>,
    none: Condvar,
}

impl Default for InFlight {
    fn default() -> InFlight {
        static LAST: AtomicUsize = AtomicUsize::new(0);
        InFlight {
            pool: LAST.fetch_add(1, Ordering::Relaxed) + 1,
            requests: Mutex::default(),
            none: Condvar::new(),
        }
    }
}

/// By a number of their own: the address of the `user` each was given with,
/// and what cancels it, once.
#[derive(Default)]
struct Requests {
    last: u64,
    each: HashMap<u64, (usize, Option<oneshot::Sender<()>>)>,
    /// The clients the program has, by a number of their own.
    kept: HashMap<u64, Pool>,
    /// How many threads of the program have a connection now, or are ending one ([`Busy`]).
    busy: usize,
    /// The pool is being freed: nobody else asks its transport.
    ending: bool,
}

impl InFlight {
    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self) -> usize {
        self.requests().each.len()
    }

    /// One more, and what is told if it is cancelled.
    fn one_more(self: &Arc<Self>, user: *mut c_void) -> (Flight, oneshot::Receiver<()>) {
        let (cancel, cancelled) = oneshot::channel();
        let mut requests = self.requests();
        requests.last += 1;
        let number = requests.last;
        requests.each.insert(number, (user.addr(), Some(cancel)));
        (Flight(Arc::clone(self), number, None), cancelled)
    }

    /// Cancels those given with `user`, and says how many.
    fn cancel(&self, user: *const c_void) -> usize {
        let mut requests = self.requests();
        let given = requests.each.values_mut();
        given
            .filter(|(of, _)| *of == user.addr())
            .filter_map(|(_, cancel)| cancel.take()?.send(()).ok())
            .count()
    }

    /// Waits until no thread of the program is in a connection of a pool that is being
    /// freed, and gives the clients that it still has: none asks its transport from now on.
    fn the_kept(&self) -> Vec<Pool> {
        let mut requests = self.requests();
        requests.ending = true;
        while requests.busy > 0 {
            requests = (self.none.wait(requests)).unwrap_or_else(PoisonError::into_inner);
        }
        requests.kept.values().cloned().collect()
    }

    /// Waits until there is none in a pool that is being freed. While the
    /// program has every connection, those that wait for one would wait for
    /// whoever waits here: they end without it.
    fn wait_for_none(&self, pool: &Pool) {
        let mut requests = self.requests();
        while !requests.each.is_empty() {
            if requests.kept.len() >= pool.size() {
                pool.lend_no_more();
            }
            requests = self
                .none
                .wait(requests)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A thread of the program that has a connection, or is ending one, with no request: who
/// frees the pool waits for it, since the transport may be the program's.
struct Busy(Arc<InFlight>);

impl Busy {
    /// One that asks the transport; `None` if the pool is being freed.
    fn asking(all: &Arc<InFlight>) -> Option<Busy> {
        let mut requests = all.requests();
        if requests.ending {
            return None;
        }
        requests.busy += 1;
        Some(Busy(Arc::clone(all)))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.requests().busy -= 1;
        self.0.none.notify_all();
    }
}

/// A client the program has: known until it, and all that goes through it (data in parts),
/// are freed.
struct Kept(Arc<InFlight>, u64);

impl Kept {
    fn one_more(all: &Arc<InFlight>, client: &Pool) -> Arc<Kept> {
        let mut requests = all.requests();
        requests.last += 1;
        let number = requests.last;
        requests.kept.insert(number, client.clone());
        Arc::new(Kept(Arc::clone(all), number))
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        // Without the lock: it may be the last that has the client, and end its connection.
        let (client, _busy) = {
            let mut requests = self.0.requests();
            requests.busy += 1;
            let client = requests.kept.remove(&self.1);
            (client, Busy(Arc::clone(&self.0)))
        };
        drop(client);
    }
}

/// One request in flight: counted while it lives. It keeps the thread it runs
/// on, which outlives the pool while a client taken from it is used.
struct Flight(Arc<InFlight>, u64, Option<Arc<Running>>);

impl Drop for Flight {
    fn drop(&mut self) {
        // First: who waits for no request then has the thread to itself.
        drop(self.2.take());
        self.0.requests().each.remove(&self.1);
        self.0.none.notify_all();
    }
}

/// Ready when a request is cancelled.
type Cancelled = oneshot::Receiver<()>;

/// What `work` gives, or `None` if it was cancelled before it ended.
async fn until<T>(work: impl Future<Output = T>, mut cancelled: impl Future + Unpin) -> Option<T> {
    let mut work = pin!(work);
    // Looked at first, for `work` sends what it has to send when it is
    // polled; before each request, and after its hook, it lets this look again.
    poll_fn(|context| match Pin::new(&mut cancelled).poll(context) {
        Poll::Ready(_) => Poll::Ready(None),
        Poll::Pending => work.as_mut().poll(context).map(Some),
    })
    .await
}

/// The end of a call of several requests that was cancelled: what it `did`, if it changed
/// something, or else whether it had `sent` any.
fn half_way(did: Option<Error>, sent: bool) -> Failure {
    did.map_or(Failure::Cancelled { sent }, Failure::Stopped)
}

impl kmip_async_pool {
    /// Runs `work` with a client of the pool, on its thread, and gives what
    /// comes of it to `finish`: a failure, if the request is cancelled before
    /// it ends, once the connection of an exchange under way is closed.
    fn spawn<F, T, W>(
        &self,
        completion: Completion<F>,
        work: impl FnOnce(PooledClient) -> W + Send + 'static,
        finish: impl FnOnce(Completion<F>, Result<T, Failure>) + Send + 'static,
    ) where
        F: Finish + 'static,
        T: Send + 'static,
        W: Future<Output = Result<T, Error>> + Send,
    {
        let request = async move |connections: Pool, mut cancelled: Cancelled| match until(
            connections.acquire(),
            &mut cancelled,
        )
        .await
        {
            Some(Ok(mut client)) => {
                let sent = client.watch_sent();
                match until(work(client), &mut cancelled).await {
                    Some(done) => done.map_err(Failure::from),
                    None => Err(Failure::Cancelled {
                        sent: sent.load(Ordering::Relaxed),
                    }),
                }
            }
            Some(Err(error)) => Err(error.into()),
            None => Err(Failure::Cancelled { sent: false }),
        };
        self.spawn_request(completion, request, finish);
    }

    /// The same for a request that takes its clients itself, and looks at whether
    /// it is cancelled.
    fn spawn_request<F, T, W>(
        &self,
        completion: Completion<F>,
        request: impl FnOnce(Pool, Cancelled) -> W + Send + 'static,
        finish: impl FnOnce(Completion<F>, Result<T, Failure>) + Send + 'static,
    ) where
        F: Finish + 'static,
        T: Send + 'static,
        W: Future<Output = Result<T, Failure>> + Send,
    {
        let (mut flight, cancelled) = self.in_flight.one_more(completion.user);
        flight.2 = Some(Arc::clone(&self.thread));
        let completion = completion.armed(flight);
        let connections = self.pool.clone();
        let user = completion.user.expose_provenance();
        self.runtime.spawn(async move {
            // What the trace is told of this request says whose it is; the
            // completion function is called after, outside it.
            let result = crate::client::of_request(user, request(connections, cancelled)).await;
            finish(completion, result);
        });
    }
}

/// Connections to one server for requests that do not block. Can be used
/// by several threads at once.
pub struct kmip_async_pool {
    /// The thread, stopped and joined when the pool and every client taken from
    /// it are dropped: first, before the connections are dropped, as fields drop
    /// in this order.
    thread: Arc<Running>,
    pool: Pool,
    /// Whether this is the pool of one client (`kmip_async_client`).
    of_client: bool,
    context: Context,
    runtime: Handle,
    in_flight: Arc<InFlight>,
}

/// The thread of a pool: dropping it stops the thread and waits for it to
/// end, also when making the pool fails after starting it. Dropped on that
/// thread itself (the last call of a client whose pool was freed), it only
/// stops it.
struct Running {
    /// Dropping it stops the thread.
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

/// A function of the header that is called once with a status: what a
/// completion of each kind is called with when its request is lost.
pub(crate) trait Finish: Copy {
    /// Calls it with a failure and no result.
    ///
    /// # Safety
    /// The function and `user` are the caller's, as the header asks.
    unsafe fn finish(self, user: *mut c_void, status: kmip_status, error: *const kmip_error);
}

/// What a completion function needs to be called from the pool's thread.
///
/// Armed when its request is queued: from then on it is called exactly
/// once. If the task of the request ends without calling it (a panic of
/// the library, which the runtime catches), dropping it calls it with
/// `KMIP_STATUS_INTERNAL`, so that a caller waiting for it is not left
/// waiting. The request stays in flight until the function has returned.
pub(crate) struct Completion<F: Finish> {
    function: F,
    user: *mut c_void,
    /// Set when the request is queued; taken when the function is called.
    flight: Option<Flight>,
}

// SAFETY: the header asks for a function, and a `user`, that can be used
// from the thread of the pool.
unsafe impl<F: Finish> Send for Completion<F> {}

impl<F: Finish> Completion<F> {
    fn new(function: F, user: *mut c_void) -> Completion<F> {
        Completion {
            function,
            user,
            flight: None,
        }
    }

    /// The completion of a request that is queued now, counted in flight
    /// until its function returns.
    fn armed(mut self, flight: Flight) -> Completion<F> {
        self.flight = Some(flight);
        self
    }

    /// The function and its user, to call now; the request leaves the
    /// count of those in flight when the returned `Flight` is dropped,
    /// after the call.
    fn take(mut self) -> (F, *mut c_void, Option<Flight>) {
        (self.function, self.user, self.flight.take())
    }
}

impl<F: Finish> Drop for Completion<F> {
    fn drop(&mut self) {
        let Some(flight) = self.flight.take() else {
            return;
        };
        let (status, details) = failed(Failure::Panicked);
        let details = details.as_ref().map_or(std::ptr::null(), |details| details);
        // SAFETY: the function the caller gave, with the user it gave,
        // called once: it was not called before, since `take` was not.
        unsafe { self.function.finish(self.user, status, details) };
        drop(flight);
    }
}

/// The status and the details of what did not work.
fn failed(failure: Failure) -> (kmip_status, Option<kmip_error>) {
    let mut details: *mut kmip_error = std::ptr::null_mut();
    let status = guard(&mut details, || Err(failure));
    // SAFETY: `guard` just made it.
    (
        status,
        (!details.is_null()).then(|| *unsafe { Box::from_raw(details) }),
    )
}

type Callback = unsafe extern "C" fn(*mut c_void, kmip_status, *const c_void, *const kmip_error);
/// The function of a program that is given a response.
pub(crate) type Completed = Completion<Callback>;

impl Finish for Callback {
    unsafe fn finish(self, user: *mut c_void, status: kmip_status, error: *const kmip_error) {
        // SAFETY: the caller's promise.
        unsafe { self(user, status, std::ptr::null(), error) };
    }
}

impl Finish for BatchCallback {
    unsafe fn finish(self, user: *mut c_void, status: kmip_status, error: *const kmip_error) {
        // SAFETY: the caller's promise.
        unsafe { self(user, status, std::ptr::null(), error) };
    }
}

impl Finish for ClientCallback {
    unsafe fn finish(self, user: *mut c_void, status: kmip_status, error: *const kmip_error) {
        // SAFETY: the caller's promise.
        unsafe { self(user, status, std::ptr::null_mut(), error) };
    }
}

impl<F: Finish> Completion<F> {
    fn fail(self, failure: Failure) {
        let (status, details) = failed(failure);
        let details = details.as_ref().map_or(std::ptr::null(), |details| details);
        let (function, user, _flight) = self.take();
        // SAFETY: the function the caller gave, with the user it gave.
        unsafe { function.finish(user, status, details) };
    }
}

impl Completion<Callback> {
    pub(crate) fn complete<Rs: Structure>(
        self,
        result: Result<Rs::Rust, Failure>,
        context: Context,
    ) {
        let mut owner = kmip_owner::default();
        let mut structure = Rs::empty();
        let written = result.and_then(|response| structure.write(&response, &mut owner, context));
        match written {
            Ok(()) => {
                let (function, user, _flight) = self.take();
                let response: *const Rs = &structure;
                // SAFETY: the function the caller gave, with the user it
                // gave; the structure and its owner live until it returns.
                unsafe { function(user, KMIP_STATUS_OK, response.cast(), std::ptr::null()) };
            }
            Err(failure) => self.fail(failure),
        }
    }

    /// Calls the function with what the server said it is, lent for the
    /// call as a response structure is.
    fn complete_detected(self, result: Result<kmipkit::profiles::Detected, Failure>) {
        let detected = result.and_then(crate::detect::kmip_detected::new);
        match detected {
            Ok(detected) => {
                let (function, user, _flight) = self.take();
                let detected: *const crate::detect::kmip_detected = &detected;
                // SAFETY: the function the caller gave, with the user it
                // gave; the detection lives until it returns.
                unsafe { function(user, KMIP_STATUS_OK, detected.cast(), std::ptr::null()) };
            }
            Err(failure) => self.fail(failure),
        }
    }

    /// Calls the function with whether the server is ready for post-quantum
    /// cryptography, lent for the call as a response structure is.
    fn complete_readiness(self, result: Result<kmipkit::client::PostQuantumReadiness, Failure>) {
        match result.map(crate::daily::kmip_readiness::new) {
            Ok(readiness) => {
                let (function, user, _flight) = self.take();
                let readiness: *const crate::daily::kmip_readiness = &readiness;
                // SAFETY: the function the caller gave, with the user it
                // gave; the readiness lives until it returns.
                unsafe { function(user, KMIP_STATUS_OK, readiness.cast(), std::ptr::null()) };
            }
            Err(failure) => self.fail(failure),
        }
    }

    fn complete_raw(self, result: Result<Ttlv, Failure>) {
        match result {
            Ok(payload) => {
                let (function, user, _flight) = self.take();
                let payload: *const kmip_item = &payload;
                // SAFETY: the function the caller gave, with the user it
                // gave; the payload lives until it returns.
                unsafe { function(user, KMIP_STATUS_OK, payload.cast(), std::ptr::null()) };
            }
            Err(failure) => self.fail(failure),
        }
    }
}

impl Completion<Callback> {
    /// Calls the function with the answer to a message already encoded.
    fn complete_encoded(self, result: Result<kmipkit::Secret<Vec<u8>>, Failure>) {
        match result {
            Ok(answer) => {
                let (function, user, _flight) = self.take();
                let answer: *const kmip_bytes = &kmip_bytes::of(&answer);
                // SAFETY: the function the caller gave, with the user it
                // gave; the bytes live until it returns.
                unsafe { function(user, KMIP_STATUS_OK, answer.cast(), std::ptr::null()) };
            }
            Err(failure) => self.fail(failure),
        }
    }
}

fn pool<'a>(pool: *const kmip_async_pool) -> Result<&'a kmip_async_pool, Failure> {
    // SAFETY: null or a pool this library returned (kmipkit.h).
    unsafe { pool.as_ref() }.ok_or_else(|| Failure::argument("pool is required"))
}

/// What ends a `kmip_async_pool_new` from another thread. From 1.6.0 on.
pub struct kmip_async_opening(tokio::sync::watch::Sender<bool>);

/// What to give to `kmip_async_pool_new`, to free with
/// `kmip_async_opening_free`. From 1.6.0 on.
#[unsafe(no_mangle)]
pub extern "C" fn kmip_async_opening_new() -> *mut kmip_async_opening {
    guard_value(std::ptr::null_mut(), || {
        Box::into_raw(Box::new(kmip_async_opening(
            tokio::sync::watch::Sender::new(false),
        )))
    })
}

/// Ends the `kmip_async_pool_new` that was given `opening`, or that is given
/// it later: it fails with `KMIP_STATUS_CANCELLED`, its connection closed. A
/// pool already made is left as it is. It does not wait, and may be called from
/// any thread, more than once. Null is accepted. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_opening_cancel(opening: *const kmip_async_opening) {
    guard_void(|| {
        // SAFETY: null or what this library returned (kmipkit.h).
        if let Some(opening) = unsafe { opening.as_ref() } {
            opening.0.send_replace(true);
        }
    })
}

/// Frees what `kmip_async_opening_new` gave, once the
/// `kmip_async_pool_new` it was given to has returned. Null is accepted. From
/// 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_opening_free(opening: *mut kmip_async_opening) {
    guard_void(|| {
        if !opening.is_null() {
            // SAFETY: what this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(opening) });
        }
    })
}

/// An asynchronous pool of at most `size` connections, with its thread.
/// The first connection is opened now, to agree with the server on the
/// version of KMIP: if the server cannot be reached, this is what fails.
///
/// It returns when that is done. A program that must not wait calls it in
/// another thread, and may end it from there with `kmip_async_opening_cancel`,
/// if it gives an `opening`, which may be null. While the system looks for the
/// address of the host it returns once the system has answered, for that cannot
/// be interrupted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_new(
    options: *const kmip_options,
    size: usize,
    opening: *const kmip_async_opening,
    pool_out: *mut *mut kmip_async_pool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if size == 0 {
            return Err(Failure::argument("a pool has at least one connection"));
        }
        if pool_out.is_null() {
            return Err(Failure::argument("pool is required"));
        }
        // SAFETY: the caller's promise (kmipkit.h).
        let builder = unsafe { client::builder(options) }?;
        // SAFETY: null or what this library returned (kmipkit.h).
        let cancelled = unsafe { opening.as_ref() }.map(|opening| opening.0.subscribe());
        let made = start(async move {
            let open = async {
                let connections = builder.pool_async(size).await?;
                let version = connections.acquire().await?.version();
                Ok((connections, version))
            };
            match cancelled {
                None => open.await,
                Some(mut cancelled) => {
                    until(open, Box::pin(cancelled.wait_for(|cancelled| *cancelled)))
                        .await
                        // It may have asked the server for its versions.
                        .unwrap_or(Err(Failure::Cancelled { sent: true }))
                }
            }
        })?;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { pool_out.write(Box::into_raw(Box::new(made))) };
        Ok(())
    })
}

/// Starts the thread of a pool, and waits until `connect`, run on it, gives
/// its connections and the version they speak.
fn start(
    connect: impl Future<Output = Result<(Pool, Version), Failure>> + Send + 'static,
) -> Result<kmip_async_pool, Failure> {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::System(format!("cannot start the pool: {error}")))?;
    let handle = runtime.handle().clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let thread = thread::Builder::new()
        .name("kmipkit-async".into())
        .spawn(move || {
            // The program's functions run here, those of Java too.
            crate::stack::ready();
            // Until the pool is freed; an error is the sender dropped.
            let _ = runtime.block_on(stopped);
        })
        .map_err(|error| Failure::System(format!("cannot start the pool: {error}")))?;
    // From here, a failure stops the thread and waits for it before this
    // returns: nothing of the pool runs after, its trace and hook included.
    let thread = Running {
        stop: Some(stop),
        thread: Some(thread),
    };

    let (answer, asked) = std::sync::mpsc::channel();
    handle.spawn(async move {
        let _ = answer.send(connect.await);
    });
    let (pool, version) = asked.recv().map_err(|_| Failure::Panicked)??;
    Ok(kmip_async_pool {
        pool,
        context: Context { version },
        of_client: false,
        runtime: handle,
        in_flight: Arc::default(),
        thread: Arc::new(thread),
    })
}

/// The version of KMIP the pool speaks (`KMIP_VERSION_*`); 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_version(pool_pointer: *const kmip_async_pool) -> u32 {
    guard_value(0, || {
        pool(pool_pointer).map_or(0, |pool| client::version_number(pool.context.version))
    })
}

/// How many requests and batches sent with this pool are not finished: a
/// request counts from the moment it is sent until its completion function
/// has returned, not until its answer arrives. A program that waits in its
/// own way for the completion function (a condition variable, a future that
/// the function completes) can therefore resume while the count still
/// includes that request; it drops right after the function returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_in_flight(pool_pointer: *const kmip_async_pool) -> usize {
    guard_value(0, || {
        pool(pool_pointer).map_or(0, |pool| pool.in_flight.count())
    })
}

/// Cancels the requests in flight that were given with this `user`, whatever
/// function gave them (`kmip_async_send_with`, `kmip_async_batch_send`,
/// `kmip_async_retire`...), and returns how many. From 1.4.0 on.
///
/// Each still has its completion function called, once and on the thread of
/// the pool, soon after: with `KMIP_STATUS_CANCELLED`, unless its answer
/// arrived first. If nothing of it had been sent (it was waiting for a
/// connection, or its request hook was being asked), nothing is
/// (`kmip_error_nothing_was_sent`), and a connection it had may stay in the pool.
/// If its answer had not come, the exchange is abandoned: its connection is
/// closed before that function is called, and the next request opens another;
/// over a `kmip_async_transport`, the pool sends no more. Of a
/// `kmip_async_retire`, the requests not sent yet are not sent; between two of
/// them the connection stays too.
/// **Nothing is undone in the server**, which may have done what was sent, or
/// be doing it.
///
/// It does not wait, and may be called from any thread, a completion function
/// included, and while `kmip_async_pool_free` waits, if a request with this
/// `user` is known to be in flight. Do not give the `user` of a request whose
/// function has returned: another may have the same address by then. 0 if
/// `pool` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_cancel(
    pool_pointer: *const kmip_async_pool,
    user: *const c_void,
) -> usize {
    guard_value(0, || {
        pool(pool_pointer).map_or(0, |pool| pool.in_flight.cancel(user))
    })
}

/// Closes the pool without waiting, and may be called from any thread, a
/// completion function included. A request that waits for a connection, and
/// every one given from now on, fails with `KMIP_STATUS_CONFIGURATION` and is
/// not sent, those of the clients taken from the pool too; those under way end as they
/// would. The connections nobody uses are closed now, and each of the others
/// when its request ends. The pool is still to be freed, and
/// `kmip_async_pool_free` waits for the requests under way: to close it once
/// all that was given is answered, call only that one. Closing twice does
/// nothing. Null is accepted. It does nothing with the pool of a client
/// (`kmip_async_client_pool`). From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_close_now(pool_pointer: *const kmip_async_pool) {
    guard_void(|| {
        if let Ok(pool) = pool(pool_pointer)
            && !pool.of_client
        {
            pool.pool.close_now();
        }
    })
}

/// Whether the pool was closed (`kmip_async_pool_close_now`), or is null; false for
/// the pool of a client (`kmip_async_client_pool`). From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_is_closed(pool_pointer: *const kmip_async_pool) -> bool {
    guard_value(true, || {
        pool(pool_pointer).map_or(true, |pool| pool.pool.is_closed())
    })
}

/// How many connections the pool may have open at once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_size(pool_pointer: *const kmip_async_pool) -> usize {
    guard_value(0, || pool(pool_pointer).map_or(0, |pool| pool.pool.size()))
}

/// How many connections nobody is using. One that was closed, after a failure, a cancelled
/// request or each request, counts too: its next request opens it again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_idle(pool_pointer: *const kmip_async_pool) -> usize {
    guard_value(0, || pool(pool_pointer).map_or(0, |pool| pool.pool.idle()))
}

/// What TLS agreed on for the pool's connections: its version, cipher suite
/// and key exchange group, as `KMIP_TLS_DETAIL_*` say them, all three of one
/// connection. It is the one used last; while all are in use, the last one
/// seen, which there is from the moment the pool is made. Each text is for
/// the caller to free with `kmip_string_free`, and null when it is not known
/// (a key exchange may use no group); a place that is null is not written.
/// False, with the three null, when the transport is not TLS or `pool` is
/// null. From 1.4.0 on.
///
/// # Safety
/// `pool` is null or a live pool; each place is null or can hold a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_copy_tls_details(
    pool_pointer: *const kmip_async_pool,
    version: *mut *mut c_char,
    cipher_suite: *mut *mut c_char,
    group: *mut *mut c_char,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promise.
        unsafe {
            client::tls_details([version, cipher_suite, group], || {
                let pool = pool(pool_pointer).ok()?;
                match Busy::asking(&pool.in_flight) {
                    Some(_busy) => pool.pool.tls_details(),
                    None => pool.pool.last_tls_details(),
                }
            })
        }
    })
}

/// How many connections the pool has lent to requests running now. From
/// 1.2.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_in_use(pool_pointer: *const kmip_async_pool) -> usize {
    guard_value(0, || {
        pool(pool_pointer).map_or(0, |pool| pool.pool.in_use())
    })
}

/// Sends `credential` (`kmip_client_add_credential`) with every request
/// that takes a connection of the pool from now on.
///
/// This and the functions below that change the pool hold for the open
/// connections and for those opened later, and for what
/// `kmip_async_request_validate` and `kmip_async_request_preview` say. A
/// request already on a connection keeps what it had; one still waiting for
/// a connection gets the change. They send nothing and do not wait, and can
/// be called from any thread, a completion function included.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_add_credential(
    pool_pointer: *const kmip_async_pool,
    credential: *const kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let credential = client::credential(credential, pool.context.version)?;
        pool.pool.add_credential(credential);
        Ok(())
    })
}

/// Stops sending a credential added with `kmip_async_pool_add_credential` or
/// given in `kmip_options`, from the next request that takes a connection:
/// every one equal to `credential` is removed. `removed`, if not null,
/// receives whether there was one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_remove_credential(
    pool_pointer: *const kmip_async_pool,
    credential: *const kmip_item,
    removed: *mut bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let readings = client::readings(credential, pool.context.version)?;
        let was = pool.pool.remove_credentials(&readings);
        if !removed.is_null() {
            // SAFETY: the caller gave a place for one bool.
            unsafe { removed.write(was) };
        }
        Ok(())
    })
}

/// Tells the pool one more product the server is
/// (`kmip_client_add_vendor`), for the requests that take a connection from
/// now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_add_vendor(
    pool_pointer: *const kmip_async_pool,
    vendor: *const kmip_vendor,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        // SAFETY: a `kmip_vendor` of the caller, which starts with its size.
        pool.pool
            .add_vendor(unsafe { client::vendor_given(vendor) }?);
        Ok(())
    })
}

/// Changes the settings of the pool, for the requests that take a connection
/// from now on: what `settings` says over what the pool had; a field that is
/// 0 leaves that setting as it was (`kmip_client_set_settings`). A call
/// (`kmip_call`) still comes before them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_set_settings(
    pool_pointer: *const kmip_async_pool,
    settings: *const kmip_settings,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        // SAFETY: a structure of the caller that starts with its size.
        pool.pool
            .set_settings(unsafe { client::settings_given(settings) }?);
        Ok(())
    })
}

/// Fills `settings` (from `KMIP_SETTINGS_INIT`) with the settings of the
/// pool as they are now (`kmip_client_settings`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_settings(
    pool_pointer: *const kmip_async_pool,
    settings: *mut kmip_settings,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        // SAFETY: a structure of the caller that starts with its size.
        unsafe { client::write_settings(settings, &pool.pool.settings()) }
    })
}

/// Sets the function told what the requests that take a connection from now
/// on do, instead of the one the pool had (`kmip_options.trace`, or an
/// earlier call of this). Null: nobody is told. It is called on the thread
/// of the pool. A client taken from the pool (`kmip_async_pool_acquire`) keeps the
/// one it had until it is given back.
///
/// This returns without waiting, so the requests sent before it returned
/// may still call the old function. Each of them calls it for the last time
/// before its completion function is called; a request sent after this
/// returned never does. The old function and its `user` can therefore be
/// freed as soon as every request sent before this returned has called its
/// completion function: for one, once `kmip_async_pool_in_flight`, asked
/// after this returned, has said 0. With requests always in flight, keep
/// them until `kmip_async_pool_free` returns, which is always enough once
/// every client taken from the pool was given back. If
/// this fails, the pool goes on with the old function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_set_trace(
    pool_pointer: *const kmip_async_pool,
    trace: kmip_trace_function,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        match client::tracer(trace, user) {
            Some(trace) => pool.pool.set_trace(trace),
            None => pool.pool.clear_trace(),
        }
        Ok(())
    })
}

/// Sets the function asked about the request messages that take a
/// connection from now on, before they leave, instead of the one the pool
/// had (`kmip_options.request_hook`, or an earlier call of this). Null stops
/// asking, and every request is sent as the program wrote it. It is called
/// on the thread of the pool; `kmip_async_request_validate` and
/// `kmip_async_request_preview` call it on their own.
///
/// This returns without waiting, and no request is sent unjudged because of
/// it: one already on a connection is judged by the old function, and one
/// sent after this returned by the new. The old function and its `user` can
/// be freed when those of a trace can (`kmip_async_pool_set_trace`), and not
/// before every `kmip_async_request_validate` and
/// `kmip_async_request_preview` in progress when this returned has returned.
/// If this fails, the pool goes on with the old function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_set_request_hook(
    pool_pointer: *const kmip_async_pool,
    hook: kmip_request_hook,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        match client::request_hook(hook, user) {
            Some(hook) => pool.pool.set_request_hook(hook),
            None => pool.pool.clear_request_hook(),
        }
        Ok(())
    })
}

/// Waits until every request given has been answered and its function has
/// returned, closes the connections and stops the thread. Not to be called
/// on the thread of the pool: from a completion function, a trace function,
/// a request hook or a function of a `kmip_async_transport`; nor from the `close` or
/// the `tls_details` of one on any other thread. It would wait for itself for ever.
/// Null is accepted.
/// `kmip_async_pool_cancel` ends sooner what is not worth waiting for, and
/// `kmip_async_pool_close_now`, called before, what waits for a connection.
///
/// The clients taken from the pool (`kmip_async_pool_acquire`) are closed too: from
/// then on their calls fail with `KMIP_STATUS_CONFIGURATION`, and nothing is
/// sent; so does data in parts. It does not wait for them to be freed: their
/// connections are closed before this returns (so the `close` of a
/// `kmip_async_transport` was called), and the thread ends when the last of them
/// is. Give them back before, for nothing of the pool to be left when this returns.
/// It waits for another thread that is giving one back, or asking what TLS agreed on
/// (`kmip_async_pool_copy_tls_details` of the pool of a client): call it with no lock held
/// that the `close` or the `tls_details` of a `kmip_async_transport` waits for.
/// While they are all its connections, a request that waits for one fails with
/// `KMIP_STATUS_CONFIGURATION`, and is not sent.
///
/// A request a `kmip_async_transport` never answers fails when its time is
/// over (`kmip_async_transport.exchange_timeout_ms`, or that of its
/// `kmip_call`), so this does not wait for ever for it, unless it was given no
/// limit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_free(pool: *mut kmip_async_pool) {
    guard_void(|| {
        if pool.is_null() {
            return;
        }
        // SAFETY: a pool this library returned, freed once (kmipkit.h).
        let shared = unsafe { &*pool };
        if shared.of_client {
            return;
        }
        // Shared until then: the functions it waits for may use the pool.
        shared.in_flight.wait_for_none(&shared.pool);
        shared.pool.close_now();
        // One that began meanwhile, in a client that is kept: no other is sent.
        shared.in_flight.wait_for_none(&shared.pool);
        // What the program still has keeps no connection: its transport may be the
        // program's, which frees it once this returns.
        let kept = shared.in_flight.the_kept();
        kept.iter().for_each(Pool::close_kept);
        // Stops the thread and waits for it.
        // SAFETY: as above, and nobody uses it any more.
        drop(unsafe { Box::from_raw(pool) });
    })
}

// --- A client kept ----------------------------------------------------------------

type ClientCallback =
    unsafe extern "C" fn(*mut c_void, kmip_status, *mut kmip_async_client, *const kmip_error);

/// One connection of an asynchronous pool, kept by the program for several
/// calls: what `kmip_pool_acquire` gives of a pool that blocks. From 1.5.0 on.
pub struct kmip_async_client(kmip_async_pool, Arc<Kept>);

/// Takes a connection of the pool, for several calls that go over the same one:
/// the session of a server that keeps one for each connection, or several
/// requests with nothing of the program's own between them. It returns at once;
/// `completion` is called on the thread of the pool with the client, or with why
/// there is none. If all are in use it waits for one, as long as `pool_wait_ms`
/// says. From 1.5.0 on.
///
/// While it waits it is a request in flight as any other:
/// `kmip_async_pool_cancel` with this `user` ends it, and
/// `kmip_async_pool_free` waits for it. A cancel that comes when the client is on
/// its way does not stop it: `completion` is called once, with the client, which
/// is to be freed.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `completion` is never called,
/// if `pool` or `completion` is null, or if `pool` is the one of a client
/// (`kmip_async_client_pool`), whose only connection is taken.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_acquire(
    pool_pointer: *const kmip_async_pool,
    completion: kmip_async_client_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function: ClientCallback =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        if pool.of_client {
            return Err(Failure::argument(
                "this is the pool of a client, which has its only connection: take another from \
                 the pool the client was taken from",
            ));
        }
        let (thread, runtime) = (Arc::clone(&pool.thread), pool.runtime.clone());
        let (context, in_flight) = (pool.context, Arc::clone(&pool.in_flight));
        pool.spawn(
            Completion::new(function, user),
            async move |client| Ok(client),
            move |completion, taken| match taken {
                Ok(client) => {
                    let pool = Pool::kept(client);
                    let kept = Kept::one_more(&in_flight, &pool);
                    let pool = kmip_async_pool {
                        pool,
                        of_client: true,
                        context,
                        runtime,
                        in_flight,
                        thread,
                    };
                    let client = Box::new(kmip_async_client(pool, kept));
                    let (function, user, _flight) = completion.take();
                    // SAFETY: the function the caller gave, with the user it
                    // gave; the client is the caller's from here.
                    unsafe {
                        function(
                            user,
                            KMIP_STATUS_OK,
                            Box::into_raw(client),
                            std::ptr::null(),
                        )
                    };
                }
                Err(failure) => completion.fail(failure),
            },
        );
        Ok(())
    })
}

/// The pool of one connection that a client is: what every `kmip_async_*`
/// function that takes a pool is given to go through this client. It is the
/// client's, and is not used once the client is freed. Null if `client` is null.
/// From 1.5.0 on.
///
/// - **Its calls go one after the other**, however many are given at once: each
///   waits for the one before, for as long as it takes.
/// - **What is changed on it is its own** (a credential, the settings, the trace,
///   the request hook), and ends when the client is given back. A change made on
///   the pool it was taken from does not reach it.
/// - If its connection is lost, or a call of it is cancelled half way, the next
///   call opens another, as in a pool: what the server kept of the first, such as
///   a session, is gone.
/// - `kmip_async_pool_size` says 1; `kmip_async_pool_idle` 1 and
///   `kmip_async_pool_in_use` 0 while no call of it runs, and the opposite while
///   one does. `kmip_async_pool_in_flight` and `kmip_async_pool_cancel` are of the
///   whole pool, its clients included.
/// - `kmip_async_pool_acquire` refuses it, and `kmip_async_pool_free` does nothing
///   with it: the client is given back with `kmip_async_client_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_client_pool(
    client: *const kmip_async_client,
) -> *const kmip_async_pool {
    guard_value(std::ptr::null(), || {
        // SAFETY: null or a client this library gave (kmipkit.h).
        unsafe { client.as_ref() }.map_or(std::ptr::null(), |client| &raw const client.0)
    })
}

/// Gives a client back to its pool. It does not wait, and may be called from any
/// thread, a completion function included: the calls of the client that are in
/// flight end as they would, and the connection is the pool's again when the last
/// one has. If the pool was freed, the connection was closed with it. Null is
/// accepted. From 1.5.0 on.
///
/// Not to be called from the `tls_details` of a `kmip_async_transport` for the client
/// whose pool is being asked, nor from its `close` for the client being freed: what called
/// that function still uses the client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_client_free(client: *mut kmip_async_client) {
    guard_void(|| {
        if !client.is_null() {
            // SAFETY: a client this library gave, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(client) });
        }
    })
}

// --- A transport of the caller ----------------------------------------------------

/// Where a `kmip_async_transport` gives the answer to one request, at any
/// time and from any thread. The function `exchange` owns it, and gives it
/// back exactly once, with `kmip_async_reply_set` or
/// `kmip_async_reply_fail`, which free it: it must not be used after.
///
/// It does not depend on the pool. If the call is over by then (its time
/// ran out, the pool was freed) the answer is erased and ignored, and the
/// reply is freed as always: a reply must be given even when it is late.
pub struct kmip_async_reply(oneshot::Sender<Answer>);

/// The response message, or why there is none.
type Answer = Result<client::Answered, transport::Error>;

/// Gives the answer, one whole response message in TTLV, and frees `reply`.
/// The bytes are copied before this returns. Without bytes (`data` null) the
/// exchange fails. May be called inside `exchange` itself. Null is accepted
/// as `reply`, and does nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_reply_set(
    reply: *mut kmip_async_reply,
    data: *const u8,
    len: usize,
) {
    guard_void(|| {
        // SAFETY: as the header asks of `reply`, and bytes of the caller.
        unsafe {
            answer(reply, || {
                client::answered(data, len, Limits::default().max_message_size)
                    .ok_or_else(|| client::failed(None))
            })
        };
    })
}

/// Says why there is no answer, and frees `reply`. The call fails with
/// `KMIP_STATUS_CONNECTION` and the pool closes the transport. `message` is
/// copied, and may be null. May be called inside `exchange` itself. Null is
/// accepted as `reply`, and does nothing. If nothing was sent and the
/// connection is as it was, `kmip_async_reply_fail_unsent`; to say another kind
/// of error, `kmip_async_reply_fail_with`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_reply_fail(
    reply: *mut kmip_async_reply,
    message: *const c_char,
) {
    guard_void(|| {
        // SAFETY: null or C text (kmipkit.h).
        let message = unsafe { memory::reason(message) };
        // SAFETY: as the header asks of `reply`.
        unsafe { answer(reply, || Err(client::failed(message))) };
    })
}

/// `kmip_async_reply_fail` with the kind of error the call fails with: what
/// `kmip_reply_fail_with` is for a client, with the same `status`. It frees
/// `reply`. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_reply_fail_with(
    reply: *mut kmip_async_reply,
    status: kmip_status,
    message: *const c_char,
) {
    guard_void(|| {
        // SAFETY: null or C text (kmipkit.h).
        let message = unsafe { memory::reason(message) };
        // SAFETY: as the header asks of `reply`.
        unsafe { answer(reply, || Err(client::failed_with(status, message))) };
    })
}

/// Says that nothing was sent, why, and that the connection is as it was, and
/// frees `reply`: what `kmip_reply_fail_unsent` is for a client. The call fails
/// with `KMIP_STATUS_CONFIGURATION` and the pool keeps the transport. `message`
/// is copied, and may be null. May be called inside `exchange` itself. Null is
/// accepted as `reply`, and does nothing. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_reply_fail_unsent(
    reply: *mut kmip_async_reply,
    message: *const c_char,
) {
    guard_void(|| {
        // SAFETY: null or C text (kmipkit.h).
        let message = unsafe { memory::reason(message) };
        // SAFETY: as the header asks of `reply`.
        unsafe { answer(reply, || Err(client::unsent(message))) };
    })
}

/// # Safety
/// `reply` is null or the one given to `exchange`, not given back yet.
unsafe fn answer(reply: *mut kmip_async_reply, answer: impl FnOnce() -> Answer) {
    if !reply.is_null() {
        // SAFETY: the caller's promise.
        let reply = unsafe { Box::from_raw(reply) };
        if !reply.0.is_closed() {
            // If nobody waits for it any more it comes back, and is erased.
            let _ = reply.0.send(answer());
        }
    }
}

/// A way of the caller's own to carry the messages of an asynchronous pool
/// without blocking a thread: what `kmip_transport` is for a client.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_async_transport {
    /// `sizeof` this structure, from its `_INIT` macro: the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// Given to the functions as their first argument.
    pub user: *mut c_void,
    /// Starts sending one request message (in TTLV, or in `encoding`) and
    /// returns without waiting for the answer: it is called on the thread of the pool, where every
    /// request of the pool advances. The answer is given with
    /// `kmip_async_reply_set`, or the reason there is none with
    /// `kmip_async_reply_fail`: inside this function or later, from any
    /// thread, and exactly once.
    ///
    /// The bytes of the request live only until this function returns: what
    /// is needed later is copied, and erased after, as they can carry a key
    /// or a password. One request is given at a time: the next comes after
    /// the answer to this one. An exchange not answered in 120 seconds, in
    /// `exchange_timeout_ms`, or in the `kmip_call.exchange_timeout_ms` of the call, fails with
    /// `KMIP_STATUS_TIMEOUT`, and the pool closes the transport.
    pub exchange:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut kmip_async_reply)>,
    /// Called once, when the pool will give the transport no more requests:
    /// when an exchange fails, its time runs out or it is cancelled (before the
    /// completion function of that request), since a late answer must not be read as
    /// the answer to the next request; when the pool is freed (before
    /// `kmip_async_pool_free` returns); or by `kmip_async_pool_over` itself
    /// when it fails after taking the transport. An answer that cannot be
    /// read keeps the transport, and so does `kmip_async_reply_fail_unsent`.
    /// It is called on the thread of the pool or on the one that frees or
    /// makes it, and must not wait for a lock that the thread in
    /// `kmip_async_pool_free` holds: that one waits for it. Not called when this structure is
    /// refused (a `size` not set, no `exchange`). A reply not given yet is
    /// still to be given after it. May be null.
    pub close: Option<unsafe extern "C" fn(*mut c_void)>,
    /// As the `encoding` of `kmip_transport`: 0 is TTLV; with JSON or XML
    /// the library translates each message. From 1.4.0 on, as every field
    /// that follows.
    pub encoding: u32,
    /// As the `tls_version` of `kmip_transport`, for
    /// `kmip_async_pool_copy_tls_details`. Null: not TLS, or not said.
    pub tls_version: *const c_char,
    /// As the `tls_cipher_suite` of `kmip_transport`. May be null.
    pub tls_cipher_suite: *const c_char,
    /// As the `tls_group` of `kmip_transport`. May be null.
    pub tls_group: *const c_char,
    /// As the `tls_details` of `kmip_transport`: called each time
    /// `kmip_async_pool_copy_tls_details` asks while no request is under way, on
    /// its thread, and once when the pool is made. As `close`, it must not wait for a
    /// lock that the thread in `kmip_async_pool_free` holds. From 1.5.0 on, as the field
    /// that follows.
    pub tls_details: Option<unsafe extern "C" fn(*mut c_void, *mut kmip_tls_details)>,
    /// Told, before the `exchange` of a call that has a time limit of its own
    /// (`kmip_call.exchange_timeout_ms`), the milliseconds that exchange may
    /// take; negative is no limit. For a transport that passes it on: the pool
    /// ends the exchange by itself when the time is over. It is called on the
    /// thread of the pool, and must not block. May be null.
    pub limit_next_exchange: Option<unsafe extern "C" fn(*mut c_void, i64)>,
    /// How long an exchange may take if its call does not say
    /// (`kmip_call.exchange_timeout_ms`), in milliseconds. 0: the default, 120
    /// seconds. Negative: no limit. From 1.6.0 on.
    pub exchange_timeout_ms: i64,
    /// How long a request waits for the transport while another has it, as
    /// `kmip_options.pool_wait_ms`: 0, until 30 seconds pass without the end of
    /// any; negative, for as long as it takes; `KMIP_NO_WAIT`, not at all. From
    /// 2.0.0 on.
    pub pool_wait_ms: i64,
}

struct Foreign {
    transport: kmip_async_transport,
    carried: Carried,
}

// SAFETY: the header asks for functions, and a `user`, that can be used
// from the thread of the pool and the one that frees it.
unsafe impl Send for Foreign {}

impl AsyncTransport for Foreign {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.carried.encoding)
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        client::tls_now(
            self.transport.tls_details,
            self.transport.user,
            &self.carried.tls,
        )
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) {
        if let Some(function) = self.transport.limit_next_exchange {
            // SAFETY: the function the caller gave, with the user it gave.
            unsafe { function(self.transport.user, client::milliseconds(limit)) };
        }
    }

    fn exchange_timeout(&self) -> Option<Duration> {
        client::wait(self.transport.exchange_timeout_ms)
            .unwrap_or(Some(kmipkit::transport::tls::DEFAULT_EXCHANGE_TIMEOUT))
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(async move { self.exchange_as(request, &Naming::default()).await })
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        Box::pin(self.exchange_as(request, naming))
    }
}

impl Foreign {
    /// One exchange, writing and reading JSON and XML as `naming` says.
    async fn exchange_as(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        let request = self.carried.encoding.write(request, naming)?;
        let (reply, answered) = oneshot::channel();
        if let Some(exchange) = self.transport.exchange {
            let reply = Box::into_raw(Box::new(kmip_async_reply(reply)));
            // SAFETY: the function the caller gave, with the user it
            // gave; the reply is the caller's from here.
            unsafe { exchange(self.transport.user, request.as_ptr(), request.len(), reply) };
        }
        // The client ends it when its time is over (`exchange_timeout` of the
        // trait, or what the call says).
        let answer = answered
            .await
            .unwrap_or_else(|_| Err(client::failed(None)))?;
        // In TTLV, moved out without a copy; the client erases it once read.
        self.carried.read(answer, naming)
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

/// An asynchronous pool of one connection, over a transport of the caller,
/// with its thread. `version` is the version of KMIP to speak
/// (`KMIP_VERSION_*`), or 0 to ask the server which: then `exchange` is
/// called before this returns, and this waits for the answer, which must
/// not need the thread that called this.
///
/// The functions of `transport` and its `user` must stay valid until its
/// `close` was called. The requests of the pool go one after the other.
///
/// The pool cannot open the transport again, and repeats nothing: once an
/// exchange has failed and the transport is closed (its `close`), every
/// later request fails with `KMIP_STATUS_CONNECTION` without sending
/// anything. Make a new pool over a new transport then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_over(
    transport: *const kmip_async_transport,
    version_number: u32,
    pool: *mut *mut kmip_async_pool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        client::place_for(pool)?;
        if transport.is_null() {
            return Err(Failure::argument(
                "a transport with an exchange function is required",
            ));
        }
        // SAFETY: a `kmip_async_transport` of the caller, which starts with
        // its size.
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
        let patience = client::pool_wait(transport.pool_wait_ms);
        let transport = Foreign { transport, carried };
        let version = match version_number {
            0 => None,
            number => Some(client::version(number)?),
        };
        let made = start(async move {
            let connection = match version {
                Some(version) => Pool::over(transport, version),
                None => Pool::negotiate(transport).await?,
            };
            if let Some(patience) = patience {
                connection.set_pool_wait(patience);
            }
            let version = connection.acquire().await?.version();
            Ok((connection, version))
        })?;
        client::hand_over(pool, made)
    })
}

struct Launch<'a> {
    pool: &'a kmip_async_pool,
    request: *const c_void,
    call: *const kmip_call,
    completion: Completion<Callback>,
    /// The payload as the server sent it, not the response structure.
    raw: bool,
}

impl Visitor for Launch<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = self.pool.context;
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let (request, options) =
            unsafe { operations::called::<Rq>(self.request, self.call, context) }?;
        if self.raw {
            self.pool.spawn(
                self.completion,
                async move |mut client| client.send_raw(&request, &options).await,
                Completion::complete_raw,
            );
        } else {
            self.pool.spawn(
                self.completion,
                async move |mut client| client.send_with(&request, &options).await,
                move |completion, result| completion.complete::<Rs>(result, context),
            );
        }
        Ok(())
    }
}

/// Sends the operation `operation` with its request structure without
/// waiting: returns once the request is read, and `completion` is called
/// with `user` on the thread of the pool when the answer arrives. If this
/// call itself fails (a request the library cannot read, no `completion`),
/// nothing is queued nor sent and `completion` is never called. The typed
/// `kmip_async_<operation>` functions of the header call this.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        kmip_async_send_with(
            pool_pointer,
            operation,
            request,
            std::ptr::null(),
            completion,
            user,
            error,
        )
    }
}

/// `kmip_async_send` with what a request is sent with besides its own
/// fields (`kmip_send_with`). `call` null is `kmip_async_send`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send_with(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        launch(
            pool_pointer,
            operation,
            request,
            call,
            completion,
            user,
            false,
            error,
        )
    }
}

/// `kmip_send_raw` without waiting: sends a request as
/// `kmip_async_send_with` does, and `completion` receives the payload of
/// the response as the server sent it, without reading it, as its
/// `response`: a `const kmip_item *` (a *Response Payload* item with its
/// fields) that lives only during the call; `kmip_item_clone` keeps it.
/// Nothing is taken out of the payload or rewritten:
/// `KMIP_UNREADABLE_ATTRIBUTES_KEEP` does not set attributes apart here,
/// whether the call, the pool or its profile says it; the settings of JSON
/// and XML still say how the message is written and read. A refusal of the
/// server is an error as always. `call` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send_raw(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        launch(
            pool_pointer,
            operation,
            request,
            call,
            completion,
            user,
            true,
            error,
        )
    }
}

/// `kmip_send_operation` without waiting: asks for an operation by its number,
/// of a vendor or, from 1.5.0 on, of KMIP, with the fields of `payload` (a
/// *Request Payload* item, which is copied, or null), and `completion` receives the
/// payload of the response as its `response`: a `const kmip_item *` (a
/// *Response Payload* item) that lives only during the call;
/// `kmip_item_clone` keeps it. `call` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send_operation(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    payload: *const kmip_item,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        // SAFETY: the caller's promises, passed on.
        let (payload, options) =
            unsafe { operations::numbered_request(payload, call, pool.context) }?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| client.send_operation(operation, payload, &options).await,
            Completion::complete_raw,
        );
        Ok(())
    })
}

/// `kmip_client_exchange` without waiting: sends a message the program encoded
/// itself, the `message_len` bytes of `message`, which are copied, and
/// `completion` receives the answer in TTLV as its `response`: a
/// `const kmip_bytes *` that lives only during the call. The credentials of the
/// pool are not added, and a refusal of the server is an answer as any other.
/// `call` may be null. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_exchange(
    pool_pointer: *const kmip_async_pool,
    message: *const u8,
    message_len: usize,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        // SAFETY: the caller's promises, passed on.
        let (message, options) =
            unsafe { operations::encoded(message, message_len, call, pool.context) }?;
        let message = kmipkit::Secret::from(message);
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| client.exchange_message(&message, &options).await,
            Completion::complete_encoded,
        );
        Ok(())
    })
}

/// # Safety
/// As the functions above.
#[allow(clippy::too_many_arguments)]
unsafe fn launch(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    raw: bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        operations::dispatch(
            operation,
            Launch {
                pool,
                request,
                call,
                completion: Completion::new(function, user),
                raw,
            },
        )?
    })
}

struct Asking<'a> {
    pool: &'a kmip_async_pool,
    request: *const c_void,
    call: *const kmip_call,
    asked: Asked,
}

impl Visitor for Asking<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = self.pool.context;
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let (request, options) =
            unsafe { operations::called::<Rq>(self.request, self.call, context) }?;
        // The pool knows how its clients check a request: no connection is
        // taken or waited for, and nothing runs on its thread.
        let connections = &self.pool.pool;
        let preview = operations::check(
            self.asked.wants_text(),
            || connections.validate_request(&request, &options),
            || connections.preview_request(&request, &options),
        )?;
        self.asked.answer(preview);
        Ok(())
    }
}

/// # Safety
/// As the two functions below.
unsafe fn ask(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    asked: Asked,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let asked = asked.checked()?;
        let pool = pool(pool_pointer)?;
        operations::dispatch(
            operation,
            Asking {
                pool,
                request,
                call,
                asked,
            },
        )?
    })
}

/// `kmip_request_validate` for a request that would go through the pool,
/// in the version of KMIP the pool speaks. It needs no connection: it
/// neither opens one nor waits for one, sends nothing, and may be called
/// from any thread, a completion function included.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_request_validate(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        ask(
            pool_pointer,
            operation,
            request,
            call,
            Asked::Validity,
            error,
        )
    }
}

/// `kmip_request_preview` for a request that would go through the pool:
/// like `kmip_async_request_validate`, it needs no connection and may be
/// called from any thread, a completion function included.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_request_preview(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    text: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        ask(
            pool_pointer,
            operation,
            request,
            call,
            Asked::Preview(text),
            error,
        )
    }
}

/// `kmip_retire` without waiting: revokes the object `unique_identifier`
/// if it is Active, then destroys it, through a connection of the pool. It
/// returns once its arguments are read, and `completion` is called with
/// `user` on the thread of the pool when the last request is answered: if
/// it went well, its `response` is a `const kmip_destroy_response *`, the
/// response to *Destroy*. Retiring is a convenience of this library over
/// standard operations, not an operation of KMIP: it sends the requests
/// `kmip_retire` says, one after the other on one connection, each in a
/// message of its own (so it cannot be a request of a batch). `state` is
/// the object's state as the program knows it (`KMIP_STATE_*`), or 0 to
/// read it from the server. `reason` stays the caller's, and can be freed
/// once this returns.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and
/// `completion` is never called, if `pool`, `unique_identifier`, `reason`
/// or `completion` is null, `unique_identifier` has no text, or `reason` is
/// not a *Revocation Reason*. A place in a batch (`KMIP_ID_PLACEHOLDER`,
/// `KMIP_ID_INDEX`) names no object here, and ends with
/// `KMIP_STATUS_INVALID_REQUEST`, as in `kmip_retire`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_retire(
    pool_pointer: *const kmip_async_pool,
    unique_identifier: *const kmip_id,
    reason: *const kmip_item,
    state: u32,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::attributes::RevocationReason;
    use kmipkit::protocol::{Enumerated, Item as _};
    use kmipkit::spec::Tag;

    use crate::generated::destroy::kmip_destroy_response;

    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let reason = crate::item::required(reason).map_err(|failure| failure.at("reason"))?;
        let context = pool.context;
        let reason = RevocationReason::decode(reason, Tag::RevocationReason, context.version)
            .map_err(|error| Failure::detailed(&error).at("reason"))?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| {
                let mut call = client.retire(id, reason);
                if state != 0 {
                    call = call.state(Enumerated::from_value(state));
                }
                call.send().await
            },
            move |completion, result| completion.complete::<kmip_destroy_response>(result, context),
        );
        Ok(())
    })
}

/// `kmip_wait_for` without waiting: `value`, `wait` and `call` are its own, and
/// are read before this returns. Each *Poll* takes a connection of the pool, and
/// gives it back before the pause. `completion` is called with `user` on the thread
/// of the pool when the answer comes, or the wait ends: if it went well, its
/// `response` is a `const kmip_poll_response *`.
///
/// `kmip_async_pool_cancel` stops the wait, and closes the connection of a *Poll*
/// under way: it ends with `KMIP_STATUS_CANCELLED` and the value, and `done` has that
/// *Poll*, not sure, for the answer may be lost with it. The `stop` of `wait` is not
/// asked. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_wait_for(
    pool_pointer: *const kmip_async_pool,
    value: *const u8,
    value_len: usize,
    wait: *const kmip_wait,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::generated::poll::kmip_poll_response;

    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let context = pool.context;
        // SAFETY: the caller's promises (kmipkit.h), for each.
        let (told, _) = unsafe { crate::wait::told(value, value_len, wait, call, context) }?;
        pool.spawn_request(
            Completion::new(function, user),
            async move |connections, mut cancelled| {
                let value = told.value.clone();
                let wait = crate::wait::waiting!(connections, told);
                let doubt = wait.doubt();
                match until(wait.send(), &mut cancelled).await {
                    Some(answer) => answer.map_err(Failure::from),
                    None => Err(Failure::Stopped(doubt.cancelled(value))),
                }
            },
            move |completion, result| completion.complete::<kmip_poll_response>(result, context),
        );
        Ok(())
    })
}

/// `kmip_encapsulate_aes_key` without blocking, over one connection of the pool. The
/// `response` of `completion` is a `const kmip_shared_key *`, lent for the call. One that is
/// cancelled half way leaves in the server what it had made, whose names begin with
/// `kmipkit-kem-`. From 2.0.0 on.
///
/// # Safety
/// As `kmip_encapsulate_aes_key`; `pool` is null or a pool of the caller.
#[allow(clippy::too_many_arguments)] // Each is said by the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_encapsulate_aes_key(
    pool_pointer: *const kmip_async_pool,
    public_key: *const kmip_id,
    bits: i32,
    information: *const u8,
    information_len: usize,
    usage: u32,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        let (key, context) = ((public_key, "public_key"), pool(pool_pointer)?.context);
        let info = (information, information_len);
        let told = crate::kem::told(key, None, bits, info, usage, call, context)?;
        spawn_shared_key(pool_pointer, told, completion, user)
    })
}

/// `kmip_decapsulate_aes_key` without blocking, as `kmip_async_encapsulate_aes_key`. From
/// 2.0.0 on.
///
/// # Safety
/// As `kmip_decapsulate_aes_key`; `pool` is null or a pool of the caller.
#[allow(clippy::too_many_arguments)] // Each is said by the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_decapsulate_aes_key(
    pool_pointer: *const kmip_async_pool,
    private_key: *const kmip_id,
    encapsulated: *const u8,
    encapsulated_len: usize,
    bits: i32,
    information: *const u8,
    information_len: usize,
    usage: u32,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        let (info, sent) = (
            (information, information_len),
            (encapsulated, encapsulated_len),
        );
        let (key, context) = ((private_key, "private_key"), pool(pool_pointer)?.context);
        let told = crate::kem::told(key, Some(sent), bits, info, usage, call, context)?;
        spawn_shared_key(pool_pointer, told, completion, user)
    })
}

fn spawn_shared_key(
    pool_pointer: *const kmip_async_pool,
    told: crate::kem::Told,
    completion: kmip_completion,
    user: *mut c_void,
) -> Result<(), Failure> {
    let pool = pool(pool_pointer)?;
    let function =
        completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
    let context = pool.context;
    pool.spawn(
        Completion::new(function, user),
        async move |mut client| crate::kem::asked!(client, told).await,
        move |completion, made| completion.complete::<crate::kem::kmip_shared_key>(made, context),
    );
    Ok(())
}

/// Data that goes to the server in several requests without blocking: made by
/// `kmip_async_parts_new`, and freed with `kmip_async_parts_free`. From 2.0.0 on.
pub struct kmip_async_parts {
    stream: Arc<tokio::sync::Mutex<Box<dyn crate::parts::Stream>>>,
    /// Whether they take more: false once something could not be added.
    open: Arc<AtomicBool>,
    operation: kmipkit::spec::Operation,
    /// The client, shared: it goes back to its pool when both are freed.
    pool: kmip_async_pool,
    #[expect(dead_code, reason = "the client is known while it lives")]
    kept: Arc<Kept>,
}

/// `kmip_parts_new` without blocking, over a client of the pool (`kmip_async_pool_acquire`),
/// so that every part goes through one connection. Nothing is sent yet.
/// `kmip_async_encrypt_parts` and the like are this with the types of each.
///
/// Each part has its completion: the next is added when the one before has ended, from
/// the completion function itself if that is wanted. The client and the parts are freed
/// in any order, and the connection goes back to its pool when both are. A part that is
/// cancelled (`kmip_async_pool_cancel`), at any moment, closes the parts. From 2.0.0 on.
///
/// Fails, and sends nothing, if the data cannot go in parts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_new(
    client: *const kmip_async_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    parts: *mut *mut kmip_async_parts,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client this library gave (kmipkit.h).
        let client = unsafe { client.as_ref() };
        let kmip_async_client(of, kept) =
            client.ok_or_else(|| Failure::argument("client is required"))?;
        if parts.is_null() {
            return Err(Failure::argument("parts is required"));
        }
        // SAFETY: the caller's promises (kmipkit.h).
        let stream = unsafe { crate::parts::stream(operation, request, call, of.context) }?;
        let made = kmip_async_parts {
            operation: stream.operation(),
            stream: Arc::new(tokio::sync::Mutex::new(stream)),
            open: Arc::new(AtomicBool::new(true)),
            pool: kmip_async_pool {
                thread: Arc::clone(&of.thread),
                pool: of.pool.clone(),
                of_client: true,
                context: of.context,
                runtime: of.runtime.clone(),
                in_flight: Arc::clone(&of.in_flight),
            },
            kept: Arc::clone(kept),
        };
        // SAFETY: a place of the caller.
        unsafe { parts.write(Box::into_raw(Box::new(made))) };
        Ok(())
    })
}

/// The stream of some parts, for one of them. Unless it ends well the stream takes no more:
/// if it fails, if it is cancelled, and if it never begins.
struct Part {
    stream: tokio::sync::OwnedMutexGuard<Box<dyn crate::parts::Stream>>,
    open: Arc<AtomicBool>,
    well: bool,
}

impl Part {
    fn ends<T>(&mut self, done: Result<T, Error>) -> Result<T, Error> {
        self.well = done.is_ok();
        done
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.well {
            self.open.store(false, Ordering::Release);
            self.stream.close();
        }
    }
}

/// The parts of the caller, for a part more, if no other is under way.
fn next_part<'a>(parts: *const kmip_async_parts) -> Result<(&'a kmip_async_parts, Part), Failure> {
    // SAFETY: null or parts this library gave (kmipkit.h).
    let parts = unsafe { parts.as_ref() };
    let parts = parts.ok_or_else(|| Failure::argument("parts is required"))?;
    if !parts.open.load(Ordering::Acquire) {
        return Err(Error::Closed.into());
    }
    let stream = Arc::clone(&parts.stream).try_lock_owned();
    let stream = stream.map_err(|_| {
        Failure::argument(
            "the part before is still under way, so this one did not go in and the parts are \
             closed: add each when the one before ends",
        )
    })?;
    let part = Part {
        stream,
        open: Arc::clone(&parts.open),
        well: false,
    };
    Ok((parts, part))
}

/// What was to be added did not go in: with the rest, the result would be of other data.
fn shut<T>(parts: *const kmip_async_parts, added: Result<T, Failure>) -> Result<T, Failure> {
    // SAFETY: null or parts this library gave (kmipkit.h).
    if let (Err(_), Some(parts)) = (&added, unsafe { parts.as_ref() }) {
        parts.open.store(false, Ordering::Release);
    }
    added
}

/// The end of a part that was cancelled: it says to begin again, as any other failure.
fn cancelled(operation: kmipkit::spec::Operation, failure: Failure) -> Failure {
    let Failure::Cancelled { sent } = failure else {
        return failure;
    };
    let message = match operation {
        kmipkit::spec::Operation::Decrypt => {
            "the data in parts was cancelled: all the plaintext that was given is not to be used. \
             Begin again with the first part"
        }
        _ => "the data in parts was cancelled: begin again with the first part",
    };
    let kind = kmipkit::client::ErrorKind::Refused;
    let error = Error::Stopped(kind, "the program cancelled the part".into());
    let mut of = kmipkit::client::Interrupted::new(operation, message, error);
    if sent {
        let mut done = kmipkit::client::Done::new(operation);
        done.sure = false;
        of.done.push(done);
    }
    Failure::Stopped(of.into())
}

/// `kmip_parts_add` without blocking. The data is copied. The `response` of `completion`
/// is a `const kmip_bytes *` that lives only during the call: what the server gave for
/// the part before, often nothing. A *Decrypt* is refused:
/// `kmip_async_decrypt_parts_add`. From 2.0.0 on.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `completion` is never called, if the
/// part before has not ended. **Whatever does not go in closes the parts**: this, a failure,
/// and a part that is cancelled, also before it begins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_add(
    parts: *const kmip_async_parts,
    data: *const u8,
    len: usize,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || {
        shut(parts, unsafe {
            add_part(parts, (data, len), false, (completion, user))
        })
    })
}

/// `kmip_async_parts_add` of a *Decrypt*. **Nothing says yet that the plaintext is
/// right**, as `kmip_decrypt_parts_add` says. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_decrypt_parts_add(
    parts: *const kmip_async_parts,
    data: *const u8,
    len: usize,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || {
        shut(parts, unsafe {
            add_part(parts, (data, len), true, (completion, user))
        })
    })
}

/// # Safety
/// `parts` is null or parts of the caller; `data` points to so many bytes.
unsafe fn add_part(
    parts: *const kmip_async_parts,
    (data, len): (*const u8, usize),
    unverified: bool,
    (completion, user): (kmip_completion, *mut c_void),
) -> Result<(), Failure> {
    let function =
        completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
    // SAFETY: the caller's promise.
    let data = unsafe { (kmip_bytes { data, len }).lent() }?.unwrap_or_default();
    let data = kmipkit::Secret::new(data.to_vec());
    let (parts, mut part) = next_part(parts)?;
    let operation = parts.operation;
    crate::parts::check_piece(operation, unverified)?;
    parts.pool.spawn(
        Completion::new(function, user),
        async move |mut client| {
            let given = part.stream.add_async(&mut client, &data).await;
            part.ends(given)
        },
        move |completion, given| {
            let given = given.map_err(|failure| cancelled(operation, failure));
            completion.complete_encoded(given.map(kmipkit::Secret::new));
        },
    );
    Ok(())
}

/// `kmip_parts_add_file` without blocking: the file is read on another thread. The
/// `response` of `completion` is a `const kmip_bytes *` with nothing. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_add_file(
    parts: *const kmip_async_parts,
    path: *const c_char,
    part_size: usize,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let added = (|| {
            let function =
                completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
            // SAFETY: the caller's promise (kmipkit.h).
            let path = unsafe { memory::text(path) }.map_err(|failure| failure.at("path"))?;
            let path = path.ok_or_else(|| Failure::argument("path is required"))?;
            let path = std::path::PathBuf::from(path);
            let (parts, mut part) = next_part(parts)?;
            let operation = parts.operation;
            let size = crate::parts::file_size(operation, part_size)?;
            parts.pool.spawn(
                Completion::new(function, user),
                async move |mut client| {
                    let read = part.stream.add_file_async(&mut client, &path, size).await;
                    part.ends(read)
                },
                move |completion, read| {
                    let read = read.map_err(|failure| cancelled(operation, failure));
                    completion.complete_encoded(read.map(|()| kmipkit::Secret::default()));
                },
            );
            Ok(())
        })();
        shut(parts, added)
    })
}

/// `kmip_parts_finish` without blocking: the `response` of `completion` is the response
/// structure of the operation, lent for the call. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_finish(
    parts: *const kmip_async_parts,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let (parts, mut part) = next_part(parts)?;
        let operation = parts.operation;
        let context = parts.pool.context;
        parts.pool.spawn(
            Completion::new(function, user),
            async move |mut client| {
                let end = part.stream.finish_async(&mut client).await;
                part.ends(end)
            },
            move |completion, given| match given {
                Ok(give) => give(completion, context),
                Err(failure) => completion.fail(cancelled(operation, failure)),
            },
        );
        Ok(())
    })
}

/// `kmip_parts_close` of these: from any thread, and also with a part under way, which ends as
/// it would. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_close(parts: *const kmip_async_parts) {
    guard_void(|| {
        let _ = shut(parts, Err::<(), _>(Failure::Library(Error::Closed)));
    })
}

/// Frees the parts, finished or not, before or after their client. It does not wait: a
/// part under way ends as it would. Null is accepted. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_parts_free(parts: *mut kmip_async_parts) {
    guard_void(|| {
        if !parts.is_null() {
            // SAFETY: parts this library gave, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(parts) });
        }
    })
}

/// `kmip_plan_purge` without waiting: `unique_identifier`, `reason` and `call` are
/// its own, and are read before this returns. `completion` is called with `user` on
/// the thread of the pool: if it went well, its `response` is a
/// `const kmip_purge_plan *`, lent for the call. Copy its `plan` to purge with it. From
/// 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_plan_purge(
    pool_pointer: *const kmip_async_pool,
    unique_identifier: *const kmip_id,
    reason: *const kmip_item,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let context = pool.context;
        // SAFETY: the caller's promises (kmipkit.h), for each.
        let (id, reason) = unsafe { crate::purge::asked(unique_identifier, reason, context) }?;
        let options = unsafe { kmip_call::read(call, context) }?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| client.plan_purge_with(id, reason, &options).await,
            move |completion, result| {
                completion.complete::<kmip_purge_plan>(result, context);
            },
        );
        Ok(())
    })
}

/// `kmip_purge` without waiting: `plan` and `call` are its own, and are read before
/// this returns. Its requests go one after the other on one connection. `completion`
/// is called with `user` on the thread of the pool: if it went well, its `response` is
/// a `const kmip_purged *`, lent for the call.
///
/// `kmip_async_pool_cancel` stops it: no other step is sent, and it ends with
/// `KMIP_STATUS_CANCELLED`. If one had been sent the error has `interrupted`, and
/// `done` has what was done, with the one under way not sure. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_purge(
    pool_pointer: *const kmip_async_pool,
    plan: *const kmip_purge_plan,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let context = pool.context;
        // SAFETY: the caller's promises (kmipkit.h), for each.
        let plan = unsafe { crate::purge::planned(plan, context) }?;
        let options = unsafe { kmip_call::read(call, context) }?;
        pool.spawn_request(
            Completion::new(function, user),
            async move |connections, mut cancelled| {
                let mut client = match until(connections.acquire(), &mut cancelled).await {
                    Some(client) => client?,
                    None => return Err(Failure::Cancelled { sent: false }),
                };
                let sent = client.watch_sent();
                let purging = kmipkit::client::Purging::default();
                match until(client.purge_told(&plan, &options, &purging), &mut cancelled).await {
                    Some(done) => done.map_err(Failure::from),
                    None => Err(half_way(
                        purging.cancelled(&plan),
                        sent.load(Ordering::Relaxed),
                    )),
                }
            },
            move |completion, result| {
                completion.complete::<kmip_purged>(result, context);
            },
        );
        Ok(())
    })
}

/// `kmip_rotate_key` without waiting: `key` and `call` are its own, and are read before
/// this returns. Its requests go one after the other on one connection. `completion` is
/// called with `user` on the thread of the pool: if it went well, its `response` is a
/// `const kmip_rotated_key *`, lent for the call.
///
/// `kmip_async_pool_cancel` stops it: no other request is sent, and it ends with
/// `KMIP_STATUS_CANCELLED`. If the *Re-key* had been sent the error has `interrupted`, and
/// its text says how to know whether there is a new key. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_rotate_key(
    pool_pointer: *const kmip_async_pool,
    key: *const kmip_id,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let context = pool.context;
        let key = get::given_id(key, "key")?;
        // SAFETY: the caller's promise (kmipkit.h).
        let options = unsafe { kmip_call::read(call, context) }?;
        pool.spawn_request(
            Completion::new(function, user),
            async move |connections, mut cancelled| {
                let mut client = match until(connections.acquire(), &mut cancelled).await {
                    Some(client) => client?,
                    None => return Err(Failure::Cancelled { sent: false }),
                };
                let sent = client.watch_sent();
                let rotating = kmipkit::client::Rotating::default();
                let call = client.rotate_key(key).options(options).told(&rotating);
                match until(call.send(), &mut cancelled).await {
                    Some(done) => done.map_err(Failure::from),
                    None => Err(half_way(rotating.cancelled(), sent.load(Ordering::Relaxed))),
                }
            },
            move |completion, result| {
                let result = result.and_then(crate::rotate::held);
                completion.complete::<crate::rotate::kmip_rotated_key>(result, context);
            },
        );
        Ok(())
    })
}

/// `kmip_profile_detect` without waiting: asks the server what it is
/// (*Query* with *Query Server Information*) and which profile there is for
/// it, through a connection of the pool. It returns at once, and
/// `completion` is called with `user` on the thread of the pool when the
/// answer arrives: if it went well, its `response` is a
/// `const kmip_detected *`, lent for the call as a response structure is
/// (the profiles it gives live as long as the program; what else is kept is
/// copied, and it is not freed). Only a suggestion: the pool goes on as it
/// was, and the program decides whether to make another with the profile.
/// A refusal of *Query*, or an answer that cannot be read, is the error the
/// function receives.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and
/// `completion` is never called, if `pool` or `completion` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_detect_profile(
    pool_pointer: *const kmip_async_pool,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| client.detect_profile().await,
            Completion::complete_detected,
        );
        Ok(())
    })
}

/// `kmip_post_quantum_readiness` without waiting, through a connection of the pool. It
/// returns at once, and `completion` is called with `user` on the thread of the pool: if
/// it went well, its `response` is a `const kmip_readiness *`, lent for the call as a
/// response structure is, which `kmip_readiness_answer` and
/// `kmip_readiness_explanation` read. From 2.0.0 on.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and `completion` is never
/// called, if `pool` or `completion` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_post_quantum_readiness(
    pool_pointer: *const kmip_async_pool,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| client.post_quantum_readiness().await,
            Completion::complete_readiness,
        );
        Ok(())
    })
}

/// An empty batch to send through the pool with `kmip_async_batch_send`,
/// filled like any other. Null if `pool` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_batch_new(
    pool_pointer: *const kmip_async_pool,
) -> *mut kmip_batch {
    guard_value(std::ptr::null_mut(), || match pool(pool_pointer) {
        Ok(pool) => {
            let mut batch = kmip_batch::new(std::ptr::null_mut(), pool.context);
            batch.pool = pool.in_flight.pool;
            Box::into_raw(Box::new(batch))
        }
        Err(_) => std::ptr::null_mut(),
    })
}

type BatchCallback =
    unsafe extern "C" fn(*mut c_void, kmip_status, *const kmip_batch_results, *const kmip_error);

/// Sends a batch without waiting; `completion` is called with its results
/// on the thread of the pool. The batch can be freed at once. It is sent once;
/// if the error says that nothing was sent (`kmip_error_nothing_was_sent`), it is
/// as it was when `completion` is called, and can be sent again. Until then it
/// cannot be changed.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, sends nothing and leaves the
/// batch as it was if it was made for a client (`kmip_batch_new`) or for
/// another pool, whose server may be another (a client taken from a pool and the pool
/// are one); and with
/// `KMIP_STATUS_INVALID_REQUEST` if it has no request, or was sent already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_batch_send(
    pool_pointer: *const kmip_async_pool,
    batch_pointer: *mut kmip_batch,
    completion: kmip_batch_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let batch = batch::batch(batch_pointer)?;
        let function: BatchCallback =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        if !batch.client.is_null() {
            return Err(Failure::argument(
                "the batch was made for a client: send it with kmip_batch_send",
            ));
        }
        if batch.context.version != pool.context.version {
            return Err(Failure::argument(format!(
                "the batch was made for a pool of KMIP {}, and this one speaks {}",
                batch.context.version, pool.context.version
            )));
        }
        if batch.pool != pool.in_flight.pool {
            return Err(Failure::argument(
                "the batch was made for another pool: send it with that one, or with a client \
                 taken from it",
            ));
        }
        batch.can_be_sent()?;
        let mut sending = batch.sending()?;
        pool.spawn(
            Completion::new(function, user),
            async move |mut client| {
                let results = client.send_requests(sending.requests()).await?;
                Ok(sending.results(results))
            },
            |completion, sent| match sent {
                Ok(results) => {
                    let (function, user, _flight) = completion.take();
                    // SAFETY: the function the caller gave, with the user
                    // it gave; the results live until it returns.
                    unsafe { function(user, KMIP_STATUS_OK, &results, std::ptr::null()) };
                }
                Err(failure) => completion.fail(failure),
            },
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::status::KMIP_STATUS_INTERNAL;

    static STATUS: AtomicU32 = AtomicU32::new(u32::MAX);

    /// A pool with its thread, over a transport that is not used.
    fn idle(version: Version) -> kmip_async_pool {
        struct Unused;
        impl AsyncTransport for Unused {
            fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
                unreachable!("nothing is sent")
            }
        }
        let connections = Pool::over(Unused, version);
        start(async move { Ok((connections, version)) }).unwrap()
    }

    /// The functions a pool waits for before it is freed may use it. Under
    /// Miri (`cargo +nightly miri test -p kmipkit-ffi --lib being_freed`), also
    /// that nothing else owns the pool meanwhile.
    #[test]
    fn a_pool_is_used_while_it_waits_for_being_freed() {
        let pool = Box::into_raw(Box::new(idle(Version::V2_1)));
        // SAFETY: the pool just made, alive until it is freed below.
        let (flight, _) = unsafe { &*pool }.in_flight.one_more(std::ptr::null_mut());
        let shared = std::sync::atomic::AtomicPtr::new(pool);
        let function = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(50));
            // SAFETY: the pool is not freed while this holds its flight.
            let count = unsafe { kmip_async_pool_in_flight(shared.into_inner()) };
            drop(flight);
            count
        });
        // SAFETY: made above, freed once.
        unsafe { kmip_async_pool_free(pool) };
        assert_eq!(function.join().unwrap(), 1);
    }

    /// A client and its data in parts have one connection: counted as two, a pool of two
    /// that is being freed would turn away who waits for the other one.
    #[test]
    fn a_client_and_its_parts_are_one() {
        use crate::item::{kmip_item_add, kmip_item_enumeration, kmip_item_free};
        use kmipkit::spec::{Enumeration as _, HashingAlgorithm, Operation, Tag};

        let pool = idle(Version::V2_1);
        let in_flight = Arc::clone(&pool.in_flight);
        let count = || in_flight.requests().kept.len();
        let kept = Kept::one_more(&in_flight, &pool.pool);
        let client = Box::into_raw(Box::new(kmip_async_client(pool, kept)));
        let mut parts = std::ptr::null_mut();
        let none = std::ptr::null_mut();
        // SAFETY: all that is given is made here, and freed once.
        unsafe {
            let sha256 = crate::item::kmip_item_structure(Tag::CryptographicParameters.value());
            let (tag, value) = (Tag::HashingAlgorithm, HashingAlgorithm::Sha256);
            assert!(kmip_item_add(
                sha256,
                kmip_item_enumeration(tag.value(), value.value())
            ));
            let mut request = crate::generated::hash::kmip_hash_request::empty();
            request.size = size_of_val(&request);
            request.cryptographic_parameters = sha256;
            let (hash, request) = (Operation::Hash.value(), (&raw const request).cast());
            let made =
                kmip_async_parts_new(client, hash, request, std::ptr::null(), &mut parts, none);
            assert_eq!((made, count()), (KMIP_STATUS_OK, 1));
            kmip_item_free(sha256);
            kmip_async_client_free(client);
            assert_eq!(count(), 1);
            kmip_async_parts_free(parts);
        }
        assert_eq!(count(), 0);
    }

    /// A defect is said as one, and not as a mistake of the caller after
    /// which nothing was sent.
    #[test]
    fn a_pool_whose_start_panics_is_internal() {
        let failure = start(async { panic!("a test") }).err().unwrap();
        assert!(matches!(failure, Failure::Panicked), "{failure:?}");
    }

    /// Only a batch made for the pool is sent: another may be of another
    /// server, and of another version, by whose rules what it has was read.
    #[test]
    fn a_batch_of_another_is_refused_and_kept() {
        unsafe extern "C" fn never(
            _: *mut c_void,
            _: kmip_status,
            _: *const kmip_batch_results,
            _: *const kmip_error,
        ) {
            unreachable!("nothing is sent");
        }
        let pool = idle(Version::V3_0);
        let null = std::ptr::null_mut();
        for (client, version, why) in [
            (std::ptr::dangling_mut(), Version::V3_0, "kmip_batch_send"),
            (null, Version::V2_1, "KMIP 2.1"),
            (null, Version::V3_0, "another pool"),
        ] {
            let mut batch = kmip_batch::new(client, Context { version });
            let mut error = std::ptr::null_mut();
            // SAFETY: the pool, the batch and the place for the error are here.
            unsafe {
                let status =
                    kmip_async_batch_send(&pool, &mut batch, Some(never), null.cast(), &mut error);
                assert_eq!(status, crate::status::KMIP_STATUS_INVALID_ARGUMENT);
                let message = crate::status::kmip_error_message(error);
                let message = std::ffi::CStr::from_ptr(message).to_str().unwrap();
                assert!(message.contains(why), "{message}");
                crate::status::kmip_error_free(error);
            }
            // Left as it was: not sent.
            // SAFETY: a batch, and no place for the error.
            let kept = unsafe {
                crate::batch::kmip_batch_set_any_order(&mut batch, true, std::ptr::null_mut())
            };
            assert_eq!(kept, KMIP_STATUS_OK);
        }
    }

    unsafe extern "C" fn record(
        _user: *mut c_void,
        status: kmip_status,
        response: *const c_void,
        error: *const kmip_error,
    ) {
        assert!(response.is_null());
        // SAFETY: the error the completion was called with.
        let message = unsafe { crate::status::kmip_error_message(error) };
        assert!(!message.is_null());
        STATUS.store(status, Ordering::SeqCst);
    }

    /// A completion its task drops without calling it (a panic of the
    /// library, which the runtime catches) is called with
    /// `KMIP_STATUS_INTERNAL`, and the request leaves the count in flight
    /// after that call; one never queued is not called.
    #[test]
    fn a_lost_completion_is_called_with_internal() {
        let in_flight = Arc::new(InFlight::default());
        drop(Completion::<Callback>::new(record, std::ptr::null_mut()));
        assert_eq!(STATUS.load(Ordering::SeqCst), u32::MAX);
        let null = std::ptr::null_mut();
        let (flight, _) = in_flight.one_more(null);
        let completion = Completion::<Callback>::new(record, null).armed(flight);
        assert_eq!(in_flight.count(), 1);
        drop(completion);
        assert_eq!(STATUS.load(Ordering::SeqCst), KMIP_STATUS_INTERNAL);
        assert_eq!(in_flight.count(), 0);
    }
}

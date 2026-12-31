//! Waiting for the answer of a request the server performs asynchronously: a
//! convenience of this library over *Poll*, not an operation of its own.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::of_several;
use crate::client::interrupted::{Done, Interrupted};
use crate::client::{CallOptions, Client, Error, ErrorKind, HeaderFields, Pool, Settings, core};
use crate::protocol;
use crate::protocol::operations::{PollRequest, PollResponse};
use crate::spec::{Operation, ResultReason, Tag};
use crate::transport;

/// The first pause between two *Poll*s, and the longest, unless
/// [`WaitFor::every`] says one.
const FIRST_PAUSE: Duration = Duration::from_millis(200);
const LONGEST_PAUSE: Duration = Duration::from_secs(5);
/// How long without any answer before a wait gives up ([`WaitFor::silence`]).
const SILENCE: Duration = Duration::from_secs(60);
/// What a *Poll* needs at least, besides as long as the one before took. With less left
/// none begins: it would end for lack of time, and say of a server that answers that
/// its answer was lost, or that there is no connection.
const LEAST: Duration = Duration::from_millis(10);
/// The room that is left for the last *Poll*, besides twice what the one before took: for
/// a machine that stops a while. Never more than a quarter of the whole time.
const SPARE: Duration = Duration::from_millis(100);
/// How often a pause asks whether to stop ([`WaitFor::stop`]).
const STEP: Duration = Duration::from_millis(100);

/// What the documentation of the four says.
macro_rules! wait_for {
    ($(#[$more:meta])* [$($borrowed:tt)+] $client:ty, $waiting:ident) => {
        impl $client {
            /// Waits for the answer of a request the server performs
            /// asynchronously: `value` is what [`Error::Pending`] gave, and `up_to`
            /// how long all of it may take, `None` for no limit.
            ///
            /// It sends *Poll* until the server has the answer, with a pause of 200 ms
            /// that doubles up to 5 s ([`every`](WaitFor::every)), and gives what
            /// *Poll* gives: `response::<CreateResponse>(version)` reads it. A
            /// `Duration::ZERO` is one *Poll*, with the limits of the connection.
            /// A convenience of this library over standard operations.
            ///
            /// **Every error has the value**, to wait again with. If the time ends
            /// and the server still said that it is not done, it is
            /// [`Error::Pending`]: nothing is lost. If a *Poll* may have reached the
            /// server and its answer did not come, it is [`Error::Interrupted`]: the
            /// answer may have been lost with it, and it is never told as pending. No
            /// *Poll* is sent again by [`Retry`](crate::client::Retry).
            ///
            /// `up_to` covers opening a connection, each *Poll* and the pauses, the last
            /// of which is shorter so that the last *Poll* fits.
            /// Only finding the addresses of the host may pass it in the
            /// synchronous client: the system gives no way to limit it.
            ///
            $(#[$more])*
            ///
            /// From 2.0.0 on.
            pub fn wait_for(
                $($borrowed)+ self,
                value: impl Into<Vec<u8>>,
                up_to: impl Into<Option<Duration>>,
            ) -> $waiting<'_, Self> {
                $waiting {
                    of: self,
                    wait: Wait::new(value.into(), up_to.into()),
                    stop: None,
                }
            }
        }
    };
}

wait_for!(
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use std::time::Duration;
    /// use kmipkit::protocol::operations::{CreateResponse, KeyPurpose};
    /// use kmipkit::spec::AsynchronousIndicator;
    /// use kmipkit::Error;
    ///
    /// let asked = client
    ///     .create_aes_key(256, KeyPurpose::Encrypt)?
    ///     .name("backups")
    ///     .asynchronous(AsynchronousIndicator::Optional)
    ///     .send();
    /// let created = match asked {
    ///     Err(Error::Pending(value)) => client
    ///         .wait_for(value, Duration::from_secs(60))
    ///         .send()?
    ///         .response::<CreateResponse>(client.version())
    ///         .map_err(Error::InvalidResponse)?,
    ///     answered => answered?,
    /// };
    /// # let _ = created;
    /// # Ok(())
    /// # }
    /// ```
    [&mut] Client, WaitFor
);
wait_for!(
    /// The pool lends a client for each *Poll*, and has it back in the pauses.
    [&] Pool, PoolWaitFor
);
#[cfg(feature = "tokio")]
wait_for!(
    /// To stop waiting, drop the future: nothing more is sent, and the program has the
    /// value. If a *Poll* was under way, the answer may be lost with it.
    [&mut] crate::aio::Client, WaitFor
);
#[cfg(feature = "tokio")]
wait_for!(
    /// The pool lends a client for each *Poll*, and has it back in the pauses. To
    /// stop waiting, drop the future: nothing more is sent, and the program has the value.
    /// If a *Poll* was under way, the answer may be lost with it.
    [&] crate::aio::Pool, PoolWaitFor
);

/// Waiting for a deferred answer with one client ([`Client::wait_for`]). Nothing
/// is sent until [`send`](WaitFor::send). From 2.0.0 on.
#[must_use = "it does not wait until it is sent"]
pub struct WaitFor<'c, C = Client, S = fn() -> bool> {
    of: &'c mut C,
    wait: Wait,
    stop: Option<S>,
}

/// Waiting for a deferred answer with the clients of a pool ([`Pool::wait_for`]).
/// Nothing is sent until [`send`](PoolWaitFor::send). From 2.0.0 on.
#[must_use = "it does not wait until it is sent"]
pub struct PoolWaitFor<'p, P = Pool, S = fn() -> bool> {
    of: &'p P,
    wait: Wait,
    stop: Option<S>,
}

/// What both can be told.
macro_rules! told {
    ($waiting:ident) => {
        impl<C, S> $waiting<'_, C, S> {
            /// How long the pause between two *Poll*s is, always the same. By
            /// default 200 ms, doubling up to 5 s.
            pub fn every(mut self, pause: Duration) -> Self {
                self.wait.every = Some(pause);
                self
            }

            /// How long without any answer of the server before it gives up,
            /// counted from the last one: 60 seconds by default, `None` for ever.
            /// A pause that is longer does not end the wait: the next *Poll* is sent.
            pub fn silence(mut self, silence: impl Into<Option<Duration>>) -> Self {
                self.wait.silence = silence.into();
                self
            }

            /// How long each *Poll* may take, instead of the limit of the
            /// connection ([`Call::timeout`](crate::client::Call::timeout)).
            pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
                self.wait.options.timeout = Some(timeout);
                self
            }

            /// The settings of each *Poll*, before those of the connection.
            pub fn settings(mut self, settings: Settings) -> Self {
                self.wait.options.settings = settings;
                self
            }

            /// The *Client Correlation Value* of each *Poll*.
            pub fn client_correlation_value(mut self, value: impl Into<String>) -> Self {
                self.wait.options.client_correlation_value = Some(value.into());
                self
            }

            /// Fields of the header of each *Poll*, before those of the
            /// connection.
            pub fn header_fields(mut self, fields: HeaderFields) -> Self {
                self.wait.options.header_fields = fields;
                self
            }

            /// What each *Poll* is sent with: for the C library. What is of one
            /// request alone is refused.
            #[doc(hidden)]
            pub fn options(mut self, options: CallOptions) -> Self {
                self.wait.options = options;
                self
            }

            /// What to ask if the answer may be lost, once this is dropped: for the C
            /// library.
            #[doc(hidden)]
            pub fn doubt(&self) -> Doubt {
                self.wait.doubt.clone()
            }
        }
    };
}

told!(WaitFor);
told!(PoolWaitFor);

/// What may stop a synchronous wait from outside.
macro_rules! stopped_by {
    ($waiting:ident<$lifetime:lifetime, $of:ty>) => {
        impl<$lifetime, S> $waiting<$lifetime, $of, S> {
            /// Stops waiting when `stop` says true: it is asked before each *Poll*
            /// and at least every 100 ms of a pause, on this thread. A *Poll* under
            /// way ends by its own limit. The error is
            /// [`Error::Interrupted`], with the value.
            pub fn stop<F: FnMut() -> bool>(self, stop: F) -> $waiting<$lifetime, $of, F> {
                $waiting {
                    of: self.of,
                    wait: self.wait,
                    stop: Some(stop),
                }
            }
        }
    };
}

stopped_by!(WaitFor<'c, Client>);
stopped_by!(PoolWaitFor<'p, Pool>);

impl<S: FnMut() -> bool> WaitFor<'_, Client, S> {
    /// Waits, and returns the answer.
    pub fn send(self) -> Result<PollResponse, Error> {
        let (client, stop) = (self.of, self.stop);
        self.wait.blocking(stop, |request, options, _| {
            Ok((Instant::now(), client.send_with(request, options)))
        })
    }
}

impl<S: FnMut() -> bool> PoolWaitFor<'_, Pool, S> {
    /// Waits, and returns the answer.
    pub fn send(self) -> Result<PollResponse, Error> {
        let (pool, stop) = (self.of, self.stop);
        self.wait.blocking(stop, |request, options, ends| {
            let mut client = pool.get_until(options.until, Some((STEP, &mut *ends)))?;
            // Opening it may have taken long.
            if ends() {
                let waited = Duration::ZERO;
                return Err(Error::PoolTimeout { waited });
            }
            Ok((Instant::now(), client.send_with(request, options)))
        })
    }
}

/// The same for the two that wait without blocking.
#[cfg(feature = "tokio")]
macro_rules! awaited {
    ($waiting:ident<$of:ty>, |$with:ident, $state:ident| $client:expr) => {
        impl $waiting<'_, $of> {
            /// Waits, and returns the answer.
            pub async fn send(self) -> Result<PollResponse, Error> {
                let ($with, mut $state) = (self.of, self.wait.begun(crate::client::aio::now())?);
                loop {
                    let answer = match $client {
                        // One of the two is lent, and the other a reference.
                        #[allow(unused_mut)]
                        Ok(mut client) => {
                            $state.leaves();
                            let began = crate::client::aio::now();
                            let answer = client.send_with(&$state.request, &$state.options).await;
                            Ok((began, answer))
                        }
                        Err(error) => Err(error),
                    };
                    match $state.after(answer, crate::client::aio::now()) {
                        Next::Ends(result) => return *result,
                        Next::Pauses(pause) => tokio::time::sleep(pause).await,
                    }
                    if $state.overslept(crate::client::aio::now()) {
                        return Err($state.over());
                    }
                }
            }
        }
    };
}
#[cfg(feature = "tokio")]
awaited!(WaitFor<crate::aio::Client>, |client, state| {
    Ok::<_, Error>(&mut *client)
});
#[cfg(feature = "tokio")]
awaited!(PoolWaitFor<crate::aio::Pool>, |pool, state| {
    pool.get_until(
        state.options.until,
        state.waits_until(crate::client::aio::now()),
    )
    .await
});

/// What to wait for, and how.
struct Wait {
    value: Vec<u8>,
    up_to: Option<Duration>,
    every: Option<Duration>,
    silence: Option<Duration>,
    options: CallOptions,
    doubt: Doubt,
}

/// Whether the answer may have been lost with a *Poll*, for who cancels a wait from
/// outside: the C library, whose error says it.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct Doubt(Arc<AtomicBool>);

impl Doubt {
    /// The end of a wait for `value` that was cancelled.
    pub fn cancelled(&self, value: Vec<u8>) -> Error {
        let error = Error::Stopped(ErrorKind::Refused, "the wait was cancelled".into());
        stopped(value, self.0.load(Ordering::Relaxed), error)
    }
}

impl Wait {
    fn new(value: Vec<u8>, up_to: Option<Duration>) -> Wait {
        Wait {
            value,
            up_to,
            every: None,
            silence: Some(SILENCE),
            options: CallOptions::new(),
            doubt: Doubt::default(),
        }
    }

    /// Refuses what cannot be waited for, and begins to count.
    fn begun(self, begins: Instant) -> Result<Waiting, Error> {
        let refused = |tag: Tag, reason: &str| {
            Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: tag.into(),
                reason: reason.into(),
            }))
        };
        if self.value.is_empty() {
            return refused(Tag::AsynchronousCorrelationValue, "it is empty");
        }
        if self.every == Some(Duration::ZERO) {
            let why = "the pause between two Polls is zero";
            return Err(transport::Error::Configuration(why.into()).into());
        }
        if self.silence == Some(Duration::ZERO) {
            let why = "the time without an answer is zero: None is no limit";
            return Err(transport::Error::Configuration(why.into()).into());
        }
        of_several(&self.options)?;
        let single = self.up_to == Some(Duration::ZERO);
        let until = self.up_to.filter(|_| !single);
        Ok(Waiting {
            request: PollRequest {
                asynchronous_correlation_value: self.value,
            },
            options: CallOptions {
                once: true,
                until: until.and_then(|up_to| begins.checked_add(up_to)),
                ..self.options
            },
            single,
            pause: self.every.unwrap_or(FIRST_PAUSE),
            fixed: self.every.is_some(),
            silence: self.silence,
            spare: (until.map(|up_to| up_to / 4))
                .map_or(SPARE, |most| most.clamp(LEAST * 2, SPARE)),
            took: Duration::ZERO,
            answered: begins,
            lost: None,
            failed: None,
            doubt: self.doubt,
        })
    }

    /// Waits on this thread, each *Poll* sent by `send`, until `stop` says so.
    fn blocking(
        self,
        mut stop: Option<impl FnMut() -> bool>,
        mut send: impl FnMut(
            &PollRequest,
            &CallOptions,
            &mut dyn FnMut() -> bool,
        ) -> Result<Polled, Error>,
    ) -> Result<PollResponse, Error> {
        let mut state = self.begun(Instant::now())?;
        let mut stops = || stop.as_mut().is_some_and(|stop| stop());
        loop {
            if stops() {
                return Err(state.stopped());
            }
            // While it waits for a connection of a pool too.
            let (mut stopped, silent_at) = (false, state.waits_until(Instant::now()));
            let mut ends = || {
                stopped = stopped || stops();
                stopped || silent_at.is_some_and(|at| Instant::now() >= at)
            };
            let answer = send(&state.request, &state.options, &mut ends);
            if stopped && answer.is_err() {
                return Err(state.stopped());
            }
            let mut left = match state.after(answer, Instant::now()) {
                Next::Ends(result) => return *result,
                Next::Pauses(pause) => pause,
            };
            while !left.is_zero() {
                let step = left.min(STEP);
                std::thread::sleep(step);
                left -= step;
                if stops() {
                    return Err(state.stopped());
                }
            }
            if state.overslept(Instant::now()) {
                return Err(state.over());
            }
        }
    }
}

/// When a *Poll* left, and what came of it.
type Polled = (Instant, Result<PollResponse, Error>);

/// What the answer to a *Poll* leads to.
enum Next {
    Ends(Box<Result<PollResponse, Error>>),
    Pauses(Duration),
}

/// A wait that began: what each answer means, with no clock and no network, the
/// same for the clients and the pools.
struct Waiting {
    request: PollRequest,
    options: CallOptions,
    /// One *Poll*.
    single: bool,
    pause: Duration,
    /// Whether the pause does not grow.
    fixed: bool,
    silence: Option<Duration>,
    /// [`SPARE`], or less.
    spare: Duration,
    /// How long the last *Poll* took, once there was a connection.
    took: Duration,
    /// The last answer that came, or the beginning.
    answered: Instant,
    /// A *Poll* that may have reached the server since then, and had no answer.
    lost: Option<Error>,
    /// The last that did not leave.
    failed: Option<Error>,
    doubt: Doubt,
}

/// What an answer that is not a response is.
enum Told {
    /// The server has not done it yet.
    NotDone,
    /// It may have reached the server, and there is no answer.
    Lost,
    /// It did not leave, and the next may.
    Failed,
    /// It did not leave, for the time had ended: not a failure of anything.
    Late,
    /// It did not leave, and nor would the next.
    Never,
    /// It came, and cannot be read.
    Unreadable,
    /// The server does not know the value.
    Unknown,
    /// The operation waited for failed.
    OfTheRequest,
    /// The *Poll* was refused, and what was waited for goes on.
    OfThePoll,
    /// One of the two, and nothing says which.
    OfEither,
}

impl Told {
    /// What comes before the *Poll*, as a pool opens a connection: never its answer,
    /// though a server may have answered another question.
    fn before(error: &Error) -> Told {
        use transport::Error as T;
        match error {
            Error::LaterRequest(error) => Told::before(error),
            Error::Transport(T::Io(_) | T::Http(_) | T::Handshake(_))
            | Error::PoolTimeout { .. }
            | Error::Server { .. } => Told::Failed,
            _ => Told::Never,
        }
    }

    fn of(error: &Error) -> Told {
        use transport::Error as T;
        match error {
            Error::Pending(_) => Told::NotDone,
            // *Pending* without its value: KMIP requires it (3.0, Table 509), and
            // the one there is goes on.
            Error::InvalidResponse(protocol::Error::Missing { parent, tag })
                if *parent == Tag::BatchItem && *tag == Tag::AsynchronousCorrelationValue =>
            {
                Told::NotDone
            }
            Error::Transport(T::Io(io)) if core::is_connection_lost(io) => Told::Never,
            Error::Transport(T::Io(io)) if transport::is_late(io) => Told::Late,
            Error::Transport(T::Io(io)) if transport::is_opening(io) => Told::Failed,
            // A gateway answers what is not of the server, after the Poll passed or not.
            Error::Transport(T::Io(_) | T::Http(_)) => Told::Lost,
            Error::Transport(T::Handshake(_)) | Error::PoolTimeout { .. } => Told::Failed,
            Error::Transport(T::Framing(_) | T::DecodeText { .. })
            | Error::Decode { .. }
            | Error::DecodeText { .. }
            | Error::InvalidResponse(_)
            | Error::UnexpectedResponse(_)
            | Error::IdentifierMismatch { .. }
            | Error::UnreadableAttributes { .. } => Told::Unreadable,
            Error::Server { reason, sent, .. } => {
                let named = sent.as_ref().and_then(|sent| sent.operation);
                match reason.map(|reason| reason.known()) {
                    Some(Some(ResultReason::InvalidAsynchronousCorrelationValue)) => Told::Unknown,
                    _ if named.is_some_and(|named| named != Operation::Poll) => Told::OfTheRequest,
                    // It names the Poll, and it may still be of what was asked for.
                    Some(Some(reason)) => of_what(reason),
                    // A reason that this library does not know, or none.
                    _ => Told::OfEither,
                }
            }
            _ => Told::Never,
        }
    }
}

/// Of what a refusal with this reason is, if the server names the *Poll* or nothing: some
/// name it although it is the request that failed. Without a wildcard, so that a reason
/// of a new version has to be put on a side.
fn of_what(reason: ResultReason) -> Told {
    use ResultReason as Reason;
    match reason {
        // Of the message, or of who sends it. The server read as much of the first
        // message when it took the request: this is of the one that has the Poll.
        Reason::AuthenticationNotSuccessful
        | Reason::CodecError
        | Reason::InvalidTicket
        | Reason::UnknownMessageExtension
        | Reason::UnsupportedProtocolVersion => Told::OfThePoll,

        // KMIP has them for a Poll (Table 257 in 2.0, 277 in 2.1, 386 in 3.0), and for
        // most of what may be waited for.
        Reason::AttestationFailed
        | Reason::AttestationRequired
        | Reason::FeatureNotSupported
        | Reason::InvalidField
        | Reason::InvalidMessage
        | Reason::OperationNotSupported
        | Reason::PermissionDenied
        | Reason::ResponseTooLarge
        // Of a server that cannot now, whatever it was doing.
        | Reason::GeneralFailure
        | Reason::InternalServerError
        | Reason::ServerLimitExceeded
        | Reason::UsageLimitExceeded
        // Of who may do what, which a Poll is asked too.
        | Reason::NotAuthorised
        // Of how a payload is written: that of the Poll, or that of the request, which a
        // server may read only when it performs it.
        | Reason::InvalidDataType
        | Reason::MissingData
        | Reason::UnknownEnumeration
        | Reason::UnknownTag
        // Of a value or a request that is not known or was done: a server may say it of
        // the value of the Poll.
        | Reason::DuplicateProcessRequest
        | Reason::InvalidCorrelationValue => Told::OfEither,

        Reason::InvalidAsynchronousCorrelationValue => Told::Unknown,

        // Of an object, an attribute, a key or a cipher, which a Poll does not have; or of
        // the Cancel of what was waited for.
        Reason::ApplicationNamespaceNotSupported
        | Reason::AttributeInstanceNotFound
        | Reason::AttributeNotFound
        | Reason::AttributeReadOnly
        | Reason::AttributeSingleValued
        | Reason::BadCryptographicParameters
        | Reason::BadPassword
        | Reason::CircularLinkError
        | Reason::ConstraintViolation
        | Reason::CryptographicFailure
        | Reason::EncodingOptionError
        | Reason::IllegalObjectType
        | Reason::IncompatibleCryptographicUsageMask
        | Reason::InvalidAttribute
        | Reason::InvalidAttributeValue
        | Reason::InvalidCsr
        | Reason::InvalidObjectType
        | Reason::ItemNotFound
        | Reason::KeyCompressionTypeNotSupported
        | Reason::KeyFormatTypeNotSupported
        | Reason::KeyValueNotPresent
        | Reason::KeyWrapTypeNotSupported
        | Reason::MissingInitializationVector
        | Reason::MultiValuedAttribute
        | Reason::NonUniqueNameAttribute
        | Reason::NotExtractable
        | Reason::NumericRange
        | Reason::ObjectAlreadyExists
        | Reason::ObjectArchived
        | Reason::ObjectDestroyed
        | Reason::ObjectNotFound
        | Reason::OperationCanceledByRequester
        | Reason::Pkcs11CodecError
        | Reason::Pkcs11InvalidFunction
        | Reason::Pkcs11InvalidInterface
        | Reason::PrivateProtectionStorageUnavailable
        | Reason::ProtectionStorageUnavailable
        | Reason::PublicProtectionStorageUnavailable
        | Reason::ReadOnlyAttribute
        | Reason::Sensitive
        | Reason::UnknownObjectGroup
        | Reason::UnsupportedAttribute
        | Reason::UnsupportedCryptographicParameters
        | Reason::WrappingObjectArchived
        | Reason::WrappingObjectDestroyed
        | Reason::WrappingObjectNotFound
        | Reason::WrongKeyLifecycleState => Told::OfTheRequest,
    }
}

impl Waiting {
    /// A *Poll* leaves: until its answer comes, it may be lost with it.
    #[cfg(feature = "tokio")]
    fn leaves(&self) {
        self.doubt.0.store(true, Ordering::Relaxed);
    }

    /// When it gives up if no answer comes.
    fn silent_at(&self) -> Option<Instant> {
        self.silence
            .and_then(|silence| self.answered.checked_add(silence))
    }

    /// When it gives up having a connection for the *Poll* of `now`. The pause before it is
    /// of the program, and no silence of the server.
    fn waits_until(&self, now: Instant) -> Option<Instant> {
        let at = self.silent_at()?;
        if at > now {
            return Some(at);
        }
        self.silence.and_then(|silence| now.checked_add(silence))
    }

    /// What to do at `now`, after the answer to a *Poll*; the outer error, if there was
    /// no connection for it.
    fn after(&mut self, answer: Result<Polled, Error>, now: Instant) -> Next {
        let ends = |error: Interrupted| Next::Ends(Box::new(Err(error.into())));
        if let Ok((began, _)) = &answer {
            self.took = now.saturating_duration_since(*began);
        }
        let (error, told) = match answer {
            Ok((_, Ok(response))) => return Next::Ends(Box::new(Ok(response))),
            Ok((_, Err(error))) => {
                let told = Told::of(&error);
                (error, told)
            }
            Err(error) => {
                let told = Told::before(&error);
                (error, told)
            }
        };
        let lost =
            matches!(told, Told::Lost) || self.lost.is_some() && !matches!(told, Told::NotDone);
        self.doubt.0.store(lost, Ordering::Relaxed);
        match told {
            Told::NotDone => {
                self.answered = now;
                (self.lost, self.failed) = (None, None);
            }
            Told::Lost => self.lost = Some(error),
            Told::Failed => self.failed = Some(error),
            Told::Late => return Next::Ends(Box::new(Err(self.over()))),
            Told::Never => {
                let lost = self.lost.is_some();
                return ends(self.interrupted(not_sent(lost), error, lost.then_some(false), true));
            }
            Told::Unreadable => {
                return ends(self.interrupted(
                    "the answer came and cannot be read. Correct what does not let it, if it is \
                     here (a limit of size), and wait again; the server may not give it again, and \
                     then look for what was asked for by its name",
                    error,
                    Some(true),
                    false,
                ));
            }
            Told::Unknown => {
                let lost = self.lost.is_some();
                let message = if lost {
                    "the server does not know the value any more: the answer was perhaps in the \
                     Poll before, which was lost. Whether what was asked for went well is not \
                     known: look for it by its name"
                } else {
                    "the server does not know the value: it is of another server or client, its \
                     answer was given already, or it was forgotten. Whether what was asked for \
                     went well is not known"
                };
                return ends(self.interrupted(message, error, lost.then_some(false), false));
            }
            Told::OfTheRequest => {
                return ends(self.interrupted(
                    "what was waited for ended, and this is its answer",
                    error,
                    Some(true),
                    false,
                ));
            }
            Told::OfThePoll => {
                let lost = self.lost.is_some();
                return ends(self.interrupted(
                    "the server refused the Poll, and what was asked for goes on: wait again once the \
                     cause is gone",
                    error,
                    lost.then_some(false),
                    true,
                ));
            }
            Told::OfEither => {
                return ends(self.interrupted(
                    "the server refused, and whether it is the Poll or what was asked for is not \
                     known. The value may still be good: wait again a few times, not without end, \
                     and if the same comes, look for what was asked for by its name",
                    error,
                    Some(false),
                    false,
                ));
            }
        }
        let silent = self.silent_at().is_some_and(|at| now >= at);
        if self.single || silent {
            return Next::Ends(Box::new(Err(self.over())));
        }
        let mut pause = self.pause;
        if let Some(until) = self.options.until {
            let left = until.saturating_duration_since(now);
            if left <= self.spare {
                return Next::Ends(Box::new(Err(self.over())));
            }
            // Room for the last Poll, if it takes twice as long as this one; but one that
            // was slow does not take the time of the rest.
            let room = self.took.saturating_mul(2).saturating_add(self.spare);
            let room = room.min((left / 4).max(self.spare));
            pause = pause.min(left - room);
        }
        if !self.fixed {
            self.pause = self.pause.saturating_mul(2).min(LONGEST_PAUSE);
        }
        Next::Pauses(pause)
    }

    /// Whether the time passed in a pause that was to end before.
    fn overslept(&self, now: Instant) -> bool {
        (self.options.until).is_some_and(|until| until.saturating_duration_since(now) < LEAST)
    }

    /// The end of a wait whose time, or the silence, is over.
    fn over(&mut self) -> Error {
        match (self.lost.take(), self.failed.take()) {
            (Some(lost), _) => self
                .interrupted(
                    "the wait ended with a Poll whose answer did not come: the answer may have \
                     been lost with it. Wait again; if the server no longer knows the value, look \
                     for what was asked for by its name",
                    lost,
                    Some(false),
                    true,
                )
                .into(),
            (None, Some(failed)) => self
                .interrupted(
                    "the wait ended without a connection to the server: nothing is lost. Wait \
                     again",
                    failed,
                    None,
                    true,
                )
                .into(),
            (None, None) => Error::Pending(self.request.asynchronous_correlation_value.clone()),
        }
    }

    /// The end of a wait that the program stopped.
    fn stopped(&self) -> Error {
        let error = Error::Stopped(ErrorKind::Refused, "the program stopped the wait".into());
        let value = self.request.asynchronous_correlation_value.clone();
        stopped(value, self.lost.is_some(), error)
    }

    /// `polled`: whether a *Poll* was done, and if it is sure.
    fn interrupted(
        &self,
        message: &str,
        error: Error,
        polled: Option<bool>,
        may_repeat: bool,
    ) -> Interrupted {
        let value = self.request.asynchronous_correlation_value.clone();
        interrupted(value, message, error, polled, may_repeat)
    }
}

fn interrupted(
    value: Vec<u8>,
    message: &str,
    error: Error,
    polled: Option<bool>,
    may_repeat: bool,
) -> Interrupted {
    Interrupted {
        done: (polled.into_iter())
            .map(|sure| Done {
                operation: Operation::Poll,
                object: None,
                sure,
            })
            .collect(),
        correlation_value: Some(value),
        may_repeat,
        ..Interrupted::new(Operation::Poll, message, error)
    }
}

/// The end of a wait that somebody stopped, `lost` if the answer may have been.
fn stopped(value: Vec<u8>, lost: bool, error: Error) -> Error {
    interrupted(value, not_sent(lost), error, lost.then_some(false), true).into()
}

/// What to do when no more *Poll*s leave.
fn not_sent(lost: bool) -> &'static str {
    if lost {
        "a Poll before had no answer: the answer may have been lost with it. Wait again; if the \
         server no longer knows the value, look for what was asked for by its name"
    } else {
        "nothing is lost: wait again"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Sent;
    use crate::spec::{Enumeration as _, ResultStatus};
    use crate::transport::Encoding;
    use std::io::ErrorKind;

    const SECOND: Duration = Duration::from_secs(1);

    fn wait(up_to: Option<Duration>) -> Wait {
        Wait::new(b"value".to_vec(), up_to)
    }

    fn io(kind: ErrorKind) -> Error {
        Error::Transport(transport::Error::Io(kind.into()))
    }

    fn opening() -> Error {
        let error = transport::Error::Io(ErrorKind::ConnectionRefused.into());
        transport::opening("kms", 5696, error).into()
    }

    fn refused(reason: ResultReason, named: Option<Operation>) -> Error {
        let sent = Sent::new(Encoding::Ttlv, Settings::new(), None);
        Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(reason.into()),
            message: None,
            sent: named.map(|named| Box::new(sent.with_operation(named))),
        }
    }

    fn unnamed() -> Error {
        Error::InvalidResponse(protocol::Error::Missing {
            parent: Tag::BatchItem.into(),
            tag: Tag::AsynchronousCorrelationValue,
        })
    }

    impl Waiting {
        /// The answer to a *Poll* that took no time.
        fn told(&mut self, answer: Result<PollResponse, Error>, now: Instant) -> Next {
            self.after(Ok((now, answer)), now)
        }
    }

    /// The end of a wait, as the rows of the table: whether the *Poll* is told, and
    /// sure, and whether to wait again.
    fn end(next: Next) -> (Option<bool>, bool) {
        match next {
            Next::Ends(result) => match *result {
                Err(Error::Interrupted(of)) => {
                    assert_eq!(of.correlation_value.as_deref(), Some(&b"value"[..]));
                    (of.done.first().map(|done| done.sure), of.may_repeat)
                }
                other => panic!("{other:?}"),
            },
            Next::Pauses(pause) => panic!("it goes on after {pause:?}"),
        }
    }

    fn goes_on(next: Next) -> Duration {
        match next {
            Next::Pauses(pause) => pause,
            Next::Ends(result) => panic!("{result:?}"),
        }
    }

    fn pending(next: Next) -> bool {
        matches!(next, Next::Ends(result) if matches!(
            &*result, Err(Error::Pending(value)) if value == b"value"
        ))
    }

    /// Each answer, alone and after a *Poll* that was lost.
    #[test]
    fn what_each_answer_ends_in() {
        use transport::Error as T;
        let text = |error| Error::Transport(error);
        let ends: Vec<(Error, Option<bool>, bool)> = vec![
            // It cannot be read: it was delivered.
            (Error::UnexpectedResponse("two".into()), Some(true), false),
            (
                text(T::Framing(crate::ttlv::DecodeError {
                    offset: 0,
                    kind: crate::ttlv::DecodeErrorKind::Truncated,
                })),
                Some(true),
                false,
            ),
            (
                Error::InvalidResponse(protocol::Error::Missing {
                    parent: Tag::BatchItem.into(),
                    tag: Tag::ResultStatus,
                }),
                Some(true),
                false,
            ),
            // The request ended, and badly.
            (
                refused(ResultReason::PermissionDenied, Some(Operation::Create)),
                Some(true),
                false,
            ),
            // Of the Poll, or not known of which.
            (
                refused(ResultReason::PermissionDenied, Some(Operation::Poll)),
                Some(false),
                false,
            ),
            (
                refused(ResultReason::PermissionDenied, None),
                Some(false),
                false,
            ),
            (refused(ResultReason::CodecError, None), None, true),
            (
                refused(
                    ResultReason::InvalidAsynchronousCorrelationValue,
                    Some(Operation::Poll),
                ),
                None,
                false,
            ),
            // It did not leave, nor would the next.
            (text(T::Configuration("no".into())), None, true),
            (text(core::connection_lost()), None, true),
            (Error::Refused("the hook".into()), None, true),
            (Error::PoolClosed, None, true),
        ];
        for (error, polled, again) in ends {
            let (now, said) = (Instant::now(), format!("{error:?}"));
            let mut state = wait(None).begun(Instant::now()).unwrap();
            assert_eq!(end(state.told(Err(error), now)), (polled, again), "{said}");
        }
        // The same after a lost one: what was not told of a Poll is, not sure.
        for (error, again) in [
            (
                refused(ResultReason::InvalidAsynchronousCorrelationValue, None),
                false,
            ),
            (refused(ResultReason::PermissionDenied, None), false),
            (refused(ResultReason::InvalidTicket, None), true),
            (Error::PoolClosed, true),
        ] {
            let mut state = wait(None).begun(Instant::now()).unwrap();
            goes_on(state.told(Err(io(ErrorKind::ConnectionReset)), Instant::now()));
            let ended = end(state.told(Err(error), Instant::now()));
            assert_eq!(ended, (Some(false), again));
        }
    }

    /// Each reason of KMIP that names the *Poll*, one by one: all those that are not here
    /// are of what was waited for. One that is new is in none, and fails.
    #[test]
    fn every_reason_is_on_a_side() {
        use ResultReason as Reason;
        let of = |error| {
            let mut state = wait(None).begun(Instant::now()).unwrap();
            end(state.told(Err(error), Instant::now()))
        };
        let of_the_poll = [
            Reason::AuthenticationNotSuccessful,
            Reason::CodecError,
            Reason::InvalidTicket,
            Reason::UnknownMessageExtension,
            Reason::UnsupportedProtocolVersion,
        ];
        let of_either = [
            Reason::AttestationFailed,
            Reason::AttestationRequired,
            Reason::DuplicateProcessRequest,
            Reason::FeatureNotSupported,
            Reason::GeneralFailure,
            Reason::InternalServerError,
            Reason::InvalidCorrelationValue,
            Reason::InvalidDataType,
            Reason::InvalidField,
            Reason::InvalidMessage,
            Reason::MissingData,
            Reason::NotAuthorised,
            Reason::OperationNotSupported,
            Reason::PermissionDenied,
            Reason::ResponseTooLarge,
            Reason::ServerLimitExceeded,
            Reason::UnknownEnumeration,
            Reason::UnknownTag,
            Reason::UsageLimitExceeded,
        ];
        let mut of_the_request = 0;
        for reason in Reason::ENTRIES.iter().map(|entry| entry.item) {
            let expected = if of_the_poll.contains(&reason) {
                (None, true)
            } else if of_either.contains(&reason) {
                (Some(false), false)
            } else if reason == Reason::InvalidAsynchronousCorrelationValue {
                (None, false)
            } else {
                of_the_request += 1;
                (Some(true), false)
            };
            for named in [Some(Operation::Poll), None] {
                assert_eq!(of(refused(reason, named)), expected, "{reason:?}");
            }
            // Whatever it is, if the server names the request.
            if reason != Reason::InvalidAsynchronousCorrelationValue {
                let named = refused(reason, Some(Operation::Create));
                assert_eq!(of(named), (Some(true), false), "{reason:?}");
            }
        }
        assert_eq!(of_the_request, 47);
        // One of a vendor, and none.
        for given in [Some(protocol::Enumerated::from_value(0x8000_0001)), None] {
            let mut error = refused(Reason::GeneralFailure, Some(Operation::Poll));
            if let Error::Server { reason, .. } = &mut error {
                *reason = given;
            }
            assert_eq!(of(error), (Some(false), false));
        }
    }

    /// What a pool had for its connection is not the answer to a *Poll*.
    #[test]
    fn what_comes_before_a_poll_is_not_its_answer() {
        let discovering = |error: Error| {
            let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
            let begins = state.answered;
            // The first may go on, and the end says no Poll.
            if let Next::Ends(result) = state.after(Err(error), begins) {
                return (end(Next::Ends(result)), false);
            }
            let again = Err(io(ErrorKind::ConnectionReset));
            (end(state.after(again, begins + SECOND)), true)
        };
        let named = Some(Operation::DiscoverVersions);
        let refusal = || refused(ResultReason::GeneralFailure, named);
        for (error, goes_on) in [
            (refusal(), true),
            (Error::LaterRequest(Box::new(refusal())), true),
            (io(ErrorKind::ConnectionReset), true),
            (Error::PoolTimeout { waited: SECOND }, true),
            (Error::UnexpectedResponse("no".into()), false),
            (Error::PoolClosed, false),
        ] {
            let said = format!("{error:?}");
            assert_eq!(discovering(error), ((None, true), goes_on), "{said}");
        }
    }

    /// A pause that ends after the time does, for the thread woke late, is the end of
    /// the time: no *Poll* leaves, to fail as if there were no connection.
    #[test]
    fn a_pause_that_ends_late_is_the_end_of_the_time() {
        let mut waits = wait(Some(Duration::from_millis(40)));
        waits.every = Some(Duration::from_millis(10));
        let (mut polls, mut asked) = (0, 0);
        let ended = waits.blocking(
            Some(|| {
                asked += 1;
                if asked == 2 {
                    std::thread::sleep(Duration::from_millis(60));
                }
                false
            }),
            |_, _, _| {
                polls += 1;
                Ok((Instant::now(), Err(Error::Pending(b"value".to_vec()))))
            },
        );
        assert!(matches!(ended, Err(Error::Pending(value)) if value == b"value"));
        assert_eq!((polls, asked), (1, 2));
    }

    /// The pause of the program is no silence of the server: the next *Poll* leaves.
    #[test]
    fn a_pause_longer_than_the_silence_does_not_end_the_wait() {
        let mut waits = wait(None);
        waits.every = Some(Duration::from_millis(30));
        waits.silence = Some(Duration::from_millis(10));
        let mut polls = 0;
        let ended = waits.blocking(None::<fn() -> bool>, |_, _, ends| {
            polls += 1;
            assert!(!ends(), "before the Poll {polls}");
            let answer = match polls {
                3 => Err(Error::Refused("enough".into())),
                _ => Err(Error::Pending(b"value".to_vec())),
            };
            Ok((Instant::now(), answer))
        });
        assert_eq!((polls, ended.is_err()), (3, true));
    }

    /// What does not end it, and what it says when the time ends just then.
    #[test]
    fn what_the_time_ends_in() {
        let http = || Error::Transport(transport::Error::Http("503".into()));
        let handshake = || Error::Transport(transport::Error::Handshake("no".into()));
        let waited = || Error::PoolTimeout { waited: SECOND };
        type Made = Box<dyn Fn() -> Error>;
        let answers: [(Made, Option<bool>); 6] = [
            (Box::new(|| io(ErrorKind::TimedOut)), Some(false)),
            (Box::new(|| io(ErrorKind::ConnectionReset)), Some(false)),
            (Box::new(http), Some(false)),
            (Box::new(opening), None),
            (Box::new(handshake), None),
            (Box::new(waited), None),
        ];
        // One that came late says nothing of the connection: the server said Pending.
        let late = || {
            let late = std::io::Error::new(ErrorKind::TimedOut, transport::Late);
            transport::opening("kms", 5696, transport::Error::Io(late)).into()
        };
        let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
        let begins = state.answered;
        goes_on(state.told(Err(Error::Pending(b"value".to_vec())), begins));
        assert!(pending(state.told(Err(late()), begins + SECOND)));
        // After one that was lost, that is told.
        let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
        goes_on(state.told(Err(io(ErrorKind::TimedOut)), begins));
        let ended = end(state.told(Err(late()), begins + SECOND));
        assert_eq!(ended, (Some(false), true));
        for (error, polled) in &answers {
            let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
            let begins = state.answered;
            assert_eq!(goes_on(state.told(Err(error()), begins)), FIRST_PAUSE);
            let late = begins + SECOND;
            assert_eq!(end(state.told(Err(error()), late)), (*polled, true));
            // One Poll ends at once.
            let mut state = wait(Some(Duration::ZERO)).begun(Instant::now()).unwrap();
            assert_eq!(end(state.told(Err(error()), begins)), (*polled, true));
        }
        // A lost one is told, even if the last did not leave; a Pending clears both.
        let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
        let begins = state.answered;
        goes_on(state.told(Err(io(ErrorKind::TimedOut)), begins));
        assert_eq!(
            end(state.told(Err(opening()), begins + SECOND)),
            (Some(false), true)
        );
        for not_done in [Error::Pending(b"another".to_vec()), unnamed()] {
            let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
            goes_on(state.told(Err(io(ErrorKind::TimedOut)), begins));
            goes_on(state.told(Err(opening()), begins));
            assert!(pending(state.told(Err(not_done), begins + SECOND)));
        }
    }

    #[test]
    fn the_pauses_grow_and_none_passes_the_end() {
        let not_done = || Err(Error::Pending(b"value".to_vec()));
        let mut state = wait(None).begun(Instant::now()).unwrap();
        let pauses = [(); 7].map(|()| goes_on(state.told(not_done(), Instant::now())));
        assert_eq!(
            pauses.map(|pause| pause.as_millis()),
            [200, 400, 800, 1600, 3200, 5000, 5000]
        );
        let mut fixed = wait(None);
        fixed.every = Some(SECOND);
        let mut state = fixed.begun(Instant::now()).unwrap();
        assert_eq!(
            [(); 3].map(|()| goes_on(state.told(not_done(), Instant::now()))),
            [SECOND; 3]
        );
        // One that would pass the end is cut, with room for the last Poll.
        let ms = Duration::from_millis;
        let mut state = wait(Some(SECOND)).begun(Instant::now()).unwrap();
        let until = state.options.until.unwrap();
        assert_eq!(goes_on(state.told(not_done(), until - ms(210))), ms(110));
        assert_eq!(goes_on(state.told(not_done(), until - ms(399))), ms(299));
        assert!(pending(state.told(not_done(), until - SPARE)));
        // More room if they take long, but at most a quarter of what is left: a slow one
        // does not end the wait. (What is asked for, how long it took, what is left.)
        for (up_to, took, left, pauses) in [
            (4000, 300, 2000, Some(200)),
            (4000, 300, 700, Some(200)),
            (4000, 50, 390, Some(200)),
            (4000, 50, 290, Some(190)),
            (3000, 1000, 2000, Some(200)),
            (3000, 1000, 260, Some(160)),
            (3000, 1000, 101, Some(1)),
            (3000, 1000, 100, None),
        ] {
            let mut state = wait(Some(ms(up_to))).begun(Instant::now()).unwrap();
            let until = state.options.until.unwrap();
            let now = until - ms(left);
            let next = state.after(Ok((now - ms(took), not_done())), now);
            match pauses {
                Some(pause) => assert_eq!(goes_on(next), ms(pause), "{took} {left}"),
                None => assert!(pending(next)),
            }
            assert!(!state.overslept(until - LEAST) && state.overslept(until - ms(9)));
        }
        // The first pause that is cut leaves the room, and not more.
        let mut fixed = wait(Some(ms(4000)));
        fixed.every = Some(9 * SECOND);
        let mut state = fixed.begun(Instant::now()).unwrap();
        let until = state.options.until.unwrap();
        let mut left_after = |took, left| {
            let now = until - ms(left);
            ms(left) - goes_on(state.after(Ok((now - ms(took), not_done())), now))
        };
        assert_eq!(left_after(100, 2000), ms(300));
        assert_eq!(left_after(1000, 2000), ms(500));
        // So long that it has no end.
        let state = wait(Some(Duration::MAX)).begun(Instant::now()).unwrap();
        assert_eq!(
            (state.options.until, state.single, state.options.once),
            (None, false, true)
        );
    }

    #[test]
    fn the_silence_is_counted_from_the_last_answer() {
        let mut state = wait(None).begun(Instant::now()).unwrap();
        let begins = state.answered;
        let lost = || Err(io(ErrorKind::ConnectionReset));
        goes_on(state.told(lost(), begins + 59 * SECOND));
        goes_on(state.told(Err(unnamed()), begins + 59 * SECOND));
        goes_on(state.told(lost(), begins + 118 * SECOND));
        assert_eq!(
            end(state.told(lost(), begins + 119 * SECOND)),
            (Some(false), true)
        );
        let mut never = wait(None);
        never.silence = None;
        let mut state = never.begun(Instant::now()).unwrap();
        goes_on(state.told(lost(), begins + 100_000 * SECOND));
    }
}

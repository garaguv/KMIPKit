//! Waiting for the answer of a request that the server performs
//! asynchronously (`kmipkit::client::WaitFor`): `kmip_wait_for`, with a client,
//! and `kmip_pool_wait_for`, with those of a pool. Without waiting,
//! `kmip_async_wait_for`.

use std::cell::Cell;
use std::time::Duration;

use kmipkit::Error;
use kmipkit::client::CallOptions;
use kmipkit::protocol::operations::PollResponse;

use crate::client::{KMIP_NO_LIMIT, KMIP_NO_WAIT, kmip_client, kmip_pool, pool};
use crate::convert::Context;
use crate::generated::poll::kmip_poll_response;
use crate::memory::{self, kmip_bytes};
use crate::operations::{check_response, give, kmip_call, kmip_wait};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// What a wait of the C ABI says, read.
pub(crate) struct Told {
    pub(crate) value: Vec<u8>,
    pub(crate) up_to: Option<Duration>,
    pub(crate) every: Option<Duration>,
    pub(crate) silence: Option<Duration>,
    pub(crate) options: CallOptions,
}

/// Reads the arguments of the three.
///
/// # Safety
/// `value` is null or points to `value_len` bytes; `wait` null or a structure of
/// the caller that starts with its size; `call` as in `kmip_call::read`.
pub(crate) unsafe fn told(
    value: *const u8,
    value_len: usize,
    wait: *const kmip_wait,
    call: *const kmip_call,
    context: Context,
) -> Result<(Told, kmip_wait), Failure> {
    if wait.is_null() {
        return Err(Failure::argument("wait is required: how long to wait"));
    }
    let bytes = kmip_bytes {
        data: value,
        len: value_len,
    };
    // SAFETY: the caller's promises.
    let (value, wait, options) = unsafe {
        let value = bytes.lent().map_err(|failure| failure.at("value"))?;
        let wait: kmip_wait = memory::sized(wait)?;
        (value, wait, kmip_call::read(call, context)?)
    };
    let of = |milliseconds: i64| u64::try_from(milliseconds).ok().map(Duration::from_millis);
    let up_to = match wait.up_to_ms {
        0 => {
            return Err(Failure::argument(
                "up_to_ms is required: how long to wait. KMIP_NO_LIMIT is as long as it takes, \
                 and KMIP_NO_WAIT one Poll",
            ));
        }
        KMIP_NO_WAIT => Some(Duration::ZERO),
        KMIP_NO_LIMIT => None,
        said => match of(said) {
            Some(up_to) => Some(up_to),
            // It has ended: nothing is sent, and the program has the value.
            None => return Err(Error::Pending(value.unwrap_or_default().to_vec()).into()),
        },
    };
    for (said, field) in [(wait.every_ms, "every_ms"), (wait.silence_ms, "silence_ms")] {
        if said < 0 {
            return Err(Failure::argument(format!("{field} is negative")));
        }
    }
    let told = Told {
        value: value.unwrap_or_default().to_vec(),
        up_to,
        every: of(wait.every_ms).filter(|pause| !pause.is_zero()),
        silence: match wait.silence_ms {
            0 => Some(Duration::from_secs(60)),
            KMIP_NO_LIMIT => None,
            said => of(said),
        },
        options,
    };
    Ok((told, wait))
}

/// The wait of `$of` as `$told` says it.
macro_rules! waiting {
    ($of:expr, $told:expr) => {{
        let told: $crate::wait::Told = $told;
        let wait = ($of.wait_for(told.value, told.up_to))
            .silence(told.silence)
            .options(told.options);
        match told.every {
            Some(pause) => wait.every(pause),
            None => wait,
        }
    }};
}
#[cfg(feature = "async")]
pub(crate) use waiting;

/// Asks the function of the program, and keeps whether it said true.
struct Stop<'s> {
    wait: kmip_wait,
    said: &'s Cell<bool>,
}

impl Stop<'_> {
    fn asked(&self) -> bool {
        // SAFETY: a function of the program with its own argument (kmipkit.h).
        let stops = (self.wait.stop).is_some_and(|stop| unsafe { stop(self.wait.stop_user) });
        self.said.set(self.said.get() || stops);
        stops
    }
}

/// What a wait ended in: stopped by the program, it has a status of its own.
fn ended(
    result: Result<PollResponse, Error>,
    stopped: &Cell<bool>,
) -> Result<PollResponse, Failure> {
    result.map_err(|error| match stopped.get() {
        true => Failure::Stopped(error),
        false => error.into(),
    })
}

/// Waits for the answer of a request that the server performs asynchronously:
/// `value` is the one of `kmip_error_correlation_value` of a
/// `KMIP_STATUS_PENDING`, and `wait` says how long, from `KMIP_WAIT_INIT`. A
/// convenience of this library over *Poll*, not an operation of KMIP.
///
/// It sends *Poll* until the server has the answer, which fills `polled`, from
/// `KMIP_POLL_RESPONSE_INIT` and freed with `kmip_response_free`. `call` says what
/// each *Poll* is sent with, or null; an asynchronous indicator, extensions and
/// `values_as_given` are of one request, and are refused.
///
/// **Every error has the value** (`kmip_error_correlation_value`), to wait again
/// with. `KMIP_STATUS_PENDING`: the time ended and the server had not done it.
/// `KMIP_STATUS_CANCELLED`: `stop` said true. Any other has `interrupted` in
/// `kmip_error_get_values`: if `done` has a *Poll*, the answer may have been lost
/// with it. A *Poll* is never sent again by `retry_also`.
///
/// ```c
/// kmip_wait wait = KMIP_WAIT_INIT;
/// wait.up_to_ms = 60000;
/// kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
/// if (kmip_error_status(error) == KMIP_STATUS_PENDING) {
///     kmip_bytes value = kmip_error_correlation_value(error);
///     kmip_wait_for(client, value.data, value.len, &wait, NULL, &polled, &failure);
/// }
/// ```
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
/// `wait` is null, `up_to_ms` is 0, another of its times is negative, or `polled` does not come from its `_INIT`
/// macro. From 2.0.0 on.
///
/// # Safety
/// `client` is null or a client of the caller; `value` null or `value_len` bytes;
/// `wait`, `call` and `polled` null or structures of the caller that start with
/// their size; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_wait_for(
    client: *mut kmip_client,
    value: *const u8,
    value_len: usize,
    wait: *const kmip_wait,
    call: *const kmip_call,
    polled: *mut kmip_poll_response,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises, for each.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { check_response(polled.cast()) }?;
        let version = client.version();
        let context = Context { version };
        let (told, wait) = unsafe { told(value, value_len, wait, call, context) }?;
        let said = Cell::new(false);
        let stop = Stop { wait, said: &said };
        let answer = waiting!(client, told).stop(|| stop.asked()).send();
        let answer = ended(answer, &said)?;
        // SAFETY: the response of Poll (above).
        unsafe { give::<kmip_poll_response>(polled.cast(), &answer, context) }
    })
}

/// `kmip_wait_for` with the clients of a pool: each *Poll* takes one, and gives it
/// back before the pause. From 2.0.0 on.
///
/// # Safety
/// As `kmip_wait_for`; `pool` is null or a pool of the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_wait_for(
    pool_pointer: *const kmip_pool,
    value: *const u8,
    value_len: usize,
    wait: *const kmip_wait,
    call: *const kmip_call,
    polled: *mut kmip_poll_response,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        // SAFETY: the caller's promises, for each.
        unsafe { check_response(polled.cast()) }?;
        let context = Context {
            version: pool.checked_version(),
        };
        let (told, wait) = unsafe { told(value, value_len, wait, call, context) }?;
        let said = Cell::new(false);
        let stop = Stop { wait, said: &said };
        let answer = waiting!(pool, told).stop(|| stop.asked()).send();
        let answer = ended(answer, &said)?;
        // The connection it opened may have agreed on another version.
        let context = Context {
            version: pool.checked_version(),
        };
        // SAFETY: the response of Poll (above).
        unsafe { give::<kmip_poll_response>(polled.cast(), &answer, context) }
    })
}

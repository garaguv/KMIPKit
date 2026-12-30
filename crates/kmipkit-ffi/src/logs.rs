//! The library's logs: what it does inside, for whoever develops or
//! diagnoses a program. Off unless turned on, by code (`kmip_log_set`) or
//! by the environment (`KMIPKIT_LOG`, `KMIPKIT_LOG_FILE`), read once when
//! the library is first used, if who started the program has all its rights.
//!
//! The Rust library logs through the `log` facade and never installs a
//! logger; this crate is the program, in Rust's terms, and installs the one
//! that hands each line to C: to the function `kmip_log_set` was given, to
//! the standard error, or to a file.

use std::ffi::{c_char, c_void};

use kmipkit::logging::FFI as NAME;

use crate::status::{Failure, guard_logs, guard_value, in_c, kmip_status};

mod sink;

use sink::level_filter;
pub(crate) use sink::{init, init_by_program};

/// No logs: the default.
pub const KMIP_LOG_OFF: u32 = 0;
/// A call failed: its error, where it comes from, its hint.
pub const KMIP_LOG_ERROR: u32 = 1;
/// What the library tolerated or adjusted: a request sent again, a
/// connection opened again, attributes kept that are not as KMIP defines
/// them.
pub const KMIP_LOG_WARN: u32 = 2;
/// Connections opened and closed, pools, profiles, listeners.
pub const KMIP_LOG_INFO: u32 = 3;
/// Each request and response in short, and the settings in force.
pub const KMIP_LOG_DEBUG: u32 = 4;
/// Each message as text without its secrets, and the steps of the
/// transport.
pub const KMIP_LOG_TRACE: u32 = 5;

/// The function that receives the lines: called with the `context` given
/// with it, the level of the line (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
/// its target (`"kmipkit::client"`...) and its text, both lent for the call
/// only. It may be called from any thread, also from several at once, and
/// must return: it must not unwind into the library. `kmip_log_set` says
/// until when `context` is used.
pub type kmip_log_function =
    Option<unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char)>;

/// Turns the library's logs on or off, and says where they go: from the
/// most important down to `level` (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
/// each line given to `function` with `context`, or written to the standard
/// error if `function` is null. `KMIP_LOG_OFF` turns them off; the default
/// is off.
///
/// What a program says here wins over the environment (`KMIPKIT_LOG`,
/// `KMIPKIT_LOG_FILE`), which the library reads once, when it is first used
/// (asking its version does not count): a program that calls this first has
/// nothing of the environment's. Nor has one with more rights than who started
/// it (setuid, setgid, or a file with capabilities). The logs are for developing and diagnosing
/// a program; one in production leaves them off. They never carry a secret
/// (keys, passwords, the data of cryptographic operations), but they do
/// carry host names, object identifiers and names.
///
/// `function` may be called from any thread, also from several at once, and
/// must return. The library holds no lock of its own during a call. It is not
/// called by `kmip_log_set` itself: its first line is of what the library
/// does next. A line the function itself makes the library log is dropped.
///
/// **When `context` can be freed.** When this returns, the functions given
/// before are called no more and none of their calls is still running, so
/// their contexts can be freed. It waits for those calls, so the caller holds
/// no lock that `function` takes; it does not wait for calls of the function
/// it sets.
///
/// Called from inside `function`, also by several threads at once, it changes
/// the logs the same, but waits for nobody: the functions given before are
/// not called again, and calls of them may still be running, this one among
/// them. Their contexts can be freed once a later `kmip_log_set`, called from
/// outside, returns.
///
/// Returns `KMIP_STATUS_INVALID_ARGUMENT` for a level that is not one of
/// the six, and changes nothing then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_log_set(
    level: u32,
    function: kmip_log_function,
    context: *mut c_void,
) -> kmip_status {
    guard_logs(level_filter(level).is_some(), || {
        match sink::set(level, function, context) {
            true => Ok(()),
            false => Err(Failure::argument(
                "the level of the logs is not one of KMIP_LOG_OFF to KMIP_LOG_TRACE",
            )),
        }
    })
}

/// The level the logs are at now: `KMIP_LOG_OFF` unless the program or the
/// environment turned them on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_log_level() -> u32 {
    guard_value(KMIP_LOG_OFF, sink::level)
}

#[cfg(test)]
mod tests {
    use kmipkit::logging::LevelFilter;
    use log::Level;

    use super::sink::level_number;
    use super::*;

    #[test]
    fn the_levels_have_the_numbers_of_the_header() {
        for (number, level) in [
            (0, LevelFilter::Off),
            (1, LevelFilter::Error),
            (2, LevelFilter::Warn),
            (3, LevelFilter::Info),
            (4, LevelFilter::Debug),
            (5, LevelFilter::Trace),
        ] {
            assert_eq!(level_filter(number), Some(level));
        }
        assert_eq!(level_filter(6), None);
        assert_eq!(level_number(Level::Trace), KMIP_LOG_TRACE);
    }
}

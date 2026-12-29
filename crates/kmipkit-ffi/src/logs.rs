//! The library's logs: what it does inside, for whoever develops or
//! diagnoses a program. Off unless turned on, by code (`kmip_log_set`) or
//! by the environment (`KMIPKIT_LOG`, `KMIPKIT_LOG_FILE`), read once when
//! the library is first used, if who started the program has all its rights.
//!
//! The Rust library logs through the `log` facade and never installs a
//! logger; this crate is the program, in Rust's terms, and installs the one
//! that hands each line to C: to the function `kmip_log_set` was given, to
//! the standard error, or to a file.

use std::cell::Cell;
use std::ffi::{CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once};

use kmipkit::logging::{self, LevelFilter};
use log::{Level, Log, Metadata, Record};

use crate::status::{Failure, guard_logs, guard_value, kmip_status};

/// What the environment says of the logs and how a line is written: the
/// same code as that of the programs `kmipkit-probe` and `kmipkit-verify`.
/// It lives in the probe because a crate that is published can only have
/// files of its own.
#[path = "../../kmipkit-probe/src/logs/environment.rs"]
mod environment;

use environment::Output;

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

/// Where the lines go.
#[derive(Clone)]
enum Sink {
    Function(Arc<Function>),
    /// The standard error, or the file `KMIPKIT_LOG_FILE` names.
    Output(Output),
}

/// A function of the program, as one `kmip_log_set` gave it: given again,
/// even the same, it is another.
struct Function {
    call: unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char),
    /// The caller's pointer, as a number: it is only given back.
    context: usize,
    /// How many calls of it are running. Changed only with [`STATE`] held.
    running: AtomicUsize,
}

/// What comes before the hint in the line of a failure (`Failure` of
/// `crates/kmipkit/src/logging.rs`); the bindings look for it too.
const HINT: &str = "; hint: ";

struct State {
    level: LevelFilter,
    sink: Sink,
    /// The functions set before the one set now that still have calls
    /// running: none is called again, and each leaves with its last call.
    replaced: Vec<Arc<Function>>,
}

static STATE: Mutex<State> = Mutex::new(State {
    level: LevelFilter::Off,
    sink: Sink::Output(Output::Stderr),
    replaced: Vec::new(),
});

/// Signalled when the last call of a function that was replaced returns.
static RETURNED: Condvar = Condvar::new();

thread_local! {
    /// Whether this thread is in a function lines are given to: a line it
    /// logs then is dropped, and `kmip_log_set` from it waits for nobody.
    static IN_FUNCTION: Cell<bool> = const { Cell::new(false) };
}

/// The state, for a moment. No function of the program is called while it is
/// held.
fn state() -> MutexGuard<'static, State> {
    // The state is a level and destinations: consistent even if a thread
    // panicked while holding it.
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A call of a function of the program, running while this lives: it counts
/// until it is dropped, also by a panic.
struct Running(Arc<Function>);

impl Running {
    /// Counts a call of `function`, which is the one set in the state held.
    fn new(_held: &MutexGuard<'static, State>, function: &Arc<Function>) -> Running {
        function.running.fetch_add(1, Ordering::Relaxed);
        Running(Arc::clone(function))
    }

    fn call(&self, level: u32, target: &CString, text: &CString) {
        let context = self.0.context as *mut c_void;
        let _inside = Inside::enter();
        // SAFETY: the function and its context are what the caller gave
        // `kmip_log_set`, which says until when they stay valid: at least
        // while a call is counted. The texts live for the call.
        unsafe { (self.0.call)(context, level, target.as_ptr(), text.as_ptr()) };
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut state = state();
        if self.0.running.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }
        let before = state.replaced.len();
        state.replaced.retain(|other| !Arc::ptr_eq(other, &self.0));
        if state.replaced.len() < before {
            RETURNED.notify_all();
        }
    }
}

/// This thread is in a function of the program while this lives.
struct Inside;

impl Inside {
    fn enter() -> Inside {
        IN_FUNCTION.with(|inside| inside.set(true));
        Inside
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        IN_FUNCTION.with(|inside| inside.set(false));
    }
}

struct Logger;

static LOGGER: Logger = Logger;

impl Log for Logger {
    /// Only the library's lines: those of a crate it uses are not written by
    /// the rules of `kmipkit::logging`, above all that of the secrets.
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level() && metadata.target().starts_with("kmipkit::")
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) || IN_FUNCTION.with(Cell::get) {
            return;
        }
        // Everything that is made for the line is made before the function
        // is taken, so that what is left is to call it.
        let text = record.args().to_string();
        // The hint at the end of a failure names what a C program knows, as
        // an error's does. Nothing else is touched: the rest may be the
        // server's words, which never have what comes before a hint
        // (`logging::Failure` of the library).
        let text = match text.split_once(HINT) {
            Some((failure, hint)) if record.level() == Level::Error => {
                format!("{failure}{HINT}{}", crate::status::in_c(hint))
            }
            _ => text,
        };
        let (target, line) = (c_text(record.target()), c_text(&text));
        let function = {
            let state = state();
            if record.level() > state.level {
                return;
            }
            match &state.sink {
                Sink::Function(function) => Ok(Running::new(&state, function)),
                Sink::Output(output) => Err(output.clone()),
            }
        };
        match function {
            Ok(running) => running.call(level_number(record.level()), &target, &line),
            Err(output) => output.write(record, &text),
        }
    }

    fn flush(&self) {}
}

/// Text as C reads it: a zero byte, which would end it early, written `\0`.
fn c_text(text: &str) -> CString {
    CString::new(text.replace('\0', "\\0")).unwrap_or_default()
}

fn level_number(level: Level) -> u32 {
    match level {
        Level::Error => KMIP_LOG_ERROR,
        Level::Warn => KMIP_LOG_WARN,
        Level::Info => KMIP_LOG_INFO,
        Level::Debug => KMIP_LOG_DEBUG,
        Level::Trace => KMIP_LOG_TRACE,
    }
}

fn level_filter(level: u32) -> Option<LevelFilter> {
    Some(match level {
        KMIP_LOG_OFF => LevelFilter::Off,
        KMIP_LOG_ERROR => LevelFilter::Error,
        KMIP_LOG_WARN => LevelFilter::Warn,
        KMIP_LOG_INFO => LevelFilter::Info,
        KMIP_LOG_DEBUG => LevelFilter::Debug,
        KMIP_LOG_TRACE => LevelFilter::Trace,
        _ => return None,
    })
}

/// Whether this crate's logger is the one of the process.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Sets the level and where the lines go. Then, unless this thread is in a
/// function of the program, waits for the calls still running of every
/// function replaced, now or before: not for those of the one set now, or
/// set meanwhile, which may never be none.
fn configure(level: LevelFilter, sink: Sink) {
    let mut state = state();
    state.level = level;
    // Another program's logger is that program's to set.
    if INSTALLED.load(Ordering::SeqCst) {
        log::set_max_level(level);
    }
    if let Sink::Function(function) = std::mem::replace(&mut state.sink, sink)
        && function.running.load(Ordering::Relaxed) > 0
    {
        state.replaced.push(function);
    }
    // Two threads in functions of the program that waited here for each
    // other would never go on.
    if IN_FUNCTION.with(Cell::get) {
        return;
    }
    let replaced = state.replaced.clone();
    while replaced
        .iter()
        .any(|function| function.running.load(Ordering::Relaxed) > 0)
    {
        state = RETURNED
            .wait(state)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

/// Installs the logger and reads the environment, once: what every function
/// of the ABI does first (`status::guard` and its kin) but those that only
/// give the version (`status::guard_version`), which a binding calls before
/// its program can say anything.
pub(crate) fn init() {
    start(true);
}

/// Installs the logger without reading the environment, then or later, if
/// nothing has read it yet: what `kmip_log_set` does first, so that no file
/// of the environment's is opened nor line written if the program speaks
/// first.
pub(crate) fn init_by_program() {
    start(false);
}

fn start(environment: bool) {
    static ONCE: Once = Once::new();
    // Nothing here may unwind into C.
    let _ = std::panic::catch_unwind(|| {
        ONCE.call_once(|| {
            // Another logger set first (a Rust program that links this crate
            // and has its own): the lines go to it, and this one has none.
            if log::set_logger(&LOGGER).is_err() {
                return;
            }
            INSTALLED.store(true, Ordering::SeqCst);
            log::set_max_level(LevelFilter::Off);
            if environment {
                from_environment();
            }
        });
    });
}

/// What `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` say ([`environment::read`]).
fn from_environment() {
    let Some((level, output)) = environment::read() else {
        return;
    };
    let turned_on = environment::turned_on(level, &output);
    configure(level, Sink::Output(output));
    log::info!(target: logging::FFI, "{turned_on}");
}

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
        let level = level_filter(level).ok_or_else(|| {
            Failure::argument("the level of the logs is not one of KMIP_LOG_OFF to KMIP_LOG_TRACE")
        })?;
        match function {
            Some(call) => configure(
                level,
                Sink::Function(Arc::new(Function {
                    call,
                    context: context as usize,
                    running: AtomicUsize::new(0),
                })),
            ),
            None => {
                configure(level, Sink::Output(Output::Stderr));
                log::info!(
                    target: logging::FFI,
                    "conn=- call=- logs at {}, set by the program, to {}",
                    level.as_str().to_lowercase(),
                    Output::Stderr.describe()
                );
            }
        }
        Ok(())
    })
}

/// The level the logs are at now: `KMIP_LOG_OFF` unless the program or the
/// environment turned them on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_log_level() -> u32 {
    guard_value(KMIP_LOG_OFF, || match state().level {
        LevelFilter::Off => KMIP_LOG_OFF,
        LevelFilter::Error => KMIP_LOG_ERROR,
        LevelFilter::Warn => KMIP_LOG_WARN,
        LevelFilter::Info => KMIP_LOG_INFO,
        LevelFilter::Debug => KMIP_LOG_DEBUG,
        LevelFilter::Trace => KMIP_LOG_TRACE,
    })
}

#[cfg(test)]
mod tests {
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

//! Where the lines of a C library of the repository go: the function its
//! program gave, the standard error or a file. The two libraries,
//! `kmipkit_c` and `kmipkit_agility_c`, have this module, the second by
//! `#[path]`: each has its own logger. What includes it gives it `in_c`, how a
//! hint names what a C program knows, and `NAME`, the target of its first line.

use std::cell::Cell;
use std::ffi::{CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once};

use kmipkit::logging::LevelFilter;
use log::{Level, Log, Metadata, Record};

use super::{NAME, in_c};

/// What the environment says of the logs and how a line is written: the
/// same code as that of the programs `kmipkit-probe` and `kmipkit-verify`.
/// It lives in the probe because a crate that is published can only have
/// files of its own.
#[path = "../../../kmipkit-probe/src/logs/environment.rs"]
mod environment;

use environment::Output;

/// A function that receives the lines: its context, the level of the line (1,
/// an error, to 5), its target and its text.
pub(crate) type Call = unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char);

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
    call: Call,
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
                format!("{failure}{HINT}{}", in_c(hint))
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

pub(crate) fn level_number(level: Level) -> u32 {
    match level {
        Level::Error => 1,
        Level::Warn => 2,
        Level::Info => 3,
        Level::Debug => 4,
        Level::Trace => 5,
    }
}

pub(crate) fn level_filter(level: u32) -> Option<LevelFilter> {
    Some(match level {
        0 => LevelFilter::Off,
        1 => LevelFilter::Error,
        2 => LevelFilter::Warn,
        3 => LevelFilter::Info,
        4 => LevelFilter::Debug,
        5 => LevelFilter::Trace,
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
    log::info!(target: NAME, "{turned_on}");
}

/// The logs from `level` down to `call`, with its `context`, or to the standard
/// error if there is none: whether there is a level of that number.
pub(crate) fn set(level: u32, call: Option<Call>, context: *mut c_void) -> bool {
    let Some(level) = level_filter(level) else {
        return false;
    };
    match call {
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
                target: NAME,
                "conn=- call=- logs at {}, set by the program, to {}",
                level.as_str().to_lowercase(),
                Output::Stderr.describe()
            );
        }
    }
    true
}

/// The number of the level the logs are at now.
pub(crate) fn level() -> u32 {
    state().level.to_level().map_or(0, level_number)
}

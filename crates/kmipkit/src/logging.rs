//! The library's logs: what it does inside, for whoever develops or
//! diagnoses a program, through the [`log`] facade.
//!
//! The library never installs a logger: a Rust program sees these logs
//! through the one it installs, and sees nothing without one. They are for
//! development: a program in production leaves them off. With
//! [`env_logger`](https://docs.rs/env_logger), for example, the variable
//! `RUST_LOG=kmipkit=debug` turns them on:
//!
//! ```text
//! RUST_LOG=kmipkit=debug cargo run --example key_lifecycle
//! ```
//!
//! The variable the C library and every binding read, `KMIPKIT_LOG`, is
//! read here only by [`env_level`], for a program that wants it to mean
//! the same:
//!
//! ```no_run
//! # struct Logger;
//! # impl log::Log for Logger {
//! #     fn enabled(&self, _: &log::Metadata<'_>) -> bool { true }
//! #     fn log(&self, record: &log::Record<'_>) { eprintln!("{}", record.args()) }
//! #     fn flush(&self) {}
//! # }
//! # static LOGGER: Logger = Logger;
//! // The program's own logger, set once.
//! log::set_logger(&LOGGER).unwrap();
//! log::set_max_level(kmipkit::logging::env_level().unwrap_or(log::LevelFilter::Off));
//! ```
//!
//! # What is logged
//!
//! Each line has a target ([`TARGETS`]) and starts with the connection and
//! the call it is about (`conn=3 call=17`, `-` where there is none), so that
//! one request can be followed among many:
//!
//! | Level | What |
//! |---|---|
//! | error | A call failed: its error, where it comes from, its hint. |
//! | warn | What the library tolerated or adjusted: a request sent again, a connection opened again, attributes kept that are not as KMIP defines them, a server answering in another KMIP version than asked, an answer that cannot be read taken as a refusal while agreeing on the version. |
//! | info | A connection opened or closed (host, port, transport, encoding, KMIP version), a pool made or closed, a profile in use, loaded or identified, a listener started or stopped. |
//! | debug | Each request and response in short (operations, how many, sizes, time), what a pool lends, the settings in force when connecting. |
//! | trace | Each message as text without its secrets, the steps of encoding and decoding, byte counts, the stages of a TLS handshake. |
//!
//! **Never a secret**: no key material, password, plaintext or answer that
//! could not be read. A message is written only as
//! [`codec::describe`](crate::codec::describe) writes it, which hides
//! those. A log does carry host names, object identifiers and names, which
//! say something about a system: keep a log file where only its readers can
//! read it.
//!
//! A log that is off costs a comparison: nothing is formatted, nothing
//! allocated.
//!
//! Logs and the trace ([`ClientBuilder::trace`](crate::client::ClientBuilder::trace))
//! differ: the trace gives the program the events of one connection, as
//! data, whatever the logger; the logs tell a developer what the library
//! does inside, for every connection, when a logger shows them.

use std::cell::Cell;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

pub use log::LevelFilter;

#[doc(hidden)]
pub use crate::module::privileged;

/// The variable of the environment that turns the logs of the C library
/// and of every binding on, with a level: `KMIPKIT_LOG=debug`. A Rust
/// program reads it with [`env_level`], if it wants to.
pub const ENV: &str = "KMIPKIT_LOG";

/// The variable of the environment with a file for the C library and the
/// bindings to write their logs to, instead of the standard error.
pub const ENV_FILE: &str = "KMIPKIT_LOG_FILE";

/// The target of what a client does: its calls, requests and responses.
pub const CLIENT: &str = "kmipkit::client";
/// The target of what a transport does: connections, TLS, HTTPS, the bytes
/// of JSON and XML.
pub const TRANSPORT: &str = "kmipkit::transport";
/// The target of what a pool does.
pub const POOL: &str = "kmipkit::pool";
/// The target of the server profiles: loaded, identified, in use.
pub const PROFILES: &str = "kmipkit::profiles";
/// The target of what a listener does.
pub const LISTENER: &str = "kmipkit::listener";
/// The target of the C library's own lines (`kmipkit-ffi`).
pub const FFI: &str = "kmipkit::ffi";

/// Every target the library logs with. All start with `kmipkit`, so a
/// filter on `kmipkit` takes them all.
pub const TARGETS: [&str; 6] = [CLIENT, TRANSPORT, POOL, PROFILES, LISTENER, FFI];

/// The level a text names: `off`, `error`, `warn`, `info`, `debug` or
/// `trace`, in any case and with spaces around; `None` for anything else.
///
/// ```
/// use kmipkit::logging::{LevelFilter, parse_level};
///
/// assert_eq!(parse_level("debug"), Some(LevelFilter::Debug));
/// assert_eq!(parse_level(" WARN "), Some(LevelFilter::Warn));
/// assert_eq!(parse_level("loud"), None);
/// ```
pub fn parse_level(text: &str) -> Option<LevelFilter> {
    let level = match text.trim().to_ascii_lowercase().as_str() {
        "off" => LevelFilter::Off,
        "error" => LevelFilter::Error,
        "warn" | "warning" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => return None,
    };
    Some(level)
}

/// The level [`ENV`] (`KMIPKIT_LOG`) names, if it is set to one
/// ([`parse_level`]). `None` if it is not set, or set to something else, or if the
/// program has more rights than who started it (setuid): that person wrote the
/// environment.
pub fn env_level() -> Option<LevelFilter> {
    if privileged() {
        return None;
    }
    parse_level(&std::env::var(ENV).ok()?)
}

/// A new number for a connection, a pool or a listener: the first is 1.
pub(crate) fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

thread_local! {
    /// The connection and the call this thread is working for, while a
    /// client is: what the lines of the layers under it start with.
    static CURRENT: Cell<Ids> = const { Cell::new(Ids::NONE) };
}

/// A timeout of a builder, as a line says it: not given (the transport's),
/// none, or how long.
pub(crate) struct Limit(pub(crate) Option<Option<std::time::Duration>>);

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => f.write_str("the default"),
            Some(None) => f.write_str("none"),
            Some(Some(limit)) => Time(limit).fmt(f),
        }
    }
}

/// How long something took or may take, as `{:?}` writes it but in ASCII:
/// `226.454us`, where Rust writes the Greek letter. The library's own texts
/// are ASCII, so that any console shows them (`cargo xtask check`).
pub(crate) struct Time(pub(crate) std::time::Duration);

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format!("{:?}", self.0).replace('\u{b5}', "u"))
    }
}

/// An error at the end of its line: its message and, if it has one, its
/// hint after [`HINT`]. It is made only if the line is written. The C
/// library looks for the hint there, to give it the names of C, and each
/// binding its own: so a server whose words have what comes before a hint
/// has its colon escaped, and what follows it in a line is always the
/// library's.
pub(crate) struct Failure<'a>(pub(crate) &'a crate::client::Error);

impl fmt::Display for Failure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&cut(self.0.to_string().replace(HINT, "; hint\\u{3a} ")))?;
        match self.0.hint() {
            Some(hint) => write!(f, "{HINT}{hint}"),
            None => Ok(()),
        }
    }
}

/// The most characters that a line about a failure has of its message.
const LONGEST: usize = 8192;

/// `text`, cut at [`LONGEST`] characters and with how many it has: a server
/// writes part of the message of an error, of any length.
pub(crate) fn cut(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(LONGEST) {
        let length = text.chars().count();
        text.truncate(end);
        text.push_str(&format!("... (cut, of {length} characters)"));
    }
    text
}

/// What comes before the hint in the line of a failure.
const HINT: &str = "; hint: ";

/// The connection and the call a line is about, as it starts with them:
/// `conn=3 call=17`, `-` for what is not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ids {
    pub(crate) conn: Option<u64>,
    pub(crate) call: Option<u64>,
}

impl Ids {
    pub(crate) const NONE: Ids = Ids {
        conn: None,
        call: None,
    };

    /// Those of the client this thread is working for, if any.
    pub(crate) fn current() -> Ids {
        CURRENT.with(Cell::get)
    }

    /// Those of a connection, without a call.
    pub(crate) fn conn(conn: u64) -> Ids {
        Ids {
            conn: Some(conn),
            call: None,
        }
    }
}

impl fmt::Display for Ids {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.conn {
            Some(conn) => write!(f, "conn={conn}")?,
            None => f.write_str("conn=-")?,
        }
        match self.call {
            Some(call) => write!(f, " call={call}"),
            None => f.write_str(" call=-"),
        }
    }
}

/// While it lives, the lines of this thread are about `ids`; then about
/// what they were before. Nothing is done while the logs are off.
pub(crate) struct Scope(Option<Ids>);

impl Scope {
    pub(crate) fn enter(ids: Ids) -> Scope {
        if log::max_level() == LevelFilter::Off {
            return Scope(None);
        }
        Scope(Some(CURRENT.with(|current| current.replace(ids))))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(before) = self.0 {
            CURRENT.with(|current| current.set(before));
        }
    }
}

/// `future`, whose lines are about `ids` on whichever thread each step of
/// it runs: what a [`Scope`] is for a call that blocks.
#[cfg(feature = "tokio")]
pub(crate) async fn scoped<F: Future>(ids: Ids, future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |context| {
        let _scope = Scope::enter(ids);
        future.as_mut().poll(context)
    })
    .await
}

/// The numbers of a client: its connection, and its calls one after
/// another. A call starts when its message is sent, or when it fails before
/// that, and ends when it returns.
#[derive(Debug)]
pub(crate) struct Calls {
    conn: u64,
    /// The number of the last call that started.
    call: AtomicU64,
    /// Whether that call has not ended yet.
    open: std::sync::atomic::AtomicBool,
}

impl Calls {
    pub(crate) fn new() -> Calls {
        Calls {
            conn: next_id(),
            call: AtomicU64::new(0),
            open: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The number of the connection.
    pub(crate) fn conn(&self) -> u64 {
        self.conn
    }

    /// The ids of the call in progress, starting one if none is.
    pub(crate) fn start(&self) -> Ids {
        let call = if self.open.swap(true, Ordering::Relaxed) {
            self.call.load(Ordering::Relaxed)
        } else {
            self.call.fetch_add(1, Ordering::Relaxed) + 1
        };
        Ids {
            conn: Some(self.conn),
            call: Some(call),
        }
    }

    /// Ends the call in progress, if one is: the future of an asynchronous
    /// one was dropped before it said how it ended.
    #[cfg(feature = "tokio")]
    pub(crate) fn forget(&self) {
        self.open.store(false, Ordering::Relaxed);
    }

    /// The ids of the call in progress, which ends: the next starts anew.
    pub(crate) fn end(&self) -> Ids {
        let ids = self.start();
        self.open.store(false, Ordering::Relaxed);
        ids
    }
}

/// Logs a line at `level` with `target`, on one line whatever it has in it
/// ([`OneLine`](crate::codec::OneLine)), starting with the ids of the
/// client this thread works for ([`Ids::current`]). The arguments are only
/// evaluated if the line is logged.
macro_rules! log_line {
    ($level:ident, $target:expr, $($arg:tt)+) => {
        ::log::$level!(
            target: $target,
            "{} {}",
            $crate::logging::Ids::current(),
            $crate::codec::OneLine(format_args!($($arg)+))
        )
    };
}

/// The same, with the ids given.
macro_rules! log_line_of {
    ($level:ident, $target:expr, $ids:expr, $($arg:tt)+) => {
        ::log::$level!(
            target: $target,
            "{} {}",
            $ids,
            $crate::codec::OneLine(format_args!($($arg)+))
        )
    };
}

/// Logs a message at `trace` after its name (`request`), as
/// [`codec::describe`](crate::codec::describe) writes it: the only lines of
/// the logs that have more lines in them, one for each item, whose texts
/// cannot add another.
macro_rules! log_message_of {
    ($target:expr, $ids:expr, $name:expr, $message:expr) => {
        ::log::trace!(target: $target, "{} {} message:\n{}", $ids, $name, $message)
    };
}

pub(crate) use {log_line, log_line_of, log_message_of};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_read_from_their_names() {
        for (text, level) in [
            ("off", LevelFilter::Off),
            ("ERROR", LevelFilter::Error),
            ("Warn", LevelFilter::Warn),
            ("warning", LevelFilter::Warn),
            ("info", LevelFilter::Info),
            (" debug\n", LevelFilter::Debug),
            ("trace", LevelFilter::Trace),
        ] {
            assert_eq!(parse_level(text), Some(level), "{text:?}");
        }
        for wrong in ["", "5", "verbose", "kmipkit=debug"] {
            assert_eq!(parse_level(wrong), None, "{wrong:?}");
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_call_after_an_abandoned_one_has_its_own_number() {
        let calls = Calls::new();
        let abandoned = calls.start().call;
        calls.forget();
        assert_ne!(calls.start().call, abandoned);
    }

    #[test]
    fn a_time_is_written_in_ascii() {
        for (nanoseconds, text) in [
            (226_454, "226.454us"),
            (12, "12ns"),
            (2_500_000, "2.5ms"),
            (3_000_000_000, "3s"),
        ] {
            let time = std::time::Duration::from_nanos(nanoseconds);
            assert_eq!(Time(time).to_string(), text);
        }
    }

    #[test]
    fn a_call_has_one_number_from_its_start_to_its_end() {
        let calls = Calls::new();
        let first = calls.start();
        assert_eq!(first.call, Some(1));
        assert_eq!(calls.start(), first, "the same call");
        assert_eq!(calls.end(), first);
        // A call that fails before it sends anything starts and ends at once.
        assert_eq!(calls.end().call, Some(2));
        assert_eq!(calls.start().call, Some(3));
        assert_eq!(
            Ids::conn(7).to_string(),
            "conn=7 call=-",
            "what a line without a call starts with"
        );
    }
}

//! What `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` say, and how a line of the
//! library's logs is written to the standard error or to that file.
//!
//! One source for the programs of the repository and the C library, so that
//! the variables and the lines are the same in all of them: `kmipkit-probe`
//! (`mod.rs`, beside this file), `kmipkit-verify` (by `#[path]`, through
//! `mod.rs`) and `kmipkit-ffi` (this file alone, by `#[path]`, since its own
//! logger can also give the lines to a C function). It is not in `kmipkit`,
//! which installs no logger and has none to offer (decision 0032), and it is
//! in the probe because a published crate can only have files of its own.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::logging::{self, LevelFilter};
use log::Record;

/// Where the lines are written. Without a lock, neither one of ours nor that of
/// the standard library: a child of a process that has several threads (`fork`)
/// would wait for ever for one that another thread had. A line is one write, and
/// the system does not mix it with others at the end of a file.
#[derive(Clone)]
pub(crate) enum Output {
    /// The standard error.
    Stderr,
    /// The file `KMIPKIT_LOG_FILE` names.
    File(Arc<File>),
}

impl Output {
    /// Where the lines go, for the line that says so.
    pub(crate) fn describe(&self) -> &'static str {
        match self {
            Output::Stderr => "the standard error",
            Output::File(_) => "the file KMIPKIT_LOG_FILE names",
        }
    }

    /// Writes a line: the time in UTC, the level, the target and `text`. A
    /// line that cannot be written is lost: there is nowhere to say it.
    pub(crate) fn write(&self, record: &Record<'_>, text: &str) {
        let line = format!(
            "{} {:<5} {}: {text}\n",
            utc_now(),
            record.level(),
            record.target()
        );
        let _ = match self {
            Output::Stderr => stderr(line.as_bytes()),
            Output::File(file) => (&**file).write_all(line.as_bytes()),
        };
    }
}

/// The level and the place the environment asks for; `None` if it asks for
/// nothing. A value that is not a level, or a file that cannot be opened, is
/// said in one line on the standard error and otherwise ignored.
pub(crate) fn read() -> Option<(LevelFilter, Output)> {
    let value = std::env::var_os(logging::ENV)?;
    let Some(level) = value.to_str().and_then(logging::parse_level) else {
        complain(format_args!(
            "KMIPKit: {}={value:?} is not a level (off, error, warn, info, debug, trace): the \
             library's logs stay off",
            logging::ENV
        ));
        return None;
    };
    let output = match std::env::var_os(logging::ENV_FILE) {
        Some(path) if !path.is_empty() => match open(&path) {
            Ok(file) => Output::File(Arc::new(file)),
            Err(error) => {
                complain(format_args!(
                    "KMIPKit: cannot open {}={path:?} ({error}): the library's logs go to the \
                     standard error",
                    logging::ENV_FILE
                ));
                Output::Stderr
            }
        },
        _ => Output::Stderr,
    };
    Some((level, output))
}

/// The first line of logs the environment turned on.
pub(crate) fn turned_on(level: LevelFilter, output: &Output) -> String {
    format!(
        "conn=- call=- logs at {}, from {}, to {}",
        level.as_str().to_lowercase(),
        logging::ENV,
        output.describe()
    )
}

/// Writes on the standard error, wherever it leads now.
#[cfg(unix)]
fn stderr(line: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsFd;
    let stderr = std::io::stderr();
    match stderr.as_fd().try_clone_to_owned() {
        Ok(own) => File::from(own).write_all(line),
        // The process has no descriptor left, and this may be the line that says
        // so: written with the lock then.
        Err(_) => stderr.lock().write_all(line),
    }
}

/// Writes on the standard error. There is no `fork` here.
#[cfg(not(unix))]
fn stderr(line: &[u8]) -> std::io::Result<()> {
    std::io::stderr().lock().write_all(line)
}

/// One line on the standard error, which may be closed: nothing then.
fn complain(text: std::fmt::Arguments<'_>) {
    let _ = stderr(format!("{text}\n").as_bytes());
}

/// The file of the logs, appended to, and made readable and writable by
/// its owner alone if it is new.
fn open(path: &OsStr) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// The time now in UTC, to the millisecond: `2026-12-10T09:30:00.123Z`.
fn utc_now() -> String {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = since.as_secs() as i64;
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Howard Hinnant's days_from_civil, backwards.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        since.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a child of `fork` finds: a lock of the standard error that is never
    /// left.
    #[test]
    #[cfg(unix)]
    fn a_line_waits_for_no_lock() {
        let _held = std::io::stderr().lock();
        let (done, written) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            complain(format_args!("a line of a test"));
            done.send(stderr(b"").is_ok())
        });
        let limit = std::time::Duration::from_secs(10);
        assert_eq!(written.recv_timeout(limit), Ok(true));
    }

    #[test]
    fn the_time_is_written_in_utc() {
        let now = utc_now();
        assert_eq!(now.len(), "2026-12-10T09:30:00.123Z".len(), "{now}");
        assert!(now.starts_with("20") && now.ends_with('Z'), "{now}");
    }
}

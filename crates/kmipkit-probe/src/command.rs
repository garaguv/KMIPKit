//! The command `kmipkit-probe`, whole: it reads the options, measures or
//! cleans up, says on the standard output what it found and writes the
//! files. The program of this crate and the command of every other language
//! (through the C library) are this function, so all of them take the same
//! options and write the same files.
//!
//! It catches no signal: whoever runs it does, and sets `stop`.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::logging::privileged;

use crate::files;
use crate::ledger::Held;
use crate::options::{self, Cli, Command};
use crate::output::for_terminal;
use crate::{Exit, LedgerFile, Progress, Remains, Transcript};

/// Writes a line on the standard output. A reader that went away
/// (`kmipkit-probe | head`) does not end the run before its files are
/// written. What the server or a ledger says is in some: no character of it
/// acts on the terminal ([`for_terminal`]).
macro_rules! say {
    ($($text:tt)*) => {{
        let _ = writeln!(io::stdout(), "{}", for_terminal(&format!($($text)*)));
    }};
}

/// The same on the standard error, where the problems go.
macro_rules! complain {
    ($($text:tt)*) => {{
        let _ = writeln!(
            io::stderr(),
            "kmipkit-probe: {}",
            for_terminal(&format!($($text)*))
        );
    }};
}

/// Runs the command with `arguments` (without the name of the program) and
/// the variables `KMIPKIT_PROBE_*` of the process, and returns the exit code
/// of the process: that of [`Exit`]. In a program with more rights than who
/// started it (setuid) the variables are not read: that person would choose where
/// it writes its files.
///
/// When `stop` becomes true the measuring ends, the cleanup runs and the
/// report is written. The cleanup itself does not end: with `--cleanup`, the
/// run under way is finished, if its server has answered, and the next ones are
/// left for another time.
pub fn run(arguments: impl IntoIterator<Item = String>, stop: &Arc<AtomicBool>) -> i32 {
    let command = match privileged() {
        true => options::parse(arguments, |_| None),
        false => options::check_variables(std::env::vars_os())
            .and_then(|()| options::parse(arguments, |name| std::env::var(name).ok())),
    };
    let command = match command {
        Ok(command) => command,
        Err(error) => {
            complain!("{error}");
            return Exit::Failed.code();
        }
    };
    let result = match command {
        Command::Help(text) => {
            let _ = write!(io::stdout(), "{text}");
            return Exit::Done.code();
        }
        Command::Probe(cli) => probe(cli, stop),
        Command::Cleanup(cli) => cleanup(cli, stop),
    };
    match result {
        Ok(exit) => exit.code(),
        Err(error) => {
            complain!("{error}");
            Exit::Failed.code()
        }
    }
}

fn probe(mut cli: Cli, stop: &Arc<AtomicBool>) -> Result<Exit, String> {
    // Everything that can fail here does before anything is asked of the
    // server.
    fs::create_dir_all(&cli.out).map_err(|error| at(&cli.out, &error))?;
    if let Some(path) = &cli.replay {
        let text = fs::read_to_string(path).map_err(|error| at(path, &error))?;
        cli.options.replay =
            Some(Transcript::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    let transcript = match &cli.transcript {
        Some(path) => Some((path.as_path(), new_transcript(path)?)),
        None => None,
    };
    let run = cli.run.clone().unwrap_or_else(crate::new_run_id);
    cli.options.run_id = Some(run.clone());
    cli.options.record = transcript.is_some();
    if cli.options.replay.is_none() {
        cli.options.ledger = Some(cli.out.join(crate::ledger_file(&run)));
    }
    cli.options.stop = Some(Arc::clone(stop));
    // How far it is, where a person is looking.
    let shown = io::stderr().is_terminal();
    if shown {
        cli.options.progress = Some(Progress::new(|number, what| {
            let what: String = for_terminal(what).chars().take(60).collect();
            let _ = write!(io::stderr(), "\r  request {number}: {what:<60}");
        }));
    }
    say!("kmipkit-probe: run {run} against {}", cli.options.host);

    let probe = crate::run(&cli.options);
    if shown {
        let _ = write!(io::stderr(), "\r{:<80}\r", "");
    }

    for finding in &probe.findings {
        say!("  {:<22} {}", finding.setting, finding.outcome.describe());
    }
    // What departs from KMIP and no setting changes: the rest is in the
    // report.
    for seen in &probe.observations {
        if seen.verdict == crate::Verdict::Deviates {
            say!("  departs from KMIP: {}", seen.describe());
        }
    }
    for checked in &probe.objects {
        say!(
            "  object {} ({}): {}",
            checked.made.id,
            checked.made.name,
            match &checked.remains {
                Remains::Nothing => "gone".to_string(),
                Remains::DestroyedRecord(_) => "destroyed; the server keeps a record".into(),
                Remains::Unusable(_) => "destroyed; nothing usable".into(),
                Remains::Left(why) => format!("MAY STILL BE USABLE: {why}"),
            }
        );
    }
    // Every file is written, whatever happens to another.
    let mut written = files::create_numbered(
        &cli.out,
        &slug(&format!(
            "{} {}",
            cli.options
                .product
                .as_deref()
                .or(probe.identity.name())
                .unwrap_or_default(),
            cli.options
                .product_version
                .as_deref()
                .or(probe.identity.server_version.as_deref())
                .unwrap_or_default()
        )),
        &[
            ("-profile.yaml", probe.profile.as_deref()),
            ("-report.md", Some(&probe.report)),
        ],
    );
    if let (Some((path, mut file)), Some(transcript)) = (transcript, &probe.transcript) {
        let result = file.write_all(transcript.text().as_bytes());
        written.push((path.to_path_buf(), result));
    }
    let mut exit = probe.exit;
    for (path, result) in written {
        let name = path.to_string_lossy();
        let what = match &cli.transcript {
            Some(transcript) if *transcript == path => "transcript",
            _ if name.ends_with(".yaml") => "profile",
            _ => "report",
        };
        match result {
            Ok(()) => say!("{what} written to {}", path.display()),
            Err(error) => {
                complain!("{}", at(&path, &error));
                exit = Exit::Failed;
            }
        }
    }
    for problem in &probe.problems {
        complain!("{problem}");
    }
    Ok(exit)
}

/// An error about the file at `path`.
fn at(path: &Path, error: &io::Error) -> String {
    format!("{}: {error}", path.display())
}

/// The file of the transcript, made before the run: for its owner alone,
/// and never over one that is there.
fn new_transcript(path: &Path) -> Result<File, String> {
    files::create_private(path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => format!(
            "--transcript {}: it is there already, and is not written over",
            path.display()
        ),
        _ => format!("--transcript {}: {error}", path.display()),
    })
}

/// Cleans up the run `--run` names, or every run with a ledger in `--out`
/// that does not say it left nothing. What fails with one does not keep the
/// others from their cleanup.
fn cleanup(cli: Cli, stop: &Arc<AtomicBool>) -> Result<Exit, String> {
    let mut exit = Exit::Done;
    let mut ledgers = Vec::new();
    if let Some(run) = &cli.run {
        fs::create_dir_all(&cli.out).map_err(|error| at(&cli.out, &error))?;
        let path = cli.out.join(crate::ledger_file(run));
        let path = path.symlink_metadata().is_ok().then_some(path);
        let (held, ledger) = LedgerFile::to_clean_held(path.as_deref(), Some(run))?;
        ledgers.push((path, held, ledger));
    } else {
        let paths = ledgers_in(&cli.out)?;
        if paths.is_empty() {
            return Err(format!(
                "no ledger (kmipkit-probe-<run>.ledger) in {}, so nothing was cleaned up; --out \
                 says where the run wrote it, and --run ID looks for the objects of a run \
                 without it",
                cli.out.display()
            ));
        }
        for path in paths {
            let ledger = Held::open(&path).and_then(|(held, ledger)| {
                let name = crate::ledger_file(&ledger.run);
                if path.file_name().and_then(|name| name.to_str()) == Some(&name) {
                    Ok((held, ledger))
                } else {
                    Err(format!(
                        "{}: it is the ledger of the run {}, whose name is {name}",
                        path.display(),
                        ledger.run
                    ))
                }
            });
            match ledger {
                // A run whose own cleanup ended with nothing left needs none.
                Ok((_, ledger)) if ledger.clean => {}
                Ok((held, ledger)) => ledgers.push((Some(path), Some(held), ledger)),
                Err(why) => {
                    complain!("{why}");
                    exit = Exit::Failed;
                }
            }
        }
        if ledgers.is_empty() && exit == Exit::Done {
            say!(
                "kmipkit-probe: every ledger in {} says its run left nothing; --run ID looks again",
                cli.out.display()
            );
        }
    }
    for (path, held, ledger) in ledgers {
        if stop.load(Ordering::SeqCst) {
            complain!(
                "told to stop: the run {} was not cleaned up; `--cleanup` does it",
                ledger.run
            );
            exit = Exit::Failed;
            continue;
        }
        say!(
            "kmipkit-probe: cleanup of run {} ({})",
            ledger.run,
            path.as_ref().map_or_else(
                || "without its ledger".to_string(),
                |path| path.display().to_string()
            )
        );
        let cleanup = crate::finish(&cli.options, &ledger, held, Some(stop));
        for checked in &cleanup.objects {
            say!(
                "  object {} ({}): {}",
                checked.made.id,
                checked.made.name,
                checked.destroy
            );
        }
        for problem in &cleanup.problems {
            complain!("{problem}");
        }
        if cleanup.exit != Exit::Done {
            exit = Exit::Failed;
        }
        let name = format!("kmipkit-probe-{}-cleanup", ledger.run);
        let texts = [(".md", Some(cleanup.report.as_str()))];
        for (path, result) in files::create_numbered(&cli.out, &name, &texts) {
            match result {
                Ok(()) => say!("report written to {}", path.display()),
                Err(error) => {
                    complain!("{}", at(&path, &error));
                    exit = Exit::Failed;
                }
            }
        }
    }
    Ok(exit)
}

/// The ledgers in `directory`, by name.
fn ledgers_in(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(directory).map_err(|error| at(directory, &error))?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(|error| at(directory, &error))?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|n| n.starts_with("kmipkit-probe-") && n.ends_with(".ledger")) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// A file name from what the server says of itself: letters, digits, dots
/// and hyphens, as `kmipkit-verify` names its report.
fn slug(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches(|c| c == '-' || c == '.');
    if slug.is_empty() {
        "kmip-server".into()
    } else {
        slug.chars().take(80).collect()
    }
}

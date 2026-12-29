//! `kmipkit`: the command line of KMIPKit, for administrators and scripts.
//! Keys, envelope encryption of files and crypto-agility policies against a
//! KMIP server. `kmipkit --help` lists the commands; `docs/cli.md` is the
//! guide, and says what each exit status and each `--json` shape is.

mod args;
mod commands;
mod completions;
mod connection;
mod dry_run;
mod each;
mod findings;
mod items;
mod server;

use std::io::Write;
use std::process::ExitCode;

use serde_json::{Value, json};

use args::Run;
use connection::Settings;

/// It went well.
pub const OK: u8 = 0;
/// It failed: the server, the connection, a file.
pub const FAILED: u8 = 1;
/// The command line is wrong, or a confirmation is missing.
pub const USAGE: u8 = 2;
/// It ran, and found something: a policy that is not valid, keys that break
/// it, a KMS that cannot do what it asks, a certificate that ends soon, a request
/// that `--policy-mode warn` let through.
pub const FINDINGS: u8 = 3;

/// Why a command did not end well.
pub enum Failure {
    /// The command line is wrong.
    Usage(String),
    /// The library failed.
    Kmip(kmipkit::Error),
    /// Something else failed, with a hint or none.
    Other(String, Option<String>),
}

impl Failure {
    /// Its kind, what it says and its hint: those of an error of `--json`.
    pub fn said(&self) -> (String, String, Option<String>) {
        match self {
            Failure::Usage(message) => ("usage".into(), message.clone(), None),
            Failure::Other(message, hint) => ("failed".into(), message.clone(), hint.clone()),
            Failure::Kmip(error) => (
                error.kind().to_string(),
                error.to_string(),
                error.hint().map(|hint| hint.to_string()),
            ),
        }
    }
}

impl From<kmipkit::Error> for Failure {
    fn from(error: kmipkit::Error) -> Failure {
        Failure::Kmip(error)
    }
}

/// What a command found: its JSON shape, the same for people, and the exit
/// status.
pub struct Done {
    /// The `--json` document.
    pub json: Value,
    /// The text for people.
    pub text: String,
    /// The exit status.
    pub code: u8,
}

impl Done {
    /// It went well.
    pub fn ok(json: Value, text: impl Into<String>) -> Done {
        Done {
            json,
            text: text.into(),
            code: OK,
        }
    }
}

/// `text` for a terminal: what a server said (a key's name, an error) cannot
/// move the cursor, clear a line or write the clipboard. `--json` escapes by
/// itself.
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// What a server or a file says, as [`plain`] and on one line: it cannot begin
/// another, which would pass for one of this program.
pub fn one_line(text: &str) -> String {
    plain(text).replace('\n', "\\n")
}

/// A document as JSON for a terminal: as [`plain`], written so that it is
/// still JSON. Only a string can hold such a character, and serde escapes
/// those below U+0020 but not DEL nor U+0080 to U+009F.
fn plain_json(document: &Value) -> String {
    format!("{document:#}")
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                format!("\\u{:04x}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Runs a command line and says how it ended.
fn run(arguments: Vec<String>) -> u8 {
    // Not what comes after `--`: that is of the program of `kmipkit run`.
    let mut own = arguments.iter().take_while(|argument| *argument != "--");
    let mut json = own.any(|argument| argument == "--json");
    let mut lists_findings = false;
    let result = args::parse(arguments).and_then(|args| {
        let Some(args) = args else {
            return Ok(None);
        };
        json |= matches!(args.value("format"), Some("json" | "cbom"));
        // A CBOM has the fields of its own standard.
        lists_findings =
            args.value("policy-mode").is_some() && args.value("format") != Some("cbom");
        let done = match args.command.run {
            Run::Offline(function) => function(&args),
            Run::Settings(function) => function(&args, &Settings::read(&args)?),
            Run::Client(function) => {
                let (mut client, guard) = Settings::read(&args)?.connect(&args)?;
                if args.reads_ids() {
                    each::id(&args, |args| function(args, &mut client, guard.as_ref()))
                } else {
                    function(&args, &mut client, guard.as_ref())
                }
            }
        };
        // In a dry run a command ends where it would have changed something.
        dry_run::told().map_or(done, Ok).map(Some)
    });
    let findings = findings::take();
    match result {
        Ok(None) => OK,
        Ok(Some(mut done)) => {
            if done.code == OK && !findings.is_empty() {
                done.code = FINDINGS;
            }
            if lists_findings && let Some(document) = done.json.as_object_mut() {
                document.insert("findings".into(), json!(findings));
            }
            let mut out = std::io::stdout().lock();
            let written = if json && done.json != Value::Null {
                writeln!(out, "{}", plain_json(&done.json))
            } else {
                write!(out, "{}", plain(&done.text))
            };
            // A closed pipe (`| head`) is not a failure of the command.
            drop(written);
            done.code
        }
        Err(failure) => {
            let code = match failure {
                Failure::Usage(_) => USAGE,
                _ => FAILED,
            };
            let (kind, message, hint) = failure.said();
            if json {
                let mut document =
                    json!({"error": {"kind": kind, "message": message, "hint": hint}});
                if lists_findings {
                    document["findings"] = json!(findings);
                }
                eprintln!("{}", plain_json(&document));
            } else {
                eprintln!("kmipkit: error ({kind}): {}", plain(&message));
                if let Some(hint) = hint {
                    eprintln!("hint: {}", plain(&hint));
                }
            }
            code
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args().skip(1).collect()))
}

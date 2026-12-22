//! Envelope encryption (`kmipkit::envelope`, docs/envelope.md) against the
//! server: data sealed here with a data key that a KMS key protects with
//! *Encrypt* and *Decrypt* in AES-GCM, opened again, refused when changed,
//! and moved to another KMS key, one message or a folder of files at once.
//! The library does the work: a check that does not pass says what a program
//! that seals data cannot do on this server.

use std::fs;
use std::path::PathBuf;

use kmipkit::envelope::Envelope;
use kmipkit::{Error, ErrorKind};

use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::kit::{self, cipher_usage};

const AREA: Area = Area::Agility;

/// The data the checks seal.
const PLAINTEXT: &[u8] = b"kmipkit envelope";
/// The context the data is sealed with.
const CONTEXT: &[u8] = b"table=users;column=iban";

pub fn run(s: &mut Session) {
    s.check(
        AREA,
        "Envelope: seal and open",
        "an Active AES-256 key",
        "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt",
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let sealed = seal(s, &envelope)?;
            let opened = step(s, "Open", |c| envelope.open(c, &sealed, CONTEXT))?;
            ensure(opened[..] == *PLAINTEXT, || {
                "the data opened is not the data sealed".into()
            })
        },
    );
    s.check(
        AREA,
        "Envelope: a changed byte or another context is refused",
        "an Active AES-256 key",
        "Create; Activate; Encrypt; Decrypt (twice)",
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let mut sealed = seal(s, &envelope)?;
            let other = envelope.open(s.client()?, &sealed, b"another context");
            refused(s, "Open with another context", other)?;
            *sealed.last_mut().expect("sealed data is never empty") ^= 1;
            let changed = envelope.open(s.client()?, &sealed, CONTEXT);
            refused(s, "Open of a changed byte", changed)
        },
    );
    s.check(
        AREA,
        "Envelope: rewrap to another key",
        "two Active AES-256 keys",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        |s| {
            let first = Envelope::new(kms_key(s)?);
            let second = kms_key(s)?;
            let sealed = seal(s, &first)?;
            let rewrapped = step(s, "Rewrap", |c| first.rewrap(c, &sealed, &second))?;
            let opened = step(s, "Open with the second key", |c| {
                Envelope::new(second.as_str()).open(c, &rewrapped, CONTEXT)
            })?;
            ensure(opened[..] == *PLAINTEXT, || {
                "the data opened after the rewrap is not the data sealed".into()
            })
        },
    );
    s.check(
        AREA,
        "Envelope: rewrap of files, resumable with its journal",
        "three files sealed with one Active AES-256 key, moved to another",
        "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt",
        |s| {
            let folder = std::env::temp_dir().join(s.name());
            let outcome = rewrap_files(s, &folder);
            let _ = fs::remove_dir_all(&folder);
            outcome
        },
    );
}

/// Seals three files with one key, rewraps them to another, and runs the
/// rewrap again with the same journal.
fn rewrap_files(s: &mut Session, folder: &PathBuf) -> Checked {
    let wrong = |what: &str, error: std::io::Error| Fail::wrong(format!("{what}: {error}"));
    fs::create_dir_all(folder).map_err(|e| wrong("the folder of the files", e))?;
    let old = kms_key(s)?;
    let new = kms_key(s)?;
    let first = Envelope::new(old.as_str());
    let mut files = Vec::new();
    for index in 0..3 {
        let file = folder.join(format!("{index}.sealed"));
        let sealed = seal(s, &first)?;
        fs::write(&file, sealed).map_err(|e| wrong("a sealed file", e))?;
        files.push(file);
    }
    let journal = folder.join("journal.txt");
    let moving = Envelope::new(new.as_str()).accept(old);
    let report = step(s, "Rewrap the files", |c| {
        moving.rewrap_files(c, &files, &journal)
    })?;
    if let Some((file, error)) = report.failed.first() {
        return Err(Fail::wrong(format!(
            "{} of the files failed, {}: {error}",
            report.failed.len(),
            file.display()
        )));
    }
    ensure(report.rewrapped == files.len(), || {
        format!("{} files rewrapped of {}", report.rewrapped, files.len())
    })?;
    let again = step(s, "Rewrap the files again", |c| {
        moving.rewrap_files(c, &files, &journal)
    })?;
    ensure(again.rewrapped == 0 && again.failed.is_empty(), || {
        format!(
            "the second run rewrapped {} files and failed {}",
            again.rewrapped,
            again.failed.len()
        )
    })?;
    let sealed = fs::read(&files[0]).map_err(|e| wrong("a rewrapped file", e))?;
    let opened = step(s, "Open with the new key", |c| {
        Envelope::new(new.as_str()).open(c, &sealed, CONTEXT)
    })?;
    ensure(opened[..] == *PLAINTEXT, || {
        "a file opened after the rewrap is not the data sealed".into()
    })
}

/// An Active AES-256 key that may Encrypt and Decrypt, destroyed when the
/// check ends.
fn kms_key(s: &mut Session) -> Checked<String> {
    Ok(kit::active_aes(s, 256, cipher_usage())?.to_string())
}

fn seal(s: &mut Session, envelope: &Envelope) -> Checked<Vec<u8>> {
    step(s, "Seal", |c| envelope.seal(c, PLAINTEXT, CONTEXT))
}

/// A step of the envelope on the session's client.
fn step<T>(
    s: &mut Session,
    name: &str,
    body: impl FnOnce(&mut kmipkit::Client) -> Result<T, Error>,
) -> Checked<T> {
    let result = body(s.client()?);
    s.keep(result).map_err(|error| Session::fail(name, error))
}

/// What must be refused as not authentic, and not for another reason.
fn refused<T>(s: &mut Session, name: &str, result: Result<T, Error>) -> Checked {
    match s.keep(result) {
        Ok(_) => Err(Fail::wrong(format!("{name} was not refused"))),
        Err(error) if error.kind() == ErrorKind::Integrity => Ok(()),
        Err(error) => Err(Session::fail(name, error)),
    }
}

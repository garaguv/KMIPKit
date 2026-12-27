//! Files sealed with envelope encryption, which is done here with a data key
//! that a key of the KMS encrypts.

use std::io::Write;
use std::path::{Path, PathBuf};

use kmipkit::Client;
use kmipkit::envelope::{self, Envelope};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::{OUT, OWNER_ONLY, SHOW};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::{Done, Failure};

const KEY_ID: Flag = flag("key-id", "ID", "The KMS key, by its Unique Identifier.");
const CONTEXT: Flag = flag(
    "context",
    "TEXT",
    "The context the data is bound to: the same to open it. Default: none.",
);
const SUITE: Flag = flag(
    "suite",
    "1|2",
    "The suite of the sealed file. 2 is for approved cryptography (docs/fips.md) and needs 1.5.0 or later to open. Default: 1.",
);
const TO: Flag = flag("to", "ID", "The KMS key to encrypt the data key for.");
const FROM: Flag = flag(
    "from",
    "ID",
    "The KMS key the files are sealed with now (rewrap-all).",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "encrypt",
        "FILE",
        &[KEY_ID, OUT, CONTEXT, SUITE],
        "Seals a file with envelope encryption: a data key from the KMS key --key-id encrypts it locally.",
        "kmipkit encrypt report.pdf --key-id 1f0c2a --out report.pdf.sealed --context report-2026",
        Run::Client(seal),
    ),
    command(
        "decrypt",
        "FILE",
        &[KEY_ID, OUT, CONTEXT, SHOW],
        "Opens a sealed file into a new file only its owner can read; to the terminal only with --show. With --key-id, only what that key sealed.",
        "kmipkit decrypt report.pdf.sealed --out report.pdf --context report-2026",
        Run::Client(seal),
    ),
    command(
        "rewrap",
        "FILE",
        &[TO, OUT],
        "Encrypts a sealed file's data key for another KMS key, without decrypting the data. In place unless --out.",
        "kmipkit rewrap report.pdf.sealed --to 7d41be",
        Run::Client(seal),
    ),
    command(
        "rewrap-all",
        "PATH...",
        &[TO, FROM],
        "After a rotation of the KMS key: moves every sealed file of the PATHs (folders walked) from --from to --to, in place. It reads the header of every file, every time: run it again after a stop, and once more before the old key is destroyed.",
        "kmipkit rewrap-all invoices/ --from 1f0c2a --to 7d41be",
        Run::Client(rewrap_all),
    ),
    command(
        "inspect",
        "FILE",
        &[],
        "What a sealed file says of itself, without the server: its KMS key and sizes.",
        "kmipkit inspect report.pdf.sealed",
        Run::Offline(inspect),
    ),
];

fn seal(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let source = args.operand()?;
    let context = args.value("context").unwrap_or_default().as_bytes();
    let required = |name: &str| {
        args.value(name).ok_or_else(|| {
            Failure::Usage(format!(
                "{} needs --{name} (kmipkit {} --help)",
                args.command.path, args.command.path
            ))
        })
    };
    match args.command.path {
        "encrypt" => {
            let (key, out) = (required("key-id")?, required("out")?);
            let suite = match args.value("suite") {
                None | Some("1") => 1,
                Some("2") => 2,
                Some(other) => {
                    return Err(Failure::Usage(format!("--suite {other}: it is 1 or 2")));
                }
            };
            Envelope::new(key)
                .suite(suite)
                .seal_file(client, source, out, context)?;
            Ok(Done::ok(
                json!({"file": source, "out": out, "key": key}),
                format!("{source} sealed with {key} into {out}\n"),
            ))
        }
        "decrypt" => {
            let (out, show) = (args.value("out"), args.on("show"));
            if show && out.is_none() && args.on("json") {
                return Err(Failure::Usage(
                    "decrypt --show prints the plaintext as it is, not JSON: leave out --json, or write to --out FILE"
                        .into(),
                ));
            }
            let info = envelope::info_file(source)?;
            let envelope = match args.value("key-id") {
                Some(key) => Envelope::new(key),
                None => Envelope::new(info.key.clone()).accept_any_key(),
            };
            match (out, show) {
                (Some(out), _) => {
                    envelope.open_file(client, source, out, context)?;
                    if show {
                        eprintln!(
                            "kmipkit: --show does nothing with --out: the plaintext is only in {out}"
                        );
                    }
                    Ok(Done::ok(
                        json!({"file": source, "out": out, "key": info.key}),
                        format!("{source} opened with {} into {out}{OWNER_ONLY}\n", info.key),
                    ))
                }
                (None, true) => {
                    let sealed = std::fs::read(source)
                        .map_err(|error| Failure::Other(format!("{source}: {error}"), None))?;
                    let opened = envelope.open(client, &sealed, context)?;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&opened)
                        .map_err(|error| Failure::Other(error.to_string(), None))?;
                    Ok(Done::ok(Value::Null, ""))
                }
                (None, false) => Err(Failure::Usage(
                    "decrypt writes to --out FILE; to the terminal only with --show".into(),
                )),
            }
        }
        _ => {
            let to = required("to")?;
            let out = args.value("out").unwrap_or(source);
            let info = envelope::info_file(source)?;
            Envelope::new(info.key.clone())
                .accept_any_key()
                .rewrap_file(client, source, out, to)?;
            Ok(Done::ok(
                json!({"file": source, "out": out, "from": info.key, "to": to}),
                format!(
                    "{out}: its data key is now encrypted with {to} (was {})\n",
                    info.key
                ),
            ))
        }
    }
}

fn rewrap_all(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let required = |name: &str| {
        args.value(name).ok_or_else(|| {
            Failure::Usage(format!(
                "rewrap-all needs --{name} (kmipkit rewrap-all --help)"
            ))
        })
    };
    let (to, from) = (required("to")?, required("from")?);
    if args.operands.is_empty() {
        return Err(Failure::Usage(
            "rewrap-all takes PATH...: the sealed files, or folders of them".into(),
        ));
    }
    let (mut files, mut links) = (Vec::new(), Vec::new());
    for operand in &args.operands {
        walk(Path::new(operand), &mut files, &mut links)?;
    }
    // A link to what another PATH covers leaves nothing behind.
    let covered: Vec<_> = args
        .operands
        .iter()
        .filter_map(|operand| Path::new(operand).canonicalize().ok())
        .collect();
    links.retain(|link| {
        !link
            .canonicalize()
            .is_ok_and(|file| covered.iter().any(|path| file.starts_with(path)))
    });
    let report = Envelope::new(to).accept(from).rewrap_files(client, &files);
    let mut text = format!(
        "{} rewrapped, {} already under {to}, {} failed, {} links left out\n",
        report.rewrapped,
        report.already,
        report.failed.len(),
        links.len()
    );
    let mut failed = Vec::new();
    for (file, error) in &report.failed {
        let kind = error.kind().to_string();
        text.push_str(&format!("{}: ({kind}) {error}\n", file.display()));
        failed.push(
            json!({"file": file.display().to_string(), "kind": kind, "message": error.to_string()}),
        );
    }
    let links: Vec<_> = links
        .iter()
        .map(|link| link.display().to_string())
        .collect();
    for link in &links {
        text.push_str(&format!(
            "{link}: a link, left out: give what it points to as a PATH too\n"
        ));
    }
    Ok(Done {
        json: json!({"to": to, "from": from, "rewrapped": report.rewrapped,
            "already": report.already, "failed": failed, "links_left_out": links}),
        text,
        code: if failed.is_empty() && links.is_empty() {
            crate::OK
        } else {
            crate::FAILED
        },
    })
}

/// The files of `path`: itself, or those of the folder, walked, sorted,
/// without what a stopped run left half written. The links inside a folder
/// are not followed (they may lead anywhere, even back): they go to `links`.
fn walk(path: &Path, files: &mut Vec<PathBuf>, links: &mut Vec<PathBuf>) -> Result<(), Failure> {
    if !path.is_dir() {
        files.push(path.to_path_buf());
        return Ok(());
    }
    let failed =
        |error: std::io::Error| Failure::Other(format!("{}: {error}", path.display()), None);
    let mut entries: Vec<_> = std::fs::read_dir(path)
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let kind = entry.file_type().map_err(failed)?;
        let file = entry.path();
        if kind.is_dir() {
            walk(&file, files, links)?;
        } else if kind.is_symlink() {
            links.push(file);
        } else if kind.is_file() && !unfinished(&file) {
            files.push(file);
        }
    }
    Ok(())
}

/// Whether it is the hidden file the envelope writes beside its target and
/// renames at the end (`.NAME.kmipkit-<16 hexadecimal digits>.tmp`): there is
/// one if the program was stopped before.
fn unfinished(file: &Path) -> bool {
    file.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| name.strip_prefix('.')?.strip_suffix(".tmp"))
        .and_then(|name| name.rsplit_once(".kmipkit-"))
        .is_some_and(|(_, random)| {
            random.len() == 16 && random.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn inspect(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let info = envelope::info_file(path)?;
    Ok(Done::ok(
        json!({"file": path, "key": info.key, "segment_size": info.segment_size, "header_size": info.header_size,
            "sealed_size": info.sealed_size, "plaintext_size": info.plaintext_size}),
        format!(
            "{path}: sealed with the KMS key {} (as the file says, not yet verified)\n\
             segments of {} bytes; {} bytes sealed, {} bytes of plaintext\n",
            info.key, info.segment_size, info.sealed_size, info.plaintext_size
        ),
    ))
}

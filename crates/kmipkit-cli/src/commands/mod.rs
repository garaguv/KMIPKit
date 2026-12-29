//! The commands, a file for each group: its table of commands and options, and
//! what each does. To add one is to add its line to the table of its group. The
//! shapes of `--json` are in docs/cli.md: a key may be added to them, none
//! changed. What several groups use is here.

mod administration;
mod attribute;
mod central;
mod certificate;
mod crypto;
mod envelope;
mod key;
mod listen;
mod material;
mod objects;
mod policy;
mod profile;
mod run;
mod send;
mod server;
mod stored;
mod tape;
mod tokens;
mod transfer;
mod vendor;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kmipkit::client::Call;
use kmipkit::envelope::replace_file;
use kmipkit::pages::{After, Pages};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::LocateRequest;
use kmipkit::spec::{CryptographicUsageMask, Enumeration, Mask, Tag};
use kmipkit::transport::tls::DEFAULT_EXCHANGE_TIMEOUT;
use kmipkit::{Client, Secret, Version};
use kmipkit_agility::InventoryOptions;
use serde_json::{Value, json};

use crate::args::{Args, Command, Flag, flag};
use crate::connection::Settings;
use crate::{Failure, items, one_line};

/// The commands of each group, in the order `--help` lists them.
const GROUPS: &[&[Command]] = &[
    server::COMMANDS,
    administration::COMMANDS,
    listen::COMMANDS,
    profile::COMMANDS,
    objects::COMMANDS,
    stored::COMMANDS,
    key::COMMANDS,
    attribute::COMMANDS,
    certificate::COMMANDS,
    envelope::COMMANDS,
    crypto::COMMANDS,
    tokens::COMMANDS,
    tape::COMMANDS,
    transfer::COMMANDS,
    policy::COMMANDS,
    central::COMMANDS,
    run::COMMANDS,
    vendor::COMMANDS,
    send::COMMANDS,
];

/// Every command.
pub fn all() -> impl Iterator<Item = &'static Command> {
    GROUPS.iter().copied().flatten()
}

/// `--name`.
const NAME: Flag = flag(
    "name",
    "NAME",
    "The key's name (key create, key import); only keys with it (key list).",
);
/// `--algorithm`.
const ALGORITHM: Flag = flag(
    "algorithm",
    "NAME",
    "AES (default), RSA, EC... (key create, key import); only keys of it (key list).",
);
/// `--group`.
const GROUP: Flag = flag(
    "group",
    "NAME",
    "The key's Object Group; only keys of it (key list).",
);
/// `--yes`.
const YES: Flag = flag(
    "yes",
    "",
    "Do it without asking: required when the input is not a terminal.",
);
/// `--out`.
const OUT: Flag = flag("out", "FILE", "The file to write.");
/// `--show`.
const SHOW: Flag = flag(
    "show",
    "",
    "Print the key or the plaintext on standard output.",
);
/// `--dry-run`.
const DRY_RUN: Flag = flag("dry-run", "", "Say what would be done, change nothing.");
/// `--time-limit`, of the commands that read every key or certificate.
const TIME_LIMIT: Flag = flag(
    "time-limit",
    "SECONDS",
    "The longest that listing and reading them all may take. Default: 3600, an hour.",
);

/// The value of an option that is one of an enumeration, by its name without
/// minding case, spaces or hyphens: `pre-active` is *Pre-Active*.
pub fn named<T: Enumeration>(what: &str, text: &str) -> Result<T, Failure> {
    items::find(text)
        .ok_or_else(|| Failure::Usage(format!("--{what} {text}: not a value KMIP has")))
}

/// The words of `--usage`, and their halves for the public key of a pair.
const USAGES: &[(&str, CryptographicUsageMask, CryptographicUsageMask)] = &[
    (
        "encrypt",
        CryptographicUsageMask::ENCRYPT,
        CryptographicUsageMask::DECRYPT,
    ),
    (
        "decrypt",
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    ),
    (
        "sign",
        CryptographicUsageMask::SIGN,
        CryptographicUsageMask::VERIFY,
    ),
    (
        "verify",
        CryptographicUsageMask::VERIFY,
        CryptographicUsageMask::SIGN,
    ),
    (
        "wrap",
        CryptographicUsageMask::WRAP_KEY,
        CryptographicUsageMask::UNWRAP_KEY,
    ),
    (
        "unwrap",
        CryptographicUsageMask::UNWRAP_KEY,
        CryptographicUsageMask::WRAP_KEY,
    ),
];

/// The mask of `--usage`, and for a pair that of its public key.
pub fn usage(
    args: &Args,
    default: &str,
) -> Result<(CryptographicUsageMask, CryptographicUsageMask), Failure> {
    let (mut own, mut other) = (
        CryptographicUsageMask::empty(),
        CryptographicUsageMask::empty(),
    );
    for word in args
        .value("usage")
        .unwrap_or(default)
        .split(',')
        .map(str::trim)
    {
        let (_, mask, half) = USAGES
            .iter()
            .find(|(name, ..)| *name == word)
            .ok_or_else(|| {
                Failure::Usage(format!(
                    "--usage {word}: encrypt, decrypt, sign, verify, wrap or unwrap"
                ))
            })?;
        own = CryptographicUsageMask::from_bits(own.bits() | mask.bits());
        other = CryptographicUsageMask::from_bits(other.bits() | half.bits());
    }
    Ok((own, other))
}

/// The attributes a key is listed with.
const SHOWN: [Tag; 7] = [
    Tag::ObjectType,
    Tag::Name,
    Tag::State,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::ObjectGroup,
];

/// What a key is listed with in `version`: KMIP 3.0 has no Object Group.
fn shown(version: Version) -> impl Iterator<Item = Tag> {
    SHOWN
        .into_iter()
        .filter(move |tag| *tag != Tag::ObjectGroup || version < Version::V3_0)
}

/// A key as `--json` gives it: never its material.
pub fn describe(client: &mut Client, id: &Identifier) -> Result<Value, Failure> {
    let version = client.version();
    let mut call = client.get_attributes(id);
    for tag in shown(version) {
        call = call.attribute(tag);
    }
    let read = call.send()?;
    let mut key = json!({"id": id.to_string(), "type": null, "names": [], "state": null,
        "algorithm": null, "length": null, "usage": [], "group": null});
    for attribute in read.attributes {
        match attribute {
            Attribute::ObjectType(kind) => key["type"] = json!(kind.to_string()),
            Attribute::Name(name) => key["names"]
                .as_array_mut()
                .expect("names")
                .push(json!(name.value)),
            Attribute::State(state) => key["state"] = json!(state.to_string()),
            Attribute::CryptographicAlgorithm(algorithm) => {
                key["algorithm"] = json!(algorithm.to_string())
            }
            Attribute::CryptographicLength(length) => key["length"] = json!(length),
            Attribute::CryptographicUsageMask(mask) => {
                key["usage"] = mask.flags().map(|entry| json!(entry.name)).collect();
            }
            Attribute::ObjectGroup(group) => key["group"] = json!(group),
            _ => {}
        }
    }
    Ok(key)
}

/// One line for people of a key from [`describe`].
pub fn line(key: &Value) -> String {
    let text = |name: &str| key[name].as_str().unwrap_or("-").to_string();
    let names: Vec<&str> = key["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    one_line(&format!(
        "{}  {}  {} {}  {}  {}",
        text("id"),
        text("type"),
        text("algorithm"),
        key["length"]
            .as_i64()
            .map_or("-".into(), |length| length.to_string()),
        text("state"),
        if names.is_empty() {
            "-".into()
        } else {
            names.join(",")
        }
    )) + "\n"
}

/// The most bytes that the identifiers of a list take: the server chooses how
/// long each is.
const MOST_BYTES: usize = 64 << 20;

/// The identifiers of every page of a *Locate*, each once, but no more than
/// `limit`, and whether the server has more: `None` if that is not known. `page` is
/// given how many came in the pages before.
fn every_id(
    limit: usize,
    mut page: impl FnMut(i32) -> Result<(Vec<Identifier>, Option<i32>), Failure>,
) -> Result<(Vec<Identifier>, Option<bool>), Failure> {
    let (mut pages, mut received) = (Pages::default(), 0);
    loop {
        let (ids, located) = page(received)?;
        let after = pages.add(ids, located);
        if pages.bytes > MOST_BYTES {
            return Err(Failure::Other(
                format!("the server lists identifiers of more than {MOST_BYTES} bytes in all"),
                Some("kmipkit key list --limit N asks for fewer".into()),
            ));
        }
        if pages.ids.len() > limit {
            pages.ids.truncate(limit);
            return Ok((pages.ids, Some(true)));
        }
        match after {
            After::Ask(next) => received = next,
            After::Whole => return Ok((pages.ids, Some(false))),
            After::Part(_) => return Ok((pages.ids, pages.total.map(|_| true))),
        }
    }
}

/// The identifiers that a *Locate* finds after the first `skipped`, page after
/// page and at most `most`, and whether the server has more: `None` if that is
/// not known. Each is as the server says it, a *Reference* too: it may take nothing
/// else back. `ask` says what is looked for, and `until`, how long it may take.
pub fn located(
    client: &mut Client,
    most: usize,
    skipped: i32,
    until: Option<Until>,
    ask: impl for<'a> Fn(Call<'a, LocateRequest>) -> Call<'a, LocateRequest>,
) -> Result<(Vec<Identifier>, Option<bool>), Failure> {
    every_id(most, |received| {
        let mut call = ask(client.locate());
        let offset = skipped.saturating_add(received);
        if offset > 0 {
            call = call.offset_items(offset);
        }
        if let Some(until) = until {
            call = call.timeout(Some(in_time(until)?));
        }
        let page = call.send()?;
        // The server counts those skipped too.
        let all = page.located_items.map(|all| all.saturating_sub(skipped));
        Ok((page.unique_identifiers, all))
    })
}

/// The most identifiers that [`all_located`] takes.
const MOST_LOCATED: usize = 100_000;

/// All that a *Locate* finds. It is an error, with this hint, if the server has
/// more than it gives, or if that is not known: one that is not said would pass
/// for one that there is not.
pub fn all_located(
    client: &mut Client,
    hint: &str,
    until: Option<Until>,
    ask: impl for<'a> Fn(Call<'a, LocateRequest>) -> Call<'a, LocateRequest>,
) -> Result<Vec<Identifier>, Failure> {
    let (ids, more) = located(client, MOST_LOCATED, 0, until, ask)?;
    let why = match more {
        Some(false) => return Ok(ids),
        Some(true) => "the server has more objects than it gives",
        None => {
            "the server may have more objects than it gives: asked for the next ones, it gave the same again"
        }
    };
    let why = format!("{why} ({})", ids.len());
    Err(Failure::Other(why, Some(hint.into())))
}

/// How to read every key or certificate, with the time of `--time-limit`.
pub fn listing(args: &Args) -> Result<InventoryOptions, Failure> {
    let given = |name: &str| args.value(name).map(str::to_string);
    let options = InventoryOptions::default();
    let limit = crate::server::seconds("--", "time-limit", given)?;
    Ok(options.time_limit(limit.unwrap_or(options.time_limit)))
}

/// The time that a command has for what it reads by itself.
#[derive(Clone, Copy)]
pub struct Until {
    end: Instant,
    /// The longest that one request may take, as in any other command.
    exchange: Duration,
}

/// When the time of `--time-limit` ends.
pub fn until(args: &Args) -> Result<Until, Failure> {
    let settings = Settings::read(args)?;
    let get = |name: &str| settings.get(name).map(str::to_string);
    let exchange = crate::server::seconds("--", "exchange-timeout", get)?;
    Ok(Until {
        end: Instant::now() + listing(args)?.time_limit,
        exchange: exchange.unwrap_or(DEFAULT_EXCHANGE_TIMEOUT),
    })
}

/// How long the next request may take; or refuses to go on after the end.
pub fn in_time(until: Until) -> Result<Duration, Failure> {
    let left = until.end.saturating_duration_since(Instant::now());
    if !left.is_zero() {
        return Ok(left.min(until.exchange));
    }
    Err(Failure::Other(
        "the time limit is over, and not all is read".into(),
        Some("--time-limit SECONDS gives more".into()),
    ))
}

/// The number a flag gives, which is not negative.
pub fn number(args: &Args, flag: &str, what: &str) -> Result<Option<u32>, Failure> {
    args.value(flag)
        .map(|text| {
            text.parse()
                .map_err(|_| Failure::Usage(format!("--{flag} {text}: {what}")))
        })
        .transpose()
}

/// The number of an option, which is at least 1.
pub fn positive(args: &Args, flag: &str) -> Result<Option<i32>, Failure> {
    let what = "a number, at least 1";
    let wrong = |of: u32| Failure::Usage(format!("--{flag} {of}: {what}"));
    number(args, flag, what)?
        .map(|of| {
            i32::try_from(of)
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| wrong(of))
        })
        .transpose()
}

/// Refuses a command line that reads two things from the standard input: the
/// second would be empty.
pub fn one_input(args: &Args) -> Result<(), Failure> {
    const FILES: [&str; 7] = [
        "additional-data",
        "signature",
        "mac",
        "parameters",
        "new-parameters",
        "data",
        "salt",
    ];
    let files = FILES.iter().filter_map(|name| args.value(name));
    let all = args.operands.iter().map(String::as_str).chain(files);
    if all.filter(|path| *path == "-").count() > 1 {
        return Err(Failure::Usage(
            "only one file can be -, the standard input".into(),
        ));
    }
    Ok(())
}

/// Refuses, before the server is asked, a command whose answer is a secret and
/// that does not say where it goes.
pub fn place(args: &Args) -> Result<(), Failure> {
    let path = args.command.path;
    match (args.value("out"), args.on("show")) {
        (None, false) => Err(Failure::Usage(format!(
            "{path} writes to --out FILE; to the terminal only with --show"
        ))),
        (Some(_), true) => Err(Failure::Usage(format!(
            "{path} takes --out FILE or --show, not both"
        ))),
        _ => Ok(()),
    }
}

/// Said of a file written for its owner alone: on Windows it gets the
/// permissions of its folder (docs/cli.md).
pub const OWNER_ONLY: &str = if cfg!(unix) {
    " (only you can read it)"
} else {
    ""
};

/// A new file only its owner can read (on Unix); an existing one is not
/// overwritten.
pub fn owner_file(path: &str) -> Result<std::fs::File, Failure> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(|error| {
        Failure::Other(
            format!("{path}: {error}"),
            Some("--out names a file that does not exist yet".into()),
        )
    })
}

/// Writes the new `file`, of `path`, whole; or removes it.
pub fn fill(mut file: std::fs::File, path: &str, bytes: &[u8]) -> Result<(), Failure> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            let _ = std::fs::remove_file(path);
            Failure::Other(format!("{path}: {error}"), None)
        })
}

/// A name beside `path`, for what takes its place once it is whole.
fn beside(path: &Path) -> Result<PathBuf, Failure> {
    let failed = |why: String| Failure::Other(format!("{}: {why}", path.display()), None);
    let name = path.file_name();
    let mut hidden = OsString::from(".");
    hidden.push(name.ok_or_else(|| failed("it is not the name of a file".into()))?);
    let mut random = [0; 8];
    openssl::rand::rand_bytes(&mut random).map_err(|error| failed(error.to_string()))?;
    hidden.push(format!(".kmipkit-{}.tmp", hex(&random)));
    Ok(path.with_file_name(hidden))
}

/// Where a file is, or will be: of a link, the file it leads to, also if that
/// one is not there yet.
pub fn place_of(path: &Path) -> std::io::Result<PathBuf> {
    let mut place = path.to_path_buf();
    // As many links as Linux follows.
    for _ in 0..40 {
        if let Ok(place) = place.canonicalize() {
            return Ok(place);
        }
        let (Some(folder), Some(name)) = (place.parent(), place.file_name()) else {
            break;
        };
        let here = folder.as_os_str().is_empty();
        let folder = if here { Path::new(".") } else { folder }.canonicalize()?;
        place = folder.join(name);
        match std::fs::read_link(&place) {
            Ok(to) => place = folder.join(to),
            Err(_) => return Ok(place),
        }
    }
    path.canonicalize()
}

/// Writes the file `path` over the one there is, if there is one, which is left
/// as it was unless all is written.
pub fn replace(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    let failed = |error: std::io::Error| Failure::Other(format!("{path}: {error}"), None);
    let target = place_of(Path::new(path)).map_err(failed)?;
    let new = beside(&target)?;
    let file = std::fs::File::create_new(&new).map_err(failed)?;
    if let Ok(old) = std::fs::metadata(&target) {
        let _ = file.set_permissions(old.permissions());
    }
    fill(file, &new.display().to_string(), bytes)?;
    replace_file(&new, &target).map_err(|error| {
        let _ = std::fs::remove_file(&new);
        failed(error)
    })
}

/// Makes the new folder `path` with these files, each its name and its text: all
/// of them, or no folder.
pub fn new_folder(path: &str, files: &[(String, String)]) -> Result<(), Failure> {
    let failed = |error: std::io::Error| Failure::Other(format!("{path}: {error}"), None);
    let new = beside(Path::new(path))?;
    std::fs::create_dir(&new).map_err(failed)?;
    let write = || {
        for (name, text) in files {
            let one = new.join(name);
            let file = std::fs::File::create_new(&one).map_err(failed)?;
            fill(file, &one.display().to_string(), text.as_bytes())?;
        }
        no_folder(path)?;
        // Only one makes it. A rename alone would take the place of an empty folder
        // that another made meanwhile.
        std::fs::create_dir(path).map_err(failed)?;
        let moved = std::fs::rename(&new, path).or_else(|error| {
            std::fs::remove_dir(path)?;
            // Where Windows puts no folder over an empty one, nor does it over one
            // that another makes now.
            if cfg!(windows) {
                std::fs::rename(&new, path)
            } else {
                Err(error)
            }
        });
        moved.map_err(failed)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_dir_all(&new);
    })
}

/// Refuses the name of a new folder that is taken.
pub fn no_folder(path: &str) -> Result<(), Failure> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(Failure::Other(
            format!("{path}: it exists"),
            Some("--out names a folder that does not exist yet".into()),
        )),
        Err(_) => Ok(()),
    }
}

/// What `ask` gets of the server, in the new file of `--out` too if there is
/// one. The file is made first: an answer that cannot be written is lost. If it
/// fails there is no file, nor in a dry run.
pub fn kept(
    args: &Args,
    ask: impl FnOnce() -> Result<Secret<Vec<u8>>, Failure>,
) -> Result<Secret<Vec<u8>>, Failure> {
    let bytes = kept_if(args, || ask().map(Some))?;
    Ok(bytes.expect("it is what `ask` gave"))
}

/// The same of what there may be nothing to write of: there is no file then.
pub fn kept_if(
    args: &Args,
    ask: impl FnOnce() -> Result<Option<Secret<Vec<u8>>>, Failure>,
) -> Result<Option<Secret<Vec<u8>>>, Failure> {
    let Some(out) = args.value("out").filter(|_| !args.on("dry-run")) else {
        return ask();
    };
    let file = owner_file(out)?;
    let asked = ask();
    match &asked {
        Ok(Some(bytes)) => fill(file, out, bytes)?,
        _ => {
            let _ = std::fs::remove_file(out);
        }
    }
    asked
}

/// Its bytes in hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes that an option gives in hexadecimal.
pub fn hexadecimal(args: &Args, flag: &str) -> Result<Option<Vec<u8>>, Failure> {
    let Some(text) = args.value(flag) else {
        return Ok(None);
    };
    let wrong = || {
        Failure::Usage(format!(
            "--{flag} {text}: bytes in hexadecimal, two digits each"
        ))
    };
    from_hex(text).map(Some).ok_or_else(wrong)
}

/// The bytes of a text in hexadecimal, two digits each and one at least.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u32>> = text.chars().map(|digit| digit.to_digit(16)).collect();
    let digits = digits.filter(|digits| !digits.is_empty() && digits.len() % 2 == 0)?;
    let pairs = digits.chunks(2);
    Some(pairs.map(|two| (two[0] * 16 + two[1]) as u8).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_the_server_cannot_draw_on_the_terminal() {
        let key =
            json!({"id": "1", "type": "Symmetric Key", "names": ["x\r\u{1b}[2Kanother\nline"]});
        let shown = line(&key);
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\r'),
            "{shown:?}"
        );
        assert_eq!(shown.matches('\n').count(), 1, "{shown:?}");
    }

    /// A server with `has` objects that gives five at a time, says how many
    /// there are if `says`, and looks at *Offset Items* if `heeds`.
    #[test]
    fn every_page_and_whether_there_are_more() {
        for (has, says, heeds, most, given, more) in [
            (8, true, true, 100, 8, Some(false)),
            (8, false, true, 100, 8, Some(false)),
            (8, true, true, 6, 6, Some(true)),
            (8, true, false, 100, 5, Some(true)),
            (8, false, false, 100, 5, None),
            (5, true, false, 100, 5, Some(false)),
            (0, true, true, 100, 0, Some(false)),
        ] {
            let page = |received| {
                let from = if heeds { received } else { 0 };
                let ids = (from..has).take(5).map(|id| id.to_string().into());
                Ok((ids.collect(), says.then_some(has)))
            };
            let Ok((ids, said)) = every_id(most, page) else {
                panic!("{has} {says} {heeds}")
            };
            assert_eq!((ids.len(), said), (given, more), "{has} {says} {heeds}");
        }
    }

    #[test]
    fn a_list_of_long_identifiers_has_an_end() {
        let mut pages = 0;
        let listed = every_id(usize::MAX, |received| {
            pages += 1;
            let long = "x".repeat(MOST_BYTES / 4);
            Ok((vec![format!("{long}{received}").into()], None))
        });
        assert!(matches!(listed, Err(Failure::Other(..))));
        assert_eq!(pages, 4);
    }

    /// A folder for a test, empty.
    fn folder(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("kmipkit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn a_new_folder_is_made_by_one_alone() {
        let within = folder("new-folder");
        for turn in 0..200 {
            let path = within.join(turn.to_string()).display().to_string();
            let start = std::sync::Barrier::new(8);
            let made = std::thread::scope(|scope| {
                let one = || {
                    start.wait();
                    new_folder(&path, &[]).is_ok()
                };
                let all: Vec<_> = (0..8).map(|_| scope.spawn(one)).collect();
                let made = all.into_iter().map(|one| one.join().unwrap());
                made.filter(|made| *made).count()
            });
            assert_eq!(made, 1);
        }
        assert_eq!(std::fs::read_dir(&within).unwrap().count(), 200);
        std::fs::remove_dir_all(&within).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_that_is_not_there_yet_is_followed() {
        use std::os::unix::fs::symlink;
        let within = folder("links");
        let at = |name: &str| within.join(name);
        std::fs::create_dir(at("reports")).unwrap();
        symlink("reports/latest.csv", at("current.csv")).unwrap();
        symlink("current.csv", at("another.csv")).unwrap();
        let latest = place_of(&at("reports/latest.csv")).unwrap();
        assert_eq!(place_of(&at("another.csv")).unwrap(), latest);
        assert!(replace(&at("another.csv").display().to_string(), b"new").is_ok());
        assert_eq!(std::fs::read(&latest).unwrap(), b"new");
        assert!(at("another.csv").is_symlink() && at("current.csv").is_symlink());

        // One that leads nowhere is an error, and is left as it was.
        symlink("round", at("round")).unwrap();
        symlink("none/file", at("lost")).unwrap();
        for name in ["round", "lost"] {
            assert!(replace(&at(name).display().to_string(), b"").is_err());
            assert!(at(name).is_symlink(), "{name}");
        }
        std::fs::remove_dir_all(&within).unwrap();
    }

    #[test]
    fn hexadecimal_is_two_digits_for_each_byte() {
        assert_eq!(from_hex(&hex(&[0, 0x9f, 255])), Some(vec![0, 0x9f, 255]));
        assert_eq!(from_hex("0A"), Some(vec![10]));
        for wrong in ["", "0", "0g", "+1", "\u{e9}1"] {
            assert_eq!(from_hex(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_key_is_listed_without_what_its_version_lacks() {
        assert!(shown(Version::V2_1).any(|tag| tag == Tag::ObjectGroup));
        assert!(shown(Version::V3_0).all(|tag| tag != Tag::ObjectGroup));
    }
}

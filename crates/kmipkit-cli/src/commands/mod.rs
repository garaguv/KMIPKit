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
mod tokens;
mod transfer;
mod vendor;

use std::io::Write;
use std::time::{Duration, Instant};

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{CryptographicUsageMask, Enumeration, Mask, Tag};
use kmipkit::{Client, Secret, Version};
use kmipkit_agility::InventoryOptions;
use serde_json::{Value, json};

use crate::args::{Args, Command, Flag, flag};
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

/// How to read every key or certificate, with the time of `--time-limit`.
pub fn listing(args: &Args) -> Result<InventoryOptions, Failure> {
    let given = |name: &str| args.value(name).map(str::to_string);
    let limit = crate::server::seconds("--", "time-limit", given)?;
    // Zero is the default of the crate: an hour.
    Ok(InventoryOptions::default().time_limit(limit.unwrap_or_default()))
}

/// When the time of `--time-limit` ends, for what a command reads by itself.
pub fn until(args: &Args) -> Result<Instant, Failure> {
    Ok(Instant::now() + listing(args)?.time_limit.max(Duration::from_secs(1)))
}

/// Refuses to go on after it.
pub fn in_time(until: Instant) -> Result<(), Failure> {
    if Instant::now() < until {
        return Ok(());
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

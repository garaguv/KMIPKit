//! The commands, a file for each group: its table of commands and options, and
//! what each does. To add one is to add its line to the table of its group. The
//! shapes of `--json` are in docs/cli.md: a key may be added to them, none
//! changed. What several groups use is here.

mod certificate;
mod envelope;
mod key;
mod objects;
mod policy;
mod run;
mod send;
mod server;
mod transfer;
mod vendor;

use std::io::Write;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{CryptographicUsageMask, Enumeration, Mask, Tag};
use kmipkit::{Client, Version};
use kmipkit_agility::InventoryOptions;
use serde_json::{Value, json};

use crate::args::{Args, Command, Flag, flag};
use crate::{Failure, items, one_line};

/// The commands of each group, in the order `--help` lists them.
const GROUPS: &[&[Command]] = &[
    server::COMMANDS,
    objects::COMMANDS,
    key::COMMANDS,
    certificate::COMMANDS,
    envelope::COMMANDS,
    transfer::COMMANDS,
    policy::COMMANDS,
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

/// The number a flag gives, which is not negative.
pub fn number(args: &Args, flag: &str, what: &str) -> Result<Option<u32>, Failure> {
    args.value(flag)
        .map(|text| {
            text.parse()
                .map_err(|_| Failure::Usage(format!("--{flag} {text}: {what}")))
        })
        .transpose()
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

/// Its bytes in hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
    fn a_key_is_listed_without_what_its_version_lacks() {
        assert!(shown(Version::V2_1).any(|tag| tag == Tag::ObjectGroup));
        assert!(shown(Version::V3_0).all(|tag| tag != Tag::ObjectGroup));
    }
}

//! What whoever administers a central server does by hand (decision 0037):
//! check a folder before publishing it ([`validate`]), and deprecate or
//! restore a policy ([`deprecate`], [`restore`]). And the server's journal
//! of what it published, which both read.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::clients::Clients;
use crate::policy::{Policy, PolicyError, combine};
use crate::signature::{SigningKey, TrustedKey};
use crate::yaml::Problem;

/// The file of the journal in the state folder.
pub(crate) const JOURNAL: &str = "journal.jsonl";

/// The folder of the history in the state folder.
pub(crate) const HISTORY: &str = "history";

/// The last version published of each policy, as the journal says: its
/// serial and its *Unique Identifier*.
pub(crate) type Published = HashMap<String, (u64, String)>;

/// Reads the journal in `state`: none if there is no journal yet. A last
/// line without its end is a line cut short (the server stopped while
/// writing it, or is writing it now): it is not read, and, with `repair`
/// (the server, at its start), it is cut off the file, with a warning, and
/// its version is recorded again when it is published again.
pub(crate) fn read_journal(state: &Path, repair: bool) -> Result<Published, String> {
    let path = state.join(JOURNAL);
    let mut bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    // Before the text: the line may be cut inside a character.
    let whole = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |end| end + 1);
    if whole < bytes.len() {
        bytes.truncate(whole);
        if repair {
            log::warn!(target: crate::LOG_TARGET, "{}: its last line was cut short; it is taken away", path.display());
            write_whole(&path, &bytes).map_err(|error| format!("{}: {error}", path.display()))?;
        }
    }
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8 text", path.display()))?;
    let mut last = HashMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let wrong = || {
            format!(
                "{}:{}: not a line of the journal",
                path.display(),
                index + 1
            )
        };
        let entry: serde_json::Value = serde_json::from_str(line).map_err(|_| wrong())?;
        let policy = entry["policy"].as_str().ok_or_else(wrong)?;
        let version = entry["version"].as_str().ok_or_else(wrong)?;
        let serial = entry["serial"].as_u64().ok_or_else(wrong)?;
        // `<policy>-<16 hexadecimal digits>`, as the server names a
        // version: the digits name a file of the history.
        let digits = version
            .strip_prefix(policy)
            .and_then(|rest| rest.strip_prefix('-'))
            .filter(|digits| digits.len() == 16 && digits.bytes().all(|b| b.is_ascii_hexdigit()));
        if digits.is_none() {
            return Err(format!(
                "{}: the version {version:?} is not one the server names",
                wrong()
            ));
        }
        last.insert(policy.to_string(), (serial, version.to_string()));
    }
    Ok(last)
}

/// One version published: a line of the journal, and the version itself
/// in the history.
pub(crate) struct Entry<'a> {
    pub(crate) time: i64,
    pub(crate) policy: &'a str,
    pub(crate) version: &'a str,
    pub(crate) serial: u64,
    pub(crate) deprecated: bool,
    pub(crate) file: &'a Path,
    pub(crate) text: &'a [u8],
}

/// Keeps `entry` in the state folder: the version in `history`, then its
/// line in the journal.
pub(crate) fn record(state: &Path, entry: &Entry<'_>) -> std::io::Result<()> {
    std::fs::create_dir_all(state.join(HISTORY).join(file_name(entry.policy)))?;
    write_whole(
        &kept(state, entry.policy, entry.serial, entry.version),
        entry.text,
    )?;
    let line = serde_json::json!({
        "time": entry.time,
        "policy": entry.policy,
        "version": entry.version,
        "serial": entry.serial,
        "deprecated": entry.deprecated,
        "file": entry.file.display().to_string(),
    });
    let mut journal = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.join(JOURNAL))?;
    let length = journal.metadata()?.len();
    journal
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|()| journal.sync_all())
        .inspect_err(|_| {
            // Half a line would spoil the next one.
            let _ = journal.set_len(length);
        })
}

/// Where the history keeps the version `version` (its *Unique
/// Identifier*), of serial `serial`, of the policy `policy`.
pub(crate) fn kept(state: &Path, policy: &str, serial: u64, version: &str) -> PathBuf {
    let digest = version
        .rsplit_once('-')
        .map_or(version, |(_, digest)| digest);
    state
        .join(HISTORY)
        .join(file_name(policy))
        .join(format!("{serial:04}-{digest}.yaml"))
}

/// A policy's name as a file name: what is not a letter, a digit, `-` or
/// `_` is written `%XX`, so that no name is a path.
pub(crate) fn file_name(name: &str) -> String {
    let mut written = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            written.push(char::from(byte));
        } else {
            written.push_str(&format!("%{byte:02X}"));
        }
    }
    written
}

/// Writes `bytes` to `path` whole: to a file beside it, then renamed. The
/// file beside it is always a new one, with a name of its own: another may
/// be writing the same file, and a link left there would have its target
/// overwritten.
pub(crate) fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut random = [0u8; 8];
    openssl::rand::rand_bytes(&mut random)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.new", crate::store::hex(&random)));
    let mut file = std::fs::File::create_new(&temporary)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| kmipkit::envelope::replace_file(temporary.as_ref(), path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
}

/// Checks a folder of policies as a central server would publish it,
/// without starting anything or using the network: each file (its format,
/// its names, and its signature if `trusted` keys are given), that no two
/// files say the same `name:`, the assignments (`clients`, the folder's
/// `clients.yaml` if `None`): their format, that each policy they name
/// exists, and that each set of policies they give a program goes
/// together; and, with the server's `state` folder, that no serial goes
/// down. Returns one line per mistake, as a compiler writes them
/// (`policies/payments.yaml:14:17: rules[0].deny: ...`); none if the
/// folder can be published.
pub fn validate(
    folder: impl AsRef<Path>,
    clients: Option<&Path>,
    trusted: &[TrustedKey],
    state: Option<&Path>,
) -> Vec<String> {
    let folder = folder.as_ref();
    let clients_path = clients.map_or_else(|| folder.join(crate::CLIENTS_FILE), Path::to_path_buf);
    let mut mistakes = Vec::new();
    let files = match crate::folder::files(folder) {
        Ok(files) => files,
        Err(error) => return vec![error],
    };
    let assignments = std::fs::canonicalize(&clients_path).ok();
    let mut policies: BTreeMap<String, Vec<(PathBuf, Policy, String)>> = BTreeMap::new();
    for file in files {
        if file.path == clients_path
            || (assignments.is_some() && std::fs::canonicalize(&file.path).ok() == assignments)
        {
            continue;
        }
        let path = file.path.display().to_string();
        // Without bytes, why there are none: not a file, or not readable.
        if let (Err(why), []) = (&file.name, &file.bytes[..]) {
            mistakes.push(format!("{path}: {why}"));
            continue;
        }
        let checked = crate::yaml::check_size(file.bytes.len())
            .map_err(|problem| problem.to_string())
            .and_then(|()| {
                std::str::from_utf8(&file.bytes).map_err(|_| "not UTF-8 text".to_string())
            })
            .and_then(|text| {
                if trusted.is_empty() {
                    Policy::from_yaml(text)
                } else {
                    Policy::from_signed_yaml(text, trusted)
                }
                .map_err(|error| match error {
                    PolicyError::Invalid(problem) => located(&problem),
                    other => other.to_string(),
                })
            });
        match checked {
            Ok(policy) => {
                let id = format!(
                    "{}-{}",
                    policy.name(),
                    &crate::store::hex(&openssl::sha::sha256(&file.bytes))[..16]
                );
                policies
                    .entry(policy.name().to_string())
                    .or_default()
                    .push((file.path.clone(), policy, id));
            }
            Err(why) if why.starts_with(':') => mistakes.push(format!("{path}{why}")),
            Err(why) => mistakes.push(format!("{path}: {why}")),
        }
    }
    for (name, found) in &policies {
        if found.len() > 1 {
            let paths: Vec<String> = found
                .iter()
                .map(|(path, ..)| path.display().to_string())
                .collect();
            mistakes.push(format!(
                "{}: {} files say name: {name}: {}",
                folder.display(),
                found.len(),
                paths.join(", ")
            ));
        }
    }
    if let Some(state) = state {
        // Read only: the server may be writing it.
        match read_journal(state, false) {
            Ok(published) => {
                for (name, found) in &policies {
                    let Some((serial, version)) = published.get(name) else {
                        continue;
                    };
                    for (path, policy, id) in found {
                        if id == version {
                            continue;
                        }
                        if policy.serial() < *serial
                            || (!trusted.is_empty() && policy.serial() == *serial)
                        {
                            mistakes.push(format!(
                                "{}: serial {} is not above {serial}, that of the version published last ({version})",
                                path.display(),
                                policy.serial()
                            ));
                        }
                    }
                }
            }
            Err(why) => mistakes.push(why),
        }
    }
    let path = clients_path.display();
    let assigned = crate::folder::read_text(&clients_path, crate::yaml::MAX_BYTES)
        .map_err(|error| format!("{path}: {error}"))
        .and_then(|text| {
            Clients::from_yaml(&text).map_err(|problem| format!("{path}{}", located(&problem)))
        });
    match assigned {
        Err(why) => mistakes.push(why),
        Ok(assigned) => {
            let unknown: Vec<&str> = assigned
                .names()
                .into_iter()
                .filter(|name| !policies.contains_key(*name))
                .collect();
            if !unknown.is_empty() {
                mistakes.push(format!(
                    "{path}: names policies no file says: {}",
                    unknown.join(", ")
                ));
            }
            for (line, names) in assigned.sets() {
                let members: Vec<&Policy> = names
                    .iter()
                    .filter_map(
                        |name| match policies.get(name.as_str()).map(Vec::as_slice) {
                            Some([(_, policy, _)]) if !policy.deprecated() => Some(policy),
                            _ => None,
                        },
                    )
                    .collect();
                if let Err(problem) = combine(&members, None) {
                    mistakes.push(format!(
                        "{path}: the policies of clients[{line}] do not go together: {}",
                        problem.message
                    ));
                }
            }
        }
    }
    mistakes
}

/// `:line:column: key: message`, or `: message` without a line.
fn located(problem: &Problem) -> String {
    if problem.line > 0 {
        format!(
            ":{}:{}: {}{}",
            problem.line,
            problem.column,
            if problem.key.is_empty() {
                String::new()
            } else {
                format!("{}: ", problem.key)
            },
            problem.message
        )
    } else {
        format!(": {problem}")
    }
}

/// Deprecates the policy `name` of `folder`: a new version of its file,
/// with `deprecated: true` and its `serial` raised by one, written whole.
/// Its rules and recipes stay in the file, so that [`restore`] brings it
/// back as it was. A signed file is signed again with `signing`, which is
/// then required, and must be the key that signed it: what it says is
/// checked before it is signed again. Given `signing`, a file that is not
/// signed by it is refused: whoever can change the file could have taken its
/// signature away. Returns the file written.
pub fn deprecate(
    folder: impl AsRef<Path>,
    name: &str,
    signing: Option<&SigningKey>,
) -> Result<PathBuf, String> {
    mark(folder.as_ref(), name, true, signing)
}

/// Restores the deprecated policy `name` of `folder`: a new version of its
/// file without `deprecated`, its `serial` raised by one, as
/// [`deprecate`] writes it.
pub fn restore(
    folder: impl AsRef<Path>,
    name: &str,
    signing: Option<&SigningKey>,
) -> Result<PathBuf, String> {
    mark(folder.as_ref(), name, false, signing)
}

fn mark(
    folder: &Path,
    name: &str,
    deprecated: bool,
    signing: Option<&SigningKey>,
) -> Result<PathBuf, String> {
    let files = crate::folder::files(folder)?;
    let found: Vec<_> = files
        .into_iter()
        .filter(|file| file.name.as_deref() == Ok(name))
        .collect();
    let file = match &found[..] {
        [file] => file,
        [] => return Err(format!("no file of {} says name: {name}", folder.display())),
        _ => return Err(format!("{} files say name: {name}", found.len())),
    };
    let path = file.path.display();
    let text = std::str::from_utf8(&file.bytes).map_err(|_| format!("{path}: not UTF-8 text"))?;
    let (body, signature) = match crate::signature::split(text) {
        Some((body, signature)) => (body, Some(signature)),
        None => (text, None),
    };
    if signature.is_some() && signing.is_none() {
        return Err(format!(
            "{path} is signed: give the signing key (--sign-with) to sign the new version"
        ));
    }
    if let Some(signing) = signing {
        let key = signing.trusted().map_err(|error| error.to_string())?;
        crate::signature::verified(text, &[key]).map_err(|why| {
            format!(
                "{path}: {why}; it is not signed again: read what it says, and sign it yourself (SigningKey::sign) if it is right"
            )
        })?;
    }
    let policy = Policy::from_yaml(body).map_err(|error| format!("{path}: {error}"))?;
    if policy.deprecated() == deprecated {
        return Err(format!(
            "{name} is {}deprecated already",
            if deprecated { "" } else { "not " }
        ));
    }
    let serial = policy.serial().checked_add(1).ok_or_else(|| {
        format!("{path}: its serial is the largest there is: no later version can be written")
    })?;
    let mut lines: Vec<String> = Vec::new();
    let mut serial_written = false;
    for line in body.lines() {
        if line.starts_with("deprecated:") {
            continue;
        }
        if line.starts_with("serial:") {
            lines.push(format!("serial: {serial}"));
            serial_written = true;
            if deprecated {
                lines.push("deprecated: true".into());
            }
            continue;
        }
        lines.push(line.to_string());
        if line.starts_with("name:") && !body.lines().any(|line| line.starts_with("serial:")) {
            lines.push(format!("serial: {serial}"));
            serial_written = true;
            if deprecated {
                lines.push("deprecated: true".into());
            }
        }
    }
    let mut new = lines.join("\n");
    new.push('\n');
    let check = Policy::from_yaml(&new).map_err(|error| {
        format!("{path}: the new version could not be written ({error}); edit it by hand")
    })?;
    if !serial_written
        || check.name() != name
        || check.serial() != serial
        || check.deprecated() != deprecated
        // A line of a text of several may start as a key does.
        || check.recipes != policy.recipes
        || check.rules != policy.rules
    {
        return Err(format!(
            "{path}: the new version could not be written; edit it by hand"
        ));
    }
    if let Some(signing) = signing {
        let digest = signature.and_then(|signature| signature.digest);
        new = signing
            .sign_again(&new, digest)
            .map_err(|error| error.to_string())?;
    }
    // The signature counts too: a server would not read it.
    crate::yaml::check_size(new.len())
        .map_err(|problem| format!("{path}: the new version cannot be written: {problem}"))?;
    write_whole(&file.path, new.as_bytes()).map_err(|error| format!("{path}: {error}"))?;
    Ok(file.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What it writes others read: `status.json`, a policy open in an editor.
    #[cfg(windows)]
    #[test]
    fn a_file_somebody_reads_is_written_when_they_end() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let folder = std::env::temp_dir().join(format!("kmipkit-read-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("status.json");
        std::fs::write(&path, "old").unwrap();
        let mut options = std::fs::OpenOptions::new();
        let reader = options
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let ends = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(reader);
        });
        write_whole(&path, b"new").unwrap();
        ends.join().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        // Nothing beside it.
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_planted_beside_the_file_is_not_followed() {
        let folder = std::env::temp_dir().join(format!("kmipkit-whole-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (victim, path) = (folder.join("victim"), folder.join("a.json"));
        std::fs::write(&victim, "kept").unwrap();
        std::os::unix::fs::symlink(&victim, folder.join("a.json.new")).unwrap();
        write_whole(&path, b"new").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "kept");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_policy_signed_again_keeps_the_digest_its_key_signs() {
        let of = |key: openssl::pkey::PKey<openssl::pkey::Private>| {
            SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap()
        };
        let rsa =
            of(openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap());
        let text = "format: 1\nname: payments\n";
        let signed = rsa.sign_with(text, Some("sha384")).unwrap();
        let digest = |text: &str| {
            let (_, signature) = crate::signature::split(text).unwrap();
            signature.digest.map(str::to_string)
        };
        assert_eq!(digest(&rsa.sign(text).unwrap()).as_deref(), Some("sha256"));
        assert_eq!(
            digest(&rsa.sign_again(&signed, digest(&signed).as_deref()).unwrap()).as_deref(),
            Some("sha384")
        );
        // A key that signs the text itself has none.
        let ed25519 = of(openssl::pkey::PKey::generate_ed25519().unwrap());
        assert_eq!(
            digest(&ed25519.sign_again(text, Some("sha384")).unwrap()),
            None
        );
    }
}

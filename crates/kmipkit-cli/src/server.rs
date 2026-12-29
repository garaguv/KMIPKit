//! A server of the configuration file: its settings, the reader of the file,
//! and the client they make. The command line and the PKCS#11 module
//! (`crates/kmipkit-pkcs11`, by `#[path]`) have this one source, so that a file
//! means the same to both.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use kmipkit::client::{ClientBuilder, Connection, IdentifierCheck, Retry};
use kmipkit::codec::{json, xml};
use kmipkit::profiles::{Profile, Setting};
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::Tag;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::transport::{self, Encoding};
use kmipkit::ttlv;
use kmipkit::vendors::{self, Vendor};
use kmipkit::{Client, Secret, Version, profiles};

/// The settings of a connection, by flag name, and their variables.
pub const SETTINGS: &[(&str, &str)] = &[
    ("host", "KMIP_HOST"),
    ("port", "KMIP_PORT"),
    ("ca", "KMIP_CA"),
    ("cert", "KMIP_CERT"),
    ("key", "KMIP_KEY"),
    ("key-passphrase-file", "KMIP_KEY_PASSPHRASE_FILE"),
    ("pkcs12", "KMIP_PKCS12"),
    ("pkcs12-password-file", "KMIP_PKCS12_PASSWORD_FILE"),
    ("server-name", "KMIP_SERVER_NAME"),
    ("minimum-tls-version", "KMIP_MINIMUM_TLS_VERSION"),
    ("maximum-tls-version", "KMIP_MAXIMUM_TLS_VERSION"),
    ("cipher-list", "KMIP_CIPHER_LIST"),
    ("cipher-suites", "KMIP_CIPHER_SUITES"),
    ("groups", "KMIP_GROUPS"),
    ("signature-algorithms", "KMIP_SIGNATURE_ALGORITHMS"),
    ("crl-file", "KMIP_CRL_FILE"),
    ("require-subject-alt-name", "KMIP_REQUIRE_SUBJECT_ALT_NAME"),
    (
        "disable-tls-session-reuse",
        "KMIP_DISABLE_TLS_SESSION_REUSE",
    ),
    ("kmip-version", "KMIP_VERSION"),
    ("profile", "KMIP_PROFILE"),
    ("profile-file", "KMIP_PROFILE_FILE"),
    ("transport", "KMIP_TRANSPORT"),
    ("https-path", "KMIP_HTTPS_PATH"),
    ("timeout", "KMIP_TIMEOUT"),
    ("connect-timeout", "KMIP_CONNECT_TIMEOUT"),
    ("exchange-timeout", "KMIP_EXCHANGE_TIMEOUT"),
    ("connection", "KMIP_CONNECTION"),
    ("username", "KMIP_USERNAME"),
    ("password-file", "KMIP_PASSWORD_FILE"),
    ("device-serial-number", "KMIP_DEVICE_SERIAL_NUMBER"),
    ("device-password-file", "KMIP_DEVICE_PASSWORD_FILE"),
    ("device-identifier", "KMIP_DEVICE_IDENTIFIER"),
    ("network-identifier", "KMIP_NETWORK_IDENTIFIER"),
    ("machine-identifier", "KMIP_MACHINE_IDENTIFIER"),
    ("media-identifier", "KMIP_MEDIA_IDENTIFIER"),
    ("vendor", "KMIP_VENDOR"),
    ("vendor-file", "KMIP_VENDOR_FILE"),
    ("credential-file", "KMIP_CREDENTIAL_FILE"),
    ("setting", "KMIP_SETTING"),
    ("retry", "KMIP_RETRY"),
];

/// The secrets, and the variables the command line reads them from. None is a
/// flag nor in the configuration file: `NAME-file` names the file that has it.
pub const SECRETS: &[(&str, &str)] = &[
    ("password", "KMIP_PASSWORD"),
    ("key-passphrase", "KMIP_KEY_PASSPHRASE"),
    ("pkcs12-password", "KMIP_PKCS12_PASSWORD"),
    ("device-password", "KMIP_DEVICE_PASSWORD"),
];

/// What only the PKCS#11 module reads of a server (docs/pkcs11.md): the
/// command line takes them and does nothing with them.
pub const PKCS11_SETTINGS: &[&str] = &["pool", "pool-wait", "find-timeout", "remember-labels"];

/// What is wrong with a setting, with a hint or, if it is badly written, none.
pub struct Problem {
    pub message: String,
    pub hint: Option<String>,
    /// The library refused a file or a secret of TLS: the name it gives to that
    /// setting.
    pub setting: Option<&'static str>,
}

impl Problem {
    fn new(message: String, hint: &str) -> Problem {
        Problem {
            message,
            hint: Some(hint.into()),
            setting: None,
        }
    }

    fn usage(message: String) -> Problem {
        Problem {
            message,
            hint: None,
            setting: None,
        }
    }
}

pub fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Where the configuration file is when `--config` does not say.
pub fn default_config() -> Option<PathBuf> {
    if cfg!(windows) {
        return variable("APPDATA")
            .map(|folder| Path::new(&folder).join("kmipkit").join("config.yaml"));
    }
    variable("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| variable("HOME").map(|home| Path::new(&home).join(".config")))
        .map(|folder| folder.join("kmipkit").join("config.yaml"))
}

/// A path of the file, with `~/` as the home folder.
pub fn expand(path: &str) -> String {
    match (path.strip_prefix("~/"), variable("HOME")) {
        (Some(rest), Some(home)) => format!("{home}/{rest}"),
        _ => path.to_string(),
    }
}

/// The servers of a configuration file, by name: each its settings.
pub type Servers = BTreeMap<String, BTreeMap<String, String>>;

/// Reads the configuration file: `default: NAME` and `servers:`, each server
/// a map of settings, two spaces deeper each level. The YAML subset the
/// profiles use: no tabs, no flow, no anchors; a value may be quoted. Without
/// `default:`, it is the server called `default`, if there is one.
pub fn read_config(text: &str) -> Result<(Option<String>, Servers), String> {
    let mut default = None;
    let mut servers: Servers = BTreeMap::new();
    let mut in_servers = false;
    let mut server: Option<String> = None;
    for (number, line) in text.lines().enumerate() {
        let at = |message: String| format!("line {}: {message}", number + 1);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .filter(|(key, _)| !key.contains(" #"))
            .ok_or_else(|| {
                let content = line.split(" #").next().unwrap_or_default().trim();
                at(format!("`{content}` is not `key: value`"))
            })?;
        let value = value_of(value).map_err(at)?;
        if key.contains('\t') || value.contains('\t') {
            return Err(at("a tab: indent with spaces".into()));
        }
        let indent = key.len() - key.trim_start().len();
        let key = key.trim();
        match (indent, key) {
            (0, "default") if !value.is_empty() => default = Some(value),
            (0, "servers") if value.is_empty() => in_servers = true,
            (2, name) if in_servers && value.is_empty() => {
                if servers.insert(name.to_string(), BTreeMap::new()).is_some() {
                    return Err(at(format!("server {name} is written twice")));
                }
                server = Some(name.to_string());
            }
            (4, key) if SECRETS.iter().any(|(name, _)| *name == key) => {
                return Err(at(format!(
                    "{key} is never in this file: {key}-file names a file only you can read"
                )));
            }
            (4, key)
                if server.is_some()
                    && (SETTINGS.iter().any(|(name, _)| *name == key)
                        || key == "insecure"
                        || PKCS11_SETTINGS.contains(&key)) =>
            {
                let settings = servers
                    .get_mut(server.as_deref().unwrap_or_default())
                    .ok_or_else(|| at("outside a server".into()))?;
                settings.insert(key.to_string(), value);
            }
            _ => {
                return Err(at(format!(
                    "`{key}` is not expected here (docs/cli.md#the-configuration-file)"
                )));
            }
        }
    }
    let default = default.or_else(|| {
        let name = "default".to_string();
        servers.contains_key(&name).then_some(name)
    });
    Ok((default, servers))
}

/// What is written after `key:`, without its quotes or the comment that
/// follows it: from the first ` #` that is not inside quotes. The quotes at the
/// ends all go, as they did in 1.2.0.
fn value_of(text: &str) -> Result<String, String> {
    let bare = |text: &str| text.trim_matches(['"', '\'']).to_string();
    let value = text.trim();
    let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        // Not of `value`: the space may be the one after the colon.
        return Ok(bare(text.split(" #").next().unwrap_or_default().trim()));
    };
    match value[1..].split_once(quote) {
        None => Err(format!(
            "a value that begins with {quote} has to end with it"
        )),
        Some((value, rest)) if (rest.split(" #").next().unwrap_or_default().trim()).is_empty() => {
            Ok(bare(value))
        }
        Some(_) => Err("there is text after the closing quote of a value".into()),
    }
}

/// The identifiers of every page of a *Locate*, each once, but no more than
/// `most`, and whether the server has more: `None` if that is not known. `page` is
/// given how many came in the pages before, and gives the next one and, if the
/// server says it, how many there are in all.
pub fn every_page<E>(
    most: usize,
    mut page: impl FnMut(usize) -> Result<(Vec<String>, Option<i32>), E>,
) -> Result<(Vec<String>, Option<bool>), E> {
    let (mut all, mut known, mut received) = (Vec::new(), HashSet::new(), 0);
    // The most the server has said there are, and how many of them it gave twice in
    // one page.
    let (mut total, mut twice) = (None, 0);
    // Whether the page before brought nothing new.
    let mut again = false;
    loop {
        let (uids, located) = page(received)?;
        let (before, is_empty) = (all.len(), uids.is_empty());
        received += uids.len();
        twice += uids.len() - uids.iter().collect::<HashSet<_>>().len();
        for uid in uids {
            if known.insert(uid.clone()) {
                all.push(uid);
            }
        }
        if all.len() > most {
            all.truncate(most);
            return Ok((all, Some(true)));
        }
        // Not of what was received: a page may repeat others.
        total = total.max(located.and_then(|of| usize::try_from(of).ok()));
        if total.is_some_and(|total| all.len() + twice >= total) {
            return Ok((all, Some(false)));
        }
        // Without the count of all, which a server need not give, the last page
        // is the one that brings nothing new. The same page again is of a server
        // that does not look at Offset Items, and nothing says if it has more. A
        // server that gives each object twice has such a page too, and others after it.
        if all.len() > before {
            again = false;
        } else if total.is_none() && !is_empty && !again {
            again = true;
        } else {
            let more = match total {
                Some(_) => Some(true),
                None if is_empty => Some(false),
                None => None,
            };
            return Ok((all, more));
        }
    }
}

/// The secret in the file that the setting `NAME-file` names, without the end
/// of its line. A file that others can read is refused.
pub fn secret(
    flag: &str,
    name: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Secret<String>>, Problem> {
    let Some(path) = get(&format!("{name}-file")) else {
        return Ok(None);
    };
    let hint = format!("{flag}{name}-file");
    owner_only(Path::new(&path), &hint)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|error| Problem::new(format!("{path}: {error}"), &hint))?;
    let text = Secret::new(text);
    Ok(Some(text.trim_end_matches(['\r', '\n']).into()))
}

/// Refuses a file that others than its owner can read or write.
fn owner_only(path: &Path, hint: &str) -> Result<(), Problem> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|error| Problem::new(format!("{}: {error}", path.display()), hint))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(Problem::new(
                format!(
                    "{}: others can read it (mode {:o})",
                    path.display(),
                    mode & 0o777
                ),
                &format!("chmod 600 {}", path.display()),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, hint);
    Ok(())
}

/// The port of a server: that of its settings, or the one of KMIP, which is also
/// that of HTTPS (Profiles 2.1).
pub fn port(flag: &str, get: impl Fn(&str) -> Option<String>) -> Result<u16, Problem> {
    match get("port") {
        Some(text) => (text.parse().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| Problem::usage(format!("{flag}port {text}: a number from 1 to 65535"))),
        None => Ok(5696),
    }
}

/// The TLS versions, algorithms and revocation lists of a server. The file of
/// the lists is not kept with `hold_files`: it is read again for each connection,
/// because it changes.
fn algorithms(
    mut tls: TlsConfig,
    written: impl Fn(&str) -> String,
    get: impl Fn(&str) -> Option<String>,
) -> Result<TlsConfig, Problem> {
    let version = |name: &str| match get(name).as_deref() {
        None => Ok(None),
        Some("1.2") => Ok(Some(TlsVersion::Tls12)),
        Some("1.3") => Ok(Some(TlsVersion::Tls13)),
        Some(_) => Err(Problem::usage(format!("{}: 1.2 or 1.3", written(name)))),
    };
    if let Some(minimum) = version("minimum-tls-version")? {
        tls = tls.minimum_version(minimum);
    }
    if let Some(maximum) = version("maximum-tls-version")? {
        tls = tls.maximum_version(maximum);
    }
    if let Some(list) = get("cipher-list") {
        tls = tls.cipher_list(list);
    }
    if let Some(suites) = get("cipher-suites") {
        tls = tls.cipher_suites(suites);
    }
    if let Some(groups) = get("groups") {
        tls = tls.groups(groups);
    }
    if let Some(algorithms) = get("signature-algorithms") {
        tls = tls.signature_algorithms(algorithms);
    }
    if let Some(path) = get("crl-file") {
        tls = tls.crl_file(path);
    }
    let asked = |name: &str| match get(name).as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(Problem::usage(format!("{}: true or false", written(name)))),
    };
    if asked("require-subject-alt-name")? {
        tls = tls.require_subject_alt_name();
    }
    if asked("disable-tls-session-reuse")? {
        tls = tls.disable_session_reuse();
    }
    Ok(tls)
}

/// What the library says of a setting of TLS that cannot be used
/// (`transport::Error::Setting`), with the setting as `written` says that the
/// person wrote it, given its name in [`SETTINGS`].
pub fn wrong(setting: &'static str, reason: &str, written: impl Fn(&str) -> String) -> Problem {
    let (name, is_file) = match setting {
        "ca_file" | "ca_pem" => ("ca".into(), true),
        "certificate_file" | "certificate_pem" => ("cert".into(), true),
        "key_file" | "key_pem" => ("key".into(), true),
        "key_passphrase" => ("key-passphrase-file".into(), true),
        "pkcs12" => ("pkcs12".into(), true),
        "pkcs12_password" => ("pkcs12-password-file".into(), true),
        "crl_file" => ("crl-file".into(), true),
        other => (other.replace('_', "-"), false),
    };
    Problem {
        setting: is_file.then_some(setting),
        ..Problem::usage(format!("{}: {reason}", written(&name)))
    }
}

/// A time limit, in whole seconds.
pub fn seconds(
    flag: &str,
    name: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Duration>, Problem> {
    let Some(text) = get(name) else {
        return Ok(None);
    };
    match text.parse::<u32>() {
        Ok(seconds) if seconds > 0 => Ok(Some(Duration::from_secs(seconds.into()))),
        _ => Err(Problem::usage(format!(
            "{flag}{name} {text}: a number of seconds, 1 or more"
        ))),
    }
}

/// The *Device* credential, if any of its fields is given.
fn device(
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
    secret: impl Fn(&str) -> Result<Option<Secret<String>>, Problem>,
) -> Result<Option<Credential>, Problem> {
    let fields = [
        "device-serial-number",
        "device-identifier",
        "network-identifier",
        "machine-identifier",
        "media-identifier",
    ];
    let [serial, device, network, machine, media] = fields.map(&get);
    if [&serial, &device, &network, &machine, &media]
        .iter()
        .all(|field| field.is_none())
    {
        if get("device-password-file").is_some() {
            return Err(Problem::usage(format!(
                "{flag}device-password-file needs {flag}device-serial-number or another field of the device"
            )));
        }
        return Ok(None);
    }
    Ok(Some(Credential::Device {
        device_serial_number: serial,
        password: secret("device-password")?,
        device_identifier: device,
        network_identifier: network,
        machine_identifier: machine,
        media_identifier: media,
    }))
}

/// What the TLS of a server has, with who the client is. `get` gives each of
/// [`SETTINGS`], `secret` each of [`SECRETS`], and `flag` is what goes before
/// their names in a problem. With `hold_files` the certificates and the key are
/// read now and kept in memory, not at the first connection. `written` gives a
/// setting as the person wrote it, with its value.
///
/// It is checked, but for who the client is: a key may be in a device, which
/// would be logged in to twice. The connection says what is wrong with that,
/// before it sends anything ([`wrong`]), and so does [`TlsConfig::check`].
pub fn tls(
    flag: &str,
    insecure: bool,
    hold_files: bool,
    written: impl Fn(&str) -> String,
    get: impl Fn(&str) -> Option<String>,
    secret: impl Fn(&str) -> Result<Option<Secret<String>>, Problem>,
) -> Result<TlsConfig, Problem> {
    let mut tls = TlsConfig::new();
    let read = |path: String| {
        std::fs::read(&path).map_err(|error| {
            Problem::new(
                format!("{path}: {error}"),
                "it must be a file that can be read",
            )
        })
    };
    if let Some(ca) = get("ca") {
        tls = match hold_files {
            true => tls.ca_pem(read(ca)?),
            false => tls.ca_file(ca),
        };
    }
    if let Some(name) = get("server-name") {
        tls = tls.server_name(name);
    }
    if insecure {
        tls = tls.insecure_skip_verification();
    }
    tls = algorithms(tls, &written, &get)?;
    match tls.check() {
        Err(transport::Error::Setting { setting, reason }) => {
            return Err(wrong(setting, &reason, &written));
        }
        Err(error) => return Err(Problem::new(error.to_string(), "docs/tls-recipes.md")),
        Ok(()) => {}
    }
    let archive = get("pkcs12");
    match (get("cert"), get("key")) {
        (None, None) => {}
        _ if archive.is_some() => {
            return Err(Problem::usage(format!(
                "{flag}pkcs12 has the certificate and the key: it goes without {flag}cert and {flag}key"
            )));
        }
        (Some(certificate), Some(key)) if hold_files => {
            tls = tls.identity_pem(read(certificate)?, read(key)?);
        }
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        _ => {
            return Err(Problem::usage(format!(
                "{flag}cert and {flag}key go together"
            )));
        }
    }
    // Without what it opens it would do nothing, and nobody would know.
    for (name, of) in [
        ("key-passphrase-file", "key"),
        ("pkcs12-password-file", "pkcs12"),
    ] {
        if get(name).is_some() && get(of).is_none() {
            return Err(Problem::usage(format!("{flag}{name} needs {flag}{of}")));
        }
    }
    if get("key").is_some()
        && let Some(passphrase) = secret("key-passphrase")?
    {
        tls = tls.key_passphrase(passphrase.as_str());
    }
    if let Some(archive) = archive {
        let password = secret("pkcs12-password")?.unwrap_or_default();
        tls = tls.identity_pkcs12(read(archive)?, password.as_str());
    }
    Ok(tls)
}

/// The client of a server, but for its user: `secret` does not give the
/// password of the user, and the rest is as in [`tls`].
pub fn builder(
    host: &str,
    flag: &str,
    insecure: bool,
    hold_files: bool,
    written: impl Fn(&str) -> String,
    get: impl Fn(&str) -> Option<String>,
    secret: impl Fn(&str) -> Result<Option<Secret<String>>, Problem>,
) -> Result<ClientBuilder, Problem> {
    let tls = tls(flag, insecure, hold_files, written, &get, &secret)?;
    let mut builder = Client::builder(host).tls(tls);
    builder = match get("transport").as_deref().unwrap_or("ttlv-tls") {
        "ttlv-tls" => builder,
        "ttlv-https" => builder.https(),
        "json-https" => builder.https().encoding(Encoding::Json),
        "xml-https" => builder.https().encoding(Encoding::Xml),
        other => {
            return Err(Problem::usage(format!(
                "{flag}transport {other}: ttlv-tls, ttlv-https, json-https or xml-https"
            )));
        }
    };
    if let Some(path) = get("https-path") {
        if get("transport").is_none_or(|transport| transport == "ttlv-tls") {
            return Err(Problem::usage(format!(
                "{flag}https-path needs {flag}transport ttlv-https, json-https or xml-https"
            )));
        }
        if !path.starts_with('/') || !path.bytes().all(|byte| byte.is_ascii_graphic()) {
            // It is not said: it may have a token.
            return Err(Problem::usage(format!(
                "{flag}https-path: a path that begins with /, without spaces"
            )));
        }
        builder = builder.https_path(path);
    }
    builder = builder.port(port(flag, &get)?);
    if let Some(time) = seconds(flag, "timeout", &get)? {
        builder = builder.timeout(Some(time));
    }
    if let Some(time) = seconds(flag, "connect-timeout", &get)? {
        builder = builder.connect_timeout(Some(time));
    }
    if let Some(time) = seconds(flag, "exchange-timeout", &get)? {
        builder = builder.exchange_timeout(Some(time));
    }
    match get("connection").as_deref() {
        None | Some("persistent") => {}
        Some("per-request") => builder = builder.connection(Connection::PerRequest),
        Some(other) => {
            return Err(Problem::usage(format!(
                "{flag}connection {other}: persistent or per-request"
            )));
        }
    }
    if let Some(device) = device(flag, &get, &secret)? {
        builder = builder.credential(device);
    }
    if let Some(text) = get("kmip-version") {
        let version = Version::ALL
            .into_iter()
            .find(|version| version.to_string() == text)
            .ok_or_else(|| Problem::usage(format!("{flag}kmip-version {text}: 2.0, 2.1 or 3.0")))?;
        builder = builder.version(version);
    }
    if let Some(profile) = profile(flag, &get)? {
        builder = builder.profile(profile);
    } else if get("profile-file").is_some() {
        return Err(Problem::usage(format!(
            "{flag}profile-file is named with {flag}profile \"PRODUCT VERSION\""
        )));
    }
    if let Some(vendor) = vendor(flag, &get)? {
        builder = builder.vendor(vendor);
    }
    for credential in credentials(flag, &get)? {
        builder = builder.credential(credential);
    }
    if let Some(retry) = retry(flag, &get)? {
        builder = builder.retry(retry.clone()).connect_retry(retry);
    }
    compatible(flag, &get, builder)
}

/// The credentials of the file of `credential-file`.
fn credentials(
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<Credential>, Problem> {
    let Some(path) = get("credential-file") else {
        return Ok(Vec::new());
    };
    let hint = format!("{flag}credential-file");
    owner_only(Path::new(&path), &hint)?;
    let bytes = std::fs::read(&path)
        .map(Secret::new)
        .map_err(|error| Problem::new(format!("{path}: {error}"), &hint))?;
    credentials_in(&bytes).ok_or_else(|| {
        Problem::new(
            format!("{path}: it is not a Credential of KMIP, in JSON, XML or TTLV"),
            "kmipkit message show says what is in it, without its secrets",
        )
    })
}

/// The *Credential* that a file has, or those of an *Authentication*. Why it is
/// none is not said: it could have a password in it.
pub fn credentials_in(bytes: &[u8]) -> Option<Vec<Credential>> {
    let text = || std::str::from_utf8(bytes).ok();
    let item = match bytes.trim_ascii_start().first()? {
        b'{' => json::decode(text()?).ok()?,
        b'<' => xml::decode(text()?).ok()?,
        _ => ttlv::decode(bytes).ok()?,
    };
    // The six that all versions have are the same in all of them.
    let read = |item: &ttlv::Ttlv| Credential::decode(item, Version::LATEST).ok();
    let all: Vec<Credential> = match item.tag.known()? {
        Tag::Credential => vec![read(&item)?],
        Tag::Authentication => item.children().iter().map(read).collect::<Option<_>>()?,
        _ => return None,
    };
    (!all.is_empty()).then_some(all)
}

/// How often it is tried again: `TIMES`, or `TIMES,SECONDS` with the first wait.
pub fn retry(flag: &str, get: impl Fn(&str) -> Option<String>) -> Result<Option<Retry>, Problem> {
    let Some(text) = get("retry") else {
        return Ok(None);
    };
    let (times, wait) = text.split_once(',').unwrap_or((&text, "1"));
    let wait = (wait.trim().parse().ok()).and_then(|wait| Duration::try_from_secs_f64(wait).ok());
    match (times.trim().parse(), wait) {
        (Ok(0), Some(_)) => Ok(Some(Retry::never())),
        (Ok(times), Some(wait)) => Ok(Some(Retry::times(times).delay(wait))),
        _ => Err(Problem::usage(format!(
            "{flag}retry {text}: how many times, or TIMES,SECONDS with the first wait"
        ))),
    }
}

/// The settings of server compatibility: `NAME=VALUE`, separated by commas, with
/// the names of a profile, and `identifier_check`, which no profile has.
fn compatible(
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
    mut builder: ClientBuilder,
) -> Result<ClientBuilder, Problem> {
    let all = get("setting").unwrap_or_default();
    for one in all.split(',').map(str::trim).filter(|one| !one.is_empty()) {
        let (name, value) = one.split_once('=').unwrap_or((one, ""));
        let [name, value] = [name, value].map(|text| text.trim().replace('-', "_"));
        builder = match (Setting::from_names(&name, &value), &*name, &*value) {
            (Some(Setting::TagNames(value)), ..) => builder.tag_names(value),
            (Some(Setting::EnumerationNames(value)), ..) => builder.enumeration_names(value),
            (Some(Setting::MaskNames(value)), ..) => builder.mask_names(value),
            (Some(Setting::ExtensionNames(value)), ..) => builder.extension_names(value),
            (Some(Setting::JsonNumbers(value)), ..) => builder.json_numbers(value),
            (Some(Setting::JsonDateTimes(value)), ..) => builder.json_date_times(value),
            (Some(Setting::StructureTypes(value)), ..) => builder.structure_types(value),
            (Some(Setting::XmlNamespace(value)), ..) => builder.xml_namespace(value),
            (Some(Setting::TextReading(value)), ..) => builder.text_reading(value),
            (Some(Setting::UnreadableAttributes(value)), ..) => {
                builder.unreadable_attributes(value)
            }
            (Some(Setting::Negotiation(value)), ..) => builder.negotiation(value),
            (_, "identifier_check", "match") => builder.identifier_check(IdentifierCheck::Match),
            (_, "identifier_check", "off") => builder.identifier_check(IdentifierCheck::Off),
            _ => {
                return Err(Problem::usage(format!(
                    "{flag}setting {one}: no such setting, or not a value of it (docs/profiles/format.md has them; one is mask_names=number)"
                )));
            }
        };
    }
    Ok(builder)
}

/// The profile of `profile`, once that of `profile-file` is read.
pub fn profile(
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Profile>, Problem> {
    if let Some(path) = get("profile-file") {
        profiles::load_file(&path).map_err(|error| {
            Problem::new(
                format!("{flag}profile-file {path}: {error}"),
                "docs/profiles/format.md",
            )
        })?;
    }
    let Some(named) = get("profile") else {
        return Ok(None);
    };
    let (product, version) = named.rsplit_once(' ').unwrap_or((&named, ""));
    let profile = profiles::find(product, version).map_err(|error| {
        Problem::new(
            format!("{flag}profile {named}: {error}"),
            "kmipkit info suggests the profile of a server",
        )
    })?;
    Ok(Some(profile))
}

/// The vendor of `vendor`, one of the library or that of `vendor-file`, which is
/// read first and needs no other name.
pub fn vendor(
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<&'static Vendor>, Problem> {
    let loaded = get("vendor-file")
        .map(|path| {
            vendors::load_file(&path).map_err(|error| {
                let what = format!("{flag}vendor-file {path}: {error}");
                Problem::new(what, "docs/vendors.md")
            })
        })
        .transpose()?;
    let Some(name) = get("vendor") else {
        return Ok(loaded);
    };
    let known = || {
        let all: Vec<&str> = vendors::all().iter().map(|vendor| vendor.product).collect();
        Problem::new(
            format!("{flag}vendor {name}: no such vendor"),
            &format!("those there are: {}", all.join(", ")),
        )
    };
    vendors::find(&name).ok_or_else(known).map(Some)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kmipkit::client::Retry;
    use kmipkit::protocol::credential::Credential;

    use super::{credentials_in, every_page, read_config, retry};

    #[test]
    fn a_retry_is_how_many_times_and_the_first_wait() {
        let read = |text: &str| retry("--", |_| Some(text.into())).map_err(|why| why.message);
        let waits = |times, wait| Some(Retry::times(times).delay(Duration::from_millis(wait)));
        assert_eq!(read("3"), Ok(waits(3, 1000)));
        assert_eq!(read("3,0.5"), Ok(waits(3, 500)));
        assert_eq!(read("3, 0"), Ok(waits(3, 0)));
        assert_eq!(read("0"), Ok(Some(Retry::never())));
        assert_eq!(read("0,5"), Ok(Some(Retry::never())));
        assert_eq!(retry("--", |_| None).ok(), Some(None));
        for text in ["", "often", "-1", "3,-1", "3,", "3,1,1", "3,NaN", "3,1e30"] {
            assert!(read(text).unwrap_err().contains("--retry"), "{text}");
        }
    }

    #[test]
    fn a_file_has_a_credential_or_several() {
        let ticket = r#"<Credential><CredentialType type="Enumeration" value="Ticket"/><CredentialValue><Ticket><TicketType type="Enumeration" value="Login"/><TicketValue type="ByteString" value="0a0b"/></Ticket></CredentialValue></Credential>"#;
        let read = credentials_in(ticket.as_bytes()).unwrap();
        assert!(matches!(read.as_slice(), [Credential::Ticket(ticket)]
            if ticket.ticket_value.as_slice() == [10, 11]));
        let user = r#"{"tag": "Authentication", "value": [{"tag": "Credential", "value": [
            {"tag": "CredentialType", "type": "Enumeration", "value": "UsernameAndPassword"},
            {"tag": "CredentialValue", "value": [
                {"tag": "Username", "type": "TextString", "value": "ana"}]}]}]}"#;
        let read = credentials_in(user.as_bytes()).unwrap();
        assert!(
            matches!(read.as_slice(), [Credential::UsernameAndPassword { username, .. }]
            if username == "ana")
        );
        for none in [
            "",
            "hunter2",
            "{}",
            r#"{"tag": "Comment", "type": "TextString", "value": "a"}"#,
        ] {
            assert!(credentials_in(none.as_bytes()).is_none(), "{none}");
        }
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
                let ids = (from..has).take(5).map(|id| id.to_string()).collect();
                Ok::<_, ()>((ids, says.then_some(has as i32)))
            };
            let (ids, said) = every_page(most, page).unwrap();
            assert_eq!((ids.len(), said), (given, more), "{has} {says} {heeds}");
        }
        // One that is twice in a page is one.
        let page = |_| Ok::<_, ()>((vec!["1".into(), "1".into()], Some(2)));
        assert_eq!(every_page(100, page), Ok((vec!["1".into()], Some(false))));
        // Nor is a page of what came already the last one.
        let page = |received| {
            let page = ["1", "1", "2", "2"].iter().skip(received).take(1);
            Ok::<_, ()>((page.map(ToString::to_string).collect(), None))
        };
        assert_eq!(every_page(100, page).unwrap().1, Some(false));
        // Pages that overlap: one is missing, though eight were received.
        let mut pages = [vec!["1", "2", "3", "4", "5"], vec!["5", "6", "7"], vec![]].into_iter();
        let page = |_| {
            let ids = pages.next().unwrap().into_iter().map(String::from);
            Ok::<_, ()>((ids.collect(), Some(8)))
        };
        let (ids, more) = every_page(100, page).unwrap();
        assert_eq!((ids.len(), more), (7, Some(true)));
    }

    #[test]
    fn the_configuration_file() {
        let (default, servers) = read_config(
            "# mine\ndefault: lab\nservers:\n  lab:\n    host: localhost\n    port: \"5696\"  # tls\n  prod:\n    host: kms\n",
        )
        .unwrap();
        assert_eq!(default.as_deref(), Some("lab"));
        assert_eq!(servers["lab"]["port"], "5696");
        assert_eq!(servers["prod"]["host"], "kms");
        assert!(
            read_config("servers:\n  a:\n    password: x\n")
                .unwrap_err()
                .contains("never")
        );
        assert!(
            read_config("servers:\n  a:\n    colour: x\n")
                .unwrap_err()
                .starts_with("line 3")
        );
        assert!(read_config("servers:\n\ta:\n").unwrap_err().contains("tab"));
        // A # is a comment outside quotes only.
        let user = |text: &str| {
            let text = format!("servers: # mine\n  a: # one\n    username: {text}\n");
            read_config(&text).map(|(_, servers)| servers["a"]["username"].clone())
        };
        for (text, value) in [
            ("\"ops #1\"", "ops #1"),
            ("'ops #1' # the first", "ops #1"),
            ("ops #1", "ops"),
            ("ops#1", "ops#1"),
            ("\"it's\"", "it's"),
            ("# none", ""),
            ("# a # b", ""),
            (" # a: 'b' # \"c", ""),
            ("ops # the first # of two", "ops"),
            ("ops # it's \"one\"", "ops"),
            ("'ops' # a # b", "ops"),
            ("'' # a # b", ""),
            ("ops\"", "ops"),
            ("o\"ps", "o\"ps"),
            ("'\"ops\"'", "ops"),
            ("a:b # c:d", "a:b"),
        ] {
            assert_eq!(user(text).as_deref(), Ok(value), "{text}");
        }
        assert!(user("\"ops").unwrap_err().starts_with("line 3: a value"));
        for text in ["\"ops\" 1", "\"ops\"# a", "'it''s'"] {
            assert!(user(text).unwrap_err().contains("closing quote"), "{text}");
        }
        let odd = "default: b # x # y\nservers: # primary # eu\n  b: # hsm #1\n  a: # it's \"one\" # two\n    port: 1\n";
        let (named, servers) = read_config(odd).unwrap();
        assert_eq!((named.as_deref(), servers.len()), (Some("b"), 2));
        let default = |text| read_config(text).unwrap().0;
        let named = default("servers:\n  a:\n  default:\n    host: kms\n");
        assert_eq!(named.as_deref(), Some("default"));
        assert_eq!(default("servers:\n  a:\n    host: kms\n"), None);
    }
}

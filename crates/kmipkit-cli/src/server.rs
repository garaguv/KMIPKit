//! A server of the configuration file: its settings, the reader of the file,
//! and the client they make. The command line and the PKCS#11 module
//! (`crates/kmipkit-pkcs11`, by `#[path]`) have this one source, so that a file
//! means the same to both.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use kmipkit::client::ClientBuilder;
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::{Client, Version, profiles};
use openssl::error::ErrorStack;
use openssl::ssl::{SslContext, SslContextBuilder, SslMethod};

/// The settings of a connection, by flag name, and their variables.
pub const SETTINGS: &[(&str, &str)] = &[
    ("host", "KMIP_HOST"),
    ("port", "KMIP_PORT"),
    ("ca", "KMIP_CA"),
    ("cert", "KMIP_CERT"),
    ("key", "KMIP_KEY"),
    ("server-name", "KMIP_SERVER_NAME"),
    ("minimum-tls-version", "KMIP_MINIMUM_TLS_VERSION"),
    ("maximum-tls-version", "KMIP_MAXIMUM_TLS_VERSION"),
    ("cipher-list", "KMIP_CIPHER_LIST"),
    ("cipher-suites", "KMIP_CIPHER_SUITES"),
    ("groups", "KMIP_GROUPS"),
    ("signature-algorithms", "KMIP_SIGNATURE_ALGORITHMS"),
    ("crl-file", "KMIP_CRL_FILE"),
    ("kmip-version", "KMIP_VERSION"),
    ("profile", "KMIP_PROFILE"),
    ("profile-file", "KMIP_PROFILE_FILE"),
    ("transport", "KMIP_TRANSPORT"),
    ("username", "KMIP_USERNAME"),
    ("password-file", "KMIP_PASSWORD_FILE"),
];

/// What only the PKCS#11 module reads of a server (docs/pkcs11.md): the
/// command line takes them and does nothing with them.
pub const PKCS11_SETTINGS: &[&str] = &["pool", "timeout"];

/// What is wrong with a setting, with a hint or, if it is badly written, none.
pub struct Problem {
    pub message: String,
    pub hint: Option<String>,
}

impl Problem {
    fn new(message: String, hint: &str) -> Problem {
        Problem {
            message,
            hint: Some(hint.into()),
        }
    }

    fn usage(message: String) -> Problem {
        Problem {
            message,
            hint: None,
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
            (4, "password") => {
                return Err(at(
                    "a password is never in this file: KMIP_PASSWORD, or password-file: a file only you can read".into(),
                ));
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
    // The most the server has said there are.
    let mut total = None;
    loop {
        let (uids, located) = page(received)?;
        let (before, is_empty) = (all.len(), uids.is_empty());
        received += uids.len();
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
        if total.is_some_and(|total| all.len() >= total) {
            return Ok((all, Some(false)));
        }
        // Without the count of all, which a server need not give, the last page
        // is the one that brings nothing new. The same page again is of a server
        // that does not look at Offset Items, and nothing says if it has more.
        if all.len() == before {
            let more = match total {
                Some(_) => Some(true),
                None if is_empty => Some(false),
                None => None,
            };
            return Ok((all, more));
        }
    }
}

/// Refuses a file that others than its owner can read or write.
pub fn owner_only(path: &Path) -> Result<(), Problem> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|error| {
                Problem::new(format!("{}: {error}", path.display()), "--password-file")
            })?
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
    let _ = path;
    Ok(())
}

/// The port of a server: that of its settings, or the usual one.
pub fn port(flag: &str, https: bool, get: impl Fn(&str) -> Option<String>) -> Result<u16, Problem> {
    match get("port") {
        Some(text) => (text.parse().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| Problem::usage(format!("{flag}port {text}: a number from 1 to 65535"))),
        None if https => Ok(9998),
        None => Ok(5696),
    }
}

/// The TLS versions, algorithms and revocation lists of a server. Each list
/// is given to OpenSSL here once, so that a wrong one is refused at the start,
/// by the name of its setting. The file of the revocation lists is not kept with
/// `hold_files`: it is read again for each connection, because it changes.
fn algorithms(
    mut tls: TlsConfig,
    flag: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<TlsConfig, Problem> {
    let version = |name: &str| match get(name).as_deref() {
        None => Ok(None),
        Some("1.2") => Ok(Some(TlsVersion::Tls12)),
        Some("1.3") => Ok(Some(TlsVersion::Tls13)),
        Some(other) => Err(Problem::usage(format!("{flag}{name} {other}: 1.2 or 1.3"))),
    };
    let (minimum, maximum) = (
        version("minimum-tls-version")?,
        version("maximum-tls-version")?,
    );
    if let Some(maximum) = maximum {
        if minimum > Some(maximum) {
            return Err(Problem::usage(format!(
                "{flag}maximum-tls-version is older than {flag}minimum-tls-version"
            )));
        }
        tls = tls.maximum_version(maximum);
    }
    if let Some(minimum) = minimum {
        tls = tls.minimum_version(minimum);
    }
    type Try = fn(&mut SslContextBuilder, &str) -> Result<(), ErrorStack>;
    let lists: [(&str, Try, fn(TlsConfig, String) -> TlsConfig); 4] = [
        (
            "cipher-list",
            SslContextBuilder::set_cipher_list,
            TlsConfig::cipher_list,
        ),
        (
            "cipher-suites",
            SslContextBuilder::set_ciphersuites,
            TlsConfig::cipher_suites,
        ),
        (
            "groups",
            SslContextBuilder::set_groups_list,
            TlsConfig::groups,
        ),
        (
            "signature-algorithms",
            SslContextBuilder::set_sigalgs_list,
            TlsConfig::signature_algorithms,
        ),
    ];
    for (name, attempt, set) in lists {
        let Some(list) = get(name) else { continue };
        SslContext::builder(SslMethod::tls_client())
            .and_then(|mut context| attempt(&mut context, &list))
            .map_err(|_| {
                Problem::usage(format!(
                    "{flag}{name} {list}: this OpenSSL does not have it, or not all of it"
                ))
            })?;
        tls = set(tls, list);
    }
    if let Some(path) = get("crl-file") {
        std::fs::File::open(&path)
            .map_err(|error| Problem::new(format!("{flag}crl-file {path}: {error}"), CRL_HINT))?;
        tls = tls.crl_file(path);
    }
    Ok(tls)
}

const CRL_HINT: &str = "it must be a PEM file with the revocation lists of every authority of the chain (docs/tls-recipes.md#revoked-certificates)";

/// The client of a server, but for its credentials. `get` gives each of
/// [`SETTINGS`], and `flag` is what goes before their names in a problem. With
/// `hold_files` the certificates and the key are read now and kept in memory,
/// not at the first connection.
pub fn builder(
    host: &str,
    flag: &str,
    insecure: bool,
    hold_files: bool,
    get: impl Fn(&str) -> Option<String>,
) -> Result<ClientBuilder, Problem> {
    let mut tls = TlsConfig::new();
    let read = |path: String| {
        std::fs::read(&path).map_err(|error| {
            Problem::new(
                format!("{path}: {error}"),
                "it must be a PEM file that can be read",
            )
        })
    };
    if let Some(ca) = get("ca") {
        tls = match hold_files {
            true => tls.ca_pem(read(ca)?),
            false => tls.ca_file(ca),
        };
    }
    match (get("cert"), get("key")) {
        (Some(certificate), Some(key)) if hold_files => {
            tls = tls.identity_pem(read(certificate)?, read(key)?);
        }
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        (None, None) => {}
        _ => {
            return Err(Problem::usage(format!(
                "{flag}cert and {flag}key go together"
            )));
        }
    }
    if let Some(name) = get("server-name") {
        tls = tls.server_name(name);
    }
    if insecure {
        tls = tls.insecure_skip_verification();
    }
    tls = algorithms(tls, flag, &get)?;
    let mut builder = Client::builder(host).tls(tls);
    let https = match get("transport").as_deref().unwrap_or("ttlv-tls") {
        "ttlv-tls" => false,
        "ttlv-https" => {
            builder = builder.https();
            true
        }
        "json-https" => {
            builder = builder.https().encoding(Encoding::Json);
            true
        }
        "xml-https" => {
            builder = builder.https().encoding(Encoding::Xml);
            true
        }
        other => {
            return Err(Problem::usage(format!(
                "{flag}transport {other}: ttlv-tls, ttlv-https, json-https or xml-https"
            )));
        }
    };
    builder = builder.port(port(flag, https, &get)?);
    if let Some(text) = get("kmip-version") {
        let version = Version::ALL
            .into_iter()
            .find(|version| version.to_string() == text)
            .ok_or_else(|| Problem::usage(format!("{flag}kmip-version {text}: 2.0, 2.1 or 3.0")))?;
        builder = builder.version(version);
    }
    if let Some(path) = get("profile-file") {
        profiles::load_file(&path).map_err(|error| {
            Problem::new(
                format!("{flag}profile-file {path}: {error}"),
                "docs/profiles/format.md",
            )
        })?;
    }
    if let Some(named) = get("profile") {
        let (product, version) = named.rsplit_once(' ').unwrap_or((&named, ""));
        let profile = profiles::find(product, version).map_err(|error| {
            Problem::new(
                format!("{flag}profile {named}: {error}"),
                "kmipkit info suggests the profile of a server",
            )
        })?;
        builder = builder.profile(profile);
    } else if get("profile-file").is_some() {
        return Err(Problem::usage(format!(
            "{flag}profile-file is named with {flag}profile \"PRODUCT VERSION\""
        )));
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::{every_page, read_config};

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

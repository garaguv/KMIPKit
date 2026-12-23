//! The connection: each setting from a flag, else a variable `KMIP_...`,
//! else the server named in the configuration file. A password is never a
//! flag nor in that file.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use kmipkit::protocol::credential::Credential;
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Version, profiles};
use kmipkit_agility::{Guard, Mode, Policy, Source, Store};
use serde_json::{Value, json};

use crate::{Args, Failure};

/// The settings of a connection, by flag name, and their variables.
const SETTINGS: &[(&str, &str)] = &[
    ("host", "KMIP_HOST"),
    ("port", "KMIP_PORT"),
    ("ca", "KMIP_CA"),
    ("cert", "KMIP_CERT"),
    ("key", "KMIP_KEY"),
    ("server-name", "KMIP_SERVER_NAME"),
    ("kmip-version", "KMIP_VERSION"),
    ("profile", "KMIP_PROFILE"),
    ("profile-file", "KMIP_PROFILE_FILE"),
    ("transport", "KMIP_TRANSPORT"),
    ("username", "KMIP_USERNAME"),
    ("password-file", "KMIP_PASSWORD_FILE"),
];

/// A setting and where it came from: `flag`, `variable` or `file`.
pub struct Settings {
    found: BTreeMap<&'static str, (String, &'static str)>,
    insecure: bool,
    /// Whether they are those of `--to-server`.
    target: bool,
    /// The configuration file read, and the server of it.
    pub file: Option<(PathBuf, String)>,
}

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn other(message: impl Into<String>, hint: &str) -> Failure {
    Failure::Other(message.into(), Some(hint.into()))
}

/// Where the configuration file is when `--config` does not say.
fn default_config() -> Option<PathBuf> {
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
fn expand(path: &str) -> String {
    match (path.strip_prefix("~/"), variable("HOME")) {
        (Some(rest), Some(home)) => format!("{home}/{rest}"),
        _ => path.to_string(),
    }
}

/// The servers of a configuration file, by name: each its settings.
type Servers = BTreeMap<String, BTreeMap<String, String>>;

/// Reads the configuration file: `default: NAME` and `servers:`, each server
/// a map of settings, two spaces deeper each level. The YAML subset the
/// profiles use: no tabs, no flow, no anchors; a value may be quoted.
pub fn read_config(text: &str) -> Result<(Option<String>, Servers), String> {
    let mut default = None;
    let mut servers: Servers = BTreeMap::new();
    let mut in_servers = false;
    let mut server: Option<String> = None;
    for (number, line) in text.lines().enumerate() {
        let at = |message: String| format!("line {}: {message}", number + 1);
        let content = line.split(" #").next().unwrap_or("").trim_end();
        if content.trim().is_empty() || content.trim_start().starts_with('#') {
            continue;
        }
        if content.contains('\t') {
            return Err(at("a tab: indent with spaces".into()));
        }
        let indent = content.len() - content.trim_start().len();
        let (key, value) = content
            .trim()
            .split_once(':')
            .ok_or_else(|| at(format!("`{}` is not `key: value`", content.trim())))?;
        let value = value
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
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
                    && (SETTINGS.iter().any(|(name, _)| *name == key) || key == "insecure") =>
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
    Ok((default, servers))
}

impl Settings {
    /// The settings of the server of `--to-server`, only from the file: the
    /// flags and the variables, the password's too, are of the other server.
    pub fn target(args: &Args) -> Result<Settings, Failure> {
        let name = args
            .value("to-server")
            .ok_or_else(|| Failure::Usage("transfer needs --to-server NAME".into()))?;
        let path = args
            .value("config")
            .map(PathBuf::from)
            .or_else(|| variable("KMIP_CONFIG").map(PathBuf::from))
            .or_else(default_config)
            .unwrap_or_default();
        let at = |error: String| {
            other(
                format!("{}: {error}", path.display()),
                "--to-server names a server of the configuration file (docs/cli.md#the-configuration-file)",
            )
        };
        let text = std::fs::read_to_string(&path).map_err(|error| at(error.to_string()))?;
        let (_, mut servers) = read_config(&text).map_err(at)?;
        let settings = servers
            .remove(name)
            .ok_or_else(|| at(format!("no server {name}")))?;
        let found = SETTINGS
            .iter()
            .filter_map(|(key, _)| Some((*key, (expand(settings.get(*key)?), "file"))))
            .collect();
        Ok(Settings {
            found,
            insecure: settings
                .get("insecure")
                .is_some_and(|value| value == "true"),
            file: Some((path, name.to_string())),
            target: true,
        })
    }

    /// Whether both name one server.
    pub fn is_same_server(&self, other: &Settings) -> bool {
        ["host", "port"]
            .iter()
            .all(|setting| self.get(setting) == other.get(setting))
    }

    /// The settings of the command line, the environment and the file.
    pub fn read(args: &Args) -> Result<Settings, Failure> {
        let named = args
            .value("config")
            .map(str::to_string)
            .or_else(|| variable("KMIP_CONFIG"));
        let path = named.clone().map(PathBuf::from).or_else(default_config);
        let mut file_settings = BTreeMap::new();
        let mut file = None;
        if let Some(path) = path.filter(|path| named.is_some() || path.exists()) {
            let text = std::fs::read_to_string(&path).map_err(|error| {
                other(
                    format!("{}: {error}", path.display()),
                    "--config names the configuration file",
                )
            })?;
            let (default, mut servers) = read_config(&text).map_err(|error| {
                other(
                    format!("{}: {error}", path.display()),
                    "docs/cli.md#the-configuration-file says its format",
                )
            })?;
            let server = args
                .value("server")
                .map(str::to_string)
                .or_else(|| variable("KMIP_SERVER"))
                .or(default);
            if let Some(server) = server {
                file_settings = servers.remove(&server).ok_or_else(|| {
                    let names: Vec<&String> = servers.keys().collect();
                    other(
                        format!("{}: no server {server}", path.display()),
                        &format!("its servers: {names:?}"),
                    )
                })?;
                file = Some((path, server));
            }
        } else if args.value("server").is_some() {
            return Err(Failure::Usage(
                "--server names a server of a configuration file, and there is none (--config)"
                    .into(),
            ));
        }
        let mut found = BTreeMap::new();
        for (name, variable_name) in SETTINGS {
            let value = args
                .value(name)
                .map(|value| (value.to_string(), "flag"))
                .or_else(|| variable(variable_name).map(|value| (value, "variable")))
                .or_else(|| {
                    file_settings
                        .get(*name)
                        .map(|value| (expand(value), "file"))
                });
            if let Some(value) = value {
                found.insert(*name, value);
            }
        }
        let insecure = args.on("insecure")
            || file_settings
                .get("insecure")
                .is_some_and(|value| value == "true");
        Ok(Settings {
            found,
            insecure,
            target: false,
            file,
        })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.found.get(name).map(|(value, _)| value.as_str())
    }

    /// Each setting, its value and where it came from.
    pub fn describe(&self) -> (Value, String) {
        let mut json = serde_json::Map::new();
        let mut text = String::new();
        if let Some((path, server)) = &self.file {
            text.push_str(&format!(
                "configuration: {} (server {server})\n",
                path.display()
            ));
        }
        for (name, (value, from)) in &self.found {
            json.insert((*name).into(), json!({"value": value, "from": from}));
            text.push_str(&format!("{name}: {value} ({from})\n"));
        }
        if self.insecure {
            json.insert("insecure".into(), json!({"value": "true", "from": "flag"}));
            text.push_str("insecure: the server certificate is NOT verified\n");
        }
        (Value::Object(json), text)
    }

    /// The password of the user name: `KMIP_PASSWORD`, the password file, or
    /// asked on a terminal.
    fn password(&self, username: &str) -> Result<Option<String>, Failure> {
        if let Some(password) = variable("KMIP_PASSWORD").filter(|_| !self.target) {
            return Ok(Some(password));
        }
        if let Some(path) = self.get("password-file") {
            owner_only(Path::new(path))?;
            let text = std::fs::read_to_string(path)
                .map_err(|error| other(format!("{path}: {error}"), "--password-file"))?;
            return Ok(Some(text.trim_end_matches(['\r', '\n']).to_string()));
        }
        if std::io::stdin().is_terminal() {
            let host = self.get("host").unwrap_or_default();
            return ask(&format!("Password for {username} at {host}: ")).map(Some);
        }
        Ok(None)
    }

    /// Connects, through the policies of `--policy` if it is given.
    pub fn connect(&self, args: &Args) -> Result<(Client, Option<Guard>), Failure> {
        let host = self.get("host").ok_or_else(|| {
            Failure::Usage(
                "no server: give --host, KMIP_HOST, or a server of the configuration file (kmipkit config check)".into(),
            )
        })?;
        let mut tls = TlsConfig::new();
        if let Some(ca) = self.get("ca") {
            tls = tls.ca_file(ca);
        }
        match (self.get("cert"), self.get("key")) {
            (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
            (None, None) => {}
            _ => return Err(Failure::Usage("--cert and --key go together".into())),
        }
        if let Some(name) = self.get("server-name") {
            tls = tls.server_name(name);
        }
        if self.insecure {
            tls = tls.insecure_skip_verification();
        }
        let mut builder = Client::builder(host).tls(tls);
        let https = match self.get("transport").unwrap_or("ttlv-tls") {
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
                return Err(Failure::Usage(format!(
                    "--transport {other}: ttlv-tls, ttlv-https, json-https or xml-https"
                )));
            }
        };
        let port = match self.get("port") {
            Some(text) => text.parse().ok().filter(|port| *port != 0).ok_or_else(|| {
                Failure::Usage(format!("--port {text}: a number from 1 to 65535"))
            })?,
            None if https => 9998,
            None => 5696,
        };
        builder = builder.port(port);
        if let Some(text) = self.get("kmip-version") {
            let version = Version::ALL
                .into_iter()
                .find(|version| version.to_string() == text)
                .ok_or_else(|| Failure::Usage(format!("--kmip-version {text}: 2.0, 2.1 or 3.0")))?;
            builder = builder.version(version);
        }
        if let Some(path) = self.get("profile-file") {
            profiles::load_file(path).map_err(|error| {
                other(
                    format!("--profile-file {path}: {error}"),
                    "docs/profiles/format.md",
                )
            })?;
        }
        if let Some(named) = self.get("profile") {
            let (product, version) = named.rsplit_once(' ').unwrap_or((named, ""));
            let profile = profiles::find(product, version).map_err(|error| {
                other(
                    format!("--profile {named}: {error}"),
                    "kmipkit info suggests the profile of a server",
                )
            })?;
            builder = builder.profile(profile);
        } else if self.get("profile-file").is_some() {
            return Err(Failure::Usage(
                "--profile-file is named with --profile \"PRODUCT VERSION\"".into(),
            ));
        }
        if let Some(username) = self.get("username") {
            builder = builder.credential(Credential::UsernameAndPassword {
                username: username.to_string(),
                password: self.password(username)?.map(Into::into),
            });
        }
        let guard = args.value("policy").map(guard).transpose()?;
        if let Some(guard) = &guard {
            builder = builder.request_hook(guard.hook());
        }
        Ok((builder.connect()?, guard))
    }
}

/// The policies of a file, or of a folder of them, enforced.
pub fn guard(path: &str) -> Result<Guard, Failure> {
    if Path::new(path).is_dir() {
        Store::builder(Source::folder(path))
            .build()
            .guard(Mode::Enforce)
            .map_err(|error| {
                other(
                    format!("{path}: {error}"),
                    "kmipkit policy validate says what is wrong",
                )
            })
    } else {
        let policy = Policy::from_file(path).map_err(|error| {
            other(
                format!("{path}: {error}"),
                "kmipkit policy validate says what is wrong",
            )
        })?;
        Ok(Guard::new(policy, Mode::Enforce))
    }
}

/// Refuses a file that others than its owner can read or write.
pub fn owner_only(path: &Path) -> Result<(), Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|error| other(format!("{}: {error}", path.display()), "--password-file"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(other(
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

/// Asks for a line on the terminal without echoing it.
fn ask(prompt: &str) -> Result<String, Failure> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    let saved = {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        let saved = tcgetattr(&stdin).ok();
        if let Some(saved) = &saved {
            let mut quiet = saved.clone();
            quiet.local_flags.remove(LocalFlags::ECHO);
            let _ = tcsetattr(&stdin, SetArg::TCSANOW, &quiet);
        }
        saved
    };
    // shortcut: on Windows the password is echoed; KMIP_PASSWORD or
    // --password-file there.
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    #[cfg(unix)]
    if let Some(saved) = saved {
        let _ = nix::sys::termios::tcsetattr(
            std::io::stdin(),
            nix::sys::termios::SetArg::TCSANOW,
            &saved,
        );
    }
    eprintln!();
    read.map_err(|error| Failure::Other(error.to_string(), None))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(test)]
mod tests {
    use super::read_config;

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
    }
}

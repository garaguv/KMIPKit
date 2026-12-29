//! The connection: each setting from a flag, else a variable `KMIP_...`,
//! else the server named in the configuration file. A password is never a
//! flag nor in that file.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use kmipkit::client::{ClientBuilder, Verdict};
use kmipkit::codec::Naming;
use kmipkit::protocol::credential::Credential;
use kmipkit::{Client, Error, Secret, transport};
use kmipkit_agility::{Guard, Mode, Policy, Source, Store};
use serde_json::{Value, json};

use crate::args::Args;
use crate::server::{
    self, Problem, SECRETS, SETTINGS, default_config, expand, read_config, variable,
};
use crate::{Failure, dry_run, findings, plain};

impl From<Problem> for Failure {
    fn from(problem: Problem) -> Failure {
        match (problem.setting, problem.hint) {
            // Of the kind and with the hint of the library, whose error it is.
            (Some(setting), _) => Failure::Kmip(Error::Transport(transport::Error::Setting {
                setting,
                reason: problem.message,
            })),
            (None, Some(hint)) => Failure::Other(problem.message, Some(hint)),
            (None, None) => Failure::Usage(problem.message),
        }
    }
}

/// A setting and where it came from: `flag`, `variable` or `file`.
pub struct Settings {
    found: BTreeMap<&'static str, (String, &'static str)>,
    /// Where "insecure" came from, if it was asked for.
    insecure: Option<&'static str>,
    /// Whether they are those of `--to-server`.
    target: bool,
    /// The configuration file read, and the server of it.
    pub file: Option<(PathBuf, String)>,
}

fn other(message: impl Into<String>, hint: &str) -> Failure {
    Failure::Other(message.into(), Some(hint.into()))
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
            insecure: (settings.get("insecure"))
                .is_some_and(|value| value == "true")
                .then_some("file"),
            file: Some((path, name.to_string())),
            target: true,
        })
    }

    /// Whether both name one server.
    pub fn is_same_server(&self, other: &Settings) -> bool {
        // Over HTTPS a host may have several, each with its path; what follows
        // a ? is not of it.
        let path = |settings: &Settings| {
            let path = settings.get("https-path").unwrap_or("/kmip");
            path.split('?').next().map(str::to_string)
        };
        self.address()
            .is_some_and(|own| Some(own) == other.address() && path(self) == path(other))
    }

    /// The host and the port it connects to, if they are right.
    fn address(&self) -> Option<(String, u16)> {
        let port = server::port("--", |name| self.get(name).map(str::to_string));
        Some((self.get("host")?.to_ascii_lowercase(), port.ok()?))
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
            let given: Vec<&str> = args.every(name).collect();
            let value = (!given.is_empty())
                .then(|| (given.join(","), "flag"))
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
        let in_file = (file_settings.get("insecure")).is_some_and(|value| value == "true");
        let insecure = (args.on("insecure").then_some("flag")).or(in_file.then_some("file"));
        Ok(Settings {
            found,
            insecure,
            target: false,
            file,
        })
    }

    /// The value of a setting.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.found.get(name).map(|(value, _)| value.as_str())
    }

    /// A setting as it was written, with its value: `--crl-file ca.crl`,
    /// `KMIP_CRL_FILE ca.crl`, or where it is in the configuration file.
    fn written(&self, name: &str) -> String {
        // A secret that a variable has, which wins over its file, is not shown.
        let secret = SECRETS
            .iter()
            .find(|(secret, _)| name.strip_suffix("-file") == Some(*secret))
            .filter(|(_, of)| !self.target && variable(of).is_some());
        if let Some((_, of)) = secret {
            return (*of).into();
        }
        let of = SETTINGS.iter().find(|(setting, _)| *setting == name);
        match (self.found.get(name), of, &self.file) {
            (Some((value, "variable")), Some((_, of)), _) => format!("{of} {value}"),
            (Some((value, "file")), _, Some((path, server))) => {
                format!("{}: server {server}: {name} {value}", path.display())
            }
            (Some((value, _)), ..) => format!("--{name} {value}"),
            (None, ..) => format!("--{name}"),
        }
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
            // The query of a path may have a token.
            let value = match value.split_once('?') {
                Some((path, _)) if *name == "https-path" => &format!("{path}?(hidden)"),
                _ => value,
            };
            json.insert((*name).into(), json!({"value": value, "from": from}));
            text.push_str(&format!("{name}: {value} ({from})\n"));
        }
        if let Some(from) = self.insecure {
            json.insert("insecure".into(), json!({"value": "true", "from": from}));
            text.push_str("insecure: the server certificate is NOT verified\n");
        }
        (Value::Object(json), text)
    }

    /// One of [`SECRETS`]: its variable, else its file.
    pub fn secret(&self, name: &str) -> Result<Option<Secret<String>>, Problem> {
        let of = SECRETS.iter().find(|(secret, _)| *secret == name);
        let given = of.filter(|_| !self.target);
        match given.and_then(|(_, name)| variable(name)) {
            Some(secret) => Ok(Some(secret.into())),
            None => server::secret("--", name, |name| self.get(name).map(str::to_string)),
        }
    }

    /// The password of the user name: `KMIP_PASSWORD`, the password file, or
    /// asked on a terminal.
    pub fn password(&self, username: &str) -> Result<Option<Secret<String>>, Failure> {
        if let Some(password) = self.secret("password")? {
            return Ok(Some(password));
        }
        if std::io::stdin().is_terminal() {
            let host = self.get("host").unwrap_or_default();
            return ask(&format!("Password for {username} at {host}: ")).map(Some);
        }
        Ok(None)
    }

    /// How the items of a vendor are read and written: by the names of the one
    /// of the settings, or of the product of the profile.
    pub fn names(&self) -> Result<Naming, Failure> {
        let get = |name: &str| self.get(name).map(str::to_string);
        let mut names = Naming::default();
        names.vendor_names = true;
        names.vendors.extend(server::vendor("--", get)?);
        let profile = server::profile("--", get)?;
        let product = profile.and_then(|profile| profile.product());
        names.vendors.extend(product.map(|product| product.vendor));
        Ok(names)
    }

    /// Where "insecure" came from, if it was asked for: `flag` or `file`.
    pub fn insecure(&self) -> Option<&'static str> {
        self.insecure
    }

    /// The error of a connection, or of a listener, with the setting that is
    /// wrong as the person wrote it.
    pub fn refused(&self, error: transport::Error) -> Failure {
        match error {
            transport::Error::Setting { setting, reason } => {
                server::wrong(setting, &reason, |name| self.written(name)).into()
            }
            error => Failure::Kmip(Error::Transport(error)),
        }
    }

    /// The client of these settings, but for its user.
    fn builder(&self) -> Result<ClientBuilder, Failure> {
        let host = self.get("host").ok_or_else(|| {
            Failure::Usage(
                "no server: give --host, KMIP_HOST, or a server of the configuration file (kmipkit config check)".into(),
            )
        })?;
        if self.get("username").is_none() && self.get("password-file").is_some() {
            return Err(Failure::Usage("password-file needs username".into()));
        }
        let get = |name: &str| self.get(name).map(str::to_string);
        let secret = |name: &str| self.secret(name);
        let insecure = self.insecure.is_some();
        let written = |name: &str| self.written(name);
        let builder = server::builder(host, "--", insecure, false, written, get, secret)?;
        Ok(builder)
    }

    /// Looks at all of them, with the files of TLS and the key of the client, and
    /// does not connect.
    pub fn check(&self) -> Result<(), Failure> {
        self.builder()?;
        self.secret("password")?;
        let get = |name: &str| self.get(name).map(str::to_string);
        let secret = |name: &str| self.secret(name);
        let written = |name: &str| self.written(name);
        let tls = server::tls("--", self.insecure.is_some(), false, written, get, secret)?;
        tls.check().map_err(|error| self.refused(error))
    }

    /// Connects, through the policies of `--policy` if it is given.
    pub fn connect(&self, args: &Args) -> Result<(Client, Option<Guard>), Failure> {
        let mut builder = self.builder()?;
        if let Some(username) = self.get("username") {
            builder = builder.credential_first(Credential::UsernameAndPassword {
                username: username.to_string(),
                password: self.password(username)?,
            });
        }
        let policies = args.value("policy");
        // The commands of the policies have theirs in their operands.
        if policies.is_none()
            && args.value("policy-mode").is_some()
            && !args.command.path.starts_with("policy ")
        {
            return Err(Failure::Usage(
                "--policy-mode is for the policies of --policy".into(),
            ));
        }
        let guard = policies.map(|path| guard(args, path)).transpose()?;
        let dry = args.on("dry-run");
        if guard.is_some() || dry {
            let policies = guard.as_ref().map(Guard::hook);
            // The general door shows what it was given, whatever it asks for.
            let all = args.command.path == "send";
            builder = builder.request_hook(move |message| {
                let said = policies
                    .as_ref()
                    .map_or(Verdict::Send, |hook| hook(message));
                if dry {
                    dry_run::stop(message, said, all)
                } else {
                    said
                }
            });
        }
        if args.on("trace") {
            builder = builder.trace(|event| eprintln!("{}", plain(&event.to_string())));
        }
        let client = builder.connect().map_err(|error| match error {
            Error::Transport(error) => self.refused(error),
            error => Failure::Kmip(error),
        })?;
        Ok((client, guard))
    }
}

/// The policies of a file, or of a folder of them: enforced, or as
/// `--policy-mode` says.
pub fn guard(args: &Args, path: &str) -> Result<Guard, Failure> {
    let guard = guard_in(path, findings::mode(args)?)?;
    findings::listen(&guard);
    Ok(guard)
}

/// The same, in this mode, and it tells nothing.
pub fn guard_in(path: &str, mode: Mode) -> Result<Guard, Failure> {
    Ok(if Path::new(path).is_dir() {
        Store::builder(Source::folder(path))
            .build()
            .guard(mode)
            .map_err(|error| {
                other(
                    format!("{path}: {error}"),
                    "kmipkit policy validate says what is wrong",
                )
            })?
    } else {
        let policy = Policy::from_file(path).map_err(|error| {
            other(
                format!("{path}: {error}"),
                "kmipkit policy validate says what is wrong",
            )
        })?;
        Guard::new(policy, mode)
    })
}

/// Asks for a line on the terminal without echoing it.
fn ask(prompt: &str) -> Result<Secret<String>, Failure> {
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
    // With room, so that it does not leave copies as it grows.
    let mut line = String::with_capacity(1024);
    let read = std::io::stdin().lock().read_line(&mut line);
    let line = Secret::new(line);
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
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_may_have_several_servers_over_https() {
        let at = |path: Option<&str>| {
            let mut given = vec![("host", "KMS.example"), ("port", "443")];
            given.extend(path.map(|path| ("https-path", path)));
            Settings {
                found: given
                    .into_iter()
                    .map(|(name, value)| (name, (value.to_string(), "a test")))
                    .collect(),
                insecure: None,
                target: false,
                file: None,
            }
        };
        assert!(at(None).is_same_server(&at(Some("/kmip"))));
        assert!(at(Some("/old?token=1")).is_same_server(&at(Some("/old?token=2"))));
        assert!(!at(Some("/old")).is_same_server(&at(Some("/new"))));
    }
}

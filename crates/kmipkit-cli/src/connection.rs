//! The connection: each setting from a flag, else a variable `KMIP_...`,
//! else the server named in the configuration file, whose settings are of its
//! own host alone. A password is never a flag nor in that file.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use kmipkit::client::{ClientBuilder, Verdict};
use kmipkit::codec::Naming;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::{Client, Error, Secret, transport};
use kmipkit_agility::{Guard, Mode, Policy, PolicyError, Source, Store, TrustedKey};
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
    /// The host of that server, if it is another than the one to connect to:
    /// nothing of it is used then.
    unused: Option<String>,
    /// Which of [`ITS_OWN`] that server has.
    its_own: Vec<&'static str>,
}

fn other(message: impl Into<String>, hint: &str) -> Failure {
    Failure::Other(message.into(), Some(hint.into()))
}

/// What says who the client is to a server, its variable, and that of the secret
/// itself, if it has one.
const ITS_OWN: [(&str, &str, Option<&str>); 3] = [
    ("password-file", "KMIP_PASSWORD_FILE", Some("KMIP_PASSWORD")),
    (
        "device-password-file",
        "KMIP_DEVICE_PASSWORD_FILE",
        Some("KMIP_DEVICE_PASSWORD"),
    ),
    ("credential-file", "KMIP_CREDENTIAL_FILE", None),
];

/// What [`Client`] asks before it sends a message.
type Hook = Box<dyn Fn(&RequestMessage) -> Verdict + Send + Sync>;

/// What several say of a message, each of what the one before filled in.
fn all_say(hooks: &[Hook], message: &RequestMessage) -> Verdict {
    let mut said = Verdict::Send;
    for hook in hooks {
        let of = match &said {
            Verdict::Fill(filled) => filled,
            _ => message,
        };
        match hook(of) {
            Verdict::Send => {}
            refused @ Verdict::Refuse(_) => return refused,
            filled => said = filled,
        }
    }
    said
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
            unused: None,
            its_own: Vec::new(),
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
        let (mut file, mut unused) = (None, None);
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
            let named = args
                .value("server")
                .map(str::to_string)
                .or_else(|| variable("KMIP_SERVER"));
            let is_named = named.is_some();
            if let Some(server) = named.or(default) {
                file_settings = servers.remove(&server).ok_or_else(|| {
                    let names: Vec<&String> = servers.keys().collect();
                    other(
                        format!("{}: no server {server}", path.display()),
                        &format!("its servers: {names:?}"),
                    )
                })?;
                if let Some((own, given)) = other_host(args, &file_settings) {
                    if is_named {
                        return Err(Failure::Usage(format!(
                            "{}: server {server} is {own}, and --host or KMIP_HOST says {given}: give one of the two",
                            path.display()
                        )));
                    }
                    file_settings.clear();
                    unused = Some(own);
                }
                file = Some((path, server));
            }
        } else if args.value("server").is_some() {
            return Err(Failure::Usage(
                "--server names a server of a configuration file, and there is none (--config)"
                    .into(),
            ));
        }
        if let Some(why) = server::gone_variable() {
            return Err(Failure::Usage(why));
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
            unused,
            its_own: (ITS_OWN.iter().map(|(name, ..)| *name))
                .filter(|name| file_settings.contains_key(*name))
                .collect(),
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
            let unused = self.unused.as_ref();
            let unused = unused.map(|own| format!(", not used: it is {own}"));
            text.push_str(&format!(
                "configuration: {} (server {server}{})\n",
                path.display(),
                unused.unwrap_or_default()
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
    /// asked on a terminal that can hide it.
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

    /// Refuses the password or the credential of a variable for a server that
    /// `--server` names and that has its own: whose it is, nobody knows, and it
    /// would be sent.
    pub fn one_password(&self, args: &Args) -> Result<(), Failure> {
        let named = args.value("server").filter(|_| !self.target);
        let Some(server) = named else { return Ok(()) };
        for (name, file, secret) in ITS_OWN {
            if !self.its_own.contains(&name) {
                continue;
            }
            // The secret goes before any file, and an option before a variable.
            let of_a_file = matches!(self.found.get(name), Some((_, "variable")));
            let secret = secret.filter(|of| variable(of).is_some());
            if let Some(of) = secret.or(of_a_file.then_some(file)) {
                return Err(Failure::Usage(format!(
                    "server {server} has its {name}, and {of} is set: unset it, or name the server with KMIP_SERVER to send it"
                )));
            }
        }
        Ok(())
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
    fn builder(&self, args: &Args) -> Result<ClientBuilder, Failure> {
        let host = self.get("host").ok_or_else(|| {
            Failure::Usage(
                "no server: give --host, KMIP_HOST, or a server of the configuration file (kmipkit config check)".into(),
            )
        })?;
        self.one_password(args)?;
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
    pub fn check(&self, args: &Args) -> Result<(), Failure> {
        self.builder(args)?;
        self.secret("password")?;
        let get = |name: &str| self.get(name).map(str::to_string);
        let secret = |name: &str| self.secret(name);
        let written = |name: &str| self.written(name);
        let tls = server::tls("--", self.insecure.is_some(), false, written, get, secret)?;
        tls.check().map_err(|error| self.refused(error))
    }

    /// Connects, through the policies of `--policy` if it is given, and through
    /// those of the operand PATH of a command of the policies: these are then the
    /// ones it gives.
    pub fn connect(&self, args: &Args) -> Result<(Client, Option<Guard>), Failure> {
        let mut builder = self.builder(args)?;
        if let Some(username) = self.get("username") {
            builder = builder.credential_first(Credential::UsernameAndPassword {
                username: username.to_string(),
                password: self.password(username)?,
            });
        }
        let policies = args.value("policy");
        // It would do nothing, and nobody would know.
        if policies.is_none()
            && args.value("trusted").is_some()
            && !args.command.path.starts_with("policy ")
        {
            return Err(Failure::Usage("--trusted needs --policy".into()));
        }
        // The commands of the policies have theirs in their operands.
        if policies.is_none()
            && args.value("policy-mode").is_some()
            && !args.command.path.starts_with("policy ")
        {
            return Err(Failure::Usage(
                "--policy-mode is for the policies of --policy".into(),
            ));
        }
        let guarded = |path: Option<&str>| path.map(|path| guard(args, path)).transpose();
        let global = guarded(policies)?;
        let its_own =
            args.command.path.starts_with("policy ") && args.command.operands.starts_with("PATH");
        let own = guarded(
            args.operands
                .first()
                .map(String::as_str)
                .filter(|_| its_own),
        )?;
        let dry = args.on("dry-run");
        if global.is_some() || own.is_some() || dry {
            let hooks: Vec<Hook> = (global.iter().chain(&own))
                .map(|guard| Box::new(guard.hook()) as Hook)
                .collect();
            // The general door shows what it was given, whatever it asks for.
            let all = args.command.path == "send";
            builder = builder.request_hook(move |message| {
                let said = all_say(&hooks, message);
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
        dry_run::connected();
        Ok((client, if its_own { own } else { global }))
    }
}

/// The host of a server of the file and the one that `--host` or `KMIP_HOST`
/// says, if it is another. A server without a host is of whichever is said.
fn other_host(args: &Args, server: &BTreeMap<String, String>) -> Option<(String, String)> {
    let own = server.get("host")?;
    let given = args.value("host").map(str::to_string);
    let given = given.or_else(|| variable("KMIP_HOST"))?;
    (!given.eq_ignore_ascii_case(own)).then(|| (own.clone(), given))
}

/// The keys of `--trusted`.
pub fn trusted(args: &Args) -> Result<Vec<TrustedKey>, Failure> {
    let key = |path: &str| {
        let wrong = |error: String| {
            other(
                format!("{path}: {error}"),
                "--trusted names the public key of who signs the policies, in PEM",
            )
        };
        let pem = std::fs::read(path).map_err(|error| wrong(error.to_string()))?;
        TrustedKey::from_pem(&pem).map_err(|error| wrong(error.to_string()))
    };
    args.every("trusted").map(key).collect()
}

/// The policy of a file, signed by one of `trusted` if there are any.
pub fn policy(path: &str, trusted: &[TrustedKey]) -> Result<Policy, PolicyError> {
    use std::io::Read;
    if trusted.is_empty() {
        return Policy::from_file(path);
    }
    let mut text = String::new();
    // More than a policy may have, so that a longer one is said to be so.
    std::fs::File::open(path)
        .and_then(|file| file.take(1 << 20).read_to_string(&mut text))
        .map_err(PolicyError::Io)?;
    Policy::from_signed_yaml(&text, trusted)
}

/// The policies of a file, or of a folder of them: enforced, or as
/// `--policy-mode` says; only those of a key of `--trusted`, if it is given.
pub fn guard(args: &Args, path: &str) -> Result<Guard, Failure> {
    let guard = guard_in(args, path, findings::mode(args)?)?;
    findings::listen(&guard);
    Ok(guard)
}

/// The same, in this mode, and it tells nothing.
pub fn guard_in(args: &Args, path: &str, mode: Mode) -> Result<Guard, Failure> {
    let trusted = trusted(args)?;
    Ok(if Path::new(path).is_dir() {
        let mut store = Store::builder(Source::folder(path));
        for key in trusted {
            store = store.signed_by(key);
        }
        store.build().guard(mode).map_err(|error| {
            other(
                format!("{path}: {error}"),
                "kmipkit policy validate says what is wrong",
            )
        })?
    } else {
        let policy = policy(path, &trusted).map_err(|error| {
            other(
                format!("{path}: {error}"),
                "kmipkit policy validate says what is wrong",
            )
        })?;
        Guard::new(policy, mode)
    })
}

/// Why the password is not asked for: it would be seen.
fn seen(why: &str) -> Failure {
    other(
        format!("the password is not asked for: {why}"),
        "KMIP_PASSWORD, or --password-file, gives the password",
    )
}

/// shortcut: no console of Windows is told to hide what is typed, which takes
/// unsafe code or one more crate; when somebody needs to be asked there.
#[cfg(not(unix))]
fn ask(_prompt: &str) -> Result<Secret<String>, Failure> {
    Err(seen("this terminal would show what is typed"))
}

/// Asks for a line on the terminal without echoing it.
#[cfg(unix)]
fn ask(prompt: &str) -> Result<Secret<String>, Failure> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    use std::io::{BufRead, Write};
    let shows = |error| {
        seen(&format!(
            "the terminal does not stop showing what is typed: {error}"
        ))
    };
    let stdin = std::io::stdin();
    let saved = tcgetattr(&stdin).map_err(shows)?;
    let mut quiet = saved.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(&stdin, SetArg::TCSANOW, &quiet).map_err(shows)?;
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    // With room, so that it does not leave copies as it grows.
    let mut line = String::with_capacity(1024);
    let read = std::io::stdin().lock().read_line(&mut line);
    let line = Secret::new(line);
    let _ = tcsetattr(&stdin, SetArg::TCSANOW, &saved);
    eprintln!();
    read.map_err(|error| Failure::Other(error.to_string(), None))?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a terminal, or on Windows with one too.
    #[test]
    fn a_password_that_would_be_seen_is_not_asked_for() {
        // Whoever runs the tests from a terminal is not asked.
        if cfg!(unix) && std::io::stdin().is_terminal() {
            return;
        }
        let Err(Failure::Other(why, hint)) = ask("Password: ") else {
            panic!("it was asked for");
        };
        assert!(why.contains("not asked for"), "{why}");
        assert!(hint.unwrap().contains("KMIP_PASSWORD, or --password-file"));
    }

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
                unused: None,
                its_own: Vec::new(),
            }
        };
        assert!(at(None).is_same_server(&at(Some("/kmip"))));
        assert!(at(Some("/old?token=1")).is_same_server(&at(Some("/old?token=2"))));
        assert!(!at(Some("/old")).is_same_server(&at(Some("/new"))));
    }
}

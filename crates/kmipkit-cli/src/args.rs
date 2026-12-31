//! The command line: what a command and an option are, how they are read, and
//! the help. The commands are in the files of `commands/`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, IsTerminal, Write};

use kmipkit::Client;
use kmipkit_agility::Guard;

use crate::connection::Settings;
use crate::{Done, Failure, commands, plain, say};

/// One command: its words, its operands, its own options, what it does and an
/// example.
pub struct Command {
    /// `key create`.
    pub path: &'static str,
    /// Its operands, as `--help` shows them. That of a command that also takes
    /// identifiers from the standard input begins with [`IDS`].
    pub operands: &'static str,
    /// Its own options, besides those of [`GLOBAL`].
    pub flags: &'static [Flag],
    /// What it does.
    pub help: &'static str,
    /// One example.
    pub example: &'static str,
    /// The function that does it.
    pub run: Run,
}

/// What the operands of a command begin with if it is done for each identifier
/// of the standard input, a line for each, when it is given `-`.
pub const IDS: &str = "ID|-";

/// The function of a command, by what it needs.
pub enum Run {
    /// No server.
    Offline(fn(&Args) -> Result<Done, Failure>),
    /// The settings of the connection: it opens it itself, or two, or none.
    Settings(fn(&Args, &Settings) -> Result<Done, Failure>),
    /// The connection open, with the policies of `--policy`, if it is given.
    Client(fn(&Args, &mut Client, Option<&Guard>) -> Result<Done, Failure>),
}

/// One command, in the table of its group.
pub const fn command(
    path: &'static str,
    operands: &'static str,
    flags: &'static [Flag],
    help: &'static str,
    example: &'static str,
    run: Run,
) -> Command {
    Command {
        path,
        operands,
        flags,
        help,
        example,
        run,
    }
}

/// An option. The same name takes a value in every command that has it, or in
/// none: it may be written before the command.
#[derive(Clone, Copy)]
pub struct Flag {
    /// `name`, without the hyphens.
    pub name: &'static str,
    /// The placeholder of its value; empty for a switch.
    pub value: &'static str,
    /// What it is for.
    pub help: &'static str,
    /// Whether it may be given several times ([`Args::every`]).
    pub many: bool,
    /// Whether its value, `true` or `false`, may be left out: then it is true.
    pub optional: bool,
}

/// An option of a command, in the file of its group.
pub const fn flag(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value,
        help,
        many: false,
        optional: false,
    }
}

/// An option that may be given several times.
pub const fn many(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value,
        help,
        many: true,
        optional: false,
    }
}

/// A switch that takes `true` or `false` too.
const fn optional(name: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value: "true|false",
        help,
        many: false,
        optional: true,
    }
}

/// The options every command takes.
pub const GLOBAL: &[Flag] = &[
    flag(
        "config",
        "FILE",
        "The configuration file. Default: ~/.config/kmipkit/config.yaml (%APPDATA%\\kmipkit\\config.yaml on Windows). Variable KMIP_CONFIG.",
    ),
    flag(
        "server",
        "NAME",
        "A server of the configuration file. Default: its `default:`. Variable KMIP_SERVER.",
    ),
    flag("host", "HOST", "The server's host. Variable KMIP_HOST."),
    flag(
        "port",
        "PORT",
        "Its port. Default: 5696, also over HTTPS. Variable KMIP_PORT.",
    ),
    flag(
        "ca",
        "FILE",
        "The CA certificates the server is verified with (PEM). Variable KMIP_CA.",
    ),
    flag(
        "cert",
        "FILE",
        "The client certificate (PEM), with --key. Variable KMIP_CERT.",
    ),
    flag(
        "key",
        "FILE",
        "The client private key (PEM), with --cert. Variable KMIP_KEY.",
    ),
    flag(
        "key-passphrase-file",
        "FILE",
        "The file of the passphrase of --key, readable by its owner only. Variables KMIP_KEY_PASSPHRASE (the passphrase itself), KMIP_KEY_PASSPHRASE_FILE.",
    ),
    flag(
        "pkcs12",
        "FILE",
        "The client certificate and its key in one PKCS#12 archive, instead of --cert and --key. Variable KMIP_PKCS12.",
    ),
    flag(
        "pkcs12-password-file",
        "FILE",
        "The file of its password, readable by its owner only. Variables KMIP_PKCS12_PASSWORD (the password itself), KMIP_PKCS12_PASSWORD_FILE.",
    ),
    flag(
        "server-name",
        "NAME",
        "The name the server certificate is checked against. Variable KMIP_SERVER_NAME.",
    ),
    flag(
        "minimum-tls-version",
        "1.2|1.3",
        "The oldest TLS accepted. Default: 1.2. Variable KMIP_MINIMUM_TLS_VERSION.",
    ),
    flag(
        "maximum-tls-version",
        "1.2|1.3",
        "The newest TLS offered. Default: the newest of OpenSSL. Variable KMIP_MAXIMUM_TLS_VERSION.",
    ),
    flag(
        "cipher-list",
        "LIST",
        "The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. Variable KMIP_CIPHER_LIST.",
    ),
    flag(
        "cipher-suites",
        "LIST",
        "Those of TLS 1.3. Variable KMIP_CIPHER_SUITES.",
    ),
    flag(
        "groups",
        "LIST",
        "The key exchange groups of TLS, the first preferred. Variable KMIP_GROUPS.",
    ),
    flag(
        "signature-algorithms",
        "LIST",
        "The signature algorithms of the TLS handshake. Variable KMIP_SIGNATURE_ALGORITHMS.",
    ),
    flag(
        "crl-file",
        "FILE",
        "The revocation lists (PEM) the server's certificate and its chain are looked for in. Variable KMIP_CRL_FILE.",
    ),
    optional(
        "allow-common-name",
        "Take the certificate of the server by its Common Name, if it has no host name in its Subject Alternative Name. Default: false, the name is looked for only there. Variable KMIP_ALLOW_COMMON_NAME.",
    ),
    optional(
        "disable-tls-session-reuse",
        "Make a whole TLS handshake for every connection. Default: false, a later connection offers the session of an earlier one. Variable KMIP_DISABLE_TLS_SESSION_REUSE.",
    ),
    flag(
        "kmip-version",
        "X.Y",
        "The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated. Variable KMIP_VERSION.",
    ),
    flag(
        "profile",
        "NAME",
        "The server's profile, product and version: \"Cosmian KMS 5.30.0\". Variable KMIP_PROFILE.",
    ),
    flag(
        "profile-file",
        "FILE",
        "A profile file to load first, which --profile then names. Variable KMIP_PROFILE_FILE.",
    ),
    flag(
        "vendor",
        "NAME",
        "The vendor whose tags, values and operations are known by their names, when the profile does not say it: cosmian, or that of --vendor-file. Variable KMIP_VENDOR.",
    ),
    flag(
        "vendor-file",
        "FILE",
        "The file of a vendor the library does not know (docs/vendors.md). Variable KMIP_VENDOR_FILE.",
    ),
    flag(
        "transport",
        "NAME",
        "ttlv-tls (default), ttlv-https, json-https or xml-https. Variable KMIP_TRANSPORT.",
    ),
    flag(
        "https-path",
        "PATH",
        "The path of the requests over HTTPS. Default: /kmip. Variable KMIP_HTTPS_PATH.",
    ),
    flag(
        "timeout",
        "SECONDS",
        "The longest that connecting, a read or a write may take. Default: 30. Variable KMIP_TIMEOUT.",
    ),
    flag(
        "connect-timeout",
        "SECONDS",
        "The longest that connecting may take, when it is not --timeout. Variable KMIP_CONNECT_TIMEOUT.",
    ),
    flag(
        "exchange-timeout",
        "SECONDS",
        "The longest that a request and its whole answer may take. Default: 120. Variable KMIP_EXCHANGE_TIMEOUT.",
    ),
    flag(
        "connection",
        "persistent|per-request",
        "per-request closes the connection after each answer, for a server that does. Default: persistent. Variable KMIP_CONNECTION.",
    ),
    flag(
        "username",
        "NAME",
        "A user name for every request. Its password: KMIP_PASSWORD, --password-file, or asked on a terminal. Variable KMIP_USERNAME.",
    ),
    flag(
        "password-file",
        "FILE",
        "A file with the password, that only its owner can read. Variable KMIP_PASSWORD_FILE.",
    ),
    flag(
        "device-serial-number",
        "TEXT",
        "The serial number of the Device credential, sent with every request. Variable KMIP_DEVICE_SERIAL_NUMBER.",
    ),
    flag(
        "device-password-file",
        "FILE",
        "The file of its password, readable by its owner only. Variables KMIP_DEVICE_PASSWORD (the password itself), KMIP_DEVICE_PASSWORD_FILE.",
    ),
    flag(
        "device-identifier",
        "TEXT",
        "Its device identifier. Variable KMIP_DEVICE_IDENTIFIER.",
    ),
    flag(
        "network-identifier",
        "TEXT",
        "Its network identifier. Variable KMIP_NETWORK_IDENTIFIER.",
    ),
    flag(
        "machine-identifier",
        "TEXT",
        "Its machine identifier. Variable KMIP_MACHINE_IDENTIFIER.",
    ),
    flag(
        "media-identifier",
        "TEXT",
        "Its media identifier. Variable KMIP_MEDIA_IDENTIFIER.",
    ),
    flag(
        "credential-file",
        "FILE",
        "A Credential of KMIP of any type, or several (Authentication), in JSON, XML or TTLV, sent with every request: the ticket of kmipkit session login. Readable by its owner only. Variable KMIP_CREDENTIAL_FILE.",
    ),
    many(
        "setting",
        "NAME=VALUE",
        "What the server needs that KMIP does not say, one by one (docs/profiles.md): mask_names=number. Before what the profile says. Variable KMIP_SETTING, separated by commas.",
    ),
    flag(
        "retry",
        "TIMES[,SECONDS]",
        "How many more times it is tried when the connection cannot be opened or is lost, after 1 second, 2, 4..., or beginning with SECONDS. What changes something is not sent twice. Default: once, of a lost one. Variable KMIP_RETRY.",
    ),
    flag(
        "insecure",
        "",
        "Do not verify the server certificate. For tests only.",
    ),
    flag(
        "policy",
        "FILE|DIR",
        "Crypto-agility policies every request follows (enforced): what the tool makes is what they allow.",
    ),
    flag(
        "policy-mode",
        "enforce|warn",
        "enforce (default) refuses what the policies do not allow. warn SENDS it: it only says so on standard error, and the exit status is 3.",
    ),
    flag(
        "trace",
        "",
        "Write each message sent and received on standard error, as text without its secrets.",
    ),
    many(
        "trusted",
        "FILE",
        "A public key (PEM) that may have signed the policies of --policy, or those of a policy command: one that none of the keys given signed is refused. Without it no signature is looked at.",
    ),
    flag(
        "json",
        "",
        "Output as JSON, one document (docs/cli.md says each shape).",
    ),
    flag(
        "version",
        "",
        "The version of this program, and nothing else. Also -V.",
    ),
    flag("help", "", "This help."),
];

/// Every option there is, those of [`GLOBAL`] first. One of several commands is
/// there once for each.
pub fn flags() -> impl Iterator<Item = &'static Flag> {
    let own = commands::all().flat_map(|command| command.flags);
    GLOBAL.iter().chain(own)
}

/// A command line, read.
#[derive(Clone)]
pub struct Args {
    /// The command.
    pub command: &'static Command,
    /// Its operands.
    pub operands: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
    switches: BTreeSet<String>,
}

impl Args {
    /// The value of an option.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.every(name).next()
    }

    /// The values of an option that may be given several times, in order.
    pub fn every(&self, name: &str) -> impl Iterator<Item = &str> {
        let all = self.values.get(name).into_iter().flatten();
        all.map(String::as_str)
    }

    /// The value of an option the command cannot do without.
    pub fn needed(&self, name: &str) -> Result<&str, Failure> {
        let path = self.command.path;
        self.value(name)
            .ok_or_else(|| Failure::Usage(format!("{path} needs --{name} (kmipkit {path} --help)")))
    }

    /// Whether a switch is on.
    pub fn on(&self, name: &str) -> bool {
        self.switches.contains(name)
    }

    /// Whether the identifiers come from the standard input.
    pub fn reads_ids(&self) -> bool {
        self.command.operands.starts_with(IDS) && self.operands.first().is_some_and(|id| id == "-")
    }

    /// The same command for this identifier.
    pub fn with_id(&self, id: &str) -> Args {
        let mut one = self.clone();
        one.operands[0] = id.into();
        one
    }

    /// Its one operand.
    pub fn operand(&self) -> Result<&str, Failure> {
        match self.operands.as_slice() {
            [one] => Ok(one),
            _ => Err(self.wrong_operands()),
        }
    }

    /// Its two operands.
    pub fn two(&self) -> Result<(&str, &str), Failure> {
        match self.operands.as_slice() {
            [one, other] => Ok((one, other)),
            _ => Err(self.wrong_operands()),
        }
    }

    /// The operands are not those that the command takes.
    pub fn wrong_operands(&self) -> Failure {
        Failure::Usage(format!(
            "{} takes {}: {}",
            self.command.path,
            self.command.operands,
            usage(self.command)
        ))
    }
}

/// How one command is written.
fn usage(command: &Command) -> String {
    let mut line = format!("kmipkit {}", command.path);
    if !command.operands.is_empty() {
        line.push(' ');
        line.push_str(command.operands);
    }
    for flag in command.flags {
        line.push_str(&match flag {
            Flag {
                name, value: "", ..
            } => format!(" [--{name}]"),
            Flag {
                name, value, many, ..
            } => {
                format!(" [--{name} {value}]{}", if *many { "..." } else { "" })
            }
        });
    }
    line
}

fn flag_lines(flags: &[Flag]) -> String {
    let mut text = String::new();
    for flag in flags {
        let Flag {
            name, value, help, ..
        } = flag;
        let left = match (value.is_empty(), flag.optional) {
            (true, _) => format!("--{name}"),
            (_, true) => format!("--{name} [{value}]"),
            _ => format!("--{name} {value}"),
        };
        text.push_str(&format!("  {left:<24} {help}\n"));
    }
    text
}

/// `kmipkit --help`: of one command, of those that begin with a word, or of
/// all.
fn help(command: Option<&Command>, group: Option<&str>) -> String {
    match command {
        Some(command) => format!(
            "{}\n\nusage: {}\n\n{}example:\n  {}\n\nGlobal options:\n{}",
            command.help,
            usage(command),
            if command.flags.is_empty() {
                String::new()
            } else {
                format!("Options:\n{}\n", flag_lines(command.flags))
            },
            command.example,
            flag_lines(GLOBAL)
        ),
        None => {
            let mut text = String::from(
                "kmipkit: the command line of KMIPKit, against any KMIP server.\n\n\
                 usage: kmipkit COMMAND [OPTIONS]   (kmipkit COMMAND --help for one)\n\nCommands:\n",
            );
            for command in commands::all().filter(|command| of_group(command, group)) {
                text.push_str(&format!("  {:<20} {}\n", command.path, command.help));
            }
            text.push_str(&format!(
                "\nGlobal options:\n{}\nExit status: 0 ok, 1 failed, 2 usage, 3 findings. \
                 Guide: docs/cli.md\n",
                flag_lines(GLOBAL)
            ));
            text
        }
    }
}

/// Whether the first word of a command is `group`, if one is said.
fn of_group(command: &Command, group: Option<&str>) -> bool {
    group.is_none_or(|group| command.path.split(' ').next() == Some(group))
}

/// Reads the command line. `Ok(None)` is a request for help or for the
/// version, already answered.
pub fn parse(arguments: Vec<String>) -> Result<Option<Args>, Failure> {
    let mut words = Vec::new();
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut switches = BTreeSet::new();
    let mut arguments = arguments.into_iter().peekable();
    let mut only_operands = false;
    while let Some(argument) = arguments.next() {
        if only_operands || !argument.starts_with('-') || argument == "-" {
            words.push(argument);
            continue;
        }
        if argument == "--" {
            only_operands = true;
            continue;
        }
        let text = argument.trim_start_matches('-');
        let (name, inline) = match text.split_once('=') {
            Some((name, value)) => (name.to_string(), Some(value.to_string())),
            None => {
                let name = match text {
                    "h" => "help",
                    "V" => "version",
                    name => name,
                };
                (name.to_string(), None)
            }
        };
        let Some(flag) = flags().find(|flag| flag.name == name) else {
            // Not its value, which may be a password.
            let option = argument.split('=').next().unwrap_or_default();
            return Err(Failure::Usage(crate::server::gone(&name).unwrap_or_else(
                || format!("{option}: no such option (kmipkit --help)"),
            )));
        };
        if flag.value.is_empty() {
            if inline.is_some() {
                return Err(Failure::Usage(format!("--{name} takes no value")));
            }
            switches.insert(name);
            continue;
        }
        let value = match inline {
            Some(value) => value,
            // Another word is what comes next: a command, or its operand.
            None if flag.optional => arguments
                .next_if(|next| next == "true" || next == "false")
                .unwrap_or_else(|| "true".into()),
            None => arguments
                .next()
                .filter(|value| !value.starts_with("--"))
                .ok_or_else(|| {
                    Failure::Usage(format!(
                        "--{name} needs a value (one that begins with -- is given as --{name}=VALUE)"
                    ))
                })?,
        };
        let given = values.entry(name).or_default();
        if !given.is_empty() && !flag.many {
            return Err(Failure::Usage(format!("--{} is given twice", flag.name)));
        }
        given.push(value);
    }
    if switches.contains("version") {
        say(concat!("kmipkit ", env!("CARGO_PKG_VERSION"), "\n"))?;
        return Ok(None);
    }
    if words.first().is_some_and(|word| word == "help") {
        words.remove(0);
        switches.insert("help".into());
    }
    let found = commands::all().find(|command| {
        let path: Vec<&str> = command.path.split(' ').collect();
        words.len() >= path.len() && words[..path.len()] == path[..]
    });
    let Some(command) = found else {
        // `kmipkit key --help`: the commands that begin so.
        let group = words.first().map(String::as_str);
        let group = group.filter(|_| commands::all().any(|command| of_group(command, group)));
        if switches.contains("help") || words.is_empty() {
            say(&help(None, group))?;
            return if words.is_empty() && !switches.contains("help") {
                Err(Failure::Usage("no command".into()))
            } else {
                Ok(None)
            };
        }
        return Err(Failure::Usage(format!(
            "{}: no such command (kmipkit --help)",
            words.join(" ")
        )));
    };
    if switches.contains("help") {
        say(&help(Some(command), None))?;
        return Ok(None);
    }
    let allowed = |name: &String| {
        let mut own = GLOBAL.iter().chain(command.flags);
        own.any(|flag| flag.name == name)
    };
    if let Some(name) = values
        .keys()
        .chain(switches.iter())
        .find(|name| !allowed(name))
    {
        return Err(Failure::Usage(format!(
            "--{name} is not an option of {} (kmipkit {} --help)",
            command.path, command.path
        )));
    }
    let skip = command.path.split(' ').count();
    Ok(Some(Args {
        command,
        operands: words.split_off(skip),
        values,
        switches,
    }))
}

/// Asks before something that cannot be undone, saying what it touches. On
/// a terminal it asks; otherwise it needs `--yes`. A dry run does nothing, so
/// it does not ask.
pub fn confirm(args: &Args, what: &str) -> Result<(), Failure> {
    if args.on("yes") || args.on("dry-run") {
        return Ok(());
    }
    // Nor can it ask where the identifiers are read.
    if args.reads_ids() || !std::io::stdin().is_terminal() {
        return Err(Failure::Usage(format!(
            "{what}\nnot done: the input is not a terminal, so --yes is required"
        )));
    }
    eprint!("{}\nType yes to go on: ", plain(what));
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|error| Failure::Other(error.to_string(), None))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err(Failure::Other(
            "not confirmed: nothing was done".into(),
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switch_takes_true_or_false_and_no_other_word() {
        let name = "disable-tls-session-reuse";
        for (written, value) in [
            (&["--disable-tls-session-reuse"][..], "true"),
            (&["--disable-tls-session-reuse", "true"], "true"),
            (&["--disable-tls-session-reuse", "false"], "false"),
            (&["--disable-tls-session-reuse=true"], "true"),
            (&["--disable-tls-session-reuse=false"], "false"),
        ] {
            // Before the command, whose name is not its value, and after it.
            for words in [
                [written, &["key", "show", "an-id"]].concat(),
                [&["key", "show", "an-id"], written].concat(),
            ] {
                let words = words.iter().map(ToString::to_string).collect();
                let Ok(Some(args)) = parse(words) else {
                    panic!("{written:?} is not read");
                };
                assert_eq!(args.value(name), Some(value), "{written:?}");
                assert_eq!(args.operand().ok(), Some("an-id"), "{written:?}");
            }
        }
    }

    /// The pages of the command line name every command, in a section of its
    /// own, and every option, and no command that there is not.
    #[test]
    fn the_guide_names_every_command_and_flag() {
        let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let mut guide = std::fs::read_to_string(docs.join("cli.md")).unwrap();
        for page in std::fs::read_dir(docs.join("cli")).unwrap() {
            guide.push_str(&std::fs::read_to_string(page.unwrap().path()).unwrap());
        }
        let named: Vec<&str> = guide
            .lines()
            .filter_map(|line| line.trim_start_matches('#').strip_prefix(" `kmipkit "))
            .filter_map(|line| line.strip_suffix('`'))
            .collect();
        let is = |name: &str, command: &Command| {
            name.strip_prefix(command.path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        };
        for command in commands::all() {
            assert!(
                named.iter().any(|name| is(name, command)),
                "docs/cli/ has no section `kmipkit {}`",
                command.path
            );
        }
        for name in named {
            assert!(
                name == "--version" || commands::all().any(|command| is(name, command)),
                "docs/cli/ has a section of no command: {name}"
            );
        }
        for Flag { name, .. } in flags() {
            assert!(
                guide.contains(&format!("--{name}")),
                "docs/cli/ lacks --{name}"
            );
        }
    }

    /// What asks can be tried first.
    #[test]
    fn a_command_that_asks_has_a_dry_run() {
        for command in commands::all() {
            let has = |name: &str| command.flags.iter().any(|flag| flag.name == name);
            assert!(!has("yes") || has("dry-run"), "{}", command.path);
        }
    }

    #[test]
    fn an_option_is_not_global_and_of_a_command_and_takes_a_value_in_all_or_in_none() {
        for command in commands::all() {
            for flag in command.flags {
                assert!(
                    GLOBAL.iter().all(|global| global.name != flag.name),
                    "{}",
                    flag.name
                );
            }
        }
        for one in flags() {
            let mut same = flags().filter(|other| other.name == one.name);
            assert!(
                same.all(|other| other.value.is_empty() == one.value.is_empty()
                    && other.many == one.many),
                "{}",
                one.name
            );
        }
    }
}

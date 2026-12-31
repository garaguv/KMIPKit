//! The options of the command: flags on the command line, or the same
//! names in the environment (`--tls-port` is `KMIPKIT_PROBE_TLS_PORT`); a
//! flag wins. Those of a connection are those of `kmipkit-verify`. One
//! parser for every way the probe is started ([`parse`]): it reads and
//! checks the settings of TLS with their files, and does not connect.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use kmipkit::protocol::credential::Credential;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::{Secret, Version, transport};

use crate::ledger::{RUN_ID_RULE, is_run_id};
use crate::{Channel, Options};

/// One option: its flag, the placeholder of its value (empty for a switch)
/// and what it is for.
#[derive(Debug, Clone, Copy)]
pub struct Flag {
    /// The flag, without `--`.
    pub name: &'static str,
    /// The placeholder of its value; empty for a switch.
    pub value: &'static str,
    /// What it is for.
    pub help: &'static str,
}

const fn flag(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag { name, value, help }
}

/// Every option, in the order `--help` lists them.
pub const FLAGS: &[Flag] = &[
    flag("host", "HOST", "The server. Required."),
    flag(
        "transports",
        "LIST",
        "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. \
         Default: all four; one the server does not answer on is said in the report.",
    ),
    flag(
        "versions",
        "LIST",
        "The KMIP versions to measure, separated by commas: 2.0, 2.1, 3.0. Default: every one \
         the server answers in.",
    ),
    flag(
        "tls-port",
        "PORT",
        "The port of KMIP over TLS. Default: 5696.",
    ),
    flag(
        "https-port",
        "PORT",
        "The port of KMIP over HTTPS. Default: 5696.",
    ),
    flag(
        "https-path",
        "PATH",
        "The path of KMIP over HTTPS. Default: /kmip.",
    ),
    flag(
        "ca",
        "FILE",
        "The CA certificates the server is verified with (PEM).",
    ),
    flag("cert", "FILE", "The client certificate (PEM), with --key."),
    flag("key", "FILE", "The client private key (PEM), with --cert."),
    flag(
        "key-passphrase",
        "",
        "The passphrase of the private key, only in the environment.",
    ),
    flag(
        "pkcs12",
        "FILE",
        "The client certificate and key as a PKCS#12 archive.",
    ),
    flag(
        "pkcs12-password",
        "TEXT",
        "The password of the PKCS#12 archive. Better in the environment than as a flag.",
    ),
    flag(
        "server-name",
        "NAME",
        "The name the server certificate is checked against.",
    ),
    flag(
        "cipher-list",
        "LIST",
        "The TLS 1.2 cipher suites, as OpenSSL names them.",
    ),
    flag("cipher-suites", "LIST", "The TLS 1.3 cipher suites."),
    flag(
        "groups",
        "LIST",
        "The key exchange groups of TLS, separated by colons, the first preferred.",
    ),
    flag(
        "signature-algorithms",
        "LIST",
        "The signature algorithms of the TLS handshake, separated by colons.",
    ),
    flag(
        "minimum-tls-version",
        "1.2|1.3",
        "The oldest TLS accepted. Default: 1.2.",
    ),
    flag(
        "maximum-tls-version",
        "1.2|1.3",
        "The newest TLS offered. Default: the newest of OpenSSL.",
    ),
    flag(
        "crl-file",
        "FILE",
        "The revocation lists (PEM) the server certificate and its chain are looked for in.",
    ),
    flag(
        "allow-common-name",
        "",
        "Take the certificate of the server by its Common Name, if it has no host name in its Subject Alternative Name.",
    ),
    flag(
        "disable-tls-session-reuse",
        "",
        "Make a whole TLS handshake for every connection, and not one that takes up the session of an earlier one.",
    ),
    flag("insecure", "", "Do not verify the server certificate."),
    flag(
        "timeout",
        "SECONDS",
        "How long to wait for the server in each read and write, at least 1. Default: 30.",
    ),
    flag(
        "connect-timeout",
        "SECONDS",
        "How long to wait for the connection to open, at least 1. Default: that of --timeout.",
    ),
    flag(
        "exchange-timeout",
        "SECONDS",
        "How long a request and its whole answer may take, at least 1. Default: 120.",
    ),
    flag(
        "connection",
        "persistent|per-request",
        "per-request opens one for each request, for a server that closes it after its answer. \
         Default: persistent.",
    ),
    flag(
        "username",
        "TEXT",
        "A Username and Password credential for every request.",
    ),
    flag(
        "password",
        "TEXT",
        "Its password. Better in the environment than as a flag.",
    ),
    flag(
        "device-serial-number",
        "TEXT",
        "A Device credential for every request, with --username or without. Any of its fields sends it.",
    ),
    flag(
        "device-password",
        "TEXT",
        "Its password. Better in the environment than as a flag.",
    ),
    flag("device-identifier", "TEXT", "Its device identifier."),
    flag("network-identifier", "TEXT", "Its network identifier."),
    flag("machine-identifier", "TEXT", "Its machine identifier."),
    flag("media-identifier", "TEXT", "Its media identifier."),
    flag(
        "vendor",
        "NAME",
        "The product's vendor tables, by the name of their directory in vendors/ (cosmian): \
         its items are read by name, extension_names is measured with them (this makes a key \
         pair and certificates of the probe's own, destroyed at the end), and the profile says \
         vendor:.",
    ),
    flag(
        "product",
        "NAME",
        "The product's name in the profile. Default: the Server Name of its answer to Query, \
         or else the Product Name. Required when it says neither.",
    ),
    flag(
        "product-version",
        "X.Y.Z",
        "The product's version in the profile. Default: the Server Version of its answer to \
         Query. Required when it says none, or one that is not X.Y.Z.",
    ),
    flag(
        "product-vendor",
        "NAME",
        "Who makes the product. Default: the Vendor Identification of its answer to Query. \
         Required when it says none. It is not --vendor, which names tables of KMIPKit.",
    ),
    flag(
        "read-only",
        "",
        "Send nothing that creates or changes anything: the settings that need an object of \
         the probe's own (unreadable_attributes, extension_names) are not probed.",
    ),
    flag(
        "out",
        "DIR",
        "Where the profile, the report and the ledger are written, never over a file that is \
         there. Default: the current directory.",
    ),
    flag(
        "cleanup",
        "",
        "Do not measure: destroy the objects of earlier runs that the ledgers in --out list \
         (or of the run --run names), and nothing else. One the server does not say is the \
         run's is not touched, and is said.",
    ),
    flag(
        "run",
        "ID",
        "With --cleanup: the run whose objects to destroy, by its identifier (in the names \
         kmipkit-probe-ID-N), also without its ledger. Without --cleanup: the identifier of this run.",
    ),
    flag(
        "transcript",
        "FILE",
        "Also write every exchange to FILE, which must not be there (no credential, no key \
         material), to play the run back without the server.",
    ),
    flag(
        "replay",
        "FILE",
        "Play the transcript FILE back instead of talking to a server (with the --run and \
         --date of the run it records).",
    ),
    flag(
        "date",
        "YYYY-MM-DD",
        "The date of the notes of the profile. Default: today (UTC).",
    ),
    flag("help", "", "Print this."),
];

/// What the command is asked to do.
#[derive(Debug)]
#[non_exhaustive]
pub enum Command {
    /// Print this text and stop.
    Help(String),
    /// Measure the server.
    Probe(Cli),
    /// Destroy what earlier runs left (`--cleanup`).
    Cleanup(Cli),
}

/// The command line, read.
#[derive(Debug)]
#[non_exhaustive]
pub struct Cli {
    /// What the run is told.
    pub options: Options,
    /// Where its files go (`--out`).
    pub out: PathBuf,
    /// Where the transcript goes (`--transcript`), if anywhere.
    pub transcript: Option<PathBuf>,
    /// The transcript to play back (`--replay`), if any.
    pub replay: Option<PathBuf>,
    /// `--run`.
    pub run: Option<String>,
}

/// What the names of the variables of the command begin with.
const VARIABLES: &str = "KMIPKIT_PROBE_";

/// The one that is only a variable.
const PASSPHRASE: &str = "key-passphrase";

/// The variable of the option `name`.
fn variable(name: &str) -> String {
    format!("{VARIABLES}{}", name.replace('-', "_").to_uppercase())
}

/// Refuses a variable of the command that is of no option, or whose value is
/// not a text: what it was to say (that nothing may be changed, perhaps)
/// would be lost. Its value is not shown: it may be a password.
pub(crate) fn check_variables(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<(), String> {
    for (name, value) in variables {
        let name = name.to_string_lossy();
        if !name.starts_with(VARIABLES) {
            continue;
        }
        if variable(GONE) == name {
            return Err(format!("{name} {GONE_NOW}"));
        }
        if !FLAGS.iter().any(|flag| variable(flag.name) == name) {
            return Err(format!(
                "{name}: no option has that variable (--help lists them)"
            ));
        }
        if value.to_str().is_none() {
            return Err(format!("{name}: its value is not a text in UTF-8"));
        }
    }
    Ok(())
}

/// An option that 2.0.0 took away, and what to write now.
const GONE: &str = "require-subject-alt-name";
const GONE_NOW: &str = "is what is always done from 2.0.0 on: take it out; for a certificate \
     with only a Common Name, --allow-common-name";

/// Reads the command line `arguments`, and the environment through
/// `environment` (given the name of a variable, its value).
pub fn parse(
    arguments: impl IntoIterator<Item = String>,
    environment: impl Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    // Erased when dropped, as the arguments are: one may be a password.
    let mut given: Vec<(&'static str, Secret<String>)> = Vec::new();
    let mut arguments = arguments.into_iter().map(Secret::new);
    while let Some(argument) = arguments.next() {
        let Some(body) = argument.strip_prefix("--") else {
            return Err(format!("{}: options start with --", *argument));
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(Secret::from(value))),
            None => (body, None),
        };
        let Some(flag) = FLAGS.iter().find(|flag| flag.name == name) else {
            return Err(match name {
                GONE => format!("--{name} {GONE_NOW}"),
                _ => format!("--{name}: no such option (--help lists them)"),
            });
        };
        if name == PASSPHRASE {
            return Err(format!(
                "--{name}: only in the environment, {}: the command line is seen by every user of the machine",
                variable(name)
            ));
        }
        let value = if flag.value.is_empty() {
            if inline.is_some() {
                return Err(format!("--{name} takes no value"));
            }
            Secret::from("yes")
        } else {
            // The next option is not the value of this one: taking it would
            // lose it, and one of them keeps the run from changing anything.
            inline
                .or_else(|| arguments.next().filter(|next| !next.starts_with("--")))
                .ok_or_else(|| {
                    format!("--{name} needs a value (--{name}=VALUE, if it begins with --)")
                })?
        };
        given.retain(|(known, _)| *known != flag.name);
        given.push((flag.name, value));
    }
    let secret = |name: &str| -> Option<Secret<String>> {
        given
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.clone())
            .or_else(|| environment(&variable(name)).map(Secret::new))
            .filter(|value| !value.is_empty())
    };
    let option = |name: &str| secret(name).map(|value| value.to_string());
    // A flag says yes; a variable says which, also an empty one: nobody sets
    // KMIPKIT_PROBE_READ_ONLY to have it ignored.
    let switch = |name: &str| -> Result<bool, String> {
        if given.iter().any(|(known, _)| *known == name) {
            return Ok(true);
        }
        let Some(value) = environment(&variable(name)) else {
            return Ok(false);
        };
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!(
                "{} is {value:?}: a switch is 1, true, yes or on, or 0, false, no or off",
                variable(name)
            )),
        }
    };
    if switch("help")? {
        return Ok(Command::Help(usage()));
    }
    let host = option("host").ok_or("--host is required (--help lists the options)")?;
    let mut options = Options::new(host);
    if let Some(keys) = option("transports") {
        let mut channels = Vec::new();
        for key in keys.split(',').map(str::trim).filter(|key| !key.is_empty()) {
            let channel = Channel::from_key(key).ok_or_else(|| {
                let known: Vec<_> = Channel::ALL.iter().map(|c| c.key()).collect();
                format!("--transports {key}: it is one of {}", known.join(", "))
            })?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        if channels.is_empty() {
            return Err("--transports names no transport".into());
        }
        options.channels = channels;
    }
    if let Some(names) = option("versions") {
        for name in names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            let version = Version::ALL
                .iter()
                .copied()
                .find(|version| version.to_string() == name)
                .ok_or_else(|| format!("--versions {name}: KMIPKit speaks 2.0, 2.1 and 3.0"))?;
            if !options.versions.contains(&version) {
                options.versions.push(version);
            }
        }
        if options.versions.is_empty() {
            return Err("--versions names no version".into());
        }
    }
    let port = |name: &str, default: u16| -> Result<u16, String> {
        option(name).map_or(Ok(default), |port| {
            port.parse()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| format!("--{name} {port}: a port is a number from 1 to 65535"))
        })
    };
    options.tls_port = port("tls-port", 5696)?;
    options.https_port = port("https-port", 5696)?;
    if let Some(path) = option("https-path") {
        options.https_path = path;
    }
    let seconds = |name: &str| match option(name) {
        Some(text) => (text.parse::<u64>().ok())
            .filter(|seconds| *seconds != 0)
            .map(|seconds| Some(Duration::from_secs(seconds)))
            .ok_or_else(|| format!("--{name} {text}: a number of seconds, at least 1")),
        None => Ok(None),
    };
    let mut tls = TlsConfig::new();
    if let Some(limit) = seconds("timeout")? {
        tls = tls.timeout(Some(limit));
    }
    if let Some(limit) = seconds("connect-timeout")? {
        tls = tls.connect_timeout(Some(limit));
    }
    if let Some(limit) = seconds("exchange-timeout")? {
        tls = tls.exchange_timeout(Some(limit));
    }
    if let Some(ca) = option("ca") {
        tls = tls.ca_file(ca);
    }
    match (option("cert"), option("key")) {
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        (None, None) => {}
        _ => return Err("--cert and --key go together".into()),
    }
    if let Some(passphrase) = secret(PASSPHRASE) {
        tls = tls.key_passphrase(passphrase.as_str());
    }
    if let Some(archive) = option("pkcs12") {
        if option("cert").is_some() {
            return Err(
                "--pkcs12 has the certificate and the key: it goes without --cert and --key".into(),
            );
        }
        let bytes =
            std::fs::read(&archive).map_err(|error| format!("--pkcs12 {archive}: {error}"))?;
        tls = tls.identity_pkcs12(
            bytes,
            secret("pkcs12-password").unwrap_or_default().as_str(),
        );
    }
    if let Some(name) = option("server-name") {
        tls = tls.server_name(name);
    }
    // As it was written, with its value unless it is a secret.
    let written = |name: &str| {
        let by_flag = given.iter().any(|(known, _)| *known == name);
        let name_of = match by_flag || (option(name).is_none() && name != PASSPHRASE) {
            true => format!("--{name}"),
            false => variable(name),
        };
        match option(name).filter(|_| ![PASSPHRASE, "pkcs12-password"].contains(&name)) {
            Some(value) => format!("{name_of} {value}"),
            None => name_of,
        }
    };
    tls = algorithms(tls, option, written)?;
    if switch("allow-common-name")? {
        tls = tls.allow_common_name();
    }
    if switch("disable-tls-session-reuse")? {
        tls = tls.disable_session_reuse();
    }
    if switch("insecure")? {
        tls = tls.insecure_skip_verification();
    }
    // A run played back connects to nothing.
    if option("replay").is_none() {
        check_tls(&tls, written)?;
    }
    options.tls = tls;
    options.per_request = match option("connection").as_deref() {
        None | Some("persistent") => false,
        Some("per-request") => true,
        Some(other) => {
            return Err(format!("--connection {other}: persistent or per-request"));
        }
    };
    if let Some(username) = option("username") {
        options.credentials.push(Credential::UsernameAndPassword {
            username,
            password: secret("password"),
        });
    }
    let fields = [
        "device-serial-number",
        "device-identifier",
        "network-identifier",
        "machine-identifier",
        "media-identifier",
    ];
    let [serial, device, network, machine, media] = fields.map(option);
    let device = Credential::Device {
        device_serial_number: serial,
        password: secret("device-password"),
        device_identifier: device,
        network_identifier: network,
        machine_identifier: machine,
        media_identifier: media,
    };
    if fields.iter().any(|name| option(name).is_some()) {
        options.credentials.push(device);
    } else if option("device-password").is_some() {
        return Err(
            "--device-password needs --device-serial-number or another option of the device".into(),
        );
    }
    if let Some(vendor) = option("vendor") {
        crate::vendor_table(&vendor).map_err(|error| format!("--{error}"))?;
        options.vendor = Some(vendor.to_lowercase());
    }
    options.product = option("product");
    options.product_version = option("product-version");
    options.product_vendor = option("product-vendor");
    options.read_only = switch("read-only")?;
    if let Some(date) = option("date") {
        if !crate::is_date(&date) {
            return Err(format!("--date {date}: YYYY-MM-DD"));
        }
        options.date = Some(date);
    }
    let run = option("run");
    if let Some(run) = &run
        && !is_run_id(run)
    {
        return Err(format!("--run {run}: {RUN_ID_RULE}"));
    }
    options.run_id = run.clone();
    options.command = command(&option, options.read_only);
    let cli = Cli {
        out: PathBuf::from(option("out").unwrap_or_else(|| ".".into())),
        transcript: option("transcript").map(PathBuf::from),
        replay: option("replay").map(PathBuf::from),
        run,
        options,
    };
    if switch("cleanup")? {
        if cli.options.read_only {
            return Err("--cleanup destroys objects: it cannot be --read-only".into());
        }
        // It would otherwise act on the server of --host, which somebody who
        // asks for a transcript to be played back does not expect.
        if cli.replay.is_some() || cli.transcript.is_some() {
            return Err(
                "--cleanup talks to the server, and writes a report: it cannot be with \
                        --replay or --transcript"
                    .into(),
            );
        }
        return Ok(Command::Cleanup(cli));
    }
    if cli.replay.is_some() && cli.transcript.is_some() {
        return Err(
            "--replay plays a transcript back and records none: it cannot be with --transcript"
                .into(),
        );
    }
    Ok(Command::Probe(cli))
}

/// The TLS versions, algorithms and revocation lists.
fn algorithms(
    mut tls: TlsConfig,
    option: impl Fn(&str) -> Option<String>,
    written: impl Fn(&str) -> String,
) -> Result<TlsConfig, String> {
    let version = |name: &str| match option(name).as_deref() {
        None => Ok(None),
        Some("1.2") => Ok(Some(TlsVersion::Tls12)),
        Some("1.3") => Ok(Some(TlsVersion::Tls13)),
        Some(_) => Err(format!("{}: 1.2 or 1.3", written(name))),
    };
    if let Some(minimum) = version("minimum-tls-version")? {
        tls = tls.minimum_version(minimum);
    }
    if let Some(maximum) = version("maximum-tls-version")? {
        tls = tls.maximum_version(maximum);
    }
    if let Some(list) = option("cipher-list") {
        tls = tls.cipher_list(list);
    }
    if let Some(suites) = option("cipher-suites") {
        tls = tls.cipher_suites(suites);
    }
    if let Some(groups) = option("groups") {
        tls = tls.groups(groups);
    }
    if let Some(algorithms) = option("signature-algorithms") {
        tls = tls.signature_algorithms(algorithms);
    }
    if let Some(path) = option("crl-file") {
        tls = tls.crl_file(path);
    }
    Ok(tls)
}

/// Checks the settings of TLS, so that a wrong one is said before the run, by
/// the name of its option, and is not found as a server that does not answer.
/// A key in a device is asked for once more than the run does, which opens
/// many connections: a wrong PIN is tried once, and not for each of them.
fn check_tls(tls: &TlsConfig, written: impl Fn(&str) -> String) -> Result<(), String> {
    match tls.check() {
        Ok(()) => Ok(()),
        Err(transport::Error::Setting { setting, reason }) => {
            let name = match setting {
                "ca_file" => "ca".into(),
                "certificate_file" => "cert".into(),
                "key_file" => "key".into(),
                "key_passphrase" => PASSPHRASE.into(),
                other => other.replace('_', "-"),
            };
            Err(format!("{}: {reason}", written(&name)))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// The options that say what was measured, as a command line: no files and
/// no secrets (the query of a path may be one), so that the report can show
/// it.
fn command(option: &dyn Fn(&str) -> Option<String>, read_only: bool) -> String {
    let shown = [
        "host",
        "transports",
        "versions",
        "tls-port",
        "https-port",
        "https-path",
        "vendor",
        "product",
        "product-version",
        "product-vendor",
    ];
    let mut parts = vec!["kmipkit-probe".to_string()];
    for name in shown {
        if let Some(value) = option(name) {
            let value = match value.split_once('?') {
                Some((path, _)) if name == "https-path" => format!("{path}?(hidden)"),
                _ => value,
            };
            parts.push(format!("--{name} {value}"));
        }
    }
    if read_only {
        parts.push("--read-only".into());
    }
    parts.join(" ")
}

/// The text of `--help`.
pub fn usage() -> String {
    let mut text = String::from(
        "kmipkit-probe: measures what a KMIP server needs beyond the standard, setting by \
         setting, and writes its profile and a report. It leaves nothing of its own on the \
         server: it makes an object only where a setting needs one, and destroys every one \
         (docs/probe.md says what KMIP cannot erase).\n\n\
         Usage: kmipkit-probe --host HOST [options]\n\
         \x20      kmipkit-probe --host HOST --cleanup [--out DIR | --run ID] [options]\n\n\
         Every option can also be given in the environment: --tls-port is \
         KMIPKIT_PROBE_TLS_PORT, --password is KMIPKIT_PROBE_PASSWORD. A switch is then 1, \
         true, yes or on, or 0, false, no or off; a KMIPKIT_PROBE_ variable of no option is \
         refused.\n\n\
         Exit code: 0 every setting was decided; 2 something needs a person (no value of a \
         setting works, or channels disagree); 1 the run could not be done (nothing says the \
         product's name, version or vendor, among others), or left an object that can still be \
         used.\n\n",
    );
    for flag in FLAGS {
        let left = if flag.name == PASSPHRASE {
            variable(flag.name)
        } else if flag.value.is_empty() {
            format!("--{}", flag.name)
        } else {
            format!("--{} {}", flag.name, flag.value)
        };
        text.push_str(&format!("  {left}\n      {}\n", flag.help));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn flags_and_environment() {
        let command = parse(
            args("--host kms --transports json-https,ttlv-tls --vendor cosmian"),
            |name| (name == "KMIPKIT_PROBE_TLS_PORT").then(|| "15696".to_string()),
        )
        .unwrap();
        let Command::Probe(cli) = command else {
            panic!("a probe");
        };
        assert_eq!(cli.options.host, "kms");
        assert_eq!(cli.options.channels, [Channel::JsonHttps, Channel::TtlvTls]);
        assert_eq!(cli.options.tls_port, 15696);
        assert_eq!(cli.options.vendor.as_deref(), Some("cosmian"));
        assert_eq!(
            cli.options.command,
            "kmipkit-probe --host kms --transports json-https,ttlv-tls --tls-port 15696 --vendor cosmian"
        );
    }

    #[test]
    fn one_identity_of_the_client() {
        let both = "--host kms --cert a.pem --key a.key --pkcs12 b.p12";
        let refused = parse(args(both), |_| None).err().unwrap();
        assert!(refused.contains("goes without --cert"), "{refused}");
    }

    #[test]
    fn a_device_and_a_passphrase() {
        let with = |text: &str| {
            parse(args(&format!("--host kms {text}")), |name| {
                (name == "KMIPKIT_PROBE_DEVICE_PASSWORD").then(|| "hunter2".to_string())
            })
        };
        let Ok(Command::Probe(cli)) = with("--device-serial-number 1 --media-identifier m") else {
            panic!("a probe");
        };
        let sent = cli.options.credentials;
        let expected = Credential::Device {
            device_serial_number: Some("1".into()),
            password: Some("hunter2".into()),
            device_identifier: None,
            network_identifier: None,
            machine_identifier: None,
            media_identifier: Some("m".into()),
        };
        assert_eq!(sent, [expected]);
        // With a user too, both go, as a client sends them.
        let Ok(Command::Probe(cli)) = with("--username a --machine-identifier m") else {
            panic!("a probe");
        };
        assert_eq!(cli.options.credentials.len(), 2);
        for (wrong, says) in [
            ("", "--device-password needs"),
            (
                "--key-passphrase x",
                "only in the environment, KMIPKIT_PROBE_KEY_PASSPHRASE",
            ),
            ("--connect-timeout 0", "--connect-timeout 0"),
            ("--exchange-timeout no", "--exchange-timeout no"),
            ("--connection none", "--connection none"),
        ] {
            let error = with(wrong).unwrap_err();
            assert!(error.contains(says), "{error}");
        }
    }

    /// A switch in the environment says which: `0` is not yes, and what is
    /// neither is said before anything is done.
    #[test]
    fn switches_of_the_environment() {
        let with = |switch: &'static str, value: &'static str| {
            parse(args("--host kms"), move |name| {
                (name == format!("KMIPKIT_PROBE_{switch}")).then(|| value.to_string())
            })
        };
        for yes in ["1", "true", "Yes", "ON"] {
            assert!(matches!(with("HELP", yes), Ok(Command::Help(_))), "{yes}");
            assert!(matches!(with("CLEANUP", yes), Ok(Command::Cleanup(_))));
            let Ok(Command::Probe(cli)) = with("READ_ONLY", yes) else {
                panic!("a probe");
            };
            assert!(cli.options.read_only);
        }
        for no in ["0", "False", "no", "off"] {
            for switch in ["HELP", "CLEANUP", "READ_ONLY", "INSECURE"] {
                let Ok(Command::Probe(cli)) = with(switch, no) else {
                    panic!("{switch}={no}");
                };
                assert!(!cli.options.read_only);
                let tls = format!("{:?}", cli.options.tls);
                assert_eq!(tls, format!("{:?}", with_no_switch()), "{switch}={no}");
            }
        }
        for switch in ["HELP", "CLEANUP", "READ_ONLY", "INSECURE"] {
            let error = with(switch, "nope").unwrap_err();
            assert!(error.contains(switch) && error.contains("nope"), "{error}");
            // `KMIPKIT_PROBE_READ_ONLY=$NOT_SET` does not say no.
            assert!(with(switch, "").unwrap_err().contains(switch));
        }
    }

    /// An option that is missing its value does not take the next one for
    /// it: `--read-only` would be lost.
    #[test]
    fn an_option_is_not_the_value_of_another() {
        for text in [
            "--host kms --product --read-only",
            "--host kms --read-only --product",
            "--host --read-only",
        ] {
            let error = parse(args(text), |_| None).unwrap_err();
            assert!(error.contains("needs a value"), "{text}: {error}");
        }
        let password = "--host kms --username u --password=--x --read-only";
        let Ok(Command::Probe(cli)) = parse(args(password), |_| None) else {
            panic!("a probe");
        };
        assert!(cli.options.read_only && !cli.options.credentials.is_empty());
    }

    /// A variable with a name of no option, or that is not a text, is said,
    /// without its value.
    #[test]
    fn a_variable_that_is_not_read_is_refused() {
        let with = |name: &str, value: OsString| check_variables([(name.into(), value)]);
        assert!(with("KMIPKIT_PROBE_READ_ONLY", "1".into()).is_ok());
        assert!(with("KMIPKIT_LOG", "trace".into()).is_ok());
        let error = with("KMIPKIT_PROBE_READONLY", "hunter2".into()).unwrap_err();
        assert!(error.contains("no option") && !error.contains("hunter2"));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let error = with("KMIPKIT_PROBE_READ_ONLY", OsString::from_vec(vec![0xff]));
            assert!(error.unwrap_err().contains("not a text"));
        }
    }

    /// The query of a path may be a credential: it is not in the command.
    #[test]
    fn the_query_of_the_path_is_not_in_the_command() {
        let text = "--host kms --https-path /kmip?access_token=hunter2";
        let Ok(Command::Probe(cli)) = parse(args(text), |_| None) else {
            panic!("a probe");
        };
        assert_eq!(
            cli.options.command,
            "kmipkit-probe --host kms --https-path /kmip?(hidden)"
        );
        assert!(cli.options.https_path.ends_with("hunter2"));
    }

    /// The TLS of a command line without any switch.
    fn with_no_switch() -> TlsConfig {
        let Ok(Command::Probe(cli)) = parse(args("--host kms"), |_| None) else {
            panic!("a probe");
        };
        cli.options.tls
    }

    /// Nothing connects in no time: it is said before anything is tried.
    #[test]
    fn a_timeout_is_at_least_a_second() {
        let with = |seconds| parse(args(&format!("--host kms --timeout {seconds}")), |_| None);
        assert!(with("1").is_ok());
        for bad in ["0", "-1", "soon"] {
            assert!(with(bad).unwrap_err().contains("at least 1"), "{bad}");
        }
    }

    #[test]
    fn the_password_is_never_in_the_command() {
        let command = parse(
            args("--host kms --username probe --password hunter2"),
            |_| None,
        )
        .unwrap();
        let Command::Probe(cli) = command else {
            panic!("a probe");
        };
        assert!(!cli.options.command.contains("hunter2"));
        assert!(!format!("{:?}", cli.options.credentials).contains("hunter2"));
    }

    #[test]
    fn what_is_wrong_is_said() {
        let wrong = |text: &str| parse(args(text), |_| None).unwrap_err();
        assert!(wrong("--port 1").contains("no such option"));
        assert!(wrong("--host kms --transports json").contains("it is one of"));
        assert!(wrong("--host kms --versions 1.4").contains("2.0, 2.1 and 3.0"));
        assert!(wrong("--host kms --vendor acme").contains("vendor tables"));
        assert!(wrong("--host kms --cleanup --read-only").contains("--read-only"));
        for with in ["--replay t.jsonl", "--transcript t.jsonl"] {
            assert!(wrong(&format!("--host kms --cleanup {with}")).contains("--replay"));
        }
        assert!(wrong("--host kms --replay a --transcript b").contains("--transcript"));
        assert!(wrong("--host kms --tls-port 0").contains("from 1 to 65535"));
        assert!(wrong("--host kms --https-port 65536").contains("from 1 to 65535"));
        assert!(wrong("--host kms --versions ,").contains("no version"));
        assert!(wrong("--host kms --insecure=no").contains("no value"));
        assert!(wrong("--host kms --run a-b").contains("letters and digits"));
        assert!(wrong("--host kms --cert c.pem").contains("go together"));
        assert!(matches!(
            parse(args("--help"), |_| None),
            Ok(Command::Help(_))
        ));
        assert!(matches!(
            parse(args("--host kms --cleanup"), |_| None),
            Ok(Command::Cleanup(_))
        ));
    }
}

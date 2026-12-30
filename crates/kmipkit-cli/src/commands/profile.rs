//! What a server needs of its clients beyond KMIP: the profiles the library has,
//! the file of one, and the measure of a server that makes one.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use kmipkit::profiles::{self, Profile, Table};
use serde_json::{Value, json};
use signal_hook::consts::{SIGINT, SIGTERM};

use super::DRY_RUN;
use super::vendor::checked;
use crate::args::{Args, Command, Run, command};
use crate::connection::Settings;
use crate::{Done, FAILED, FINDINGS, Failure, OK, one_line};

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "profile list",
        "",
        &[],
        "The servers the library has a profile for, and that of --profile-file, with the versions of each. Needs no server.",
        "kmipkit profile list",
        Run::Settings(list),
    ),
    command(
        "profile show",
        "NAME",
        &[],
        "The settings of the profile of a product at a version, each with why. Needs no server.",
        "kmipkit profile show \"Cosmian KMS 5.30.0\"",
        Run::Settings(show),
    ),
    command(
        "profile check",
        "FILE",
        &[],
        "Checks the file of a profile, without a server: what is wrong, with its line. Exit status 3 if something is.",
        "kmipkit profile check kms.kmip-profile.yaml",
        Run::Offline(check),
    ),
    command(
        "probe",
        "[-- OPTION...]",
        &[DRY_RUN],
        "Measures what the server needs beyond KMIP and writes its profile and a report, leaving nothing of its own there: kmipkit-probe, with the connection of kmipkit. Its own options go after --, and -- --help lists them.",
        "kmipkit probe --server lab -- --out probe/",
        Run::Settings(probe),
    ),
];

fn versions(table: &Table) -> Vec<String> {
    table.versions.iter().map(ToString::to_string).collect()
}

fn list(_: &Args, settings: &Settings) -> Result<Done, Failure> {
    // It reads the file of --profile-file.
    settings.names()?;
    let (mut all, mut text) = (Vec::new(), String::new());
    for table in profiles::tables() {
        // Not one that the file of --profile-file takes the place of.
        let given = |version: &String| {
            profiles::find(table.product, version)
                .is_ok_and(|profile| std::ptr::eq(profile.table(), table))
        };
        if !versions(table).iter().any(given) {
            continue;
        }
        let versions = versions(table);
        let mut line = format!("{}  {}", table.product, versions.join(", "));
        if table.entries.is_empty() && table.vendor.is_none() {
            line.push_str("  (needs nothing beyond KMIP)");
        }
        text.push_str(&(one_line(&line) + "\n"));
        all.push(json!({"product": table.product, "versions": versions,
            "vendor": table.vendor.map(|vendor| vendor.product),
            "built_in": table.built_in, "source": table.source}));
    }
    Ok(Done::ok(json!({"profiles": all}), text))
}

fn show(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let named = args.operand()?;
    settings.names()?;
    let (product, version) = named.rsplit_once(' ').unwrap_or((named, ""));
    let profile: Profile = profiles::find(product, version).map_err(|error| {
        Failure::Other(
            format!("{named}: {error}"),
            Some("kmipkit profile list says those there are".into()),
        )
    })?;
    let table = profile.table();
    let own = |text: &str| one_line(text);
    let mut text = format!(
        "{}\nmeasured: {}\n",
        own(&profile.to_string()),
        own(table.source)
    );
    let mut all: Vec<Value> = Vec::new();
    for entry in profile.entries() {
        let (setting, note) = (entry.setting, entry.note);
        let (name, value) = (setting.name(), setting.value());
        text.push_str(&format!(
            "{name}={value}\n  what: {}\n  why: {}\n  KMIP: {}\n  shown by: {} ({})\n",
            own(note.change),
            own(note.reason),
            own(note.standard),
            own(note.tested),
            own(note.date)
        ));
        all.push(
            json!({"setting": name, "value": value, "since": entry.since.to_string(),
            "until": entry.until.map(|until| until.to_string()),
            "note": {"date": note.date, "change": note.change, "reason": note.reason,
                "standard": note.standard, "evidence": note.tested}}),
        );
    }
    if all.is_empty() && table.vendor.is_none() {
        text.push_str("it needs nothing beyond KMIP\n");
    }
    Ok(Done::ok(
        json!({"product": table.product, "version": profile.version().to_string(),
            "vendor": table.vendor.map(|vendor| vendor.product), "built_in": table.built_in,
            "source": table.source, "settings": all}),
        text,
    ))
}

fn check(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let text = std::fs::read_to_string(path)
        .map_err(|error| Failure::Other(format!("{path}: {error}"), None))?;
    match profiles::validate(&text) {
        Ok(()) => Ok(checked(path, None)),
        Err(profiles::Error::Load(why)) => Ok(checked(path, Some(&why))),
        Err(error) => Err(Failure::Other(format!("{path}: {error}"), None)),
    }
}

/// The settings that the probe has with the same name.
const OF_THE_PROBE: &[&str] = &[
    "host",
    "https-path",
    "ca",
    "cert",
    "key",
    "pkcs12",
    "server-name",
    "minimum-tls-version",
    "maximum-tls-version",
    "cipher-list",
    "cipher-suites",
    "groups",
    "signature-algorithms",
    "crl-file",
    "timeout",
    "connect-timeout",
    "exchange-timeout",
    "connection",
    "username",
    "device-serial-number",
    "device-identifier",
    "network-identifier",
    "machine-identifier",
    "media-identifier",
    "vendor",
];

/// The connection as the options of the probe. They stay in this process, so a
/// password among them is not seen by other users.
fn options(settings: &Settings) -> Result<Vec<String>, Failure> {
    let mut all = Vec::new();
    let mut give = |name: &str, value: &str| all.push(format!("--{name}={value}"));
    for name in OF_THE_PROBE {
        if let Some(value) = settings.get(name) {
            give(name, value);
        }
    }
    let transport = settings.get("transport");
    if let Some(port) = settings.get("port") {
        let https = transport.is_some_and(|transport| transport.ends_with("-https"));
        give(if https { "https-port" } else { "tls-port" }, port);
    }
    for (name, of) in [
        ("transports", transport),
        ("versions", settings.get("kmip-version")),
    ] {
        if let Some(value) = of {
            give(name, value);
        }
    }
    if settings.insecure().is_some() {
        all.push("--insecure".into());
    }
    for name in ["require-subject-alt-name", "disable-tls-session-reuse"] {
        match settings.get(name) {
            None | Some("false") => {}
            Some("true") => all.push(format!("--{name}")),
            Some(other) => {
                return Err(Failure::Usage(format!("{name} {other}: true or false")));
            }
        }
    }
    if let Some(username) = settings.get("username")
        && let Some(password) = settings.password(username)?
    {
        all.push(format!("--password={}", password.as_str()));
    }
    for name in ["pkcs12-password", "device-password"] {
        if let Some(secret) = settings.secret(name)? {
            all.push(format!("--{name}={}", secret.as_str()));
        }
    }
    Ok(all)
}

fn probe(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    // What it would not do is not left without a word.
    let policy = args.value("policy").is_some();
    for (given, option) in [
        (policy, "policy"),
        (args.on("trace"), "trace"),
        (args.on("json"), "json"),
        (settings.get("credential-file").is_some(), "credential-file"),
        (settings.get("vendor-file").is_some(), "vendor-file"),
    ] {
        if given {
            return Err(Failure::Usage(format!(
                "probe has no --{option}: it makes its own connections, and its report says what was sent"
            )));
        }
    }
    if settings.secret("key-passphrase")?.is_some() {
        return Err(Failure::Usage(
            "probe takes the passphrase of the key only from KMIPKIT_PROBE_KEY_PASSPHRASE".into(),
        ));
    }
    let given = |wanted: &str| {
        let mut names = args.operands.iter().filter_map(|option| {
            let option = option.strip_prefix("--")?;
            option.split('=').next()
        });
        names.any(|name| name == wanted)
    };
    // The command line is seen by every user of the machine.
    for name in ["password", "device-password", "pkcs12-password"] {
        if given(name) {
            return Err(Failure::Usage(format!(
                "a password is never an option: --{name}-file before -- names the file that has it"
            )));
        }
    }
    // The settings are of the server that they name, and the last one wins.
    if given("host") {
        return Err(Failure::Usage(
            "probe takes --host before --: what goes after it is sent to the server of the connection"
                .into(),
        ));
    }
    settings.one_password(args)?;
    let mut all = options(settings)?;
    if args.on("dry-run") {
        all.push("--read-only".into());
    }
    // Those after -- are the last, which win.
    all.extend(args.operands.iter().cloned());
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .map_err(|error| Failure::Other(format!("signal {signal}: {error}"), None))?;
    }
    // It says by itself what it does and what it found.
    let code = match kmipkit_probe::command::run(all, &stop) {
        0 => OK,
        2 => FINDINGS,
        _ => FAILED,
    };
    Ok(Done {
        json: Value::Null,
        text: String::new(),
        code,
    })
}

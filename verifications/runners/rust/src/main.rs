//! Verifies what a KMIP server does: tries everything KMIP defines against
//! it with KMIPKit, check by check, and writes what it found as a report.
//!
//! ```text
//! cargo run -p kmipkit-verify -- --host kms.example.com \
//!     --ca ca.crt --cert client.crt --key client.key
//! ```
//!
//! `--help` lists the options (in `options.rs`); every one can be given in
//! the environment too. One run tries every check in each KMIP version
//! (`--versions`; those the server offers by default) over each transport
//! (`--transports`; TTLV over TLS by default).
//!
//! Every check is tried two ways. First the standard way: the library as it
//! is by default, which is what KMIP says and nothing else. If that does not
//! pass, the flexible way: with the options the library has to adapt to a
//! server (enumerations in hexadecimal in JSON and XML, unreadable
//! attributes kept instead of failing, the items of the product `--vendor`
//! names by name). A check that passes either way passes, and the report
//! says which; only one that fails both ways fails.
//!
//! `--suite` says what is tried (`--list-suites`): what KMIP defines, by
//! default. Each suite has its own result. A check that needs an option or an
//! operation that is not there is not run, which is no failure.
//!
//! A check never stops the run: its outcome is recorded (pass, the server
//! refuses, the library fails, the result is wrong) and the next one starts.
//! Every object a check creates has a name starting with `kmipkit-interop-`
//! and is destroyed when the check ends.
//!
//! The report is `<name>-results.md` in `--output`. With `--claims`, it
//! compares the outcomes with what the server's documentation says, which a
//! file in `verifications/vendors` holds as data. With `--profile`, the
//! flexible way is the settings of that profile.
//!
//! The process ends with 0 when the verification was done, whatever the
//! server supports; with 1 when it could not be done (the server cannot be
//! reached, an option is wrong), left objects on the server, or the
//! constraints or the defaults of the server are not those of before.

mod capabilities;
mod catalogue;
mod checks;
#[cfg_attr(not(test), allow(dead_code))]
mod checks_file;
mod claims;
mod harness;
mod kit;
mod local;
// The same as the probe's: what KMIPKIT_LOG means is written once.
#[path = "../../../../crates/kmipkit-probe/src/logs/mod.rs"]
mod logs;
mod options;
#[cfg(test)]
mod recorded;
mod report;
mod settings;

// The test server, for `recorded.rs`: the one of the tests of the library.
#[cfg(test)]
#[path = "../../../../crates/kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[cfg(test)]
#[path = "../../../../crates/kmipkit/tests/fake/mod.rs"]
mod fake;
#[cfg(test)]
#[path = "../../../../crates/kmipkit/tests/servers/mod.rs"]
mod servers;

use std::path::PathBuf;
use std::process::ExitCode;

use harness::{Config, Reach, Session, Transport, Way};
use kmipkit::Version;
use kmipkit::spec::QueryFunction;
use options::option;

/// Asks the server who it is and which versions it has.
fn identify(transport: Transport, version: Option<Version>) -> Result<report::Server, String> {
    let mut client = transport
        .connect(version, Way::Standard, &Reach::default())
        .map_err(|error| match error.hint() {
            Some(hint) => format!("cannot connect over {}: {error}. {hint}", transport.label()),
            None => format!("cannot connect over {}: {error}", transport.label()),
        })?;
    let mut server = report::Server::default();
    if let Ok(versions) = client.discover_versions().send() {
        let listed: Vec<String> = versions
            .protocol_versions
            .iter()
            .map(|v| format!("{}.{}", v.major, v.minor))
            .collect();
        server.versions = listed.join(", ");
    }
    if let Ok(answer) = client.query([QueryFunction::QueryServerInformation]).send() {
        server.vendor = answer.vendor_identification.unwrap_or_default();
        if let Some(information) = answer.server_information {
            server.name = information.server_name.unwrap_or_default();
            server.version = information.server_version.unwrap_or_default();
        }
    }
    Ok(server)
}

/// The versions `--versions` names.
fn asked_versions() -> Result<Option<Vec<Version>>, String> {
    let Some(names) = options::list("versions") else {
        return Ok(None);
    };
    let mut versions = Vec::new();
    for name in names {
        let version = Version::ALL
            .iter()
            .copied()
            .find(|version| version.to_string() == name)
            .ok_or_else(|| format!("--versions {name}: KMIPKit speaks 2.0, 2.1 and 3.0"))?;
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(Some(versions))
}

/// The name of the report file: letters, digits, dots and hyphens.
fn file_name(server: &report::Server) -> String {
    let name = option("name").unwrap_or_else(|| format!("{} {}", server.name, server.version));
    let mut slug = String::new();
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "kmip-server".into()
    } else {
        slug.into()
    }
}

/// The options that say what was verified, as a command line: no files and
/// no secrets, so that the report can show it.
fn command() -> String {
    let shown = [
        "host",
        "transports",
        "versions",
        "tls-port",
        "https-port",
        "https-path",
        "connection",
        "vendor",
        "name",
        "suite",
        "file-size",
        "concurrency",
        "oasis-profiles",
        "connections",
        "duration",
    ];
    let mut parts: Vec<String> = shown
        .iter()
        .filter_map(|name| option(name).map(|value| format!("--{name} {value}")))
        .collect();
    if option("server-settings").is_some() {
        parts.push("--server-settings".into());
    }
    for name in ["profile", "claims", "vendor-cases"] {
        let Some(file) = option(name) else {
            continue;
        };
        // An absolute path says where the files of whoever ran it are.
        let path = PathBuf::from(&file);
        let shown = match path.file_name() {
            Some(name) if path.is_absolute() => name.to_string_lossy().into_owned(),
            _ => file,
        };
        parts.push(format!("--{name} {shown}"));
    }
    parts.join(" ")
}

/// The result of a suite in a line.
fn sentence(tally: &report::Tally) -> String {
    format!(
        "{} of {} checks pass, {} of them only the flexible way; {} not run",
        tally.pass,
        tally.tried(),
        tally.flexible,
        tally.not_run
    )
}

fn run() -> Result<bool, String> {
    options::parse(std::env::args().skip(1))?;
    if option("help").is_some() {
        print!("{}", options::usage());
        return Ok(true);
    }
    if option("list-suites").is_some() {
        print!("{}", options::suites_text());
        return Ok(true);
    }
    if option("template").is_some() {
        options::vendor()?;
        let vendor = catalogue::TABLES
            .iter()
            .find(|table| options::vendor_is(table.part));
        print!("{}", capabilities::template(vendor.map(|table| table.part)));
        return Ok(true);
    }
    let plan = capabilities::Plan::from_options()?;
    if option("validate").is_some() {
        println!(
            "{}",
            plan.as_ref().expect("validation plan").validation_summary()
        );
        return Ok(true);
    }
    if option("host").is_none() {
        return Err("--host is required (--help lists the options)".into());
    }
    let vendor = options::vendor()?;
    let profile = options::profile()?;
    options::to_profile()?;
    let claims = match option("claims") {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            Some(claims::Claims::parse(&text).map_err(|e| format!("{path}: {e}"))?)
        }
        None => None,
    };
    let transports = match plan.as_ref().and_then(|plan| plan.active_transports()) {
        Some(transports) if option("transports").is_none() => transports,
        _ => Transport::selected()?,
    };
    let asked = asked_versions()?.or_else(|| plan.as_ref().and_then(|plan| plan.active_versions()));
    if transports.is_empty() || asked.as_ref().is_some_and(Vec::is_empty) {
        return Err("the declaration selects no protocol version or transport".into());
    }

    let first = asked
        .as_ref()
        .and_then(|versions| versions.first().copied());
    let mut discovery_errors = Vec::new();
    let mut connections = std::collections::BTreeMap::new();
    let server = if let Some(plan) = &plan {
        let discovery = plan.configurations(Config::all(
            asked.as_deref().unwrap_or(Version::ALL),
            &transports,
        ));
        let mut server = None;
        for config in discovery {
            match identify(config.transport, asked.as_ref().map(|_| config.version)) {
                Ok(found) => {
                    connections.insert(config, true);
                    if server.is_none() {
                        server = Some(found);
                    }
                    if asked.is_none() {
                        break;
                    }
                }
                Err(error) => {
                    connections.insert(config, false);
                    discovery_errors.push(format!("{}: {error}", config.label()));
                }
            }
        }
        if asked.is_none() && server.is_none() {
            return Err(discovery_errors.join("\n"));
        }
        server.unwrap_or_default()
    } else {
        identify(transports[0], first)?
    };
    println!("server: {} {}", server.name, server.version);
    let versions = match asked {
        Some(versions) => versions,
        None => {
            let offered: Vec<&str> = server.versions.split(", ").collect();
            let versions: Vec<Version> = Version::ALL
                .iter()
                .copied()
                .filter(|version| offered.contains(&version.to_string().as_str()))
                .collect();
            if versions.is_empty() {
                return Err(format!(
                    "the server offers no KMIP version KMIPKit speaks (Discover Versions: {}); \
                     --versions says which to try anyway",
                    server.versions
                ));
            }
            versions
        }
    };
    let configs = Config::all(&versions, &transports);
    let configs = match &plan {
        Some(plan) => plan.configurations(configs),
        None => configs,
    };
    if configs.is_empty() {
        return Err("no version and transport combination is selected".into());
    }

    // Before anything else is asked, whatever the suites.
    let had = settings::Settings::look(&configs);
    let mut told = had.before();
    for note in &told.notes {
        println!("{note}");
    }
    for warning in &told.warnings {
        println!("WARNING: {warning}");
    }

    let mut records = Vec::new();
    let mut left_behind = Vec::new();
    for config in &configs {
        println!("--- KMIP {} ---", config.label());
        let mut session = Session::new(*config);
        session.plan.clone_from(&plan);
        checks::operations::run(&mut session);
        checks::messages::run(&mut session);
        checks::connection::run(&mut session);
        checks::objects::run(&mut session);
        checks::algorithms::run(&mut session);
        checks::attributes::run(&mut session);
        checks::versions::run(&mut session);
        checks::agility::run(&mut session);
        checks::policies::run(&mut session);
        checks::policy_places::run(&mut session);
        checks::envelope::run(&mut session);
        checks::data::run(&mut session);
        checks::signing::run(&mut session);
        checks::transfer::run(&mut session);
        checks::client::run(&mut session);
        checks::vendor::run(&mut session);
        checks::oasis::run(&mut session);
        checks::tools::run(&mut session);
        checks::load::run(&mut session);
        // The last one: what a server does after a wrong message is what it asks.
        checks::security::run(&mut session);
        for suite in report::asked_suites() {
            let tally = report::Tally::of(&session.records, suite, Some(*config));
            println!("{}, {}: {}", suite.key, config.label(), sentence(&tally));
        }
        records.append(&mut session.records);
        left_behind.append(&mut session.left_behind);
    }

    let changed = had.changed(&settings::Settings::look(&configs));
    let kept = changed.is_empty();
    told.warnings.extend(changed.iter().cloned());
    let doubt = !told.warnings.is_empty();
    println!("--- result of each suite ---");
    for suite in report::asked_suites() {
        let tally = report::Tally::of(&records, suite, None);
        let theirs = doubt && tally.fail > 0;
        println!(
            "{}: {}{}",
            suite.key,
            sentence(&tally),
            if theirs { report::MAY_BE_THEIRS } else { "" }
        );
    }
    for warning in &changed {
        println!("WARNING: {warning}");
    }

    let command = command();
    let run = report::Run {
        records: &records,
        configs: &configs,
        server: &server,
        left_behind: &left_behind,
        settings: &told,
        doubt,
        claims: claims.as_ref(),
        vendor: vendor.map(|vendor| vendor.product),
        profile,
        command: &command,
    };
    let document = match &plan {
        Some(plan) => capabilities::render(plan, &run, &discovery_errors, &connections),
        None => report::render(&run),
    };
    if option("only").is_some() {
        println!("partial run (--only): the report is not written");
    } else {
        let directory = PathBuf::from(option("output").unwrap_or_else(|| ".".into()));
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("{}: {error}", directory.display()))?;
        let path = directory.join(format!("{}-results.md", file_name(&server)));
        std::fs::write(&path, document).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("report written to {}", path.display());
    }

    let mut done = kept && connections.values().all(|ok| *ok);
    if plan.is_some() && records.is_empty() {
        eprintln!("no check matched the selection");
        done = false;
    }
    if !left_behind.is_empty() {
        eprintln!("objects left on the server: {left_behind:?}");
        done = false;
    }
    // A check that could not even reach the server says nothing about it.
    let unreachable = records
        .iter()
        .filter(
            |r| matches!(&r.outcome, harness::Outcome::Transport { step, .. } if step == "connect"),
        )
        .count();
    if unreachable > 0 {
        eprintln!("{unreachable} checks could not connect");
        done = false;
    }
    Ok(done)
}

fn main() -> ExitCode {
    logs::from_environment("kmipkit-verify");
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some((first, others)) = arguments.split_first()
        && first == checks::tools::IN_A_PROCESS
    {
        return match checks::tools::in_a_process(others) {
            Ok(done) => {
                println!("{done}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("kmipkit-verify: {error}");
            ExitCode::FAILURE
        }
    }
}

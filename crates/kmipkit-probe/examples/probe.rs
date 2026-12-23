//! Measure what a server needs beyond the standard, from a program's own
//! code: what the probe found for each setting, the profile it wrote and
//! what became of the objects it made. The command `kmipkit-probe`, which is
//! this same crate, does it as a program.
//!
//! ```bash
//! KMIP_HTTPS_PORT=9998 cargo run -p kmipkit-probe --example probe
//! ```
//!
//! The server is the one `KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`, `KMIP_CERT` and
//! `KMIP_KEY` name, as in the examples of `kmipkit`, and the same over HTTPS
//! at `KMIP_HTTPS_PORT` (9998 if not set). `KMIP_PROBE_VENDOR` names the
//! vendor tables of the product (`cosmian`), `KMIP_PROBE_READ_ONLY` makes it
//! send nothing that creates an object. `KMIP_PROBE_PRODUCT`,
//! `KMIP_PROBE_PRODUCT_VERSION` and `KMIP_PROBE_PRODUCT_VENDOR` say what a
//! server does not say of itself: without them such a run fails. It writes
//! `profile.yaml` and `report.md` here, and while it runs the ledger
//! `kmipkit-probe.ledger`, which it removes when nothing is left; if the
//! program is killed, `cleanup_run` reads it.

use std::env;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use kmipkit::transport::tls::TlsConfig;
use kmipkit_probe::{Exit, Options, Outcome, Probe, Remains, Verdict};
use signal_hook::consts::{SIGINT, SIGTERM};

const LEDGER: &str = "kmipkit-probe.ledger";

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut options = options()?;
    // Ctrl-C ends the measuring, not the program: the probe then destroys
    // what it made, and says so. A second one does not cut that.
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    options.stop = Some(stop);

    // It never fails: what went wrong is in `exit` and `problems`.
    let probe = kmipkit_probe::run(&options);
    show(&probe);
    // The profile and the report are texts: the library writes neither. A
    // program can load the first with `kmipkit::profiles::load_str`.
    if let Some(profile) = &probe.profile {
        std::fs::write("profile.yaml", profile)?;
        println!("wrote profile.yaml");
    }
    std::fs::write("report.md", &probe.report)?;
    println!("wrote report.md");
    // A run that only reads writes no ledger: one that is there is of an
    // earlier run, and says what that one left on the server.
    if probe.exit != Exit::Failed && !options.read_only && Path::new(LEDGER).exists() {
        std::fs::remove_file(LEDGER)?;
    }
    Ok(ExitCode::from(probe.exit.code() as u8))
}

/// Where the server is, who the client is, and what to measure. The probe
/// opens its own connections, so it takes this and not a `Client`.
fn options() -> Result<Options, Box<dyn std::error::Error>> {
    let mut tls = TlsConfig::new();
    if let Some(ca) = variable("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Some(certificate), Some(key)) = (variable("KMIP_CERT"), variable("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }
    let mut options = Options::new(variable("KMIP_HOST").unwrap_or("localhost".into()));
    options.tls = tls;
    if let Some(port) = variable("KMIP_PORT") {
        options.tls_port = port.parse()?;
    }
    if let Some(port) = variable("KMIP_HTTPS_PORT") {
        options.https_port = port.parse()?;
    }
    options.vendor = variable("KMIP_PROBE_VENDOR");
    options.product = variable("KMIP_PROBE_PRODUCT");
    options.product_version = variable("KMIP_PROBE_PRODUCT_VERSION");
    options.product_vendor = variable("KMIP_PROBE_PRODUCT_VENDOR");
    options.read_only = variable("KMIP_PROBE_READ_ONLY").is_some();
    options.ledger = Some(LEDGER.into());
    Ok(options)
}

/// What the server needs, and what became of the objects.
fn show(probe: &Probe) {
    println!(
        "{} {}",
        probe.identity.name().unwrap_or("a server without a name"),
        probe.identity.server_version.as_deref().unwrap_or("")
    );
    for found in &probe.findings {
        if let Outcome::Needs(value) = found.outcome {
            println!("  {}: {value}", found.setting);
        }
    }
    for seen in &probe.observations {
        if seen.verdict == Verdict::Deviates {
            println!("  departs from KMIP: {}", seen.describe());
        }
    }
    for checked in &probe.objects {
        let name = &checked.made.name;
        match &checked.remains {
            Remains::Left(why) => println!("  made {name}: IT MAY STILL BE USABLE: {why}"),
            _ => println!("  made {name} and destroyed it"),
        }
    }
    for problem in &probe.problems {
        eprintln!("problem: {problem}");
    }
}

/// A variable of the environment, or `None` if it is not set or is empty.
fn variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

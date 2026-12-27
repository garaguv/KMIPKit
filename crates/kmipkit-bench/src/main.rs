//! `kmipkit-bench`: how fast KMIPKit is (docs/performance.md).
//!
//! - `kmipkit-bench codec`: the library without a network. A call against a
//!   server in the same process, and each step of writing and reading a
//!   message (TTLV, JSON, XML).
//! - `kmipkit-bench local`: the scenarios of `run` against a server started
//!   in this process on the loopback interface, which answers at once: what
//!   is measured is the client, TLS and the loopback.
//! - `kmipkit-bench serve <directory>`: that server alone, for a client on
//!   another machine. It writes its certificates in `<directory>` (`ca.pem`,
//!   `client.pem`, `client.key`; the server's is for `localhost`, so the
//!   client gives `--server-name localhost`), prints `ready <tls port>
//!   <https port>`, and serves until it is stopped.
//! - `kmipkit-bench run --host <host> ...`: the scenarios against a KMIP
//!   server: operations, transports, profiles, connections, batches and
//!   concurrency.
//!
//! The scenarios read one key, encrypt with it and create others, which are
//! destroyed after. Each runs a warm-up, not counted, then a measured window.
//! The report is Markdown (`--output`, or the standard output).

#[allow(dead_code, missing_docs, unreachable_pub, clippy::all)]
#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[allow(dead_code, missing_docs, unreachable_pub, clippy::all)]
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

mod codec;
mod harness;
mod instant;
mod report;
mod scenarios;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use std::{env, fs, io, thread};

use kmipkit::profiles;
use kmipkit::transport::tls::TlsConfig;

use crate::harness::Plan;
use crate::report::Context;
use crate::scenarios::{Target, Wire};

const USAGE: &str = "\
usage: kmipkit-bench codec [options]
       kmipkit-bench local [options]
       kmipkit-bench serve <directory> [--listen ADDRESS] [--tls-port PORT] [--https-port PORT]
       kmipkit-bench run --host HOST [options]

Options of codec, local and run:
  --seconds S        the measured window of each scenario (default 5)
  --warmup S         the warm-up before it, not counted (default 1)
  --only TEXT        only the scenarios whose name contains TEXT
  --output FILE      where the report is written (default: the standard output)

Options of local and run:
  --concurrency LIST connections, threads or tasks at once, separated by commas (default 1,4,16,64)
  --wires LIST       ttlv-tls, ttlv-https, json-https, xml-https (default: all four)
  --profile NAME     the server's profile, its product and version (\"Cosmian KMS 5.30.0\"),
                     used by every scenario; the scenarios of profiles compare it with none
                     (default: none, and they compare with Cosmian KMS 5.30.0)

Options of run:
  --host HOST        the server (required)
  --tls-port PORT    TTLV over TLS (default 5696)
  --https-port PORT  HTTPS (default 5696)
  --https-path PATH  (default /kmip)
  --ca FILE          the authority of the server's certificate (PEM)
  --cert FILE        the client certificate (PEM), with --key
  --key FILE         its key (PEM)
  --server-name NAME the name the server's certificate is checked against
  --name TEXT        what the report says was measured against (default: the host)
";

fn main() -> ExitCode {
    let mut arguments = env::args().skip(1);
    let command = arguments.next().unwrap_or_default();
    let rest: Vec<String> = arguments.collect();
    let result = match command.as_str() {
        "codec" => codec(&rest),
        "local" => server(&rest, true),
        "run" => server(&rest, false),
        "serve" => serve(&rest),
        "-h" | "--help" => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kmipkit-bench: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The options given, as `--name value` pairs.
struct Options(Vec<(String, String)>);

impl Options {
    fn parse(arguments: &[String], known: &[&str]) -> Result<Options, String> {
        let mut pairs = Vec::new();
        let mut arguments = arguments.iter();
        while let Some(name) = arguments.next() {
            let name = name
                .strip_prefix("--")
                .filter(|name| known.contains(name))
                .ok_or_else(|| format!("unknown option {name}\n\n{USAGE}"))?;
            let value = arguments
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            pairs.push((name.to_string(), value.clone()));
        }
        Ok(Options(pairs))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.as_str())
    }

    fn seconds(&self, name: &str, default: f64) -> Result<Duration, String> {
        match self.get(name) {
            None => Ok(Duration::from_secs_f64(default)),
            Some(text) => text
                .parse::<f64>()
                .ok()
                .filter(|seconds| *seconds >= 0.0)
                .map(Duration::from_secs_f64)
                .ok_or_else(|| format!("--{name}: not a number of seconds: {text}")),
        }
    }

    fn plan(&self) -> Result<Plan, String> {
        Ok(Plan {
            warmup: self.seconds("warmup", 1.0)?,
            measure: self.seconds("seconds", 5.0)?,
        })
    }

    fn port(&self, name: &str, default: u16) -> Result<u16, String> {
        self.get(name).map_or(Ok(default), |text| {
            text.parse()
                .map_err(|_| format!("--{name}: not a port: {text}"))
        })
    }
}

const COMMON: [&str; 4] = ["seconds", "warmup", "only", "output"];

fn write(output: Option<&str>, report: &str) -> Result<(), String> {
    match output {
        Some(path) => fs::write(path, report).map_err(|error| format!("{path}: {error}")),
        None => {
            print!("{report}");
            Ok(())
        }
    }
}

fn command_line(command: &str, arguments: &[String]) -> String {
    let mut line = format!("cargo run --release -p kmipkit-bench -- {command}");
    for argument in arguments {
        if argument.contains(' ') {
            line.push_str(&format!(" '{argument}'"));
        } else {
            line.push(' ');
            line.push_str(argument);
        }
    }
    line
}

fn codec(arguments: &[String]) -> Result<(), String> {
    let options = Options::parse(arguments, &COMMON)?;
    let plan = options.plan()?;
    let found = codec::run(&plan, options.get("only"), &|name, time| {
        eprintln!("{name}: {}", report::time(time));
    });
    let context = Context {
        server: "nothing: a server in the same process".into(),
        command: command_line("codec", arguments),
        plan,
    };
    write(options.get("output"), &report::codec(&found, &context))
}

fn serve(arguments: &[String]) -> Result<(), String> {
    let (directory, rest) = arguments.split_first().ok_or(USAGE)?;
    let options = Options::parse(rest, &["listen", "tls-port", "https-port"])?;
    let directory = PathBuf::from(directory);
    let certificates = write_certificates(&directory)?;
    let ports = instant::start(
        &certificates,
        options.get("listen").unwrap_or("0.0.0.0"),
        options.port("tls-port", 5696)?,
        options.port("https-port", 5696)?,
    );
    println!("ready {} {}", ports.tls, ports.https);
    loop {
        thread::park();
    }
}

fn write_certificates(directory: &PathBuf) -> Result<certificates::Certificates, String> {
    fs::create_dir_all(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    let certificates = certificates::Certificates::new();
    let write = |name: &str, contents: Vec<u8>| -> io::Result<()> {
        fs::write(directory.join(name), contents)
    };
    write("ca.pem", certificates.authority.certificate_pem())
        .and_then(|()| write("client.pem", certificates.client.certificate_pem()))
        .and_then(|()| write("client.key", certificates.client.key_pem()))
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    Ok(certificates)
}

fn server(arguments: &[String], local: bool) -> Result<(), String> {
    let mut known = COMMON.to_vec();
    known.extend(["concurrency", "wires", "profile"]);
    if !local {
        known.extend([
            "host",
            "tls-port",
            "https-port",
            "https-path",
            "ca",
            "cert",
            "key",
            "server-name",
            "name",
        ]);
    }
    let options = Options::parse(arguments, &known)?;
    let plan = options.plan()?;
    let profile = options
        .get("profile")
        .map(|named| {
            let (product, version) = named.rsplit_once(' ').unwrap_or((named, ""));
            profiles::find(product, version).map_err(|error| format!("--profile: {error}"))
        })
        .transpose()?;
    let compared_profile = match profile {
        Some(profile) => profile,
        None => profiles::cosmian_kms("5.30.0").map_err(|error| error.to_string())?,
    };
    let wires = match options.get("wires") {
        None => Wire::ALL.to_vec(),
        Some(list) => list
            .split(',')
            .map(|name| Wire::parse(name.trim()).ok_or_else(|| format!("--wires: {name}")))
            .collect::<Result<_, _>>()?,
    };
    let concurrency = options
        .get("concurrency")
        .unwrap_or("1,4,16,64")
        .split(',')
        .map(|count| {
            count
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|count| *count > 0)
                .ok_or_else(|| format!("--concurrency: {count}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // The local server lives for as long as this runs; its directory too.
    let local_directory = env::temp_dir().join(format!("kmipkit-bench-{}", std::process::id()));
    let (target, server_name) = if local {
        let certificates = write_certificates(&local_directory)?;
        let ports = instant::start(&certificates, "127.0.0.1", 0, 0);
        let tls = TlsConfig::new()
            .ca_file(local_directory.join("ca.pem"))
            .identity_files(
                local_directory.join("client.pem"),
                local_directory.join("client.key"),
            )
            .server_name("localhost");
        let target = Target {
            host: "127.0.0.1".into(),
            tls_port: ports.tls,
            https_port: ports.https,
            https_path: "/kmip".into(),
            tls,
            profile,
            compared_profile,
            wires,
            concurrency,
        };
        (
            target,
            "the instant server of kmipkit-bench, in the same process, over the loopback interface"
                .to_string(),
        )
    } else {
        let host = options.get("host").ok_or("--host is required")?.to_string();
        let mut tls = TlsConfig::new();
        if let Some(ca) = options.get("ca") {
            tls = tls.ca_file(ca);
        }
        match (options.get("cert"), options.get("key")) {
            (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
            (None, None) => {}
            _ => return Err("--cert and --key go together".into()),
        }
        if let Some(name) = options.get("server-name") {
            tls = tls.server_name(name);
        }
        let name = options.get("name").unwrap_or(&host).to_string();
        let target = Target {
            host,
            tls_port: options.port("tls-port", 5696)?,
            https_port: options.port("https-port", 5696)?,
            https_path: options.get("https-path").unwrap_or("/kmip").to_string(),
            tls,
            profile,
            compared_profile,
            wires,
            concurrency,
        };
        (target, name)
    };
    let rows = scenarios::run(&target, &plan, options.get("only"), &|row| {
        let measured = match &row.result {
            Ok(measured) => format!(
                "{} operations/s, p50 {}, p99 {}, {} failed",
                measured.operations_per_second().round(),
                report::time(measured.p50),
                report::time(measured.p99),
                measured.errors
            ),
            Err(error) => format!("not measured: {error}"),
        };
        eprintln!(
            "{} / {} / {} / {}: {measured}",
            row.group,
            row.scenario,
            row.wire.name(),
            row.workers
        );
    });
    let context = Context {
        server: server_name,
        command: command_line(if local { "local" } else { "run" }, arguments),
        plan,
    };
    let written = write(options.get("output"), &report::server(&rows, &context));
    if local {
        let _ = fs::remove_dir_all(&local_directory);
    }
    written
}

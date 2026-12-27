//! The probe from C (`tests/c/probe.c`, and the examples `probe` and
//! `kmipkit_probe`), with the sanitizers, against the server that departs
//! from KMIP: that it finds what every language finds
//! (`crates/kmipkit-probe/tests/scenarios`), and that the server is
//! afterwards as it was, however the program ended.

#![cfg(all(unix, feature = "probe"))]
#![allow(missing_docs, dead_code, unreachable_pub)]

mod build;
#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use build::{compile, leak_detection};
use certificates::Certificates;
use deviant::{Deviant, Fault, Scenario};
use kmipkit::spec::Operation;
use kmipkit_probe::{Options, Transcript};

const PROBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../kmipkit-probe/tests");

/// A directory of the test's own, with the certificates of a server and a
/// C program.
struct Ground {
    certificates: Certificates,
    directory: PathBuf,
    program: PathBuf,
}

impl Ground {
    /// The program is `source`, from the crate's directory.
    fn new(name: &str, source: &str) -> Ground {
        let certificates = Certificates::new();
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        for (name, contents) in [
            ("ca.pem", certificates.authority.certificate_pem()),
            ("client.pem", certificates.client.certificate_pem()),
            ("client.key", certificates.client.key_pem()),
        ] {
            fs::write(directory.join(name), contents).unwrap();
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(source);
        let program = directory.join("program");
        compile(&source, &program, &["-Wsign-conversion"]);
        Ground {
            certificates,
            directory,
            program,
        }
    }

    fn server(&self, words: &str) -> Scenario {
        Deviant::scenario(&self.certificates, words).expect("a server")
    }

    fn file(&self, name: &str) -> String {
        self.directory.join(name).display().to_string()
    }

    /// The program, in its directory, with the variables it is told the
    /// certificates with.
    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command
            .current_dir(&self.directory)
            .env_remove("KMIPKIT_LOG")
            .env_remove("KMIPKIT_LOG_FILE")
            .env("ASAN_OPTIONS", leak_detection());
        for prefix in ["KMIP", "KMIP_TEST"] {
            command
                .env(format!("{prefix}_CA"), self.file("ca.pem"))
                .env(format!("{prefix}_CERT"), self.file("client.pem"))
                .env(format!("{prefix}_KEY"), self.file("client.key"));
        }
        command
    }

    /// The command `kmipkit-probe` against `server`.
    fn against(&self, server: &Deviant) -> Command {
        let mut command = self.command();
        command
            .args(["--host", "127.0.0.1", "--server-name", "localhost"])
            .args(["--tls-port", &server.tls_port.to_string()])
            .args(["--https-port", &server.https_port.to_string()])
            .args(["--ca", "ca.pem", "--cert", "client.pem"])
            .args(["--key", "client.key"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
}

/// What a program that ended well printed.
fn printed(command: &mut Command, code: i32) -> String {
    let output = command.output().unwrap();
    let (out, errors) = (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(output.status.code(), Some(code), "{out}{errors}");
    out
}

#[test]
fn every_scenario_gives_what_its_file_says() {
    let ground = Ground::new("probe-scenarios", "tests/c/probe.c");
    let mut count = 0;
    for entry in fs::read_dir(Path::new(PROBE).join("scenarios")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "txt") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let (asked, expected) = text.split_once("\nexpect\n").unwrap();
        let (server, options) = asked.split_once('\n').unwrap_or((asked, ""));
        let scenario = ground.server(server.strip_prefix("server ").unwrap());
        let mut command = ground.command();
        command
            .arg(scenario.server.tls_port.to_string())
            .arg(scenario.server.https_port.to_string())
            .args(options.lines());
        let given = printed(&mut command, 0)
            .replace("\nserver\n", &format!("\nserver\t{}\n", scenario.state()))
            .replace(version(), "kmipkit-probe X.Y.Z");
        assert_eq!(given, expected, "{}", path.display());
        count += 1;
    }
    assert!(count > 5);
}

/// How the probe names itself in a profile.
fn version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        let manifest = fs::read_to_string(Path::new(PROBE).join("../Cargo.toml")).unwrap();
        let version = manifest
            .lines()
            .find_map(|line| line.strip_prefix("version = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap();
        format!("kmipkit-probe {version}")
    })
}

#[test]
fn what_cannot_be_is_refused() {
    let ground = Ground::new("probe-misuse", "tests/c/probe.c");
    printed(ground.command().arg("misuse"), 0);
}

/// Stopped from another thread, which frees the stop before the run ends:
/// the key it had made is destroyed.
#[test]
fn a_run_stopped_from_another_thread() {
    let ground = Ground::new("probe-thread", "tests/c/probe.c");
    let scenario = ground.server("cosmian");
    let ports = [
        scenario.server.tls_port.to_string(),
        scenario.server.https_port.to_string(),
    ];
    printed(ground.command().arg("stop-from-a-thread").args(ports), 0);
    let state = scenario.state();
    assert!(state.starts_with("untouched 0 1 Create,Destroy"), "{state}");
}

/// A stop asked at any moment, of a server slow to accept: nothing is left,
/// and the result says that the run was stopped.
#[test]
fn a_stop_at_any_moment() {
    let ground = Ground::new("probe-moments", "tests/c/probe.c");
    for (moment, state) in [
        ("stop-before", "untouched 0 0"),
        ("stop-connecting", "untouched 0 0"),
        ("stop-creating", "untouched 0 0 Create,Destroy"),
    ] {
        let scenario = ground.server("slow");
        let ports = [
            scenario.server.tls_port.to_string(),
            scenario.server.https_port.to_string(),
        ];
        printed(ground.command().arg(moment).args(ports), 0);
        let found = scenario.state();
        assert!(found.starts_with(state), "{moment}: {found}");
        if moment != "stop-creating" {
            assert_eq!(found.trim(), state, "{moment}");
        }
    }
}

/// A cleanup reads the fields it says: the others of the run it is about may
/// point at what the program has freed.
#[test]
fn a_cleanup_reads_nothing_else() {
    let ground = Ground::new("probe-freed", "tests/c/probe.c");
    let scenario = ground.server("cosmian left");
    let ports = [
        scenario.server.tls_port.to_string(),
        scenario.server.https_port.to_string(),
    ];
    printed(ground.command().arg("cleanup-of-freed").args(ports), 0);
    let state = scenario.state();
    assert!(state.starts_with("untouched 0 1 "), "{state}");
}

/// The largest message and the deepest nesting of the connection count.
#[test]
fn the_limits_of_the_connection_are_kept() {
    let ground = Ground::new("probe-small", "tests/c/probe.c");
    let scenario = ground.server("cosmian");
    let ports = [
        scenario.server.tls_port.to_string(),
        scenario.server.https_port.to_string(),
    ];
    printed(ground.command().arg("small-messages").args(ports), 0);
}

/// A thread the system does not give is not a mistake of the caller.
#[test]
fn no_thread_for_the_probe() {
    let ground = Ground::new("probe-no-thread", "tests/c/probe.c");
    printed(ground.command().arg("no-thread"), 0);
}

/// The example that calls the function: what it prints and writes, and
/// nothing left, its ledger included.
#[test]
fn the_example_that_calls_the_probe() {
    let ground = Ground::new("probe-example", "examples/probe.c");
    let scenario = ground.server("cosmian");
    let printed = printed(
        ground
            .command()
            .env("KMIP_HOST", "localhost")
            .env("KMIP_PORT", scenario.server.tls_port.to_string())
            .env("KMIP_HTTPS_PORT", scenario.server.https_port.to_string()),
        0,
    );
    for line in [
        "Cosmian KMS 5.30.0",
        "  mask_names: number",
        "and destroyed it\n",
        "wrote profile.yaml",
        "wrote report.md",
    ] {
        assert!(printed.contains(line), "{line}: {printed}");
    }
    let profile = fs::read_to_string(ground.file("profile.yaml")).unwrap();
    kmipkit::profiles::validate(&profile).unwrap();
    assert!(!Path::new(&ground.file("kmipkit-probe.ledger")).exists());
    let state = scenario.state();
    assert!(state.starts_with("untouched 0 1 "), "{state}");
}

/// The command, played back, writes byte for byte the files the Rust
/// library gives for the same transcript.
#[test]
fn the_command_writes_the_files_of_every_language() {
    let ground = Ground::new("probe-replay", "examples/kmipkit_probe.c");
    let transcript = Path::new(PROBE).join("transcripts/cosmian-kms-5.30.0.jsonl");
    let arguments = "--host localhost --vendor cosmian --run interop5300 --date 2026-12-16";
    printed(
        ground
            .command()
            .args(arguments.split(' '))
            .arg("--replay")
            .arg(&transcript),
        0,
    );
    let parsed = kmipkit_probe::options::parse(arguments.split(' ').map(Into::into), |_| None);
    let Ok(kmipkit_probe::options::Command::Probe(cli)) = parsed else {
        panic!("the options of a run");
    };
    let mut options: Options = cli.options;
    let text = fs::read_to_string(&transcript).unwrap();
    options.replay = Some(Transcript::parse(&text).unwrap());
    let probe = kmipkit_probe::run(&options);
    let written = |name: &str| fs::read_to_string(ground.file(name)).unwrap();
    assert_eq!(
        written("cosmian-kms-5.30.0-profile.yaml"),
        probe.profile.unwrap()
    );
    assert_eq!(written("cosmian-kms-5.30.0-report.md"), probe.report);
}

/// Waits until the server has lost the answer it was told to.
fn until_lost(server: &Deviant, child: &mut Child) {
    let start = Instant::now();
    while !server.lost() {
        assert!(start.elapsed() < Duration::from_secs(60), "never asked");
        assert!(child.try_wait().unwrap().is_none(), "it ended before");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Ctrl-C, SIGTERM, once or more: the command cleans up and ends with 1.
/// Killed: its ledger is what `--cleanup` needs.
#[test]
fn the_command_is_told_to_end_or_killed() {
    let ground = Ground::new("probe-ended", "examples/kmipkit_probe.c");
    for signal in ["INT", "TERM", "KILL"] {
        let scenario = ground.server("cosmian");
        // It waits for an answer that does not come, at most a second.
        scenario.server.lose(Operation::Get, Fault::Hold);
        let mut child = ground
            .against(&scenario.server)
            .args(["--timeout", "1", "--out", signal])
            .spawn()
            .unwrap();
        until_lost(&scenario.server, &mut child);
        for _ in 0..if signal == "KILL" { 1 } else { 3 } {
            let sent = Command::new("kill")
                .args([format!("-{signal}"), child.id().to_string()])
                .status();
            assert!(sent.unwrap().success());
            thread::sleep(Duration::from_millis(50));
        }
        let output = child.wait_with_output().unwrap();
        if signal == "KILL" {
            assert_eq!(output.status.code(), None);
            let state = scenario.state();
            assert!(state.starts_with("untouched 1 0 "), "{state}");
            let cleaned = printed(
                ground
                    .against(&scenario.server)
                    .args(["--cleanup", "--out", signal]),
                0,
            );
            assert!(cleaned.contains("destroyed"), "{cleaned}");
        } else {
            let errors = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{errors}");
            assert!(errors.contains("interrupted"), "{errors}");
        }
        let state = scenario.state();
        assert!(state.starts_with("untouched 0 1 "), "{signal}: {state}");
    }
}

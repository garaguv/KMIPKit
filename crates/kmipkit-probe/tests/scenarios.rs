//! The scenarios every language runs the probe through
//! (`tests/scenarios/README.md`): here from Rust, which is also what writes
//! the half of each file that says what the run must give.

#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use certificates::Certificates;
use deviant::Deviant;
use kmipkit_probe::{
    Channel, Checked, Exit, Finding, Lost, Observation, Options, Outcome, Progress, Remains,
    Verdict,
};

const RUN: &str = "ab12cd34";

#[test]
fn common_probe_with_a_connection_for_each_request() {
    let mut options = Options::new("127.0.0.1");
    (options.tls_port, options.https_port) = (1, 1);
    options.per_request = true;
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed);
    assert!(
        probe.problems[0].contains("on no channel"),
        "{:?}",
        probe.problems
    );
}

#[test]
fn common_probe_scenarios() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scenarios");
    let writing = std::env::var_os("KMIPKIT_WRITE_SCENARIOS").is_some();
    let mut files: Vec<_> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
        .collect();
    files.sort();
    assert!(files.len() > 5, "{files:?}");
    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        let (asked, expected) = text.split_once("\nexpect\n").expect("a line `expect`");
        let given = given(asked);
        if writing {
            fs::write(&path, format!("{asked}\nexpect\n{given}")).unwrap();
        } else {
            assert_eq!(given, expected, "{}", path.display());
        }
    }
}

/// Runs the scenario `asked`, and what it gives.
fn given(asked: &str) -> String {
    let certificates = Certificates::new();
    let mut options = Options::new("127.0.0.1");
    options.run_id = Some(RUN.into());
    options.date = Some("2026-12-10".into());
    options.tls = certificates.config().server_name("localhost");
    let mut scenario = None;
    let mut cleanup = false;
    for line in asked.lines() {
        match line.split_once(' ').unwrap_or((line, "")) {
            ("server", words) => {
                scenario = Some(Deviant::scenario(&certificates, words).expect("a server"));
            }
            ("vendor", name) => options.vendor = Some(name.into()),
            ("product", name) => options.product = Some(name.into()),
            ("product-version", version) => options.product_version = Some(version.into()),
            ("product-vendor", name) => options.product_vendor = Some(name.into()),
            ("read-only", "") => options.read_only = true,
            ("transports", numbers) => {
                options.channels = numbers
                    .split(',')
                    .map(|number| Channel::ALL[number.parse::<usize>().unwrap() - 1])
                    .collect();
            }
            ("stop", text) => {
                let stop = Arc::new(AtomicBool::new(false));
                options.stop = Some(Arc::clone(&stop));
                let text = text.to_string();
                options.progress = Some(Progress::new(move |_, what| {
                    if what.starts_with(&text) {
                        stop.store(true, Ordering::SeqCst);
                    }
                }));
            }
            ("cleanup", "") => cleanup = true,
            _ => panic!("not a line of a scenario: {line}"),
        }
    }
    let scenario = scenario.expect("a line `server`");
    options.tls_port = scenario.server.tls_port;
    options.https_port = scenario.server.https_port;
    let mut text = String::new();
    let mut profile = None;
    if cleanup {
        let done = kmipkit_probe::cleanup_run(&options).unwrap();
        begins(&mut text, done.exit, false, &done.run, &done.problems);
        text.push_str("identity\t\t\t\t\n");
        ends(&mut text, &done.objects, &done.lost);
    } else {
        let probe = kmipkit_probe::run(&options);
        begins(
            &mut text,
            probe.exit,
            probe.stopped,
            &probe.run,
            &probe.problems,
        );
        let identity = &probe.identity;
        let said = [
            &identity.vendor_identification,
            &identity.server_name,
            &identity.product_name,
            &identity.server_version,
        ]
        .map(|said| said.as_deref().unwrap_or_default());
        writeln!(text, "identity\t{}", said.join("\t")).unwrap();
        for finding in &probe.findings {
            found(&mut text, finding);
        }
        for seen in &probe.observations {
            observed(&mut text, seen);
        }
        ends(&mut text, &probe.objects, &probe.lost);
        profile = probe.profile;
    }
    writeln!(text, "server\t{}", scenario.state()).unwrap();
    if let Some(profile) = profile {
        write!(text, "profile\n{profile}").unwrap();
    }
    // A new version of the probe changes no scenario.
    let version = concat!("kmipkit-probe ", env!("CARGO_PKG_VERSION"));
    text.replace(version, "kmipkit-probe X.Y.Z")
}

fn begins(text: &mut String, exit: Exit, stopped: bool, run: &str, problems: &[String]) {
    let stopped = if stopped { "yes" } else { "no" };
    writeln!(
        text,
        "exit\t{}\nstopped\t{stopped}\nrun\t{run}",
        exit.code()
    )
    .unwrap();
    for problem in problems {
        writeln!(text, "problem\t{problem}").unwrap();
    }
}

fn found(text: &mut String, finding: &Finding) {
    let (number, value, why) = match &finding.outcome {
        Outcome::StandardWorks => (1, "", ""),
        Outcome::Needs(value) => (2, *value, ""),
        Outcome::NoValueWorks => (3, "", ""),
        Outcome::NotObserved => (4, "", ""),
        Outcome::NotProbed(why) => (5, "", why.as_str()),
        Outcome::Conflict(why) => (6, "", why.as_str()),
        other => panic!("{other:?}"),
    };
    let evidence: Vec<String> = finding.evidence.iter().map(usize::to_string).collect();
    writeln!(
        text,
        "finding\t{}\t{number}\t{value}\t{why}\t{}\t{}\t{}",
        finding.setting,
        finding.outcome.describe(),
        evidence.join(","),
        finding.details.join(" / ")
    )
    .unwrap();
}

fn observed(text: &mut String, seen: &Observation) {
    let number = match seen.verdict {
        Verdict::AsStandard => 1,
        Verdict::Deviates => 2,
        Verdict::NotSupported => 3,
        Verdict::Unclear => 4,
        other => panic!("{other:?}"),
    };
    let channel = Channel::ALL.iter().position(|c| *c == seen.channel);
    let evidence: Vec<String> = seen.evidence.iter().map(usize::to_string).collect();
    writeln!(
        text,
        "observation\t{}\t{}\t{}\t{number}\t{}\t{}",
        seen.subject,
        channel.unwrap() + 1,
        seen.version,
        evidence.join(","),
        seen.text
    )
    .unwrap();
}

fn ends(text: &mut String, objects: &[Checked], lost: &[Lost]) {
    for Checked {
        made,
        destroy,
        remains,
        ..
    } in objects
    {
        let number = match remains {
            Remains::Nothing => 1,
            Remains::DestroyedRecord(_) => 2,
            Remains::Unusable(_) => 3,
            _ => 4,
        };
        writeln!(
            text,
            "object\t{}\t{}\t{}\t{number}\t{}\t{destroy}",
            made.id,
            made.name,
            made.what,
            remains.describe()
        )
        .unwrap();
    }
    for lost in lost {
        writeln!(text, "lost\t{}\t{}", lost.names.join(","), lost.why).unwrap();
    }
}

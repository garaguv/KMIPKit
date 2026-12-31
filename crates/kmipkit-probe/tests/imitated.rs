//! The probe against a server that departs from KMIP as it is told
//! (`crates/kmipkit/tests/deviant/mod.rs`): that it finds each deviation
//! and no other, and that the server is afterwards as it was, however the
//! run ended.

#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use certificates::Certificates;
use deviant::{Deviant, Deviation, Fault};
use kmipkit::Version;
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::Operation;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_probe::{Exit, Options, Outcome, Probe, Progress, Remains, Verdict};
use openssl::ssl::SslVersion;

/// Where the server listens. Not `localhost`: Windows tries `::1` first,
/// where nothing listens, and takes two seconds to say so at each of the
/// many connections of a run.
const HOST: &str = "127.0.0.1";

/// The TLS of a client of the server: its certificate is of `localhost`.
fn tls(certificates: &Certificates) -> TlsConfig {
    certificates.config().server_name("localhost")
}

/// The server, and the options that reach it.
fn started(deviations: &[Deviation]) -> (Deviant, Options, Certificates) {
    let certificates = Certificates::new();
    let server = Deviant::start(&certificates, deviations);
    server.state().identity("cosmian", "Cosmian KMS", "5.30.0");
    let mut options = Options::new(HOST);
    options.tls_port = server.tls_port;
    options.https_port = server.https_port;
    options.tls = tls(&certificates);
    options.run_id = Some("ab12cd34".into());
    options.date = Some("2026-12-10".into());
    (server, options, certificates)
}

/// Objects that are not the probe's: a key, and one with the name of
/// another run of the probe.
fn owned_by_others(server: &Deviant, certificates: &Certificates) {
    server.create(certificates, &["backups", "kmipkit-probe-ffffffff-1"]);
}

/// What each setting needs, for those that need something.
fn needs(probe: &Probe) -> Vec<(&'static str, &'static str)> {
    probe
        .findings
        .iter()
        .filter_map(|finding| match finding.outcome {
            Outcome::Needs(value) => Some((finding.setting, value)),
            _ => None,
        })
        .collect()
}

fn outcome<'a>(probe: &'a Probe, setting: &str) -> &'a Outcome {
    let found = probe.findings.iter().find(|f| f.setting == setting);
    &found.expect("every setting has a finding").outcome
}

/// The operations that create or change nothing.
const READING: [Operation; 19] = [
    Operation::Query,
    Operation::DiscoverVersions,
    Operation::Locate,
    Operation::Get,
    Operation::GetAttributes,
    // Asked of an object that does not exist, or of none.
    Operation::GetAttributeList,
    Operation::Check,
    Operation::ObtainLease,
    Operation::Encrypt,
    Operation::Decrypt,
    Operation::Sign,
    Operation::SignatureVerify,
    Operation::Mac,
    Operation::MacVerify,
    Operation::Validate,
    Operation::Hash,
    Operation::RngRetrieve,
    Operation::Ping,
    Operation::GetConstraints,
];

/// Every credential goes in every request: the server looks at the second.
#[test]
fn a_probe_sends_every_credential() {
    let (server, mut options, _) = started(Deviation::COSMIAN);
    server.state().password = Some(("alice".into(), "hunter2".into()));
    options.read_only = true;
    options.credentials = vec![Credential::Device {
        device_serial_number: Some("serial-1".into()),
        password: None,
        device_identifier: None,
        network_identifier: None,
        machine_identifier: None,
        media_identifier: None,
    }];
    let refused = kmipkit_probe::run(&options);
    assert_eq!(refused.exit, Exit::Failed, "{}", refused.report);
    options.credentials.push(Credential::UsernameAndPassword {
        username: "alice".into(),
        password: Some("hunter2".to_string().into()),
    });
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    assert!(!probe.report.contains("hunter2"));
}

/// A server of KMIP 3.0 that names its objects by references takes nothing else back:
/// the key of the probe is known, measured and destroyed, also by a cleanup.
#[test]
fn an_object_named_by_a_reference() {
    let (server, options, certificates) = started(&[Deviation::ReadableAttributes]);
    {
        let mut state = server.state();
        (state.versions, state.refers) = (vec![Version::V3_0], true);
    }
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    assert!(!probe.objects.is_empty());
    assert_eq!(server.state().live(), Vec::<String>::new());

    // One whose answer was lost, found by its name.
    server.lose(Operation::Create, Fault::Drop);
    let probe = kmipkit_probe::run(&options);
    assert!(probe.lost.is_empty(), "{:?}", probe.lost);
    assert_eq!(server.state().live(), Vec::<String>::new());
    drop(certificates);
}

/// The profile of Cosmian KMS comes out of a server that does what Cosmian
/// KMS does, but for `extension_names`, whose measure needs Cosmian's own
/// Certify (the transcript of the real one: replay.rs). The objects that
/// were there are as they were; what is left of the probe's is the record
/// this server keeps.
#[test]
fn the_profile_of_cosmian_kms() {
    let (server, options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();

    let probe = kmipkit_probe::run(&options);

    let built_in = kmipkit::profiles::tables()
        .into_iter()
        .find(|table| table.product == "Cosmian KMS")
        .unwrap();
    let mut expected: Vec<(&str, &str)> = built_in
        .entries
        .iter()
        .map(|entry| (entry.setting.name(), entry.setting.value()))
        .filter(|(name, _)| *name != "extension_names")
        .collect();
    let mut found = needs(&probe);
    expected.sort_unstable();
    found.sort_unstable();
    assert_eq!(found, expected, "{}", probe.report);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    let profile = probe.profile.expect("a profile");
    kmipkit::profiles::validate(&profile).unwrap();

    assert_eq!(server.state().live(), before);
    assert_eq!(probe.objects.len(), 1);
    assert!(matches!(
        probe.objects[0].remains,
        Remains::DestroyedRecord(_)
    ));
    let records = server.state().records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].contains("kmipkit-probe-ab12cd34-1"));
}

/// A server that does what KMIP says needs nothing, and only the record that
/// KMIP has it keep is left.
#[test]
fn a_server_that_follows_the_standard() {
    let (server, options, certificates) = started(&[Deviation::ReadableAttributes]);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    let probe = kmipkit_probe::run(&options);
    assert_eq!(needs(&probe), [], "{}", probe.report);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    for setting in [
        "tag_names",
        "enumeration_names",
        "mask_names",
        "json_numbers",
        "json_date_times",
        "structure_types",
        "xml_namespace",
    ] {
        assert_eq!(
            *outcome(&probe, setting),
            Outcome::StandardWorks,
            "{setting}"
        );
    }
    assert_eq!(*outcome(&probe, "text_reading"), Outcome::NotObserved);
    assert!(matches!(
        probe.objects[0].remains,
        Remains::DestroyedRecord(_)
    ));
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records().len(), 1);
}

/// The settings a server needs, with their values.
type Needs = &'static [(&'static str, &'static str)];

/// Each deviation in how a request is written, alone and together: the
/// setting that answers it, and no other. So over JSON alone and XML alone, with
/// no TTLV to compare with.
#[test]
fn each_deviation_has_its_setting() {
    use kmipkit_probe::Channel;
    let cases: [(&[Deviation], Needs); 8] = [
        (&[Deviation::MasksAsNumbers], &[("mask_names", "number")]),
        (
            &[Deviation::NoUnderscores],
            &[("enumeration_names", "hexadecimal")],
        ),
        (
            &[Deviation::TagsInHexadecimal],
            &[("tag_names", "hexadecimal")],
        ),
        (
            &[Deviation::NumbersInHexadecimal],
            &[("json_numbers", "hexadecimal")],
        ),
        (
            &[Deviation::DatesInHexadecimal],
            &[("json_date_times", "hexadecimal")],
        ),
        (
            &[Deviation::StructureTypes],
            &[("structure_types", "written")],
        ),
        (&[Deviation::Namespace], &[("xml_namespace", "written")]),
        // Two that hide each other: no request is read until both are
        // changed.
        (
            &[Deviation::TagsInHexadecimal, Deviation::StructureTypes],
            &[("tag_names", "hexadecimal"), ("structure_types", "written")],
        ),
    ];
    // The channels, and the settings that change nothing over them.
    let runs = [
        (Channel::ALL.to_vec(), "no setting"),
        (vec![Channel::JsonHttps], "xml_"),
        (vec![Channel::XmlHttps], "json_"),
    ];
    for ((deviations, expected), (channels, not_there)) in cases
        .iter()
        .flat_map(|case| runs.iter().map(move |run| (case, run)))
    {
        let mut all = deviations.to_vec();
        all.push(Deviation::ReadableAttributes);
        let (server, mut options, _) = started(&all);
        options.channels.clone_from(channels);
        let probe = kmipkit_probe::run(&options);
        let mut expected = expected.to_vec();
        expected.retain(|(setting, _)| !setting.starts_with(not_there));
        let what = format!("{deviations:?}, {channels:?}");
        assert_eq!(needs(&probe), expected, "{what}: {}", probe.report);
        assert_eq!(probe.exit, Exit::Done, "{what}: {:?}", probe.problems);
        assert_eq!(server.state().stored(), 0);
    }
}

/// A deviation no setting covers is for a person: exit code 2.
#[test]
fn no_value_works() {
    let (_server, options, _) = started(&[Deviation::NoMasks, Deviation::ReadableAttributes]);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(*outcome(&probe, "mask_names"), Outcome::NoValueWorks);
    assert_eq!(probe.exit, Exit::NeedsPerson);
    let said = probe.problems.join("\n");
    assert!(said.contains("mask_names"), "{said}");
}

/// Without TTLV nobody can say whether the server reads no mask or finds nothing
/// by one: it says so, and the rest is measured.
#[test]
fn no_value_works_and_there_is_no_ttlv() {
    let (_server, mut options, _) = started(&[Deviation::NoMasks, Deviation::ReadableAttributes]);
    options.channels = vec![kmipkit_probe::Channel::JsonHttps];
    let probe = kmipkit_probe::run(&options);
    let Outcome::NotProbed(why) = outcome(&probe, "mask_names") else {
        panic!("{}", probe.report);
    };
    assert!(why.contains("there is no channel in TTLV"), "{why}");
    assert_eq!(
        *outcome(&probe, "enumeration_names"),
        Outcome::StandardWorks
    );
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
}

/// `--read-only`: no request that creates or changes anything, of any
/// kind, and the settings that need an object say why they have no answer.
#[test]
fn read_only_changes_nothing() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let (before, asked) = (server.state().live(), server.operations().len());
    options.read_only = true;
    options.vendor = Some("cosmian".into());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    let operations = server.operations();
    assert!(operations.len() > asked + 50, "it measured something");
    for operation in &operations[asked..] {
        assert!(READING.contains(operation), "{operation:?}");
    }
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records(), [] as [String; 0]);
    assert_eq!(probe.objects, []);
    for setting in ["unreadable_attributes", "extension_names"] {
        let outcome = outcome(&probe, setting);
        assert!(matches!(outcome, Outcome::NotProbed(_)), "{setting}");
    }
    assert!(needs(&probe).contains(&("mask_names", "number")));
}

/// The answer to Create is lost: the object is there and the probe was
/// never told its identifier. It finds it by its name.
#[test]
fn an_object_whose_create_was_not_answered() {
    let (server, options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    server.lose(Operation::Create, Fault::Drop);
    let probe = kmipkit_probe::run(&options);
    assert!(server.lost());
    assert_eq!(server.state().live(), before, "{}", probe.report);
    assert_eq!(server.state().records().len(), 1);
    assert_eq!(probe.objects.len(), 1, "{}", probe.report);
}

/// *Locate* gives an object twice: it is one object, destroyed once.
#[test]
fn an_object_that_locate_gives_twice() {
    let (server, options, _certificates) = started(&[Deviation::ReadableAttributes]);
    server.state().locates_twice = true;
    server.lose(Operation::Create, Fault::Drop);
    let probe = kmipkit_probe::run(&options);
    assert!(server.lost());
    assert!(server.state().live().is_empty(), "{}", probe.report);
    assert_eq!(probe.lost, [], "{}", probe.report);
    assert_eq!(probe.objects.len(), 1, "{}", probe.report);
}

/// The server does not answer the check after Destroy: what is not known
/// to be gone is said to be left, and the run fails.
#[test]
fn an_object_that_cannot_be_checked() {
    let (server, mut options, _) = started(&[Deviation::ActiveKeys]);
    options.tls = options.tls.timeout(Some(Duration::from_secs(1)));
    // From the last request of the measuring on, the next answer to a Get
    // is the one of the check.
    options.progress = Some(Progress::new({
        let server = server.clone();
        move |_, what| {
            if what.starts_with("Get Attributes (") {
                server.lose(Operation::Get, Fault::Hold);
            }
        }
    }));
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed, "{}", probe.report);
    assert!(matches!(probe.objects[0].remains, Remains::Left(_)));
    let said = probe.problems.join("\n");
    assert!(said.contains("kmipkit-probe-ab12cd34-1"), "{said}");
    assert!(said.contains("--cleanup"), "{said}");
}

/// What the run is doing when it ends early.
fn ends_early(end: impl Fn() + Send + Sync + 'static, options: &mut Options) {
    options.progress = Some(Progress::new(move |_, what| {
        // The first request after the key is made.
        if what.starts_with("Locate (a Name no object has)") {
            end();
        }
    }));
}

/// Told to stop (what Ctrl-C and SIGTERM do): the cleanup runs, and no
/// profile is written of half a measure.
#[test]
fn a_run_that_is_stopped() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    ends_early(move || stop.store(true, Ordering::SeqCst), &mut options);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed);
    assert!(probe.problems.join("\n").contains("interrupted"));
    assert_eq!(probe.profile, None);
    assert_eq!(probe.objects.len(), 1);
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records().len(), 1);
}

/// A panic while measuring: the same.
#[test]
fn a_run_that_panics() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    ends_early(|| panic!("on purpose"), &mut options);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed);
    assert!(probe.problems.join("\n").contains("on purpose"));
    assert_eq!(probe.profile, None);
    assert_eq!(probe.objects.len(), 1);
    assert_eq!(server.state().live(), before);
}

/// A directory of the test's own, removed at the end.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Directory {
        let path = env::temp_dir().join(format!("kmipkit-probe-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Directory(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The command against `server`, its files in `directory`.
fn command(server: &Deviant, certificates: &Certificates, directory: &Path) -> Command {
    let file = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        path
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-probe"));
    command
        .args(["--host", HOST, "--server-name", "localhost"])
        .args(["--tls-port", &server.tls_port.to_string()])
        .args(["--https-port", &server.https_port.to_string()])
        .arg("--ca")
        .arg(file("ca.pem", certificates.authority.certificate_pem()))
        .arg("--cert")
        .arg(file("client.pem", certificates.client.certificate_pem()))
        .arg("--key")
        .arg(file("client.key", certificates.client.key_pem()))
        .arg("--out")
        .arg(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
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

/// The command is killed half-way, twice: once before it knows the
/// identifier of the key the server has just made, and once after. Then
/// `--cleanup` finishes, and the server is as it was. Run again, it has
/// nothing to do.
#[test]
fn a_run_that_is_killed_and_cleaned_up() {
    for waits_for in [Operation::Create, Operation::Get] {
        let (server, _, certificates) = started(Deviation::COSMIAN);
        owned_by_others(&server, &certificates);
        let before = server.state().live();
        let directory = Directory::new(&format!("killed-{waits_for:?}"));
        server.lose(waits_for, Fault::Hold);
        let mut child = command(&server, &certificates, &directory.0)
            .spawn()
            .unwrap();
        until_lost(&server, &mut child);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(server.state().live().len(), before.len() + 1);

        let cleanup = || {
            let output = command(&server, &certificates, &directory.0)
                .arg("--cleanup")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            assert_eq!(output.status.code(), Some(0), "{text}");
            text
        };
        assert!(cleanup().contains("destroyed"));
        assert_eq!(server.state().live(), before);
        assert_eq!(server.state().records().len(), 1);
        assert!(cleanup().contains("left nothing"));
    }
}

/// SIGTERM, and then more of them and Ctrl-C: the command cleans up, to the
/// end, and ends with 1.
#[cfg(unix)]
#[test]
fn a_run_that_is_told_to_end() {
    let (server, _, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    let directory = Directory::new("terminated");
    // It waits for an answer that does not come, at most a second.
    server.lose(Operation::Get, Fault::Hold);
    let mut child = command(&server, &certificates, &directory.0)
        .args(["--timeout", "1"])
        .spawn()
        .unwrap();
    until_lost(&server, &mut child);
    for signal in ["-TERM", "-INT", "-TERM"] {
        let told = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(told.success());
        thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("interrupted"), "{text}");
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records().len(), 1);
}

/// Nobody reads what the command says (`kmipkit-probe | head -0`): its files
/// are written and its exit code is the same.
#[test]
fn a_command_whose_output_is_not_read() {
    let (server, _, certificates) = started(&[]);
    let directory = Directory::new("not-read");
    let mut child = command(&server, &certificates, &directory.0)
        .arg("--read-only")
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    drop(child.stderr.take());
    let code = child.wait().unwrap().code();
    let reports = fs::read_dir(&directory.0)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with("-report.md")
        })
        .count();
    assert_eq!((code, reports), (Some(0), 1));
}

/// An identifier or a date that cannot be one: nothing is asked of the
/// server, and no ledger is written.
#[test]
fn a_run_told_wrong() {
    let directory = Directory::new("wrong");
    type Wrong = fn(&mut Options);
    let wrongs: [(Wrong, &str); 3] = [
        (|o| o.run_id = Some("a/b".into()), "letters and digits"),
        (|o| o.date = Some("today".into()), "YYYY-MM-DD"),
        (|o| o.vendor = Some("acme".into()), "vendor tables"),
    ];
    for (wrong, said) in wrongs {
        let (server, mut options, _) = started(Deviation::COSMIAN);
        let ledger = directory.0.join("ledger");
        options.ledger = Some(ledger.clone());
        wrong(&mut options);
        let probe = kmipkit_probe::run(&options);
        assert_eq!(probe.exit, Exit::Failed);
        assert!(probe.problems.join("\n").contains(said), "{said}");
        assert!(probe.profile.is_none() && probe.objects.is_empty());
        assert!(!ledger.exists());
        assert!(server.state().live().is_empty());
    }
}

/// The deviations of a server whose *Locate* gives every object, and which
/// has to be told to revoke before it destroys.
const IGNORES_NAMES: [Deviation; 2] = [Deviation::LocateIgnoresNames, Deviation::ActiveKeys];

/// *Locate* gives every object of the server, whatever the name: none but
/// the probe's is touched, by a run that ends, by one that is stopped, and
/// by one whose Create was not answered, which cannot know whether its
/// object is there and says so.
#[test]
fn a_locate_that_gives_every_object() {
    for how in ["whole", "stopped", "lost"] {
        let (server, mut options, certificates) = started(&IGNORES_NAMES);
        owned_by_others(&server, &certificates);
        let before = server.state().live();
        match how {
            "stopped" => {
                let stop = Arc::new(AtomicBool::new(false));
                options.stop = Some(Arc::clone(&stop));
                ends_early(move || stop.store(true, Ordering::SeqCst), &mut options);
            }
            "lost" => server.lose(Operation::Create, Fault::Drop),
            _ => {}
        }
        let probe = kmipkit_probe::run(&options);
        assert!(server.untouched(&before));
        let said = probe.problems.join("\n");
        assert!(!said.contains("the probe's own"), "{how}: {said}");
        if how == "lost" {
            assert!(server.lost());
            assert_eq!(probe.exit, Exit::Failed, "{}", probe.report);
            assert_eq!(probe.objects, [], "{}", probe.report);
            for text in [&said, &probe.report] {
                assert!(text.contains("kmipkit-probe-ab12cd34-1"), "{text}");
                assert!(text.contains("does not look for objects by their Name"));
            }
            assert_eq!(server.state().live().len(), before.len() + 1);
        } else {
            assert_eq!(server.state().live(), before, "{how}");
            assert_eq!(probe.objects.len(), 1, "{how}: {}", probe.report);
            let checked = "could not be looked for by their names too";
            assert!(probe.report.contains(checked), "{}", probe.report);
            if how == "whole" {
                assert_eq!(probe.exit, Exit::Done, "{said}");
            }
        }
    }
}

/// The same for `--cleanup`, after a run killed before it knew its object
/// and after one killed later: from the ledger, with `--run` too, and with
/// `--run` alone, the ledger lost.
#[test]
fn a_cleanup_where_locate_gives_every_object() {
    for waits_for in [Operation::Create, Operation::Get] {
        for how in ["ledger", "run", "run alone"] {
            let (server, _, certificates) = started(&IGNORES_NAMES);
            owned_by_others(&server, &certificates);
            let before = server.state().live();
            let name = format!("every-{waits_for:?}-{}", how.replace(' ', "-"));
            let directory = Directory::new(&name);
            server.lose(waits_for, Fault::Hold);
            let mut child = command(&server, &certificates, &directory.0)
                .args(["--run", "ab12cd34"])
                .spawn()
                .unwrap();
            until_lost(&server, &mut child);
            child.kill().unwrap();
            child.wait().unwrap();

            let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
            let mut command = command(&server, &certificates, &directory.0);
            command.arg("--cleanup");
            if how != "ledger" {
                command.args(["--run", "ab12cd34"]);
            }
            if how == "run alone" {
                fs::remove_file(&ledger).unwrap();
            }
            let output = command.output().unwrap();
            let said = String::from_utf8_lossy(&output.stderr).into_owned();
            let what = format!("{waits_for:?}, {how}: {said}");
            assert!(server.untouched(&before));
            // Its identifier is known only from the ledger, and only after
            // the answer to Create; with `--run`, the names the ledger does
            // not have cannot be looked for either.
            let known = waits_for == Operation::Get && how != "run alone";
            let left = usize::from(!known);
            assert_eq!(server.state().live().len(), before.len() + left, "{what}");
            let done = waits_for == Operation::Get && how == "ledger";
            assert_eq!(output.status.code(), Some(i32::from(!done)), "{what}");
            if !done {
                let reason = "does not look for objects by their Name";
                assert!(said.contains(reason), "{what}");
            }
            assert!(!said.contains("the probe's own"), "{what}");
        }
    }
}

/// *Locate* gives an object with another name: it is not touched, whether
/// the server says its name or refuses to. The probe's own, whose Create
/// was not answered, is destroyed only if its name is read. A server that
/// gives many is not asked for the name of each.
#[test]
fn an_object_that_is_not_proved_to_be_of_the_probe() {
    let another = "kmipkit-probe-ab12cd34-1 of somebody else";
    for (refused, foreign, destroyed) in [(false, 1, true), (true, 1, false), (false, 9, false)] {
        let mut deviations = vec![Deviation::LocateByPrefix, Deviation::ActiveKeys];
        if refused {
            deviations.push(Deviation::NamesRefused);
        }
        let (server, options, certificates) = started(&deviations);
        let names: Vec<String> = (0..foreign).map(|n| format!("{another} {n}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        server.create(&certificates, &names);
        let before = server.state().live();
        server.lose(Operation::Create, Fault::Drop);
        let probe = kmipkit_probe::run(&options);
        assert!(server.lost());
        assert!(server.untouched(&before));
        let left = usize::from(!destroyed);
        assert_eq!(server.state().live().len(), before.len() + left);
        assert_eq!(probe.objects.len(), usize::from(destroyed));
        let said = probe.problems.join("\n");
        assert!(!said.contains("the probe's own"), "{said}");
        if destroyed {
            assert_eq!(probe.exit, Exit::Done, "{said}");
        } else {
            assert_eq!(probe.exit, Exit::Failed);
            assert!(said.contains("they were not touched"), "{said}");
        }
        let asked = server.asked_for(Operation::GetAttributes);
        let of_others = asked.iter().filter(|id| {
            let start = format!("{id}:");
            before.iter().any(|object| object.starts_with(&start))
        });
        assert!(of_others.count() <= 4, "{asked:?}");
    }
}

/// The server has two objects with the name of the run's: one is of another
/// run with the same identifier, or of a proxy that sent the Create again.
/// The one the server answered for is destroyed, and the other is said; if
/// there was no answer, neither is touched, also when *Locate* gives only one
/// of them at a time, whether or not it says that there are two.
#[test]
fn another_object_with_the_name_of_the_run() {
    for how in [
        "answered",
        "lost",
        "lost, one given",
        "lost, one in each page",
        "lost, the same again",
    ] {
        let (server, options, certificates) = started(Deviation::COSMIAN);
        server.state().repeats_names = true;
        server.create(&certificates, &["kmipkit-probe-ab12cd34-1"]);
        let before = server.state().live();
        if how != "answered" {
            server.lose(Operation::Create, Fault::Drop);
        }
        if how.contains(", ") {
            server.state().longest_page = 1;
        }
        if how == "lost, one given" {
            server.state().furthest = 1;
        } else if how.contains(", ") {
            server.state().says_located_items = false;
        }
        server.state().ignores_offset_items = how == "lost, the same again";
        let probe = kmipkit_probe::run(&options);
        assert!(server.untouched(&before), "{how}: {}", probe.report);
        let left = server.state().live().len() - before.len();
        assert_eq!(left, usize::from(how != "answered"), "{how}");
        assert_eq!(probe.objects.len(), 1 - left, "{how}");
        assert_eq!(probe.exit, Exit::Failed, "{how}");
        let said = probe.problems.join("\n");
        assert!(said.contains("kmipkit-probe-ab12cd34-1"), "{how}: {said}");
        assert!(said.contains("touched"), "{how}: {said}");
    }
}

/// The answer to Create Key Pair gives as the private key an object of
/// another type that has the very name asked for: refused once for its type,
/// it is not taken later for its name. The key really made is found.
#[test]
fn an_object_refused_once_is_not_found_by_its_name() {
    let (server, mut options, certificates) = started(&[
        Deviation::KeyPairNamesAnother,
        Deviation::ReadableAttributes,
    ]);
    server.create(&certificates, &["kmipkit-probe-ab12cd34-2"]);
    let before = server.state().live();
    options.vendor = Some("cosmian".into());
    let probe = kmipkit_probe::run(&options);
    assert!(server.untouched(&before), "{}", probe.report);
    assert_eq!(server.state().live(), before, "{}", probe.report);
}

/// What the server says of an object of a ledger has to prove that it is the
/// probe's: with no type, or with a name or a type that cannot be read, it is
/// not touched.
#[test]
fn a_ledger_needs_the_whole_proof() {
    use kmipkit::spec::Tag;
    for (hides, garbles) in [
        (vec![], vec![]),
        (vec![Tag::ObjectType], vec![]),
        (vec![], vec![Tag::ObjectType]),
        (vec![Tag::Name], vec![]),
        (vec![], vec![Tag::Name]),
    ] {
        let proved = hides.is_empty() && garbles.is_empty();
        let what = format!("{hides:?} {garbles:?}");
        let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
        server.create(&certificates, &["kmipkit-probe-ab12cd34-1"]);
        let before = server.state().live();
        server.state().hides = hides;
        server.state().garbles = garbles;
        let name = "kmipkit-probe-ab12cd34-1";
        let id = first_of(&before);
        let lines = format!("name {name}\nobject {name} SymmetricKey \"{id}\"\n");
        let directory = Directory::new("proof");
        let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        private(&ledger, &ledger_of(&server, &lines));
        let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
        assert_eq!(code, Some(i32::from(!proved)), "{what}: {said}");
        assert_eq!(server.untouched(&before), !proved, "{what}: {said}");
        let text = fs::read_to_string(&ledger).unwrap();
        assert_eq!(text.ends_with("clean\n"), proved, "{what}");
    }
}

/// A certificate made over HTTPS is destroyed there, and not over TLS, where
/// the key pair is; and where HTTPS is another server nothing is certified,
/// since the key pair is not there.
#[test]
fn each_port_may_be_another_server() {
    let channels = || {
        use kmipkit_probe::Channel::{JsonHttps, TtlvTls};
        vec![TtlvTls, JsonHttps]
    };
    let (one, mut options, certificates) = started(&[Deviation::ReadableAttributes]);
    options.channels = channels();
    options.vendor = Some("cosmian".into());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    assert!(one.state().live().is_empty(), "{}", probe.report);
    let over_https = |line: &&str| line.contains("JSON/HTTPS") && line.contains("| Destroy (");
    // One for each version and each form of the items.
    assert_eq!(probe.report.lines().filter(over_https).count(), 4);

    let other = Deviant::start(&certificates, &[Deviation::ReadableAttributes]);
    owned_by_others(&other, &certificates);
    let before = other.state().live();
    options.https_port = other.https_port;
    let probe = kmipkit_probe::run(&options);
    let outcome = outcome(&probe, "extension_names");
    assert!(
        matches!(outcome, Outcome::NotProbed(why) if why.contains("is not known to be there")),
        "{outcome:?}"
    );
    assert!(other.untouched(&before) && other.state().live() == before);
    assert!(!other.operations().contains(&Operation::Certify));
    assert!(one.state().live().is_empty(), "{}", probe.report);
}

/// The server refuses Destroy for another reason than the state of the key,
/// which is not active: it is not revoked, and is said to be left.
#[test]
fn a_destroy_refused_is_not_followed_by_a_revoke() {
    let (server, options, _) = started(&[Deviation::ReadableAttributes]);
    server.state().refuses = vec![Operation::Destroy];
    let probe = kmipkit_probe::run(&options);
    assert!(!server.operations().contains(&Operation::Revoke));
    assert!(matches!(probe.objects[0].remains, Remains::Left(_)));
    assert_eq!(probe.exit, Exit::Failed);
}

/// The answer to Destroy does not come, and the run is told to stop then: the
/// server is asked what became of the key before anything else is done to it,
/// and whoever asked for the stop is told.
#[test]
fn a_stop_while_it_destroys() {
    let (server, mut options, _) = started(&[Deviation::ReadableAttributes]);
    options.tls = options.tls.timeout(Some(Duration::from_secs(1)));
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    server.lose(Operation::Destroy, Fault::Hold);
    let waits = server.clone();
    let waiting = thread::spawn(move || {
        while !waits.lost() {
            thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::SeqCst);
    });
    let probe = kmipkit_probe::run(&options);
    waiting.join().unwrap();
    assert!(probe.stopped && probe.profile.is_none());
    assert_eq!(probe.exit, Exit::Failed);
    assert!(matches!(
        probe.objects[0].remains,
        Remains::DestroyedRecord(_)
    ));
    let operations = server.operations();
    let count = |operation| operations.iter().filter(|o| **o == operation).count();
    assert_eq!(
        (count(Operation::Destroy), count(Operation::Revoke)),
        (1, 0),
        "{}",
        probe.report
    );
}

/// The search by name after the cleanup does not get an answer: it is not
/// known whether something is left, and the ledger does not say it is clean.
#[test]
fn a_search_that_is_not_answered() {
    let (server, mut options, _) = started(&[Deviation::ReadableAttributes]);
    let directory = Directory::new("search");
    let ledger = directory.0.join("a.ledger");
    options.ledger = Some(ledger.clone());
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    let loses = server.clone();
    ends_early(
        move || {
            stop.store(true, Ordering::SeqCst);
            loses.lose(Operation::Locate, Fault::Drop);
        },
        &mut options,
    );
    let probe = kmipkit_probe::run(&options);
    assert!(server.lost());
    assert_eq!(probe.lost.len(), 1, "{}", probe.report);
    let text = fs::read_to_string(&ledger).unwrap();
    assert!(!text.contains("clean"), "{text}");
}

/// Options that say to change nothing, or to play a transcript back, clean up
/// nothing: the server is asked nothing, and the ledger is as it was. A run
/// played back writes none.
#[test]
fn a_cleanup_that_may_not_destroy() {
    let directory = Directory::new("may-not");
    let replay = || Some(kmipkit_probe::Transcript::default());
    for read_only in [true, false] {
        let (server, mut options, certificates) = started(&[Deviation::ReadableAttributes]);
        server.create(&certificates, &["kmipkit-probe-ab12cd34-1"]);
        let asked = server.operations().len();
        let ledger = directory.0.join("a.ledger");
        let text = ledger_of(&server, "name kmipkit-probe-ab12cd34-1\n");
        private(&ledger, &text);
        options.ledger = Some(ledger.clone());
        options.run_id = None;
        options.read_only = read_only;
        options.replay = if read_only { None } else { replay() };
        let done = kmipkit_probe::cleanup_run(&options).unwrap();
        assert_eq!(done.exit, Exit::Failed);
        assert_eq!(server.operations().len(), asked);
        assert_eq!(fs::read_to_string(&ledger).unwrap(), text);
    }
    let (_server, mut options, _) = started(&[]);
    let ledger = directory.0.join("played.ledger");
    options.ledger = Some(ledger.clone());
    options.replay = replay();
    let probe = kmipkit_probe::run(&options);
    assert!(probe.replay_mismatch.is_some() && !ledger.exists());
    assert!(probe.exit == Exit::Failed && probe.profile.is_none());
}

/// A key has the identifier the probe asks for as one nobody has: nothing but
/// its State is asked of it, and nothing is measured.
#[test]
fn an_identifier_that_somebody_has() {
    for read_only in [true, false] {
        let (server, mut options, certificates) = started(&[Deviation::ReadableAttributes]);
        server.create(&certificates, &["backups"]);
        let id = first_of(&server.state().live());
        server.state().renumber(&id, "kmipkit-probe-ab12cd34-0");
        options.read_only = read_only;
        let probe = kmipkit_probe::run(&options);
        assert_eq!(probe.exit, Exit::Failed);
        let said = probe.problems.join("\n");
        assert!(said.contains("give another --run"), "{said}");
        for operation in [Operation::Get, Operation::Encrypt, Operation::ObtainLease] {
            assert!(!server.operations().contains(&operation), "{operation:?}");
        }
    }
}

/// XML needs two settings that JSON takes one by one and not together: no
/// profile has them both without a person.
#[test]
fn settings_that_do_not_work_together() {
    let deviations = [
        Deviation::HexadecimalNotTogether,
        Deviation::ReadableAttributes,
    ];
    let (_server, options, _) = started(&deviations);
    let probe = kmipkit_probe::run(&options);
    for setting in ["tag_names", "enumeration_names"] {
        let outcome = outcome(&probe, setting);
        assert!(
            matches!(outcome, Outcome::Conflict(_)),
            "{setting}: {}",
            probe.report
        );
    }
    assert_eq!(probe.exit, Exit::NeedsPerson);
}

/// JSON is read only in an older version than TTLV, and in another form: it
/// is found. And without TTLV, the forms without which it answers nothing are
/// in the profile.
#[test]
fn a_channel_that_is_hard_to_open() {
    use kmipkit_probe::Channel;
    let deviations = [
        Deviation::OldText,
        Deviation::StructureTypes,
        Deviation::ReadableAttributes,
    ];
    for channels in [
        vec![Channel::TtlvTls, Channel::JsonHttps],
        vec![Channel::JsonHttps],
    ] {
        let (_server, mut options, _) = started(&deviations);
        options.channels = channels.clone();
        let probe = kmipkit_probe::run(&options);
        assert_eq!(
            needs(&probe),
            [("structure_types", "written")],
            "{channels:?}: {}",
            probe.report
        );
        let profile = probe.profile.expect("a profile");
        assert!(profile.contains("JSON/HTTPS (KMIP 2.0)"), "{profile}");
    }
}

/// The first of two requests in one message fails: the answer to the second
/// does not stand for both.
#[test]
fn the_first_of_two_that_fails() {
    let (server, mut options, _) = started(&[Deviation::ReadableAttributes]);
    server.state().refuses = vec![Operation::Locate];
    options.read_only = true;
    let probe = kmipkit_probe::run(&options);
    let lines = probe.report.lines();
    let mut pairs = lines.filter(|line| line.contains("| Locate (a Name) and Get Attributes"));
    let line = pairs.next().expect("it was asked");
    assert!(line.contains("Permission Denied"), "{line}");
}

/// Two tables of one product, each of its versions: the report compares with
/// that of the version measured.
#[test]
fn the_profile_of_the_version_is_compared() {
    for version in ["1.0.0", "2.0.0"] {
        kmipkit::profiles::load_str(&format!(
            "format: 1\nproduct: Twice KMS\nversions: [{version}]\nsource: a test\nsettings: []\n"
        ))
        .unwrap();
    }
    let (server, mut options, _) = started(&[Deviation::ReadableAttributes]);
    server.state().identity("acme", "Twice KMS", "2.0.0");
    options.read_only = true;
    let probe = kmipkit_probe::run(&options);
    let compared = "The library has a profile for this server (Twice KMS 2.0.0, loaded)";
    assert!(probe.report.contains(compared), "{}", probe.report);
    // By its name too, as the library finds it.
    options.product = Some("twice_kms".into());
    let probe = kmipkit_probe::run(&options);
    assert!(probe.report.contains(compared), "{}", probe.report);
}

/// A ledger is for the server of its run: at another, the same identifier
/// may be somebody's. And at the same one, an identifier whose object has
/// now another name is not the probe's.
#[test]
fn a_ledger_whose_identifiers_are_of_others() {
    let (server, _, certificates) = started(&[Deviation::ActiveKeys]);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    let here = ledger_of(
        &server,
        &format!(
            "name kmipkit-probe-ab12cd34-1\n\
             object kmipkit-probe-ab12cd34-1 SymmetricKey \"{}\"\n",
            first_of(&before)
        ),
    );
    let port = server.tls_port.to_string();
    for (text, reason) in [
        (here.clone(), "it has another name"),
        (here.replace(&port, "5696"), "against another server"),
        (here.replace("/kmip", "/other"), "against another server"),
        (here.replace("localhost", "kms"), "against another server"),
    ] {
        let directory = Directory::new("of-others");
        let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        private(&ledger, &text);
        let output = command(&server, &certificates, &directory.0)
            .arg("--cleanup")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(server.untouched(&before));
        assert_eq!(server.state().live(), before);
        assert_eq!(output.status.code(), Some(1), "{said}");
        assert!(said.contains(reason), "{said}");
        // It is still to be done.
        assert_eq!(fs::read_to_string(&ledger).unwrap(), text);
    }
}

/// No object is made that the ledger does not have first: not when the
/// file cannot be made, nor when one is there already (it may list objects
/// that are left), nor when it is lost while the run goes on.
#[test]
fn no_ledger_no_object() {
    for how in ["no directory", "there already", "lost"] {
        let (server, mut options, _) = started(&[Deviation::ReadableAttributes]);
        let directory = Directory::new(&format!("ledger-{}", how.replace(' ', "-")));
        let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        options.ledger = Some(match how {
            "no directory" => directory.0.join("none").join("a.ledger"),
            _ => ledger.clone(),
        });
        if how == "there already" {
            fs::write(&ledger, "the ledger of a run that was killed").unwrap();
        }
        if how == "lost" {
            let ledger = ledger.clone();
            options.progress = Some(Progress::new(move |_, what| {
                // Before the name of the key is written, and not after.
                if what.starts_with("Discover Versions") || what.starts_with("Query") {
                    let _ = fs::remove_file(&ledger);
                }
            }));
        }
        let probe = kmipkit_probe::run(&options);
        let operations = server.operations();
        assert!(!operations.contains(&Operation::Create), "{how}");
        assert_eq!(server.state().stored(), 0, "{how}");
        assert_eq!(probe.exit, Exit::Failed, "{how}");
        let said = probe.problems.join("\n");
        assert!(said.contains("cannot write the ledger"), "{how}: {said}");
        if how == "there already" {
            let text = fs::read_to_string(&ledger).unwrap();
            assert_eq!(text, "the ledger of a run that was killed");
        }
    }
}

/// The ledger of a run of the command killed against `server`, with `lines`
/// after its header.
fn ledger_of(server: &Deviant, lines: &str) -> String {
    let (tls, https) = (server.tls_port, server.https_port);
    format!(
        "kmipkit-probe ledger 2\nrun ab12cd34\nserver {{\"host\":\"{HOST}\",\
         \"https_path\":\"/kmip\",\"https_port\":{https},\"server_name\":\"localhost\",\
         \"tls_port\":{tls}}}\n{lines}"
    )
}

/// Writes `text` in the file `path`, its owner's alone, as a ledger is.
fn private(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// `--cleanup` with `arguments` in `directory`: its exit code, and what it
/// said on both outputs.
fn cleaned(
    server: &Deviant,
    certificates: &Certificates,
    directory: &Path,
    arguments: &[&str],
) -> (Option<i32>, String) {
    let output = command(server, certificates, directory)
        .arg("--cleanup")
        .args(arguments)
        .output()
        .unwrap();
    let mut said = String::from_utf8_lossy(&output.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.code(), said)
}

/// The identifier of the first object of `before` ([`FakeServer::live`]).
fn first_of(before: &[String]) -> String {
    before[0].split(':').next().unwrap().to_string()
}

/// The answer to a request that makes an object names one that was there
/// before: only its Name and its type are asked for. It is not activated,
/// certified, read, revoked or destroyed, and the run says it is not its
/// own. The object really made is found by its name where the server looks
/// by it.
#[test]
fn an_answer_that_names_an_object_of_others() {
    for deviation in [
        Deviation::CreateNamesAnother,
        Deviation::KeyPairNamesAnother,
        Deviation::CertifyNamesAnother,
    ] {
        for nameless in [false, true] {
            let mut deviations = Deviation::COSMIAN.to_vec();
            deviations.push(deviation);
            if nameless {
                deviations.push(Deviation::LocateIgnoresNames);
            }
            let (server, mut options, certificates) = started(&deviations);
            owned_by_others(&server, &certificates);
            let before = server.state().live();
            options.vendor = Some("cosmian".into());
            let probe = kmipkit_probe::run(&options);
            let what = format!("{deviation:?}, {nameless}: {}", probe.report);
            assert!(server.untouched(&before), "{what}");
            let id = first_of(&before);
            for operation in [Operation::Activate, Operation::Certify, Operation::Get] {
                let asked = server.asked_for(operation);
                assert!(!asked.contains(&id), "{operation:?}, {what}");
            }
            assert!(
                probe.objects.iter().all(|object| object.made.id != id),
                "{what}"
            );
            let left = server.state().live().len() - before.len();
            if left > 0 {
                assert_eq!(probe.exit, Exit::Failed, "{what}");
                assert!(!probe.lost.is_empty(), "{what}");
            }
            assert!(what.contains("another object's"), "{what}");
        }
    }
}

/// `--cleanup` destroys what the ledger lists only if the server says now
/// that it has the name the ledger has: not when the server refuses to say
/// it, nor when the object has none, nor when it is another kind of object.
#[test]
fn a_ledger_whose_objects_cannot_be_proved() {
    let name = "kmipkit-probe-ab12cd34-1";
    for (how, deviations, named, kind) in [
        (
            "refused",
            vec![Deviation::NamesRefused],
            name,
            "SymmetricKey",
        ),
        ("no-name", vec![], "", "SymmetricKey"),
        ("no-name-certificate", vec![], "", "Certificate"),
        ("another-type", vec![], name, "PrivateKey"),
    ] {
        let (server, _, certificates) = started(&deviations);
        server.create(&certificates, &[named]);
        let before = server.state().live();
        let id = first_of(&before);
        let directory = Directory::new(&format!("unproved-{how}"));
        let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        let text = ledger_of(
            &server,
            &format!(
                "name kmipkit-probe-ab12cd34-1\n\
                 object kmipkit-probe-ab12cd34-1 {kind} \"{id}\"\n"
            ),
        );
        private(&ledger, &text);
        let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
        assert!(server.untouched(&before), "{said}");
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains("kmipkit-probe-ab12cd34-1"), "{said}");
        assert!(said.contains("not touched"), "{said}");
    }
}

/// The server does not destroy the key, does not give it (it cannot be
/// exported) and says no State: the key is there and can be used, which is
/// not the record of a destroyed one.
#[test]
fn a_key_that_was_not_destroyed_is_left() {
    let (server, options, _) = started(&[
        Deviation::ReadableAttributes,
        Deviation::DestroyRefused,
        Deviation::GetRefused,
        Deviation::NoStates,
    ]);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(server.state().stored(), 1);
    let remains = &probe.objects[0].remains;
    assert!(matches!(remains, Remains::Left(_)), "{remains:?}");
    assert_eq!(probe.exit, Exit::Failed);
}

/// A directory without a ledger: nothing was cleaned up, and the command
/// does not say it was.
#[test]
fn a_cleanup_without_a_ledger() {
    let (server, _, certificates) = started(&[]);
    let directory = Directory::new("no-ledger");
    let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("no ledger"), "{said}");
}

/// Four runs left an object, and the ledger of one is not one: that does not
/// keep the others from their cleanup, and the command says it failed.
#[test]
fn a_ledger_that_fails_does_not_stop_the_others() {
    let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
    let directory = Directory::new("several");
    let runs = ["aa", "bb", "cc", "dd"];
    for run in runs {
        server.create(&certificates, &[&format!("kmipkit-probe-{run}-1")]);
        let text = ledger_of(&server, &format!("name kmipkit-probe-{run}-1\n"));
        let text = match run {
            "aa" => "not a ledger".to_string(),
            _ => text.replace("ab12cd34", run),
        };
        let name = format!("kmipkit-probe-{run}.ledger");
        private(&directory.0.join(name), &text);
    }
    // A report that is there, which is not written over.
    let report = directory.0.join("kmipkit-probe-bb-cleanup.md");
    fs::write(&report, "of before").unwrap();
    let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
    assert_eq!(fs::read_to_string(&report).unwrap(), "of before");
    assert!(
        report
            .with_file_name("kmipkit-probe-bb-cleanup-2.md")
            .exists()
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("not a ledger"), "{said}");
    let live = server.state().live();
    assert_eq!(live.len(), 1, "{said}");
    assert!(live[0].contains("kmipkit-probe-aa-1"), "{live:?}");
}

/// `--run` and a directory that is not there yet: it is made, for the
/// report.
#[test]
fn a_cleanup_of_a_run_in_a_new_directory() {
    let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
    server.create(&certificates, &["kmipkit-probe-ab12cd34-1"]);
    let directory = Directory::new("new");
    let out = directory.0.join("a").join("b");
    let out = out.to_str().unwrap();
    let arguments = ["--run", "ab12cd34", "--out", out];
    let (code, said) = cleaned(&server, &certificates, &directory.0, &arguments);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(server.state().stored(), 0);
    assert!(
        Path::new(out)
            .join("kmipkit-probe-ab12cd34-cleanup.md")
            .exists()
    );
}

/// Two runs in one directory: the profile and the report of the first are
/// as they were.
#[test]
fn a_second_run_keeps_the_files_of_the_first() {
    let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
    let directory = Directory::new("twice");
    let files = || {
        let mut files: Vec<(String, String)> = fs::read_dir(&directory.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.to_string_lossy().into_owned();
                name.ends_with(".md") || name.ends_with(".yaml")
            })
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, fs::read_to_string(path).unwrap())
            })
            .collect();
        files.sort();
        files
    };
    let run = |id: &str| {
        let output = command(&server, &certificates, &directory.0)
            .args(["--read-only", "--run", id, "--product-version", "5.30.0"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(0), "{said}");
    };
    run("first");
    let first = files();
    assert_eq!(first.len(), 2);
    run("second");
    let both = files();
    assert_eq!(both.len(), 4);
    for file in &first {
        assert!(both.contains(file), "{}", file.0);
    }
    let names: Vec<&str> = both.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "cosmian-kms-5.30.0-2-profile.yaml",
            "cosmian-kms-5.30.0-2-report.md",
            "cosmian-kms-5.30.0-profile.yaml",
            "cosmian-kms-5.30.0-report.md",
        ]
    );
}

/// A run killed at a server that reads JSON only in forms that are not the
/// standard's: its cleanup reaches it.
#[test]
fn a_cleanup_where_the_standard_forms_are_not_read() {
    let (server, _, certificates) = started(&[
        Deviation::TagsInHexadecimal,
        Deviation::StructureTypes,
        Deviation::ReadableAttributes,
    ]);
    let directory = Directory::new("json-only");
    server.lose(Operation::Get, Fault::Hold);
    let json = ["--transports", "json-https"];
    let mut child = command(&server, &certificates, &directory.0)
        .args(json)
        .spawn()
        .unwrap();
    // Killed once its key is there and its Get waits for the answer: a run
    // killed before would leave that fault to the Get of the cleanup.
    until_lost(&server, &mut child);
    child.kill().unwrap();
    child.wait().unwrap();
    let (code, said) = cleaned(&server, &certificates, &directory.0, &json);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(server.state().stored(), 0);
}

/// The reports cannot be written: every run is cleaned up, and the command
/// says it failed.
#[cfg(unix)]
#[test]
fn a_report_that_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt as _;
    let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
    let directory = Directory::new("read-only-directory");
    // Where the certificates of the command are.
    let files = Directory::new("read-only-files");
    for run in ["aa", "bb"] {
        server.create(&certificates, &[&format!("kmipkit-probe-{run}-1")]);
        let text = ledger_of(&server, &format!("name kmipkit-probe-{run}-1\n"));
        let name = format!("kmipkit-probe-{run}.ledger");
        private(&directory.0.join(name), &text.replace("ab12cd34", run));
    }
    let mode = |mode| fs::set_permissions(&directory.0, fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    let out = directory.0.to_str().unwrap();
    let (code, said) = cleaned(&server, &certificates, &files.0, &["--out", out]);
    mode(0o700).unwrap();
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(server.state().stored(), 0, "{said}");
    assert!(said.contains("-cleanup.md"), "{said}");
}

/// A ledger that others can write, or that is not where its run wrote it, is
/// not read.
#[test]
fn a_ledger_that_is_not_as_its_run_left_it() {
    let (server, _, certificates) = started(&[]);
    let text = ledger_of(&server, "name kmipkit-probe-ab12cd34-1\n");
    let directory = Directory::new("renamed");
    let ledger = directory.0.join("kmipkit-probe-other.ledger");
    private(&ledger, &text);
    let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("the ledger of the run ab12cd34"), "{said}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let own = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        fs::rename(&ledger, &own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o666)).unwrap();
        for arguments in [&[] as &[&str], &["--run", "ab12cd34"]] {
            let (code, said) = cleaned(&server, &certificates, &directory.0, arguments);
            assert_eq!(code, Some(1), "{said}");
            assert!(said.contains("others than its owner"), "{said}");
        }
    }
    assert!(!server.operations().contains(&Operation::Locate));
}

/// The certificates of a run that was killed at a server that keeps no name
/// of them, as Cosmian KMS does not: each is proved by the subject the probe
/// gave it. One with the subject of another is not touched.
#[test]
fn a_cleanup_of_certificates_without_names() {
    for swapped in [false, true] {
        let (server, _, certificates) = started(Deviation::COSMIAN);
        owned_by_others(&server, &certificates);
        let before = server.state().live();
        let directory = Directory::new(&format!("certificates-{swapped}"));
        // Killed at the first Destroy of its cleanup.
        server.lose(Operation::Destroy, Fault::Hold);
        let mut child = command(&server, &certificates, &directory.0)
            .args(["--vendor", "cosmian", "--run", "ab12cd34"])
            .spawn()
            .unwrap();
        until_lost(&server, &mut child);
        child.kill().unwrap();
        child.wait().unwrap();
        let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
        if swapped {
            let text = fs::read_to_string(&ledger).unwrap();
            // The identifiers of the two certificates, exchanged.
            let id = |n: usize| {
                let start = format!("object kmipkit-probe-ab12cd34-{n} Certificate ");
                let mut lines = text.lines();
                lines.find_map(|line| line.strip_prefix(&start)).unwrap()
            };
            let (first, second) = (id(4), id(6));
            let text = text.replace(first, "FIRST").replace(second, first);
            private(&ledger, &text.replace("FIRST", second));
        }
        let (code, said) = cleaned(&server, &certificates, &directory.0, &[]);
        assert!(server.untouched(&before), "{said}");
        let left = server.state().live().len() - before.len();
        if swapped {
            assert_eq!((code, left), (Some(1), 2), "{said}");
            assert!(said.contains("not the subject the probe gives"), "{said}");
        } else {
            assert_eq!((code, left), (Some(0), 0), "{said}");
        }
    }
}

/// Every answer is about another object than its request (the server acts on
/// the one that was named): the client refuses each, so what an answer says
/// of another object is never taken for what the server says of the probe's.
#[test]
fn an_answer_about_another_object() {
    let certificates = Certificates::new();
    let server = servers::serve_other_identifier(&certificates);
    let mut options = Options::new(HOST);
    options.tls_port = server.port;
    options.channels = vec![kmipkit_probe::Channel::TtlvTls];
    options.tls = tls(&certificates);
    options.run_id = Some("ab12cd34".into());
    options.product = Some("Fake".into());
    options.product_version = Some("1.0.0".into());
    options.product_vendor = Some("KMIPKit".into());
    let probe = kmipkit_probe::run(&options);
    let asked = |what: &str| {
        let line = probe.report.lines().find(|line| line.contains(what));
        line.unwrap_or_else(|| panic!("{what}: {}", probe.report))
    };
    for what in [
        "Get Attributes (the object Create answered",
        "Get Attributes (the probe's own key",
        "| Destroy (",
    ] {
        let line = asked(what);
        assert!(
            line.contains("the server's answer is about the object"),
            "{line}"
        );
    }
    // Nor is its state after: Get gives nothing, and that is what is said.
    assert!(matches!(probe.objects[0].remains, Remains::Unusable(_)));
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

/// A server that closes the connection after each answer: with a connection for
/// each request, nothing is measured as failed.
#[test]
fn a_server_that_closes_after_its_answer() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 1);
    let mut options = Options::new(HOST);
    options.tls_port = server.port;
    options.channels = vec![kmipkit_probe::Channel::TtlvTls];
    options.tls = tls(&certificates);
    options.product = Some("Fake".into());
    options.product_version = Some("1.0.0".into());
    options.product_vendor = Some("KMIPKit".into());
    let failed = |options: &Options| {
        let report = kmipkit_probe::run(options).report;
        report.matches("connection failed").count()
    };
    assert_ne!(failed(&options), 0);
    options.per_request = true;
    assert_eq!(failed(&options), 0);
}

/// The run is told to stop while the items of the vendor are measured: what
/// was not measured is not said to fail, and no name is asked for after.
#[test]
fn a_run_stopped_while_it_certifies() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    options.vendor = Some("cosmian".into());
    let directory = Directory::new("certifies");
    let ledger = directory.0.join("a.ledger");
    options.ledger = Some(ledger.clone());
    let count = std::sync::atomic::AtomicUsize::new(0);
    options.progress = Some(Progress::new(move |_, what| {
        if what.starts_with("Certify") && count.fetch_add(1, Ordering::SeqCst) == 1 {
            stop.store(true, Ordering::SeqCst);
        }
    }));
    let probe = kmipkit_probe::run(&options);
    assert_eq!(server.state().live(), before, "{}", probe.report);
    let outcome = outcome(&probe, "extension_names");
    assert!(matches!(outcome, Outcome::NotProbed(_)), "{outcome:?}");
    // The key, the pair, the control and the one it was about to ask for.
    let text = fs::read_to_string(&ledger).unwrap();
    assert_eq!(text.matches("\nname ").count(), 5, "{text}");
    assert!(text.ends_with("clean\n"), "{text}");
}

/// The run is told to stop before the items of the vendor are measured, or
/// while the pair is activated: nothing more is asked, nor said to be.
#[test]
fn a_run_stopped_before_it_certifies() {
    for (at, names) in [("Get Attributes (the probe's own key", 1), ("Activate", 3)] {
        let (_server, mut options, _certificates) = started(Deviation::COSMIAN);
        let stop = Arc::new(AtomicBool::new(false));
        options.stop = Some(Arc::clone(&stop));
        options.vendor = Some("cosmian".into());
        let directory = Directory::new(&format!("before-{names}"));
        let ledger = directory.0.join("a.ledger");
        options.ledger = Some(ledger.clone());
        options.progress = Some(Progress::new(move |_, what| {
            if what.starts_with(at) {
                stop.store(true, Ordering::SeqCst);
            }
        }));
        let probe = kmipkit_probe::run(&options);
        let interrupted = Outcome::NotProbed("the run was interrupted".into());
        assert_eq!(outcome(&probe, "extension_names"), &interrupted, "{at}");
        let text = fs::read_to_string(&ledger).unwrap();
        assert_eq!(text.matches("\nname ").count(), names, "{at}: {text}");
        // The one it was about to send.
        let unsent = probe.report.matches("| standard | not sent:").count();
        assert_eq!(unsent, 1, "{at}: {}", probe.report);
    }
}

/// A cleanup reads the names of the vendor it is told, as a run does.
#[test]
fn a_cleanup_takes_the_vendor() {
    let (server, mut options, _certificates) = started(&[]);
    options.vendor = Some("acme".into());
    let done = kmipkit_probe::cleanup_run(&options).unwrap();
    assert_eq!(done.exit, Exit::Failed);
    assert!(
        done.problems[0].contains("vendor acme"),
        "{:?}",
        done.problems
    );
    assert!(server.operations().is_empty());
}

/// The transcript of a run is its owner's alone, and is not written over
/// another file.
#[test]
fn a_transcript_is_a_new_file() {
    let (server, _, certificates) = started(&[Deviation::ReadableAttributes]);
    let directory = Directory::new("transcript");
    let path = directory.0.join("t.jsonl");
    let run = || {
        command(&server, &certificates, &directory.0)
            .args(["--read-only", "--transcript", path.to_str().unwrap()])
            .output()
            .unwrap()
    };
    let output = run();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{said}");
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.lines().count() > 10);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let asked = server.operations().len();
    let output = run();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("is there already"), "{said}");
    assert_eq!(server.operations().len(), asked);
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

/// Without TTLV there is nothing to compare with: a form of the items that
/// works shows that the server has them.
#[test]
fn extension_names_without_a_channel_in_ttlv() {
    let (server, mut options, certificates) = started(&[
        Deviation::JsonExtensionsByName,
        Deviation::NamelessCertificates,
        Deviation::ReadableAttributes,
    ]);
    owned_by_others(&server, &certificates);
    let before = server.state().live();
    options.channels = vec![kmipkit_probe::Channel::JsonHttps];
    options.vendor = Some("cosmian".into());
    let probe = kmipkit_probe::run(&options);
    let found = outcome(&probe, "extension_names");
    assert_eq!(*found, Outcome::Needs("by_name"), "{}", probe.report);
    assert_eq!(server.state().live(), before);
}

/// The run is told to stop when an answer could not be read strictly: the
/// request that reads it leniently is not sent, and shows nothing.
#[test]
fn a_lenient_reading_that_was_not_tried() {
    let deviations = [Deviation::LooseNames, Deviation::ReadableAttributes];
    let (_server, options, _certificates) = started(&deviations);
    let whole = kmipkit_probe::run(&options);
    let finding = |probe: &Probe| {
        let found = probe.findings.iter().find(|f| f.setting == "text_reading");
        found.unwrap().clone()
    };
    let found = finding(&whole);
    assert_eq!(found.outcome, Outcome::Needs("lenient"), "{}", whole.report);
    let strict = found.evidence[0];

    let (_server, mut options, _certificates) = started(&deviations);
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    options.progress = Some(Progress::new(move |number, _| {
        if number == strict {
            stop.store(true, Ordering::SeqCst);
        }
    }));
    let probe = kmipkit_probe::run(&options);
    let found = finding(&probe);
    assert!(!matches!(found.outcome, Outcome::Needs(_)), "{found:?}");
}

/// What a server says of itself may be long, or have what a line of the
/// profile cannot: the profile is valid, and says no name that is not the
/// server's.
#[test]
fn a_server_with_odd_names() {
    let long = "x".repeat(70_000);
    let odd = "Odd\u{2028}\u{85}KMS\n\u{202e}\"#";
    for (name, vendor) in [
        (long.as_str(), "acme"),
        (odd, "ac\u{1b}[2Jme"),
        ("KMS", "acme"),
    ] {
        let (server, mut options, _certificates) = started(&[Deviation::ReadableAttributes]);
        server.state().identity(vendor, name, "1.2.3");
        options.read_only = true;
        options.command = "kmipkit-probe --out a\nb`c".into();
        let probe = kmipkit_probe::run(&options);
        let profile = probe.profile.unwrap();
        kmipkit::profiles::validate(&profile).unwrap();
        assert!(profile.len() < 10_000, "{}", profile.len());
        let odd = |c: char| c.is_control() && c != '\n' || "\u{2028}\u{202e}".contains(c);
        assert!(!profile.contains(odd), "{profile:?}");
        assert_eq!(profile.contains("identifies:"), name == "KMS", "{profile}");
        let report = probe.report;
        assert!(
            report.contains("Command: `kmipkit-probe --out a b'c`"),
            "{report}"
        );
    }
}

/// A server that does not say what it is is not measured: the run fails,
/// says each thing that is missing and the option that gives it, and makes
/// nothing. With them it is measured, and the profile says who said it. A
/// name of spaces is no name.
#[test]
fn a_server_that_does_not_say_what_it_is() {
    let said = |vendor, name, version| {
        let (server, options, certificates) = started(&[Deviation::ReadableAttributes]);
        server.state().identity(vendor, name, version);
        (server, options, certificates)
    };
    for (vendor, name, version, missing) in [
        (
            "",
            "",
            "",
            &["--product", "--product-version", "--product-vendor"][..],
        ),
        ("Acme", "  ", "", &["--product", "--product-version"]),
        ("Acme", "Acme KMS", "8.50", &["--product-version"]),
        ("", "Acme KMS", "8.5.0", &["--product-vendor"]),
    ] {
        let (server, options, _certificates) = said(vendor, name, version);
        let probe = kmipkit_probe::run(&options);
        assert_eq!(probe.exit, Exit::Failed, "{:?}", probe.problems);
        assert!(probe.profile.is_none());
        assert!(probe.findings.is_empty() && probe.objects.is_empty());
        assert_eq!(
            probe.problems.len(),
            missing.len(),
            "{missing:?}: {:?}",
            probe.problems
        );
        for (problem, option) in probe.problems.iter().zip(missing) {
            assert!(problem.ends_with(option), "{option}: {problem}");
        }
        assert!(!server.operations().contains(&Operation::Create));
    }

    // Said by hand, or as the Product Name, it has the library's profile.
    let (server, mut options, _certificates) = said("cosmian", "", "");
    {
        let information = &mut server.state().server_information;
        information.get_or_insert_default().product_name = Some("Cosmian KMS".into());
    }
    options.product_version = Some("5.30.0".into());
    let probe = kmipkit_probe::run(&options);
    let compared = "The library has a profile for this server (Cosmian KMS 5.30.0";
    assert!(probe.report.contains(compared), "{}", probe.report);

    let (_server, mut options, _certificates) = said("Acme", "", "");
    options.product = Some("Acme KMS".into());
    options.product_version = Some("8.5.0".into());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    let profile = probe.profile.unwrap();
    assert!(profile.contains("product: \"Acme KMS\""), "{profile}");
    assert!(
        profile.contains("given by hand: the product (Acme KMS), its version (8.5.0)"),
        "{profile}"
    );
    // Its answer to Query could not find this profile again.
    assert!(!profile.contains("identifies:"), "{profile}");
}

/// What departs from KMIP and no setting changes is said, with where, and
/// does not change how the run ends.
#[test]
fn what_no_setting_changes() {
    let (_server, options, _certificates) = started(&[Deviation::LocateIgnoresNames]);
    let mut options = options;
    options.read_only = true;
    let probe = kmipkit_probe::run(&options);
    let deviating = |probe: &Probe| -> Vec<String> {
        let mut subjects: Vec<String> = probe
            .observations
            .iter()
            .filter(|seen| seen.verdict == Verdict::Deviates)
            .map(|seen| seen.subject.clone())
            .collect();
        subjects.dedup();
        subjects
    };
    // Only what there is an object for shows a name that is not looked at.
    assert_eq!(deviating(&probe), Vec::<String>::new(), "{}", probe.report);

    options.read_only = false;
    let probe = kmipkit_probe::run(&options);
    let found = deviating(&probe);
    assert_eq!(
        found,
        ["Locate by Name", "Attributes of an object"],
        "{}",
        probe.report
    );
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    assert!(probe.report.contains("**It departs from KMIP in:**"));
}

/// A stop asked at any moment, of a server slow to accept: what was asked
/// for is waited for, nothing more is measured, the key is destroyed, and
/// the run says that it was stopped.
#[test]
fn a_stop_at_any_moment() {
    let after = Duration::from_millis(100);
    for (moment, keys) in [
        ("before", 0),
        ("connecting", 0),
        ("creating", 1),
        ("twice", 1),
    ] {
        let (server, mut options, certificates) = started(&[Deviation::Slow]);
        owned_by_others(&server, &certificates);
        let before = server.state().live();
        let asked = server.operations().len();
        let stop = Arc::new(AtomicBool::new(moment == "before"));
        options.stop = Some(Arc::clone(&stop));
        let told = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stops = move |stop: &Arc<AtomicBool>, times: u32| {
            let stop = Arc::clone(stop);
            thread::spawn(move || {
                for _ in 0..times {
                    thread::sleep(after);
                    stop.store(true, Ordering::SeqCst);
                }
            });
        };
        if moment == "connecting" {
            stops(&stop, 1);
        }
        let (told_of, stop_at) = (Arc::clone(&told), Arc::clone(&stop));
        options.progress = Some(Progress::new(move |_, what| {
            told_of.lock().unwrap().push(what.to_string());
            if what.starts_with("Create ") && keys == 1 {
                stops(&stop_at, if moment == "twice" { 8 } else { 1 });
            }
        }));
        let probe = kmipkit_probe::run(&options);
        assert!(probe.stopped, "{moment}: {}", probe.report);
        assert_eq!(probe.exit, Exit::Failed, "{moment}");
        assert_eq!(probe.profile, None, "{moment}");
        assert_eq!(probe.objects.len(), keys, "{moment}");
        assert_eq!(server.state().live(), before, "{moment}");
        let told = told.lock().unwrap();
        match moment {
            "before" | "connecting" => {
                assert_eq!(server.operations().len(), asked, "{moment}");
                assert!(told.is_empty(), "{moment}: {told:?}");
            }
            // Nobody is told of what is not sent.
            _ => assert!(told.last().unwrap().starts_with("Create "), "{told:?}"),
        }
    }
    let (_server, options, _certificates) = started(&[Deviation::ReadableAttributes]);
    assert!(!kmipkit_probe::run(&options).stopped);
}

/// The options of TLS as what the connection is, and a wrong one refused by
/// its name before the run.
#[test]
fn the_options_of_tls_reach_the_connection() {
    use kmipkit::transport::tls::TlsTransport;
    use kmipkit_probe::options::{self, Command as Asked};
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let directory = Directory::new("tls");
    let write = |name: &str, contents: Vec<u8>| {
        let path = directory.0.join(name);
        fs::write(&path, contents).unwrap();
        path.display().to_string()
    };
    let ca = write("ca.pem", certificates.authority.certificate_pem());
    let list = |revoked: &[_]| certificates.authority.revocation_list(revoked, 7);
    let (none, revoked) = (
        write("ca.crl", list(&[])),
        write("revoked.crl", list(&[&certificates.server])),
    );
    let read = |given: &[&str]| {
        let all = [&["--host", "localhost", "--ca", &ca], given].concat();
        options::parse(all.into_iter().map(str::to_string), |_| None)
    };
    let connect = |given: &[&str]| {
        let Ok(Asked::Probe(cli)) = read(given) else {
            panic!("{given:?} is not a probe");
        };
        TlsTransport::connect("localhost", server.port, &cli.options.tls)
    };
    let agreed = connect(&[
        "--minimum-tls-version",
        "1.3",
        "--cipher-suites",
        "TLS_AES_128_GCM_SHA256",
        "--groups",
        "secp384r1",
        "--signature-algorithms",
        "ecdsa_secp256r1_sha256",
        "--crl-file",
        &none,
    ]);
    let agreed = agreed.unwrap().details();
    assert_eq!(
        agreed.cipher_suite.as_deref(),
        Some("TLS_AES_128_GCM_SHA256")
    );
    assert_eq!(agreed.group.as_deref(), Some("secp384r1"));
    for refused in [
        ["--signature-algorithms", "rsa_pss_rsae_sha256"],
        ["--maximum-tls-version", "1.2"],
        ["--crl-file", &revoked],
    ] {
        assert!(connect(&refused).is_err(), "{refused:?}");
    }
    // Its name is in the Common Name alone.
    let named = servers::serve(&certificates.with_only_a_common_name(), 0);
    let connect_to_it = |given: &[&str]| {
        let Ok(Asked::Probe(cli)) = read(&[&["--server-name", "kms.example.com"], given].concat())
        else {
            panic!("{given:?} is not a probe");
        };
        TlsTransport::connect("localhost", named.port, &cli.options.tls)
    };
    assert!(connect_to_it(&[]).is_err());
    assert!(connect_to_it(&["--allow-common-name"]).is_ok());
    let gone = read(&["--require-subject-alt-name"]);
    assert!(matches!(gone, Err(why) if why.contains("--allow-common-name")));
    for [name, value] in [
        ["--minimum-tls-version", "1.1"],
        ["--maximum-tls-version", "tls13"],
        ["--cipher-list", "NO-SUCH-NAME"],
        ["--cipher-suites", "NO-SUCH-NAME"],
        ["--groups", "NO-SUCH-NAME"],
        ["--signature-algorithms", "NO-SUCH-NAME"],
        ["--crl-file", "no-such.crl"],
    ] {
        let error = read(&[name, value]).unwrap_err();
        assert!(error.starts_with(&format!("{name} {value}")), "{error}");
    }
    // By its variable, if that is what gave it; and who the client is, too.
    let client = &certificates.client;
    let cert = write("client.pem", client.certificate_pem());
    let key = write("client.key", client.encrypted_key_pem());
    let plain = write("plain.key", client.key_pem());
    for (given, variable, said) in [
        (
            vec![],
            ("CRL_FILE", &*cert),
            format!("KMIPKIT_PROBE_CRL_FILE {cert}: "),
        ),
        (
            vec!["--cert", &plain, "--key", &plain],
            ("RUN", "1"),
            format!("--cert {plain}: "),
        ),
        (
            vec!["--cert", &cert, "--key", &cert],
            ("RUN", "1"),
            format!("--key {cert}: "),
        ),
        (
            vec!["--cert", &cert, "--key", &key],
            ("KEY_PASSPHRASE", "hunter2"),
            "KMIPKIT_PROBE_KEY_PASSPHRASE: ".into(),
        ),
    ] {
        let all = [&["--host", "localhost"], &given[..]].concat();
        let error = options::parse(all.into_iter().map(str::to_string), |name| {
            (name.strip_prefix("KMIPKIT_PROBE_") == Some(variable.0)).then(|| variable.1.into())
        })
        .unwrap_err();
        assert!(error.starts_with(&said), "{said}\n{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }
}

/// A server that opens every connection and answers nothing: its port, and how many
/// requests it was sent, each on a connection of its own.
fn silent(certificates: &Certificates) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut stream) = acceptor.accept(connection.unwrap()) else {
                continue;
            };
            let count = Arc::clone(&count);
            thread::spawn(move || {
                let mut room = [0; 4096];
                if stream.read(&mut room).is_ok_and(|read| read > 0) {
                    count.fetch_add(1, Ordering::SeqCst);
                }
                while stream.read(&mut room).is_ok_and(|read| read > 0) {}
            });
        }
    });
    (port, asked)
}

/// What a cleanup asks a server that does not answer, to find where it can ask, is
/// once in each version of each channel, and where the ledger says.
#[test]
fn a_cleanup_of_a_server_that_does_not_answer_has_an_end() {
    let certificates = Certificates::new();
    let (port, asked) = silent(&certificates);
    let directory = Directory::new("silent");
    let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
    let place = |version: &str| {
        format!(
            "place {{\"channel\":\"json-https\",\"version\":\"{version}\",\"settings\":{{}}}}\n"
        )
    };
    let text = format!(
        "kmipkit-probe ledger 2\nrun ab12cd34\nserver {{\"host\":\"{HOST}\",\
         \"https_path\":\"/kmip\",\"https_port\":{port},\"server_name\":\"localhost\",\
         \"tls_port\":{port}}}\n{}name kmipkit-probe-ab12cd34-1\n{}name kmipkit-probe-ab12cd34-2\n",
        place("2.1"),
        place("2.0"),
    );
    private(&ledger, &text);
    let mut options = Options::new(HOST);
    (options.tls_port, options.https_port) = (port, port);
    options.tls = tls(&certificates).timeout(Some(Duration::from_millis(100)));
    options.ledger = Some(ledger);
    let done = kmipkit_probe::cleanup_run(&options).unwrap();
    assert_eq!(done.exit, Exit::Failed);
    let said = done.problems.join("; ");
    assert!(said.contains("nothing was destroyed"), "{said}");
    assert_eq!(asked.load(Ordering::SeqCst), 1 + 4 * 3, "{said}");
}

/// While no server has answered a `--cleanup`, nothing was changed, and Ctrl-C ends
/// it.
#[cfg(unix)]
#[test]
fn a_cleanup_that_is_told_to_end_before_it_has_begun() {
    let certificates = Certificates::new();
    let server = Deviant::start(&certificates, &[]);
    let (port, asked) = silent(&certificates);
    let directory = Directory::new("silent-told");
    let port = port.to_string();
    let mut child = command(&server, &certificates, &directory.0)
        .args(["--cleanup", "--run", "ab12cd34", "--timeout", "1"])
        .args(["--tls-port", &port, "--https-port", &port])
        .spawn()
        .unwrap();
    while asked.load(Ordering::SeqCst) == 0 {
        assert!(child.try_wait().unwrap().is_none(), "it ended before");
        thread::sleep(Duration::from_millis(10));
    }
    let told = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(told.success());
    let output = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("told to stop"), "{said}");
    assert!(asked.load(Ordering::SeqCst) < 4, "{said}");
}

/// The query of the HTTPS path may be a credential, and a ledger has its digest. What
/// a cleanup says of a ledger of another server has neither, nor has the `{:?}` of
/// the options.
#[test]
fn the_query_of_the_path_is_not_said() {
    let directory = Directory::new("query");
    let ledger = directory.0.join("kmipkit-probe-ab12cd34.ledger");
    let digest = "a".repeat(64);
    let of = |host: &str| {
        format!(
            "kmipkit-probe ledger 2\nrun ab12cd34\nserver {{\"host\":\"{host}\",\
             \"https_path\":\"/kmip\",\"https_port\":5696,\"https_query_sha256\":\"{digest}\",\
             \"server_name\":null,\"tls_port\":5696}}\nname kmipkit-probe-ab12cd34-1\n"
        )
    };
    let mut options = Options::new("kms");
    options.https_path = "/kmip?access_token=hunter2".into();
    options.ledger = Some(ledger.clone());
    for (host, reason) in [
        ("kms", "the query of its HTTPS path"),
        ("other", "\"other\""),
    ] {
        private(&ledger, &of(host));
        let done = kmipkit_probe::cleanup_run(&options).unwrap();
        let said = format!("{:?} {}", done.problems, done.report);
        assert!(done.problems[0].contains("another server"), "{said}");
        assert!(done.problems[0].contains(reason), "{said}");
        assert!(
            !said.contains("sha256") && !said.contains(&digest),
            "{said}"
        );
    }
    let shown = format!("{options:?}");
    assert!(shown.contains("\"/kmip?...\""), "{shown}");
    assert!(!shown.contains("hunter2"), "{shown}");
}

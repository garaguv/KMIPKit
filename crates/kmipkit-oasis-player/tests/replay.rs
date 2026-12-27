//! The player against the replay double, over TLS on the loopback
//! interface: a server that answers what the case says passes it, and one
//! that answers anything else fails it at that item (`docs/oasis-player.md`).

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use kmipkit::spec::Tag;
use kmipkit::transport::Encoding;
use kmipkit::transport::listener::{Connection, Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{Error, Responder};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_oasis_player::{Case, case_files, play, replay};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/oasis")
}

/// The 49 mandatory cases of KMIP 2.1 a server of stage 1 must pass: those
/// of the profiles Baseline, Symmetric Key Lifecycle, Symmetric Key Foundry
/// and Basic Cryptographic.
fn stage_1() -> Vec<PathBuf> {
    let folder = vectors().join("2.1/kmip-profiles-v2.1-os/test-cases/kmip-v2.1/mandatory");
    let mut files = case_files(&folder).unwrap();
    files.retain(|file| {
        let name = file.file_name().unwrap().to_str().unwrap();
        ["BL-M-", "SKLC-M-", "SKFF-M-", "CS-BC-M-"]
            .iter()
            .any(|profile| name.starts_with(profile))
    });
    assert_eq!(files.len(), 49);
    files
}

/// What a double does to each response before it sends it.
type Change = Box<dyn FnMut(&mut Ttlv) + Send>;

/// The connection of a double, which changes its responses on the way out.
struct Changing<'a>(&'a mut Connection, &'a mut Change);

impl Responder for Changing<'_> {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.0.receive()
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        let mut response = ttlv::decode(response).unwrap();
        (self.1)(&mut response);
        self.0.reply(&ttlv::encode(&response).unwrap())
    }
}

/// A replay double on a port of the loopback interface: it answers the
/// first connection with the first case, the second with the second...
struct Double {
    port: u16,
    certificates: certificates::Certificates,
    /// Ends after the last case, with what `replay` said of each that was
    /// not played as the case says.
    serving: JoinHandle<Vec<String>>,
}

impl Double {
    fn start(cases: Arc<Vec<Case>>, mut change: Change) -> Double {
        let certificates = certificates::Certificates::new();
        let config = ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem());
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = thread::spawn(move || {
            let mut complaints = Vec::new();
            for case in cases.iter() {
                let mut connection = listener.accept().unwrap();
                if let Err(error) = replay(case, &mut Changing(&mut connection, &mut change)) {
                    complaints.push(format!("{}: {error}", case.name));
                }
            }
            complaints
        });
        Double {
            port,
            certificates,
            serving,
        }
    }

    fn tls(&self) -> TlsConfig {
        self.certificates.config()
    }

    fn play(&self, case: &Case) -> Result<(), String> {
        let mut server = TlsTransport::connect("localhost", self.port, &self.tls()).unwrap();
        play(case, &mut server)
    }
}

/// The files the player cannot read: a part of the error, and the cases.
/// They are the three names the cases use that KMIP does not define, which
/// the library's XML decoder refuses (the known deviations of
/// `docs/testing.md`), and no other.
const NOT_READ: [(&str, &[&str]); 3] = [
    (
        "write \"C_Initialize\" in hexadecimal",
        &["PKCS11-M-1-20", "PKCS11-M-1-21", "PKCS11-M-1-30"],
    ),
    (
        "unknown mask bit \"ContentCommitment\"",
        &[
            "TC-CERTATTR-1-20",
            "TC-CERTATTR-1-21",
            "TC-CERTATTR-1-30",
            "TC-PKCS12-1-20",
            "TC-PKCS12-1-21",
            "TC-PKCS12-1-30",
            "TC-PKCS12-3-30",
        ],
    ),
    (
        "unknown value \"NotAuthorized\"",
        &[
            "TC-DLOGIN-2-20",
            "TC-DLOGIN-2-21",
            "TC-DLOGIN-5-21",
            "TC-DLOGIN-7-21",
            "TC-DLOGIN-9-21",
            "TC-DLOGIN-11-21",
            "TC-DLOGIN-13-21",
        ],
    ),
];

#[test]
fn every_case_is_read_or_is_listed_with_its_reason() {
    let files = case_files(&vectors()).unwrap();
    assert_eq!(files.len(), 609);
    let mut listed: Vec<(&str, &str)> = NOT_READ
        .iter()
        .flat_map(|(why, cases)| cases.iter().map(move |case| (*case, *why)))
        .collect();
    for file in &files {
        let name = file.file_stem().unwrap().to_str().unwrap();
        let Err(error) = Case::load(file) else {
            continue;
        };
        let known = listed
            .iter()
            .position(|(case, why)| *case == name && error.contains(why));
        let known = known.unwrap_or_else(|| panic!("{name} is not read: {error}"));
        listed.remove(known);
    }
    assert!(listed.is_empty(), "read now, and still listed: {listed:?}");
}

#[test]
fn the_double_passes_every_case() {
    let files = case_files(&vectors()).unwrap();
    let cases: Vec<Case> = files.iter().filter_map(|f| Case::load(f).ok()).collect();
    let cases = Arc::new(cases);
    let double = Double::start(cases.clone(), Box::new(|_| {}));
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| Some(format!("{}: {}", case.name, double.play(case).err()?)))
        .collect();
    assert!(failed.is_empty(), "failed:\n{}", failed.join("\n"));
    // The requests were the cases' too.
    assert_eq!(double.serving.join().unwrap(), Vec::<String>::new());

    for file in stage_1() {
        let name = file.file_stem().unwrap().to_str().unwrap();
        assert!(cases.iter().any(|case| case.name == name), "{name}");
    }
    println!("{} cases played and passed", cases.len());
}

/// The first item with each of `tags` in turn, from `tree` down.
fn item<'a>(tree: &'a mut Ttlv, tags: &[Tag]) -> &'a mut Ttlv {
    tags.iter().fold(tree, |item, tag| {
        let Value::Structure(children) = &mut item.value else {
            panic!("{tag:?} is not in a structure");
        };
        children.iter_mut().find(|child| child.tag == *tag).unwrap()
    })
}

/// Plays BL-M-1-21 against a double that changes its response to the
/// request `step` (from 1).
fn play_changed(step: usize, change: fn(&mut Ttlv)) -> Result<(), String> {
    play_case_changed("BL-M-1-21.txt", step, change)
}

/// The same, of another case. Every request must be the case's.
fn play_case_changed(name: &str, step: usize, change: fn(&mut Ttlv)) -> Result<(), String> {
    let file = stage_1().into_iter().find(|f| f.ends_with(name));
    let cases = Arc::new(vec![Case::load(&file.unwrap()).unwrap()]);
    let mut count = 0;
    let change: Change = Box::new(move |response| {
        count += 1;
        if count == step {
            change(response);
        }
    });
    let double = Double::start(cases.clone(), change);
    let result = double.play(&cases[0]);
    assert_eq!(double.serving.join().unwrap(), Vec::<String>::new());
    result
}

#[test]
fn a_changed_response_fails_and_says_where() {
    const PAYLOAD: [Tag; 2] = [Tag::BatchItem, Tag::ResponsePayload];
    assert_eq!(play_changed(2, |_| {}), Ok(()));

    // Register is refused.
    let refused = play_changed(2, |response| {
        item(response, &[Tag::BatchItem, Tag::ResultStatus]).value = Value::Enumeration(1);
    });
    assert_eq!(
        refused.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResultStatus: \
         expected Enumeration(Success), got Enumeration(OperationFailed)"
    );

    // Locate finds another object than the one Register made.
    let another = play_changed(3, |response| {
        let found = item(response, &[PAYLOAD[0], PAYLOAD[1], Tag::UniqueIdentifier]);
        found.value = Value::TextString("another".into());
    });
    let another = another.unwrap_err();
    assert!(
        another.starts_with(
            "step 3: ResponseMessage/BatchItem/ResponsePayload/UniqueIdentifier: \
             expected $UNIQUE_IDENTIFIER_0, which was TextString(\"unique_identifier_0-"
        ) && another.ends_with("got TextString(\"another\")"),
        "{another}"
    );

    // Get returns another key.
    let another = play_changed(4, |response| {
        let key = [
            Tag::SymmetricKey,
            Tag::KeyBlock,
            Tag::KeyValue,
            Tag::KeyMaterial,
        ];
        item(response, &[&PAYLOAD[..], &key[..]].concat()).value = Value::ByteString(vec![1]);
    });
    assert_eq!(
        another.unwrap_err(),
        "step 4: ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyValue/\
         KeyMaterial: expected ByteString(0123456789ABCDEF0123456789ABCDEF), got ByteString(01)"
    );

    // An item is missing, and an item is there that the case has not.
    let missing = play_changed(2, |response| {
        let Value::Structure(items) = &mut item(response, &PAYLOAD).value else {
            panic!("the payload is a structure");
        };
        items.clear();
    });
    assert_eq!(
        missing.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResponsePayload/UniqueIdentifier: missing"
    );
    let added = play_changed(2, |response| {
        let Value::Structure(items) = &mut item(response, &PAYLOAD).value else {
            panic!("the payload is a structure");
        };
        items.push(Ttlv::new(Tag::ObjectType, Value::Enumeration(2)));
    });
    assert_eq!(
        added.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResponsePayload/ObjectType: not in the case"
    );
}

/// The case goes on after a difference to destroy what it created: with the
/// identifier of the response that had the difference, wherever it was.
#[test]
fn what_a_different_response_created_is_still_destroyed() {
    let in_header = play_case_changed("SKLC-M-1-21.txt", 1, |response| {
        let header = item(response, &[Tag::ResponseHeader]);
        let Value::Structure(items) = &mut header.value else {
            panic!("the header is a structure");
        };
        items.push(Ttlv::new(Tag::ObjectType, Value::Enumeration(2)));
    });
    let in_header = in_header.unwrap_err();
    assert!(
        in_header.contains("step 1: ResponseMessage/ResponseHeader"),
        "{in_header}"
    );
    let in_payload = play_case_changed("SKLC-M-1-21.txt", 1, |response| {
        let kind = [Tag::BatchItem, Tag::ResponsePayload, Tag::ObjectType];
        item(response, &kind).value = Value::Enumeration(7);
    });
    let in_payload = in_payload.unwrap_err();
    assert!(in_payload.contains("ObjectType: expected"), "{in_payload}");
}

/// Runs the program on BL-M-1-21 and BL-M-2-21 against a double, which
/// changes the response to the second request it gets if `refuse` (the
/// Register of BL-M-1-21 fails), with a file for `--expect-fail` if
/// `expected` has its text. Returns the status and the report.
fn program(name: &str, refuse: bool, expected: Option<&str>) -> (Option<i32>, String) {
    let mandatory = stage_1()[0].parent().unwrap().to_path_buf();
    let load = |case: &str| Case::load(&mandatory.join(case).with_extension("txt")).unwrap();
    let cases = Arc::new(vec![load("BL-M-1-21"), load("BL-M-2-21")]);
    let mut count = 0;
    let double = Double::start(
        cases,
        Box::new(move |response| {
            count += 1;
            if refuse && count == 2 {
                item(response, &[Tag::BatchItem, Tag::ResultStatus]).value = Value::Enumeration(1);
            }
        }),
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let file = |name: &str, contents: &[u8]| {
        std::fs::write(folder.join(name), contents).unwrap();
        folder.join(name)
    };
    let certificates = &double.certificates;
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_kmipkit-oasis-player"));
    command
        .args(["--host", "localhost", "--port", &double.port.to_string()])
        .arg("--ca")
        .arg(file("ca.pem", &certificates.authority.certificate_pem()))
        .arg("--cert")
        .arg(file("client.pem", &certificates.client.certificate_pem()))
        .arg("--key")
        .arg(file("client.key", &certificates.client.key_pem()))
        .arg("--cases")
        .arg(&mandatory)
        .args(["--only", "BL-M-1-21", "--only", "BL-M-2-*"])
        .arg("--report")
        .arg(folder.join("report.txt"));
    if let Some(expected) = expected {
        command
            .arg("--expect-fail")
            .arg(file("expected.txt", expected.as_bytes()));
    }
    let output = command.output().unwrap();
    assert_eq!(double.serving.join().unwrap(), Vec::<String>::new());
    let report = std::fs::read_to_string(folder.join("report.txt")).unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap(), report);
    (output.status.code(), report)
}

#[test]
fn the_program_reports_each_case_and_its_status_is_the_verdict() {
    const REFUSED: &str = "step 2: ResponseMessage/BatchItem/ResultStatus: \
                           expected Enumeration(Success), got Enumeration(OperationFailed)";
    const EXPECTED: &str = "# The double of this test.\nBL-M-1-21 it refuses Register\n";
    let counts = |counts: &str| format!("PASS BL-M-2-21\n2 cases: {counts}\n");

    let (status, report) = program("passes", false, None);
    let all = "2 passed, 0 failed, 0 failed as expected, 0 passed against --expect-fail";
    assert_eq!(report, format!("PASS BL-M-1-21\n{}", counts(all)));
    assert_eq!(status, Some(0));

    let (status, report) = program("fails", true, None);
    let one = "1 passed, 1 failed, 0 failed as expected, 0 passed against --expect-fail";
    assert_eq!(
        report,
        format!("FAIL BL-M-1-21: {REFUSED}\n{}", counts(one))
    );
    assert_eq!(status, Some(1));

    // A failure the list has, with its reason, is not one of the run.
    let (status, report) = program("fails-as-expected", true, Some(EXPECTED));
    let one = "1 passed, 0 failed, 1 failed as expected, 0 passed against --expect-fail";
    let line = format!("XFAIL BL-M-1-21: {REFUSED} (expected: it refuses Register)\n");
    assert_eq!(report, format!("{line}{}", counts(one)));
    assert_eq!(status, Some(0));

    // And a case of the list that passes is: the list cannot go stale.
    let (status, report) = program("passes-against-the-list", false, Some(EXPECTED));
    let one = "1 passed, 0 failed, 0 failed as expected, 1 passed against --expect-fail";
    let line = "XPASS BL-M-1-21: it passes, and --expect-fail has it (it refuses Register)\n";
    assert_eq!(report, format!("{line}{}", counts(one)));
    assert_eq!(status, Some(1));
}

#[test]
fn a_run_that_plays_nothing_is_not_a_success() {
    let program = env!("CARGO_BIN_EXE_kmipkit-oasis-player");
    let run = |arguments: &[&str]| {
        let output = std::process::Command::new(program).args(arguments).output();
        let output = output.unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let cases = vectors();
    let cases = cases.to_str().unwrap();
    let (status, error) = run(&["--host", "localhost", "--cases", cases, "--only", "NONE-*"]);
    assert_eq!(status, Some(2));
    assert!(error.contains("no case of"), "{error}");
    // Nobody listens: not the failure the file expects of the case.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port().to_string();
    drop(free);
    let list = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-server.txt");
    std::fs::write(&list, "BL-M-1-21 it refuses Register\n").unwrap();
    let output = std::process::Command::new(program)
        .args(["--host", "localhost", "--port", &port, "--cases", cases])
        .args(["--only", "BL-M-1-21", "--expect-fail"])
        .arg(&list)
        .output()
        .unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report.starts_with("FAIL BL-M-1-21: no connection"),
        "{report}"
    );
    assert_eq!(output.status.code(), Some(1));
    let (status, error) = run(&["--cases", cases]);
    assert_eq!(status, Some(2));
    assert!(error.contains("--host is required"), "{error}");
    let (status, error) = run(&["--host", "localhost", "--cases", cases, "--loud", "yes"]);
    assert_eq!(status, Some(2));
    assert!(error.contains("unknown option --loud"), "{error}");
}

/// The three cases of the encodings, each as its profile has it.
#[test]
fn the_program_plays_over_https_in_each_encoding() {
    let mandatory = stage_1()[0].parent().unwrap().to_path_buf();
    let certificates = certificates::Certificates::new();
    let config = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
        .https_path("/here");
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("over-https");
    std::fs::create_dir_all(&folder).unwrap();
    let file = |name: &str, contents: Vec<u8>| {
        std::fs::write(folder.join(name), contents).unwrap();
        folder.join(name)
    };
    let client = &certificates.client;
    let files = [
        (
            "--ca",
            file("ca.pem", certificates.authority.certificate_pem()),
        ),
        ("--cert", file("client.pem", client.certificate_pem())),
        ("--key", file("client.key", client.key_pem())),
        ("--cases", mandatory.clone()),
    ];
    let run = |arguments: &[&str]| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_kmipkit-oasis-player"));
        command.args(["--host", "localhost", "--port", &port]);
        for (name, file) in &files {
            command.arg(name).arg(file);
        }
        command.args(arguments).output().unwrap()
    };
    for (name, encoding) in [
        ("MSGENC-HTTPS-M-1-21", Encoding::Ttlv),
        ("MSGENC-JSON-M-1-21", Encoding::Json),
        ("MSGENC-XML-M-1-21", Encoding::Xml),
    ] {
        let case = Case::load(&mandatory.join(name).with_extension("txt")).unwrap();
        thread::scope(|scope| {
            let double = scope.spawn(|| {
                let mut connection = listener.accept().unwrap();
                replay(&case, &mut connection).map(|()| connection.encoding())
            });
            let written = format!("{encoding:?}").to_lowercase();
            let over = ["--https", "--https-path", "/here", "--encoding", &written];
            let output = run(&[&over[..], &["--only", name]].concat());
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(report.starts_with(&format!("PASS {name}\n")), "{report}");
            assert_eq!(double.join().unwrap(), Ok(encoding));
        });
    }
    // JSON straight over TLS has no profile.
    let output = run(&["--encoding", "json"]);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("go with --https"), "{error}");
    assert_eq!(output.status.code(), Some(2));
}

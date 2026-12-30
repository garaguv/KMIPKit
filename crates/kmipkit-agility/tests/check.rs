//! What a KMS can do of a policy (decision 0038): the check itself, the
//! question a central server asks its programs, and the command.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
mod serving;

use std::path::Path;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use certificates::Certificates;
use common::{folder, policy, write};
use fake::Shared;
use kmipkit::protocol::operations::{
    NotifyRequest, PutRequest, QueryRequest, QueryResponse, ServerInformation,
};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::Operation;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Answer, Capability, CentralServer, CheckAnswer, CheckOutcome, Guard, KmsReport, Mode, Policy,
    Source, Store, check_with_server,
};
use serving::{builder, eventually, store, store_as};

/// A recipe for each answer of a KMS that is Cosmian's 5.30.0 over 2.1.
const RECIPES: &str = "format: 1
name: asked
recipes:
  aes:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  twofish:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  odd:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 200}
  mixed:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: 3DES, Cryptographic Length: 168}
  later:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: ML-KEM-768}
  secret:
    object_type: Secret Data
    attributes: {Cryptographic Length: 256}
  pair:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
";

const LONG: Duration = Duration::from_secs(10);

/// A KMS that says it is Cosmian's, in `version`.
fn cosmian(version: &str) -> Shared {
    let kms = Shared::new(&Version::ALL);
    {
        let mut server = kms.0.lock().unwrap();
        server.vendor_identification = Some("cosmian".into());
        server.server_information = Some(ServerInformation {
            server_name: Some("Cosmian KMS".into()),
            server_version: Some(version.into()),
            ..ServerInformation::default()
        });
    }
    kms
}

fn connect(kms: &Shared) -> impl Fn() -> Result<Client, Error> + Send + Sync + 'static {
    let kms = kms.clone();
    move || Ok(Client::over(kms.clone(), Version::V2_1))
}

/// Nothing but *Query* reached `kms`, `times` times.
fn only_queried(kms: &Shared, times: usize) {
    let kms = kms.0.lock().unwrap();
    let operations: Vec<_> = kms
        .received
        .iter()
        .flat_map(|message| &message.batch_items)
        .map(|item| item.operation)
        .collect();
    assert_eq!(operations, vec![Operation::Query; times]);
}

fn found(report: &KmsReport, recipe: &str) -> (Capability, String) {
    let found = report.recipes.iter().find(|found| found.recipe == recipe);
    let found = found.unwrap();
    (found.can, found.why.clone())
}

#[test]
fn each_recipe_is_a_yes_a_no_or_not_known_and_why() {
    let policy = Policy::from_yaml(RECIPES).unwrap();
    let kms = cosmian("5.30.0");
    let report = policy.check(&mut connect(&kms)().unwrap()).unwrap();
    only_queried(&kms, 1);
    assert_eq!(report.vendor_identification.as_deref(), Some("cosmian"));
    assert_eq!(report.server_name.as_deref(), Some("Cosmian KMS"));
    assert_eq!(report.server_version.as_deref(), Some("5.30.0"));
    assert_eq!(report.version, Version::V2_1);
    let measured = report.measured.clone().unwrap();
    assert_eq!(
        (measured.product.as_str(), measured.version.as_str()),
        ("Cosmian KMS", "5.31.0")
    );
    for (recipe, can, said) in [
        ("aes", Capability::Yes, "verified on Cosmian KMS 5.31.0"),
        ("twofish", Capability::No, "refused it when verified"),
        ("odd", Capability::Unknown, "does not settle it"),
        // Some of its checks passed and some did not.
        ("mixed", Capability::Unknown, "does not settle it"),
        (
            "later",
            Capability::No,
            "KMIP 2.1 does not have Cryptographic Algorithm ML-KEM-768",
        ),
        (
            "secret",
            Capability::No,
            "does not list Secret Data in its answer",
        ),
        (
            "pair",
            Capability::No,
            "does not list Create Key Pair in its answer",
        ),
    ] {
        let (found, why) = found(&report, recipe);
        assert_eq!(found, can, "{recipe}: {why}");
        assert!(why.contains(said), "{recipe}: {why}");
    }
    let order: Vec<&str> = report.recipes.iter().map(|r| r.recipe.as_str()).collect();
    assert_eq!(
        order,
        ["aes", "twofish", "odd", "mixed", "later", "secret", "pair"]
    );
}

#[test]
fn what_only_one_key_of_a_pair_says_is_looked_at() {
    // Cosmian KMS says its name, and its Query lists nothing here.
    let answer = QueryResponse {
        vendor_identification: Some("cosmian".into()),
        server_information: Some(ServerInformation {
            server_name: Some("Cosmian KMS".into()),
            server_version: Some("5.30.0".into()),
            ..ServerInformation::default()
        }),
        ..QueryResponse::default()
    };
    let can = |place: &str| {
        let text = format!(
            "format: 1\nname: x\nrecipes:\n  pair:\n    object_type: Key Pair\n    {place}: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}\n"
        );
        let policy = Policy::from_yaml(&text).unwrap();
        found(&policy.check_answer(&answer, Version::V2_1), "pair").0
    };
    assert_eq!(can("attributes"), Capability::Yes);
    assert_eq!(can("private_key_attributes"), Capability::Yes);
    assert_eq!(can("public_key_attributes"), Capability::Yes);
}

#[test]
fn another_version_of_the_product_is_compared_and_said() {
    let policy = Policy::from_yaml(RECIPES).unwrap();
    let kms = cosmian("5.99.0");
    let report = policy.check(&mut connect(&kms)().unwrap()).unwrap();
    assert_eq!(report.server_version.as_deref(), Some("5.99.0"));
    assert_eq!(report.measured.as_ref().unwrap().version, "5.31.0");
    let (can, why) = found(&report, "aes");
    assert_eq!(can, Capability::Yes);
    assert!(why.contains("5.31.0"), "{why}");
}

#[test]
fn a_server_not_verified_is_not_known() {
    let policy = Policy::from_yaml(RECIPES).unwrap();
    // It says nothing of itself.
    let kms = Shared::new(&Version::ALL);
    let report = policy.check(&mut connect(&kms)().unwrap()).unwrap();
    assert_eq!(report.measured, None);
    let (can, why) = found(&report, "aes");
    assert_eq!(can, Capability::Unknown);
    assert!(why.contains("does not say it is a product"), "{why}");
    // What its Query leaves out is a no all the same.
    assert_eq!(found(&report, "pair").0, Capability::No);

    // A product verified, over a version of KMIP it was not verified over.
    let kms = cosmian("5.30.0");
    let mut client = Client::over(kms, Version::V3_0);
    let report = policy.check(&mut client).unwrap();
    assert_eq!(report.measured, None);
    let (can, why) = found(&report, "aes");
    assert_eq!(can, Capability::Unknown);
    assert!(why.contains("not verified over KMIP 3.0"), "{why}");
    assert_eq!(found(&report, "later").0, Capability::Unknown);
}

/// The two servers do not say their version, so their built-in profiles recognise neither.
/// One that the program loads, and that says how the server names itself, does.
#[test]
fn a_loaded_profile_says_which_product_a_server_is() {
    let text = RECIPES.replace("Twofish", "ARIA");
    let policy = Policy::from_yaml(&text).unwrap();
    for (product, version, vendor, measured) in [
        (
            "PyKMIP",
            "0.11.0",
            "PyKMIP 0.11.0 Software Server",
            "0.11.0",
        ),
        (
            "keytend-kmip-server",
            "0.10.0",
            "keytend-kmip-server",
            "0.10.0-rc.1",
        ),
    ] {
        let answer = QueryResponse {
            vendor_identification: Some(vendor.into()),
            ..QueryResponse::default()
        };
        assert_eq!(policy.check_answer(&answer, Version::V2_0).measured, None);
        kmipkit::profiles::load_str(&format!(
            "format: 1\nproduct: {product}\nidentifies:\n  vendor_identification: {vendor}\n  version_from: server_version\nversions: [{version}]\nsource: by hand\nsettings: []\n"
        ))
        .unwrap();
        let report = policy.check_answer(&answer, Version::V2_0);
        assert_eq!(report.measured.as_ref().unwrap().version, measured);
        assert_eq!(found(&report, "aes").0, Capability::Yes);
        assert_eq!(found(&report, "twofish").0, Capability::No);
    }
}

/// A server whose *Query* says nothing at all.
struct Silent;

impl Transport for Silent {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        struct Nothing;
        impl Handler for Nothing {
            fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
                unreachable!()
            }
            fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
                unreachable!()
            }
            fn on_query(&mut self, _: QueryRequest, _: Version) -> Result<QueryResponse, Refusal> {
                Ok(QueryResponse::default())
            }
        }
        Ok(kmipkit::s2c::respond(&mut Nothing, request, 0)
            .message
            .to_vec())
    }
}

#[test]
fn a_server_that_lists_nothing_did_not_say_no() {
    let policy = Policy::from_yaml(RECIPES).unwrap();
    let report = policy
        .check(&mut Client::over(Silent, Version::V3_0))
        .unwrap();
    for recipe in &report.recipes {
        assert_eq!(recipe.can, Capability::Unknown, "{recipe:?}");
    }
}

// --- Asked by the central server --------------------------------------------------

/// A central server that gives every program the policy `payments`.
fn server(certificates: &Certificates, folder: &Path) -> CentralServer {
    write(folder, "payments", &policy("payments", "DES", "AES"));
    write(
        folder,
        "clients",
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    );
    builder(certificates, folder).start().unwrap()
}

/// `store`, listening, and its guard.
fn listening(server: &CentralServer, store: &Store) -> Guard {
    let before = listeners(server);
    let guard = store.guard(Mode::Enforce).unwrap();
    eventually("the store listens", || {
        (listeners(server) > before).then_some(())
    });
    guard
}

fn listeners(server: &CentralServer) -> usize {
    let clients = server.clients();
    clients.iter().filter(|client| client.listening).count()
}

/// The only answer, of the program `client`.
fn only(answers: Vec<CheckAnswer>) -> CheckOutcome {
    let [answer] = <[CheckAnswer; 1]>::try_from(answers).unwrap();
    assert_eq!(answer.cn, "client");
    answer.outcome
}

#[test]
fn each_kms_of_a_program_is_reported_apart_and_nothing_is_applied() {
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("apart"));
    let store = store(&certificates, &server).build();
    let (known, unknown) = (cosmian("5.30.0"), Shared::new(&Version::ALL));
    store.check_with("main", || panic!("replaced: never called"));
    store.check_with("backup", connect(&unknown));
    store.check_with("gone", || {
        let missing = TlsConfig::new().ca_file("/home/secret/ca.pem");
        Client::builder("localhost").tls(missing).connect()
    });
    store.check_with("broken", || panic!("a connection that panics"));
    store.check_with("main", connect(&known));
    let guard = listening(&server, &store);

    let answers = server.check(RECIPES, "cli*", LONG).unwrap();
    assert!(answers[0].connection.is_some());
    assert!(answers[0].has_trouble(), "twofish is a no");
    let shown = answers[0].to_string();
    let CheckOutcome::Checked(checks) = only(answers) else {
        panic!("{shown}")
    };
    let names: Vec<&str> = checks.iter().map(|check| check.name.as_str()).collect();
    assert_eq!(names, ["main", "backup", "gone", "broken"]);
    let main = checks[0].result.as_ref().unwrap();
    // As the check made here says it: nothing is lost on the way.
    let here = Policy::from_yaml(RECIPES).unwrap();
    assert_eq!(*main, here.check(&mut connect(&known)().unwrap()).unwrap());
    let backup = checks[1].result.as_ref().unwrap();
    assert_eq!(found(backup, "aes").0, Capability::Unknown);
    // Why, and nothing of the program: not the path of its file.
    assert_eq!(
        checks[2].result.as_ref().unwrap_err(),
        "the connection's settings are not valid"
    );
    assert!(checks[3].result.as_ref().unwrap_err().contains("panicked"));
    for said in [
        "main: Cosmian KMS 5.30.0, KMIP 2.1",
        "twofish  no",
        "gone: not checked",
    ] {
        assert!(shown.contains(said), "{shown}");
    }

    only_queried(&known, 2);
    only_queried(&unknown, 1);
    // Neither applied nor kept.
    let in_force: Vec<String> = guard.policies().iter().map(|p| p.name().into()).collect();
    assert_eq!(in_force, ["payments"]);
    assert_eq!(store.policies().len(), 1);
    assert_eq!(server.policies().len(), 1);
}

#[test]
fn a_slow_check_does_not_delay_a_policy() {
    let certificates = Certificates::new();
    let folder = folder("slow");
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let (release, released) = mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let (started, starts) = mpsc::channel();
    let kms = cosmian("5.30.0");
    let slow = connect(&kms);
    store.check_with("slow", move || {
        started.send(()).unwrap();
        let _ = released.lock().unwrap().recv();
        slow()
    });
    let guard = listening(&server, &store);
    std::thread::scope(|scope| {
        let check = scope.spawn(|| server.check(RECIPES, "*", LONG).unwrap());
        starts.recv_timeout(LONG).unwrap();
        // The check is under way, and waits: the new version goes first.
        write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
        let sent = Instant::now();
        assert_eq!(server.refresh(), ["payments"]);
        let version = server.policies()[0].1.clone();
        eventually("the new version in force", || {
            server.clients().iter().find_map(|client| {
                let delivery = client.deliveries.iter().find(|d| d.object == version)?;
                (delivery.answer == Answer::Applied).then_some(())
            })
        });
        assert!(sent.elapsed() < Duration::from_secs(2));
        assert_eq!(guard.policies().len(), 1);
        assert!(!check.is_finished());

        // A second question waits for its turn, and nobody waits for it
        // longer than was asked.
        let other = server.check(RECIPES, "*", Duration::from_millis(300));
        assert_eq!(only(other.unwrap()), CheckOutcome::NoAnswer);

        release.send(()).unwrap();
        let answers = check.join().unwrap();
        assert!(matches!(only(answers), CheckOutcome::Checked(_)));

        // The one nobody waits for any more is not made.
        release.send(()).unwrap();
        release.send(()).unwrap();
        let next = server.check(RECIPES, "*", LONG).unwrap();
        assert!(matches!(only(next), CheckOutcome::Checked(_)));
    });
    assert_eq!(starts.try_iter().count(), 1, "the first, and the last");
}

#[test]
fn a_program_whose_line_is_gone_is_not_asked() {
    let certificates = Certificates::new();
    let folder = folder("line-gone");
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let (called, calls) = mpsc::channel();
    let kms = connect(&cosmian("5.30.0"));
    store.check_with("main", move || {
        called.send(()).unwrap();
        kms()
    });
    let _guard = listening(&server, &store);
    write(
        &folder,
        "clients",
        "format: 1\nclients:\n  - cn: other\n    policies: [payments]\n",
    );
    server.refresh();
    let answers = server.check(RECIPES, "client", LONG).unwrap();
    assert!(answers[0].connection.is_some());
    assert!(answers[0].has_trouble());
    let CheckOutcome::Failed(why) = only(answers) else {
        panic!("asked")
    };
    assert!(why.contains("no line of clients.yaml"), "{why}");
    assert!(calls.try_recv().is_err());
}

#[test]
fn who_does_not_check_is_said() {
    let certificates = Certificates::new();
    let folder = folder("who");
    let server = server(&certificates, &folder);
    write(
        &folder,
        "clients",
        "format: 1
clients:
  - {cn: [quiet, \"pay-*\"], policies: [payments]}
  - {cn: \"*\", policies: [payments]}
",
    );
    server.refresh();
    let pay = store_as(&certificates, &server, "pay-01").build();
    let _guard = listening(&server, &pay);
    let gone = store_as(&certificates, &server, "pay-02").build();
    let guard = listening(&server, &gone);
    drop((guard, gone));
    eventually("pay-02 is gone", || (listeners(&server) == 1).then_some(()));
    let other = store(&certificates, &server).build();
    let _other = listening(&server, &other);

    let outcomes = |pattern: &str| -> Vec<(String, CheckOutcome)> {
        let answers = server.check(RECIPES, pattern, LONG).unwrap();
        answers.into_iter().map(|a| (a.cn, a.outcome)).collect()
    };
    assert_eq!(
        outcomes("pay-*"),
        [
            ("pay-01".to_string(), CheckOutcome::NoConnections),
            ("pay-02".to_string(), CheckOutcome::NotConnected),
        ]
    );
    // Named in clients.yaml, and never seen.
    assert_eq!(
        outcomes("quiet"),
        [("quiet".to_string(), CheckOutcome::NotConnected)]
    );
    assert!(outcomes("nobody").is_empty());

    // A policy that is not one: where, and nothing is asked.
    let error = server.check("format: 1\nname: a\nrecipe: {}\n", "*", LONG);
    let error = error.unwrap_err().to_string();
    assert!(error.contains("line 3, column 1"), "{error}");
}

/// Connects to `server` as the program `client`, which answers with
/// `handler`, and runs `asked` once it listens.
fn program(
    certificates: &Certificates,
    server: &CentralServer,
    mut handler: impl Handler + Send + 'static,
    asked: impl FnOnce(),
) {
    let mut client = Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(certificates.config())
        .connect()
        .unwrap();
    std::thread::spawn(move || client.serve(&mut handler));
    eventually("the program listens", || {
        (listeners(server) == 1).then_some(())
    });
    asked();
}

/// A program of a library that knows no extension.
struct Old;

impl Handler for Old {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
}

#[test]
fn a_program_that_ignores_the_question_does_not_know_how_to_check() {
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("old"));
    program(&certificates, &server, Old, || {
        let answers = server.check(RECIPES, "*", LONG).unwrap();
        assert!(answers[0].has_trouble());
        assert_eq!(only(answers), CheckOutcome::Unsupported);
    });
}

/// A program that answers every question with `answer`.
struct Says(String);

impl Handler for Says {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_message_extensions(
        &mut self,
        _: kmipkit::protocol::Enumerated<Operation>,
        extensions: &[kmipkit::protocol::message::MessageExtension],
        _: Version,
    ) -> Result<Vec<kmipkit::protocol::message::MessageExtension>, Refusal> {
        let mut answer = extensions[0].clone();
        assert!(!answer.criticality_indicator);
        assert_eq!(answer.vendor_identification, "kmipkit_agility");
        answer.vendor_extension[0].value = kmipkit::ttlv::Value::TextString(self.0.clone());
        Ok(vec![answer])
    }
}

#[test]
fn an_answer_that_is_not_one_is_not_trusted() {
    for (number, (answer, said)) in [
        ("{".to_string(), "not JSON"),
        ("[]".into(), "not an answer"),
        (
            r#"{"state":"checked","connections":{}}"#.into(),
            "not an answer",
        ),
        ("[".repeat(100_000), "not JSON"),
        (format!("\"{}\"", "a".repeat(3 << 19)), "over"),
    ]
    .into_iter()
    .enumerate()
    {
        let certificates = Certificates::new();
        let server = server(&certificates, &folder(&format!("says-{number}")));
        program(&certificates, &server, Says(answer), || {
            let outcome = only(server.check(RECIPES, "*", LONG).unwrap());
            let CheckOutcome::Failed(why) = outcome else {
                panic!("{outcome:?}")
            };
            assert!(why.contains(said), "{why}");
            assert_eq!(listeners(&server), 1, "the connection goes on");
        });
    }
    // What breaks a terminal is shown escaped.
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("escapes"));
    let answer = r#"{"state":"invalid","why":"a\u001b[2Jb\nc"}"#;
    program(&certificates, &server, Says(answer.into()), || {
        let shown = server.check(RECIPES, "*", LONG).unwrap()[0].to_string();
        assert!(shown.contains("a\\u{1b}[2Jb\\nc"), "{shown}");
    });
}

/// Each thing a program, or its library, may say of itself instead of a
/// check, and how the command shows it.
#[test]
fn each_outcome_is_told_apart_and_shown() {
    let report = r#"{"state":"checked","connections":[{"name":"main","error":"timed out"}]}"#;
    for (number, (answer, outcome, shown)) in [
        (
            r#"{"state":"no connections"}"#,
            Some(CheckOutcome::NoConnections),
            "registers no KMS to check",
        ),
        (
            r#"{"state":"unsupported"}"#,
            Some(CheckOutcome::Unsupported),
            "does not know how to check",
        ),
        (
            r#"{"state":"not connected"}"#,
            Some(CheckOutcome::NotConnected),
            "not connected",
        ),
        (
            r#"{"state":"no answer"}"#,
            Some(CheckOutcome::NoAnswer),
            "no answer",
        ),
        (
            r#"{"state":"failed","why":"broken"}"#,
            Some(CheckOutcome::Failed("broken".into())),
            "could not answer: broken",
        ),
        (
            r#"{"state":"invalid","why":"line 1"}"#,
            Some(CheckOutcome::Invalid("line 1".into())),
            "cannot read the policy: line 1",
        ),
        (
            r#"{"state":"of a later library"}"#,
            None,
            "could not answer: it says \"of a later library\"",
        ),
        (report, None, "main: not checked"),
    ]
    .into_iter()
    .enumerate()
    {
        let certificates = Certificates::new();
        let server = server(&certificates, &folder(&format!("outcome-{number}")));
        program(&certificates, &server, Says(answer.into()), || {
            let answers = server.check(RECIPES, "*", LONG).unwrap();
            let said = answers[0].to_string();
            assert!(said.contains(shown), "{said}");
            if let Some(outcome) = outcome {
                assert_eq!(only(answers), outcome);
            }
        });
    }
}

#[test]
fn why_a_kms_could_not_be_asked_is_told_without_its_text() {
    use std::io;
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("why-not"));
    let store = store(&certificates, &server).build();
    let io =
        |kind: io::ErrorKind| Error::from(transport::Error::Io(io::Error::new(kind, "SECRET")));
    type Make = Box<dyn Fn() -> Error + Send + Sync>;
    let cases: Vec<(&str, Make)> = vec![
        (
            "could not connect, or the connection was lost",
            Box::new(move || io(io::ErrorKind::ConnectionRefused)),
        ),
        ("timed out", Box::new(move || io(io::ErrorKind::TimedOut))),
        (
            "the TLS handshake failed",
            Box::new(|| transport::Error::Handshake("SECRET".into()).into()),
        ),
        (
            "the KMS's answer cannot be read",
            Box::new(|| transport::Error::Http("SECRET".into()).into()),
        ),
        (
            "it could not be asked",
            Box::new(|| Error::Refused("SECRET".into())),
        ),
    ];
    let expected: Vec<&str> = cases.iter().map(|(why, _)| *why).collect();
    for (why, make) in cases {
        store.check_with(why, move || Err(make()));
    }
    let _guard = listening(&server, &store);
    let CheckOutcome::Checked(checks) = only(server.check(RECIPES, "*", LONG).unwrap()) else {
        panic!("not checked")
    };
    let told: Vec<&str> = checks
        .iter()
        .map(|check| check.result.as_ref().unwrap_err().as_str())
        .collect();
    assert_eq!(told, expected);
}

// --- The command ------------------------------------------------------------------

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kmipkit-agility-server"))
        .arg("check")
        .args(arguments)
        .output()
        .unwrap()
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn the_command_asks_the_server_that_runs() {
    let certificates = Certificates::new();
    let folder = folder("command");
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let kms = cosmian("5.30.0");
    store.check_with("main", connect(&kms));
    let _guard = listening(&server, &store);
    let asked = common::folder("command-asked");
    write(&asked, "fine", &policy("fine", "DES", "AES"));
    write(&asked, "refused", &policy("refused", "DES", "Twofish"));
    write(&asked, "wrong", "format: 1\nname: wrong\nrecipe: {}\n");
    let (fine, refused, wrong) = (
        asked.join("fine.yaml"),
        asked.join("refused.yaml"),
        asked.join("wrong.yaml"),
    );
    let of = ["--folder", path(&folder), "--wait", "10", "--cn"];
    let check = |file: &Path, cn: &str| {
        let output = run(&[&[path(file)], &of[..], &[cn]].concat());
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (code, out, _) = check(&fine, "cli*");
    assert_eq!(code, Some(0), "{out}");
    for said in [
        "client  connection",
        "main: Cosmian KMS 5.30.0",
        "fine-dek  yes",
    ] {
        assert!(out.contains(said), "{out}");
    }
    let (code, out, _) = check(&refused, "cli*");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("refused-dek  no"), "{out}");
    let (code, _, error) = check(&fine, "nobody");
    assert_eq!(code, Some(1));
    assert!(error.contains("\"nobody\""), "{error}");
    let (code, _, error) = check(&wrong, "*");
    assert_eq!(code, Some(2));
    assert!(error.contains("line 3, column 1"), "{error}");
    assert_eq!(
        run(&[path(&fine), "--folder", path(&folder)]).status.code(),
        Some(2),
        "no --cn"
    );

    only_queried(&kms, 2);
    let left = std::fs::read_dir(folder.join(".state/checks")).unwrap();
    assert_eq!(left.count(), 0, "nothing is left");

    // Files that are no question: taken away, and the server goes on.
    let checks = folder.join(".state/checks");
    std::fs::write(checks.join("a.question.json"), "{").unwrap();
    std::fs::write(checks.join("b.question.json"), "{}").unwrap();
    std::fs::write(checks.join("c.question.json"), vec![b' '; 2 << 20]).unwrap();
    std::fs::write(
        checks.join("d.question.json"),
        r#"{"policy":"","cn":"*","wait":-1}"#,
    )
    .unwrap();
    // An answer nobody read.
    std::fs::write(checks.join("e.answer.json"), "{}").unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(3 * 3600);
    let file = std::fs::File::options()
        .write(true)
        .open(checks.join("e.answer.json"));
    file.unwrap().set_modified(old).unwrap();
    eventually("taken away", || {
        (std::fs::read_dir(&checks).unwrap().count() == 0).then_some(())
    });
    assert_eq!(check(&fine, "*").0, Some(0));
}

#[test]
fn a_server_that_does_not_run_is_said() {
    let state = folder("not-running");
    std::fs::create_dir(state.join("checks")).unwrap();
    let text = policy("fine", "DES", "AES");
    let why = check_with_server(&state, &text, "*", Duration::from_millis(100)).unwrap_err();
    assert!(why.contains("no central server took the question"), "{why}");
    assert_eq!(std::fs::read_dir(state.join("checks")).unwrap().count(), 0);

    // Nor was one ever there.
    let nowhere = state.join("nowhere");
    let why = check_with_server(&nowhere, &text, "*", LONG).unwrap_err();
    assert!(why.contains("no central server keeps its state"), "{why}");

    write(&state, "fine", &text);
    let file = state.join("fine.yaml");
    let output = run(&[
        path(&file),
        "--cn",
        "*",
        "--state",
        path(&state),
        "--wait",
        "0.1",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("no central server took the question"),
        "{error}"
    );
}

#[test]
fn a_store_of_another_source_may_register_too() {
    let folder = folder("other-source");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let store = Store::builder(Source::folder(&folder)).build();
    store.check_with("main", || panic!("nobody asks"));
    store.guard(Mode::Enforce).unwrap();
}

/// A program that refuses every question with a message of so many letters.
struct Refuses(usize);

impl Handler for Refuses {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_message_extensions(
        &mut self,
        _: kmipkit::protocol::Enumerated<Operation>,
        _: &[kmipkit::protocol::message::MessageExtension],
        _: Version,
    ) -> Result<Vec<kmipkit::protocol::message::MessageExtension>, Refusal> {
        let why = "a".repeat(self.0);
        let reason = kmipkit::spec::ResultReason::InvalidField;
        Err(Refusal::new(reason, why))
    }
}

#[test]
fn why_a_program_refuses_a_check_is_cut() {
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("refuses"));
    program(&certificates, &server, Refuses(1 << 20), || {
        let outcome = only(server.check(RECIPES, "*", LONG).unwrap());
        assert_eq!(outcome, CheckOutcome::Failed("a".repeat(500)));
    });
}

#[test]
fn the_answers_of_all_the_programs_have_a_size() {
    let certificates = Certificates::new();
    let server = server(&certificates, &folder("many-answers"));
    // Each may answer with 1 MiB, and all of them together with 16.
    let answer = format!(r#"{{"state":"invalid","why":"{}"}}"#, "a".repeat(1_000_000));
    for _ in 0..18 {
        let mut client = Client::builder("localhost")
            .port(server.local_addr().port())
            .tls(certificates.config())
            .connect()
            .unwrap();
        let mut says = Says(answer.clone());
        std::thread::spawn(move || client.serve(&mut says));
    }
    eventually("they listen", || (listeners(&server) == 18).then_some(()));
    let answers = server.check(RECIPES, "*", LONG * 6).unwrap();
    let (kept, over): (Vec<_>, Vec<_>) = answers
        .iter()
        .partition(|answer| matches!(answer.outcome, CheckOutcome::Invalid(_)));
    assert_eq!((kept.len(), over.len()), (16, 2));
    for answer in over {
        let CheckOutcome::Failed(why) = &answer.outcome else {
            panic!("{answer:?}")
        };
        assert!(why.contains("over 16777216 bytes"), "{why}");
    }
}

/// The names of the files of `folder`.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn only_what_a_check_leaves_is_taken_away() {
    let certificates = Certificates::new();
    let folder = folder("leftovers");
    let _server = server(&certificates, &folder);
    let checks = folder.join(".state/checks");
    let old = |folder: &Path, name: &str| {
        std::fs::write(folder.join(name), "{}").unwrap();
        let hours = std::time::SystemTime::now() - Duration::from_secs(3 * 3600);
        let file = std::fs::File::options().write(true).open(folder.join(name));
        file.unwrap().set_modified(hours).unwrap();
    };
    let own = [
        "1.answer.json",
        "2.answer.json.0a1b.new",
        "3.question.json.0a1b.new",
    ];
    let others = ["a.answer.json.txt", "notes.new", "notes.txt"];
    for name in own.iter().chain(&others) {
        old(&checks, name);
    }
    eventually("its own files go", || {
        (names(&checks).len() <= others.len()).then_some(())
    });
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(names(&checks), others);

    // In the place of its folder, a link to another: nothing there is its.
    #[cfg(unix)]
    {
        let elsewhere = common::folder("leftovers-elsewhere");
        for name in own {
            old(&elsewhere, name);
        }
        std::fs::remove_dir_all(&checks).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &checks).unwrap();
        std::thread::sleep(Duration::from_millis(1000));
        assert_eq!(names(&elsewhere), own);
    }
}

#[test]
fn so_many_questions_are_asked_at_once_and_the_others_wait() {
    let certificates = Certificates::new();
    let folder = folder("many-questions");
    let server = server(&certificates, &folder);
    let never = r#"{"state":"pending"}"#;
    program(&certificates, &server, Says(never.into()), || {
        let checks = folder.join(".state/checks");
        let question = serde_json::json!({ "policy": RECIPES, "cn": "*", "wait": 3.0 });
        for number in 0..11 {
            // Whole at once, as the command writes it.
            let half = checks.join(format!("{number}.new"));
            std::fs::write(&half, question.to_string()).unwrap();
            std::fs::rename(half, checks.join(format!("{number}.question.json"))).unwrap();
        }
        let left = |ending: &str| {
            let names = names(&checks);
            names.iter().filter(|name| name.ends_with(ending)).count()
        };
        eventually("eight are taken", || {
            (left(".question.json") == 3).then_some(())
        });
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(left(".question.json"), 3);
        eventually("the others in their turn", || {
            (left(".answer.json") == 11).then_some(())
        });
    });
}

/// Whoever may leave a question there may put anything in the place of the
/// answer: who asked is not held by it.
#[cfg(unix)]
#[test]
fn an_answer_that_is_not_a_file_is_not_waited_for() {
    let state = folder("answer-pipe");
    let checks = state.join("checks");
    std::fs::create_dir(&checks).unwrap();
    let text = policy("fine", "DES", "AES");
    let (told, asked) = mpsc::channel();
    let asking = state.clone();
    std::thread::spawn(move || {
        let answer = check_with_server(&asking, &text, "*", Duration::from_secs(2));
        told.send(answer).unwrap();
    });
    let question = eventually("the question", || {
        let names = names(&checks);
        names
            .into_iter()
            .find(|name| name.ends_with(".question.json"))
    });
    let answer = checks.join(question.replace(".question.", ".answer."));
    let made = Command::new("mkfifo").arg(&answer).status().unwrap();
    assert!(made.success());
    let answer = asked.recv_timeout(Duration::from_secs(20));
    let why = answer.expect("it waits for the pipe").unwrap_err();
    assert!(why.contains("not a file"), "{why}");
}

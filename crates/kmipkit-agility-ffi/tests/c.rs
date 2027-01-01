//! The C ABI of `kmipkit-agility` used from C, with the core's library in
//! the same program: compiles `tests/c/agility.c` against both headers and
//! both libraries, with the address and undefined-behaviour sanitizers,
//! runs it against the fake server of kmipkit's tests, and looks at what
//! the server received.
//!
//! A C compiler (`cc`, or the one `CC` names) is needed. Only on Unix.

#![cfg(unix)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/fips/mod.rs"]
mod fips;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;
#[path = "../../kmipkit/tests/watching/mod.rs"]
mod watching;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use certificates::Certificates;
use kmipkit::spec::{Enumeration, Operation, State};
use openssl::pkey::PKey;
use openssl::rsa::Rsa;

const COMMON_CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/common/cases.txt");

/// Builds both libraries as a C program links them, and says where they are.
/// Once for all the tests: another build puts the files in place again, and a
/// test that links at that moment does not find them.
fn library_dir() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(build_libraries).clone()
}

fn build_libraries() -> PathBuf {
    let built = Command::new(env!("CARGO"))
        .args([
            "build",
            "--package",
            "kmipkit-ffi",
            "--package",
            "kmipkit-agility-ffi",
            "--quiet",
        ])
        .args(cfg!(feature = "vendored-openssl").then_some(
            "--features=kmipkit-ffi/vendored-openssl,kmipkit-agility-ffi/vendored-openssl",
        ))
        .status()
        .expect("cargo runs");
    assert!(built.success(), "the two C libraries do not build");
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory")
        .join("debug")
}

/// How the program links: `-l` and the library directory, for the shared
/// libraries; the full paths of the archives, for the static ones.
fn compile(source: &Path, program: &Path, link: &[String]) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".into());
    let output = Command::new(&compiler)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wsign-conversion",
            "-Werror",
            "-g",
        ])
        .args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
        ])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg("-I")
        .arg(crate_dir.join("../kmipkit-ffi/include"))
        // common.h, which the examples share with the core's.
        .arg("-I")
        .arg(crate_dir.join("../kmipkit-ffi/examples"))
        .arg(source)
        .arg("-o")
        .arg(program)
        .args(link)
        .output()
        .unwrap_or_else(|error| panic!("cannot run the C compiler `{compiler}`: {error}"));
    assert!(
        output.status.success(),
        "{} does not compile:\n{}",
        source.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The private and the public key, in PEM, of who signs policies.
fn policy_keys() -> (Vec<u8>, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    (
        key.private_key_to_pem_pkcs8().unwrap(),
        key.public_key_to_pem().unwrap(),
    )
}

/// `tests/c/<source>.c`, linked one way, run against a fresh server: what
/// it printed, and the server.
fn run(source: &str, name: &str, link: &[String]) -> (String, servers::Server) {
    let certificates = Certificates::new();
    let server = match source {
        "certificates" => servers::serve_certificates(&certificates),
        "references" => servers::serve_references(&certificates),
        _ => servers::serve(&certificates, 0),
    };
    let references = servers::serve_references(&certificates);
    let endless = servers::serve(&certificates, 0);
    endless.state.lock().unwrap().never_ends = true;
    let links = servers::serve_links_by_name(&certificates);
    {
        let mut state = server.state.lock().unwrap();
        state.certifies = true; // answers Create Key Pair
        state.rekeyed_state = Some(State::PreActive); // the library activates it
        state.signs = true;
        // Cosmian KMS is the second kind: no output named, no tag asked for.
        state.encrypts_names = name == "migration-forgets";
        state.makes_ivs = name == "migration-forgets";
        state.repeats_names = name == "rotation"; // two keys are "twice"
        state.authenticates = name == "migration" || name == "common";
    }
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-{name}"));
    fs::create_dir_all(&directory).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    // A server for each line of these cases, and the operation it has to be sent
    // once: that of the line, or Create. The last is done over the pool and with
    // the client.
    let once: Vec<_> = [
        "agility_new_key_is_asked_for_once",
        "agility_key_or_create_after_a_lost_answer",
        "agility_key_or_create_after_a_lost_answer",
    ]
    .iter()
    .map(|case| {
        let list = fs::read_to_string(COMMON_CASES).unwrap();
        let rows = list
            .lines()
            .skip_while(|line| *line != format!("case {case}"))
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.strip_prefix("data ")?.split_once(' '));
        rows.map(|(script, operation)| {
            let line = fake::line::Line::script(script);
            let port = servers::serve_line(&certificates, &line);
            let operation = Operation::from_wire_name(operation).unwrap_or(Operation::Create);
            (operation, line, port)
        })
        .collect::<Vec<_>>()
    })
    .collect();
    let [once_ports, key_ports, again] = [0, 1, 2].map(|case: usize| {
        let ports = once[case].iter().map(|(.., port)| port.to_string());
        ports.collect::<Vec<_>>().join(" ")
    });
    let looks = fake::line::Line::script("rotates,GetAttributes:Closes:0");
    let looks_port = servers::serve_line(&certificates, &looks);
    let repeats = servers::serve(&certificates, 0);
    repeats.state.lock().unwrap().repeats_names = true;
    let (signing, trusted) = policy_keys();
    let (other_signing, other_trusted) = policy_keys();
    let policies = directory.join("policies");
    let _ = fs::remove_dir_all(&policies);
    fs::create_dir_all(&policies).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/c/{source}.c"));
    let program = directory.join(name);
    compile(&source, &program, link);
    let output = Command::new(&program)
        .env("KMIP_TEST_RUN", name)
        .env("KMIP_TEST_PORT", server.port.to_string())
        .env(
            "KMIP_TEST_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_TEST_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_TEST_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env("KMIP_TEST_SIGNING_KEY", write("signing.pem", signing))
        .env("KMIP_TEST_TRUSTED_KEY", write("trusted.pem", trusted))
        .env(
            "KMIP_TEST_OTHER_SIGNING_KEY",
            write("other-signing.pem", other_signing),
        )
        .env(
            "KMIP_TEST_OTHER_TRUSTED_KEY",
            write("other-trusted.pem", other_trusted),
        )
        .env("KMIP_TEST_FOLDER", &policies)
        .env("KMIP_TEST_REFERENCES_PORT", references.port.to_string())
        .env("KMIP_TEST_ENDLESS_PORT", endless.port.to_string())
        .env("KMIP_TEST_LINKS_PORT", links.port.to_string())
        .env("KMIP_TEST_ONCE_PORTS", once_ports)
        .env("KMIP_TEST_KEY_PORTS", format!("{key_ports} {again}"))
        .env("KMIP_TEST_LOOKS_PORT", looks_port.to_string())
        .env("KMIP_TEST_REPEATS_PORT", repeats.port.to_string())
        .env("KMIP_TEST_CASES", COMMON_CASES)
        .env(
            "ASAN_OPTIONS",
            if cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                ""
            },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{name}: {} failed:\n{}{}",
        source.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if name == "common" {
        for (operation, line, _) in once.into_iter().flatten() {
            assert_eq!(line.sent(operation), 1, "{operation:?}");
        }
        let sent = looks.sent.lock().unwrap();
        let sent: Vec<_> = (sent.iter())
            .filter_map(|message| message.batch_items[0].operation.known())
            .filter(|operation| *operation != Operation::DiscoverVersions)
            .collect();
        let read = [Operation::Locate, Operation::GetAttributes];
        let replaced = sent.iter().position(|its| *its == Operation::ReKey);
        assert_eq!(sent[..replaced.unwrap()][2..], [read, read].concat());
    }
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    (printed, server)
}

/// `tests/c/agility.c`, and the *Create* requests the server received.
fn creates(name: &str, link: &[String]) -> Vec<String> {
    let (printed, server) = run("agility", name, link);
    assert_eq!(printed, "agility: ok\n");
    let state = server.state.lock().unwrap();
    state
        .received
        .iter()
        .flat_map(|message| &message.batch_items)
        .filter(|item| item.operation.known() == Some(Operation::Create))
        .map(|item| format!("{:?}", item.payload))
        .collect()
}

/// What the server received: the AES key of 256 bits marked, the one of
/// 128 bits only in Warn mode (unmarked), the key by recipe marked once,
/// with its recipe, and again with no memory left for its identifier.
fn check(creates: &[String]) {
    let marks = |create: &String| create.matches("kmipkit-agility").count();
    // Enforce: marked; Warn, twice: sent as written; by recipe: marked.
    assert_eq!(creates.len(), 5, "{creates:#?}");
    assert_eq!(marks(&creates[0]), 1, "{}", creates[0]);
    assert!(!creates[0].contains("recipe"), "{}", creates[0]);
    assert_eq!(marks(&creates[1]), 0, "{}", creates[1]);
    assert_eq!(marks(&creates[2]), 0, "{}", creates[2]);
    assert_eq!(marks(&creates[3]), 1, "{}", creates[3]);
    assert!(
        creates[3].contains("\\\"recipe\\\":\\\"payments-dek\\\"") && creates[3].contains("orders"),
        "{}",
        creates[3]
    );
    assert_eq!(marks(&creates[4]), 1, "{}", creates[4]);
}

#[test]
fn the_two_shared_libraries_in_one_program() {
    let creates = creates("shared", &shared(&library_dir()));
    check(&creates);
}

/// The common tests of the agility functions (`tests/c/common_cases.c`).
#[test]
fn the_common_tests_pass_from_c() {
    let (printed, _) = run("common_cases", "common", &shared(&library_dir()));
    assert_eq!(printed, "ok\n");
}

/// `tests/c/<source>.c`, whose hook counted its requests: the server
/// received as many, so each passed the hook once. Gives those with several
/// items.
fn counted(source: &str, name: &str) -> Vec<Vec<(Operation, bool)>> {
    let (printed, server) = run(source, name, &shared(&library_dir()));
    let received = &server.state.lock().unwrap().received;
    let of_the_client = [Operation::Query, Operation::DiscoverVersions];
    let sent: Vec<Vec<_>> = received
        .iter()
        .map(|message| {
            let items = message.batch_items.iter();
            items
                .map(|item| (item.operation.known().unwrap(), item.ephemeral.is_some()))
                .collect()
        })
        .filter(|items: &Vec<(Operation, bool)>| !of_the_client.contains(&items[0].0))
        .collect();
    assert_eq!(printed, format!("{} requests\n", sent.len()));
    sent.into_iter().filter(|items| items.len() > 1).collect()
}

/// `tests/c/rotation.c`: keys by name, rotation and the inventory.
#[test]
fn a_rotation_with_the_client_of_the_other_library() {
    assert_eq!(counted("rotation", "rotation"), Vec::<Vec<_>>::new());
}

/// `tests/c/migration.c`: the three procedures of decision 0040. Two or four
/// requests go in one message, and the server is asked not to give the
/// plaintext.
#[test]
fn a_migration_with_the_client_of_the_other_library() {
    let pair = [(Operation::Decrypt, true), (Operation::Encrypt, false)];
    let messages = counted("migration", "migration");
    assert!(messages.contains(&pair.to_vec()), "{messages:?}");
    assert!(messages.contains(&[pair, pair].concat()), "{messages:?}");
    for message in messages {
        assert!(message.chunks(2).all(|items| items == pair), "{message:?}");
    }
    counted("migration", "migration-forgets");
}

/// `tests/c/references.c`: what a server of KMIP 3.0 names by a reference.
#[test]
fn a_reference_is_given_as_one() {
    let (printed, _) = run("references", "references", &shared(&library_dir()));
    assert_eq!(printed, "references: ok\n");
}

/// `tests/c/certificates.c`: those that expire, and their renewal, without a
/// guard (decision 0059).
#[test]
fn certificates_are_renewed_with_the_client_of_the_other_library() {
    assert_eq!(
        counted("certificates", "certificates"),
        Vec::<Vec<_>>::new()
    );
}

/// The header is also one a C++ program includes without a warning: the
/// `_INIT` macros and the functions written in it.
#[test]
fn the_header_is_accepted_by_a_c_plus_plus_compiler() {
    let compiler = env::var("CXX").unwrap_or_else(|_| "c++".into());
    if Command::new(&compiler).arg("--version").output().is_err() {
        eprintln!("no C++ compiler (`{compiler}`): not checked");
        return;
    }
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-header.cpp");
    let program = "#include \"kmipkit_agility.h\"\n\nint main()\n{\n    \
                   kmip_agility_task task = KMIP_AGILITY_TASK_INIT;\n    \
                   kmip_agility_step step = KMIP_AGILITY_STEP_INIT;\n    \
                   kmip_agility_run(nullptr, nullptr, &task, &step, nullptr, nullptr);\n    \
                   kmip_agility_step_free(&step);\n    \
                   kmip_agility_encrypted encrypted = KMIP_AGILITY_ENCRYPTED_INIT;\n    \
                   kmip_agility_sign_with key = KMIP_AGILITY_SIGN_WITH_INIT;\n    \
                   kmip_agility_signature signature = KMIP_AGILITY_SIGNATURE_INIT;\n    \
                   task.encrypted = &encrypted;\n    task.keys[0] = &key;\n    \
                   task.signatures[0] = &signature;\n    \
                   kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;\n    \
                   kmip_agility_renew_certificate(nullptr, &renewal, &step, nullptr, nullptr);\n    \
                   kmip_agility_inventory_options options = KMIP_AGILITY_INVENTORY_OPTIONS_INIT;\n    \
                   kmip_agility_inventory(nullptr, nullptr, &options, nullptr, nullptr, nullptr);\n}\n";
    fs::write(&source, program).unwrap();
    for standard in ["-std=c++11", "-std=c++17"] {
        let output = Command::new(&compiler)
            .args([standard, "-Wall", "-Wextra", "-Wpedantic", "-Werror"])
            .arg("-fsyntax-only")
            .arg("-I")
            .arg(crate_dir.join("include"))
            .arg("-I")
            .arg(crate_dir.join("../kmipkit-ffi/include"))
            .arg(&source)
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{standard}:\n{errors}");
    }
}

/// The two static libraries carry each a copy of Rust's standard library:
/// the program still links (decision 0036 asked for this to be tried).
/// Only on Linux: elsewhere the system's OpenSSL is not where the linker
/// looks by itself.
#[cfg(target_os = "linux")]
#[test]
fn the_two_static_libraries_in_one_program() {
    let library = library_dir();
    let creates = creates(
        "static",
        &[
            library.join("libkmipkit_agility_c.a").display().to_string(),
            library.join("libkmipkit_c.a").display().to_string(),
            "-lssl".into(),
            "-lcrypto".into(),
            "-lpthread".into(),
            "-ldl".into(),
            "-lm".into(),
        ],
    );
    check(&creates);
}

/// Compiles the example `examples/<name>.c` and runs it from the root of
/// the repository against a fresh fake server, as the guide says to: what
/// it printed. It must leave nothing behind on the server.
fn run_example(name: &str) -> String {
    run_example_with(name, &[], true)
}

/// The same, with arguments, and with the leak checker only if `leaks`.
fn run_example_with(name: &str, arguments: &[&Path], leaks: bool) -> String {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let printed = run_example_on(name, arguments, leaks, &certificates, &server);
    assert_eq!(
        server.state.lock().unwrap().stored(),
        0,
        "{name} left objects behind"
    );
    printed
}

/// The same, on a server of the test.
fn run_example_on(
    name: &str,
    arguments: &[&Path],
    leaks: bool,
    certificates: &Certificates,
    server: &servers::Server,
) -> String {
    let library = library_dir();
    {
        let mut state = server.state.lock().unwrap();
        (state.certifies, state.signs) = (true, true);
        // As Cosmian KMS: the example then allows the plaintext to come.
        (state.authenticates, state.encrypts_names) = (true, name == "policy_migrate");
    }
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-example-{name}"));
    fs::create_dir_all(&directory).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let program = directory.join(name);
    compile(
        &crate_dir.join(format!("examples/{name}.c")),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        .args(arguments)
        .current_dir(crate_dir.join("../.."))
        .env("KMIP_HOST", "localhost")
        .env("KMIP_PORT", server.port.to_string())
        .env(
            "KMIP_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env(
            "CENTRAL_CERT",
            write("server.pem", certificates.server.certificate_pem()),
        )
        .env(
            "CENTRAL_KEY",
            write("server.key", certificates.server.key_pem()),
        )
        .env_remove("KMIP_TRACE")
        .env_remove("KMIP_PROFILE")
        .env(
            "ASAN_OPTIONS",
            if leaks && cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                "detect_leaks=0"
            },
        )
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{name}: {printed}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    printed
}

/// `examples/policy.c`, which `docs/c/agility.md` shows: a key by recipe,
/// and a DES key refused.
#[test]
fn the_example_of_a_policy_runs() {
    let printed = run_example("policy");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 2, "{printed}");
    assert!(
        lines[0].starts_with("made ") && lines[0].ends_with(" as the recipe payments-dek says"),
        "{printed}"
    );
    assert!(
        lines[1].starts_with("refused, as the policy says: ") && lines[1].contains("no-des"),
        "{printed}"
    );
}

/// `examples/policy_rollout.c`: a stricter policy in warn mode, enforced,
/// and replaced.
#[test]
fn the_example_of_a_rollout_runs() {
    let printed = run_example("policy_rollout");
    let lines: Vec<&str> = printed.lines().collect();
    let refused = "Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired";
    assert_eq!(lines.len(), 6, "{printed}");
    assert_eq!(
        lines[0],
        format!("policy strict, rule aes-256: refused (would be, once enforced): {refused}")
    );
    assert!(lines[1].starts_with("warn mode: made "), "{printed}");
    assert_eq!(
        lines[2],
        format!("policy strict, rule aes-256: refused: {refused}")
    );
    // The library's words for a refusal come first.
    assert!(
        lines[3].starts_with("enforced: refused: ")
            && lines[3].ends_with(&format!("policy \"strict\", rule \"aes-256\": {refused}")),
        "{printed}"
    );
    assert_eq!(
        lines[4],
        "policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged"
    );
    assert!(lines[5].starts_with("policy relaxed: made "), "{printed}");
}

/// `examples/policy_signed.c`: only signed policies, and no older version.
#[test]
fn the_example_of_signed_policies_runs() {
    let (private, public) = policy_keys();
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-example-signed-keys");
    fs::create_dir_all(&directory).unwrap();
    let (signing, trusted) = (directory.join("signing.pem"), directory.join("trusted.pem"));
    fs::write(&signing, private).unwrap();
    fs::write(&trusted, public).unwrap();
    let printed = run_example_with("policy_signed", &[&signing, &trusted], true);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 5, "{printed}");
    assert!(lines[0].starts_with("made "), "{printed}");
    assert!(
        lines[1].starts_with("the store says: ") && lines[1].contains("signature"),
        "{printed}"
    );
    assert_eq!(lines[2], "AES-128 is still refused");
    assert_eq!(lines[3], "the store put the new signed version in force");
    assert!(
        lines[4].starts_with("the store says of the older signed version: ")
            && lines[4].contains("serial 1 is not above 2"),
        "{printed}"
    );
}

/// `examples/store.c`: a policy in a folder, changed while the program
/// runs; a stricter version is put in force, a mistaken one is reported and
/// the previous one stays.
#[test]
fn the_example_of_a_store_runs() {
    let printed = run_example("store");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 6, "{printed}");
    let applied = "the store put a new version of payments in force";
    let made = |line: &str| {
        line.starts_with("made ") && line.ends_with(" as the recipe payments-dek says")
    };
    assert!(
        lines[0] == applied && made(lines[1]) && lines[2] == applied,
        "{printed}"
    );
    assert!(
        lines[3].starts_with("refused, as the new version says: ") && lines[3].contains("ChaCha20"),
        "{printed}"
    );
    assert!(
        lines[4].starts_with("the store says of payments: "),
        "{printed}"
    );
    assert!(made(lines[5]), "{printed}");
}

/// The folder of a central server for the example `name`: the sample
/// policy, given to every program.
fn central_folder(name: &str) -> PathBuf {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-example-{name}-folder"));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        crate_dir.join("../../docs/agility/samples/payments.yaml"),
        folder.join("payments.yaml"),
    )
    .unwrap();
    fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )
    .unwrap();
    folder
}

/// `examples/policy_check.c`: the program's own KMS, then the central server
/// asking about two connections. The fake server does not say what it is:
/// no recipe is a *yes*.
#[test]
fn the_example_of_a_check_runs() {
    let folder = central_folder("policy_check");
    let printed = run_example_with("policy_check", &[&folder], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 3, "{printed}");
    assert!(
        lines[0].starts_with("this program's KMS: {")
            && lines[0].contains(r#""can":"no""#)
            && lines[0].contains(r#""can":"unknown""#),
        "{printed}"
    );
    assert!(
        lines[1].contains(r#""name":"main""#) && lines[1].contains(r#""name":"backup""#),
        "{printed}"
    );
    assert_eq!(lines[2], "trouble: yes");
}

/// `examples/policy_rotate.c`: a key found by its name, rotated; what the
/// old one encrypted is still read, and both are in the inventory.
#[test]
fn the_example_of_a_rotation_runs() {
    let printed = run_example("policy_rotate");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 8, "{printed}");
    assert_eq!(lines[0], "rotated because it was due: no");
    assert_eq!(lines[1], "rotated, with problems: no");
    assert!(lines[2].contains(r#""problems":[]"#), "{printed}");
    for line in &lines[3..] {
        assert!(line.ends_with(": yes"), "{printed}");
    }
}

/// `examples/certificate_expiry.c`: the list, and a renewal.
#[test]
fn the_example_of_certificates_runs() {
    let certificates = Certificates::new();
    let server = servers::serve_certificates(&certificates);
    let run = |arguments: &[&Path]| {
        run_example_on(
            "certificate_expiry",
            arguments,
            true,
            &certificates,
            &server,
        )
    };
    let printed = run(&[]);
    assert!(printed.contains(r#""expiring":true"#), "{printed}");
    let printed = run(&[Path::new("fake-3")]);
    assert!(
        printed.starts_with("renewed, with problems: no\n"),
        "{printed}"
    );
    assert!(!run(&[]).contains(r#""expiring":true"#));
}

/// `examples/kms_cbom.c`: the keys and the certificates, without policies.
#[test]
fn the_example_of_a_cbom_runs() {
    let certificates = Certificates::new();
    let server = servers::serve_certificates(&certificates);
    let printed = run_example_on("kms_cbom", &[], true, &certificates, &server);
    for expected in [
        r#""specVersion": "1.6""#,
        r#""assetType": "certificate""#,
        r#""name": "web-key""#,
    ] {
        assert!(printed.contains(expected), "{printed}");
    }
    assert!(!printed.contains("kmipkit:rules-today"), "{printed}");
}

/// `examples/policy_migrate.c`: a key replaced, its data under the new one,
/// and two signatures, of which one altered is not enough.
#[test]
fn the_example_of_a_migration_runs() {
    let printed = run_example("policy_migrate");
    let expected = "migrated: yes, with problems: no
there is nothing more to migrate: yes
the server needs the plaintext to come to the program
the letter is read with the new key: yes
the two signatures: valid, valid
with one altered, refused: not valid, valid
if one is enough: not valid, valid
";
    assert_eq!(printed, expected);
}

/// `examples/central.c`: a central server and a store of the same program,
/// a key by recipe, a new version pushed and in force. Without the leak
/// checker: the server does not wait for the threads of its connections,
/// which may still hold what they read when the example ends.
#[test]
fn the_example_of_a_central_server_runs() {
    let printed = run_example_with("central", &[&central_folder("central")], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert!(
        lines[0].starts_with("the central server listens on 127.0.0.1:"),
        "{printed}"
    );
    assert!(
        lines[1].starts_with("made ") && lines[1].ends_with(" as the recipe says"),
        "{printed}"
    );
    // None, if the server had read the folder by itself already.
    assert!(
        lines[2] == "the server pushed 1 new version(s)"
            || lines[2] == "the server pushed 0 new version(s)",
        "{printed}"
    );
    assert!(
        lines[3].starts_with("refused, as the new version says: ") && lines[3].contains("ChaCha20"),
        "{printed}"
    );
    assert_eq!(lines[4], "what the server knows:", "{printed}");
    assert!(printed.contains("\"payments\""), "{printed}");
}

/// `examples/policy_async.c`: one guard for an asynchronous pool.
#[test]
fn the_example_of_an_asynchronous_pool_runs() {
    let printed = run_example("policy_async");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 3, "{printed}");
    assert!(
        lines[0].starts_with("made ") && lines[0].ends_with(" as the recipe payments-dek says"),
        "{printed}"
    );
    assert!(
        lines[1].starts_with("refused: ") && lines[1].contains("no-des"),
        "{printed}"
    );
    assert_eq!(lines[2], "the name leads to another key: yes", "{printed}");
}

/// `examples/policy_tag.c`: the mark of a key, read back and looked for.
#[test]
fn the_example_of_the_mark_runs() {
    let printed = run_example("policy_tag");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 3, "{printed}");
    assert!(
        lines[0].starts_with("policy \"payments\", version ") && lines[0].ends_with(", serial 1"),
        "{printed}"
    );
    let version = lines[0]
        .split(", ")
        .nth(1)
        .unwrap()
        .trim_start_matches("version ");
    let (key, mark) = lines[1].split_once(" was made under ").unwrap();
    assert!(
        mark.contains(version) && mark.contains(r#""recipe":"payments-dek""#),
        "{printed}"
    );
    assert_eq!(
        lines[2],
        format!("a Locate by it finds 1 key(s), {key} among them: true")
    );
}

/// `examples/policy_from_kmip.c`: a policy kept on the KMS, replaced. The
/// objects of both versions are removed.
#[test]
fn the_example_of_a_policy_on_the_kms_runs() {
    let printed = run_example("policy_from_kmip");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 4, "{printed}");
    assert!(
        lines[0].starts_with("the store read the policy from the object "),
        "{printed}"
    );
    assert!(lines[1].starts_with("made "), "{printed}");
    assert_eq!(lines[2], "the store says of the policy: Applied");
    assert!(
        lines[3].starts_with("refused, as the new version says: ") && lines[3].contains("ChaCha20"),
        "{printed}"
    );
}

/// A folder the example `name` makes.
fn new_folder(name: &str) -> PathBuf {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-example-{name}-folder"));
    let _ = fs::remove_dir_all(&folder);
    folder
}

/// `examples/policy_targeting.c`: a policy given to the program, and taken
/// away. Without the leak checker, as every example of a central server.
#[test]
fn the_example_of_targeting_runs() {
    let folder = new_folder("policy_targeting");
    let printed = run_example_with("policy_targeting", &[&folder], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 5, "{printed}");
    assert_eq!(lines[0], r#"given: ["payments"]"#);
    assert!(
        lines[1].starts_with(r#"the store: "orders" Applied: fingerprint orders-"#),
        "{printed}"
    );
    assert_eq!(lines[2], r#"given: ["orders", "payments"]"#);
    assert_eq!(
        lines[3],
        r#"the store: "orders" Withdrawn: no longer given; no longer applied"#
    );
    assert_eq!(lines[4], r#"given: ["payments"]"#);
}

/// `examples/policy_deprecate.c`: a policy deprecated, and restored.
#[test]
fn the_example_of_a_deprecated_policy_runs() {
    let folder = new_folder("policy_deprecate");
    let printed = run_example_with("policy_deprecate", &[&folder], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert!(lines[0].starts_with("made "), "{printed}");
    assert!(lines[1].ends_with("payments.yaml: deprecated"), "{printed}");
    assert_eq!(lines[2], r#"the store: "payments" Deprecated"#);
    assert!(
        lines[3].starts_with("refused: ") && lines[3].contains("payments-dek"),
        "{printed}"
    );
    assert_eq!(lines[4], "what the server knows:");
    assert!(printed.contains(r#""state": "deprecated""#), "{printed}");
    let last = &lines[lines.len() - 2..];
    assert_eq!(last[0], r#"the store: "payments" Applied"#);
    assert!(
        last[1].starts_with("made ") && last[1].ends_with(" again"),
        "{printed}"
    );
}

/// The shared libraries, as `-l` flags.
fn shared(library: &Path) -> Vec<String> {
    vec![
        "-L".into(),
        library.display().to_string(),
        format!("-Wl,-rpath,{}", library.display()),
        "-lkmipkit_agility_c".into(),
        "-lkmipkit_c".into(),
        "-lpthread".into(),
    ]
}

/// The store from C (`tests/c/store.c`): a folder that changes while the
/// program runs, and the policy "payments" of serial 5, an *Opaque Object*
/// of the fake server, read through the store's own connection.
#[test]
fn the_store() {
    use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};

    // The crate openssl writes no archive without the MAC that provider refuses.
    if fips::refuses(
        "the stores of policies in C, which take their identity from a PKCS#12 archive",
    ) {
        return;
    }
    let library = library_dir();
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let (https, seen) = servers::serve_https(&certificates, servers::Reply::KeepAlive);
    let policy = "format: 1\nname: payments\nserial: 5\nrules:\n  - rule: no-des\n    \
                  field: Cryptographic Algorithm\n    deny: [DES]\n";
    let builder = kmipkit::Client::builder("localhost")
        .tls(certificates.config())
        .version(kmipkit::Version::V2_1);
    for builder in [
        builder.clone().port(server.port),
        builder.port(https).https(),
    ] {
        let mut admin = builder.connect().unwrap();
        admin
            .register(ManagedObject::OpaqueObject(OpaqueObject::new(
                0x8000_0001_u32,
                policy.as_bytes().to_vec(),
            )))
            .name("payments")
            .send()
            .unwrap();
    }
    let archive = openssl::pkcs12::Pkcs12::builder()
        .pkey(&certificates.client.key)
        .cert(&certificates.client.certificate)
        .build2(certificates::KEY_PASSPHRASE)
        .unwrap()
        .to_der()
        .unwrap();

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-store");
    let folder = directory.join("policies");
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&folder).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let (signing, trusted) = policy_keys();
    let program = directory.join("store");
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    compile(
        &crate_dir.join("tests/c/store.c"),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        // The library's logs, as the environment asks.
        .env("KMIPKIT_LOG", "info")
        .env_remove("KMIPKIT_LOG_FILE")
        .env("KMIP_TEST_FOLDER", &folder)
        .env("KMIP_TEST_SIGNING_KEY", write("signing.pem", signing))
        .env("KMIP_TEST_TRUSTED_KEY", write("trusted.pem", trusted))
        .env("KMIP_TEST_PORT", server.port.to_string())
        .env("KMIP_TEST_HTTPS_PORT", https.to_string())
        .env("KMIP_TEST_PKCS12_LEN", archive.len().to_string())
        .env("KMIP_TEST_PKCS12", write("client.p12", archive))
        .env(
            "KMIP_TEST_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_TEST_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_TEST_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env(
            "ASAN_OPTIONS",
            if cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                ""
            },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "store.c failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "store: ok\n");
    // The policy was read in JSON.
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|(_, content)| content == "application/json"),
        "{seen:?}"
    );
    let logs = String::from_utf8_lossy(&output.stderr);
    assert!(
        logs.contains("kmipkit::agility: conn=- call=- logs at info"),
        "{logs}"
    );
}

/// Every setting of the connection of a store (`tests/c/connection.c`), and the
/// same ones of a client of the other library, which reads them with code of its
/// own: a server for each, that says what it saw.
#[test]
fn the_settings_of_a_connection() {
    // The crate openssl writes no archive without the MAC that provider refuses.
    if fips::refuses("the settings of a connection in C, one of which is a PKCS#12 archive") {
        return;
    }
    let certificates = Certificates::new();
    let cases = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/common/cases.txt");
    let text = fs::read_to_string(&cases).unwrap();
    let lines: Vec<[&str; 5]> = (text.lines())
        .skip_while(|line| *line != "case agility_settings_of_a_connection")
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect::<Vec<_>>()[..].try_into().unwrap())
        .collect();
    let start = |line: &[&str; 5]| watching::watch(&certificates, watching::How::named(line[1]));
    let watched: Vec<_> = (lines.iter())
        .map(|line| [start(line), start(line)])
        .collect();
    let ports: Vec<String> = (watched.iter().flatten())
        .map(|server| server.port.to_string())
        .collect();
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-connection");
    fs::create_dir_all(&directory).unwrap();
    watching::write_files(&certificates, &directory);
    let program = directory.join("connection");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/connection.c");
    compile(&source, &program, &shared(&library_dir()));
    let output = Command::new(&program)
        .env("KMIP_TEST_CASES", &cases)
        .env("KMIP_TEST_FILES", &directory)
        .env("KMIP_TEST_WATCH", ports.join(" "))
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{printed}{errors}");
    assert_eq!(printed.lines().count(), lines.len(), "{printed}{errors}");
    for ((line, watched), came) in lines.iter().zip(&watched).zip(printed.lines()) {
        let [_, _, result, what, wanted] = line;
        assert_eq!(came, format!("{result} {result}"), "{line:?}");
        for (server, who) in watched.iter().zip(["store", "client"]) {
            // The client asks for one thing less than the store.
            if *what != "-" && !(who == "client" && *what == "connections") {
                let seen = server.seen(&what.replace(':', " "));
                assert_eq!(seen, *wanted, "{who}: {line:?}");
            }
        }
    }
}

/// The central server from C (`tests/c/central.c`), with a store of the
/// same program connected to it, and a KMS that says it is a product the
/// verification measured.
#[test]
fn the_central_server() {
    use kmipkit::protocol::operations::ServerInformation;

    // The crate openssl writes no archive without the MAC that provider refuses.
    if fips::refuses("the central servers in C, which take their identity from a PKCS#12 archive") {
        return;
    }
    let library = library_dir();
    let certificates = Certificates::new();
    let kms = servers::serve(&certificates, 0);
    kms.state.lock().unwrap().server_information =
        Some(ServerInformation::default().with(|made| {
            made.server_name = Some("Cosmian KMS".into());
            made.server_version = Some("5.30.0".into());
        }));
    kms.state.lock().unwrap().vendor_identification = Some("cosmian".into());
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-central");
    let folder = directory.join("policies");
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&folder).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let (signing, trusted) = policy_keys();
    let archive = openssl::pkcs12::Pkcs12::builder()
        .pkey(&certificates.server.key)
        .cert(&certificates.server.certificate)
        .build2(certificates::KEY_PASSPHRASE)
        .unwrap()
        .to_der()
        .unwrap();
    let program = directory.join("central");
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    compile(
        &crate_dir.join("tests/c/central.c"),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        .env("KMIP_TEST_FOLDER", &folder)
        .env("KMIP_TEST_SIGNING_KEY", write("signing.pem", signing))
        .env("KMIP_TEST_TRUSTED_KEY", write("trusted.pem", trusted))
        .env("KMIP_TEST_PORT", kms.port.to_string())
        .env(
            "KMIP_TEST_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_TEST_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_TEST_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env(
            "KMIP_TEST_SERVER_CERT",
            write("server.pem", certificates.server.certificate_pem()),
        )
        .env(
            "KMIP_TEST_SERVER_KEY",
            write("server.key", certificates.server.key_pem()),
        )
        .env(
            "KMIP_TEST_SERVER_KEY_ENCRYPTED",
            write("encrypted.key", certificates.server.encrypted_key_pem()),
        )
        .env("KMIP_TEST_SERVER_PKCS12", write("server.p12", archive))
        .env(
            "KMIP_TEST_CRL",
            write("ca.crl", certificates.authority.revocation_list(&[], 7)),
        )
        .env(
            "KMIP_TEST_CRL_WITH_CLIENT",
            write(
                "revoked.crl",
                certificates
                    .authority
                    .revocation_list(&[&certificates.client], 7),
            ),
        )
        .env(
            "KMIP_TEST_VENDOR",
            crate_dir.join("../../vendors/example.yaml"),
        )
        .env(
            "ASAN_OPTIONS",
            if cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                ""
            },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "central.c failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "central: ok\n");
}

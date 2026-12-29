//! The module as a provider of OpenSSL, loaded by the OpenSSL that real programs
//! bring: Python's, the one inside Node.js, and the libraries that are beside an
//! `openssl` program, of any version, which a script of Python calls. Each makes
//! whole handshakes of TLS 1.3 and 1.2, with keys that are in a KMS.
//!
//! `KMIPKIT_PROVIDER_PYTHONS`, `KMIPKIT_PROVIDER_NODES` and
//! `KMIPKIT_PROVIDER_OPENSSLS` are lists of programs, written as a `PATH` is. One
//! that is not set is the program of that name in the `PATH`, and is skipped if
//! there is none. Every program is tried, and the test fails at the end if any of
//! them failed.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use common::certificates::certified;
use common::{Kms, certificates, fake};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;

/// The keys, by the name of their files, which are `NAME.pem` with the
/// certificate and `NAME.key` with the address.
const NAMES: [&str; 4] = ["rsa", "p256", "p384", "p521"];
/// A key that is not in the KMS, in one file with its certificate before it: with
/// the provider or without it, OpenSSL reads such a file.
const PLAIN: &str = "plain";
/// The address of a key that the KMS has not.
const NONE: &str = "none";
/// That of a key that the KMS has, and the configuration of OpenSSL does not let the
/// provider use.
const OTHER: &str = "other";

const PYTHON: &str = include_str!("provider/python.py");
const NODE: &str = include_str!("provider/node.js");
const LIBRARIES: &str = include_str!("provider/libraries.py");

/// The programs a variable names, or the one of the `PATH`.
fn programs(variable: &str, names: &[&str]) -> Vec<PathBuf> {
    if let Some(given) = std::env::var_os(variable) {
        return std::env::split_paths(&given).collect();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path)
        .flat_map(|place| names.iter().map(move |name| place.join(name)))
        .find(|file| file.is_file());
    if found.is_none() {
        eprintln!("SKIPPED: no {names:?} here, and {variable} is not set");
    }
    found.into_iter().collect()
}

fn slashes(path: &Path) -> String {
    // A backslash is an escape in the configuration, and Windows takes a slash.
    path.display().to_string().replace('\\', "/")
}

/// The KMS with every key, and the files of all, in its folder.
fn kms() -> &'static Kms {
    static MADE: OnceLock<Kms> = OnceLock::new();
    MADE.get_or_init(|| {
        let kms = Kms::new("provider");
        let write = |name: &str, text: &[u8]| fs::write(kms.directory.join(name), text).unwrap();
        let curve = |nid| {
            let group = EcGroup::from_curve_name(nid).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        };
        let keys: [PKey<Private>; 4] = [
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
            curve(Nid::X9_62_PRIME256V1),
            curve(Nid::SECP384R1),
            curve(Nid::SECP521R1),
        ];
        let authority = Some(&kms.certificates.authority);
        for (name, key) in NAMES.iter().zip(keys) {
            let own = certified(key, name, authority, Some("localhost"), false);
            let certificate = own.certificate_pem();
            kms.register(name, &own.key_pem(), Some(&certificate));
            write(&format!("{name}.pem"), &certificate);
            write(
                &format!("{name}.key"),
                common::address_file(name).as_bytes(),
            );
        }
        write(
            "none.pem",
            &fs::read(kms.directory.join("p256.pem")).unwrap(),
        );
        write("none.key", common::address_file(NONE).as_bytes());
        let other = certified(
            curve(Nid::X9_62_PRIME256V1),
            OTHER,
            authority,
            Some("localhost"),
            false,
        );
        kms.register(OTHER, &other.key_pem(), None);
        write("other.pem", &other.certificate_pem());
        write("other.key", common::address_file(OTHER).as_bytes());
        let plain = certified(
            curve(Nid::X9_62_PRIME256V1),
            PLAIN,
            authority,
            Some("localhost"),
            false,
        );
        let both = [plain.certificate_pem(), plain.key_pem()].concat();
        write("plain.pem", &both);
        write("plain.key", &both);
        common::provider_config(&kms, &[&NAMES[..], &[NONE]].concat());
        kms
    })
}

/// Runs a program with the configuration or with none: what it printed, and
/// whether it ended well.
fn run(program: &Path, arguments: &[String], names: &[&str], configured: bool) -> (String, bool) {
    let kms = kms();
    let mut command = Command::new(program);
    command
        .args(arguments)
        .arg(slashes(&kms.directory))
        .args(names)
        .env("KMIP_CONFIG", kms.config_file())
        .env_remove("OPENSSL_CONF");
    if configured {
        command.env("OPENSSL_CONF", kms.directory.join("provider.cnf"));
    }
    let output = match command.output() {
        Ok(output) => output,
        Err(why) => return (why.to_string(), false),
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let all = format!("{}{}", text(&output.stdout), text(&output.stderr));
    println!(
        "--- {program:?} {names:?}, configured: {configured}, {}\n{all}",
        output.status
    );
    (all, output.status.success())
}

/// Every program makes every handshake with the configuration, and without it only
/// that of the key that is not in the KMS. A key that the KMS has not is an error,
/// and so is one that the configuration does not let it use,
/// that a program which prints the errors of OpenSSL says. `before` gives the
/// program to start for each one that was named, and its first arguments.
fn every_handshake(
    programs: Vec<PathBuf>,
    says_why: bool,
    before: impl Fn(&Path) -> (PathBuf, Vec<String>),
) {
    let answered = |text: &str, name: &str| {
        ["TLSv1.3", "TLSv1.2"]
            .iter()
            .filter(|version| text.contains(&format!("answered {version} hello, {name}")))
            .count()
    };
    let mut failed = Vec::new();
    for named in programs {
        let (program, arguments) = before(&named);
        let names = [&NAMES[..], &[PLAIN]].concat();
        let (with, ended) = run(&program, &arguments, &names, true);
        let every = names.iter().all(|name| answered(&with, name) == 2);
        let (without, _) = run(&program, &arguments, &names, false);
        let only = NAMES.iter().all(|name| answered(&without, name) == 0);
        let plain = answered(&without, PLAIN) == 2;
        let refused = [
            (NONE, "the KMS has not the private key \"none\""),
            (
                OTHER,
                "the private key \"other\" is not one that may be used",
            ),
        ]
        .into_iter()
        .all(|(name, why)| {
            let (said, ended_well) = run(&program, &arguments, &[name], true);
            !ended_well && (!says_why || said.contains(why))
        });
        if !(ended && every && only && plain && refused) {
            failed.push(named);
        }
    }
    assert!(failed.is_empty(), "FAILED: {failed:?}");
}

fn pythons() -> Vec<PathBuf> {
    programs("KMIPKIT_PROVIDER_PYTHONS", &["python3", "python.exe"])
}

/// Also from many threads at once and, where there is `fork`, in a child of the
/// process that read the key.
#[test]
fn python_serves_tls() {
    every_handshake(pythons(), false, |program| {
        (program.into(), vec!["-c".into(), PYTHON.into()])
    });
}

#[test]
fn node_serves_tls() {
    let nodes = programs("KMIPKIT_PROVIDER_NODES", &["node", "node.exe"]);
    every_handshake(nodes, false, |program| {
        (program.into(), vec!["-e".into(), NODE.into()])
    });
}

#[test]
fn the_libraries_of_openssl_serve_tls() {
    let Some(python) = pythons().pop() else {
        return;
    };
    let openssls = programs("KMIPKIT_PROVIDER_OPENSSLS", &["openssl", "openssl.exe"]);
    every_handshake(openssls, true, |program| {
        let arguments = ["-c", LIBRARIES, &slashes(program)].map(String::from);
        (python.clone(), arguments.into())
    });
}

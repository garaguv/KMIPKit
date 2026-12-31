//! `kmipkit policy server` and its words, against one that the test starts on
//! 127.0.0.1.

use super::policy::{names, signing};
use super::*;

use std::io::{BufRead, BufReader};
use std::process::Child;
use std::time::{Duration, Instant};

use kmipkit::Client;
use kmipkit_agility::{Mode, Source, Store};

/// The program running, killed when the test ends.
struct Running {
    child: Child,
    port: u16,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// With `--trusted` a policy is checked only if one of the keys signed it.
#[test]
fn a_policy_to_check_is_signed_if_it_is_asked() {
    let lab = Lab::new("central-check-signed");
    let folder = folder(&lab);
    let (_, public, _) = signing(&lab, "one");
    let next = lab.path("next.yaml");
    std::fs::write(&next, POLICY).unwrap();
    let args = [
        "policy",
        "server",
        "check",
        &next,
        "--folder",
        &folder,
        "--cn",
        "*",
        "--trusted",
        &public,
    ];
    let ran = lab.bare(&args, &[]);
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(ran.err.contains("is not signed"), "{}", ran.err);
}

/// A folder with a policy for the client of the lab, and none for the rest.
fn folder(lab: &Lab) -> String {
    let folder = lab.path("policies");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(lab.path("policies/test.yaml"), POLICY).unwrap();
    let clients = "format: 1\nclients:\n  - cn: client\n    policies: test\n";
    std::fs::write(lab.path("policies/clients.yaml"), clients).unwrap();
    folder
}

fn start(lab: &Lab, more: &[&str]) -> Running {
    let certificate = lab.certificates.server.certificate_pem();
    std::fs::write(lab.path("server.pem"), certificate).unwrap();
    let key = String::from_utf8(lab.certificates.server.key_pem()).unwrap();
    let key = lab.secret("server.key", &key);
    let mut child = Command::new(env!("CARGO_BIN_EXE_kmipkit"))
        .args(["policy", "server", "--address", "127.0.0.1:0"])
        .args(["--cert", &lab.path("server.pem"), "--key", &key])
        .args(["--ca", &lab.path("ca.pem")])
        .args(more)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let port = line.trim().trim_end_matches("\"}").rsplit(':').next();
    let port = port.and_then(|port| port.parse().ok());
    let port = port.unwrap_or_else(|| panic!("not listening: {line:?}"));
    Running { child, port }
}

/// Waits up to 30 seconds for `ready` to give something.
fn eventually<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = ready() {
            return found;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_central_server_gives_its_policies_and_says_what_it_knows() {
    let lab = Lab::new("central");
    let folder = folder(&lab);
    let server = start(&lab, &["--folder", &folder, "--json"]);

    // What it gives to the client of the lab.
    let port = server.port.to_string();
    let (ca, cert, key) = (
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key"),
    );
    let ran = lab.bare(
        &[
            "policy",
            "fetch",
            "--host",
            "127.0.0.1",
            "--server-name",
            "localhost",
            "--port",
            &port,
            "--ca",
            &ca,
            "--cert",
            &cert,
            "--key",
            &key,
            "--json",
        ],
        &[],
    );
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert_eq!(ran.json()["policies"][0]["policy"], "test");
    assert_eq!(ran.json()["others"], 0);

    // A program that follows it.
    let (config, port) = (lab.certificates.config(), server.port);
    let store = Store::builder(Source::central(move || {
        Client::builder("127.0.0.1")
            .port(port)
            .tls(config.clone().server_name("localhost"))
            .connect()
    }))
    .build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    let state = lab.path("policies/.state");
    let status = || {
        lab.bare(
            &["policy", "server", "status", "--state", &state, "--json"],
            &[],
        )
    };
    let known = eventually("the program is in the status", || {
        let ran = status();
        let known = ran.json();
        let applied = known["clients"].as_array()?.iter().any(|client| {
            client["policies"][0]["state"] == "applied" && client["connected"] == true
        });
        (ran.code == 0 && applied).then_some(known)
    });
    assert_eq!(
        names(&known),
        ["clients", "policies", "problems", "trouble", "written"]
    );
    assert_eq!(known["trouble"], false);
    assert_eq!(known["policies"][0]["name"], "test");
    let text = lab.bare(&["policy", "server", "status", "--folder", &folder], &[]);
    assert!(
        text.out.starts_with("POLICIES\n  test  test-"),
        "{}",
        text.out
    );

    // It is asked, through its folder, whether its KMS can make the keys.
    let next = lab.path("next.yaml");
    std::fs::write(&next, POLICY).unwrap();
    let check = |cn: &str| {
        let args = ["policy", "server", "check", &next, "--folder", &folder];
        lab.bare(
            &[&args[..], &["--wait", "20", "--json", "--cn", cn]].concat(),
            &[],
        )
    };
    let asked = check("cli*");
    assert_eq!(asked.code, 0, "{}{}", asked.out, asked.err);
    assert_eq!(names(&asked.json()), ["answers", "trouble"]);
    assert_eq!(asked.json()["answers"][0]["cn"], "client");
    let nobody = check("nobody");
    assert_eq!(nobody.code, 3, "{}{}", nobody.out, nobody.err);
    assert_eq!(nobody.json()["answers"], serde_json::json!([]));

    // A file that is not a policy is trouble, which the status says.
    std::fs::write(lab.path("policies/wrong.yaml"), "format: 1\n").unwrap();
    let trouble = eventually("the status has the problem", || {
        let ran = status();
        (ran.code == 3).then(|| ran.json())
    });
    assert!(!trouble["problems"].as_array().unwrap().is_empty());
}

#[test]
fn a_folder_is_checked_and_a_policy_deprecated_and_restored() {
    let lab = Lab::new("central-folder");
    let folder = folder(&lab);
    let (key, public, hidden) = signing(&lab, "one");
    let server = |rest: &[&str]| lab.bare(&[&["policy", "server"], rest].concat(), &[]);
    let good = server(&["validate", "--folder", &folder, "--json"]);
    assert_eq!(good.code, 0, "{}{}", good.out, good.err);
    assert_eq!(names(&good.json()), ["folder", "problems", "valid"]);
    let unsigned = server(&[
        "validate",
        "--folder",
        &folder,
        "--trusted",
        &public,
        "--json",
    ]);
    assert_eq!(unsigned.code, 3);
    let problem = unsigned.json()["problems"][0].to_string();
    assert!(problem.contains("not signed"), "{problem}");

    let file = lab.path("policies/test.yaml");
    let signed = lab.path("signed");
    let args = [
        "policy",
        "sign",
        &file,
        "--sign-with",
        &key,
        "--out",
        &signed,
    ];
    assert_eq!(lab.bare(&args, &[]).code, 0);
    std::fs::rename(&signed, &file).unwrap();
    // One that is signed needs its key.
    let deprecate = ["deprecate", "test", "--folder", &folder];
    assert_eq!(server(&[&deprecate[..], &["--yes"]].concat()).code, 1);
    // Every program stops applying it: it asks, and can be tried.
    let before = std::fs::read_to_string(&file).unwrap();
    let asked = server(&[&deprecate[..], &["--sign-with", &key]].concat());
    assert_eq!(asked.code, 2, "{}", asked.err);
    assert!(asked.err.contains("--yes is required"), "{}", asked.err);
    let dry = server(&[&deprecate[..], &["--dry-run", "--json"]].concat());
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert_eq!(names(&dry.json()), ["deprecated", "file", "policy"]);
    assert_eq!(dry.json()["deprecated"], false);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    assert_eq!(
        server(&["deprecate", "nobody", "--folder", &folder, "--yes"]).code,
        1
    );
    for (word, deprecated, serial) in [("deprecate", true, 1), ("restore", false, 2)] {
        let with = ["test", "--folder", &folder, "--sign-with", &key, "--json"];
        let yes: &[&str] = if deprecated { &["--yes"] } else { &[] };
        let ran = server(&[&[word], &with[..], yes].concat());
        assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
        assert!(!ran.out.contains(&hidden) && !ran.err.contains(&hidden));
        assert_eq!(names(&ran.json()), ["deprecated", "file", "policy"]);
        assert_eq!(ran.json()["deprecated"], deprecated);
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text.contains("deprecated: true"), deprecated, "{text}");
        let read = lab.bare(
            &["policy", "verify", &file, "--trusted", &public, "--json"],
            &[],
        );
        assert_eq!(read.json()["policies"][0]["serial"], serial, "{}", read.out);
    }
    assert_eq!(server(&["restore", "nobody", "--folder", &folder]).code, 1);
}

/// Whether the server at `port` answers a program of the lab.
fn asks(lab: &Lab, port: u16) -> bool {
    let builder = Client::builder("127.0.0.1").port(port);
    let tls = lab.certificates.config().server_name("localhost");
    let client = builder.version(Version::V2_1).tls(tls).connect();
    client.and_then(|mut client| client.locate().send()).is_ok()
}

/// A program is let in by one of the names of its certificate, with no more items than it may have.
#[test]
fn only_the_names_and_the_items_it_was_told() {
    let lab = Lab::new("central-names");
    let folder = folder(&lab);
    for (more, let_in) in [
        (
            &[
                "--client-name",
                "a.example",
                "--client-name",
                "client",
                "--allow-common-name",
            ][..],
            true,
        ),
        (&["--client-name", "client"][..], false),
        (&["--client-name", "a.example"][..], false),
        (&["--max-message-items", "2"][..], false),
    ] {
        let server = start(&lab, &[&["--folder", &folder], more].concat());
        assert_eq!(asks(&lab, server.port), let_in, "{more:?}");
    }
}

/// A program whose certificate was revoked is given nothing.
#[test]
fn a_revoked_program_is_not_let_in() {
    let lab = Lab::new("central-revoked");
    let folder = folder(&lab);
    let list = lab.path("ca.crl");
    let authority = &lab.certificates.authority;
    let more = [
        "--folder",
        &folder,
        "--crl-file",
        &list,
        "--max-connections-per-client",
        "2",
    ];
    std::fs::write(&list, authority.revocation_list(&[], 7)).unwrap();
    let server = start(&lab, &more);
    assert!(asks(&lab, server.port));
    // It is read again for each connection.
    let revoked = authority.revocation_list(&[&lab.certificates.client], 7);
    std::fs::write(&list, revoked).unwrap();
    assert!(!asks(&lab, server.port));
}

/// What the state folder knows is asked before a file is written, and is read only if it is a file.
#[test]
fn an_older_version_is_not_deprecated() {
    let lab = Lab::new("central-older");
    let folder = folder(&lab);
    let state = lab.path("state");
    let server = start(&lab, &["--folder", &folder, "--state", &state]);
    let file = lab.path("policies/test.yaml");
    let newer = POLICY.replace("name: test\n", "name: test\nserial: 5\n");
    std::fs::write(&file, &newer).unwrap();
    let journal = std::path::Path::new(&state).join("journal.jsonl");
    eventually("the version is in the journal", || {
        let text = std::fs::read_to_string(&journal).ok()?;
        text.contains("\"serial\":5").then_some(())
    });
    drop(server);
    std::fs::write(&file, POLICY).unwrap();
    let args = ["policy", "server", "deprecate", "test", "--folder", &folder];
    let ran = lab.bare(&[&args[..], &["--state", &state, "--yes"]].concat(), &[]);
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(ran.err.contains("older version"), "{}", ran.err);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), POLICY);

    #[cfg(unix)]
    {
        let status = std::path::Path::new(&state).join("status.json");
        let _ = std::fs::remove_file(&status);
        std::os::unix::fs::symlink("/dev/zero", &status).unwrap();
        let ran = lab.bare(&["policy", "server", "status", "--state", &state], &[]);
        assert_eq!(ran.code, 1, "{}", ran.out);
        assert!(ran.err.contains("not a file"), "{}", ran.err);
    }
}

#[test]
fn a_server_that_cannot_run_says_why() {
    let lab = Lab::new("central-wrong");
    let folder = folder(&lab);
    let (ca, cert, key) = (
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key"),
    );
    let run = |rest: &[&str]| lab.bare(&[&["policy", "server"], rest].concat(), &[]);
    let whole = [
        "--folder", &folder, "--ca", &ca, "--cert", &cert, "--key", &key,
    ];
    let with = |rest: &[&str]| run(&[&whole[..], rest].concat());
    // The command line.
    for (ran, why) in [
        (
            run(&["--ca", &ca, "--cert", &cert, "--key", &key]),
            "--folder",
        ),
        (
            run(&["--folder", &folder, "--cert", &cert, "--key", &key]),
            "--ca",
        ),
        (run(&["--folder", &folder, "--ca", &ca]), "--pkcs12"),
        (with(&["--server-name", "a"]), "--server-name"),
        (
            with(&["--max-connections-per-client", "0"]),
            "--max-connections-per-client",
        ),
        (with(&["--max-message-size", "0"]), "--max-message-size"),
        (with(&["--max-message-items", "0"]), "--max-message-items"),
        (with(&["--insecure"]), "--insecure"),
        (with(&["--handshakes", "0"]), "--handshakes"),
        (with(&["--every", "0"]), "--every"),
        (with(&["--minimum-tls-version", "1.1"]), "1.2 or 1.3"),
        (with(&["explode"]), "explode"),
        (run(&["status"]), "--state or --folder"),
        (run(&["check", "x.yaml", "--folder", &folder]), "--cn"),
    ] {
        assert_eq!(ran.code, 2, "{why}: {}{}", ran.out, ran.err);
        assert!(ran.err.contains(why), "{why}: {}", ran.err);
    }
    // A variable of the client is not the certificate of the server.
    let env = [
        ("KMIP_CERT", &*cert),
        ("KMIP_KEY", &*key),
        ("KMIP_CA", &*ca),
    ];
    let ran = lab.bare(&["policy", "server", "--folder", &folder], &env);
    assert_eq!(ran.code, 2, "{}", ran.err);
    // No valid folder, no server; and none that runs, no status.
    std::fs::remove_file(lab.path("policies/clients.yaml")).unwrap();
    let ran = with(&["--address", "127.0.0.1:0"]);
    assert_eq!(ran.code, 1, "{}", ran.err);
    assert!(ran.err.contains("clients.yaml"), "{}", ran.err);
    let ran = run(&["status", "--folder", &folder, "--json"]);
    assert_eq!(ran.code, 1, "{}", ran.err);
}

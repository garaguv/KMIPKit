//! The program `kmipkit` against the fake server of the tests
//! (`crates/kmipkit/tests/fake`): each command, its errors, its `--json`
//! shapes, the confirmations, the files it writes, the secrets it never
//! shows, and the configuration file with the order of its settings.
//!
//! The commands of a group of `src/commands/` are tested in the file of its name
//! beside this one, with the [`Lab`] of here.
#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../../kmipkit/tests/servers/mod.rs"]
mod servers;

mod administration;
mod attribute;
mod central;
mod certificate;
mod crypto;
mod framework;
mod key;
mod listen;
mod objects;
mod policy;
mod profile;
mod send;
mod server;
mod stored;
mod tape;
mod tokens;
mod vendor;

use std::path::PathBuf;
use std::process::{Command, Stdio};

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters};
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::{Operation, RecommendedCurve, Tag};
use serde_json::Value;

/// A server of its own and a folder with its certificates.
struct Lab {
    server: servers::Server,
    dir: PathBuf,
    certificates: certificates::Certificates,
}

/// What a run gave: its exit status, standard output and error.
struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|_| panic!("not JSON: {}\n{}", self.out, self.err))
    }
}

impl Lab {
    fn new(name: &str) -> Lab {
        Lab::with(name, |certificates| {
            let server = servers::serve(certificates, 0);
            let mut state = server.state.lock().unwrap();
            (state.certifies, state.signs, state.authenticates) = (true, true, true);
            drop(state);
            server
        })
    }

    fn with(name: &str, serve: fn(&certificates::Certificates) -> servers::Server) -> Lab {
        let certificates = certificates::Certificates::new();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), certificates.authority.certificate_pem()).unwrap();
        std::fs::write(
            dir.join("client.pem"),
            certificates.client.certificate_pem(),
        )
        .unwrap();
        std::fs::write(dir.join("client.key"), certificates.client.key_pem()).unwrap();
        let server = serve(&certificates);
        Lab {
            server,
            dir,
            certificates,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    /// Writes a file only its owner can read, and gives its path.
    fn secret(&self, name: &str, text: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    /// The command with nothing of the environment of the one who runs the
    /// tests: no variable KMIP_..., a home of its own.
    fn bare(&self, args: &[&str], env: &[(&str, &str)]) -> Ran {
        self.given(args, env, None)
    }

    /// The same with this on its standard input.
    fn given(&self, args: &[&str], env: &[(&str, &str)], input: Option<&[u8]>) -> Ran {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit"));
        command.args(args).stdin(Stdio::null());
        // A file: one that does not read it all does not break a pipe.
        if let Some(input) = input {
            let file = self.dir.join("standard-input");
            std::fs::write(&file, input).unwrap();
            command.stdin(std::fs::File::open(file).unwrap());
        }
        for (name, _) in std::env::vars() {
            if name.starts_with("KMIP") || name == "XDG_CONFIG_HOME" {
                command.env_remove(name);
            }
        }
        command.env("HOME", &self.dir).env("APPDATA", &self.dir);
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        Ran {
            code: output.status.code().unwrap(),
            out: String::from_utf8_lossy(&output.stdout).into(),
            err: String::from_utf8_lossy(&output.stderr).into(),
        }
    }

    /// The command against this lab's server.
    fn run(&self, args: &[&str]) -> Ran {
        self.run_at(self.server.port, args)
    }

    /// The same with this on its standard input.
    fn run_with(&self, args: &[&str], input: &[u8]) -> Ran {
        self.at(self.server.port, args, Some(input))
    }

    /// The command against one with the certificates of this lab on that port.
    fn run_at(&self, port: u16, args: &[&str]) -> Ran {
        self.at(port, args, None)
    }

    fn at(&self, port: u16, args: &[&str], input: Option<&[u8]>) -> Ran {
        let port = port.to_string();
        let (ca, cert, key) = (
            self.path("ca.pem"),
            self.path("client.pem"),
            self.path("client.key"),
        );
        // Its Get Attributes answers as Cosmian KMS 5.30.0 does: the profile
        // reads them.
        let mut all = vec![
            "--host",
            "localhost",
            "--port",
            &port,
            "--ca",
            &ca,
            "--cert",
            &cert,
            "--key",
            &key,
            "--profile",
            "Cosmian KMS 5.30.0",
        ];
        all.extend_from_slice(args);
        self.given(&all, &[], input)
    }

    /// A client of the library of this lab's server.
    fn client(&self) -> kmipkit::Client {
        let tls = kmipkit::transport::tls::TlsConfig::new()
            .ca_file(self.path("ca.pem"))
            .identity_files(self.path("client.pem"), self.path("client.key"));
        let client = kmipkit::Client::builder("localhost").port(self.server.port);
        client.tls(tls).connect().unwrap()
    }

    fn ok(&self, args: &[&str]) -> Value {
        let ran = self.run(args);
        assert_eq!(ran.code, 0, "{args:?}: {}{}", ran.out, ran.err);
        ran.json()
    }
}

#[cfg(unix)]
fn mode(path: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// In KMIP 3.0 *Revoke* makes a key *Compromised* whatever the reason is: a
/// key out of use for another one is deactivated.
#[test]
fn a_key_superseded_in_3_0_is_not_compromised() {
    let lab = Lab::new("revoke-3-0");
    lab.server.state.lock().unwrap().versions = vec![Version::V3_0];
    for (reason, state) in [("superseded", "Deactivated"), ("compromise", "Compromised")] {
        let made = lab.ok(&["key", "create", "--json"]);
        let id = made["id"].as_str().unwrap();
        lab.run(&["key", "activate", id]);
        let gone = lab.run(&["key", "revoke", id, "--reason", reason, "--yes"]);
        assert_eq!(gone.code, 0, "{}", gone.err);
        assert_eq!(gone.out, format!("{id}: revoked ({reason}), now {state}\n"));
        assert_eq!(lab.ok(&["key", "show", id, "--json"])["state"], state);
    }
}

#[test]
fn help_usage_and_errors() {
    let lab = Lab::new("help");
    let help = lab.bare(&["--help"], &[]);
    assert_eq!(help.code, 0);
    assert!(help.out.contains("key create") && help.out.contains("policy rotate"));
    let one = lab.bare(&["key", "revoke", "--help"], &[]);
    assert!(
        one.out.contains("example:\n  kmipkit key revoke"),
        "{}",
        one.out
    );
    for wrong in [
        &["key", "explode"][..],
        &["info", "--colour", "red"],
        &["key", "show"],
        &["inspect", "--reason", "x", "file"],
        &["info", "--password", "hunter2"],
        &["info", "--port"],
        &[],
    ] {
        assert_eq!(lab.bare(wrong, &[]).code, 2, "{wrong:?}");
    }
    let json = lab.bare(&["key", "show", "--json"], &[]);
    let error: Value = serde_json::from_str(&json.err).unwrap();
    assert_eq!(error["error"]["kind"], "usage");
    // No server named anywhere.
    let none = lab.bare(&["info"], &[]);
    assert_eq!(none.code, 2);
    assert!(none.err.contains("--host, KMIP_HOST"), "{}", none.err);
    // A refusal of the server: its kind and the library's message.
    let refused = lab.run(&["key", "activate", "no-such-key", "--json"]);
    assert_eq!(refused.code, 1);
    let error: Value = serde_json::from_str(&refused.err).unwrap();
    assert!(error["error"]["kind"].is_string() && error["error"]["message"].is_string());
}

#[test]
fn info_and_completions() {
    let lab = Lab::new("info");
    let info = lab.ok(&["info", "--json"]);
    assert!(
        info["versions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "2.1")
    );
    assert!(
        info["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "Create")
    );
    assert!(info.get("profile").is_some() && info.get("vendor").is_some());
    let text = lab.run(&["info"]);
    assert!(text.out.contains("operations:"), "{}", text.out);
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let script = lab.bare(&["completions", shell], &[]);
        assert_eq!(script.code, 0);
        assert!(
            script.out.contains("rotate") && script.out.contains("json"),
            "{shell}"
        );
    }
    assert_eq!(lab.bare(&["completions", "tcsh"], &[]).code, 2);
}

#[test]
fn the_life_of_a_key() {
    let lab = Lab::new("life");
    let made = lab.ok(&[
        "key",
        "create",
        "--name",
        "life",
        "--activate",
        "--group",
        "g",
        "--json",
    ]);
    assert_eq!(made["activated"], true);
    let id = made["id"].as_str().unwrap().to_string();
    let listed = lab.ok(&["key", "list", "--name", "life", "--json"]);
    let key = &listed["keys"][0];
    assert_eq!(key["id"], id.as_str());
    assert_eq!(key["state"], "Active");
    assert_eq!(key["algorithm"], "AES");
    assert_eq!(key["length"], 256);
    assert_eq!(key["names"][0], "life");
    assert!(
        lab.ok(&["key", "show", &id, "--json"])["usage"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u == "Encrypt")
    );
    assert!(
        lab.run(&["key", "list", "--state", "active"])
            .out
            .contains(&id)
    );
    assert_eq!(lab.run(&["key", "list", "--state", "sleepy"]).code, 2);
    // More than the server gives at a time are all shown, or it says so.
    for _ in 0..4 {
        lab.ok(&["key", "create", "--json"]);
    }
    for says in [true, false] {
        let mut server = lab.server.state.lock().unwrap();
        (server.longest_page, server.says_located_items) = (2, says);
        drop(server);
        for (limit, shown, more) in [("9", 5, false), ("5", 5, false), ("3", 3, true)] {
            let ran = lab.run(&["key", "list", "--limit", limit, "--json"]);
            let listed = ran.json();
            assert_eq!(listed["keys"].as_array().unwrap().len(), shown, "{listed}");
            assert_eq!(listed["more"], more, "{limit} {says}");
            assert_eq!(ran.err.contains("the server has more"), more, "{}", ran.err);
        }
    }
    // One that gives the first page again: whether there are more is not known.
    lab.server.state.lock().unwrap().ignores_offset_items = true;
    let ran = lab.run(&["key", "list", "--json"]);
    let listed = ran.json();
    assert_eq!(listed["keys"].as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(listed["more"], true);
    assert!(ran.err.contains("may have more"), "{}", ran.err);
    let mut server = lab.server.state.lock().unwrap();
    (server.longest_page, server.ignores_offset_items) = (usize::MAX, false);
    drop(server);

    // Export: a file only its owner reads, never the material on the screen.
    let file = lab.path("life.key");
    let exported = lab.run(&["key", "export", &id, "--out", &file]);
    assert_eq!(exported.code, 0, "{}", exported.err);
    let material = std::fs::read(&file).unwrap();
    assert_eq!(material.len(), 32);
    let hex: String = material.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!exported.out.contains(&hex) && !exported.err.contains(&hex));
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    assert_eq!(
        lab.run(&["key", "export", &id, "--out", &file]).code,
        1,
        "it overwrote the file"
    );
    assert_eq!(lab.run(&["key", "export", &id]).code, 2);
    assert_eq!(
        lab.ok(&["key", "export", &id, "--show", "--json"])["key_hex"],
        hex.as_str()
    );
    assert!(!lab.run(&["key", "show", &id]).out.contains(&hex));

    // Import it again, and rotate it.
    let imported = lab.ok(&["key", "import", &file, "--name", "again", "--json"]);
    let again = imported["id"].as_str().unwrap();
    assert_eq!(lab.ok(&["key", "show", again, "--json"])["length"], 256);
    let rotated = lab.ok(&["key", "rotate", &id, "--json"]);
    assert_eq!(rotated["replaced"], id.as_str());
    assert!(rotated["id"].is_string());

    // Revoke and destroy ask first: without a terminal, only with --yes.
    let asked = lab.run(&["key", "revoke", &id, "--reason", "superseded"]);
    assert_eq!(asked.code, 2);
    assert!(
        asked.err.contains(&format!("This revokes the key {id}")) && asked.err.contains("--yes"),
        "{}",
        asked.err
    );
    assert_eq!(lab.ok(&["key", "show", &id, "--json"])["state"], "Active");
    assert_eq!(
        lab.run(&["key", "revoke", &id, "--yes"]).code,
        2,
        "no reason"
    );
    assert_eq!(
        lab.run(&["key", "revoke", &id, "--reason", "boredom", "--yes"])
            .code,
        2
    );
    let revoked = lab.ok(&[
        "key",
        "revoke",
        &id,
        "--reason",
        "superseded",
        "--message",
        "test",
        "--yes",
        "--json",
    ]);
    assert_eq!(revoked["state"], "Deactivated");
    assert_eq!(lab.run(&["key", "destroy", &id]).code, 2);
    assert_eq!(
        lab.ok(&["key", "destroy", &id, "--yes", "--json"])["state"],
        "Destroyed"
    );
    lab.ok(&["key", "activate", again, "--json"]);

    // Of an EC pair the curve is said, not only the length.
    let pair = lab.ok(&[
        "key",
        "create",
        "--algorithm",
        "EC",
        "--name",
        "signer",
        "--json",
    ]);
    let public = pair["public_key"].as_str().unwrap();
    let curve = Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(
        RecommendedCurve::P256,
    ));
    let live = lab.server.state.lock().unwrap().live();
    let its = live
        .iter()
        .find(|its| its.starts_with(&format!("{public}: ")));
    assert!(its.unwrap().contains(&format!("{curve:?}")), "{live:#?}");
    // Names are unique in a server: the two keys do not share one.
    for (key, name) in [("private_key", "signer"), ("public_key", "signer-public")] {
        let found = lab.ok(&["key", "list", "--name", name, "--json"]);
        assert_eq!(found["keys"].as_array().unwrap().len(), 1, "{found}");
        assert_eq!(found["keys"][0]["id"], pair[key]);
    }

    // A pair: the server's answer, or its refusal as an error.
    let pair = lab.run(&["key", "create", "--algorithm", "RSA", "--json"]);
    match pair.code {
        0 => assert!(pair.json()["public_key"].is_string()),
        code => assert!(code == 1 && pair.err.contains("error"), "{}", pair.err),
    }

    // The raw bytes of a file are not a key of an algorithm of pairs.
    for algorithm in [
        "Ed25519",
        "ML-DSA-65",
        "Hash-SLH-DSA-SHA2-128s-with-SHA256",
        "X25519MLKEM768",
    ] {
        let stored = lab.run(&[
            "key",
            "import",
            &lab.path("ca.pem"),
            "--algorithm",
            algorithm,
        ]);
        assert_eq!(stored.code, 2, "{algorithm}: {}", stored.err);
    }
}

#[test]
fn a_key_wrapped_for_a_cloud() {
    use fake::wrapping::{CLOUD_KEY, unwrap_as_cloud};
    let lab = Lab::new("byok");
    let (material, public) = (lab.path("raw.key"), lab.path("cloud.pem"));
    std::fs::write(&material, [7; 32]).unwrap();
    std::fs::write(&public, CLOUD_KEY.public_key_to_pem().unwrap()).unwrap();
    let id = lab.ok(&["key", "import", &material, "--json"])["id"].clone();
    let id = id.as_str().unwrap();
    let kek = "https://v.vault.azure.net/keys/kek/1";
    let byok = |cloud: &str, out: &str, more: &[&str]| {
        let mut all = vec![
            "key",
            "byok",
            id,
            "--cloud",
            cloud,
            "--wrapping-key",
            &public,
        ];
        all.extend_from_slice(&["--out", out]);
        all.extend_from_slice(more);
        lab.run(&all)
    };

    let aws = lab.path("aws.bin");
    let ran = byok("aws", &aws, &["--json"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(ran.json()["bytes"], 384);
    let wrapped = std::fs::read(&aws).unwrap();
    assert_eq!(unwrap_as_cloud(false, true, &wrapped), [7; 32]);
    let azure = lab.path("key.byok");
    assert_eq!(byok("azure", &azure, &["--kek-id", kek]).code, 0);
    let blob: Value = serde_json::from_slice(&std::fs::read(&azure).unwrap()).unwrap();
    assert_eq!(blob["header"]["kid"], kek);
    assert_eq!(byok("google", &lab.path("google.bin"), &[]).code, 0);

    // What is wrong in the command line is told before the key is asked for:
    // each of the five runs sends what connecting sends, and nothing more.
    let asked = lab.server.state.lock().unwrap().received.len();
    let new = lab.path("new");
    assert_eq!(byok("azure", &new, &[]).code, 2);
    assert_eq!(byok("aws", &new, &["--kek-id", kek]).code, 2);
    assert_eq!(byok("oracle", &new, &[]).code, 2);
    // Nor when the file cannot be made.
    let nowhere = byok("aws", &lab.path("no-folder/aws.bin"), &[]);
    assert_eq!(nowhere.code, 1);
    let again = byok("aws", &aws, &[]);
    assert!(
        again.code == 1 && again.err.contains("exists"),
        "{}",
        again.err
    );
    assert_eq!(lab.server.state.lock().unwrap().received.len(), asked + 5);
    assert_eq!(std::fs::read(&aws).unwrap(), wrapped);

    // A server that cannot do it: the hint says what it lacks, and no file.
    lab.server.state.lock().unwrap().wraps = fake::wrapping::Wraps::OnlyWithAes;
    let refused = byok("aws", &new, &[]);
    assert_eq!(refused.code, 1);
    assert!(refused.err.contains("RSA public key"), "{}", refused.err);
    assert!(!std::path::Path::new(&new).exists());
    assert_eq!(lab.server.state.lock().unwrap().stored(), 1);
}

#[test]
fn the_objects_of_a_server_moved_to_another() {
    use fake::moving::Moves;
    let lab = Lab::with("transfer", |certificates| {
        servers::serve_transfer(certificates, Moves::ExportAndImport).0
    });
    let certificates = certificates::Certificates::new();
    let new = servers::serve_transfer(&certificates, Moves::ExportAndImport).1;
    std::fs::write(
        lab.dir.join("new-ca.pem"),
        certificates.authority.certificate_pem(),
    )
    .unwrap();
    std::fs::write(
        lab.dir.join("new.pem"),
        certificates.client.certificate_pem(),
    )
    .unwrap();
    std::fs::write(lab.dir.join("new.key"), certificates.client.key_pem()).unwrap();
    let config = format!(
        "servers:\n  old:\n    host: localhost\n    port: {}\n    ca: ~/ca.pem\n    cert: ~/client.pem\n    key: ~/client.key\n  \
         new:\n    host: localhost\n    port: {}\n    ca: ~/new-ca.pem\n    cert: ~/new.pem\n    key: ~/new.key\n",
        lab.server.port, new.port
    );
    std::fs::write(lab.dir.join("config.yaml"), config).unwrap();
    let (config, journal, table) = (
        lab.path("config.yaml"),
        lab.path("old.journal"),
        lab.path("ids.csv"),
    );
    // All of them, unless the command says which.
    let run = |more: &[&str]| {
        let mut all = vec!["transfer", "old", "--config", &config, "--server", "old"];
        all.extend_from_slice(&["--journal", &journal, "--table", &table]);
        all.extend_from_slice(more);
        if !more.contains(&"--only") {
            all.push("--everything");
        }
        lab.bare(&all, &[])
    };
    let held = || new.state.lock().unwrap().stored();
    let wrapped = [
        "--to-server",
        "new",
        "--wrapping-key-from",
        "kek-source",
        "--wrapping-key-to",
        "kek-target",
    ];
    let with = |more: &[&'static str]| run(&[&wrapped, more].concat());

    // What is wrong in the command line, before any server is asked.
    let asked = lab.server.state.lock().unwrap().received.len();
    for wrong in [
        &[][..],
        &["--to-server", "old"],
        &["--to-server", "new", "--wrapping-key-to", "kek-target"],
        &["--to-server", "new", "--only", "a,,b"],
        &["--to-server", "new", "--only", "aes", "--everything"],
    ] {
        let ran = run(wrong);
        assert_eq!(ran.code, 2, "{wrong:?}: {}", ran.err);
    }
    // Nor is all of it moved because nobody said what.
    let args = ["transfer", "old", "--config", &config, "--server", "old"];
    let more = ["--to-server", "new", "--journal", &journal, "--dry-run"];
    let ran = lab.bare(&[&args[..], &more].concat(), &[]);
    assert_eq!(ran.code, 2, "{}", ran.err);
    assert!(ran.err.contains("--everything, or --only"), "{}", ran.err);
    assert_eq!(run(&["--to-server", "none"]).code, 1);
    // Nor one that only begins as a table does.
    for text in ["something else", "s", "source_id,target_id,"] {
        std::fs::write(&table, text).unwrap();
        assert_eq!(with(&[]).code, 1, "{text}");
        assert_eq!(std::fs::read_to_string(&table).unwrap(), text);
    }
    // Two names of one file that is not there yet.
    let same = format!("{}/./old.journal", lab.dir.display());
    let args = [
        &["transfer", "old", "--config", &config, "--server", "old"],
        &wrapped[..],
        &["--everything", "--journal", &journal, "--table", &same],
    ];
    let ran = lab.bare(&args.concat(), &[]);
    assert_eq!(ran.code, 2, "{}", ran.err);
    assert!(ran.err.contains("name the same file"), "{}", ran.err);
    std::fs::remove_file(&table).unwrap();
    assert_eq!(lab.server.state.lock().unwrap().received.len(), asked);
    // Two files in folders that are not there are not one.
    let (no, nor) = (lab.path("no/a.journal"), lab.path("nor/a.csv"));
    let args = [
        &["transfer", "old", "--config", &config, "--server", "old"],
        &wrapped[..],
        &["--everything", "--journal", &no, "--table", &nor],
    ];
    let ran = lab.bare(&args.concat(), &[]);
    assert_eq!(ran.code, 1, "{}", ran.err);
    assert!(ran.err.contains("a.journal"), "{}", ran.err);

    // One server, whatever way it is written: over HTTPS the port is the same.
    let same = "servers:\n  a:\n    host: kms.example\n  b:\n    host: KMS.example\n    port: 5696\n  \
         c:\n    host: kms.example\n    transport: json-https\n  \
         d:\n    host: kms.example\n    port: 9998\n";
    let path = lab.path("same.yaml");
    std::fs::write(&path, same).unwrap();
    for (from, to, same) in [("a", "b", true), ("a", "c", true), ("c", "d", false)] {
        let args = ["transfer", "old", "--everything", "--config", &path];
        let args = [&args[..], &["--journal", &journal]].concat();
        let ran = lab.bare(
            &[&args[..], &["--server", from, "--to-server", to]].concat(),
            &[],
        );
        let said = ran.err.contains("both servers are the same one");
        assert_eq!(said, same, "{from} {to}: {}", ran.err);
    }

    let rehearsal = with(&["--dry-run"]);
    assert!(
        rehearsal.out.contains("would move"),
        "{}{}",
        rehearsal.out,
        rehearsal.err
    );
    assert_eq!(held(), 1);
    assert!(!std::path::Path::new(&journal).exists());
    assert!(!std::path::Path::new(&table).exists());

    // One cannot leave its server: the others go, and the status says it.
    let ran = with(&["--json"]);
    assert_eq!(ran.code, 1, "{}", ran.err);
    let report = ran.json();
    assert_eq!(report["complete"], false);
    let object = |id: &str| {
        let objects = report["objects"].as_array().unwrap();
        objects
            .iter()
            .find(|o| o["source_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(object("aes")["outcome"], "moved");
    assert_eq!(object("hsm-only")["outcome"], "not_moved");
    let after = held();
    let csv = std::fs::read_to_string(&table).unwrap();
    assert!(csv.contains("\r\naes,"), "{csv}");
    // A rehearsal after it leaves the table as it is.
    with(&["--dry-run", "--only", "password"]);
    assert_eq!(std::fs::read_to_string(&table).unwrap(), csv);

    // Again: nothing twice, and what is asked for alone is complete.
    let again = with(&["--only", "aes, password"]);
    assert_eq!(again.code, 0, "{}{}", again.out, again.err);
    assert!(again.out.contains("2 already there"), "{}", again.out);
    // A table that cannot be written is told, with the report.
    let nowhere = lab.path("no-such-folder/ids.csv");
    let args = [
        &["transfer", "old", "--config", &config, "--server", "old"],
        &wrapped[..],
    ]
    .concat();
    let more = [
        "--journal",
        &journal,
        "--table",
        &nowhere,
        "--only",
        "aes",
        "--json",
    ];
    let ran = lab.bare(&[&args[..], &more].concat(), &[]);
    assert_eq!(ran.code, 1);
    let report = ran.json();
    assert_eq!(report["complete"], false);
    let note = report["notes"].as_array().unwrap().last().unwrap().clone();
    assert!(note.as_str().unwrap().contains("no-such-folder"), "{note}");
    assert_eq!(held(), after);
}

/// A reader that goes away, as `head`, is no failure of a plaintext either.
#[test]
fn a_plaintext_that_nobody_reads_whole_is_no_failure() {
    let lab = Lab::new("pipe");
    let made = lab.ok(&["key", "create", "--activate", "--json"]);
    let id = made["id"].as_str().unwrap();
    let (clear, sealed) = (lab.path("clear"), lab.path("sealed"));
    std::fs::write(&clear, vec![b'x'; 1 << 20]).unwrap();
    let ran = lab.run(&["encrypt", &clear, "--key-id", id, "--out", &sealed]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let mut child = Command::new(env!("CARGO_BIN_EXE_kmipkit"))
        .args(["decrypt", &sealed, "--key-id", id, "--show"])
        .args(["--host", "localhost", "--port"])
        .arg(lab.server.port.to_string())
        .args(["--ca", &lab.path("ca.pem")])
        .args(["--cert", &lab.path("client.pem")])
        .args(["--key", &lab.path("client.key")])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let ended = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&ended.stderr);
    assert_eq!((ended.status.code(), &*said), (Some(0), ""));
}

#[test]
fn the_version() {
    let lab = Lab::new("version");
    let said = format!("kmipkit {}\n", env!("CARGO_PKG_VERSION"));
    for args in [&["--version"][..], &["-V"], &["key", "list", "--version"]] {
        let ran = lab.bare(args, &[]);
        assert_eq!((ran.code, ran.out.as_str()), (0, said.as_str()));
    }
    // After `--` it is of the program that is run.
    let ran = lab.bare(&["run", "--", "rustc", "--version"], &[]);
    assert!(ran.out.starts_with("rustc "), "{}{}", ran.out, ran.err);
    let script = lab.bare(&["completions", "bash"], &[]).out;
    assert!(script.contains("--version") && script.contains(" transfer"));
}

#[test]
fn envelope_of_files() {
    let lab = Lab::new("envelope");
    let key = lab.ok(&["key", "create", "--activate", "--json"])["id"]
        .as_str()
        .unwrap()
        .to_string();
    let other = lab.ok(&["key", "create", "--activate", "--json"])["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (plain, sealed, opened) = (
        lab.path("plain.txt"),
        lab.path("plain.sealed"),
        lab.path("opened.txt"),
    );
    std::fs::write(&plain, "the secret plaintext").unwrap();
    assert_eq!(
        lab.run(&["encrypt", &plain, "--out", &sealed]).code,
        2,
        "no --key-id"
    );
    let done = lab.ok(&[
        "encrypt",
        &plain,
        "--key-id",
        &key,
        "--out",
        &sealed,
        "--context",
        "c1",
        "--json",
    ]);
    assert_eq!(done["key"], key.as_str());
    // inspect needs no server.
    let inspected = lab.bare(&["inspect", &sealed, "--json"], &[]);
    assert_eq!(inspected.code, 0);
    assert_eq!(inspected.json()["key"], key.as_str());
    assert_eq!(inspected.json()["plaintext_size"], 20);

    // The other suite, which opens and moves without being named.
    let second = lab.path("second.sealed");
    let seal = |suite: &str| {
        let words = ["encrypt", &plain, "--key-id", &key, "--out", &second];
        lab.run(&[&words[..], &["--suite", suite]].concat())
    };
    let refused = seal("3");
    assert_eq!(refused.code, 2);
    assert!(refused.err.contains("it is 1 or 2"), "{}", refused.err);
    assert_eq!(seal("2").code, 0);
    assert_eq!(std::fs::read(&second).unwrap()[5], 2);
    assert_eq!(std::fs::read(&sealed).unwrap()[5], 1);
    let inspected = lab.bare(&["inspect", &second, "--json"], &[]);
    assert_eq!(inspected.json()["plaintext_size"], 20);
    let shown = lab.run(&["decrypt", &second, "--key-id", &key, "--show"]);
    assert_eq!(shown.out, "the secret plaintext", "{}", shown.err);

    // The key that sealed it is said, or that any will do.
    let decrypt =
        |more: &[&str]| lab.run(&[&["decrypt", &sealed, "--context", "c1"], more].concat());
    for wrong in [&[][..], &["--key-id", &key, "--any-key"]] {
        let ran = decrypt(&[&["--out", &opened], wrong].concat());
        assert_eq!(ran.code, 2);
        assert!(ran.err.contains("decrypt needs --key-id"), "{}", ran.err);
    }
    let ran = decrypt(&["--any-key", "--show"]);
    assert_eq!(ran.out, "the secret plaintext", "{}", ran.err);
    let ran = decrypt(&["--key-id", &key, "--out", &opened]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(!ran.out.contains("secret plaintext"));
    assert_eq!(
        std::fs::read_to_string(&opened).unwrap(),
        "the secret plaintext"
    );
    #[cfg(unix)]
    assert_eq!(mode(&opened), 0o600);
    assert_eq!(
        decrypt(&["--key-id", &key]).code,
        2,
        "plaintext to the terminal without --show"
    );
    let ran = decrypt(&["--key-id", &key, "--show", "--json"]);
    assert_eq!(ran.code, 2, "the plaintext is not JSON");
    assert_eq!(ran.out, "");
    assert!(ran.err.contains("leave out --json"), "{}", ran.err);
    let both = lab.path("both.txt");
    let ran = decrypt(&["--key-id", &key, "--show", "--out", &both, "--json"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(ran.json()["out"], both.as_str());
    assert!(ran.err.contains("--show does nothing"), "{}", ran.err);
    assert_eq!(
        std::fs::read_to_string(&both).unwrap(),
        "the secret plaintext"
    );
    let shown = decrypt(&["--key-id", &key, "--show"]);
    assert_eq!(shown.out, "the secret plaintext");
    assert_eq!(
        lab.run(&["decrypt", &sealed, "--any-key", "--show", "--context", "c2"])
            .code,
        1,
        "another context"
    );
    assert_eq!(decrypt(&["--key-id", &other, "--show"]).code, 1);

    // Only what the key of --from sealed moves.
    let before = std::fs::read(&sealed).unwrap();
    let rewrap = |more: &[&str]| lab.run(&[&["rewrap", &sealed, "--to", &other], more].concat());
    let ran = rewrap(&[]);
    assert_eq!(ran.code, 2);
    assert!(ran.err.contains("rewrap needs --from"), "{}", ran.err);
    let ran = rewrap(&["--from", "another"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("does not accept"), "{}", ran.err);
    assert_eq!(std::fs::read(&sealed).unwrap(), before);
    let rewrapped = rewrap(&["--from", &key, "--json"]);
    assert_eq!(rewrapped.code, 0, "{}", rewrapped.err);
    assert_eq!(rewrapped.json()["from"], key.as_str());
    assert_eq!(
        lab.bare(&["inspect", &sealed, "--json"], &[]).json()["key"],
        other.as_str()
    );
    let shown = decrypt(&["--key-id", &other, "--show"]);
    assert_eq!(shown.out, "the secret plaintext");
    assert_eq!(lab.bare(&["inspect", &plain], &[]).code, 1);
}

/// What the server and a sealed file say is on the line it belongs to, and is
/// no part of a command to be pasted.
#[test]
fn an_identifier_begins_no_line_and_no_command() {
    let lab = Lab::new("lines");
    lab.server.state.lock().unwrap().identifiers = "a\nb; c ";
    let one_line = |ran: &Ran| {
        assert_eq!(ran.code, 0, "{}", ran.err);
        assert_eq!(ran.out.lines().count(), 1, "{}", ran.out);
        assert!(ran.out.contains("a\\nb; c "), "{}", ran.out);
    };
    one_line(&lab.run(&["key", "create", "--activate"]));
    let id = lab.ok(&["key", "list", "--json"])["keys"][0]["id"].clone();
    let id = id.as_str().unwrap();
    assert_eq!(id, "a\nb; c 1");
    one_line(&lab.run(&["key", "rotate", id]));
    let raw = lab.path("raw.key");
    std::fs::write(&raw, [7; 32]).unwrap();
    one_line(&lab.run(&["key", "import", &raw]));
    one_line(&lab.run(&["key", "create", "--algorithm", "EC"]));
    one_line(&lab.run(&["secret", "create", "--name", "seed"]));
    one_line(&lab.run(&["opaque", "import", &raw]));
    let ca = lab.path("ca.pem");
    one_line(&lab.run(&["certificate", "import", &ca]));
    let ids = lab.run(&["key", "list", "--ids"]).out;
    assert!(ids.lines().all(|id| id.starts_with("a\\nb; c ")), "{ids}");

    let (sealed, opened) = (lab.path("sealed"), lab.path("opened"));
    lab.ok(&["encrypt", &raw, "--key-id", id, "--out", &sealed, "--json"]);
    let inspected = lab.bare(&["inspect", &sealed], &[]);
    assert_eq!(inspected.out.lines().count(), 2, "{}", inspected.out);
    one_line(&lab.run(&["decrypt", &sealed, "--any-key", "--out", &opened]));

    // One whose attributes cannot be read, as the others.
    let keys = lab.run(&["key", "list"]).out.lines().count();
    lab.server.state.lock().unwrap().unreadable = vec![id.to_string()];
    let listed = lab.run(&["key", "list"]).out;
    assert!(listed.contains("could not be read"), "{listed}");
    assert_eq!(listed.lines().count(), keys, "{listed}");

    // The hint has the identifier only if a shell takes it as it is.
    lab.server.state.lock().unwrap().refuses = vec![Operation::Activate];
    let create = || lab.run(&["key", "create", "--activate"]).err;
    let refused = create();
    let hint = "hint: kmipkit key activate ID, or kmipkit key destroy ID\n";
    assert!(refused.ends_with(hint), "{refused}");
    assert_eq!(refused.lines().count(), 2, "{refused}");
    lab.server.state.lock().unwrap().identifiers = "fake-";
    let refused = create();
    assert!(refused.contains("kmipkit key activate fake-"), "{refused}");
}

#[test]
fn a_folder_moves_to_a_new_key() {
    let lab = Lab::new("rewrap-all");
    let id = || {
        lab.ok(&["key", "create", "--activate", "--json"])["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (old, new) = (id(), id());
    let folder = lab.path("sealed");
    std::fs::create_dir_all(format!("{folder}/deeper")).unwrap();
    let plain = lab.path("plain.txt");
    std::fs::write(&plain, "the secret plaintext").unwrap();
    let files = [
        format!("{folder}/a"),
        format!("{folder}/deeper/b"),
        format!("{folder}/c"),
    ];
    for file in &files {
        lab.ok(&["encrypt", &plain, "--key-id", &old, "--out", file, "--json"]);
    }
    assert_eq!(
        lab.run(&["rewrap-all", &folder, "--to", &new]).code,
        2,
        "no --from"
    );

    // One file first, as a run that stopped; then the folder.
    let done = lab.ok(&[
        "rewrap-all",
        &files[0],
        "--from",
        &old,
        "--to",
        &new,
        "--json",
    ]);
    assert_eq!(done["rewrapped"], 1);
    std::fs::write(format!("{folder}/broken"), "not sealed data").unwrap();
    // What a run stopped while it wrote leaves: not a file of the folder.
    let unfinished = format!("{folder}/.c.kmipkit-0123456789abcdef.tmp");
    std::fs::write(&unfinished, "KMIP").unwrap();
    let ran = lab.run(&[
        "rewrap-all",
        &folder,
        "--from",
        &old,
        "--to",
        &new,
        "--json",
    ]);
    assert_eq!(ran.code, 1, "a file failed: {}{}", ran.out, ran.err);
    let report = ran.json();
    assert_eq!(
        (report["rewrapped"].as_u64(), report["already"].as_u64()),
        (Some(2), Some(1))
    );
    let broken = std::path::Path::new(&folder).join("broken");
    assert_eq!(report["failed"][0]["file"], broken.display().to_string());
    assert_eq!(report["failed"][0]["kind"], "INTEGRITY");
    assert_eq!(report["failed"].as_array().unwrap().len(), 1);
    for file in &files {
        assert_eq!(
            lab.bare(&["inspect", file, "--json"], &[]).json()["key"],
            new.as_str()
        );
    }
    std::fs::remove_file(format!("{folder}/broken")).unwrap();
    let ran = lab.run(&["rewrap-all", &folder, "--from", &old, "--to", &new]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("0 rewrapped, 3 already"), "{}", ran.out);
}

/// What a link of the folder points to is not moved, so it is said and the
/// exit status is not that of a rotation that is done.
#[cfg(unix)]
#[test]
fn rewrap_all_says_which_links_it_left_out() {
    let lab = Lab::new("rewrap-links");
    let id = || {
        lab.ok(&["key", "create", "--activate", "--json"])["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (old, new) = (id(), id());
    let (folder, elsewhere) = (lab.path("sealed"), lab.path("elsewhere"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    let plain = lab.path("plain.txt");
    std::fs::write(&plain, "the secret plaintext").unwrap();
    let (here, there) = (format!("{folder}/a"), format!("{elsewhere}/b"));
    for file in [&here, &there] {
        lab.ok(&["encrypt", &plain, "--key-id", &old, "--out", file, "--json"]);
    }
    let (link, inside) = (format!("{folder}/2025"), format!("{folder}/current"));
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    std::os::unix::fs::symlink("a", &inside).unwrap();
    let rewrap = |paths: &[&str]| {
        let mut arguments = vec!["rewrap-all"];
        arguments.extend(paths);
        arguments.extend(["--from", &old, "--to", &new, "--json"]);
        lab.run(&arguments)
    };
    let ran = rewrap(&[&folder]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    let report = ran.json();
    assert_eq!(report["rewrapped"], 1);
    assert_eq!(report["links_left_out"], serde_json::json!([link]));
    assert_eq!(report["failed"], serde_json::json!([]));

    // Given too, nothing is left out; a link given is followed.
    let ran = rewrap(&[&folder, &link]);
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert_eq!(ran.json()["rewrapped"], 1);
    for file in [&here, &there] {
        let inspected = lab.bare(&["inspect", file, "--json"], &[]).json();
        assert_eq!(inspected["key"], new.as_str());
    }
}

const POLICY: &str = "format: 1
name: test
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-256
    operations: [Create, Register]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
";

#[test]
fn policies() {
    let lab = Lab::new("policy");
    let policy = lab.path("test.yaml");
    std::fs::write(&policy, POLICY).unwrap();
    let valid = lab.bare(&["policy", "validate", &policy, "--json"], &[]);
    assert_eq!(valid.code, 0, "{}", valid.err);
    assert_eq!(valid.json()["valid"], true);
    let wrong = lab.path("wrong.yaml");
    std::fs::write(&wrong, POLICY.replace("at_least: 256", "at_most: x")).unwrap();
    let found = lab.bare(&["policy", "validate", &wrong, "--json"], &[]);
    assert_eq!(found.code, 3);
    assert!(
        found.json()["problems"][0]["line"].as_u64().unwrap() > 0,
        "{}",
        found.out
    );
    let folder = lab.path("folder");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(lab.dir.join("folder/test.yaml"), POLICY).unwrap();
    let ran = lab.bare(&["policy", "validate", &folder], &[]);
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);

    // What the tool makes follows --policy.
    let small = lab.run(&["key", "create", "--length", "128", "--policy", &policy]);
    assert_eq!(small.code, 1);
    assert!(small.err.contains("aes-256"), "{}", small.err);
    let by_recipe = lab.ok(&[
        "key",
        "create",
        "--policy",
        &folder,
        "--recipe",
        "dek",
        "--name",
        "dek1",
        "--activate",
        "--json",
    ]);
    assert!(by_recipe["id"].is_string());
    assert_eq!(
        lab.run(&["key", "create", "--recipe", "dek", "--name", "x"])
            .code,
        2,
        "--recipe without --policy"
    );

    let checked = lab.run(&["policy", "check", &policy, "--json"]);
    assert!(checked.code == 0 || checked.code == 3, "{}", checked.err);
    assert_eq!(checked.json()["policies"][0]["policy"], "test");

    let clean = lab.ok(&["policy", "inventory", &policy, "--json"]);
    assert_eq!(clean["broken"], false);
    assert!(
        clean["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["names"][0] == "dek1")
    );
    lab.ok(&[
        "key", "create", "--length", "128", "--name", "weak", "--json",
    ]);
    // A name the terminal must not get as it is, in a JSON that still is JSON.
    let odd = "odd\u{7f}\u{9b}2J";
    lab.ok(&["key", "create", "--name", odd, "--json"]);
    // Nor one that would be a line of its own.
    lab.ok(&["key", "create", "--name", "two\nlines  allowed", "--json"]);
    let text = lab.run(&["policy", "inventory", &policy]).out;
    assert!(
        text.contains("  two\\nlines  allowed  made under: "),
        "{text}"
    );
    let broken = lab.run(&["policy", "inventory", &policy, "--json"]);
    assert_eq!(broken.code, 3, "{}", broken.err);
    let keys = broken.json()["keys"].as_array().unwrap().clone();
    let weak = keys.iter().find(|key| key["names"][0] == "weak").unwrap();
    assert_eq!(weak["today"], "refused");
    assert_eq!(weak["quantum_safe"], true);

    let csv = lab.run(&["policy", "inventory", &policy, "--format", "csv"]);
    assert_eq!(csv.code, 3, "{}", csv.err);
    assert!(csv.out.starts_with("unique_identifier,object_type,names,"));
    assert!(
        csv.out.contains(",weak,Active,AES,128,yes,")
            || csv.out.contains(",weak,Pre-Active,AES,128,yes,"),
        "{}",
        csv.out
    );
    let cbom = lab.run(&["policy", "inventory", &policy, "--format", "cbom"]);
    assert!(!cbom.out.contains(['\u{7f}', '\u{9b}']), "{}", cbom.out);
    let cbom: Value = serde_json::from_str(&cbom.out).unwrap();
    assert_eq!(cbom["specVersion"], "1.6");
    let names = |document: &Value| document.to_string().contains(odd);
    assert!(names(&cbom), "{cbom}");
    let json = lab.run(&["policy", "inventory", &policy, "--format", "json"]);
    assert!(!json.out.contains(['\u{7f}', '\u{9b}']), "{}", json.out);
    let json: Value = serde_json::from_str(&json.out).unwrap();
    assert_eq!(json["broken"], true);
    assert!(names(&json), "{json}");
    let wrong = lab.run(&["policy", "inventory", &policy, "--format", "xml"]);
    assert_eq!(wrong.code, 2, "{}", wrong.err);
    let with = |rest: &[&str]| lab.run(&[&["policy", "inventory", &policy], rest].concat());
    let cbom = with(&["--format", "cbom", "--certificates"]);
    assert_eq!(cbom.code, 3, "{}", cbom.err);
    assert!(cbom.out.contains("kmipkit:rules-today"), "{}", cbom.out);
    let wrong = with(&["--certificates"]);
    assert_eq!(wrong.code, 2, "{}", wrong.err);

    // Without policies nothing breaks them, and nothing is said of them.
    let all = lab.ok(&["inventory", "--json"]);
    assert_eq!(all["keys"].as_array().unwrap().len(), keys.len());
    assert_eq!(all["complete"], true);
    let text = lab.run(&["inventory"]);
    assert_eq!(text.code, 0, "{}", text.err);
    assert!(
        text.out.contains("  weak  quantum-safe: yes\n"),
        "{}",
        text.out
    );
    assert!(!text.out.contains(['\u{7f}', '\u{9b}']), "{}", text.out);
    let csv = lab.run(&["inventory", "--format", "csv"]);
    assert!(csv.out.contains(",AES,128,yes,,,,,,\n"), "{}", csv.out);
    let cbom = lab.run(&["inventory", "--format", "cbom"]);
    assert_eq!((csv.code, cbom.code), (0, 0));
    for of_policies in ["broken", "made_under", "today", "due", "made-under"] {
        assert!(!all.to_string().contains(of_policies), "{all}");
        assert!(!cbom.out.contains(of_policies), "{}", cbom.out);
    }
    // A path would be ignored: it is not.
    let wrong = lab.run(&["inventory", &policy]);
    assert_eq!(wrong.code, 2, "{}", wrong.err);

    let due = lab.ok(&["policy", "rotate", &policy, "--dry-run", "--json"]);
    assert!(due["due"].is_array() && due["rotated"] == serde_json::json!([]));
}

/// The name of a key that is due is of its line, in what is asked and in what
/// was done.
#[test]
fn a_key_that_is_due_has_one_line() {
    let lab = Lab::new("due");
    let policy = lab.path("test.yaml");
    let old = "Symmetric Key\n    attributes";
    let new = "Symmetric Key\n    rotate_every: 90 days\n    attributes";
    std::fs::write(&policy, POLICY.replace(old, new)).unwrap();
    let name = "one\ndue: other (fake-9), recipe dek";
    let recipe = ["--policy", &policy, "--recipe", "dek", "--name", name];
    let made = lab.ok(&[&["key", "create", "--activate", "--json"], &recipe[..]].concat());
    let long_ago = kmipkit::protocol::operations::SetAttributeRequest {
        unique_identifier: Some(made["id"].as_str().unwrap().into()),
        new_attribute: Attribute::InitialDate(978_307_200),
    };
    lab.client().send(&long_ago).unwrap();
    let said = "due: one\\ndue: other (fake-9), recipe dek (fake-1), recipe dek\n";
    let asked = lab.run(&["policy", "rotate", &policy]);
    assert_eq!(asked.code, 2);
    let asked_for = format!("kmipkit: error (usage): {said}This rotates the 1 keys above.\n");
    assert!(asked.err.starts_with(&asked_for), "{}", asked.err);
    let done = lab.run(&["policy", "rotate", &policy, "--yes"]);
    assert_eq!(done.code, 0, "{}", done.err);
    let rotated = "rotated one\\ndue: other (fake-9), recipe dek: fake-1 -> fake-2\n";
    assert!(
        done.out.starts_with(&format!("{said}{rotated}")),
        "{}",
        done.out
    );
}

#[test]
fn policies_signed_by_a_trusted_key() {
    let lab = Lab::new("signed");
    let new_key = || openssl::pkey::PKey::generate_ed25519().unwrap();
    let (signing, another) = (new_key(), new_key());
    for (name, key) in [("key.pem", &signing), ("another.pem", &another)] {
        std::fs::write(lab.path(name), key.public_key_to_pem().unwrap()).unwrap();
    }
    let signing = signing.private_key_to_pem_pkcs8().unwrap();
    let signing = kmipkit_agility::SigningKey::from_pem(&signing).unwrap();
    let signed = signing.sign(POLICY).unwrap();
    // Changed since it was signed, and never signed.
    let changed = signed.replace("at_least: 256", "at_least: 128");
    let folder = lab.path("folder");
    std::fs::create_dir_all(&folder).unwrap();
    let file = format!("{folder}/test.yaml");
    let (key, another) = (lab.path("key.pem"), lab.path("another.pem"));
    let both = ["--trusted", &another, "--trusted", &key];
    for (text, key, good) in [
        (signed.as_str(), &key, true),
        (&signed, &another, false),
        (&changed, &key, false),
        (POLICY, &key, false),
    ] {
        std::fs::write(&file, text).unwrap();
        for path in [&file, &folder] {
            let valid = lab.bare(&["policy", "validate", path, "--trusted", key], &[]);
            assert_eq!(valid.code, if good { 0 } else { 3 }, "{}", valid.out);
            for command in [
                &["policy", "inventory", path][..],
                &["key", "create", "--policy", path],
            ] {
                let ran = lab.run(&[command, &["--trusted", key]].concat());
                assert_eq!(ran.code, if good { 0 } else { 1 }, "{}", ran.err);
                assert!(good || ran.err.contains("sign"), "{}", ran.err);
            }
            // Of several keys, any will do.
            let valid = lab.bare(&[&["policy", "validate", path], &both[..]].concat(), &[]);
            let code = if text == signed { 0 } else { 3 };
            assert_eq!(valid.code, code, "{}", valid.out);
            // Without a key nothing is asked of the signature.
            assert_eq!(lab.bare(&["policy", "validate", path], &[]).code, 0);
        }
    }
    let alone = lab.run(&["key", "list", "--trusted", &key]);
    assert_eq!(alone.code, 2);
    assert!(alone.err.contains("needs --policy"), "{}", alone.err);
    let no_key = lab.bare(&["policy", "validate", &file, "--trusted", &file], &[]);
    assert_eq!(no_key.code, 1);
    assert!(no_key.err.contains("not a public key"), "{}", no_key.err);
}

#[test]
fn configuration_file_and_precedence() {
    let lab = Lab::new("config");
    let port = lab.server.port.to_string();
    let folder = lab.dir.join(if cfg!(windows) {
        "kmipkit"
    } else {
        ".config/kmipkit"
    });
    std::fs::create_dir_all(&folder).unwrap();
    let config = format!(
        "default: lab\nservers:\n  lab:\n    host: localhost\n    port: 1\n    ca: {}\n    cert: {}\n    key: {}\n  other:\n    host: elsewhere.invalid\n    insecure: true\n",
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key")
    );
    std::fs::write(folder.join("config.yaml"), config).unwrap();
    // The file alone: its port is wrong, and the hint says what to check.
    let failed = lab.bare(&["config", "check", "--json"], &[]);
    assert_eq!(failed.code, 1);
    let report = failed.json();
    assert_eq!(report["ok"], false);
    assert_eq!(report["settings"]["port"]["from"], "file");
    assert!(
        report["error"]["hint"].as_str().unwrap().contains("--port"),
        "{report}"
    );
    // A variable wins over the file, and a flag over the variable.
    let fixed = lab.bare(&["config", "check", "--json"], &[("KMIP_PORT", &port)]);
    assert_eq!(fixed.code, 0, "{}", fixed.out);
    assert_eq!(fixed.json()["settings"]["port"]["from"], "variable");
    assert_eq!(fixed.json()["settings"]["host"]["from"], "file");
    let flag = lab.bare(
        &["config", "check", "--port", "1", "--json"],
        &[("KMIP_PORT", &port)],
    );
    assert_eq!(flag.json()["settings"]["port"]["from"], "flag");
    assert_eq!(flag.code, 1);
    // --server, and a server the file does not have.
    let other = lab.bare(&["config", "check", "--server", "other", "--json"], &[]);
    assert_eq!(
        other.json()["settings"]["host"]["value"],
        "elsewhere.invalid"
    );
    assert_eq!(other.json()["settings"]["insecure"]["from"], "file");
    assert_eq!(lab.bare(&["info", "--server", "nowhere"], &[]).code, 1);

    // A password: never in the file, never shown, from a file only its owner reads.
    std::fs::write(
        lab.dir.join("bad.yaml"),
        "servers:\n  a:\n    password: hunter2\n",
    )
    .unwrap();
    let refused = lab.bare(&["info", "--config", &lab.path("bad.yaml")], &[]);
    assert_eq!(refused.code, 1);
    assert!(
        refused.err.contains("line 3") && !refused.err.contains("hunter2"),
        "{}",
        refused.err
    );
    let shown = lab.bare(
        &["config", "check", "--username", "ana"],
        &[("KMIP_PORT", &port), ("KMIP_PASSWORD", "hunter2")],
    );
    assert!(!shown.out.contains("hunter2") && !shown.err.contains("hunter2"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let secret = lab.path("password");
        std::fs::write(&secret, "hunter2\n").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open = lab.bare(
            &["info", "--username", "ana", "--password-file", &secret],
            &[("KMIP_PORT", &port)],
        );
        assert_eq!(open.code, 1);
        assert!(open.err.contains("chmod 600"), "{}", open.err);
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let closed = lab.bare(
            &["info", "--username", "ana", "--password-file", &secret],
            &[("KMIP_PORT", &port)],
        );
        assert!(!closed.err.contains("chmod"), "{}", closed.err);
        // A password of nobody would not be sent, and nobody told.
        let nobody = lab.bare(
            &["info", "--password-file", &secret],
            &[("KMIP_PORT", &port)],
        );
        assert_eq!(nobody.code, 2);
        assert!(
            nobody.err.contains("password-file needs username"),
            "{}",
            nobody.err
        );
    }
}

/// What the file says of a server is of its host: another host gets neither its
/// password nor what it trusts.
#[test]
fn the_settings_of_a_server_of_the_file_are_of_its_host_alone() {
    let lab = Lab::new("own-host");
    let port = lab.server.port.to_string();
    let (ca, cert, key) = (
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key"),
    );
    let password = lab.secret("password", "of the file");
    let config = |host: &str, trust: &str| {
        let path = lab.path("config.yaml");
        let text = format!(
            "default: lab\nservers:\n  lab:\n{host}    port: {port}\n    cert: {cert}\n    key: {key}\n    \
             username: ana\n    password-file: {password}\n{trust}"
        );
        std::fs::write(&path, text).unwrap();
        path
    };
    let trusts = format!("    ca: {ca}\n    server-name: localhost\n");
    let (own, insecure) = ("    host: localhost\n", "    insecure: true\n");
    let run = |config: &str, more: &[&str], env: &[(&str, &str)]| {
        lab.bare(&[&["info", "--config", config], more].concat(), env)
    };
    // The password that the server was given since the last time.
    let sent = || {
        let received = std::mem::take(&mut lab.server.state.lock().unwrap().received);
        let mut all = received.iter().flat_map(|one| &one.header.credentials);
        all.find_map(|credential| match credential {
            Credential::UsernameAndPassword { password, .. } => password.clone(),
            _ => None,
        })
    };

    // Its own host, whatever the case; and one that names none is of any.
    for (host, more) in [
        (own, &[][..]),
        (own, &["--host", "LOCALHOST"]),
        (own, &["--server", "lab", "--host", "localhost"]),
        ("", &["--host", "127.0.0.1"]),
        ("", &["--server", "lab", "--host", "127.0.0.1"]),
    ] {
        for trust in [trusts.as_str(), insecure] {
            let ran = run(&config(host, trust), more, &[]);
            assert_eq!(ran.code, 0, "{more:?}: {}", ran.err);
            assert_eq!(sent().unwrap().as_str(), "of the file");
        }
    }

    // Another host is not trusted for what the file says of this one, and one
    // that is trusted is not given the password.
    let flags = ["--host", "127.0.0.1", "--port", &port];
    let mine = [
        &flags[..],
        &["--ca", &ca, "--cert", &cert, "--key", &key],
        &["--server-name", "localhost"],
    ]
    .concat();
    for trust in [trusts.as_str(), insecure] {
        let config = config(own, trust);
        let ran = run(&config, &flags, &[]);
        assert_eq!(ran.code, 1, "{}", ran.out);
        assert!(ran.err.contains("certificate"), "{}", ran.err);
        let ran = run(&config, &flags[2..], &[("KMIP_HOST", "127.0.0.1")]);
        assert_eq!(ran.code, 1, "{}", ran.out);
        assert!(sent().is_none());
        let ran = run(&config, &mine, &[("KMIP_PASSWORD", "mine")]);
        assert_eq!(ran.code, 0, "{}", ran.err);
        assert!(sent().is_none());
    }
    let config = config(own, &trusts);
    let check = [&["config", "check", "--config", &config], &mine[..]].concat();
    let said = lab.bare(&check, &[]).out;
    assert!(
        said.contains("(server lab, not used: it is localhost)"),
        "{said}"
    );

    // One that was named is not left aside: the two do not go together.
    for (more, env) in [
        (&["--server", "lab", "--host", "127.0.0.1"][..], &[][..]),
        (&["--server", "lab"], &[("KMIP_HOST", "127.0.0.1")]),
        (&["--host", "127.0.0.1"], &[("KMIP_SERVER", "lab")]),
    ] {
        let ran = run(&config, more, env);
        assert_eq!(ran.code, 2, "{more:?}: {}", ran.err);
        let said = "server lab is localhost, and --host or KMIP_HOST says 127.0.0.1";
        assert!(ran.err.contains(said), "{}", ran.err);
    }

    // Nor is the password of a variable, which may be another's, sent to a
    // server named by its flag that has its own.
    let variable = ("KMIP_PASSWORD", "of the variable");
    let ran = run(&config, &["--server", "lab"], &[variable]);
    assert_eq!(ran.code, 2, "{}", ran.err);
    assert!(ran.err.contains("KMIP_PASSWORD is set"), "{}", ran.err);
    assert!(sent().is_none());
    // Nor that of a file that a variable names, alone or with the other.
    let file = lab.secret("another.password", "of the variable");
    let named = ("KMIP_PASSWORD_FILE", file.as_str());
    for env in [&[named][..], &[named, variable]] {
        let ran = run(&config, &["--server", "lab"], env);
        assert_eq!(ran.code, 2, "{env:?}: {}", ran.err);
        assert!(sent().is_none());
    }
    let ran = run(&config, &["--server", "lab", "--password-file", &file], &[]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(sent().unwrap().as_str(), "of the variable");
    let ran = run(&config, &[], &[variable, ("KMIP_SERVER", "lab")]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(sent().unwrap().as_str(), "of the variable");
}

/// Runs `kmipkit run` with `env`, in a shell that prints DB_PASSWORD.
/// Each setting of TLS as what the connection is, not only as what was read.
#[test]
fn the_client_shows_an_encrypted_key_or_an_archive() {
    let lab = Lab::new("identity");
    let client = &lab.certificates.client;
    std::fs::write(lab.path("encrypted.key"), client.encrypted_key_pem()).unwrap();
    let archive = openssl::pkcs12::Pkcs12::builder()
        .pkey(&client.key)
        .cert(&client.certificate)
        .build2("of the archive")
        .unwrap();
    std::fs::write(lab.path("client.p12"), archive.to_der().unwrap()).unwrap();
    let passphrase = lab.secret("passphrase", certificates::KEY_PASSPHRASE);
    let password = lab.secret("archive", "of the archive\n");
    let (port, ca) = (lab.server.port.to_string(), lab.path("ca.pem"));
    let run = |flags: &[&str], variables: &[(&str, &str)]| {
        let server = ["info", "--host", "localhost", "--port", &port, "--ca", &ca];
        lab.bare(&[&server, flags].concat(), variables)
    };
    let (cert, key, p12) = (
        lab.path("client.pem"),
        lab.path("encrypted.key"),
        lab.path("client.p12"),
    );
    let pair = ["--cert", &cert, "--key", &key];
    let with_file = [&pair[..], &["--key-passphrase-file", &passphrase]].concat();
    let archive = ["--pkcs12", &p12];
    let archive_with_file = [&archive[..], &["--pkcs12-password-file", &password]].concat();
    let secret = [("KMIP_KEY_PASSPHRASE", certificates::KEY_PASSPHRASE)];
    let archive_secret = [("KMIP_PKCS12_PASSWORD", "of the archive")];
    for (flags, variables) in [
        (&with_file[..], &[][..]),
        (&pair, &secret),
        (&archive_with_file, &[]),
        (&archive, &archive_secret),
    ] {
        let known = run(flags, variables);
        assert_eq!(known.code, 0, "{flags:?}: {}", known.err);
    }
    for flags in [&[][..], &pair, &archive] {
        assert_eq!(run(flags, &[]).code, 1, "{flags:?}");
    }
    let alone = ["--pkcs12-password-file", &password];
    for (flags, said) in [
        (&[&pair[..], &archive].concat()[..], "--pkcs12 has"),
        (&alone, "--pkcs12-password-file needs --pkcs12"),
        (
            &["--key-passphrase-file", &passphrase],
            "--key-passphrase-file needs --key",
        ),
    ] {
        let wrong = run(flags, &[]);
        assert_eq!(wrong.code, 2);
        assert!(wrong.err.contains(said), "{}", wrong.err);
    }
}

/// What the server receives over HTTPS: the path, and the credentials, the user
/// name before the *Device*, as every language sends them.
#[test]
fn the_path_and_the_device_reach_the_server() {
    let lab = Lab::new("device");
    let tls = lab
        .certificates
        .acceptor(openssl::ssl::SslVersion::TLS1_3)
        .build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let stream = tls.accept(listener.accept().unwrap().0).unwrap();
        let request = servers::read_request(&mut std::io::BufReader::new(stream));
        send.send(request.unwrap()).unwrap();
    });
    let password = lab.secret("device", "hunter2\n");
    let of_ana = lab.secret("ana", "hunter3\n");
    let mut flags = vec!["config", "check"];
    flags.extend(["--username", "ana", "--password-file", &of_ana]);
    flags.extend(["--transport", "json-https", "--https-path", "/kms?token=x"]);
    flags.extend(["--device-serial-number", "serial-1"]);
    flags.extend(["--device-password-file", &password]);
    flags.extend(["--device-identifier", "device-1"]);
    flags.extend(["--network-identifier", "network-1"]);
    flags.extend(["--machine-identifier", "machine-1"]);
    flags.extend(["--media-identifier", "media-1", "--kmip-version", "2.1"]);
    let ran = lab.run_at(port, &flags);
    let received = received.recv_timeout(std::time::Duration::from_secs(10));
    let received = received.unwrap_or_else(|_| panic!("{}{}", ran.out, ran.err));
    assert!(received.line.contains("/kms?token=x "), "{}", received.line);
    let body = String::from_utf8(received.body).unwrap();
    for sent in [
        "serial-1",
        "hunter2",
        "device-1",
        "network-1",
        "machine-1",
        "media-1",
    ] {
        assert!(body.contains(sent), "{sent}: {body}");
    }
    let place = |sent| body.find(sent).unwrap_or_else(|| panic!("{sent}: {body}"));
    assert!(place("ana") < place("serial-1"), "{body}");
    assert!(ran.out.contains("https-path: /kms?(hidden)"), "{}", ran.out);
    assert!(!ran.out.contains("hunter2") && !ran.err.contains("hunter2"));
}

#[test]
fn the_time_limits_and_the_connection() {
    let lab = Lab::new("limits");
    // One that never answers, and one that answers a byte at a time.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = silent.local_addr().map(|at| (at.port(), silent)).unwrap();
    let pause = std::time::Duration::from_millis(100);
    let slow = servers::serve_trickling(&lab.certificates, pause);
    for (port, limit) in [(silent.0, "--timeout"), (slow, "--exchange-timeout")] {
        let started = std::time::Instant::now();
        let ran = lab.run_at(port, &["info", limit, "1"]);
        assert_eq!(ran.code, 1, "{limit}: {}", ran.out);
        let took = started.elapsed();
        assert!(took.as_secs() < 10, "{limit}: {took:?}");
    }
    let connections = || {
        let count = &lab.server.connections;
        count.load(std::sync::atomic::Ordering::SeqCst)
    };
    assert_eq!(lab.run(&["info"]).code, 0);
    assert_eq!(connections(), 1);
    assert_eq!(lab.run(&["info", "--connection", "per-request"]).code, 0);
    assert!(connections() > 2, "{}", connections());
    for (setting, value, said) in [
        ("--timeout", "0", "--timeout 0"),
        ("--connect-timeout", "1s", "--connect-timeout 1s"),
        ("--exchange-timeout", "-1", "--exchange-timeout"),
        ("--connection", "none", "--connection none"),
        ("--https-path", "/kmip", "--https-path needs --transport"),
    ] {
        let wrong = lab.run(&["info", setting, value]);
        assert_eq!(wrong.code, 2, "{setting}");
        assert!(wrong.err.contains(said), "{}", wrong.err);
    }
}

/// The commands that read every key or certificate end when their time does, although
/// the server always has another page.
#[test]
fn a_list_ends_when_its_time_does() {
    let lab = Lab::new("time-limit");
    let policy = lab.path("limit.yaml");
    std::fs::write(&policy, "format: 1\nname: orders\n").unwrap();
    let commands: [&[&str]; 5] = [
        &["inventory"],
        &["policy", "migrate", &policy, "--dry-run"],
        &["policy", "inventory", &policy],
        &["policy", "rotate", &policy, "--dry-run"],
        &["certificate", "expiring"],
    ];
    let limited = |command: &[&str], seconds| {
        let ran = lab.run(&[command, &["--time-limit", seconds]].concat());
        (ran.code, ran.err)
    };
    for command in commands {
        assert_eq!(limited(command, "60").0, 0, "{command:?}");
        for wrong in ["0", "1m"] {
            let (code, err) = limited(command, wrong);
            assert_eq!(code, 2, "{command:?}: {err}");
            assert!(err.contains(&format!("--time-limit {wrong}")), "{err}");
        }
    }
    lab.server.state.lock().unwrap().never_ends = true;
    for command in commands {
        let (code, err) = limited(command, "1");
        assert_eq!(code, 1, "{command:?}: {err}");
        assert!(err.contains("the time limit of 1s is over"), "{err}");
    }
}

/// The command, its configuration file and the probe that it runs.
#[test]
fn a_common_name_is_not_taken_unless_told_so() {
    let lab = Lab::with("common-name", |certificates| {
        servers::serve(&certificates.with_only_a_common_name(), 0)
    });
    let named = ["--server-name", "kms.example.com"];
    let check = |more: &[&str]| lab.run(&[&["config", "check"], &named[..], more].concat());
    let taken = check(&["--allow-common-name"]);
    assert_eq!(taken.code, 0, "{}", taken.err);
    let refused = check(&[]);
    assert_eq!(refused.code, 1, "{}", refused.out);
    let said = refused.out + &refused.err;
    assert!(
        said.contains("no host name in its Subject Alternative Name"),
        "{said}"
    );
    let out = lab.path("probed");
    std::fs::create_dir(&out).unwrap();
    let probe = ["probe", "--read-only", "--out", &out];
    let refused = lab.run(&[&probe, &named[..]].concat());
    assert_ne!(refused.code, 0, "{}", refused.out);
    // The old name, wherever it is written, says the new one.
    let gone = "allow-common-name: true";
    let refused = check(&["--require-subject-alt-name", "true"]);
    assert!(
        refused.code == 2 && refused.err.contains(gone),
        "{}",
        refused.err
    );
    let variable = [("KMIP_REQUIRE_SUBJECT_ALT_NAME", "false")];
    let refused = lab.bare(&["info", "--host", "elsewhere.invalid"], &variable);
    assert!(
        refused.code == 2 && refused.err.contains(gone),
        "{}",
        refused.err
    );
}

#[test]
fn the_settings_of_tls_reach_the_connection() {
    let lab = Lab::with("tls", |certificates| {
        let revoked = |list: &[_]| certificates.authority.revocation_list(list, 7);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli-tls");
        std::fs::write(dir.join("ca.crl"), revoked(&[])).unwrap();
        std::fs::write(dir.join("revoked.crl"), revoked(&[&certificates.server])).unwrap();
        servers::serve(certificates, 0)
    });
    let (list, revoked) = (lab.path("ca.crl"), lab.path("revoked.crl"));
    let check = |settings: &[&str]| lab.run(&[&["config", "check", "--json"], settings].concat());
    let agreed = check(&[
        "--minimum-tls-version",
        "1.3",
        "--cipher-suites",
        "TLS_AES_128_GCM_SHA256",
        "--groups",
        "secp384r1",
        "--signature-algorithms",
        "ecdsa_secp256r1_sha256",
        "--crl-file",
        &list,
        "--disable-tls-session-reuse",
        "true",
    ]);
    assert_eq!(agreed.code, 0, "{}", agreed.out);
    assert_eq!(
        agreed.json()["tls"],
        serde_json::json!({"version": "TLSv1.3", "cipher_suite": "TLS_AES_128_GCM_SHA256", "group": "secp384r1"})
    );
    // The server has a key of a curve, TLS 1.3 alone, and is in that list.
    for (setting, value, said) in [
        ("--signature-algorithms", "rsa_pss_rsae_sha256", "handshake"),
        ("--maximum-tls-version", "1.2", "TLS"),
        ("--crl-file", &revoked, "revoked"),
    ] {
        let refused = check(&[setting, value]);
        assert_eq!(refused.code, 1, "{setting}: {}", refused.out);
        let error = &refused.json()["error"];
        assert_ne!(error["kind"], "usage", "{setting}: {error}");
        assert!(error.to_string().contains(said), "{setting}: {error}");
    }
    // Refused before anything is sent, by its name.
    for (setting, value) in [
        ("minimum-tls-version", "1.1"),
        ("maximum-tls-version", "TLS1.3"),
        ("cipher-list", "NO-SUCH-NAME"),
        ("cipher-suites", "NO-SUCH-NAME"),
        ("groups", "x25519:NO-SUCH-NAME"),
        ("signature-algorithms", "NO-SUCH-NAME"),
        ("crl-file", "no-such.crl"),
        ("allow-common-name", "yes"),
        ("disable-tls-session-reuse", "yes"),
    ] {
        let flag = format!("--{setting}");
        let given = format!("{flag}={value}");
        let wrong = lab.bare(&["info", "--host", "elsewhere.invalid", &given], &[]);
        assert_ne!(wrong.code, 0);
        assert!(
            wrong.err.contains(&format!("{flag} {value}")),
            "{}",
            wrong.err
        );
    }
    // So are the files, also those of who the client is, by what gave them.
    let (cert, key) = (lab.path("client.pem"), lab.path("client.key"));
    let encrypted = lab.path("encrypted.key");
    std::fs::write(&encrypted, lab.certificates.client.encrypted_key_pem()).unwrap();
    let config = lab.path("tls.yaml");
    std::fs::write(
        &config,
        format!("servers:\n  main:\n    host: elsewhere.invalid\n    crl-file: {key}\n"),
    )
    .unwrap();
    let archive = lab.secret("wrong-password", "wrong");
    let elsewhere = ["info", "--host", "elsewhere.invalid"];
    for (flags, variables, said) in [
        (vec!["--ca", &key], vec![], format!("--ca {key}: ")),
        (
            vec!["--crl-file", &key],
            vec![],
            format!("--crl-file {key}: "),
        ),
        (
            vec![],
            vec![("KMIP_CRL_FILE", &*key)],
            format!("KMIP_CRL_FILE {key}: "),
        ),
        (
            vec![],
            vec![("KMIP_GROUPS", "NO-SUCH-NAME")],
            "KMIP_GROUPS NO-SUCH-NAME: ".into(),
        ),
        (
            vec!["--config", &config, "--server", "main"],
            vec![],
            format!("{config}: server main: crl-file {key}: "),
        ),
        (
            vec!["--cert", &key, "--key", &key],
            vec![],
            format!("--cert {key}: "),
        ),
        (
            vec!["--cert", &cert, "--key", &cert],
            vec![],
            format!("--key {cert}: "),
        ),
        (
            vec!["--cert", &cert, "--key", &encrypted],
            vec![("KMIP_KEY_PASSPHRASE", "hunter2")],
            "KMIP_KEY_PASSPHRASE: ".into(),
        ),
        (
            vec![
                "--cert",
                &cert,
                "--key",
                &encrypted,
                "--key-passphrase-file",
                &archive,
            ],
            vec![],
            format!("--key-passphrase-file {archive}: "),
        ),
        (vec!["--pkcs12", &key], vec![], format!("--pkcs12 {key}: ")),
    ] {
        let wrong = lab.bare(&[&elsewhere[..], &flags].concat(), &variables);
        assert_ne!(wrong.code, 0);
        assert!(wrong.err.contains(&said), "{said}\n{}", wrong.err);
        assert!(!wrong.err.contains("hunter2"), "{}", wrong.err);
    }
    // The suites of TLS 1.2 are offered, whatever the server has.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let hello = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut hello = vec![0; 4096];
        let read = std::io::Read::read(&mut client, &mut hello).unwrap();
        hello.truncate(read);
        hello
    });
    let flags = ["info", "--host", "127.0.0.1", "--port", &port];
    let variables = [
        ("KMIP_MAXIMUM_TLS_VERSION", "1.2"),
        ("KMIP_CIPHER_LIST", "ECDHE-ECDSA-AES256-GCM-SHA384"),
    ];
    assert_eq!(lab.bare(&flags, &variables).code, 1);
    let hello = hello.join().unwrap();
    // That one alone: two bytes of length, and it.
    let suites = [0, 2, 0xC0, 0x2C];
    assert!(hello.windows(4).any(|of| of == suites), "{hello:02x?}");
}

fn run_program(lab: &Lab, env: &[(&str, &str)], script: &str) -> Ran {
    let port = lab.server.port.to_string();
    let (ca, cert, key) = (
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key"),
    );
    let mut all = vec![
        ("KMIP_HOST", "localhost"),
        ("KMIP_PORT", &port),
        ("KMIP_CA", &ca),
        ("KMIP_CERT", &cert),
        ("KMIP_KEY", &key),
        ("KMIP_PROFILE", "Cosmian KMS 5.30.0"),
    ];
    all.extend_from_slice(env);
    let shell = if cfg!(windows) {
        ["cmd", "/C"]
    } else {
        ["sh", "-c"]
    };
    lab.bare(&["run", "--", shell[0], shell[1], script], &all)
}

/// A server of KMIP 3.0 may take an object back only by the *Reference* it gave.
#[test]
fn what_a_server_lists_by_references_is_asked_for_so() {
    use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
    let lab = Lab::with("references", servers::serve_references);
    let policy = "format: 1\n";
    let object = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8000_0001,
        opaque_data_value: policy.as_bytes().into(),
    });
    lab.client().register(object).name("token").send().unwrap();
    let print = if cfg!(windows) {
        "echo %DB_PASSWORD%"
    } else {
        r#"printf %s "$DB_PASSWORD""#
    };
    let ran = run_program(&lab, &[("DB_PASSWORD", "kmip@name=token")], print);
    assert!(ran.out.contains("format: 1"), "{}{}", ran.out, ran.err);
    // It is read, and is no policy.
    let ran = lab.run(&["policy", "fetch", "token"]);
    assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
    let listed = lab.ok(&["key", "list", "--name", "token", "--json"]);
    assert_eq!(listed["keys"][0]["names"][0], "token", "{listed}");
}

#[test]
fn a_program_runs_with_the_secrets_its_environment_names() {
    use kmipkit::protocol::objects::{KeyBlock, ManagedObject, OpaqueObject, SecretData};
    use kmipkit::spec::SecretDataType;

    let lab = Lab::new("run");
    let print = if cfg!(windows) {
        "echo %DB_PASSWORD%"
    } else {
        r#"printf %s "$DB_PASSWORD""#
    };
    let mut client = lab.client();
    let password = |value: &[u8]| {
        ManagedObject::SecretData(SecretData::new(
            SecretDataType::Password,
            KeyBlock::opaque(value.to_vec()),
        ))
    };
    lab.server.state.lock().unwrap().repeats_names = true; // for "twice"
    let mut register = |name: &str, object: ManagedObject| {
        let made = client.register(object).name(name).send().unwrap();
        made.unique_identifier.to_string()
    };
    let id = register("db", password("hunter2 é ".as_bytes()));
    register(
        "opaque",
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: 0x8000_0001,
            opaque_data_value: b"token".to_vec().into(),
        }),
    );
    register("binary", password(b"hunter\xff"));
    register("zero", password(b"hunter\0"));
    register("twice", password(b"a"));
    register("twice", password(b"b"));
    let revoked = register("revoked", password(b"old"));
    client.activate(revoked.as_str()).send().unwrap();
    let why = kmipkit::spec::RevocationReasonCode::CessationOfOperation;
    client
        .revoke(
            revoked.as_str(),
            kmipkit::protocol::attributes::RevocationReason::new(why),
        )
        .send()
        .unwrap();

    // By name and by identifier, as it is; the rest of the environment too.
    for reference in ["kmip@name=db".to_string(), format!("kmip@{id}")] {
        let ran = run_program(&lab, &[("DB_PASSWORD", &reference)], print);
        assert_eq!(ran.code, 0, "{}", ran.err);
        if cfg!(unix) {
            assert_eq!(ran.out, "hunter2 é ");
        } else {
            assert!(ran.out.contains("hunter2"), "{}", ran.out);
        }
        assert_eq!(ran.err, "");
    }
    let ran = run_program(&lab, &[("DB_PASSWORD", "kmip@name=opaque")], print);
    assert_eq!(ran.out.trim_end(), "token");
    // The exit status is the program's; without a secret, no KMS is needed.
    let ran = run_program(&lab, &[("KMIP_PORT", "1")], "exit 7");
    assert_eq!(ran.code, 7, "{}", ran.err);

    for (reference, why) in [
        ("kmip@name=none", "the KMS has no such object"),
        ("kmip@none", "the KMS has no such object"),
        ("kmip@", "it names no object"),
        ("kmip@name=binary", "is not text in UTF-8"),
        ("kmip@name=zero", "zero byte"),
        ("kmip@name=twice", "2 objects of the KMS have that name"),
        ("kmip@name=revoked", "is Deactivated"),
    ] {
        let ran = run_program(&lab, &[("DB_PASSWORD", reference)], print);
        assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{reference}");
        let said = format!("DB_PASSWORD: {reference}: ");
        assert!(
            ran.err.contains(&said) && ran.err.contains(why),
            "{}",
            ran.err
        );
        assert!(!ran.err.contains("hunter"), "{}", ran.err);
    }
    // With the KMS down the program does not start.
    let down = [("DB_PASSWORD", "kmip@name=db"), ("KMIP_PORT", "1")];
    let ran = run_program(&lab, &down, print);
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    assert!(ran.err.contains("could not connect"), "{}", ran.err);
    // A key is not asked for: that would take it out of the KMS.
    let made = lab.ok(&["key", "create", "--name", "aes", "--json"]);
    let asked = lab.server.state.lock().unwrap().received.len();
    let reference = format!("kmip@{}", made["id"].as_str().unwrap());
    for reference in ["kmip@name=aes", &reference] {
        let ran = run_program(&lab, &[("DB_PASSWORD", reference)], print);
        assert_eq!((ran.code, ran.out.as_str()), (1, ""));
        assert!(ran.err.contains("is a Symmetric Key: a"), "{}", ran.err);
    }
    // Nor one whose type cannot be read.
    lab.server.state.lock().unwrap().garbles = vec![Tag::ObjectType];
    let ran = run_program(&lab, &[("DB_PASSWORD", &reference)], print);
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    assert!(ran.err.contains("the Object Type, the"), "{}", ran.err);
    lab.server.state.lock().unwrap().garbles.clear();
    let gets = (lab.server.state.lock().unwrap().received[asked..].iter())
        .filter(|one| one.batch_items[0].operation == Operation::Get)
        .count();
    assert_eq!(gets, 0);
    // An attribute that nobody asked for is no obstacle, without a profile too.
    let ran = run_program(
        &lab,
        &[("DB_PASSWORD", "kmip@name=db"), ("KMIP_PROFILE", "")],
        print,
    );
    assert_eq!(ran.code, 0, "{}", ran.err);
    // But a State that cannot be read does not pass for one that is right.
    lab.server.state.lock().unwrap().garbles = vec![Tag::State];
    let ran = run_program(&lab, &[("DB_PASSWORD", "kmip@name=revoked")], print);
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    assert!(ran.err.contains("the State or the Name"), "{}", ran.err);
    // Nor a Name, of one that is looked for by it.
    lab.server.state.lock().unwrap().garbles = vec![Tag::Name];
    let ran = run_program(&lab, &[("DB_PASSWORD", "kmip@name=db")], print);
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    assert!(ran.err.contains("the State or the Name"), "{}", ran.err);
    let ran = run_program(&lab, &[("DB_PASSWORD", &format!("kmip@{id}"))], print);
    assert_eq!(ran.code, 0, "{}", ran.err);
    // Nor is the Name of one given by its identifier, if the server sends it unasked.
    lab.server.state.lock().unwrap().sends_names = true;
    let ran = run_program(&lab, &[("DB_PASSWORD", &format!("kmip@{id}"))], print);
    assert_eq!(ran.code, 0, "{}", ran.err);
    lab.server.state.lock().unwrap().sends_names = false;
    lab.server.state.lock().unwrap().garbles.clear();
    // A name that is not UTF-8 is replaced like any other.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let output = Command::new(env!("CARGO_BIN_EXE_kmipkit"))
            .args(["run", "--", "env"])
            .env_clear()
            .envs([
                ("PATH", std::env::var_os("PATH").unwrap()),
                ("KMIP_HOST", "localhost".into()),
                ("KMIP_PORT", lab.server.port.to_string().into()),
                ("KMIP_CA", lab.path("ca.pem").into()),
                ("KMIP_CERT", lab.path("client.pem").into()),
                ("KMIP_KEY", lab.path("client.key").into()),
            ])
            .env(std::ffi::OsStr::from_bytes(b"S\xff"), "kmip@name=opaque")
            .output()
            .unwrap();
        let has = |line: &[u8]| {
            output
                .stdout
                .split(|byte| *byte == b'\n')
                .any(|own| own == line)
        };
        assert!(has(b"S\xff=token"), "{output:?}");
    }
    let own = [("KMIP_PASSWORD", "kmip@name=db")];
    let ran = run_program(&lab, &own, print);
    assert_eq!(ran.code, 2);
    assert!(ran.err.contains("KMIP_PASSWORD says how"), "{}", ran.err);
    assert_eq!(lab.bare(&["run"], &[]).code, 2);
    let none = lab.bare(&["run", "--", "no-such-program"], &[]);
    assert_eq!(none.code, 1);
    assert!(none.err.contains("no-such-program: "), "{}", none.err);
}

#[test]
fn certificates_that_expire_and_their_renewal() {
    let lab = Lab::with("certificates", servers::serve_certificates);
    // One ends in 10 days, one in 200, and one cannot be read.
    let found = lab.run(&["certificate", "expiring"]);
    assert_eq!(found.code, 3, "{}{}", found.out, found.err);
    let lines: Vec<&str> = found.out.lines().collect();
    assert_eq!(lines.len(), 3, "{}", found.out);
    assert!(
        lines[0].starts_with("ends soon: fake-3  web  CN=web.example.com, O=Example  until ")
            && lines[0].ends_with(" GMT"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("not known: fake-5  broken  "));
    assert_eq!(
        lines[2],
        "certificates: 3; that end within 30 days or have ended: 1; not known: 1"
    );
    let all = lab.run(&["certificate", "expiring", "--within", "300", "--json"]);
    assert_eq!(all.code, 3);
    let all = all.json();
    assert_eq!((&all["expiring"], &all["unknown"]), (&2.into(), &1.into()));
    assert_eq!(all["within_days"], 300);
    assert_eq!(all["complete"], true);
    let shop = &all["certificates"][1];
    assert_eq!(shop["alternative_names"][0], "DNS:shop.example.com");
    assert!(shop["not_after"].is_i64() && shop["expiring"] == true);
    // None ends, but one could be about to: it is not a 0.
    let unknown = lab.run(&["certificate", "expiring", "--within=5"]);
    assert_eq!(unknown.code, 1, "{}", unknown.out);
    let wrong = lab.run(&["certificate", "expiring", "--within", "soon"]);
    assert_eq!(wrong.code, 2);

    assert_eq!(shop["key_algorithm"], "EC");

    // In the CBOM, if they are asked for.
    let cbom =
        |arguments: &[&str]| lab.ok(&[&["inventory", "--format", "cbom"], arguments].concat());
    assert!(!cbom(&[]).to_string().contains("\"certificate\""));
    let cbom = cbom(&["--certificates"]).to_string();
    assert!(cbom.contains("CN=web.example.com, O=Example"), "{cbom}");
    assert!(cbom.contains("not an X.509 certificate"), "{cbom}");

    let renewed = lab.ok(&["certificate", "renew", "fake-3", "--json"]);
    assert_eq!(renewed["replaced"], "fake-3");
    assert_eq!(renewed["problems"], serde_json::json!([]));
    assert_eq!(renewed["certificate"]["names"][0], "web");
    let id = renewed["id"].as_str().unwrap();
    assert_eq!(lab.run(&["certificate", "expiring"]).code, 1);

    // A request of another subject: it is told, and is not a 0.
    let key = openssl::pkey::PKey::from_ec_key(
        openssl::ec::EcKey::generate(
            &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut request = openssl::x509::X509Req::builder().unwrap();
    let mut subject = openssl::x509::X509Name::builder().unwrap();
    subject
        .append_entry_by_text("CN", "other.example.com")
        .unwrap();
    request.set_subject_name(&subject.build()).unwrap();
    request.set_pubkey(&key).unwrap();
    request
        .sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let path = lab.path("other.csr");
    std::fs::write(&path, request.build().to_pem().unwrap()).unwrap();
    let other = lab.run(&["certificate", "renew", id, "--request", &path]);
    assert_eq!(other.code, 3, "{}{}", other.out, other.err);
    assert!(other.out.contains("  problem: "), "{}", other.out);

    let broken = lab.run(&["certificate", "renew", "fake-5"]);
    assert_eq!(broken.code, 1);
    let both = lab.run(&["certificate", "renew", id, "--request", "no-such-file"]);
    assert_eq!(both.code, 1);
    assert!(both.err.contains("no-such-file"), "{}", both.err);
    assert_eq!(lab.run(&["certificate", "renew"]).code, 2);
}

/// The same with the module on is in the tests of the library
/// (`crates/kmipkit/tests/fips_state.rs`).
#[test]
fn the_state_of_the_fips_module_needs_no_server() {
    let lab = Lab::new("fips-state");
    let file = lab.path("openssl.cnf");
    std::fs::write(
        &file,
        "openssl_conf = init\n[init]\nalg_section = algorithms\n\
         [algorithms]\ndefault_properties = fips=yes\n",
    )
    .unwrap();
    let env = [("OPENSSL_CONF", file.as_str())];
    let version = kmipkit::openssl_version();
    let ran = lab.bare(&["fips-state"], &env);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.out,
        format!(
            "FIPS module in use: no\nOpenSSL: {version}\n\
             fips=yes in the default properties: yes\nprovider \"fips\" loaded: no\n"
        )
    );
    assert_eq!(
        lab.bare(&["fips-state", "--json"], &env).json(),
        serde_json::json!({"in_use": false, "openssl_version": version, "fips_by_default": true,
            "provider_loaded": false, "provider_name": null, "provider_version": null})
    );
}

/// OpenSSL 4 has no engines, and stops at a line `engines` of its configuration
/// without a word: what comes after it does not count, `fips=yes` for one
/// (docs/upgrading-to-1.5.1.md). This command is what says it.
#[test]
fn openssl_4_reads_its_configuration_up_to_a_line_of_engines() {
    let lab = Lab::new("engines");
    let by_default = |section: &str| {
        let file = lab.path("openssl.cnf");
        let text = format!(
            "config_diagnostics = 1\nopenssl_conf = init\n[init]\n{section}\n[none]\n\
             [algorithms]\ndefault_properties = fips=yes\n"
        );
        std::fs::write(&file, text).unwrap();
        let env = [("OPENSSL_CONF", file.as_str())];
        lab.bare(&["fips-state", "--json"], &env).json()["fips_by_default"] == true
    };
    assert!(by_default("alg_section = algorithms\nengines = none"));
    if openssl::version::number() >= 0x4000_0000 {
        assert!(!by_default("engines = none\nalg_section = algorithms"));
    }
}

/// Two objects with one name are two, however many the server gives at a time.
#[test]
fn a_program_does_not_run_with_one_of_two_secrets() {
    let lab = Lab::new("run-pages");
    let file = lab.secret("db", "hunter2");
    let import = ["secret", "import", &file, "--name", "db", "--json"];
    lab.ok(&import);
    let run = || run_program(&lab, &[("DB_PASSWORD", "kmip@name=db")], "echo ran");
    assert_eq!(run().code, 0, "{}", run().err);
    let set = |ignores| {
        let mut state = lab.server.state.lock().unwrap();
        (state.repeats_names, state.longest_page) = (true, 1);
        (state.says_located_items, state.ignores_offset_items) = (false, ignores);
    };
    set(false);
    lab.ok(&import);
    let ran = run();
    assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.err);
    assert!(ran.err.contains("2 objects"), "{}", ran.err);
    set(true);
    let ran = run();
    assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.err);
    assert!(
        ran.err.contains("may have more") && ran.err.contains("kmip@ID"),
        "{}",
        ran.err
    );
}

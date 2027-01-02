//! The programs of KMIPKit, against the server: each runs apart, with the
//! connection of the options, and what it says it did is looked at here with the
//! library.

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use kmipkit::codec::{describe, json, xml};
use kmipkit::profiles::Profile;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, ObjectType, RecommendedCurve,
    SecretDataType, State, Tag,
};
use kmipkit::ttlv::Ttlv;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::pkey::PKey;

use crate::checks::{objects, policy_places};
use crate::harness::{Area, Checked, Fail, Outcome, Session, Transport, ensure, https_path};
use crate::kit;
use crate::local::{self, Folder};
use crate::options::{self, option};

/// The longest that a program may take.
const LIMIT: Duration = Duration::from_secs(300);

/// What is encrypted and signed.
const TEXT: &[u8] = b"what the programs of KMIPKit seal and sign";

pub fn run(s: &mut Session) {
    command_line(s);
    probe(s);
    module(s);
    terraform(s);
    kubernetes(s);
}

// --- Running a program -----------------------------------------------------

/// Runs it to the end, and gives what it wrote. With what it wrote in the error
/// output if it ends with another status than `wanted`.
fn finish(command: &mut Command, what: &str, wanted: &[i32]) -> Checked<Output> {
    let said = |error: String| Fail::wrong(format!("{what}: {error}"));
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| said(format!("it does not start: {error}")))?;
    let mut child = Killed(child);
    // Read apart: a program that writes much would wait for somebody to read.
    fn read(from: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
        let mut from = from;
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let _ = from.read_to_end(&mut all);
            all
        })
    }
    let out = read(child.0.stdout.take().expect("piped"));
    let err = read(child.0.stderr.take().expect("piped"));
    let begun = Instant::now();
    let status = loop {
        if let Some(status) = local::io(child.0.try_wait())? {
            break status;
        }
        if begun.elapsed() > LIMIT {
            return Err(said(format!("it did not end in {} s", LIMIT.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let (stdout, stderr) = (
        out.join().expect("it only reads"),
        err.join().expect("it only reads"),
    );
    if !status.code().is_some_and(|code| wanted.contains(&code)) {
        // The end of it: that is where a program says why.
        let text = String::from_utf8_lossy(&stderr);
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        let last = lines[lines.len().saturating_sub(4)..].join(" / ");
        return Err(said(format!("it ended with {status}: {last}")));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// A program that does not go on after its check.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Something this program could not write or read.
fn told(why: impl std::fmt::Display) -> Fail {
    Fail::wrong(why.to_string())
}

fn not_run(why: &str) -> Fail {
    Fail(Outcome::NotRun(why.into()))
}

/// A program with nothing of who runs this but the connection of the options, in
/// the variables that the command line and the Terraform provider read.
fn connected(s: &Session, program: impl AsRef<OsStr>, folder: &Folder) -> Checked<Command> {
    let mut command = Command::new(program);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("KMIP") {
            command.env_remove(name);
        }
    }
    // Its own configuration would say another server.
    for home in ["XDG_CONFIG_HOME", "APPDATA", "HOME"] {
        command.env(home, folder.file(""));
    }
    for (name, value) in settings(s)? {
        command.env(format!("KMIP_{name}"), value);
    }
    if let Some(password) = option("password") {
        command.env("KMIP_PASSWORD", password);
    }
    Ok(command)
}

/// The connection of the options, by the names of the variables of the command
/// line without `KMIP_`; those of its file are the same.
fn settings(s: &Session) -> Checked<Vec<(&'static str, String)>> {
    if option("pkcs12").is_some() || option("cipher-list").is_some() {
        let why = "the program takes no --pkcs12 nor --cipher-list: --cert and --key";
        return Err(not_run(why));
    }
    let transport = s.config.transport;
    if transport != Transport::TtlvTls && https_path() != "/kmip" {
        return Err(not_run("the program has no path but /kmip"));
    }
    let mut settings = vec![
        (
            "HOST",
            option("host").expect("--host was checked when the run started"),
        ),
        ("PORT", transport.port().to_string()),
        ("VERSION", s.version().to_string()),
        ("TRANSPORT", transport.key().to_string()),
    ];
    for (name, of) in [
        ("CA", "ca"),
        ("CERT", "cert"),
        ("KEY", "key"),
        ("SERVER_NAME", "server-name"),
        ("USERNAME", "username"),
    ] {
        if let Some(value) = option(of) {
            let file = ["ca", "cert", "key"].contains(&of);
            settings.push((name, if file { whole_path(&value)? } else { value }));
        }
    }
    if option("allow-common-name").is_some() {
        settings.push(("ALLOW_COMMON_NAME", "true".into()));
    }
    if s.flexible()
        && let (Some(file), Ok(Some(profile))) = (option("profile"), options::profile())
    {
        settings.push(("PROFILE_FILE", whole_path(&file)?));
        settings.push(("PROFILE", profile.to_string()));
    }
    Ok(settings)
}

fn whole_path(file: &str) -> Checked<String> {
    let path = local::io(fs::canonicalize(file))?;
    Ok(path.to_string_lossy().into_owned())
}

/// A file that only its owner can read.
fn private_file(path: &Path, contents: &[u8]) -> Checked {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    local::io(
        options
            .open(path)
            .and_then(|mut file| file.write_all(contents)),
    )
}

/// That the server has not this object any more. A refusal says it only if its reason does.
fn is_gone(s: &mut Session, id: &Identifier) -> Checked {
    match kit::state(s, id) {
        Ok(state) => ensure(
            [State::Destroyed, State::DestroyedCompromised]
                .contains(&state.known().unwrap_or(State::Active)),
            || format!("the key was destroyed, and the server says that it is {state}"),
        ),
        Err(Fail(Outcome::Refused { reason, .. }))
            if ["Item Not Found", "Object Not Found", "Object Destroyed"]
                .contains(&reason.as_str()) =>
        {
            Ok(())
        }
        Err(other) => Err(other),
    }
}

/// Runs a command of `kmipkit` that makes one object with this name: its
/// identifier, tracked also if the program fails after it.
fn imported(s: &mut Session, folder: &Folder, command: &[&str], name: &str) -> Checked<String> {
    let made = kmipkit(s, folder, command, |_| {});
    let found = track_named(s, name)?;
    made?;
    match found.as_slice() {
        [id] => Ok(id.to_string()),
        _ => Err(Fail::wrong(format!("Locate finds {} objects", found.len()))),
    }
}

/// What has this name is of this check, whatever happened to the program. What
/// the server gives and has not the name is not.
fn track_named(s: &mut Session, name: &str) -> Checked<Vec<Identifier>> {
    let found = s
        .go("Locate", |c| c.locate().name(name))?
        .unique_identifiers;
    Ok(kit::track_named(s, &found, name))
}

// --- The command line ------------------------------------------------------

fn command_line(s: &mut Session) {
    const AREA: Area = Area::ToolsCli;
    let needs = &["--cli"];
    // [tools-cli/info]
    // `kmipkit info` says who the server is, its versions and its operations.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "info",
        "the server and its operations",
        "kmipkit info",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let said = kmipkit(s, &folder, &["info"], |_| {})?;
            ensure(said.contains("KMIP versions"), || {
                format!("it does not say the versions: {said}")
            })
        },
    );
    // [tools-cli/key-create-list-revoke-and-destroy]
    // `kmipkit key` makes a key, lists it, revokes it and destroys it, and after each the server
    // says the State it has to have.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "key create, list, revoke and destroy",
        "an AES-256 key",
        "kmipkit key create, key list, key revoke, key destroy; Get Attributes (State) after each",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let name = s.name();
            let made = kmipkit(
                s,
                &folder,
                &["key", "create", "--name", &name, "--activate"],
                |_| {},
            );
            let found = track_named(s, &name)?;
            made?;
            let [id] = found.as_slice() else {
                return Err(Fail::wrong(format!("Locate finds {} keys", found.len())));
            };
            kit::expect_state(s, id, State::Active)?;
            let id_text = id.to_string();
            let listed = kmipkit(s, &folder, &["key", "list", "--name", &name], |_| {})?;
            ensure(listed.contains(&id_text), || {
                "key list does not have it".into()
            })?;
            let revoke = ["key", "revoke", &id_text, "--reason", "cessation", "--yes"];
            kmipkit(s, &folder, &revoke, |_| {})?;
            kit::expect_state(s, id, State::Deactivated)?;
            kmipkit(s, &folder, &["key", "destroy", &id_text, "--yes"], |_| {})?;
            is_gone(s, id)
        },
    );
    // [tools-cli/encrypt-and-decrypt]
    // `kmipkit encrypt` seals a file with a key of the server, and `kmipkit decrypt` gives it back.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "encrypt and decrypt",
        "a file, with envelope encryption",
        "Create, Activate; kmipkit encrypt, kmipkit decrypt",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let id = kit::active_aes(s, 256, kit::cipher_usage())?.to_string();
            let path = |name| folder.file(name).to_string_lossy().into_owned();
            let [clear, sealed, again] = ["clear", "sealed", "again"].map(path);
            local::io(fs::write(&clear, TEXT))?;
            let seal = [
                "encrypt",
                &clear,
                "--key-id",
                &id,
                "--out",
                &sealed,
                "--context",
                "a",
            ];
            kmipkit(s, &folder, &seal, |_| {})?;
            let read = local::io(fs::read(&sealed))?;
            ensure(!read.windows(TEXT.len()).any(|part| part == TEXT), || {
                "the sealed file has the text in clear".into()
            })?;
            let open = [
                "decrypt",
                &sealed,
                "--key-id",
                &id,
                "--out",
                &again,
                "--context",
                "a",
            ];
            kmipkit(s, &folder, &open, |_| {})?;
            ensure(local::io(fs::read(&again))? == TEXT, || {
                "the file opened is not that of before".into()
            })
        },
    );
    // [tools-cli/run-with-a-secret-of-the-server]
    // `kmipkit run` starts a program that has a secret of the server in a variable.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "run, with a secret of the server",
        "a Secret Data, in a variable of the program",
        "Register (Secret Data); kmipkit run",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let secret = String::from_utf8_lossy(TEXT).into_owned();
            let object = ManagedObject::SecretData(SecretData::new(
                SecretDataType::Password,
                (KeyBlock::raw(TEXT, CryptographicAlgorithm::Aes, 0)).with(|made| {
                    made.cryptographic_algorithm = None;
                    made.cryptographic_length = None;
                }),
            ));
            let usage = Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY);
            let name = s.name();
            let made = s.go("Register", |c| {
                c.register(object)
                    .with(|request| request.attributes = vec![usage])
                    .name(&name)
            })?;
            s.track(&made.unique_identifier);
            let show: &[&str] = if cfg!(windows) {
                &["run", "--", "cmd", "/C", "echo %KMIPKIT_SECRET%"]
            } else {
                &["run", "--", "printenv", "KMIPKIT_SECRET"]
            };
            let value = format!("kmip@{}", made.unique_identifier);
            let said = kmipkit(s, &folder, show, |command| {
                command.env("KMIPKIT_SECRET", &value);
            })?;
            ensure(said.trim_end() == secret, || {
                "the program does not get the secret that was registered".into()
            })
        },
    );
    // [tools-cli/send-an-operation-written-in-a-file]
    // `kmipkit send` asks for the attributes of a key with a request written by hand, in JSON and
    // in XML, and the answer names the key.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "send, an operation written in a file",
        "Get Attributes, in JSON and in XML",
        "Create, Activate; kmipkit send",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let id = kit::active_aes(s, 256, kit::cipher_usage())?;
            let asked = id
                .encode(Tag::UniqueIdentifier, s.version())
                .map_err(told)?;
            // As the answer writes it, whichever type the server gives it.
            let shown = describe(&asked);
            let shown = shown.split_once(": ").map_or("", |(_, id)| id.trim_end());
            let request = Ttlv::structure(Tag::RequestPayload, vec![asked]);
            let written = [
                ("request.json", json::encode(&request).map_err(told)?),
                ("request.xml", xml::encode(&request).map_err(told)?),
            ];
            for (name, text) in written {
                let file = folder.file(name);
                local::io(fs::write(&file, text))?;
                let file = file.to_string_lossy();
                let send = ["send", &file, "--operation", "Get Attributes"];
                let said = kmipkit(s, &folder, &send, |_| {})?;
                ensure(said.contains(shown), || {
                    format!("the answer does not name the key: {said}")
                })?;
            }
            Ok(())
        },
    );
    // [tools-cli/attribute-add-get-and-delete]
    // `kmipkit attribute` gives a key an attribute of a vendor, reads it and removes it.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "attribute add, get and delete",
        "an attribute of a vendor",
        "Create, Activate; kmipkit attribute add, attribute get, attribute delete",
        &["--cli", "Add Attribute", "Delete Attribute"],
        |s| {
            let folder = Folder::new(s)?;
            let id = kit::active_aes(s, 256, kit::cipher_usage())?.to_string();
            let name = "kmipkit:verification";
            let get = ["attribute", "get", &id, name];
            let given = format!("{name}=a value");
            kmipkit(s, &folder, &["attribute", "add", &id, &given], |_| {})?;
            let said = kmipkit(s, &folder, &get, |_| {})?;
            ensure(said.contains("a value"), || {
                format!("the attribute that was added is not there: {said}")
            })?;
            let delete = ["attribute", "delete", &id, name, "--yes"];
            kmipkit(s, &folder, &delete, |_| {})?;
            let said = kmipkit(s, &folder, &get, |_| {})?;
            ensure(!said.contains("a value"), || {
                format!("the attribute that was deleted is there: {said}")
            })
        },
    );
    // [tools-cli/key-list-of-identifiers-and-retire]
    // `kmipkit key list --ids` gives the identifier of an Active key and nothing else, and `kmipkit
    // key retire` revokes and destroys it.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "key list of identifiers, and retire",
        "an Active AES-256 key",
        "Create, Activate; kmipkit key list --ids, key retire; Get Attributes (State) after it",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let name = s.name();
            let make = ["key", "create", "--name", &name, "--activate"];
            let made = kmipkit(s, &folder, &make, |_| {});
            let found = track_named(s, &name)?;
            made?;
            let [id] = found.as_slice() else {
                return Err(Fail::wrong(format!("Locate finds {} keys", found.len())));
            };
            let list = ["key", "list", "--ids", "--name", &name];
            let listed = kmipkit(s, &folder, &list, |_| {})?;
            let id_text = id.to_string();
            ensure(listed.trim_end() == id_text, || {
                format!("key list --ids does not give only the key: {listed}")
            })?;
            let retire = ["key", "retire", &id_text, "--reason", "cessation", "--yes"];
            kmipkit(s, &folder, &retire, |_| {})?;
            is_gone(s, id)
        },
    );
    // [tools-cli/key-import-and-export-in-pem]
    // `kmipkit key import` registers the private key of a PEM file, and `kmipkit key export` gives
    // the same key in PEM.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "key import and export, in PEM",
        "an RSA private key",
        "kmipkit key import, key export; Locate between them",
        &["--cli", "Register", "Get"],
        |s| {
            let folder = Folder::new(s)?;
            let path = |name| folder.file(name).to_string_lossy().into_owned();
            let [file, again] = ["key.pem", "again.pem"].map(path);
            let pem = local::ok(local::rsa().private_key_to_pem_pkcs8())?;
            local::io(fs::write(&file, &pem))?;
            let name = s.name();
            let import = [
                "key",
                "import",
                &file,
                "--key-format",
                "pem",
                "--name",
                &name,
            ];
            let id = imported(s, &folder, &import, &name)?;
            let export = ["key", "export", &id, "--key-format", "pem", "--out", &again];
            kmipkit(s, &folder, &export, |_| {})?;
            let read = local::io(fs::read(&again))?;
            let key = PKey::private_key_from_pem(&read);
            ensure(key.is_ok_and(|key| key.public_eq(local::rsa())), || {
                "the key exported is not the one that was imported".into()
            })
        },
    );
    // [tools-cli/certificate-import-and-show]
    // `kmipkit certificate import` registers a certificate, and `kmipkit certificate show` says
    // whose it is.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "certificate import and show",
        "an X.509 certificate, in DER",
        "kmipkit certificate import, certificate show; Locate between them",
        &["--cli", "Register", "Get"],
        |s| {
            let folder = Folder::new(s)?;
            let file = folder.file("web.der");
            let subject = "kmipkit-verification.example.com";
            let der = local::ok(local::certificate(local::rsa(), subject))?;
            local::io(fs::write(&file, der))?;
            let file = file.to_string_lossy();
            let name = s.name();
            let import = ["certificate", "import", &file, "--name", &name];
            let id = imported(s, &folder, &import, &name)?;
            let said = kmipkit(s, &folder, &["certificate", "show", &id], |_| {})?;
            ensure(said.contains(&format!("CN={subject}")), || {
                format!("it does not say whose the certificate is: {said}")
            })
        },
    );
    // [tools-cli/object-backup-and-restore]
    // `kmipkit object backup` writes a key with its attributes to a file, and `kmipkit object
    // restore` puts it back in the place of itself: the server has the same key.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "object backup and restore",
        "an Active AES-256 key, in the place of itself",
        "Register, Activate; kmipkit object backup, object restore; Get before and after them",
        &["--cli", "Export", "Import"],
        |s| {
            let folder = Folder::new(s)?;
            let id = kit::register_symmetric(
                s,
                CryptographicAlgorithm::Aes,
                &kit::bytes(2, 32),
                kit::cipher_usage(),
            )?;
            let before = kit::get_bytes(s, &id)?;
            let file = folder.file("key.backup").to_string_lossy().into_owned();
            let id_text = id.to_string();
            let backup = ["object", "backup", &id_text, "--out", &file];
            kmipkit(s, &folder, &backup, |_| {})?;
            let restore = ["object", "restore", &file, "--replace", "--yes", "--json"];
            let said = kmipkit(s, &folder, &restore, |_| {})?;
            let said: serde_json::Value = serde_json::from_str(&said).map_err(told)?;
            let back = said["id"].as_str();
            let back = back.ok_or_else(|| Fail::wrong(format!("it says no identifier: {said}")))?;
            let back = Identifier::from(back);
            // A server may give it another one.
            s.track(&back);
            ensure(kit::get_bytes(s, &back)? == before, || {
                "the key restored is not the one of the backup".into()
            })
        },
    );
    // [tools-cli/crypto-encrypt-and-decrypt]
    // `kmipkit crypto encrypt` has the server encrypt a file, and `kmipkit crypto decrypt` gives it
    // back with the IV and the tag that the first said.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "crypto encrypt and decrypt",
        "a file, encrypted by the server with AES-GCM",
        "Create, Activate; kmipkit crypto encrypt, kmipkit crypto decrypt",
        &["--cli", "Encrypt", "Decrypt"],
        |s| {
            let folder = Folder::new(s)?;
            let id = kit::active_aes(s, 256, kit::cipher_usage())?.to_string();
            let path = |name| folder.file(name).to_string_lossy().into_owned();
            let [clear, sealed, again] = ["clear", "sealed", "again"].map(path);
            local::io(fs::write(&clear, TEXT))?;
            let encrypt = [
                "crypto", "encrypt", &id, &clear, "--mode", "gcm", "--out", &sealed,
            ];
            let said = kmipkit(s, &folder, &encrypt, |_| {})?;
            let line = |name: &str| {
                let value = said.lines().find_map(|line| line.strip_prefix(name));
                value.ok_or_else(|| Fail::wrong(format!("it does not say the {name} {said}")))
            };
            let (iv, tag) = (line("iv: ")?, line("tag: ")?);
            ensure(local::io(fs::read(&sealed))? != TEXT, || {
                "the file has the text in clear".into()
            })?;
            let decrypt = [
                "crypto", "decrypt", &id, &sealed, "--mode", "gcm", "--iv", iv, "--tag", tag,
                "--out", &again,
            ];
            kmipkit(s, &folder, &decrypt, |_| {})?;
            ensure(local::io(fs::read(&again))? == TEXT, || {
                "the file decrypted is not that of before".into()
            })
        },
    );
    // [tools-cli/crypto-sign-and-verify]
    // `kmipkit crypto sign` has the server sign a file; `kmipkit crypto verify` and OpenSSL say
    // that the signature is valid.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "crypto sign and verify",
        "a file, with RSA-2048, PKCS#1 v1.5 and SHA-256",
        "Register (RSA-2048 pair), Activate; kmipkit crypto sign, kmipkit crypto verify",
        &["--cli", "Register", "Sign", "Signature Verify"],
        |s| {
            let folder = Folder::new(s)?;
            // Its own key: how a server gives a public key is not of this check.
            let (private, public) = objects::register_rsa(s)?;
            let path = |name| folder.file(name).to_string_lossy().into_owned();
            let [data, signature] = ["data", "signature"].map(path);
            local::io(fs::write(&data, TEXT))?;
            let how = ["--padding", "pkcs1-v1.5", "--hash", "sha-256"];
            let (signer, verifier) = (private.to_string(), public.to_string());
            let sign = ["crypto", "sign", &signer, &data, "--out", &signature];
            kmipkit(s, &folder, &[&sign[..], &how].concat(), |_| {})?;
            let verify = [
                "crypto",
                "verify",
                &verifier,
                &data,
                "--signature",
                &signature,
            ];
            // It ends with another status if the server does not say that it is valid.
            kmipkit(s, &folder, &[&verify[..], &how].concat(), |_| {})?;
            // And OpenSSL says the same.
            let signed = local::io(fs::read(&signature))?;
            let sha256 = openssl::hash::MessageDigest::sha256();
            let mut verifier = local::ok(openssl::sign::Verifier::new(sha256, local::rsa()))?;
            let valid = local::ok(verifier.verify_oneshot(&signed, TEXT))?;
            ensure(valid, || {
                "OpenSSL does not verify the signature that was written".into()
            })
        },
    );
    // [tools-cli/info-of-all-that-query-says]
    // `kmipkit info --all` says the operations of the server, and all else that its Query says.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "info, of all that Query says",
        "each function in a request",
        "kmipkit info --all",
        &["--cli"],
        |s| {
            let folder = Folder::new(s)?;
            let said = kmipkit(s, &folder, &["info", "--all"], |_| {})?;
            let version = format!("(this connection: {})", s.version());
            ensure(said.contains(&version) && said.contains("Query"), || {
                format!("it does not say its version and its operations: {said}")
            })
        },
    );
    // [tools-cli/server-ping]
    // `kmipkit server ping` says that the server answers.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "server ping",
        "one request",
        "kmipkit server ping",
        &["--cli", "Ping"],
        |s| {
            let folder = Folder::new(s)?;
            let said = kmipkit(s, &folder, &["server", "ping"], |_| {})?;
            ensure(said.starts_with("it answers"), || {
                format!("it does not say that the server answers: {said}")
            })
        },
    );
    // [tools-cli/policy-fetch-of-a-policy-that-the-server-keeps]
    // `kmipkit policy fetch` reads a policy that the server keeps, by its name, and writes the same
    // text.
    // No message here: the messages are those of the program.
    s.check_if(
        AREA,
        "policy fetch, of a policy that the server keeps",
        "a policy, in an Opaque Object",
        "Register (Opaque Object); kmipkit policy fetch",
        needs,
        |s| {
            let folder = Folder::new(s)?;
            let name = s.name();
            let text = policy_places::version(&name, 1, 256);
            policy_places::publish(s, &name, &text)?;
            let out = folder.file("policies");
            let to = out.to_string_lossy();
            let fetch = ["policy", "fetch", &name, "--out", &to];
            kmipkit(s, &folder, &fetch, |_| {})?;
            let written = local::io(fs::read_dir(&out))?.filter_map(Result::ok);
            let written: Vec<_> = written.map(|file| fs::read(file.path())).collect();
            ensure(
                matches!(&written[..], [Ok(read)] if read == text.as_bytes()),
                || "the file written is not the policy that was kept".into(),
            )
        },
    );
}

fn kmipkit(
    s: &Session,
    folder: &Folder,
    arguments: &[&str],
    more: impl Fn(&mut Command),
) -> Checked<String> {
    let mut command = connected(s, option("cli").expect("a check needs it"), folder)?;
    // After the command, and before what is of the program it runs.
    let own = arguments.iter().position(|word| *word == "--");
    let (own, others) = arguments.split_at(own.unwrap_or(arguments.len()));
    command.args(own);
    if option("insecure").is_some() {
        command.arg("--insecure");
    }
    command.args(others);
    more(&mut command);
    let what = format!("kmipkit {}", own[..own.len().min(2)].join(" "));
    let output = finish(&mut command, &what, &[0])?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// --- The probe -------------------------------------------------------------

fn probe(s: &mut Session) {
    for (row, only) in [("Read only", true), ("A whole run", false)] {
        // [tools-probe/run]
        // `kmipkit-probe` measures the server and writes its profile, with which a key is made and
        // destroyed.
        // It makes 2 checks: Read only | A whole run.
        // No message here: the messages are those of the program.
        s.check_once(
            Area::ToolsProbe,
            row,
            "one version and one transport, and then a key with the profile it wrote",
            if only {
                "kmipkit-probe --read-only; Create and Destroy, with the profile"
            } else {
                "kmipkit-probe; Create, Get Attributes and Destroy, with the profile"
            },
            &["--probe"],
            |s| {
                let folder = Folder::new(s)?;
                let file = probed(s, &folder, only)?;
                let profile = Profile::from_file(&file, "1.0.0");
                let profile = profile
                    .map_err(|error| Fail::wrong(format!("its profile cannot be read: {error}")))?;
                let name = s.name();
                let mut client = s
                    .builder()
                    .profile(profile)
                    .connect()
                    .map_err(|error| Session::fail("connect with the profile", error))?;
                let made = client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .name(&name)
                    .send();
                let id = made
                    .map_err(|error| Session::fail("Create, with the profile", error))?
                    .unique_identifier;
                s.track(&id);
                if only {
                    // What needs an object of the probe is not in this profile, and
                    // how the server writes the attributes of one is of that.
                    return Ok(());
                }
                let read = client.get_attributes(&id).send();
                read.map(|_| ())
                    .map_err(|error| Session::fail("Get Attributes, with the profile", error))
            },
        );
    }
}

/// Runs the probe, and gives the profile it wrote.
fn probed(s: &mut Session, folder: &Folder, only_read: bool) -> Checked<std::path::PathBuf> {
    let mut command = Command::new(option("probe").expect("a check needs it"));
    let transport = s.config.transport;
    command
        .args(["--transports", transport.key(), "--versions"])
        .arg(s.version().to_string())
        // A name of its own: the library takes each product and version once.
        .args([
            "--product",
            &folder.name(),
            "--product-vendor",
            "verified",
            "--product-version",
            "1.0.0",
            "--out",
        ])
        .arg(folder.file(""));
    for name in [
        "host",
        "tls-port",
        "https-port",
        "https-path",
        "ca",
        "cert",
        "key",
        "pkcs12",
        "server-name",
        "cipher-list",
        "timeout",
        "username",
        "vendor",
    ] {
        if let Some(value) = option(name) {
            command.arg(format!("--{name}")).arg(value);
        }
    }
    // What nobody else has to see is not in the command line.
    for (name, variable) in [
        ("password", "KMIPKIT_PROBE_PASSWORD"),
        ("pkcs12-password", "KMIPKIT_PROBE_PKCS12_PASSWORD"),
    ] {
        if let Some(value) = option(name) {
            command.env(variable, value);
        }
    }
    if option("insecure").is_some() {
        command.arg("--insecure");
    }
    if only_read {
        command.arg("--read-only");
    }
    let output = finish(&mut command, "kmipkit-probe", &[0, 2])?;
    if output.status.code() == Some(2) {
        s.note("the probe says that something needs a person (status 2)");
    }
    let mut files = local::io(fs::read_dir(folder.file("")))?.flatten();
    let profile = files.find(|file| {
        file.file_name()
            .to_string_lossy()
            .ends_with("-profile.yaml")
    });
    let profile = profile.map(|file| file.path());
    profile.ok_or_else(|| Fail::wrong("kmipkit-probe wrote no profile"))
}

// --- The PKCS#11 module ----------------------------------------------------

fn module(s: &mut Session) {
    const AREA: Area = Area::ToolsPkcs11;
    let needs = &["--pkcs11-module"];
    // [tools-pkcs11/signing]
    // A program signs through the PKCS#11 module with a key of the server, and the signature is
    // verified here.
    // No message here: the messages are those of the module.
    s.check_if(
        AREA,
        "Signing",
        "ECDSA with P-256 and SHA-256",
        "Create Key Pair, Activate; C_Sign (CKM_ECDSA_SHA256); the signature is verified here",
        needs,
        |s| {
            let curve = Some(RecommendedCurve::P256.into());
            let (private, public) = kit::key_pair(
                s,
                CryptographicAlgorithm::Ec,
                Some(256),
                curve,
                CryptographicUsageMask::SIGN,
                CryptographicUsageMask::VERIFY,
            )?;
            let signature = with_module(s, "sign", &private)?;
            ensure(signature.len() == 64, || {
                format!("a signature of {} bytes", signature.len())
            })?;
            let (r, v) = signature.split_at(32);
            let signature = local::ok(EcdsaSig::from_private_components(
                local::ok(BigNum::from_slice(r))?,
                local::ok(BigNum::from_slice(v))?,
            ))?;
            let key = kit::public_key_info(s, &public)?;
            let key = local::ok(PKey::public_key_from_der(&key))?;
            let signature = local::ok(signature.to_der())?;
            let hash = Some(HashingAlgorithm::Sha256);
            let verified = local::verify(&key, hash, None, TEXT, &signature);
            ensure(local::ok(verified)?, || {
                "the signature is not of that key".into()
            })
        },
    );
    // [tools-pkcs11/encrypting]
    // A program encrypts through the PKCS#11 module with a key of the server, and the data are
    // decrypted here.
    // No message here: the messages are those of the module.
    s.check_if(
        AREA,
        "Encrypting",
        "AES-256-GCM",
        "Create, Activate; C_Encrypt (CKM_AES_GCM); Get, and it is decrypted here",
        needs,
        |s| {
            let id = kit::active_aes(s, 256, kit::cipher_usage())?;
            let sealed = with_module(s, "encrypt", &id)?;
            ensure(sealed.len() == NONCE_BYTES + TEXT.len() + 16, || {
                format!("{} bytes for the nonce, ciphertext and tag", sealed.len())
            })?;
            let key = kit::bytes_of(s, &id, ObjectType::SymmetricKey)?;
            let (nonce, sealed) = sealed.split_at(NONCE_BYTES);
            let (text, tag) = sealed.split_at(TEXT.len());
            let clear = local::open(local::aes_gcm(&key), &key, nonce, b"", text, tag);
            ensure(clear.is_ok_and(|clear| clear == TEXT), || {
                "it does not open with the key".into()
            })
        },
    );
}

const NONCE_BYTES: usize = 12;

/// The first argument of this program when it is [`in_a_process`].
pub const IN_A_PROCESS: &str = "pkcs11-in-a-process";

/// Uses the module in another process: it reads its configuration from the
/// environment, which this one cannot change once it has threads.
fn with_module(s: &mut Session, what: &str, id: &Identifier) -> Checked<Vec<u8>> {
    let folder = Folder::new(s)?;
    let mut text = String::from("servers:\n  default:\n");
    for (name, value) in settings(s)? {
        let name = match name {
            "VERSION" => "kmip-version".into(),
            name => name.to_lowercase().replace('_', "-"),
        };
        text += &format!("    {name}: \"{value}\"\n");
    }
    if option("insecure").is_some() {
        text += "    insecure: true\n";
    }
    if let Some(password) = option("password") {
        let file = folder.file("password");
        private_file(&file, password.as_bytes())?;
        text += &format!("    password-file: \"{}\"\n", file.display());
    }
    let configuration = folder.file("config.yaml");
    private_file(&configuration, text.as_bytes())?;
    let mut command = Command::new(local::io(std::env::current_exe())?);
    command
        .args([
            IN_A_PROCESS,
            &option("pkcs11-module").expect("a check needs it"),
            what,
        ])
        .arg(id.to_string())
        .env("KMIP_CONFIG", configuration);
    let output = finish(&mut command, "the module", &[0])?;
    Ok(local::unhex(String::from_utf8_lossy(&output.stdout).trim()))
}

/// What [`with_module`] runs: `MODULE sign|encrypt ID`, and it prints the result
/// in hexadecimal, preceded by the nonce for encryption.
pub fn in_a_process(arguments: &[String]) -> Result<String, String> {
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::mechanism::{Mechanism, aead::GcmParams};
    use cryptoki::object::{Attribute, ObjectClass};

    let [module, what, id] = arguments else {
        return Err("MODULE sign|encrypt ID".into());
    };
    let text = |error: cryptoki::error::Error| error.to_string();
    let module = Pkcs11::new(module).map_err(text)?;
    let threads = CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK);
    module.initialize(threads).map_err(text)?;
    let slots = module.get_slots_with_token().map_err(text)?;
    let slot = slots.first().ok_or("the module has no token")?;
    let session = module.open_ro_session(*slot).map_err(text)?;
    let signs = what == "sign";
    let class = if signs {
        ObjectClass::PRIVATE_KEY
    } else {
        ObjectClass::SECRET_KEY
    };
    let wanted = [
        Attribute::Class(class),
        Attribute::Id(id.as_bytes().to_vec()),
    ];
    let found = session.find_objects(&wanted).map_err(text)?;
    let key = *found.first().ok_or("the module does not show the key")?;
    let bytes = if signs {
        session
            .sign(&Mechanism::EcdsaSha256, key, TEXT)
            .map_err(text)?
    } else {
        let mut nonce = [0; NONCE_BYTES];
        openssl::rand::rand_bytes(&mut nonce).map_err(|error| error.to_string())?;
        let gcm = GcmParams::new(&mut nonce, b"", 128.into()).map_err(text)?;
        let sealed = session
            .encrypt(&Mechanism::AesGcm(gcm), key, TEXT)
            .map_err(text)?;
        nonce.into_iter().chain(sealed).collect()
    };
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

// --- Terraform -------------------------------------------------------------

fn terraform(s: &mut Session) {
    // [tools-terraform/apply-plan-and-destroy]
    // Terraform makes a key, finds nothing more to do, and destroys it.
    // No message here: the messages are those of the provider.
    s.check_if(
        Area::ToolsTerraform,
        "apply, plan and destroy",
        "an AES-256 key",
        "terraform apply; Get Attributes (State); plan, with nothing to do; destroy",
        &["--terraform", "--terraform-provider"],
        |s| {
            let folder = Folder::new(s)?;
            let name = s.name();
            let done = applied(s, &folder, &name);
            // Whatever happened to it.
            let left = track_named(s, &name)?;
            done?;
            for id in &left {
                is_gone(s, id)?;
            }
            Ok(())
        },
    );
}

fn applied(s: &mut Session, folder: &Folder, name: &str) -> Checked {
    let provider = whole_path(&option("terraform-provider").expect("a check needs it"))?;
    let provider = provider.replace('\\', "/");
    let overrides = folder.file("terraform.rc");
    local::io(fs::write(
        &overrides,
        format!(
            "provider_installation {{\n  dev_overrides {{\n    \"kmipkit/kmip\" = \"{provider}\"\n  }}\n  \
             direct {{}}\n}}\n"
        ),
    ))?;
    let insecure = option("insecure").is_some();
    let named = option("allow-common-name").is_some();
    local::io(fs::write(
        folder.file("main.tf"),
        format!(
            "terraform {{\n  required_providers {{\n    kmip = {{ source = \"kmipkit/kmip\" }}\n  }}\n}}\n\
             provider \"kmip\" {{\n  insecure = {insecure}\n  allow_common_name = {named}\n}}\n\
             resource \"kmip_symmetric_key\" \"key\" {{\n  name = \"{name}\"\n  algorithm = \"AES\"\n  \
             length = 256\n  usage = [\"Encrypt\", \"Decrypt\"]\n}}\n"
        ),
    ))?;
    let terraform = |s: &Session, arguments: &[&str]| {
        let program = option("terraform").expect("a check needs it");
        let mut command = connected(s, program, folder)?;
        command
            .current_dir(folder.file(""))
            .env("TF_CLI_CONFIG_FILE", &overrides)
            // Asks nobody whether there is a newer version.
            .env("CHECKPOINT_DISABLE", "1")
            .args(arguments)
            .args(["-no-color", "-input=false"]);
        finish(&mut command, &format!("terraform {}", arguments[0]), &[0])
    };
    terraform(s, &["apply", "-auto-approve"])?;
    let made = track_named(s, name)?;
    ensure(made.len() == 1, || {
        format!(
            "after the apply the server has {} keys with the name",
            made.len()
        )
    })?;
    kit::expect_state(s, &made[0], State::Active)?;
    // Status 2 is that there is something to do.
    terraform(s, &["plan", "-detailed-exitcode"])?;
    terraform(s, &["destroy", "-auto-approve"])?;
    is_gone(s, &made[0])
}

// --- Kubernetes ------------------------------------------------------------

/// How long the operator has for each thing.
const OPERATOR_WAIT: Duration = Duration::from_secs(60);

fn kubernetes(s: &mut Session) {
    // [tools-kubernetes/a-kmipobject-made-and-destroyed]
    // The operator makes the key of a KmipObject, and destroys it when the KmipObject is deleted.
    // No message here: the messages are those of the operator.
    s.check_if(
        Area::ToolsKubernetes,
        "A KmipObject, made and destroyed",
        "an AES-256 key",
        "In a namespace of its own: a Secret, a KmipConnection and a KmipObject, with the operator \
         running here; Get Attributes (State); the KmipObject is deleted",
        &["--operator", "--kube-context"],
        |s| {
            let folder = Folder::new(s)?;
            let name = s.name().to_lowercase();
            let done = declared(s, &folder, &name);
            let left = track_named(s, &name)?;
            done?;
            for id in &left {
                is_gone(s, id)?;
            }
            Ok(())
        },
    );
}

/// `kubectl`, always with the context of `--kube-context`.
fn kubectl(arguments: &[&str], input: &str) -> Checked<String> {
    let said = |error: String| Fail::wrong(format!("kubectl {}: {error}", arguments[0]));
    let child = Command::new("kubectl")
        .arg("--context")
        .arg(option("kube-context").expect("a check needs it"))
        .arg("--request-timeout=30s")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = child.map_err(|_| not_run("needs the program kubectl"))?;
    let stdin = child.stdin.take().expect("piped");
    local::io({ stdin }.write_all(input.as_bytes()))?;
    let output = local::io(child.wait_with_output())?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(said(why.lines().last().unwrap_or_default().into()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The namespace of a check, which goes with all it has.
struct Namespace(String);

impl Drop for Namespace {
    fn drop(&mut self) {
        if kubectl(&["delete", "namespace", &self.0, "--wait=false"], "").is_err() {
            eprintln!("the namespace {} is left in the cluster", self.0);
        }
    }
}

fn declared(s: &mut Session, folder: &Folder, name: &str) -> Checked {
    if kubectl(&["get", "crd", "kmipobjects.kmipkit.github.io"], "").is_err() {
        let why = "the cluster of --kube-context cannot be reached, or has not the resources of \
                   KMIPKit (crates/kmipkit-kubernetes/manifests/crds.yaml)";
        return Err(not_run(why));
    }
    let running = [
        "get",
        "deployments",
        "-A",
        "-l",
        "app.kubernetes.io/name=kmipkit-operator",
    ];
    if !kubectl(&[&running[..], &["-o", "name"]].concat(), "")?
        .trim()
        .is_empty()
    {
        let why = "the cluster has an operator of KMIPKit, and two would do the same work";
        return Err(not_run(why));
    }
    if option("insecure").is_some() {
        return Err(not_run(
            "the operator always verifies the server: --ca, and no --insecure",
        ));
    }
    let settings = settings(s)?;
    let setting = |wanted: &str| {
        let mut all = settings.iter();
        all.find(|(name, _)| *name == wanted)
            .map(|(_, value)| value)
    };
    let (Some(ca), Some(cert), Some(key)) = (setting("CA"), setting("CERT"), setting("KEY")) else {
        return Err(not_run("needs --ca, --cert and --key"));
    };
    kubectl(&["create", "namespace", name], "")?;
    let namespace = Namespace(name.into());
    let mut secret = vec![
        "create".to_string(),
        "secret".into(),
        "generic".into(),
        "kms-client".into(),
        format!("--namespace={name}"),
        format!("--from-file=ca.crt={ca}"),
        format!("--from-file=tls.crt={cert}"),
        format!("--from-file=tls.key={key}"),
    ];
    if let Some(username) = option("username") {
        let password = folder.file("password");
        private_file(&password, option("password").unwrap_or_default().as_bytes())?;
        secret.push(format!("--from-literal=username={username}"));
        secret.push(format!("--from-file=password={}", password.display()));
    }
    let secret: Vec<&str> = secret.iter().map(String::as_str).collect();
    kubectl(&secret, "")?;
    // The operator takes the active context: here, the only one of its file.
    let view = ["config", "view", "--raw", "--minify", "--flatten"];
    let configuration = folder.file("kubeconfig");
    private_file(&configuration, kubectl(&view, "")?.as_bytes())?;
    let operator = Command::new(option("operator").expect("a check needs it"))
        .arg("operator")
        .env("KUBECONFIG", &configuration)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Killed);
    let _operator =
        operator.map_err(|error| Fail::wrong(format!("the operator does not start: {error}")))?;
    let server_name = setting("SERVER_NAME")
        .map(|name| format!("  serverName: \"{name}\"\n"))
        .unwrap_or_default();
    let named = setting("ALLOW_COMMON_NAME").map_or("", |_| "  allowCommonName: true\n");
    let version = "apiVersion: kmipkit.github.io/v1alpha1";
    let manifest = format!(
        "{version}\nkind: KmipConnection\nmetadata:\n  name: kms\n  namespace: {name}\nspec:\n  \
         host: \"{host}\"\n  port: {port}\n  transport: {transport}\n  kmipVersion: \"{kmip}\"\n  \
         secretName: kms-client\n{server_name}{named}---\n\
         {version}\nkind: KmipObject\nmetadata:\n  name: key\n  namespace: {name}\nspec:\n  \
         connection: kms\n  name: {name}\n  deletionPolicy: Destroy\n  symmetricKey:\n    \
         algorithm: AES\n    length: 256\n    usage: [Encrypt, Decrypt]\n",
        host = setting("HOST").expect("always there"),
        port = setting("PORT").expect("always there"),
        transport = setting("TRANSPORT").expect("always there"),
        kmip = setting("VERSION").expect("always there"),
    );
    kubectl(&["apply", "-f", "-"], &manifest)?;
    let condition = "jsonpath={.status.conditions[?(@.type=='Ready')].status}: \
                     {.status.conditions[?(@.type=='Ready')].message}";
    let of = format!("--namespace={name}");
    let begun = Instant::now();
    loop {
        let status = kubectl(&["get", "kmipobject", "key", &of, "-o", condition], "")?;
        if status.starts_with("True") {
            break;
        }
        ensure(begun.elapsed() < OPERATOR_WAIT, || {
            format!(
                "the KmipObject is not Ready in {} s: {status}",
                OPERATOR_WAIT.as_secs()
            )
        })?;
        std::thread::sleep(Duration::from_secs(1));
    }
    let made = track_named(s, name)?;
    ensure(made.len() == 1, || {
        format!("the server has {} keys with the name", made.len())
    })?;
    kit::expect_state(s, &made[0], State::Active)?;
    kubectl(&["delete", "kmipobject", "key", &of, "--timeout=60s"], "")?;
    drop(namespace);
    is_gone(s, &made[0])
}

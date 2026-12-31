//! `kmipkit listen`: the requests that a server sends.

use super::*;
use kmipkit::client::CallOptions;
use kmipkit::protocol::attributes::{Attribute, Name, VendorAttribute};
use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{AttributeReference, PutRequest};
use kmipkit::spec::{CryptographicAlgorithm, PutFunction};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Client, Error};
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdout};

/// The command, listening; it ends with this.
struct Listening {
    child: Child,
    lines: std::io::Lines<BufReader<ChildStdout>>,
    port: u16,
    first: String,
}

impl Drop for Listening {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Listening {
    /// With the certificate of the server of the lab, whose name is localhost.
    fn new(lab: &Lab, more: &[&str]) -> Listening {
        let certificate = lab.path("listener.pem");
        std::fs::write(&certificate, lab.certificates.server.certificate_pem()).unwrap();
        let key = String::from_utf8(lab.certificates.server.key_pem()).unwrap();
        let key = lab.secret("listener.key", &key);
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit"));
        command
            .args([
                "listen",
                "127.0.0.1:0",
                "--cert",
                &certificate,
                "--key",
                &key,
            ])
            .args(more)
            .env("HOME", &lab.dir)
            .env("APPDATA", &lab.dir)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("KMIP_CONFIG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let first = lines.next().unwrap().unwrap();
        let address = first.split("127.0.0.1:").nth(1).unwrap();
        let digits = address.chars().take_while(char::is_ascii_digit);
        let port = digits.collect::<String>().parse().unwrap();
        Listening {
            child,
            lines,
            port,
            first,
        }
    }

    fn line(&mut self) -> String {
        self.lines.next().unwrap().unwrap()
    }

    fn event(&mut self) -> Value {
        let line = self.line();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not JSON: {line}"))
    }
}

/// A server, that connects to it.
fn server(tls: TlsConfig, port: u16, version: Version) -> Client {
    // By its number: on Windows each try of a name costs seconds.
    let builder = Client::builder("127.0.0.1").port(port).version(version);
    builder.tls(tls.server_name("localhost")).connect().unwrap()
}

fn key() -> ManagedObject {
    ManagedObject::SymmetricKey(KeyBlock::raw(
        vec![0xab; 16],
        CryptographicAlgorithm::Aes,
        128,
    ))
}

#[test]
fn what_a_server_sends_is_said_and_kept() {
    let lab = Lab::new("listen");
    let folder = lab.path("received");
    std::fs::create_dir(&folder).unwrap();
    let ca = lab.path("ca.pem");
    let mut listening = Listening::new(&lab, &["--ca", &ca, "--out", &folder, "--json"]);
    let first: Value = serde_json::from_str(&listening.first).unwrap();
    let address = format!("127.0.0.1:{}", listening.port);
    let begun = json!({"event": "listening", "address": address, "asks_for_certificate": true});
    assert_eq!(first, begun);

    let mut client = server(lab.certificates.config(), listening.port, Version::V2_1);
    let connected = listening.event();
    let from = connected["from"].clone();
    let who = json!({"event": "connected", "from": from, "certificate": "CN=client"});
    assert_eq!(connected, who);

    // The same identifier twice, that tries to leave the folder.
    let id = "../a/1";
    client.put(id, key()).send().unwrap();
    let put = listening.event();
    let file = put["file"].as_str().unwrap().to_string();
    let shape = json!({"event": "put", "from": from, "id": id, "type": "Symmetric Key",
        "function": "New", "replaces": null, "file": file, "error": null});
    assert_eq!(put, shape);
    let inside = std::path::Path::new(&folder).join("_a_1.json");
    assert_eq!(std::path::Path::new(&file), inside);
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(kept.contains("RequestPayload") && kept.to_lowercase().contains(&"ab".repeat(16)));
    client
        .put(id, key())
        .with(|put: &mut PutRequest| {
            put.put_function = PutFunction::Replace.into();
            put.replaced_unique_identifier = Some("old".into());
        })
        .send()
        .unwrap();
    let again = listening.event();
    assert_eq!(
        (&again["function"], &again["replaces"]),
        (&json!("Replace"), &json!("old"))
    );
    assert!(
        again["file"].as_str().unwrap().ends_with("_a_1.2.json"),
        "{again}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), kept);

    let changed = [
        Attribute::Name(Name::new("two\nlines")),
        VendorAttribute::new(("example", "tier"), "gold").into(),
    ];
    client
        .notify("n-1", changed)
        .with(|notify| {
            notify.deleted_attributes = vec![
                AttributeReference::from(Tag::Comment),
                AttributeReference::from(("example", "old")),
            ];
        })
        .send()
        .unwrap();
    let shape = json!({"event": "notify", "from": from, "id": "n-1",
        "attributes": [{"name": "Name", "value": "two\nlines"},
            {"name": "example:tier", "value": "gold"}],
        "deleted": ["Comment", "example:old"]});
    assert_eq!(listening.event(), shape);
    client.query([]).send().unwrap();
    assert_eq!(listening.event(), json!({"event": "query", "from": from}));

    // An extension that is not understood: only a critical one is refused.
    for critical in [false, true] {
        let extension = MessageExtension {
            vendor_identification: "example".into(),
            criticality_indicator: critical,
            vendor_extension: Vec::new(),
        };
        let sent = client.query([]).message_extension(extension).send();
        assert_eq!(sent.is_err(), critical);
        let shape = json!({"event": "message_extension", "from": from, "operation": "Query",
            "vendor": "example", "critical": critical});
        assert_eq!(listening.event(), shape);
        if !critical {
            assert_eq!(listening.event()["event"], "query");
        }
    }
    // A message without a header is answered, and the connection goes on.
    let comment = Ttlv::new(Tag::Comment, ttlv::Value::TextString("a".into()));
    let bytes = ttlv::encode(&Ttlv::structure(Tag::RequestMessage, vec![comment])).unwrap();
    let answer = client
        .exchange_message(&bytes, &CallOptions::new())
        .unwrap();
    assert!(!answer.is_empty());
    let unreadable = listening.event();
    assert_eq!(unreadable["event"], "unreadable");
    assert_eq!(unreadable["encoding"], "ttlv");
    assert!(unreadable["error"].is_string() && unreadable.as_object().unwrap().len() == 4);
    client.query([]).send().unwrap();
    listening.event();
    drop(client);
    let closed = json!({"event": "closed", "from": from, "error": null});
    assert_eq!(listening.event(), closed);
}

#[test]
fn an_object_is_not_taken_if_there_is_nowhere_to_keep_it() {
    let lab = Lab::new("listen-text");
    let ca = lab.path("ca.pem");
    let mut listening = Listening::new(&lab, &["--ca", &ca, "--transport", "ttlv-https"]);
    assert!(
        listening
            .first
            .ends_with("only for a server with a certificate of --ca")
    );
    let tls = lab.certificates.config().server_name("localhost");
    let builder = Client::builder("127.0.0.1").port(listening.port);
    let mut client = builder.https().tls(tls).connect().unwrap();
    let connected = listening.line();
    let (from, who) = connected.split_once("  ").unwrap();
    assert_eq!(who, "connected: CN=client");
    let refused = client.put("a", key()).send().unwrap_err();
    assert!(
        matches!(&refused, Error::Server { message: Some(why), .. } if why.contains("--out")),
        "{refused}"
    );
    let line = listening.line();
    assert_eq!(
        line,
        format!(
            "{from}  Put a: Symmetric Key, New, refused: nothing is kept here: kmipkit listen has no --out"
        )
    );
    client
        .notify("b", [Attribute::Comment("one\ntwo".into())])
        .send()
        .unwrap();
    assert_eq!(
        listening.line(),
        format!("{from}  Notify b: Comment: one\\ntwo")
    );

    // Who has no certificate of the authority does not come in, and the others
    // go on.
    let stranger = certificates::Certificates::new();
    let tls = TlsConfig::new()
        .ca_pem(lab.certificates.authority.certificate_pem())
        .identity_pem(stranger.client_pem(), stranger.client.key_pem())
        .server_name("localhost");
    let builder = Client::builder("127.0.0.1").port(listening.port);
    assert!(builder.https().tls(tls).connect().is_err());
    let line = listening.line();
    assert!(
        !line.starts_with(from) && line.contains("  closed: "),
        "{line}"
    );
    client.query([]).send().unwrap();
    // It may have tried more than once.
    let mut next = (0..5).map(|_| listening.line());
    let next = next.find(|line| !line.contains("  closed: "));
    assert_eq!(next, Some(format!("{from}  Query")));
}

/// A certificate of the authority is not enough if a name or a list says so.
#[test]
fn a_server_comes_in_by_its_name_and_if_it_is_not_revoked() {
    let lab = Lab::new("listen-who");
    let ca = lab.path("ca.pem");
    let authority = &lab.certificates.authority;
    let (list, revoked) = (lab.path("ca.crl"), lab.path("revoked.crl"));
    std::fs::write(&list, authority.revocation_list(&[], 7)).unwrap();
    let client = &lab.certificates.client;
    std::fs::write(&revoked, authority.revocation_list(&[client], 7)).unwrap();
    for (more, comes_in) in [
        (
            &["--server-name", "client", "--allow-common-name"][..],
            true,
        ),
        (&["--server-name", "client"], false),
        (&["--server-name", "kms.example.com"], false),
        (&["--crl-file", &list], true),
        (&["--crl-file", &revoked], false),
    ] {
        let mut listening = Listening::new(&lab, &[&["--ca", &*ca][..], more].concat());
        let tls = lab.certificates.config().server_name("localhost");
        let builder = Client::builder("127.0.0.1").port(listening.port);
        let client = builder.version(Version::V2_1).tls(tls).connect();
        // With TLS 1.3 the client knows it at its first request.
        let asked = client.and_then(|mut client| client.query([]).send());
        assert_eq!(asked.is_ok(), comes_in, "{more:?}: {asked:?}");
        let line = listening.line();
        let said = if comes_in {
            "connected: CN=client"
        } else {
            "closed: "
        };
        assert!(line.contains(said), "{more:?}: {line}");
    }
}

#[test]
fn what_it_needs_is_said_before_it_listens() {
    let lab = Lab::new("listen-usage");
    let (cert, key, ca) = (
        lab.path("client.pem"),
        lab.path("client.key"),
        lab.path("ca.pem"),
    );
    let run = |more: &[&str]| {
        let mut all = vec!["listen", "127.0.0.1:0"];
        all.extend_from_slice(more);
        lab.bare(&all, &[])
    };
    let mine = ["--cert", &cert, "--key", &key];
    let with = |more: &[&str]| run(&[&mine[..], more].concat());
    for (ran, why) in [
        (run(&["--ca", &ca]), "--cert and --key"),
        (with(&[]), "listen needs --ca"),
        (
            with(&["--ca", &ca, "--groups", "X25519"]),
            "listen has no groups",
        ),
        (
            with(&["--ca", &ca, "--policy", "p.yaml"]),
            "listen has no --policy",
        ),
        (
            with(&["--ca", &ca, "--out", "/no/such/folder"]),
            "not a folder",
        ),
        (with(&["--ca", &ca, "--timeout", "0"]), "--timeout 0"),
    ] {
        assert_eq!(ran.code, 2, "{}", ran.err);
        assert!(ran.err.contains(why), "{why}: {}", ran.err);
    }
    // A file that is not there is said as it was written.
    let ran = with(&["--ca", "/no/such/file"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("--ca /no/such/file"), "{}", ran.err);
    // To let anybody in is said each time, not in a file.
    let config = format!(
        "servers:\n  a:\n    host: kms\n    cert: {cert}\n    key: {key}\n    insecure: true\n"
    );
    let file = lab.path("config.yaml");
    std::fs::write(&file, config).unwrap();
    let ran = run(&["--config", &file, "--server", "a"]);
    assert_eq!(ran.code, 2, "{}", ran.out);
    assert!(
        ran.err.contains("to let anyone send requests"),
        "{}",
        ran.err
    );
}

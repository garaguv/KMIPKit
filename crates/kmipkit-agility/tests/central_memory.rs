//! How much memory and how much of a log the program `kmipkit-agility-server`
//! takes for what a client sends it: only Linux says the most memory a process
//! has had.
#![cfg(target_os = "linux")]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
mod serving;

use std::io::BufRead as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use certificates::Certificates;
use common::{folder, policy, write};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{GetRequest, NotifyRequest, Payload, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::{Operation, ResultReason};
use kmipkit::transport::Transport;
use kmipkit::transport::tls::TlsTransport;
use kmipkit::{Client, Version, ttlv};
use serving::eventually;

/// The program, stopped when the test ends, however it does.
struct Running(Child, u16);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    /// A server of `folder` with a policy, on a port of its own. Its log goes to
    /// the file `log`.
    fn start(certificates: &Certificates, folder: &Path) -> Running {
        // Of some 100 KiB, for an answer to be much longer than its request.
        let text = policy("payments", "DES", "AES") + &"# a comment\n".repeat(8_500);
        write(folder, "payments", &text);
        let assignments = "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n";
        write(folder, "clients", assignments);
        let file = |name: &str, bytes: Vec<u8>| {
            std::fs::write(folder.join(name), bytes).unwrap();
            folder.join(name)
        };
        let mut program = Command::new(env!("CARGO_BIN_EXE_kmipkit-agility-server"))
            .arg("--folder")
            .arg(folder)
            .arg("--certificate")
            .arg(file("server.pem", certificates.server.certificate_pem()))
            .arg("--key")
            .arg(file("server.key", certificates.server.key_pem()))
            .arg("--ca")
            .arg(file("ca.pem", certificates.authority.certificate_pem()))
            .args(["--address", "127.0.0.1:0"])
            .env("KMIPKIT_LOG", "info")
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(folder.join("log")).unwrap())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(program.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port = line.trim().rsplit(':').next().unwrap().parse();
        Running(program, port.unwrap())
    }

    /// The most memory it has had, in KiB.
    fn most(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        let line = status.lines().find(|line| line.starts_with("VmHWM:"));
        let number = line.unwrap().split_whitespace().nth(1).unwrap();
        number.parse().unwrap()
    }
}

/// A batch of small requests has answers of many times its size: they are
/// counted as they are made, not once they are all there.
#[test]
fn the_answers_of_a_large_batch_are_not_all_made() {
    let certificates = Certificates::new();
    let program = Running::start(&certificates, &folder("batch"));
    let mut transport =
        TlsTransport::connect("localhost", program.1, &certificates.config()).unwrap();

    let version = Version::V3_0;
    let mut client = Client::builder("localhost")
        .port(program.1)
        .tls(certificates.config())
        .version(version)
        .connect()
        .unwrap();
    let located = client.locate().name("payments").send().unwrap();
    let get = |id: Identifier| {
        let get = GetRequest {
            unique_identifier: Some(id),
            ..Default::default()
        };
        RequestBatchItem::new(Operation::Get, get.encode(version).unwrap())
    };
    let policies = get(located.unique_identifiers[0].clone());
    // It fails, and the batch stops there: nothing else is answered.
    let missing = get("none".into());
    let mut ask = |first: &RequestBatchItem| {
        let mut items = vec![policies.clone(); 700];
        items[0] = first.clone();
        let request = RequestMessage::new(version, items).encode().unwrap();
        let request = ttlv::encode(&request).unwrap();
        // As long as a request may be, nearly: its answers have 70 MiB.
        assert!(
            (40_000..65_536).contains(&request.len()),
            "{}",
            request.len()
        );
        let answer = transport.exchange(&request).unwrap();
        let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        // Those that fit, and why it stops there.
        assert!(answer.batch_items.len() < 100);
        let last = answer.batch_items.last().unwrap();
        last.result_reason.unwrap().known().unwrap()
    };
    assert_eq!(ask(&missing), ResultReason::ItemNotFound);
    let read = program.most();
    assert_eq!(ask(&policies), ResultReason::ResponseTooLarge);
    let answered = program.most() - read;
    println!("{read} KiB to read the batch, {answered} KiB more to answer it");
    assert!(answered < 24 * 1024, "{answered} KiB more than to read it");
}

/// What a client says is in the log, on one line and not whole.
#[test]
fn a_line_of_the_log_has_a_length() {
    struct Refuses;
    impl Handler for Refuses {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            let why = "no\n".repeat(20_000);
            Err(Refusal::new(ResultReason::InvalidField, why))
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
    }
    let certificates = Certificates::new();
    let folder = folder("log");
    let program = Running::start(&certificates, &folder);
    let mut client = Client::builder("localhost")
        .port(program.1)
        .tls(certificates.config())
        .connect()
        .unwrap();
    std::thread::spawn(move || client.serve(&mut Refuses));
    let lines = eventually("its answer is in the log", || {
        let log = std::fs::read_to_string(folder.join("log")).unwrap();
        let lines: Vec<String> = log.lines().map(ToString::to_string).collect();
        let answered =
            |line: &String| line.contains("policy \"payments\"") && line.contains("no\\n");
        lines.iter().any(answered).then_some(lines)
    });
    for line in lines {
        assert!(line.chars().count() < 8300, "{} characters", line.len());
        assert!(line.starts_with(char::is_uppercase), "{line}");
    }
}

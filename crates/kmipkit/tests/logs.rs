//! The library's logs (`kmipkit::logging`): nothing reaches a logger while
//! they are off; on, every level says what it should, every line of a call
//! starts with its connection and call, and no line carries a secret.
//!
//! The logger of a process is set once, so this file is a process of its
//! own with one test, whose steps run one after another.

mod certificates;
mod fake;
mod servers;

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use certificates::Certificates;
use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::Envelope;
use kmipkit::logging::{self, LevelFilter};
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RevocationReasonCode};
use kmipkit::transport::{self, Transport, tls::TlsTransport};
use kmipkit::{Client, Origin, Version};
use log::{Level, Log, Metadata, Record};

/// Every line logged, and how many times the logger was asked anything.
struct Capture {
    lines: Mutex<Vec<(Level, String, String)>>,
    calls: AtomicUsize,
}

impl Log for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn log(&self, record: &Record<'_>) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.lines.lock().unwrap().push((
            record.level(),
            record.target().to_string(),
            record.args().to_string(),
        ));
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture {
    lines: Mutex::new(Vec::new()),
    calls: AtomicUsize::new(0),
};

/// What must never be in a log, whatever its level.
const KEY: &[u8; 32] = b"KEY-MATERIAL-THAT-MUST-NOT-LEAK!";
const PASSWORD: &str = "a-password-that-must-not-leak";
const PLAINTEXT: &[u8] = b"PLAINTEXT-THAT-MUST-NOT-LEAK";

/// A key's whole life on a server over TLS, with a password, and one call
/// the server refuses.
fn lifecycle(port: u16, certificates: &Certificates) {
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .credential(Credential::UsernameAndPassword {
            username: "logs".into(),
            password: Some(PASSWORD.to_string().into()),
        })
        .connect()
        .unwrap();
    let key = ManagedObject::SymmetricKey(KeyBlock::raw(
        KEY.to_vec(),
        CryptographicAlgorithm::Aes,
        256,
    ));
    let id = client
        .register(key)
        .name("logs-key")
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&id).send().unwrap();
    let encrypted = client.encrypt(&id, PLAINTEXT.to_vec()).send().unwrap();
    let decrypted = client
        .decrypt(&id, encrypted.data.unwrap().to_vec())
        .send()
        .unwrap();
    assert_eq!(decrypted.data.unwrap().as_slice(), PLAINTEXT);
    let got = client.get(&id).send().unwrap();
    assert_eq!(got.object.key_bytes(), Some(&KEY[..]));
    let refused = client.get("no-such-object").send().unwrap_err();
    assert_eq!(refused.origin(), Origin::Server);
    let reason = RevocationReason {
        code: RevocationReasonCode::CessationOfOperation.into(),
        message: None,
    };
    client.retire(&id, reason).send().unwrap();
}

/// The steps of a connection and of one call, from the asynchronous client:
/// the same lines, about the same connection and call, as the other's.
#[cfg(feature = "tokio")]
fn the_asynchronous_client_logs_the_same(port: u16, certificates: &Certificates) {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .version(kmipkit::Version::V2_1)
            .connect_async()
            .await
            .unwrap();
        client.get("no-such-object").send().await.unwrap_err();
    });
    let lines = CAPTURE.lines.lock().unwrap().clone();
    let of_the_transport: Vec<(&str, &str)> = lines
        .iter()
        .filter(|line| line.1 == logging::TRANSPORT)
        .map(|line| {
            let (ids, text) = line.2.split_at(line.2.find(" call=").unwrap());
            assert!(ids.starts_with("conn=") && ids != "conn=-", "{line:?}");
            text[" call=".len()..].split_once(' ').unwrap()
        })
        .collect();
    let expected = [
        ("-", "TCP connection to localhost:"),
        ("-", "TLS handshake with localhost:"),
        ("1", "wrote "),
        ("1", "read "),
    ];
    assert_eq!(of_the_transport.len(), expected.len(), "{lines:#?}");
    for ((call, text), (about, start)) in of_the_transport.iter().zip(expected) {
        assert!(*call == about && text.starts_with(start), "{call} {text}");
    }
}

/// The forms a secret could take in a line: as text, in hexadecimal and in
/// Base64.
fn forms(secret: &[u8]) -> Vec<String> {
    let hex = |upper: bool| {
        secret
            .iter()
            .map(|byte| {
                if upper {
                    format!("{byte:02X}")
                } else {
                    format!("{byte:02x}")
                }
            })
            .collect::<String>()
    };
    vec![
        String::from_utf8_lossy(secret).into_owned(),
        hex(true),
        hex(false),
        base64(secret),
    ]
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, byte)| n | u32::from(*byte) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// Answers as the first line of the common case `refusal_in_another_version`.
struct InAnotherVersion;

impl Transport for InAnotherVersion {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let cases = include_str!("../../../tests/common/cases.txt");
        let (_, rest) = cases.split_once("data refused 42007b").unwrap();
        let digits = format!("42007b{}", rest.lines().next().unwrap());
        let byte = |at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap();
        Ok((0..digits.len()).step_by(2).map(byte).collect())
    }
}

#[test]
fn logs_are_off_until_turned_on_and_never_carry_a_secret() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    log::set_logger(&CAPTURE).unwrap();

    // Off: the logger is never asked anything.
    log::set_max_level(LevelFilter::Off);
    lifecycle(server.port, &certificates);
    assert_eq!(CAPTURE.calls.load(Ordering::SeqCst), 0);

    // On, at the most detailed level.
    log::set_max_level(LevelFilter::Trace);
    lifecycle(server.port, &certificates);
    let lines = CAPTURE.lines.lock().unwrap().clone();
    let at = |level: Level| lines.iter().filter(move |line| line.0 == level);
    let has = |level: Level, text: &str| at(level).any(|line| line.2.contains(text));

    assert!(has(Level::Info, "connected to localhost:"), "{lines:#?}");
    assert!(has(Level::Info, "connection closed"), "{lines:#?}");
    assert!(has(Level::Debug, "request: Register in KMIP"), "{lines:#?}");
    assert!(has(Level::Debug, "response after"), "{lines:#?}");
    assert!(
        has(Level::Debug, "TLS handshake with localhost:"),
        "{lines:#?}"
    );
    assert!(has(Level::Trace, "request message:"), "{lines:#?}");
    assert!(
        has(
            Level::Error,
            "call failed (server error, SERVER): KMIP server: Get refused"
        ),
        "{lines:#?}"
    );
    // Every target is the library's, and every line says which
    // connection and call it is about.
    for (_, target, text) in &lines {
        assert!(logging::TARGETS.contains(&target.as_str()), "{target}");
        assert!(text.starts_with("conn="), "{text}");
        // The server's words are ASCII here, so anything else is ours.
        assert!(text.is_ascii(), "{text}");
    }
    let call = lines
        .iter()
        .find(|line| line.2.contains("request: Get in KMIP"))
        .map(|line| line.2.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .unwrap();
    assert!(
        call.starts_with("conn=") && call.contains(" call="),
        "{call}"
    );
    assert!(
        lines
            .iter()
            .filter(|line| line.2.starts_with(&format!("{call} ")))
            .count()
            >= 3,
        "the request, its response and its message share their ids: {call}"
    );

    // Never a secret, in any form.
    let secrets = [&KEY[..], PASSWORD.as_bytes(), PLAINTEXT];
    for (level, _, text) in &lines {
        for secret in secrets {
            for form in forms(secret) {
                assert!(!text.contains(&form), "{level}: {text}");
            }
        }
    }

    #[cfg(feature = "tokio")]
    {
        CAPTURE.lines.lock().unwrap().clear();
        the_asynchronous_client_logs_the_same(server.port, &certificates);
    }

    // The answer of a refusal in a version the library does not speak, KMIP 1.4.
    CAPTURE.lines.lock().unwrap().clear();
    let mut client = Client::over(InAnotherVersion, Version::V2_1);
    assert!(client.destroy("key").send().is_err());
    let lines = CAPTURE.lines.lock().unwrap().clone();
    let responses = lines
        .iter()
        .filter(|line| line.2.contains("response after"));
    assert_eq!(responses.count(), 1, "{lines:#?}");

    // A transport used on its own says why it was not opened.
    CAPTURE.lines.lock().unwrap().clear();
    let refused = TlsTransport::connect("127.0.0.1", 1, &certificates.config());
    assert!(refused.is_err());
    let lines = CAPTURE.lines.lock().unwrap().clone();
    assert!(
        lines.iter().any(|line| line
            .2
            .contains("no connection to 127.0.0.1:1: could not connect")),
        "{lines:#?}"
    );

    // Levels filter: at `info`, nothing more detailed.
    CAPTURE.lines.lock().unwrap().clear();
    log::set_max_level(LevelFilter::Info);
    lifecycle(server.port, &certificates);
    let lines = CAPTURE.lines.lock().unwrap().clone();
    assert!(!lines.is_empty());
    assert!(lines.iter().all(|line| line.0 <= Level::Info), "{lines:#?}");

    // The key of a blind index that is of no column is said once for each time
    // it is opened; one that is of its column is not.
    CAPTURE.lines.lock().unwrap().clear();
    server.state.lock().unwrap().authenticates = true;
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .connect()
        .unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.activate(&created.unique_identifier).send().unwrap();
    let envelope = Envelope::new(created.unique_identifier.to_string());
    let of_any = BlindIndex::new_key_for_any_column(&envelope, &mut client).unwrap();
    let of_one = BlindIndex::new_key(&envelope, &mut client, b"t.c").unwrap();
    BlindIndex::open(&envelope, &mut client, &of_one, b"t.c").unwrap();
    let said = || {
        let lines = CAPTURE.lines.lock().unwrap();
        lines
            .iter()
            .filter(|line| line.0 == Level::Info && line.2.starts_with("conn="))
            .filter(|line| {
                line.2
                    .contains("the sealed key of a blind index is of no column")
            })
            .count()
    };
    assert_eq!(said(), 0);
    BlindIndex::open(&envelope, &mut client, &of_any, b"t.c").unwrap();
    assert_eq!(said(), 1);
    log::set_max_level(LevelFilter::Off);
}

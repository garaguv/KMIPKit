//! Post-quantum keys end to end (docs/post-quantum.md): the example, run as a
//! reader runs it, against a server of KMIP 3.0 that does ML-DSA and ML-KEM
//! for real, and against one of KMIP 2.1.

mod certificates;
mod fake;
mod servers;

use std::io::Write;
use std::process::{Command, Output};

use certificates::Certificates;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::CreateKeyPairRequest;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, KemAlgorithm};
use kmipkit::{Client, Version};

/// Runs `examples/post_quantum.rs` against the server at `port`.
fn example(certificates: &Certificates, port: u16) -> Output {
    let name = format!("kmipkit-post-quantum-{}-{port}", std::process::id());
    let folder = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, contents: Vec<u8>| {
        let path = folder.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let output = Command::new(env!("CARGO"))
        .args(["run", "-q", "-p", "kmipkit", "--example", "post_quantum"])
        .env("KMIP_HOST", "localhost")
        .env("KMIP_PORT", port.to_string())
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
        .env_remove("KMIP_PROFILE")
        .env_remove("KMIP_CONNECTION")
        .output()
        .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    output
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

/// The block after `<!-- output: post_quantum -->` in the page.
fn shown() -> String {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/post-quantum.md");
    let page = text(&std::fs::read(page).unwrap());
    let (_, after) = page
        .split_once("<!-- output: post_quantum -->\n```text\n")
        .expect("the page shows what the example prints");
    after.split_once("```").unwrap().0.to_string()
}

/// Straight to the standard error: what a test prints with `eprintln!` is not
/// seen when it passes.
fn skipped() {
    let why = "SKIPPED: the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)\n";
    std::io::stderr().write_all(why.as_bytes()).unwrap();
}

#[test]
fn the_example_prints_what_the_page_shows_and_leaves_nothing() {
    let certificates = Certificates::new();
    let Some(server) = servers::serve_post_quantum(&certificates) else {
        return skipped();
    };
    let output = example(&certificates, server.port);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), shown());
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

#[test]
fn a_server_of_kmip_2_is_told_nothing() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let output = example(&certificates, server.port);
    assert!(!output.status.success());
    let error = text(&output.stderr);
    let why = "Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1";
    assert!(error.contains(why), "{error}");

    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .connect()
        .unwrap();
    let before = server.state.lock().unwrap().received.len();
    let error = client.encapsulate("a-key").send().unwrap_err().to_string();
    assert!(error.contains("KMIP 2.1"), "{error}");
    let error = client.decapsulate("a-key", vec![0]).send().unwrap_err();
    assert!(error.to_string().contains("KMIP 2.1"), "{error}");
    assert_eq!(server.state.lock().unwrap().received.len(), before);
}

/// ML-KEM gives no error for data that was changed, but another secret: what
/// the page says, and why the example checks the key it ends with.
#[test]
fn an_altered_encapsulation_gives_another_secret() {
    let certificates = Certificates::new();
    let Some(server) = servers::serve_post_quantum(&certificates) else {
        return skipped();
    };
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V3_0)
        .connect()
        .unwrap();
    let pair = client
        .send(&CreateKeyPairRequest {
            common_attributes: Some(vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::MlKem768.into()),
                Attribute::CryptographicUsageMask(CryptographicUsageMask::KEY_AGREEMENT),
            ]),
            ..CreateKeyPairRequest::default()
        })
        .unwrap();
    let (private, public) = (
        pair.private_key_unique_identifier,
        pair.public_key_unique_identifier,
    );
    client.activate(&private).send().unwrap();
    client.activate(&public).send().unwrap();
    let kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
    let sent = client.encapsulate(&public).parameters(kem).send().unwrap();
    let mut altered = sent.data.to_vec();
    altered[0] ^= 1;
    let same = client.decapsulate(&private, sent.data).send().unwrap();
    let other = client.decapsulate(&private, altered).send().unwrap();
    let mut secret = |id| {
        let object = client.get(id).send().unwrap().object;
        object.key_bytes().unwrap().to_vec()
    };
    let made = secret(&sent.unique_identifier);
    assert_eq!(made.len(), 32);
    assert_eq!(secret(&same.unique_identifier), made);
    assert_ne!(secret(&other.unique_identifier), made);
}

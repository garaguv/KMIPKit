//! The module, built as a program loads it, and a KMS for it: the fake server
//! of kmipkit's tests on the loopback interface, which signs and encrypts.
#![allow(dead_code, unreachable_pub)] // each test binary uses a different part
// The modules of kmipkit's tests expect to be at the root of the crate:
// a test says `use common::{certificates, fake};`.

#[path = "../../../kmipkit/tests/certificates/mod.rs"]
pub mod certificates;
#[path = "../../../kmipkit/tests/fake/mod.rs"]
pub mod fake;
#[path = "../../../kmipkit/tests/fips/mod.rs"]
pub mod fips;
#[path = "../../examples/register.rs"]
pub mod register;
#[path = "../../../kmipkit/tests/servers/mod.rs"]
pub mod servers;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use certificates::Certificates;
use kmipkit::Client;
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters, Name};
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve};
use servers::Server;

/// The module: the one `KMIPKIT_PKCS11_MODULE` names, that of a release say, or
/// the one of this source.
pub fn module() -> PathBuf {
    if let Some(given) = std::env::var_os("KMIPKIT_PKCS11_MODULE") {
        return given.into();
    }
    // Once for all the tests: another build puts the file in place again, and a
    // test that loads it at that moment does not find it.
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let built = Command::new(env!("CARGO"))
            .args(["build", "--package", "kmipkit-pkcs11", "--quiet"])
            .args(cfg!(feature = "vendored-openssl").then_some("--features=vendored-openssl"))
            .status()
            .expect("cargo runs");
        assert!(built.success(), "`cargo build -p kmipkit-pkcs11` failed");
    });
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory");
    target.join("debug").join(format!(
        "{}kmipkit_pkcs11{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ))
}

/// The file with the address of the key of that name, for the provider of
/// OpenSSL: the PEM of docs/pkcs11.md.
pub fn address_file(object: &str) -> String {
    let der = |tag: u8, held: &[u8]| [&[tag, held.len().try_into().unwrap()], held].concat();
    let uri = format!("pkcs11:token=default;object={object};type=private");
    let inside = [
        der(0x1a, b"PKCS#11 Provider URI v1.0"),
        der(0x0c, uri.as_bytes()),
    ];
    let label = "PKCS#11 PROVIDER URI";
    let body = openssl::base64::encode_block(&der(0x30, &inside.concat()));
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The configuration of OpenSSL that has the module as a provider of the keys with
/// these names, as docs/pkcs11.md says, in `provider.cnf`.
pub fn provider_config(kms: &Kms, names: &[&str]) -> PathBuf {
    let keys: Vec<String> = (names.iter())
        .map(|name| format!("pkcs11:token=default;object={name};type=private"))
        .collect();
    let file = kms.directory.join("provider.cnf");
    let text = format!(
        "openssl_conf = openssl_init
nodejs_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
kmipkit = kmipkit_sect

[default_sect]
activate = 1

[kmipkit_sect]
module = {}
activate = 1
keys = {}
",
        module().display().to_string().replace('\\', "/"),
        keys.join(", ")
    );
    fs::write(&file, text).unwrap();
    file
}

/// A KMS and the files a client of it needs.
pub struct Kms {
    pub server: Server,
    pub certificates: Certificates,
    /// Where the files are: `config.yaml` and those it names.
    pub directory: PathBuf,
    /// Whether [`Kms::pair`] and [`Kms::aes`] make their keys *Active*.
    pub activates: bool,
}

impl Kms {
    /// A KMS whose files are in a directory with this name.
    pub fn new(name: &str) -> Kms {
        let certificates = Certificates::new();
        let server = servers::serve(&certificates, 0);
        server.state.lock().unwrap().computes = true;
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        for (file, pem) in [
            ("ca.pem", certificates.authority.certificate_pem()),
            ("client.pem", certificates.client_pem()),
            ("client.key", certificates.client.key_pem()),
        ] {
            fs::write(directory.join(file), pem).unwrap();
        }
        let kms = Kms {
            server,
            certificates,
            directory,
            activates: true,
        };
        let settings = kms.settings(kms.server.port);
        kms.config(&format!("servers:\n  default:\n{settings}"));
        kms
    }

    /// The settings of a server on that port, as the configuration has them.
    pub fn settings(&self, port: u16) -> String {
        let file = |name: &str| self.directory.join(name).display().to_string();
        format!(
            "    host: localhost\n    port: {port}\n    ca: '{}'\n    cert: '{}'\n    key: '{}'\n",
            file("ca.pem"),
            file("client.pem"),
            file("client.key"),
        )
    }

    pub fn config(&self, text: &str) {
        fs::write(self.config_file(), text).unwrap();
    }

    pub fn config_file(&self) -> PathBuf {
        self.directory.join("config.yaml")
    }

    pub fn client(&self) -> Client {
        Client::builder("localhost")
            .port(self.server.port)
            .tls(self.certificates.config())
            .connect()
            .unwrap()
    }

    /// Registers a key, and perhaps its certificate, as the example does.
    pub fn register(&self, name: &str, key: &[u8], certificate: Option<&[u8]>) -> String {
        let id = register::register(&mut self.client(), name, key, certificate);
        id.unwrap().to_string()
    }

    /// Makes a pair of keys in the KMS, the public one named `NAME-public`; the
    /// identifier of the private one.
    pub fn pair(&self, name: &str, algorithm: CryptographicAlgorithm, bits: i32) -> String {
        let curve = match bits {
            256 => Some(RecommendedCurve::P256),
            384 => Some(RecommendedCurve::P384),
            521 => Some(RecommendedCurve::P521),
            _ => None,
        };
        let mut client = self.client();
        let mut call = client
            .create_key_pair(algorithm, bits)
            .private_key_attribute(Attribute::Name(Name::new(name)))
            .public_key_attribute(Attribute::Name(Name::new(format!("{name}-public"))))
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
        if self.activates {
            call = call.attribute(Attribute::ActivationDate(0));
        }
        if let Some(curve) = curve {
            call = call.attribute(Attribute::CryptographicDomainParameters(
                CryptographicDomainParameters {
                    recommended_curve: Some(curve.into()),
                    ..Default::default()
                },
            ));
        }
        call.send()
            .unwrap()
            .private_key_unique_identifier
            .to_string()
    }

    /// Makes an AES key; its identifier.
    pub fn aes(&self, name: &str, bits: i32) -> String {
        let mut client = self.client();
        let mut call = client
            .create_aes_key(bits)
            .name(name)
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT);
        if self.activates {
            call = call.attribute(Attribute::ActivationDate(0));
        }
        call.send().unwrap().unique_identifier.to_string()
    }
}

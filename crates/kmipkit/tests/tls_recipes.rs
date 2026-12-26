//! What `docs/tls-recipes.md` says: a connection with the settings of each
//! list of algorithms, and what TLS agreed on. The version, the suite and the
//! group are those the client says. The signature it does not say, nor does
//! the crate `openssl`: the server is told to take and to make one only, so a
//! connection means that both sides signed with it.

mod certificates;

use std::fs;
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use certificates::{Certificates, Identity, certified};
use kmipkit::transport::tls::{TlsConfig, TlsTransport, TlsVersion};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::SslVersion;
use openssl::x509::X509;

const AES_256: &str = "TLS_AES_256_GCM_SHA384";

/// The settings of a row of the page.
fn recipe(tls: TlsConfig, suites: &str, groups: &str) -> TlsConfig {
    tls.minimum_version(TlsVersion::Tls13)
        .cipher_suites(suites)
        .groups(groups)
}

/// Whether the OpenSSL of the tests has the ML-KEM groups.
fn has_ml_kem() -> bool {
    let has = openssl::version::number() >= 0x3050_0000;
    if !has {
        eprintln!("not tried: the ML-KEM groups need OpenSSL 3.5");
    }
    has
}

/// Certificates with keys on P-384, signed with SHA-384.
fn p384() -> Certificates {
    let key = || {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    };
    let authority = certified(key(), "Test CA", None, None, true);
    Certificates {
        server: certified(key(), "server", Some(&authority), Some("localhost"), false),
        client: certified(key(), "client", Some(&authority), None, false),
        authority,
        intermediate: None,
    }
}

/// Certificates with keys of ML-DSA-87, made by the program `openssl` (3.5 or
/// later: the crate has no safe call that signs one). `None` without it.
fn ml_dsa_87() -> Option<Certificates> {
    let folder = std::env::temp_dir().join(format!("kmipkit-tls-recipes-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("cnf"), "[req]\ndistinguished_name = dn\n[dn]\n").unwrap();
    let make = |name: &str, more: &str| {
        let line = format!(
            "req -x509 -config cnf -newkey ml-dsa-87 -nodes -days 1 -subj /CN={name} \
             -keyout {name}.key -out {name}.pem {more}"
        );
        let made = Command::new("openssl")
            .args(line.split_whitespace())
            .current_dir(&folder)
            .output();
        if !made.is_ok_and(|made| made.status.success()) {
            return None;
        }
        let read = |kind: &str| fs::read(folder.join(format!("{name}.{kind}"))).unwrap();
        Some(Identity {
            certificate: X509::from_pem(&read("pem")).unwrap(),
            key: PKey::private_key_from_pem(&read("key")).unwrap(),
        })
    };
    let signed = "-CA ca.pem -CAkey ca.key -addext";
    let made = (|| {
        Some(Certificates {
            authority: make("ca", "-addext basicConstraints=critical,CA:TRUE")?,
            server: make("server", &format!("{signed} subjectAltName=DNS:localhost"))?,
            client: make("client", &format!("{signed} basicConstraints=CA:FALSE"))?,
            intermediate: None,
        })
    })();
    fs::remove_dir_all(&folder).unwrap();
    if made.is_none() {
        eprintln!("not tried: the program openssl has no ML-DSA");
    }
    made
}

/// Connects with `tls` to a server that signs, and lets sign, with
/// `signature` only, and has `groups`. Gives the suite and the group.
fn agreed(
    certificates: &Certificates,
    signature: &str,
    groups: &str,
    tls: TlsConfig,
) -> Result<(String, String), String> {
    let mut acceptor = certificates.acceptor(SslVersion::TLS1_3);
    acceptor.set_sigalgs_list(signature).unwrap();
    acceptor.set_groups_list(groups).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        // It waits for the client's certificate and its signature.
        acceptor.accept(socket).is_ok()
    });
    let connected = TlsTransport::connect("localhost", port, &tls);
    let accepted = server.join().unwrap();
    let details = connected.map_err(|error| error.to_string())?.details();
    assert_eq!(details.version, "TLSv1.3");
    if !accepted {
        return Err("the server refused the client".to_string());
    }
    Ok((details.cipher_suite.unwrap(), details.group.unwrap()))
}

fn both(suite: &str, group: &str) -> Result<(String, String), String> {
    Ok((suite.to_string(), group.to_string()))
}

/// Groups that no recipe with ML-KEM has: a server with them alone is refused.
const CLASSICAL: &str = "P-256:P-384";

#[test]
fn the_european_lists() {
    let certificates = p384();
    let signature = "ecdsa_secp384r1_sha384";
    let connect = |suites: &str, groups: &str, server: &str| {
        let tls = recipe(certificates.config(), suites, groups);
        agreed(&certificates, signature, server, tls)
    };
    // Without OpenSSL 3.5, for the three.
    let classical = "secp384r1:secp521r1";
    assert_eq!(
        connect(AES_256, classical, CLASSICAL),
        both(AES_256, "secp384r1")
    );
    assert!(connect(AES_256, classical, "P-256").is_err());
    if !has_ml_kem() {
        return;
    }
    let hybrids = "SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768";
    // ACM 3.0, ANSSI, and BSI with what it means to recommend.
    for (suites, groups) in [
        (AES_256, hybrids),
        (
            "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
            "SecP384r1MLKEM1024:SecP256r1MLKEM768",
        ),
        (AES_256, "SecP384r1MLKEM1024"),
    ] {
        assert_eq!(
            connect(suites, groups, hybrids),
            both(AES_256, "SecP384r1MLKEM1024"),
            "{groups}"
        );
        assert!(connect(suites, groups, CLASSICAL).is_err(), "{groups}");
    }
    // BSI: the hybrid first, and a classical group for a server without it.
    let bsi = "SecP384r1MLKEM1024:secp384r1:secp521r1";
    let suites = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256";
    assert_eq!(
        connect(suites, bsi, hybrids),
        both(AES_256, "SecP384r1MLKEM1024")
    );
    assert_eq!(connect(suites, bsi, CLASSICAL), both(AES_256, "secp384r1"));
}

#[test]
fn cnsa_2_0() {
    if !has_ml_kem() {
        return;
    }
    let cnsa = |certificates: &Certificates| recipe(certificates.config(), AES_256, "MLKEM1024");
    let server = "MLKEM1024:SecP384r1MLKEM1024:P-384";
    let expected = both(AES_256, "MLKEM1024");

    // The signature is not a setting: with other certificates it is another.
    let classical = p384();
    let signature = "ecdsa_secp384r1_sha384";
    assert_eq!(
        agreed(&classical, signature, server, cnsa(&classical)),
        expected
    );
    let refused = agreed(&classical, signature, CLASSICAL, cnsa(&classical));
    assert!(refused.is_err());

    if let Some(certificates) = ml_dsa_87() {
        assert_eq!(
            agreed(&certificates, "mldsa87", server, cnsa(&certificates)),
            expected
        );
    }
}

/// `SignatureAlgorithms` of OpenSSL's own configuration, which the library has
/// no setting for. OpenSSL reads it once in a process, so each value is tried
/// in a process of its own: this same test, with `CHILD` set.
#[test]
fn the_signature_is_chosen_in_the_configuration_of_openssl() {
    const CHILD: &str = "KMIPKIT_TEST_SIGNATURE";
    const P384: &str = "ecdsa_secp384r1_sha384";
    if let Ok(signature) = std::env::var(CHILD) {
        let (listed, other, not_listed) = match signature.as_str() {
            P384 => (Some(p384()), Certificates::new(), "ecdsa_secp256r1_sha256"),
            _ => (ml_dsa_87(), p384(), P384),
        };
        let connect = |certificates: &Certificates, signature: &str| {
            let tls = recipe(certificates.config(), AES_256, "secp384r1");
            agreed(certificates, signature, "P-384", tls)
        };
        if let Some(listed) = listed {
            assert_eq!(connect(&listed, &signature), both(AES_256, "secp384r1"));
        }
        assert!(connect(&other, not_listed).is_err());
        return;
    }
    if std::env::var_os("OPENSSL_CONF").is_some() {
        eprintln!("not tried: OPENSSL_CONF is already set");
        return;
    }
    let file = std::env::temp_dir().join(format!("kmipkit-signature-{}.cnf", std::process::id()));
    let mut signatures = vec![P384];
    if has_ml_kem() {
        signatures.push("mldsa87");
    }
    for signature in signatures {
        // The file of the page.
        let configuration = format!(
            "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n\
             [ssl_sect]\nsystem_default = tls_sect\n\
             [tls_sect]\nSignatureAlgorithms = {signature}\n"
        );
        fs::write(&file, configuration).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "the_signature_is_chosen_in_the_configuration_of_openssl",
            ])
            .env(CHILD, signature)
            .env("OPENSSL_CONF", &file)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{signature}: {said}");
        assert!(said.contains("1 passed"), "{said}");
    }
    fs::remove_file(&file).unwrap();
}

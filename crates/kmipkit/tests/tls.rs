//! The client over real TLS: a listener on the loopback interface, with
//! certificates made for the test, in front of the fake server
//! (`fake/mod.rs`).
//!
//! Covers what `docs/decisions/0008-tls-with-openssl.md` asks to be tested:
//! verification of the server's certificate and name, client certificates,
//! the minimum protocol version and timeouts.

mod certificates;
mod fake;
mod fips;
mod servers;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use fake::FakeServer;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::listener::{Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsTransport, TlsVersion};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, Version, ttlv};
use openssl::asn1::{Asn1Object, Asn1OctetString};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{Asn1Flag, EcGroup, EcKey, EcKeyRef, EcPoint, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    SslAcceptor, SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::extension::{BasicConstraints, SubjectKeyIdentifier};
use openssl::x509::{X509, X509Extension};

/// Starts a KMIP server on a free loopback port and returns the port. It
/// requires a client certificate signed by the authority and serves
/// connections one after another until the test process ends.
fn serve(certificates: &Certificates, tls: SslVersion) -> u16 {
    let acceptor = certificates.acceptor(tls).build();

    let (port, connections) = servers::listen();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V3_0, Version::V2_1]);
        for connection in connections {
            if let Ok(mut stream) = acceptor.accept(connection) {
                while let Some(request) = read_message(&mut stream) {
                    stream.write_all(&server.handle(&request)).unwrap();
                }
            }
        }
    });
    port
}

fn read_message(stream: &mut SslStream<TcpStream>) -> Option<Vec<u8>> {
    let mut header = [0; ttlv::HEADER_LEN];
    stream.read_exact(&mut header).ok()?;
    let length = ttlv::message_length(&header, &ttlv::Limits::default()).ok()?;
    let mut message = vec![0; length];
    message[..ttlv::HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut message[ttlv::HEADER_LEN..]).ok()?;
    Some(message)
}

#[test]
fn create_get_destroy_over_tls() {
    let certificates = Certificates::new();
    for (tls, name) in [
        (SslVersion::TLS1_3, "TLSv1.3"),
        (SslVersion::TLS1_2, "TLSv1.2"),
    ] {
        let port = serve(&certificates, tls);
        let transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
        assert_eq!(transport.tls_version(), name);
        assert!(transport.cipher_suite().is_some());
        drop(transport);

        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V3_0);
        let created = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name("over tls")
            .send()
            .unwrap();
        let key = client.get(&created.unique_identifier).send().unwrap();
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
        client.destroy(&created.unique_identifier).send().unwrap();
        assert!(matches!(
            client.get(&created.unique_identifier).send(),
            Err(Error::Server { .. })
        ));
    }
}

/// The client offers the groups it is told, and says which one TLS agreed
/// on, by its IANA name. A hybrid post-quantum group needs OpenSSL 3.5.
#[test]
fn the_client_says_which_group_tls_agreed_on() {
    let certificates = Certificates::new();
    let mut cases = vec![
        (SslVersion::TLS1_3, "TLSv1.3", "secp384r1", "secp384r1"),
        (SslVersion::TLS1_2, "TLSv1.2", "P-256", "secp256r1"),
    ];
    if !fips::refuses("the group x25519") {
        cases.push((SslVersion::TLS1_3, "TLSv1.3", "x25519", "x25519"));
    }
    if openssl::version::number() >= 0x3050_0000 {
        cases.push((
            SslVersion::TLS1_3,
            "TLSv1.3",
            "X25519MLKEM768",
            "X25519MLKEM768",
        ));
    }
    for (tls, version, asked, named) in cases {
        let port = serve(&certificates, tls);
        let config = certificates.config().groups(asked);
        let transport = TlsTransport::connect("localhost", port, &config).unwrap();
        assert_eq!(transport.details().group.as_deref(), Some(named), "{asked}");
        drop(transport);
        let client = Client::builder("localhost")
            .port(port)
            .tls(config)
            .connect()
            .unwrap();
        let details = client.tls_details().unwrap();
        assert_eq!(details.version, version, "{asked}");
        assert!(details.cipher_suite.is_some(), "{asked}");
        assert_eq!(details.group.as_deref(), Some(named), "{asked}");
    }
}

#[test]
fn the_client_identity_can_be_a_pkcs12_archive_or_files() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let connect = |config: TlsConfig| {
        Client::builder("localhost")
            .port(port)
            .tls(config)
            .version(Version::V2_1)
            .connect()
            .and_then(|mut client| client.discover_versions().send())
    };

    if !fips::refuses("a PKCS#12 archive without PBMAC1") {
        let archive = Pkcs12::builder()
            .name("client")
            .pkey(&certificates.client.key)
            .cert(&certificates.client.certificate)
            .build2("password")
            .unwrap()
            .to_der()
            .unwrap();
        connect(trust().identity_pkcs12(archive.clone(), "password")).unwrap();
        let wrong = connect(trust().identity_pkcs12(archive, "wrong")).unwrap_err();
        assert!(
            matches!(&wrong, Error::Transport(transport::Error::Setting { reason, .. })
                if reason.contains("its password is not the right one")),
            "{wrong:?}"
        );
    }

    let directory = std::env::temp_dir().join(format!("kmipkit-tls-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let files = TlsConfig::new()
        .ca_file(file("ca.pem", certificates.authority.certificate_pem()))
        .identity_files(
            file("cert.pem", certificates.client.certificate_pem()),
            file("key.pem", certificates.client.key_pem()),
        );
    connect(files).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();

    let missing = trust().identity_files("/nonexistent/cert.pem", "/nonexistent/key.pem");
    let error = connect(missing).unwrap_err();
    assert!(
        error.to_string().contains("/nonexistent/cert.pem"),
        "{error}"
    );
    // A key that is not the certificate's.
    let mismatched = trust().identity_pem(
        certificates.client.certificate_pem(),
        certificates.server.key_pem(),
    );
    assert!(matches!(
        connect(mismatched),
        Err(Error::Transport(transport::Error::Setting {
            setting: "key_pem",
            ..
        }))
    ));
}

/// What a program written for 0.2.0 reads in [`transport::Error`]: a reason
/// of one line that says everything, OpenSSL's errors or the system's
/// included. The client's error has the detail apart.
#[test]
fn the_reason_of_a_transports_error_is_one_line_that_says_everything() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let reason = |config: &TlsConfig| {
        let error = TlsTransport::connect("localhost", port, config).unwrap_err();
        let (transport::Error::Setting { reason, .. } | transport::Error::Handshake(reason)) =
            &error
        else {
            panic!("{error:?}");
        };
        assert!(!reason.contains(['\n', '\r']), "{reason:?}");
        assert!(error.to_string().ends_with(reason.as_str()), "{error}");
        let reason = reason.clone();
        let error = Error::Transport(error);
        // Apart in the client's error, and nothing lost.
        let (message, detail) = (error.to_string(), error.detail());
        let detail = detail.unwrap_or_else(|| panic!("no detail: {error:?}"));
        assert!(!message.contains(&detail), "{message}");
        assert!(reason.ends_with(&detail), "{reason} has not {detail}");
        assert!(!detail.starts_with("error: "), "{detail}");
        (reason, message, detail)
    };

    let other = Certificates::new();
    let (untrusted, _, _) = reason(
        &TlsConfig::new()
            .ca_pem(other.authority.certificate_pem())
            .identity_pem(
                certificates.client.certificate_pem(),
                certificates.client.key_pem(),
            ),
    );
    assert!(untrusted.contains("error:0A000086:"), "{untrusted}");
    assert!(untrusted.contains(":certificate verify failed: "));

    let garbage = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let (garbage, _, _) = reason(&TlsConfig::new().ca_pem(garbage));
    assert!(garbage.contains(": error:"), "{garbage}");

    // A file whose name has what separates the detail, and a line break.
    for (name, shown) in [
        ("/nonexistent/ca.pem", "/nonexistent/ca.pem"),
        ("/nonexistent/a: error: b.pem", "b.pem"),
        (
            "/nonexistent/line\nbreak.pem",
            "/nonexistent/line\\nbreak.pem",
        ),
        ("/nonexistent/C:\\keys.pem", "/nonexistent/C:\\keys.pem"),
    ] {
        let (_, message, detail) = reason(&TlsConfig::new().ca_file(name));
        assert!(message.contains(shown), "{message}");
        // Windows takes the last three for names no file can have.
        if cfg!(not(windows)) {
            assert!(message.ends_with("(it does not exist)"), "{message}");
        }
        assert!(!detail.contains("nonexistent"), "{detail}");
    }
}

#[test]
fn the_server_certificate_must_be_trusted_and_match_the_name() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let connect = |host: &str, config: TlsConfig| TlsTransport::connect(host, port, &config);
    let handshake_failed =
        |result: Result<TlsTransport, _>| matches!(result, Err(transport::Error::Handshake(_)));
    // A sentence that says why the certificate was not accepted; then, as
    // the detail, OpenSSL's code and reason, not the file and line of
    // OpenSSL's source the error was raised at.
    let handshake_failed_with_reason = |result: &Result<TlsTransport, transport::Error>| {
        let Err(error @ transport::Error::Handshake(reason)) = result else {
            return false;
        };
        let lifted = Error::Transport(transport::Error::Handshake(reason.clone()));
        let (summary, message) = (reason, lifted.to_string());
        let detail = lifted.detail().unwrap_or_default();
        summary.starts_with("the certificate of the other end was not accepted (")
            && detail.starts_with("error:")
            && detail.contains(":certificate verify failed: ")
            && !detail.contains(".c:")
            && message.starts_with("KMIPKit: the TLS handshake failed: the certificate")
            && !message.contains("error:")
            && error.to_string().contains(":certificate verify failed: ")
    };

    // An authority that did not sign the server's certificate; then the
    // system's authorities, which did not either.
    let other = Certificates::new();
    let untrusting = certificates
        .config()
        .ca_pem(other.authority.certificate_pem());
    let only_other = TlsConfig::new()
        .ca_pem(other.authority.certificate_pem())
        .identity_pem(
            certificates.client.certificate_pem(),
            certificates.client.key_pem(),
        );
    let trusted = connect("localhost", untrusting);
    assert!(trusted.is_ok(), "any of the authorities given: {trusted:?}");
    // The server takes one connection at a time.
    drop(trusted);
    let refused = connect("localhost", only_other);
    assert!(handshake_failed_with_reason(&refused), "{refused:?}");
    let system = TlsConfig::new().identity_pem(
        certificates.client.certificate_pem(),
        certificates.client.key_pem(),
    );
    assert!(handshake_failed(connect("localhost", system.clone())));

    // The certificate is for "localhost", not for the address.
    assert!(handshake_failed(connect(
        "127.0.0.1",
        certificates.config()
    )));
    assert!(connect("127.0.0.1", certificates.config().server_name("localhost")).is_ok());

    // Verification can be turned off, explicitly.
    assert!(connect("127.0.0.1", system.insecure_skip_verification()).is_ok());
}

/// [`TlsConfig::check`] says which setting is wrong, by its name and with no
/// secret, and connecting fails with the same.
#[test]
fn common_tls_suite_that_openssl_does_not_have() {
    const GOOD: &str = "TLS_AES_256_GCM_SHA384";
    const WRONG: &str = "TLS_AES_256_GCM_SHA348";
    let refused = |suites: &str, named: &str| {
        let error = TlsConfig::new().cipher_suites(suites).check().unwrap_err();
        assert!(
            matches!(&error, transport::Error::Setting { setting: "cipher_suites", reason } if reason.contains(named)),
            "{error:?}"
        );
    };
    TlsConfig::new().cipher_suites(GOOD).check().unwrap();
    let certificates = Certificates::new();
    let server = &certificates.server;
    for list in [format!("{GOOD}:{WRONG}"), format!("{WRONG}:{GOOD}")] {
        refused(&list, WRONG);
        let listener = ListenerConfig::new()
            .insecure_accept_anyone()
            .identity_pem(server.certificate_pem(), server.key_pem())
            .cipher_suites(&list);
        let error = Listener::bind("127.0.0.1:0", &listener).unwrap_err();
        assert!(error.to_string().contains(WRONG), "{error}");
    }
    // One of an algorithm that the provider does not have is as unknown.
    let chacha = "TLS_CHACHA20_POLY1305_SHA256";
    let list = format!(" {GOOD} :{chacha}:");
    match fips::refuses("a suite of ChaCha20") {
        true => refused(&list, chacha),
        false => TlsConfig::new().cipher_suites(list).check().unwrap(),
    }
}

#[test]
fn common_tls_checked_without_connecting() {
    const SECRET: &str = "hunter2";
    let certificates = Certificates::new();
    let (certificate, key) = (
        certificates.client.certificate_pem(),
        certificates.client.key_pem(),
    );
    let encrypted = certificates.client.encrypted_key_pem();
    let identity = |key: &[u8]| TlsConfig::new().identity_pem(certificate.clone(), key);
    let new = TlsConfig::new;
    let mut wrong = vec![
        ("ca_file", new().ca_file("no-such-file.pem")),
        ("ca_file", new().ca_file(file!())),
        ("ca_pem", new().ca_pem("not a certificate")),
        (
            "certificate_file",
            new().identity_files("no-such-file.pem", file!()),
        ),
        ("certificate_pem", new().identity_pem("no", key.clone())),
        ("key_pem", identity(b"no")),
        ("key_pem", identity(&certificates.server.key_pem())),
        ("key_passphrase", identity(&encrypted)),
        (
            "key_passphrase",
            identity(&encrypted).key_passphrase(SECRET),
        ),
        (
            "key_passphrase",
            identity(&encrypted).key_passphrase(format!("{SECRET}\0")),
        ),
        ("pkcs12", new().identity_pkcs12(vec![1, 2, 3], SECRET)),
        ("server_name", new().server_name("")),
        ("server_name", new().server_name("kms\0.example.com")),
        ("cipher_list", new().cipher_list("NO-SUCH-CIPHER")),
        ("cipher_list", new().cipher_list("ALL\0")),
        ("cipher_suites", new().cipher_suites("NO-SUCH-SUITE")),
        // Of TLS 1.2, by its name of the standard, which OpenSSL knows too.
        (
            "cipher_suites",
            new().cipher_suites("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        ),
        ("cipher_suites", new().cipher_suites("\0")),
        ("groups", new().groups("P-256\0")),
        (
            "signature_algorithms",
            new().signature_algorithms("ed25519\0"),
        ),
        (
            "maximum_tls_version",
            new()
                .minimum_version(TlsVersion::Tls13)
                .maximum_version(TlsVersion::Tls12),
        ),
        ("crl_file", new().crl_file("no-such-file.crl")),
        ("crl_file", new().crl_file(file!())),
        ("crl_pem", new().crl_pem("")),
        ("timeout", new().timeout(Some(Duration::ZERO))),
        (
            "connect_timeout",
            new().connect_timeout(Some(Duration::ZERO)),
        ),
        (
            "exchange_timeout",
            new().exchange_timeout(Some(Duration::ZERO)),
        ),
    ];
    // Which of the names it is, first, last or alone.
    for names in [
        "NO-SUCH-NAME",
        "ecdsa_secp384r1_sha384:NO-SUCH-NAME",
        "NO-SUCH-NAME:ecdsa_secp384r1_sha384",
    ] {
        let config = new().signature_algorithms(names);
        let refused = config.check().unwrap_err().to_string();
        assert!(
            refused.contains("the signature algorithm \"NO-SUCH-NAME\" is not one"),
            "{refused}"
        );
        wrong.push(("signature_algorithms", config));
    }
    for names in [
        "NO-SUCH-GROUP",
        "P-384:NO-SUCH-GROUP",
        "NO-SUCH-GROUP:P-384",
    ] {
        let config = new().groups(names);
        let refused = config.check().unwrap_err().to_string();
        assert!(
            refused.contains("the key exchange group \"NO-SUCH-GROUP\" is not one"),
            "{refused}"
        );
        wrong.push(("groups", config));
    }
    if !fips::refuses("a PKCS#12 archive without PBMAC1") {
        let archive = Pkcs12::builder()
            .pkey(&certificates.client.key)
            .cert(&certificates.client.certificate)
            .build2("password")
            .unwrap()
            .to_der()
            .unwrap();
        wrong.push(("pkcs12_password", new().identity_pkcs12(archive, SECRET)));
    }
    let written = |error: transport::Error| {
        let transport::Error::Setting { setting, .. } = &error else {
            panic!("{error:?}");
        };
        let setting = *setting;
        let error = Error::Transport(error);
        assert_eq!(error.kind(), kmipkit::ErrorKind::Configuration);
        assert!(error.nothing_was_sent());
        let all = format!("{error:?} {error} {:?} {:?}", error.detail(), error.hint());
        assert!(!all.contains(SECRET), "{all}");
        (setting, error.to_string())
    };
    for (setting, config) in wrong {
        let checked = written(config.check().unwrap_err());
        assert_eq!(checked.0, setting, "{}", checked.1);
        // Port 9 would refuse the connection; the setting fails first.
        let refused = TlsTransport::connect("localhost", 9, &config).unwrap_err();
        assert_eq!(written(refused), checked);
    }

    // What is right passes: only the server could say more.
    new().check().unwrap();
    certificates
        .config()
        .server_name("kms.example.com")
        .crl_pem(certificates.authority.revocation_list(&[], 7))
        .check()
        .unwrap();
    identity(&encrypted)
        .key_passphrase(certificates::KEY_PASSPHRASE)
        .check()
        .unwrap();
}

/// Whether the OpenSSL is that of `openssl-src`, as in the packages: `openssl.yml`
/// says so. Another may have been built with what OpenSSL 4 leaves out if it is not
/// asked for (`enable-tls-deprecated-ec`, `enable-ec_explicit_curves`).
fn openssl_is_the_one_inside() -> bool {
    std::env::var_os("KMIPKIT_TESTS_OPENSSL_INSIDE").is_some()
}

/// The curves that RFC 8422 took out of TLS, which an OpenSSL 3 still has and
/// OpenSSL 4 does not: a program that names one is told which
/// (docs/upgrading-to-1.5.1.md).
#[test]
fn an_old_curve_that_openssl_4_took_out_is_refused_by_its_name() {
    for name in ["P-224", "secp192r1", "secp256k1", "sect283k1"] {
        let mut context = SslConnector::builder(SslMethod::tls_client()).unwrap();
        if context.set_groups_list(name).is_ok() {
            // The groups are of the provider, and the FIPS one of an OpenSSL 3 has some.
            assert!(
                !openssl_is_the_one_inside() || fips::refuses("that the old curves are gone"),
                "{name}"
            );
            eprintln!("not tried: this OpenSSL has {name}");
            continue;
        }
        for groups in [
            name.to_string(),
            format!("P-256:{name}"),
            format!("*{name}/P-384"),
        ] {
            let error = TlsConfig::new().groups(&groups).check().unwrap_err();
            let expected = format!("the key exchange group \"{name}\" is not one this OpenSSL has");
            assert!(error.to_string().contains(&expected), "{groups}: {error}");
        }
        // The way to say "if you have it", from OpenSSL 3.5 on.
        if openssl::version::number() >= 0x3050_0000 {
            let config = TlsConfig::new().groups(format!("?{name}:P-256"));
            config.check().unwrap();
        }
    }
}

/// OpenSSL sends the shares of four keys at most. A list with a fifth is refused,
/// and no group of it is called unknown.
#[test]
fn a_list_of_groups_that_is_wrong_as_a_whole_names_none() {
    let list = "*P-256:*P-384:*P-521:*ffdhe2048:*ffdhe3072";
    let error = TlsConfig::new().groups(list).check().unwrap_err();
    assert!(
        matches!(&error, transport::Error::Setting { setting, .. } if *setting == "groups"),
        "{error:?}"
    );
    let error = error.to_string();
    assert!(
        error.contains("OpenSSL does not take this list of key exchange groups"),
        "{error}"
    );
    assert!(!error.contains("is not one this OpenSSL has"), "{error}");
}

/// The value of `groups` that docs/upgrading-to-1.5.1.md gives is taken, also by a
/// provider that lacks one of them.
#[test]
fn the_groups_of_the_upgrade_page_are_taken() {
    if openssl::version::number() < 0x3050_0000 {
        eprintln!("not tried: its marks are of OpenSSL 3.5");
        return;
    }
    let page = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/upgrading-to-1.5.1.md"
    );
    let page = fs::read_to_string(page).unwrap();
    let mut lines = page.lines();
    let list = lines.find(|line| line.starts_with("?*X25519MLKEM768/"));
    let list = list.expect("the page gives the list");
    TlsConfig::new().groups(list).check().unwrap();
    let without = list.replace("x448", "NO-SUCH-GROUP");
    assert_ne!(without, list);
    TlsConfig::new().groups(without).check().unwrap();
}

/// A key that has the parameters of its curve written out, as some old programs
/// write it, and not the name of the curve: read if they are those of a known one.
/// OpenSSL 4 reads no other.
#[test]
fn a_client_key_can_have_the_parameters_of_a_known_curve() {
    if fips::refuses("a key with the parameters of its curve") {
        return;
    }
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_2);
    let identity = |key: &EcKeyRef<Private>| {
        TlsConfig::new()
            .ca_pem(certificates.authority.certificate_pem())
            .identity_pem(
                certificates.client.certificate_pem(),
                key.private_key_to_pem().unwrap(),
            )
    };

    let own = certificates.client.key.ec_key().unwrap();
    let mut group = EcGroup::from_curve_name(own.group().curve_name().unwrap()).unwrap();
    group.set_asn1_flag(Asn1Flag::EXPLICIT_CURVE);
    let known = EcKey::from_private_components(&group, own.private_key(), own.public_key());
    let known = known.unwrap();
    assert!(known.private_key_to_pem().unwrap().len() > own.private_key_to_pem().unwrap().len());
    TlsTransport::connect("localhost", port, &identity(&known)).unwrap();

    // The same curve from another point: nobody has a name for it.
    let mut context = BigNumContext::new().unwrap();
    let [mut p, mut a, mut b, mut order, mut cofactor] =
        std::array::from_fn(|_| BigNum::new().unwrap());
    group
        .components_gfp(&mut p, &mut a, &mut b, &mut context)
        .unwrap();
    group.order(&mut order, &mut context).unwrap();
    group.cofactor(&mut cofactor, &mut context).unwrap();
    let mut other = EcGroup::from_components(p, a, b, &mut context).unwrap();
    let bytes = own
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
        .unwrap();
    let point = EcPoint::from_bytes(&other, &bytes, &mut context).unwrap();
    other.set_generator(point, order, cofactor).unwrap();
    other.set_asn1_flag(Asn1Flag::EXPLICIT_CURVE);
    let unknown = EcKey::generate(&other).unwrap();
    let error = identity(&unknown).check().unwrap_err().to_string();
    if PKey::private_key_from_pem(&unknown.private_key_to_pem().unwrap()).is_ok() {
        assert!(!openssl_is_the_one_inside());
        eprintln!("not tried: this OpenSSL reads a curve that has no name");
    } else {
        assert!(
            error.contains("the private key cannot be read as PEM"),
            "{error}"
        );
    }
}

/// The name of the server is looked for in the same places whatever OpenSSL does
/// by itself: the version that is linked is another on each system.
#[test]
fn common_server_named_by_its_common_name() {
    const NAME: &str = "kms.example.com";
    let certificates = Certificates::new();
    let with = |common: &str, alternative: Option<&str>| {
        let server = certificates::identity(common, Some(&certificates.authority), alternative);
        let certificates = Certificates {
            server,
            ..certificates.clone()
        };
        serve(&certificates, SslVersion::TLS1_3)
    };
    let connect = |port, name: &str, allowed| {
        let config = certificates.config().server_name(name);
        let config = match allowed {
            true => config.allow_common_name(),
            false => config,
        };
        match TlsTransport::connect("127.0.0.1", port, &config) {
            Ok(_) => None,
            Err(transport::Error::Handshake(why)) => Some(why),
            Err(other) => panic!("{other}"),
        }
    };
    let says = |refused: Option<String>, why: &str| {
        let refused = refused.expect("it is not accepted");
        assert!(refused.contains(why), "{refused}");
    };
    const MISMATCH: &str = "hostname mismatch";
    const LACKS: &str = "no host name in its Subject Alternative Name";

    // The Common Name alone.
    let port = with(NAME, None);
    assert_eq!(connect(port, NAME, true), None);
    says(connect(port, "other.example.com", true), MISMATCH);
    says(connect(port, NAME, false), LACKS);
    // An address is not looked for there.
    says(connect(port, "127.0.0.1", true), "IP address mismatch");

    // The Subject Alternative Name alone.
    let port = with("a-server", Some(NAME));
    for allowed in [false, true] {
        assert_eq!(connect(port, NAME, allowed), None);
        says(connect(port, "a-server", allowed), MISMATCH);
    }

    // Both, and they are not the same: the Common Name does not count.
    let port = with("other.example.com", Some(NAME));
    for allowed in [false, true] {
        assert_eq!(connect(port, NAME, allowed), None);
        says(connect(port, "other.example.com", allowed), MISMATCH);
    }
}

/// A name that counts in the Common Name is held to what its authority may sign
/// for (RFC 5280, 4.2.1.10), as one of the Subject Alternative Name is.
#[test]
fn a_common_name_is_held_to_the_names_of_its_authority() {
    // NameConstraints { permittedSubtrees { dNSName "example.org" } }
    let permitted = b"\x30\x11\xa0\x0f\x30\x0d\x82\x0bexample.org";
    let made = Certificates::new().authority;
    let mut authority = X509::builder().unwrap();
    let name = made.certificate.subject_name();
    authority.set_version(2).unwrap();
    authority.set_subject_name(name).unwrap();
    authority.set_issuer_name(name).unwrap();
    authority.set_pubkey(&made.key).unwrap();
    authority
        .set_not_before(made.certificate.not_before())
        .unwrap();
    authority
        .set_not_after(made.certificate.not_after())
        .unwrap();
    let extensions = [
        BasicConstraints::new().critical().ca().build().unwrap(),
        SubjectKeyIdentifier::new()
            .build(&authority.x509v3_context(None, None))
            .unwrap(),
        X509Extension::new_from_der(
            &Asn1Object::from_str("2.5.29.30").unwrap(),
            true,
            &Asn1OctetString::new_from_bytes(permitted).unwrap(),
        )
        .unwrap(),
    ];
    for extension in extensions {
        authority.append_extension(extension).unwrap();
    }
    authority.sign(&made.key, MessageDigest::sha256()).unwrap();
    let authority = certificates::Identity {
        certificate: authority.build(),
        key: made.key,
    };
    let connect = |name: &str| {
        let certificates = Certificates {
            server: certificates::identity(name, Some(&authority), None),
            client: certificates::identity("client", Some(&authority), None),
            authority: authority.clone(),
            intermediate: None,
        };
        let port = serve(&certificates, SslVersion::TLS1_3);
        let config = certificates.config().server_name(name).allow_common_name();
        TlsTransport::connect("127.0.0.1", port, &config)
    };
    connect("kms.example.org").unwrap();
    let refused = connect("kms.example.com").unwrap_err().to_string();
    assert!(refused.contains("permitted subtree violation"), "{refused}");
}

/// The lists given as text are as those of a file, every one of them counts,
/// and what is not a list is refused, not passed over.
#[test]
fn common_revocation_lists_from_text() {
    let certificates = Certificates::rsa_chain();
    let (root, server) = (&certificates.authority, &certificates.server);
    let between = certificates.intermediate.as_ref().unwrap();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let connect = |config: TlsConfig| TlsTransport::connect("localhost", port, &config);
    let revoked = |connected: Result<TlsTransport, transport::Error>| {
        matches!(connected, Err(transport::Error::Handshake(why))
            if why.contains("certificate revoked"))
    };

    let of_root = root.revocation_list(&[], 7);
    let of_between = between.revocation_list(&[], 7);
    let with_server = between.revocation_list(&[server], 7);
    let with_between = root.revocation_list(&[between], 7);
    let config = || certificates.config();
    connect(config()).unwrap();
    connect(config().crl_pem([&of_root[..], &of_between].concat())).unwrap();
    // The last of the text, and the first.
    assert!(revoked(connect(
        config().crl_pem([&of_root[..], &with_server].concat())
    )));
    assert!(revoked(connect(
        config().crl_pem([&with_between[..], &of_between].concat())
    )));
    // One call for each, and what `openssl crl -text` writes before it.
    let commented = [b"Certificate Revocation List (CRL):\n", &of_between[..]].concat();
    connect(config().crl_pem(of_root.clone()).crl_pem(commented)).unwrap();
    // One of them is missing.
    let missing = connect(config().crl_pem(of_root.clone()));
    assert!(
        matches!(&missing, Err(transport::Error::Handshake(why))
            if why.contains("unable to get certificate CRL")),
        "{missing:?}"
    );
    // Beside a file.
    let file = std::env::temp_dir().join(format!("kmipkit-text-{}.crl", std::process::id()));
    fs::write(&file, &of_root).unwrap();
    connect(config().crl_file(&file).crl_pem(of_between.clone())).unwrap();
    assert!(revoked(connect(
        config().crl_file(&file).crl_pem(with_server.clone())
    )));
    // Two files.
    let second = file.with_extension("second.crl");
    fs::write(&second, &of_between).unwrap();
    connect(config().crl_file(&file).crl_file(&second)).unwrap();
    fs::write(&second, &with_server).unwrap();
    assert!(revoked(connect(config().crl_file(&file).crl_file(&second))));
    fs::remove_file(&second).unwrap();

    // The clients of a builder share it.
    let builder = Client::builder("localhost").port(port);
    let builder = builder.tls(config().crl_pem([&of_root[..], &with_server].concat()));
    for _ in 0..2 {
        let refused = builder.clone().connect().unwrap_err().to_string();
        assert!(refused.contains("certificate revoked"), "{refused}");
    }

    // Not a list, or not whole: in a text and in a file.
    let cut = String::from_utf8(of_between.clone()).unwrap();
    for (wrong, why) in [
        (vec![], "there is no list in PEM"),
        (b"0\x82\x01".to_vec(), "there is no list in PEM"),
        (
            [&of_root[..], &server.certificate_pem()].concat(),
            "is not a revocation list",
        ),
        (
            [&of_root[..], &cut.as_bytes()[..cut.len() / 2]].concat(),
            "no beginning or no end",
        ),
        (
            [&of_root[..], &cut.as_bytes()[1..]].concat(),
            "no beginning or no end",
        ),
        (
            [&of_root[..], cut.replace("\nMII", "\nMIA").as_bytes()].concat(),
            "is not a revocation list",
        ),
    ] {
        fs::write(&file, &wrong).unwrap();
        for (setting, config) in [
            ("crl_pem", config().crl_pem(wrong)),
            ("crl_file", config().crl_file(&file)),
        ] {
            let refused = config.check().unwrap_err();
            assert!(
                matches!(&refused, transport::Error::Setting { setting: name, reason }
                    if *name == setting && reason.contains(why)),
                "{why}: {refused:?}"
            );
        }
    }
    fs::remove_file(&file).unwrap();
}

/// Each list of the file is used, and one that is missing, old or of somebody
/// else is a refusal, never a certificate taken for good.
#[test]
fn a_revoked_certificate_is_refused() {
    let certificates = Certificates::rsa_chain();
    let (root, server) = (&certificates.authority, &certificates.server);
    let between = certificates.intermediate.as_ref().unwrap();
    let other = Certificates::rsa_chain();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let file = std::env::temp_dir().join(format!("kmipkit-revoked-{}.crl", std::process::id()));
    let write = |lists: &[Vec<u8>]| fs::write(&file, lists.concat()).unwrap();
    let config = || certificates.config().crl_file(&file);

    let of_root = root.revocation_list(&[], 7);
    let of_between = between.revocation_list(&[], 7);
    for (lists, reason) in [
        (vec![of_root.clone(), of_between.clone()], None),
        // The server's certificate, and that of the authority that signed it.
        (
            vec![of_root.clone(), between.revocation_list(&[server], 7)],
            Some("certificate revoked"),
        ),
        (
            vec![root.revocation_list(&[between], 7), of_between.clone()],
            Some("certificate revoked"),
        ),
        // One of the two is missing.
        (
            vec![of_between.clone()],
            Some("unable to get certificate CRL"),
        ),
        (vec![of_root.clone()], Some("unable to get certificate CRL")),
        // Out of date.
        (
            vec![of_root.clone(), between.revocation_list(&[], -1)],
            Some("CRL has expired"),
        ),
        // Of an authority with the same name and another key.
        (
            vec![
                of_root.clone(),
                other.intermediate.as_ref().unwrap().revocation_list(&[], 7),
            ],
            Some("CRL"),
        ),
    ] {
        write(&lists);
        let connected = TlsTransport::connect("localhost", port, &config());
        match reason {
            None => assert!(connected.is_ok(), "{connected:?}"),
            Some(reason) => assert!(
                matches!(&connected, Err(transport::Error::Handshake(why)) if why.contains(reason)),
                "{reason}: {connected:?}"
            ),
        }
    }

    // A new list is used from the next connection on, also by what shares its
    // settings: the clients of a pool do.
    let builder = Client::builder("localhost").port(port).tls(config());
    write(&[of_root.clone(), of_between]);
    assert!(builder.clone().connect().is_ok());
    write(&[of_root, between.revocation_list(&[server], 7)]);
    let refused = builder.clone().connect().unwrap_err();
    assert!(
        refused.to_string().contains("certificate revoked"),
        "{refused}"
    );
    // Verifying nothing is verifying no list.
    let insecure = config().insecure_skip_verification();
    assert!(TlsTransport::connect("localhost", port, &insecure).is_ok());
    fs::remove_file(&file).unwrap();
}

#[test]
fn the_server_can_require_a_client_certificate() {
    let certificates = Certificates::new();
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let other = Certificates::new();
    let stranger = trust().identity_pem(other.client.certificate_pem(), other.client.key_pem());
    for tls in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        let port = serve(&certificates, tls);
        // In TLS 1.3 the server's refusal arrives after the client's
        // handshake is over, so it may surface in the first exchange.
        for config in [trust(), stranger.clone()] {
            let result = Client::builder("localhost")
                .port(port)
                .tls(config)
                .connect();
            assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
            // However the refusal arrives (an alert, the end of the
            // connection), the hint names the client certificate.
            let error = result.unwrap_err();
            let hint = error.hint().unwrap_or_default();
            assert!(hint.contains("identity_files"), "{tls:?}: {error:?} {hint}");
        }
    }
}

/// What protects these two is in no provider that is on: neither in the FIPS
/// one nor in the default one, which leaves RC2 and DES to the legacy one.
#[test]
fn an_algorithm_that_openssl_does_not_have_is_said() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    // `openssl pkcs12 -export -legacy`, with the password `password`.
    let archive = include_bytes!("data/old-rc2.p12").to_vec();
    let key = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
               DEK-Info: DES-CBC,134416DFB43250A7\n\nAAECAwQFBgcICQoLDA0ODw==\n\
               -----END EC PRIVATE KEY-----\n";
    let certificate = certificates.client.certificate_pem();
    let key = trust()
        .identity_pem(certificate, key)
        .key_passphrase("password");
    for (config, what) in [
        (
            trust().identity_pkcs12(archive, "password"),
            "the PKCS#12 archive",
        ),
        (key, "the encrypted private key"),
    ] {
        let error = Error::from(TlsTransport::connect("localhost", port, &config).unwrap_err());
        let expected =
            format!("{what} is protected with an algorithm that the OpenSSL in use does not have");
        assert!(error.to_string().contains(&expected), "{error}");
        // Which one, in OpenSSL's words.
        assert!(error.detail().unwrap().contains("Algorithm ("), "{error:?}");
        let hint = error.hint().unwrap();
        assert!(
            hint.contains("PBMAC1") && hint.contains("docs/fips.md"),
            "{hint}"
        );
    }
}

#[test]
fn an_encrypted_private_key_needs_its_passphrase() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let connect = |config: TlsConfig| {
        Client::builder("localhost")
            .port(port)
            .tls(config)
            .version(Version::V2_1)
            .connect()
            .and_then(|mut client| client.discover_versions().send())
    };
    let certificate = certificates.client.certificate_pem();
    let mut keys = vec![certificates.client.encrypted_key_pem()];
    if !fips::refuses("a PEM key encrypted in the older form") {
        keys.push(certificates.client.encrypted_key_pem_traditional());
    }
    for key in keys {
        let encrypted = trust().identity_pem(certificate.clone(), key);
        connect(
            encrypted
                .clone()
                .key_passphrase(certificates::KEY_PASSPHRASE),
        )
        .unwrap();

        // Without the passphrase: an error at once, never a question on
        // the terminal.
        let error = connect(encrypted.clone()).unwrap_err();
        assert!(
            matches!(&error, Error::Transport(transport::Error::Setting { reason, .. })
                if reason.contains("encrypted")),
            "{error:?}"
        );
        assert!(error.hint().unwrap().contains("key_passphrase"));
        assert!(error.nothing_was_sent());

        let wrong = connect(encrypted.key_passphrase("wrong")).unwrap_err();
        assert!(
            matches!(&wrong, Error::Transport(transport::Error::Setting { reason, .. })
                if reason.contains("passphrase")),
            "{wrong:?}"
        );
        assert!(wrong.hint().unwrap().contains("check the passphrase"));
    }
    // A key that is not encrypted does not need one, and ignores it.
    connect(certificates.config().key_passphrase("unused")).unwrap();

    // From files, too.
    let directory =
        std::env::temp_dir().join(format!("kmipkit-tls-passphrase-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let files = trust()
        .identity_files(
            file("cert.pem", certificate),
            file("key.pem", certificates.client.encrypted_key_pem()),
        )
        .key_passphrase(certificates::KEY_PASSPHRASE);
    let debug = format!("{files:?}");
    assert!(!debug.contains(certificates::KEY_PASSPHRASE), "{debug}");
    connect(files).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn tls_older_than_1_2_is_refused() {
    if fips::refuses("a server of TLS 1.1") {
        return;
    }
    let certificates = Certificates::new();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    // OpenSSL only allows TLS 1.1 at security level 0.
    acceptor.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
    acceptor.clear_options(SslOptions::NO_TLSV1_1);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    acceptor
        .set_certificate(&certificates.server.certificate)
        .unwrap();
    acceptor.set_private_key(&certificates.server.key).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let _ = acceptor.accept(connection.unwrap());
        }
    });
    // The server works: a client that allows TLS 1.1 connects.
    let mut lenient = SslConnector::builder(SslMethod::tls_client()).unwrap();
    lenient.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
    lenient
        .set_min_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    lenient.set_verify(SslVerifyMode::NONE);
    let tcp = TcpStream::connect(("localhost", port)).unwrap();
    let stream = lenient.build().connect("localhost", tcp).unwrap();
    assert_eq!(stream.ssl().version_str(), "TLSv1.1");

    let config = certificates.config().cipher_list("ALL:@SECLEVEL=0");
    let result = TlsTransport::connect("localhost", port, &config);
    assert!(
        matches!(result, Err(transport::Error::Handshake(_))),
        "{result:?}"
    );
}

#[test]
fn a_silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        // Accepts and never answers the handshake.
        let connections: Vec<_> = listener.incoming().collect();
        drop(connections);
    });
    let config = TlsConfig::new().timeout(Some(Duration::from_millis(300)));
    let started = Instant::now();
    let result = TlsTransport::connect("localhost", port, &config);
    assert!(started.elapsed() < Duration::from_secs(5));
    let error = kmipkit::Error::from(result.unwrap_err());
    assert_eq!(error.kind(), kmipkit::ErrorKind::Timeout, "{error:?}");
    assert!(error.nothing_was_sent());
    assert_eq!(
        error.to_string(),
        format!("KMIPKit: could not connect to localhost:{port} in time")
    );
    let detail = error.detail().unwrap();
    assert!(
        detail.contains("the TLS handshake did not end in time"),
        "{detail}"
    );
}

#[test]
fn no_server_listens_on_port_0() {
    let config = TlsConfig::new();
    let over_tls = TlsTransport::connect("localhost", 0, &config).unwrap_err();
    let over_https = HttpsTransport::connect("localhost", 0, &config).unwrap_err();
    for error in [over_tls, over_https] {
        assert!(
            matches!(&error, transport::Error::Configuration(why) if why.contains("the port is 0")),
            "{error:?}"
        );
    }
}

#[test]
fn invalid_settings_are_reported_before_connecting() {
    // Port 9 would refuse the connection; the settings fail first.
    let connect = |config: TlsConfig| TlsTransport::connect("localhost", 9, &config);
    let refused = connect(TlsConfig::new().ca_pem("not a certificate"));
    assert!(
        matches!(refused, Err(transport::Error::Setting { .. })),
        "{refused:?}"
    );
    let refused = connect(TlsConfig::new());
    assert!(
        matches!(refused, Err(transport::Error::Io(_))),
        "{refused:?}"
    );
    // Nothing listened: the request cannot have left.
    assert!(Error::Transport(refused.unwrap_err()).nothing_was_sent());

    // A name no DNS has (RFC 6761 keeps `.invalid` for that).
    let unknown = TlsTransport::connect("no-such-host.invalid", 5696, &TlsConfig::new());
    let unknown = Error::Transport(unknown.unwrap_err());
    assert!(
        matches!(&unknown, Error::Transport(transport::Error::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound
                && error.to_string().contains("no-such-host.invalid")),
        "{unknown:?}"
    );
    assert!(unknown.hint().unwrap().contains("DNS"));
    assert!(unknown.nothing_was_sent());

    // A host with a port, or an IPv6 address in brackets, is not a host:
    // refused before any address is looked up, by the client too.
    for host in ["localhost:9", "[::1]", "kms/kmip"] {
        let refused = TlsTransport::connect(host, 9, &TlsConfig::new());
        assert!(
            matches!(&refused, Err(transport::Error::Configuration(reason))
                if reason.contains("is not a host name")),
            "{host}: {refused:?}"
        );
        let refused = Client::builder(host).port(9).connect().unwrap_err();
        assert_eq!(
            refused.kind(),
            kmipkit::ErrorKind::Configuration,
            "{refused:?}"
        );
        assert!(refused.nothing_was_sent());
        let hint = refused.hint().unwrap();
        assert!(hint.contains("`ClientBuilder::port`"), "{hint}");
    }

    let debug = format!("{:?}", TlsConfig::new().identity_pkcs12(vec![1], "hunter2"));
    assert!(!debug.contains("hunter2"), "{debug}");
}

#[test]
fn oversized_responses_are_refused() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let mut limits = ttlv::Limits::default();
    limits.max_message_size = 64;
    let mut transport =
        TlsTransport::connect("localhost", port, &certificates.config().limits(limits)).unwrap();
    // Any request: the fake server's answer is longer than 64 bytes.
    let result = transport.exchange(&[0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0]);
    assert!(
        matches!(result, Err(transport::Error::Framing(_))),
        "{result:?}"
    );
}

/// A server that sends a byte now and then, each within the timeout of a
/// read, does not hold the client in the handshake.
#[test]
fn the_handshake_has_a_deadline_however_its_bytes_are_spread() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        // The start of a TLS record, a byte every 100 ms, for 3 seconds.
        for byte in [0x16u8, 0x03, 0x03, 0x40, 0x00].iter().cycle().take(30) {
            if tcp.write_all(&[*byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let config = Certificates::new()
        .config()
        .timeout(Some(Duration::from_millis(400)));
    let started = Instant::now();
    let error = TlsTransport::connect("localhost", port, &config).unwrap_err();
    let took = started.elapsed();
    assert!(matches!(&error, transport::Error::Io(_)), "{error:?}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
}

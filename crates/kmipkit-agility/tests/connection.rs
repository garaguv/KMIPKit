//! Every setting of the connection of a store, by what the server sees of it:
//! the lines of `agility_settings_of_a_connection` in `tests/common/cases.txt`.
//! The other languages do it through the C library of crypto-agility, which reads
//! the options of a connection with code of its own.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;
#[path = "../../kmipkit/tests/watching/mod.rs"]
mod watching;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use certificates::{Certificates, KEY_PASSPHRASE};
use kmipkit::client::*;
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::AttestationType;
use kmipkit::transport::Encoding;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::ttlv::Limits;
use kmipkit::{Client, Version, profiles, vendors};
use kmipkit_agility::{CentralServer, Mode, Source, Store, WhenUnavailable};
use watching::{How, POLICY, Watched, watch, write_files};

/// The client that `settings` say, over those of every line.
fn builder(files: &std::path::Path, port: u16, settings: &[(&str, &str)]) -> ClientBuilder {
    let mut all = BTreeMap::from([
        ("host", "localhost"),
        ("ca_file", "ca.pem"),
        ("certificate_file", "client.pem"),
        ("key_file", "client.key"),
    ]);
    all.extend(settings.iter().copied());
    let mut take = |name: &str| all.remove(name).filter(|value| *value != "-");
    let read = |name: &str| std::fs::read(files.join(name)).unwrap();
    let mut client = Client::builder(take("host").unwrap()).port(port);
    let mut tls = TlsConfig::new();
    if let Some(file) = take("ca_file") {
        tls = tls.ca_file(files.join(file));
    }
    // Of two that go together, a line without its last setting has one.
    if let (Some(certificate), Some(key)) = (take("certificate_file"), take("key_file")) {
        tls = tls.identity_files(files.join(certificate), files.join(key));
    }
    if let (Some(certificate), Some(key)) = (take("certificate_pem"), take("key_pem")) {
        tls = tls.identity_pem(read(certificate), read(key));
    }
    if let (Some(archive), Some(_)) = (take("pkcs12"), take("pkcs12_password")) {
        tls = tls.identity_pkcs12(read(archive), KEY_PASSPHRASE);
    }
    if let Some(username) = take("username") {
        client = client.credential(Credential::UsernameAndPassword {
            username: username.into(),
            password: take("password").map(Into::into),
        });
    }
    let hexadecimal = |value| assert_eq!(value, "hexadecimal");
    let written = |value| assert_eq!(value, "written");
    let milliseconds = |value: &str| Some(Duration::from_millis(value.parse().unwrap()));
    let tls_version = |value| match value {
        "1.2" => TlsVersion::Tls12,
        "1.3" => TlsVersion::Tls13,
        _ => panic!("{value}"),
    };
    let retry = |value: &str| {
        let numbers: Vec<u32> = value.split(':').map(|n| n.parse().unwrap()).collect();
        let mut retry = Retry::times(numbers[0]).delay(Duration::from_millis(numbers[1].into()));
        if numbers[2] != 0 {
            retry = retry.backoff(numbers[2]);
        }
        if numbers[3] != 0 {
            retry = retry.max_delay(Duration::from_millis(numbers[3].into()));
        }
        retry
    };
    let mut fields = HeaderFields::new();
    for (name, value) in all {
        match name {
            "ca_files" => tls = tls.ca_file(files.join(value)),
            "ca_pem" => tls = tls.ca_pem(read(value)),
            "insecure_skip_verification" => tls = tls.insecure_skip_verification(),
            "key_passphrase" => tls = tls.key_passphrase(KEY_PASSPHRASE),
            "server_name" => tls = tls.server_name(value),
            "require_subject_alt_name" => tls = tls.require_subject_alt_name(),
            "cipher_list" => tls = tls.cipher_list(value),
            "cipher_suites" => tls = tls.cipher_suites(value),
            "groups" => tls = tls.groups(value),
            "signature_algorithms" => tls = tls.signature_algorithms(value),
            "minimum_tls_version" => tls = tls.minimum_version(tls_version(value)),
            "maximum_tls_version" => tls = tls.maximum_version(tls_version(value)),
            "crl_file" | "crl_files" => tls = tls.crl_file(files.join(value)),
            "crl_pem" => tls = tls.crl_pem(read(value)),
            "disable_tls_session_reuse" => tls = tls.disable_session_reuse(),
            "connection" => client = client.connection(Connection::PerRequest),
            "https" => client = client.https(),
            "https_path" => client = client.https_path(value),
            "encoding" => {
                client = client.encoding(match value {
                    "json" => Encoding::Json,
                    "xml" => Encoding::Xml,
                    _ => panic!("{value}"),
                });
            }
            "version" => client = client.version(Version::V2_0),
            "versions" => client = client.versions([Version::V2_0]),
            "timeout_ms" => client = client.timeout(milliseconds(value)),
            "connect_timeout_ms" => client = client.connect_timeout(milliseconds(value)),
            "exchange_timeout_ms" => client = client.exchange_timeout(milliseconds(value)),
            "max_message_size" | "max_depth" | "max_message_items" => {
                let (mut limits, value) = (Limits::default(), value.parse().unwrap());
                match name {
                    "max_message_size" => limits.max_message_size = value,
                    "max_depth" => limits.max_depth = value,
                    _ => limits.max_message_items = value,
                }
                client = client.limits(limits);
            }
            "credentials" => {
                client = client.credential(Credential::Device {
                    device_serial_number: Some(value.into()),
                    password: None,
                    device_identifier: None,
                    network_identifier: None,
                    machine_identifier: None,
                    media_identifier: None,
                });
            }
            "retry" => client = client.retry(retry(value)),
            "connect_retry" => client = client.connect_retry(retry(value)),
            "negotiation" => client = client.negotiation(Negotiation::OnlyRefusals),
            "text_reading" => client = client.text_reading(TextReading::Strict),
            "vendors" => client = client.vendor(vendors::find("Cosmian KMS").unwrap()),
            "unreadable_attributes" => {
                client = client.unreadable_attributes(UnreadableAttributes::Keep);
            }
            "identifier_check" => client = client.identifier_check(IdentifierCheck::Off),
            "profile" => client = client.profile(profiles::cosmian_kms(value).unwrap()),
            "tag_names" => {
                hexadecimal(value);
                client = client.tag_names(TagNames::Hexadecimal);
            }
            "enumeration_names" => {
                hexadecimal(value);
                client = client.enumeration_names(EnumerationNames::Hexadecimal);
            }
            "json_numbers" => {
                hexadecimal(value);
                client = client.json_numbers(JsonNumbers::Hexadecimal);
            }
            "json_date_times" => {
                hexadecimal(value);
                client = client.json_date_times(JsonDateTimes::Hexadecimal);
            }
            "structure_types" => {
                written(value);
                client = client.structure_types(StructureTypes::Written);
            }
            "xml_namespace" => {
                written(value);
                client = client.xml_namespace(XmlNamespace::Written);
            }
            "maximum_response_size" => {
                fields = fields.maximum_response_size(value.parse().unwrap());
            }
            "attestation_capable" => fields = fields.attestation_capable(true),
            "attestation_type" => fields = fields.attestation_type(AttestationType::TpmQuote),
            "server_correlation_value" => fields = fields.server_correlation_value(value),
            "time_stamp" if value == "now" => fields = fields.time_stamp(TimeStamp::Now),
            "time_stamp" => fields = fields.time_stamp(TimeStamp::At(value.parse().unwrap())),
            _ => assert!(["password", "key_pem", "pkcs12_password"].contains(&name)),
        }
    }
    client.header_fields(fields).tls(tls)
}

/// Whether a store with `settings` had its policy from `server`, and what the
/// server says of `what`.
fn outcome(
    files: &std::path::Path,
    server: &Watched,
    settings: &[(&str, &str)],
    given: bool,
    what: &str,
) -> (&'static str, String) {
    let client = builder(files, server.port, settings);
    let connect = move || client.clone().connect();
    let source = if given {
        Source::central(connect)
    } else {
        Source::kmip(connect, [POLICY])
    };
    let store = Store::builder(source)
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let had = store.guard(Mode::Enforce).is_ok();
    drop(store);
    let seen = match what {
        "-" => "-".to_string(),
        what => server.seen(&what.replace(':', " ")),
    };
    (if had { "taken" } else { "refused" }, seen)
}

/// The `data` lines of the case `name`.
fn rows(name: &str) -> impl Iterator<Item = &'static str> {
    let case = format!("case {name}");
    include_str!("../../../tests/common/cases.txt")
        .lines()
        .skip_while(move |line| *line != case)
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
}

#[test]
fn common_agility_settings_of_a_connection() {
    let certificates = Certificates::new();
    let files = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("connection");
    std::fs::create_dir_all(&files).unwrap();
    write_files(&certificates, &files);
    let mut ran = 0;
    for line in rows("agility_settings_of_a_connection") {
        let [settings, how, result, what, wanted] =
            line.split(' ').collect::<Vec<_>>()[..].try_into().unwrap();
        let settings: Vec<(&str, &str)> = (settings.split(','))
            .map(|setting| setting.split_once('=').unwrap())
            .collect();
        if line.contains("pkcs12") && !files.join("server.p12").exists() {
            continue;
        }
        let started = Instant::now();
        let watched = || watch(&certificates, How::named(how));
        let outcome = |settings| outcome(&files, &watched(), settings, how == "given", what);
        assert_eq!(outcome(&settings), (result, wanted.to_string()), "{line}");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "{line}: {took:?}");
        ran += 1;
        // Without its last setting something else happens, or the line proves nothing.
        // For two of them that is to wait for longer than a test may.
        let last = settings.last().unwrap();
        if !["timeout_ms", "connect_timeout_ms"].contains(&last.0) {
            let without = outcome(&settings[..settings.len() - 1]);
            assert_ne!(without, (result, wanted.to_string()), "{line}");
        }
    }
    assert!(ran > 50);
}

/// A central server takes no message deeper than it was told.
#[test]
fn common_agility_central_server_with_a_depth() {
    let certificates = Certificates::new();
    let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("connection-depth");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("orders.yaml"), "format: 1\nname: orders\n").unwrap();
    let clients = "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n";
    std::fs::write(folder.join("clients.yaml"), clients).unwrap();
    for (depth, answers) in [(1, false), (0, true)] {
        let mut limits = Limits::default();
        if depth != 0 {
            limits.max_depth = depth;
        }
        let listener = ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem())
            .limits(limits);
        let central = CentralServer::builder(&folder, listener).address("localhost:0");
        let central = central.start().unwrap();
        let connected = Client::builder("localhost")
            .port(central.local_addr().port())
            .tls(certificates.config())
            .connect();
        assert_eq!(connected.is_ok(), answers, "{connected:?}");
    }
}

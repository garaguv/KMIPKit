//! Server profiles and the settings of a connection and of a call: what
//! reaches the wire for each setting, in both of its forms, and which level
//! decides (a call, then the connection, then the profile, then the
//! standard). The server of these tests answers every request with the
//! document it received (`servers::serve_echo`), so the error of each call
//! carries what the client wrote.

mod certificates;
mod fake;
mod servers;

use certificates::Certificates;
use kmipkit::client::{
    CallOptions, ClientBuilder, EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers,
    MaskNames, Negotiation, Settings, StructureTypes, TagNames, TextReading, UnreadableAttributes,
    XmlNamespace,
};
use kmipkit::profiles::{self, Setting};
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{KeyPurpose, QueryResponse, ServerInformation};
#[cfg(feature = "tokio")]
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::Encoding;
use kmipkit::vendors::{ProductVersion, cosmian};
use kmipkit::{Client, Error, Version};

/// 2001-01-01T00:00:00Z.
const DATE: i64 = 978_307_200;

fn builder(certificates: &Certificates, port: u16, encoding: Encoding) -> ClientBuilder {
    Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .encoding(encoding)
        // The echo server answers Discover Versions with a failure too.
        .version(Version::V2_1)
}

/// The document the server received: the message of the error the echo
/// server answers with.
fn echoed(result: Result<impl std::fmt::Debug, Error>) -> String {
    match result {
        Err(Error::Server {
            message: Some(message),
            ..
        }) => message,
        other => panic!("not an echo: {other:?}"),
    }
}

/// What a Create with a mask, an enumeration, a number and a date looks
/// like on the wire on `client`, with the settings of the call.
fn create(client: &mut Client, settings: Settings) -> String {
    echoed(
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .attribute(Attribute::ActivationDate(DATE))
            .settings(settings)
            .send(),
    )
}

/// Each setting, the text its other form writes in JSON and in XML, and
/// the text of the standard form.
struct Case {
    settings: Settings,
    json: (&'static str, &'static str),
    xml: (&'static str, &'static str),
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            settings: Settings::new().mask_names(MaskNames::Number),
            json: (
                r#""tag":"CryptographicUsageMask","type":"Integer","value":12}"#,
                r#""tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}"#,
            ),
            xml: (
                r#"<CryptographicUsageMask type="Integer" value="12"/>"#,
                r#"<CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>"#,
            ),
        },
        Case {
            settings: Settings::new().enumeration_names(EnumerationNames::Hexadecimal),
            json: (
                r#""tag":"ObjectType","type":"Enumeration","value":"0x00000002"}"#,
                r#""tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}"#,
            ),
            xml: (
                r#"<ObjectType type="Enumeration" value="0x00000002"/>"#,
                r#"<ObjectType type="Enumeration" value="SymmetricKey"/>"#,
            ),
        },
        Case {
            settings: Settings::new().tag_names(TagNames::Hexadecimal),
            json: (r#"{"tag":"0x420078","#, r#"{"tag":"RequestMessage","#),
            xml: (r#"<TTLV tag="0x420078">"#, "<RequestMessage>"),
        },
        Case {
            settings: Settings::new().json_numbers(JsonNumbers::Hexadecimal),
            json: (
                r#""tag":"ProtocolVersionMajor","type":"Integer","value":"0x00000002"}"#,
                r#""tag":"ProtocolVersionMajor","type":"Integer","value":2}"#,
            ),
            // XML has one form.
            xml: (
                r#"<ProtocolVersionMajor type="Integer" value="2"/>"#,
                r#"<ProtocolVersionMajor type="Integer" value="2"/>"#,
            ),
        },
        Case {
            settings: Settings::new().json_date_times(JsonDateTimes::Hexadecimal),
            json: (
                r#""tag":"ActivationDate","type":"DateTime","value":"0x000000003A4FC880"}"#,
                r#""tag":"ActivationDate","type":"DateTime","value":"2001-01-01T00:00:00+00:00"}"#,
            ),
            xml: (
                r#"<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>"#,
                r#"<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>"#,
            ),
        },
        Case {
            settings: Settings::new().structure_types(StructureTypes::Written),
            json: (
                r#"{"tag":"RequestMessage","type":"Structure","value":["#,
                r#"{"tag":"RequestMessage","value":["#,
            ),
            xml: (r#"<RequestMessage type="Structure">"#, "<RequestMessage>"),
        },
        Case {
            settings: Settings::new().xml_namespace(XmlNamespace::Written),
            // JSON has no namespace.
            json: (r#"{"tag":"RequestMessage","#, r#"{"tag":"RequestMessage","#),
            xml: (
                r#"<RequestMessage xmlns="urn:oasis:tc:kmip:xmlns">"#,
                "<RequestMessage>",
            ),
        },
    ]
}

#[test]
fn every_form_reaches_the_wire_for_the_connection_and_for_a_call() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    for encoding in [Encoding::Json, Encoding::Xml] {
        let mut standard = builder(&certificates, port, encoding).connect().unwrap();
        for case in cases() {
            let (other, default) = match encoding {
                Encoding::Xml => case.xml,
                _ => case.json,
            };
            // The standard, unless told.
            let sent = create(&mut standard, Settings::new());
            assert!(sent.contains(default), "{encoding:?}: {default} in {sent}");
            // Told by the connection.
            let mut told = builder(&certificates, port, encoding)
                .settings(case.settings)
                .connect()
                .unwrap();
            let sent = create(&mut told, Settings::new());
            assert!(sent.contains(other), "{encoding:?}: {other} in {sent}");
            // Told by one call: that call only.
            let sent = create(&mut standard, case.settings);
            assert!(sent.contains(other), "{encoding:?}: {other} in {sent}");
            let sent = create(&mut standard, Settings::new());
            assert!(sent.contains(default), "{encoding:?}: {default} in {sent}");
        }
    }
}

#[test]
fn a_call_comes_before_the_connection_which_comes_before_the_profile() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let names = r#""value":"Encrypt|Decrypt"}"#;
    let hexadecimal = r#""tag":"ObjectType","type":"Enumeration","value":"0x00000002"}"#;
    let profile = profiles::cosmian_kms("5.30.0").unwrap();

    // The profile alone: its masks as numbers, its enumerations in
    // hexadecimal.
    let mut client = builder(&certificates, port, Encoding::Json)
        .profile(profile)
        .connect()
        .unwrap();
    let sent = create(&mut client, Settings::new());
    assert!(
        sent.contains(numbers) && sent.contains(hexadecimal),
        "{sent}"
    );
    assert_eq!(client.settings().mask_names, Some(MaskNames::Number));

    // The connection over the profile, for what it says, whatever the order
    // in which the builder was told.
    for builder in [
        builder(&certificates, port, Encoding::Json)
            .profile(profile)
            .mask_names(MaskNames::ByName),
        builder(&certificates, port, Encoding::Json)
            .mask_names(MaskNames::ByName)
            .profile(profile),
    ] {
        let mut client = builder.connect().unwrap();
        let sent = create(&mut client, Settings::new());
        assert!(sent.contains(names) && sent.contains(hexadecimal), "{sent}");

        // A call over both.
        let sent = create(&mut client, Settings::new().mask_names(MaskNames::Number));
        assert!(sent.contains(numbers), "{sent}");
        let sent = create(
            &mut client,
            Settings::new().enumeration_names(EnumerationNames::ByName),
        );
        assert!(sent.contains(r#""value":"SymmetricKey"}"#), "{sent}");
        assert!(sent.contains(names), "the rest stays: {sent}");
    }

    // Settings given later on the client are the connection's.
    let mut client = builder(&certificates, port, Encoding::Json)
        .connect()
        .unwrap();
    client.set_settings(Settings::new().mask_names(MaskNames::Number));
    // A call that says nothing writes as the connection now says, and so
    // does one that says something else.
    let sent = create(&mut client, Settings::new());
    assert!(sent.contains(numbers), "{sent}");
    let sent = create(&mut client, Settings::new().tag_names(TagNames::ByName));
    assert!(sent.contains(numbers), "{sent}");
    // What it does not say stays; a call still comes first.
    client.set_settings(Settings::new().enumeration_names(EnumerationNames::Hexadecimal));
    let sent = create(&mut client, Settings::new());
    assert!(
        sent.contains(numbers) && sent.contains(hexadecimal),
        "{sent}"
    );
    let sent = create(&mut client, Settings::new().mask_names(MaskNames::ByName));
    assert!(sent.contains(names), "{sent}");
}

#[test]
fn hand_made_requests_batches_and_previews_take_the_settings_too() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let mut client = builder(&certificates, port, Encoding::Json)
        .connect()
        .unwrap();
    let request = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();

    let options = CallOptions::new().mask_names(MaskNames::Number);
    assert!(client.validate_request(&request, &options).is_ok());
    assert!(client.preview_request(&request, &options).is_ok());
    let sent = echoed(client.send_with(&request, &options));
    assert!(sent.contains(numbers), "{sent}");

    let mut batch = client.batch().mask_names(MaskNames::Number);
    let receipt = batch.add(&request).unwrap();
    let results = batch.send().unwrap();
    let sent = echoed(results.get(&receipt));
    assert!(sent.contains(numbers), "{sent}");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_takes_the_same_settings() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let names = r#""value":"Encrypt|Decrypt"}"#;
    let mask = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;

    let mut client = builder(&certificates, port, Encoding::Json)
        .profile(profiles::cosmian_kms("5.30.0").unwrap())
        .connect_async()
        .await
        .unwrap();
    let sent = echoed(
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .usage(mask)
            .send()
            .await,
    );
    assert!(sent.contains(numbers), "{sent}");
    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .usage(mask)
        .mask_names(MaskNames::ByName);
    let sent = echoed(call.send().await);
    assert!(sent.contains(names), "{sent}");

    let request = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .usage(mask)
        .into_request();
    let options = CallOptions::new().mask_names(MaskNames::ByName);
    let sent = echoed(client.send_with(&request, &options).await);
    assert!(sent.contains(names), "{sent}");
    let mut batch = client.batch().mask_names(MaskNames::ByName);
    let receipt = batch.add(&request).unwrap();
    let sent = echoed(batch.send().await.unwrap().get(&receipt));
    assert!(sent.contains(names), "{sent}");
}

#[test]
fn the_cosmian_profile_does_what_the_client_did_for_that_server() {
    let profile = profiles::cosmian_kms("5.30.0").unwrap();
    assert_eq!(profile.product_name(), "Cosmian KMS");
    assert_eq!(profile.version(), ProductVersion::new(5, 30, 0));
    assert_eq!(profile.to_string(), "Cosmian KMS 5.30.0");
    let expected = Settings::new()
        .mask_names(MaskNames::Number)
        .enumeration_names(EnumerationNames::Hexadecimal)
        .extension_names(ExtensionNames::ByName)
        .unreadable_attributes(UnreadableAttributes::Keep)
        .text_reading(TextReading::Lenient);
    assert_eq!(profile.settings(), expected);
    assert_eq!(
        profile.negotiation(),
        Some(Negotiation::UnreadableIsRefusal)
    );
    // The product, so that its names are read.
    let product = profile.product().unwrap();
    assert!(std::ptr::eq(product.vendor, &cosmian::VENDOR));
    assert_eq!(product.version, Some(ProductVersion::new(5, 30, 0)));
    // Every setting says why, as an INTEROP note does.
    let entries: Vec<_> = profile.entries().collect();
    assert_eq!(entries.len(), 6);
    for entry in entries {
        let note = entry.note;
        for field in [
            note.date,
            note.change,
            note.reason,
            note.standard,
            note.tested,
        ] {
            assert!(!field.is_empty(), "{}", entry.setting.name());
        }
    }
    assert!(
        profile
            .entries()
            .any(|entry| entry.setting == Setting::MaskNames(MaskNames::Number))
    );
}

#[test]
fn a_profile_knows_only_the_versions_it_was_prepared_for() {
    match profiles::cosmian_kms("5.31.0") {
        Err(error @ profiles::Error::UnknownVersion { .. }) => {
            let text = error.to_string();
            assert!(text.contains("5.30.0"), "{text}");
            assert!(text.contains("ask for the profile of 5.30.0"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    // An older one has nothing to suggest.
    let older = profiles::cosmian_kms("5.0.0").unwrap_err().to_string();
    assert!(!older.contains("ask for"), "{older}");
    // Each part is digits only, as a profile file writes them: no sign.
    for invalid in ["5.30", "+5.+30.+0", "5.+30.0", "5..0", "5.30.0.1"] {
        assert!(
            matches!(
                profiles::cosmian_kms(invalid),
                Err(profiles::Error::InvalidVersion { .. })
            ),
            "{invalid}"
        );
        assert!(
            matches!(
                profiles::find("Cosmian KMS", invalid),
                Err(profiles::Error::InvalidVersion { .. })
            ),
            "{invalid}"
        );
    }
    let mut answer = QueryResponse {
        vendor_identification: Some("cosmian".into()),
        server_information: Some(ServerInformation {
            server_name: Some("Cosmian KMS".into()),
            server_version: Some("+5.30.0".into()),
            ..ServerInformation::default()
        }),
        ..QueryResponse::default()
    };
    let detected = profiles::identify(&answer);
    assert_eq!((detected.version, detected.profile()), (None, None));
    // A version that is not one is written as a quoted text: what the
    // server says breaks no line of a log.
    answer.server_information.as_mut().unwrap().server_version = Some("5.31.0\nfake".into());
    let text = profiles::identify(&answer).to_string();
    assert!(
        text.starts_with(r#"the server is Cosmian KMS "5.31.0\nfake", and"#),
        "{text}"
    );

    // By name, as a configuration file says it.
    let found = profiles::find("cosmian kms", "5.30.0").unwrap();
    assert_eq!(found, profiles::cosmian_kms("5.30.0").unwrap());
    assert_eq!(profiles::find("cosmian_kms", "5.30.0").unwrap(), found);
    match profiles::find("Other KMS", "1.0.0") {
        Err(error @ profiles::Error::UnknownProduct { .. }) => {
            assert!(error.to_string().contains("Cosmian KMS"));
        }
        other => panic!("{other:?}"),
    }
    let names: Vec<_> = profiles::ALL.iter().map(|table| table.name).collect();
    assert_eq!(
        names,
        [
            "cosmian_kms",
            "utimaco_eskm",
            "keytend_kmip_server",
            "pykmip"
        ]
    );
    // A product may have several versions measured.
    assert_eq!(
        profiles::utimaco_eskm("8.50.0").unwrap().entries().count(),
        profiles::utimaco_eskm("8.54.9").unwrap().entries().count()
    );
}

#[test]
fn common_profile_without_settings() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    for (product, version, profile) in [
        (
            "keytend-kmip-server",
            "0.10.0",
            profiles::keytend_kmip_server("0.10.0").unwrap(),
        ),
        ("PyKMIP", "0.11.0", profiles::pykmip("0.11.0").unwrap()),
    ] {
        assert_eq!(profiles::find(product, version).unwrap(), profile);
        assert_eq!(profiles::find(profile.name(), version).unwrap(), profile);
        assert_eq!(profile.name(), product.to_lowercase().replace('-', "_"));
        assert!(profile.table().built_in && profile.table().identifies.is_none());
        assert_eq!(profile.entries().count(), 0);
        assert_eq!(profile.settings(), Settings::new());
        assert_eq!((profile.negotiation(), profile.product()), (None, None));
        for encoding in [Encoding::Json, Encoding::Xml] {
            let plain = builder(&certificates, port, encoding);
            let mut with = plain.clone().profile(profile).connect().unwrap();
            let mut without = plain.connect().unwrap();
            assert_eq!(with.settings(), without.settings());
            assert_eq!(
                create(&mut with, Settings::new()),
                create(&mut without, Settings::new())
            );
        }
        #[cfg(feature = "profile-files")]
        {
            let name = profile.name();
            let text = |source: &str| {
                format!(
                    "format: 1\nproduct: {name}\nversions: [{version}]\nsource: {source}\nsettings: []\n"
                )
            };
            let loaded = profiles::load_str(&text("mine")).unwrap();
            let found = profiles::find(product, version).unwrap();
            assert!(!found.table().built_in && std::ptr::eq(found.table(), loaded));
            assert!(profiles::load_str(&text("another")).is_err());
            // What says the same as the built-in one is not what the program loaded.
            assert!(profiles::load_str(&text(&format!("{:?}", profile.table().source))).is_err());
        }
    }
}

/// As the two servers answer *Query* (measured on 2026-12-30): neither says the
/// version where a profile looks for it, and none is suggested.
#[test]
fn a_server_that_says_no_version_gets_no_profile() {
    for vendor in ["keytend-kmip-server", "PyKMIP 0.11.0 Software Server"] {
        let detected = profiles::identify(&QueryResponse {
            vendor_identification: Some(vendor.into()),
            ..QueryResponse::default()
        });
        assert_eq!((detected.product, detected.profile()), (None, None));
        assert_eq!(detected.nearest, None);
        assert!(detected.to_string().contains(vendor), "{detected}");
    }
}

/// A client over TLS to a server that says it is `vendor`, named `name` at
/// `version`, in its answer to *Query*.
fn identified(
    certificates: &Certificates,
    vendor: &str,
    name: &str,
    version: &str,
) -> (servers::Server, Client) {
    let server = servers::serve(certificates, 0);
    server.state.lock().unwrap().identity(vendor, name, version);
    let client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    (server, client)
}

#[test]
fn detect_names_the_profile_of_a_known_server_and_applies_nothing() {
    let certificates = Certificates::new();
    // As Cosmian KMS 5.30.0 answers (measured on 2026-12-10).
    let (_server, mut client) = identified(&certificates, "cosmian", "Cosmian KMS", "5.30.0");
    let detected = client.detect_profile().unwrap();
    assert_eq!(detected.vendor_identification.as_deref(), Some("cosmian"));
    assert_eq!(detected.server_name.as_deref(), Some("Cosmian KMS"));
    assert_eq!(detected.server_version.as_deref(), Some("5.30.0"));
    assert_eq!(detected.version, Some(ProductVersion::new(5, 30, 0)));
    assert_eq!(detected.product, Some("Cosmian KMS"));
    assert_eq!(
        detected.profile(),
        Some(profiles::cosmian_kms("5.30.0").unwrap())
    );
    assert_eq!(detected.nearest, None);
    assert!(
        detected
            .to_string()
            .contains("its profile: Cosmian KMS 5.30.0")
    );
    // The connection is as it was: no profile, the standard.
    assert_eq!(client.settings(), Settings::new());

    // The case of the vendor does not matter.
    let (_server, mut client) = identified(&certificates, "COSMIAN", "cosmian kms", "5.30.0");
    assert!(client.detect_profile().unwrap().profile().is_some());
}

#[test]
fn detect_suggests_only_the_nearest_older_version_and_never_applies_it() {
    let certificates = Certificates::new();
    let (_server, mut client) = identified(&certificates, "cosmian", "Cosmian KMS", "5.31.0");
    let detected = client.detect_profile().unwrap();
    assert_eq!(detected.product, Some("Cosmian KMS"));
    assert_eq!(detected.profile(), None);
    assert_eq!(
        detected.nearest,
        Some(profiles::cosmian_kms("5.30.0").unwrap())
    );
    assert!(
        detected.to_string().contains("no profile for that version"),
        "{detected}"
    );

    // Older than every version known: nothing to suggest.
    let (_server, mut client) = identified(&certificates, "cosmian", "Cosmian KMS", "5.29.9");
    let detected = client.detect_profile().unwrap();
    assert_eq!((detected.profile(), detected.nearest), (None, None));

    // A version that is not major.minor.patch: the product, and no profile.
    let (_server, mut client) = identified(&certificates, "cosmian", "Cosmian KMS", "5.30");
    let detected = client.detect_profile().unwrap();
    assert_eq!(detected.product, Some("Cosmian KMS"));
    assert_eq!((detected.version, detected.profile()), (None, None));
}

#[test]
fn detect_of_an_unknown_server_gives_what_it_said() {
    let certificates = Certificates::new();
    let (_server, mut client) = identified(&certificates, "acme", "Acme KMS", "1.0.0");
    let detected = client.detect_profile().unwrap();
    assert_eq!(detected.vendor_identification.as_deref(), Some("acme"));
    assert_eq!(detected.product, None);
    assert_eq!((detected.profile(), detected.nearest), (None, None));
    assert!(detected.to_string().contains("no profile identifies"));

    // The right vendor with another product name is not that product.
    let (_server, mut client) = identified(&certificates, "cosmian", "Cosmian VM", "5.30.0");
    assert_eq!(client.detect_profile().unwrap().product, None);

    // A server that says nothing of itself.
    let (_server, mut client) = identified(&certificates, "", "", "");
    let detected = client.detect_profile().unwrap();
    assert_eq!(detected.vendor_identification, None);
    assert_eq!(detected.product, None);
    assert_eq!(
        detected.to_string(),
        "the server does not say which product it is"
    );
}

#[test]
fn detect_fails_as_the_query_does() {
    // The echo server refuses every request.
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let mut client = builder(&certificates, port, Encoding::Json)
        .connect()
        .unwrap();
    assert!(matches!(client.detect_profile(), Err(Error::Server { .. })));
}

#[test]
fn a_refusal_in_json_without_a_profile_says_how_to_find_one() {
    use kmipkit::client::Sent;
    use kmipkit::spec::{ResultReason, ResultStatus};
    let refused = |reason: Option<ResultReason>, encoding, profile| Error::Server {
        status: ResultStatus::OperationFailed.into(),
        reason: reason.map(Into::into),
        message: Some("cannot parse the request".into()),
        sent: Some(Box::new(Sent::new(encoding, Settings::new(), profile))),
    };
    for reason in [
        None,
        Some(ResultReason::InvalidMessage),
        Some(ResultReason::InvalidField),
    ] {
        let hint = refused(reason, Encoding::Json, None).hint().unwrap();
        assert!(hint.contains("written in JSON"), "{hint}");
        assert!(hint.contains("`client.detect_profile()`"), "{hint}");
        assert!(hint.contains("kmipkit-probe"), "{hint}");
        assert!(hint.contains("docs/probe.md"), "{hint}");
        let hint = refused(reason, Encoding::Xml, None).hint().unwrap();
        assert!(hint.contains("written in XML"), "{hint}");
    }
    // Not over TTLV, which has no forms to choose; not with a profile; not
    // for a refusal about something else.
    let profile = profiles::cosmian_kms("5.30.0").ok();
    for error in [
        refused(Some(ResultReason::InvalidMessage), Encoding::Ttlv, None),
        refused(Some(ResultReason::InvalidMessage), Encoding::Json, profile),
        refused(Some(ResultReason::GeneralFailure), Encoding::Json, None),
    ] {
        let hint = error.hint().unwrap_or_default();
        assert!(!hint.contains("detect_profile"), "{hint}");
    }
}

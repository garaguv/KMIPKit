//! Functions that no other test calls: each does what its name says.

mod certificates;
mod fake;
mod servers;

use certificates::Certificates;
use fake::Shared;
use kmipkit::client::{Batch, CallOptions, Negotiation, TagNames};
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, WithAttributes};
use kmipkit::protocol::credential::{Credential, Nonce};
use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::objects::CertificateRequest;
#[cfg(feature = "tokio")]
use kmipkit::protocol::operations::{DestroyRequest, KeyPurpose};
use kmipkit::protocol::{Enumerated, Item};
use kmipkit::spec::{
    CertificateRequestType, CryptographicUsageMask, KeyCompressionType, KeyWrapType, Mask, Tag,
};
use kmipkit::transfer::{TransferMaterial, TransferOutcome, TransferWay};
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::transport::{self, Encoding, Responder, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Version, profiles, vendors};

fn device(serial: &str) -> Credential {
    Credential::Device {
        device_serial_number: Some(serial.into()),
        password: None,
        device_identifier: None,
        network_identifier: None,
        machine_identifier: None,
        media_identifier: None,
    }
}

#[test]
fn an_item_is_what_its_type_says() {
    let version = Version::V2_1;
    fn same<T: Item + PartialEq + std::fmt::Debug>(value: &T, tag: Tag, version: Version) -> Ttlv {
        let item = Item::encode(value, tag, version).unwrap();
        assert_eq!(item.tag, tag);
        assert_eq!(&<T as Item>::decode(&item, tag, version).unwrap(), value);
        item
    }
    let nonce = Nonce {
        id: vec![1, 2],
        value: vec![3],
    };
    let item = same(&nonce, Tag::Nonce, version);
    assert_eq!(item.children()[0].value, Value::ByteString(vec![1, 2]));
    let extension = MessageExtension {
        vendor_identification: "acme".into(),
        criticality_indicator: true,
        vendor_extension: vec![Ttlv::new(Tag::Comment, Value::from("a"))],
    };
    let item = same(&extension, Tag::MessageExtension, version);
    assert_eq!(item.children().len(), 3);
    let request = CertificateRequest {
        certificate_request_type: CertificateRequestType::Pkcs10.into(),
        certificate_request_value: b"der".to_vec(),
    };
    // KMIP 2.0 and later have it.
    let item = same(&request, Tag::CertificateRequest, version);
    assert_eq!(item.children()[1].value, Value::ByteString(b"der".to_vec()));
    let short = Ttlv::structure(Tag::CertificateRequest, item.children()[..1].to_vec());
    assert!(
        <CertificateRequest as Item>::decode(&short, Tag::CertificateRequest, version).is_err()
    );
}

#[test]
fn a_mask_of_nothing_is_empty() {
    let none = CryptographicUsageMask::empty();
    assert!(none.is_empty() && none.bits() == 0);
    assert!(!CryptographicUsageMask::SIGN.is_empty());
    assert_eq!(
        none | CryptographicUsageMask::SIGN,
        CryptographicUsageMask::SIGN
    );
}

/// The numbers are those of `kmipkit.h` (`KMIP_TRANSFER_*`).
#[test]
fn the_codes_of_a_transfer() {
    let header = include_str!("../../kmipkit-ffi/include/kmipkit.h");
    let is = |name: &str, code: u32| {
        let line = format!("#define KMIP_TRANSFER_{} {code}u", name.to_uppercase());
        assert!(header.contains(&line), "{line}");
    };
    use TransferOutcome as O;
    for outcome in [
        O::Moved,
        O::AlreadyThere,
        O::WouldMove,
        O::Differs,
        O::NotMoved,
    ] {
        is(&format!("outcome_{}", outcome.name()), outcome.code());
    }
    for way in [TransferWay::Import, TransferWay::Register] {
        is(&format!("way_{}", way.name()), way.code());
    }
    use TransferMaterial as M;
    for material in [M::Wrapped, M::AsStored, M::Public, M::Clear] {
        is(&format!("material_{}", material.name()), material.code());
    }
}

#[test]
fn what_a_profile_and_a_vendor_are_called() {
    let profile = profiles::cosmian_kms("5.30.0").unwrap();
    assert_eq!(profile.name(), "cosmian_kms");
    assert_eq!(profile.table().product, "Cosmian KMS");
    // Every setting of every profile is found by its two names.
    let mut found = 0;
    for &table in profiles::ALL {
        for row in table.entries.iter() {
            let (name, value) = (row.setting.name(), row.setting.value());
            assert_eq!(
                profiles::Setting::from_names(name, value),
                Some(row.setting)
            );
            found += 1;
        }
    }
    assert!(found > 3);
    let refusals = profiles::Setting::Negotiation(Negotiation::OnlyRefusals);
    assert_eq!(
        profiles::Setting::from_names("negotiation", "only_refusals"),
        Some(refusals)
    );
    assert_eq!(profiles::Setting::from_names("negotiation", "never"), None);
    let cosmian = vendors::find("cosmian kms").unwrap();
    assert!(vendors::all().contains(&cosmian));
    assert_eq!(vendors::find("Cosmian"), Some(cosmian));
    assert_eq!(vendors::find("Cosmian KM"), None);
}

#[test]
fn the_defaults_are_those_of_new() {
    let same = |default: String, new: String| assert_eq!(default, new);
    same(
        format!("{:?}", TlsConfig::default()),
        format!("{:?}", TlsConfig::new()),
    );
    same(
        format!("{:?}", ListenerConfig::default()),
        format!("{:?}", ListenerConfig::new()),
    );
    #[cfg(feature = "opentelemetry")]
    drop(kmipkit::telemetry::Telemetry::default());
}

/// The identity and the authority of a listener from files, and from an archive.
#[test]
fn a_listener_reads_its_files() {
    let certificates = Certificates::new();
    let folder = std::env::temp_dir().join(format!("kmipkit-listener-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = |name: &str, bytes: Vec<u8>| {
        std::fs::write(folder.join(name), bytes).unwrap();
        folder.join(name)
    };
    let server = &certificates.server;
    let certificate = file("server.pem", server.certificate_pem());
    let key = file("server.key", server.key_pem());
    let authority = file("ca.pem", certificates.authority.certificate_pem());
    let mut listeners = vec![
        ListenerConfig::new()
            .identity_files(&certificate, &key)
            .ca_file(&authority),
    ];
    let mut archive = openssl::pkcs12::Pkcs12::builder();
    archive.pkey(&server.key).cert(&server.certificate);
    // Not with the FIPS provider, which refuses the MAC of the archive.
    if let Ok(archive) = archive.build2("a password") {
        let archive = archive.to_der().unwrap();
        let config = ListenerConfig::new().identity_pkcs12(archive, "a password");
        listeners.push(config.ca_file(&authority));
    }
    for config in listeners {
        let listener = transport::listener::Listener::bind("localhost:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut connection = listener.accept().unwrap();
                let _ = connection.receive();
            });
            let config = certificates.config();
            let connected = transport::tls::TlsTransport::connect("localhost", port, &config);
            assert!(connected.is_ok(), "{:?}", connected.err());
        });
    }
    let nowhere = ListenerConfig::new()
        .identity_files(folder.join("none.pem"), &key)
        .ca_file(&authority);
    assert!(transport::listener::Listener::bind("localhost:0", &nowhere).is_err());
    std::fs::remove_dir_all(folder).unwrap();
}

/// A listener writes its answers as its naming says.
#[test]
fn a_listener_answers_with_its_naming() {
    let certificates = Certificates::new();
    let server = &certificates.server;
    let mut naming = kmipkit::codec::Naming::default();
    naming.hexadecimal_tags = true;
    let config = ListenerConfig::new()
        .identity_pem(server.certificate_pem(), server.key_pem())
        .ca_pem(certificates.authority.certificate_pem())
        .encoding(Encoding::Json)
        .naming(naming);
    let listener = transport::listener::Listener::bind("localhost:0", &config).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut connection = listener.accept().unwrap();
            let asked = connection.receive().unwrap().unwrap();
            let answer = Shared::new(&[Version::V2_1]).exchange(&asked).unwrap();
            connection.reply(&answer).unwrap();
        });
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(Encoding::Json)
            .version(Version::V2_1)
            .connect()
            .unwrap();
        let answer = client.locate().send().unwrap();
        let text = answer.raw_json.text().unwrap();
        assert!(
            text.contains("0x42007B") && !text.contains("ResponseMessage"),
            "{text}"
        );
    });
}

/// A transport of the program that says nothing of itself, and one in a box.
#[test]
fn a_transport_in_a_box_is_the_same() {
    let shared = Shared::new(&[Version::V2_1]);
    assert_eq!(shared.tls_details(), None);
    let boxed: Box<dyn Transport> = Box::new(shared.clone());
    let mut boxed = Box::new(boxed);
    let request = {
        let mut client = Client::over(shared.clone(), Version::V2_1);
        client.locate().send().unwrap();
        let received = shared.0.lock().unwrap().received.clone();
        kmipkit::ttlv::encode(&received[0].encode().unwrap()).unwrap()
    };
    let answer = Transport::exchange(&mut boxed, &request).unwrap();
    assert_eq!(answer, shared.clone().exchange(&request).unwrap());
    assert_eq!(shared.0.lock().unwrap().received.len(), 3);
}

#[test]
fn the_answer_of_a_batch_as_it_came() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = servers::serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .version(Version::V2_1)
            .connect()
            .unwrap();
        let locate = client.locate().into_request();
        let mut batch: Batch<'_> = client.batch();
        batch.add(&locate).unwrap();
        let results = batch.send().unwrap();
        assert!(!results.is_empty() && results.len() == 1);
        let (json, xml) = (results.raw_json(), results.raw_xml());
        let (written, other) = match encoding {
            Encoding::Json => (json, xml),
            _ => (xml, json),
        };
        assert!(written.bytes().starts_with(match encoding {
            Encoding::Json => br#"{"tag":"ResponseMessage""#,
            _ => b"<ResponseMessage",
        }));
        assert!(other.bytes().is_empty());
    }
}

#[test]
fn a_credential_is_taken_away() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.add_credential(device("a"));
    client.add_credential(device("b"));
    client.locate().send().unwrap();
    assert!(client.remove_credential(&device("a")));
    assert!(!client.remove_credential(&device("a")));
    client.locate().send().unwrap();
    let sent: Vec<Vec<Credential>> = (shared.0.lock().unwrap().received.iter())
        .map(|message| message.header.credentials.clone())
        .collect();
    assert_eq!(sent, [vec![device("a"), device("b")], vec![device("b")]]);
}

/// The options that a call takes from [`CallOptions`] and those it has are the same.
#[test]
fn the_options_of_a_get() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let call = client.get("k");
    let call = call.key_wrap_type(KeyWrapType::AsRegistered);
    let call = call.key_compression(KeyCompressionType::EcPublicKeyTypeUncompressed);
    let request = call.into_request();
    assert_eq!(
        request.key_wrap_type,
        Some(KeyWrapType::AsRegistered.into())
    );
    assert_eq!(
        request.key_compression_type,
        Some(KeyCompressionType::EcPublicKeyTypeUncompressed.into())
    );
    // What a vendor adds to a message goes with the request.
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let extension = MessageExtension {
        vendor_identification: "acme".into(),
        criticality_indicator: false,
        vendor_extension: Vec::new(),
    };
    let locate = client.locate().into_request();
    let options = CallOptions::new().message_extension(extension.clone());
    client.send_with(&locate, &options).unwrap();
    let sent = shared.0.lock().unwrap().received[0].batch_items[0]
        .message_extensions
        .clone();
    assert_eq!(sent, [extension]);
    let options = CallOptions::new().tag_names(TagNames::Hexadecimal);
    let settings = CallOptions::new()
        .settings(kmipkit::client::Settings::new().tag_names(TagNames::Hexadecimal));
    assert_eq!(format!("{options:?}"), format!("{settings:?}"));
}

/// Each method of `WithAttributes` adds the attribute of its name, with its value.
#[test]
fn each_attribute_has_a_method_that_adds_it() {
    let mut names = std::collections::BTreeSet::new();
    macro_rules! adds {
        ($value:expr => $($attribute:ident $method:ident)*) => {$(
            let added = Vec::new().$method($value);
            assert_eq!(added, [Attribute::$attribute($value.into())], stringify!($method));
            names.insert(stringify!($attribute));
        )*};
    }
    adds!(1_700_000_000_i64 =>
        ActivationDate activation_date ArchiveDate archive_date CompromiseDate
        compromise_date CompromiseOccurrenceDate compromise_occurrence_date CertifyCounter
        certify_counter DecryptCounter decrypt_counter EncryptCounter encrypt_counter
        SignCounter sign_counter SignatureVerifyCounter signature_verify_counter
        DeactivationDate deactivation_date DestroyDate destroy_date InitialDate initial_date
        LastChangeDate last_change_date OriginalCreationDate original_creation_date
        ProcessStartDate process_start_date ProtectStopDate protect_stop_date RotateDate
        rotate_date);
    adds!(true =>
        AlwaysSensitive always_sensitive Extractable extractable Fresh fresh KeyValuePresent
        key_value_present NeverExtractable never_extractable QuantumSafe quantum_safe
        RotateAutomatic rotate_automatic RotateLatest rotate_latest Sensitive sensitive);
    adds!("a text" =>
        CertificateSubjectCn certificate_subject_cn CertificateSubjectO
        certificate_subject_o CertificateSubjectOu certificate_subject_ou
        CertificateSubjectEmail certificate_subject_email CertificateSubjectC
        certificate_subject_c CertificateSubjectSt certificate_subject_st
        CertificateSubjectL certificate_subject_l CertificateSubjectUid
        certificate_subject_uid CertificateSubjectSerialNumber
        certificate_subject_serial_number CertificateSubjectTitle certificate_subject_title
        CertificateSubjectDc certificate_subject_dc CertificateSubjectDnQualifier
        certificate_subject_dn_qualifier CertificateSubjectDn certificate_subject_dn
        CertificateIssuerCn certificate_issuer_cn CertificateIssuerO certificate_issuer_o
        CertificateIssuerOu certificate_issuer_ou CertificateIssuerEmail
        certificate_issuer_email CertificateIssuerC certificate_issuer_c CertificateIssuerSt
        certificate_issuer_st CertificateIssuerL certificate_issuer_l CertificateIssuerUid
        certificate_issuer_uid CertificateIssuerSerialNumber
        certificate_issuer_serial_number CertificateIssuerTitle certificate_issuer_title
        CertificateIssuerDc certificate_issuer_dc CertificateIssuerDnQualifier
        certificate_issuer_dn_qualifier CertificateIssuerDn certificate_issuer_dn Comment
        comment ContactInformation contact_information Description description ObjectGroup
        object_group Pkcs12FriendlyName pkcs12_friendly_name);
    adds!(Enumerated::from_value(1) =>
        CertificateType certificate_type CredentialType credential_type
        CryptographicAlgorithm cryptographic_algorithm DigitalSignatureAlgorithm
        digital_signature_algorithm KeyFormatType key_format_type NistKeyType nist_key_type
        ObjectClass object_class ObjectType object_type ProtectionLevel protection_level
        SplitKeyPolynomial split_key_polynomial SplitKeyMethod split_key_method State state);
    adds!(7 =>
        CertificateLength certificate_length CryptographicLength cryptographic_length
        KeyPartIdentifier key_part_identifier NistSecurityCategory nist_security_category
        RotateGeneration rotate_generation SplitKeyParts split_key_parts SplitKeyThreshold
        split_key_threshold);
    adds!(9_u32 =>
        LeaseTime lease_time OpaqueDataType opaque_data_type ProtectionPeriod
        protection_period RotateInterval rotate_interval RotateOffset rotate_offset);
    adds!("an-id" =>
        CertificateLink certificate_link CertificateRequestLink certificate_request_link
        ChildLink child_link CredentialLink credential_link DerivationObjectLink
        derivation_object_link DerivedObjectLink derived_object_link GroupLink group_link
        JoinedSplitKeyPartsLink joined_split_key_parts_link NextLink next_link ParentLink
        parent_link PasswordLink password_link Pkcs12CertificateLink pkcs12_certificate_link
        Pkcs12PasswordLink pkcs12_password_link PreviousLink previous_link PrivateKeyLink
        private_key_link PublicKeyLink public_key_link ReplacedObjectLink
        replaced_object_link ReplacementObjectLink replacement_object_link SplitKeyBaseLink
        split_key_base_link WrappingKeyLink wrapping_key_link UniqueIdentifier
        unique_identifier);
    adds!(*b"bytes" =>
        OtpCounter otp_counter ShortUniqueIdentifier short_unique_identifier);
    assert_eq!(names.len(), 104);
}

/// Each method of `CryptographicParameters` sets the field of its name, and no other.
#[test]
fn each_cryptographic_parameter_has_a_method_that_sets_it() {
    macro_rules! sets {
        ($value:expr => $($field:ident)*) => {$(
            let mut by_hand = CryptographicParameters::default();
            by_hand.$field = Some($value.into());
            assert_eq!(CryptographicParameters::default().$field($value), by_hand);
            assert_ne!(CryptographicParameters::default(), by_hand);
        )*};
    }
    sets!(Enumerated::from_value(1) =>
        block_cipher_mode padding_method hashing_algorithm key_role_type
        digital_signature_algorithm cryptographic_algorithm mask_generator
        mask_generator_hashing_algorithm kem_algorithm);
    sets!(true =>
        random_iv deterministic internal external_mu);
    sets!(7 =>
        iv_length tag_length fixed_field_length invocation_field_length counter_length
        initial_counter_value salt_length trailer_field);
    sets!(*b"bytes" =>
        p_source context_string input_key_material random);
}

/// The level that the environment names: a process of its own, whose environment is its own.
#[test]
fn the_level_of_the_logs_is_that_of_the_environment() {
    if let Ok(wanted) = std::env::var("KMIPKIT_TEST_LEVEL") {
        let level = kmipkit::logging::env_level();
        assert_eq!(format!("{level:?}"), wanted);
        return;
    }
    let program = std::env::current_exe().unwrap();
    for (set, level) in [
        (Some("debug"), "Some(Debug)"),
        (Some(" WARNING "), "Some(Warn)"),
        (Some("loud"), "None"),
        (None, "None"),
    ] {
        let mut child = std::process::Command::new(&program);
        child
            .args([
                "--exact",
                "the_level_of_the_logs_is_that_of_the_environment",
            ])
            .env("KMIPKIT_TEST_LEVEL", level)
            .env_remove("KMIPKIT_LOG");
        if let Some(set) = set {
            child.env("KMIPKIT_LOG", set);
        }
        let ended = child.output().unwrap();
        assert!(ended.status.success(), "{set:?}: {ended:?}");
    }
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use kmipkit::aio::{AsyncTransport, Client, Exchange};
    use kmipkit::client::Event;
    use kmipkit::codec::Naming;
    use kmipkit::protocol::operations::{KeyWrappingSpecification, LeaseTime};
    use kmipkit::spec::{BlockCipherMode, KeyFormatType, WrappingMethod};
    use kmipkit::transport::Received;
    use kmipkit::transport::aio::AsyncTlsTransport;

    use super::*;

    /// A transport that has only what one must have.
    struct Least(Shared);

    impl AsyncTransport for Least {
        fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
            let answer = self.0.exchange_keeping_text(request);
            Box::pin(async move { answer })
        }
    }

    #[tokio::test]
    async fn a_transport_has_defaults_for_the_rest() {
        let shared = Shared::new(&[Version::V2_1]);
        let mut transport = Least(shared.clone());
        transport.limit_next_exchange(Some(Duration::from_secs(1)));
        assert_eq!(transport.encoding(), None);
        assert_eq!(transport.exchange_timeout(), Some(Duration::from_secs(120)));
        let mut client = Client::over(shared_least(&shared), Version::V2_1);
        client.locate().send().await.unwrap();
        let request = shared.0.lock().unwrap().received[0].encode().unwrap();
        let request = kmipkit::ttlv::encode(&request).unwrap();
        // The naming is of JSON and XML: over TTLV, the answer is the same.
        let named: Received = transport
            .exchange_naming(&request, &Naming::default())
            .await
            .unwrap();
        let plain = transport.exchange_keeping_text(&request).await.unwrap();
        assert_eq!(named.ttlv, plain.ttlv);
        transport.close().await;
    }

    fn shared_least(shared: &Shared) -> Least {
        Least(shared.clone())
    }

    #[tokio::test]
    async fn an_open_client_is_changed() {
        let shared = Shared::new(&[Version::V2_1]);
        let mut client = Client::over(Least(shared.clone()), Version::V2_1);
        client.add_credential(device("a"));
        assert!(client.remove_credential(&device("a")));
        assert!(!client.remove_credential(&device("a")));
        let told = Arc::<Mutex<Vec<String>>>::default();
        let keep = Arc::clone(&told);
        client.set_trace(move |event: &Event| keep.lock().unwrap().push(event.to_string()));
        client.locate().send().await.unwrap();
        assert!(told.lock().unwrap()[0].contains("Locate"));
        client.clear_trace();
        let before = told.lock().unwrap().len();
        client.locate().send().await.unwrap();
        assert_eq!(told.lock().unwrap().len(), before);
        let received = shared.0.lock().unwrap().received.clone();
        assert!(received.iter().all(|m| m.header.credentials.is_empty()));

        let destroy = DestroyRequest {
            unique_identifier: Some("the-key".into()),
        };
        let shown = client.preview_request(&destroy, &CallOptions::new());
        assert!(shown.unwrap().contains("the-key"));
        assert_eq!(shared.0.lock().unwrap().received.len(), received.len());
    }

    /// The options of the calls of both clients write the same request.
    #[tokio::test]
    async fn the_options_of_the_calls_are_those_of_the_blocking_client() {
        let shared = Shared::new(&[Version::V2_1]);
        let mut now = kmipkit::Client::over(shared.clone(), Version::V2_1);
        let mut later = Client::over(Least(shared), Version::V2_1);
        let parameters = || CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
            ..Default::default()
        };
        let wrapped = || KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: None,
            mac_signature_key_information: None,
            attribute_names: vec!["Name".into()],
            encoding_option: None,
        };
        macro_rules! same {
            ($client:ident => $call:expr) => {{
                let one = {
                    let $client = &mut now;
                    $call.into_request()
                };
                let other = {
                    let $client = &mut later;
                    $call.into_request()
                };
                assert_eq!(one, other);
                one
            }};
        }
        let part =
            same!(client => client.encrypt("k", *b"a").parameters(parameters()).first_part());
        assert_eq!(part.init_indicator, Some(true));
        assert_eq!(part.cryptographic_parameters, Some(parameters()));
        let part = same!(client => client.sign("k", *b"a").next_part([7]).last_part());
        assert_eq!(part.correlation_value, Some(vec![7]));
        assert_eq!(part.final_indicator, Some(true));
        let get = same!(client => client.get("k").key_format(KeyFormatType::Raw)
            .key_wrap_type(KeyWrapType::NotWrapped)
            .key_compression(KeyCompressionType::EcPublicKeyTypeUncompressed)
            .wrapped_with(wrapped()));
        assert_eq!(get.key_format_type, Some(KeyFormatType::Raw.into()));
        assert_eq!(get.key_wrapping_specification, Some(wrapped()));
        let login =
            same!(client => client.login().lease_time(LeaseTime::Interval(5)).request_count(2));
        assert_eq!(login.request_count, Some(2));
        assert_eq!(login.lease_time, Some(LeaseTime::Interval(5)));
        let made = same!(client => client.create_aes_key(128, KeyPurpose::Encrypt).unwrap()
            .attribute(Attribute::Comment("a".into())));
        assert_eq!(made.attributes.len(), 4);
    }

    #[tokio::test]
    async fn the_cipher_suite_of_a_connection() {
        let certificates = Certificates::new();
        let server = servers::serve(&certificates, 0);
        let config = certificates.config();
        let transport = AsyncTlsTransport::connect("localhost", server.port, &config);
        let transport = transport.await.unwrap();
        let suite = transport.cipher_suite().unwrap();
        assert!(suite.starts_with("TLS_"), "{suite}");
        assert_eq!(transport.details().cipher_suite.as_deref(), Some(suite));
    }
}

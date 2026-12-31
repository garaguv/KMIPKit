//! The fluent calls: every client-to-server operation has one, each sends
//! the operation it names, and the client understands asynchronous results.

mod fake;

use std::collections::BTreeSet;

use fake::Shared;
use kmipkit::client::{MaskNames, Sent, Settings, UnreadableAttributes, WithAttributes};
use kmipkit::protocol::attributes::{
    Attribute, CryptographicParameters, Name, RevocationReason, VendorAttribute,
};
use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, PasswordCredential};
use kmipkit::protocol::operations::{
    AdjustmentValue, CreateResponse, DerivationParameters, GetAttributesRequest, KeyPurpose,
    LeaseTime, Payload, Response, Rights,
};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{
    AdjustmentType, CredentialType, CryptographicAlgorithm, CryptographicUsageMask,
    DerivationMethod, EndpointRole, Enumeration, InteropFunction, ObjectType, Operation,
    QueryFunction, ResultReason, ResultStatus, RevocationReasonCode, SplitKeyMethod, Tag,
    TicketType,
};
use kmipkit::transport::tls::TlsDetails;
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};

/// Sends one call of every kind, ignoring the answers: with a blocking
/// client, or with an asynchronous one and `.await`.
macro_rules! call_everything {
    ($client:ident $($wait:tt)*) => {{
        let key = || {
            ManagedObject::SymmetricKey(KeyBlock::raw(vec![7; 16], CryptographicAlgorithm::Aes, 128))
        };
        let parameters = CryptographicParameters::default;
        let ticket = Ticket {
            ticket_type: TicketType::Login.into(),
            ticket_value: vec![1].into(),
        };
        let reason = RevocationReason {
            code: RevocationReasonCode::KeyCompromise.into(),
            message: None,
        };
        let sign = CryptographicUsageMask::SIGN;
        let verify = CryptographicUsageMask::VERIFY;

        // Objects.
        let _ = $client.create_aes_key(128, KeyPurpose::Encrypt).unwrap().name("k").usage(sign).send()$($wait)*;
        let _ = $client
            .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign).unwrap()
            .usage(sign, verify)
            .send()$($wait)*;
        let _ = $client.register(key()).name("k").usage(sign).send()$($wait)*;
        let _ = $client.import("id", key()).replace_existing().send()$($wait)*;
        let _ = $client.get("id").send()$($wait)*;
        let _ = $client.export("id").send()$($wait)*;
        let _ = $client
            .locate()
            .maximum_items(5)
            .offset_items(1)
            .name("k")
            .send()$($wait)*;
        let _ = $client.check("id").usage(sign).send()$($wait)*;
        let _ = $client.get_usage_allocation("id", 10).send()$($wait)*;
        let _ = $client.activate("id").send()$($wait)*;
        let _ = $client.revoke("id", reason).compromised_at(1).send()$($wait)*;
        let _ = $client.deactivate("id").send()$($wait)*;
        let _ = $client.destroy("id").send()$($wait)*;
        let _ = $client.obliterate("id").send()$($wait)*;
        let _ = $client.archive("id").send()$($wait)*;
        let _ = $client.recover("id").send()$($wait)*;
        let _ = $client.obtain_lease("id").send()$($wait)*;
        let _ = $client.re_key("id").name("k2").send()$($wait)*;
        let _ = $client.re_key_key_pair("id").send()$($wait)*;
        let _ = $client.certify("id").send()$($wait)*;
        let _ = $client.re_certify("id").send()$($wait)*;
        let _ = $client
            .derive_key(
                ObjectType::SymmetricKey,
                "id",
                DerivationMethod::Hash,
                DerivationParameters::default(),
            )
            .attribute(Attribute::CryptographicLength(128))
            .send()$($wait)*;
        let _ = $client
            .create_split_key(3, 2, SplitKeyMethod::Xor)
            .of("id")
            .send()$($wait)*;
        let _ = $client
            .join_split_key(ObjectType::SymmetricKey, ["a", "b"])
            .send()$($wait)*;
        let _ = $client
            .validate()
            .with(|r| r.unique_identifiers.push("id".into()))
            .send()$($wait)*;
        let _ = $client.re_provision().send()$($wait)*;
        let _ = $client.create_user().name("ana").send()$($wait)*;
        let _ = $client.create_group().name("admins").send()$($wait)*;
        let _ = $client
            .create_credential(
                CredentialType::UsernameAndPassword,
                ManagedObject::PasswordCredential(PasswordCredential {
                    password: Some("hunter2".into()),
                    password_salt: None,
                    password_salt_algorithm: None,
                    salted_password: None,
                    iteration_count: None,
                }),
            )
            .send()$($wait)*;

        // Attributes.
        let _ = $client.get_attributes("id").attribute(Tag::State).send()$($wait)*;
        let _ = $client.get_attribute_list("id").send()$($wait)*;
        let length = || Attribute::CryptographicLength(128);
        let _ = $client.add_attribute("id", length()).send()$($wait)*;
        let _ = $client.set_attribute("id", length()).send()$($wait)*;
        let _ = $client
            .modify_attribute("id", length())
            .replacing(length())
            .send()$($wait)*;
        let _ = $client.delete_attribute("id", Tag::Name).send()$($wait)*;
        let _ = $client
            .adjust_attribute("id", Tag::CryptographicLength, AdjustmentType::Increment)
            .by(AdjustmentValue::Integer(8))
            .send()$($wait)*;

        // Cryptography.
        let data = &b"data"[..];
        let _ = $client
            .encrypt("id", data)
            .parameters(parameters())
            .iv([0; 12])
            .additional_data([1])
            .send()$($wait)*;
        let _ = $client
            .decrypt("id", data)
            .iv([0; 12])
            .additional_data([1])
            .tag([2])
            .send()$($wait)*;
        let _ = $client.sign("id", data).first_part().send()$($wait)*;
        let _ = $client
            .signature_verify("id", data, [3])
            .next_part([9])
            .last_part()
            .send()$($wait)*;
        let _ = $client.mac("id", data).send()$($wait)*;
        let _ = $client.mac_verify("id", data, [4]).send()$($wait)*;
        let _ = $client.hash(parameters(), data).send()$($wait)*;
        let _ = $client.rng_retrieve(16).send()$($wait)*;
        let _ = $client.rng_seed([5]).send()$($wait)*;
        let _ = $client.encapsulate("id").send()$($wait)*;
        let _ = $client.decapsulate("id", [6]).send()$($wait)*;

        // The server.
        let _ = $client.discover_versions().send()$($wait)*;
        let _ = $client.query([QueryFunction::QueryOperations]).send()$($wait)*;
        let _ = $client.ping().send()$($wait)*;
        let _ = $client.log("hello").send()$($wait)*;
        let _ = $client
            .login()
            .lease_time(LeaseTime::Interval(60))
            .request_count(3)
            .send()$($wait)*;
        let _ = $client.delegated_login(Rights::default()).send()$($wait)*;
        let _ = $client.logout(ticket).send()$($wait)*;
        let _ = $client.set_defaults(None).send()$($wait)*;
        let _ = $client.set_constraints(None).send()$($wait)*;
        let _ = $client.get_constraints().send()$($wait)*;
        let _ = $client.set_endpoint_role(EndpointRole::Server).send()$($wait)*;
        let _ = $client.pkcs11(1).input([0]).correlation_value([1]).send()$($wait)*;
        let _ = $client.interop(InteropFunction::Begin, "TC-1").send()$($wait)*;
        let _ = $client.poll([1]).send()$($wait)*;
        let _ = $client.cancel([1]).send()$($wait)*;
        let _ = $client.process([1]).send()$($wait)*;
        let _ = $client.query_asynchronous_requests().send()$($wait)*;
    }};
}

#[test]
fn every_client_to_server_operation_has_a_call() {
    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        call_everything!(client);

        // What reached the server: the calls of operations the version lacks
        // fail before sending.
        let server = shared.0.lock().unwrap();
        let sent: BTreeSet<u32> = server
            .received
            .iter()
            .map(|message| message.batch_items[0].operation.value())
            .collect();
        // Notify and Put are only sent by servers.
        let expected: BTreeSet<u32> = Operation::ENTRIES
            .iter()
            .filter(|entry| entry.versions.contains(version))
            .filter(|entry| !matches!(entry.item, Operation::Notify | Operation::Put))
            .map(|entry| entry.value)
            .collect();
        let name = |value: &u32| {
            let entry = Operation::ENTRIES
                .iter()
                .find(|entry| entry.value == *value);
            entry.map_or("?", |entry| entry.name)
        };
        let missing: Vec<_> = expected.difference(&sent).map(name).collect();
        let extra: Vec<_> = sent.difference(&expected).map(name).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "{version}: missing {missing:?}, extra {extra:?}"
        );
    }
}

/// The fake server as a transport of the asynchronous client.
#[cfg(feature = "tokio")]
impl kmipkit::aio::AsyncTransport for Shared {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        let ttlv = self.0.lock().unwrap().handle(request);
        Box::pin(async { Ok(transport::Received { ttlv, text: None }) })
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn every_call_of_the_asynchronous_client_sends_what_the_blocking_one_does() {
    for &version in Version::ALL {
        let (blocking, asynchronous) = (Shared::new(&[version]), Shared::new(&[version]));
        let mut client = Client::over(blocking.clone(), version);
        call_everything!(client);
        let mut client = kmipkit::aio::Client::over(asynchronous.clone(), version);
        call_everything!(client.await);
        let (blocking, asynchronous) = (blocking.0.lock().unwrap(), asynchronous.0.lock().unwrap());
        assert!(blocking.received.len() >= 50);
        assert_eq!(asynchronous.received, blocking.received, "{version}");
    }
}

/// A transport that answers every request with the same bytes.
struct Canned(Vec<u8>);

impl Transport for Canned {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.clone())
    }
}

fn response(version: Version, item: ResponseBatchItem) -> Vec<u8> {
    let message = ResponseMessage {
        header: ResponseHeader::new(version, 0),
        batch_items: vec![item],
    };
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

/// A transport that answers with the same bytes, and says that it carries TTLV and its TLS.
struct SaysTtlv(Vec<u8>);

impl Transport for SaysTtlv {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.clone())
    }

    fn encoding(&self) -> Option<Encoding> {
        Some(Encoding::Ttlv)
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        Some(TlsDetails::new("TLSv1.3"))
    }
}

#[test]
fn a_transport_that_says_its_encoding_gets_hints_that_fit_it() {
    let version = Version::V2_1;
    let refused = ResponseBatchItem {
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(ResultReason::UnknownEnumeration.into()),
        result_message: Some("Invalid value for integer hex String: Encrypt|Decrypt".into()),
        payload: None,
        ..ResponseBatchItem::success(Operation::Create, vec![])
    };
    // Over TTLV a mask is a number: the hint is about the values.
    let mut client = Client::over(SaysTtlv(response(version, refused.clone())), version);
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    let Error::Server {
        sent: Some(sent), ..
    } = &error
    else {
        panic!("the refusal says how the request was written: {error:?}");
    };
    assert_eq!(sent.encoding, Some(Encoding::Ttlv));
    let hint = error.hint().unwrap();
    assert!(hint.contains("check the values given"), "{hint}");
    assert!(!hint.contains("mask_names"), "{hint}");

    // A transport that does not say: the hint covers both cases.
    let mut client = Client::over(Canned(response(version, refused)), version);
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Server { sent: None, .. }));
}

#[test]
fn a_pending_result_gives_the_value_to_poll_with() {
    let version = Version::V2_1;
    let mut pending = ResponseBatchItem::success(Operation::Create, vec![]);
    pending.result_status = ResultStatus::OperationPending.into();
    pending.asynchronous_correlation_value = Some(vec![0xAB]);
    pending.payload = None;

    let mut client = Client::over(Canned(response(version, pending)), version);
    match client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
    {
        Err(Error::Pending(correlation_value)) => assert_eq!(correlation_value, [0xAB]),
        other => panic!("{other:?}"),
    }
}

/// It may still be done, and nothing says how to ask: it is not a refusal, after
/// which a program could ask again.
#[test]
fn a_pending_result_without_its_value_is_not_a_refusal() {
    let version = Version::V2_1;
    let mut pending = ResponseBatchItem::success(Operation::Create, vec![]);
    pending.result_status = ResultStatus::OperationPending.into();
    pending.payload = None;
    let mut client = Client::over(Canned(response(version, pending)), version);
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{error}");
    assert!(!error.nothing_was_sent() && !error.is_server());
    assert!(
        error.to_string().contains("Asynchronous Correlation Value"),
        "{error}"
    );
}

#[test]
fn poll_returns_the_response_of_the_operation_polled() {
    let version = Version::V2_1;
    let created = CreateResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: "id-1".into(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    };
    // The server answers a Poll with the batch item of the Create.
    let item = ResponseBatchItem::success(Operation::Create, created.encode(version).unwrap());
    let mut client = Client::over(Canned(response(version, item)), version);

    let polled = client.poll([0xAB]).send().unwrap();
    assert_eq!(polled.payload::<CreateResponse>(version).unwrap(), created);
    let whole: CreateResponse = polled.response(version).unwrap();
    assert_eq!(whole.raw_ttlv.bytes(), polled.raw_ttlv.bytes());
    assert!(!whole.raw_ttlv.is_empty());
    assert_eq!(whole, created);
    // KMIP 3.0 writes an identifier in another way.
    assert!(polled.response::<CreateResponse>(Version::V3_0).is_err());
}

#[test]
fn unreadable_attributes_fail_unless_kept() {
    let version = Version::V2_0;
    // As a server that does not follow KMIP may answer: an attribute with
    // the wrong type, and one that KMIP 2.0 does not have.
    let short_id = Ttlv::new(Tag::ShortUniqueIdentifier, Value::TextString("ab12".into()));
    let later = Ttlv::new(Tag::RotateGeneration, Value::Integer(1));
    let good = Attribute::CryptographicLength(256);
    let attributes = Ttlv::structure(
        Tag::Attributes,
        vec![
            short_id.clone(),
            good.encode(version).unwrap(),
            later.clone(),
        ],
    );
    let id = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id-1".into()));
    let item = ResponseBatchItem::success(Operation::GetAttributes, vec![id, attributes]);
    let bytes = response(version, item);

    // By default the response is not valid KMIP, and reading it fails.
    let mut client = Client::over(Canned(bytes.clone()), version);
    // The error says which attributes, and its hint what to do.
    match client.get_attributes("id-1").send() {
        Err(error @ Error::UnreadableAttributes { .. }) => {
            let text = error.to_string();
            assert!(
                text.contains("Short Unique Identifier, Rotate Generation"),
                "{text}"
            );
            assert!(error.hint().unwrap().contains("UnreadableAttributes::Keep"));
        }
        other => panic!("{other:?}"),
    }

    // Told to for one call, the client reads what it can for that call.
    let read = client
        .get_attributes("id-1")
        .unreadable_attributes(UnreadableAttributes::Keep)
        .send()
        .unwrap();
    assert_eq!(read.attributes, std::slice::from_ref(&good));
    assert!(
        client.get_attributes("id-1").send().is_err(),
        "only that call"
    );

    // Told to, the client reads what it can and keeps the rest as it came.
    client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
    let read = client.get_attributes("id-1").send().unwrap();
    assert_eq!(read.attributes, std::slice::from_ref(&good));
    assert_eq!(read.unread_attributes, [short_id.clone(), later.clone()]);
    assert_eq!(read.unread_attributes(), read.unread_attributes);

    // In a batch too.
    let mut batch = client.batch();
    let request = GetAttributesRequest {
        unique_identifier: Some("id-1".into()),
        attribute_references: Vec::new(),
    };
    let receipt = batch.add(&request).unwrap();
    let results = batch.send().unwrap();
    let read = results.get(&receipt).unwrap();
    assert_eq!(read.attributes, [good]);
    assert_eq!(read.unread_attributes, [short_id, later]);
}

#[test]
fn a_raw_send_gives_the_payload_whole_whatever_the_settings_say() {
    let version = Version::V2_0;
    let short_id = Ttlv::new(Tag::ShortUniqueIdentifier, Value::TextString("ab12".into()));
    let later = Ttlv::new(Tag::RotateGeneration, Value::Integer(1));
    let good = Attribute::CryptographicLength(256).encode(version).unwrap();
    let id = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id-1".into()));
    let attributes = Ttlv::structure(
        Tag::Attributes,
        vec![short_id.clone(), good.clone(), later.clone()],
    );
    let fields = vec![id, attributes];
    let item = ResponseBatchItem::success(Operation::GetAttributes, fields.clone());
    let request = GetAttributesRequest {
        unique_identifier: Some("id-1".into()),
        attribute_references: Vec::new(),
    };
    let whole = Ttlv::structure(Tag::ResponsePayload, fields);

    // The attributes a typed response would set apart are where the server
    // put them: told to keep them by the connection, by the call, or not
    // told at all.
    let mut client = Client::over(Canned(response(version, item.clone())), version);
    let none = kmipkit::client::CallOptions::new();
    assert_eq!(client.send_raw(&request, &none).unwrap(), whole);
    let keep = none
        .clone()
        .unreadable_attributes(UnreadableAttributes::Keep);
    assert_eq!(client.send_raw(&request, &keep).unwrap(), whole);
    client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
    assert_eq!(client.send_raw(&request, &none).unwrap(), whole);
    // A typed send with the same client does set them apart.
    let read = client.send(&request).unwrap();
    assert_eq!(read.unread_attributes, [short_id, later]);

    // A refusal is one, as always.
    let refused = ResponseBatchItem {
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(ResultReason::ItemNotFound.into()),
        result_message: Some("no object id-1".into()),
        payload: None,
        ..item
    };
    let mut client = Client::over(Canned(response(version, refused)), version);
    assert!(matches!(
        client.send_raw(&request, &none),
        Err(Error::Server { .. })
    ));
}

#[test]
fn a_value_of_a_later_version_is_sent_as_given_when_asked() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let later = CryptographicAlgorithm::MlKem768;
    let call = client.locate().cryptographic_algorithm(later);
    assert_eq!(
        call.validate().unwrap_err().kind(),
        ErrorKind::InvalidRequest
    );
    let call = call.values_as_given();
    call.validate().unwrap();
    call.preview().unwrap();
    call.send().unwrap();

    let request = client
        .locate()
        .cryptographic_algorithm(later)
        .into_request();
    assert!(client.batch().add(&request).is_err());
    let mut batch = client.batch().values_as_given();
    let receipt = batch.add(&request).unwrap();
    batch.send().unwrap().get(&receipt).unwrap();
    assert_eq!(shared.0.lock().unwrap().received.len(), 2);
}

#[test]
fn a_call_can_be_checked_and_seen_without_sending_it() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.add_credential(Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("hunter2".into()),
    });

    let key = KeyBlock::raw(vec![0xAB; 32], CryptographicAlgorithm::Aes, 256);
    let call = client
        .register(ManagedObject::SymmetricKey(key))
        .name("backups");
    call.validate().unwrap();
    let preview = call.preview().unwrap();
    for shown in [
        "RequestMessage",
        "ProtocolVersionMinor: 1",
        "Username: ana",
        "Password: (hidden)",
        "Operation: Register",
        "ObjectType: SymmetricKey",
        "backups",
        "KeyMaterial: (32 bytes, hidden)",
    ] {
        assert!(preview.contains(shown), "{shown} is not in:\n{preview}");
    }
    assert!(!preview.contains("hunter2"));
    assert!(!preview.to_uppercase().contains("ABAB"));

    // What KMIP 2.1 does not have is found without a server: finding an
    // object by name is KMIP 3.0.
    let call = client.get(Identifier::Name("backups".into()));
    assert!(matches!(
        call.validate(),
        Err(Error::InvalidRequest(protocol::Error::NotInVersion { .. }))
    ));
    assert!(call.preview().is_err());
    assert!(
        shared.0.lock().unwrap().received.is_empty(),
        "nothing was sent"
    );
}

#[test]
fn errors_say_what_may_fix_them() {
    let server = |reason: ResultReason, message: &str| Error::Server {
        status: ResultStatus::OperationFailed.into(),
        reason: Some(reason.into()),
        message: Some(message.into()),
        sent: None,
    };
    // As Cosmian KMS answers a name it does not read, over JSON.
    let names = server(
        ResultReason::InvalidField,
        "Unknown enumeration value: \"X_509\" for CertificateType",
    );
    let hint = names.hint().unwrap();
    assert!(hint.contains("EnumerationNames::Hexadecimal"), "{hint}");
    // And the profile of the servers that need it.
    assert!(hint.contains("profiles::cosmian_kms(\"5.30.0\")"), "{hint}");
    // A mask written with names, as a server that reads only numbers
    // refuses it.
    let masks = server(
        ResultReason::InvalidMessage,
        "invalid type: string \"Encrypt|Decrypt\", expected i32",
    );
    let hint = masks.hint().unwrap();
    assert!(hint.contains("MaskNames::Number"), "{hint}");
    assert!(hint.contains("ClientBuilder::profile"), "{hint}");
    // As Cosmian KMS 5.30.0 refuses a mask by name in a JSON request.
    let hexadecimal = server(
        ResultReason::InvalidMessage,
        "Invalid value for integer hex String: Encrypt|Decrypt (should start with 0x) at line 1 \
         column 853",
    );
    let hint = hexadecimal.hint().unwrap();
    assert!(hint.contains("MaskNames::Number"), "{hint}");
    assert!(hint.contains("profiles::cosmian_kms(\"5.30.0\")"), "{hint}");
    // A mask of one bit has no `|`: the name of the bit tells.
    let one_bit = server(
        ResultReason::InvalidMessage,
        "Invalid value for integer hex String: Encrypt (should start with 0x) at line 1 column 839",
    );
    assert!(one_bit.hint().unwrap().contains("MaskNames::Number"));
    // A word that is no bit's name is not a mask.
    let other = server(
        ResultReason::InvalidMessage,
        "Invalid value for integer hex String: Encryption (should start with 0x)",
    );
    assert_eq!(other.hint(), None);
    // Permission Denied: who the client is, and also the object's state.
    let denied = server(ResultReason::PermissionDenied, "DENIED");
    let hint = denied.hint().unwrap();
    assert!(hint.contains("identity_files"), "{hint}");
    assert!(hint.contains("Deactivated"), "{hint}");
    assert!(hint.contains("client.get_attributes()"), "{hint}");
    let unknown = server(ResultReason::AuthenticationNotSuccessful, "no");
    assert!(!unknown.hint().unwrap().contains("Deactivated"));
    // Wrong Key Lifecycle State: what each state allows, and Revoke first.
    let state = server(ResultReason::WrongKeyLifecycleState, "DENIED");
    let hint = state.hint().unwrap();
    assert!(hint.contains("client.revoke()"), "{hint}");
    assert!(hint.contains("client.retire()"), "{hint}");
    assert!(hint.contains("Pre-Active"), "{hint}");
    // Certify refused because the subject is not in the server's own
    // structure (Cosmian KMS 5.30.0): the structure, and the profile if the
    // connection has none.
    let certify = "Invalid Request: Certify from Subject: the subject name is not found in the \
                   attributes";
    let hint = server(ResultReason::InvalidField, certify).hint().unwrap();
    assert!(hint.contains("cosmian::CertificateAttributes"), "{hint}");
    assert!(hint.contains("profiles::cosmian_kms(\"5.30.0\")"), "{hint}");
    let profiled = Error::Server {
        status: ResultStatus::OperationFailed.into(),
        reason: Some(ResultReason::InvalidField.into()),
        message: Some(certify.into()),
        sent: Some(Box::new(Sent::new(
            Encoding::Ttlv,
            Settings::new(),
            kmipkit::profiles::cosmian_kms("5.30.0").ok(),
        ))),
    };
    let hint = profiled.hint().unwrap();
    assert!(hint.contains("cosmian::CertificateAttributes"), "{hint}");
    assert!(!hint.contains("profiles::"), "{hint}");
    // Nothing to add to an error that says it all.
    assert_eq!(
        server(ResultReason::InvalidField, "bad length").hint(),
        None
    );
    assert_eq!(Error::NotPerformed.hint(), None);

    // The hint fits how the request was written.
    let profile = kmipkit::profiles::cosmian_kms("5.30.0").unwrap();
    let written = |reason: ResultReason, message: &str, sent: Sent| Error::Server {
        status: ResultStatus::OperationFailed.into(),
        reason: Some(reason.into()),
        message: Some(message.into()),
        sent: Some(Box::new(sent)),
    };
    let unknown =
        "Failed to parse RequestMessage: Unknown enumeration value: 0x00003039 for ObjectType";
    // TTLV has no names: a value the server does not know is the value.
    let ttlv = written(
        ResultReason::UnknownEnumeration,
        unknown,
        Sent::new(Encoding::Ttlv, Settings::new(), Some(profile)),
    );
    let hint = ttlv.hint().unwrap();
    assert!(hint.contains("check the values given"), "{hint}");
    assert!(
        !hint.contains("JSON") && !hint.contains("EnumerationNames"),
        "{hint}"
    );
    assert!(!hint.contains("profile"), "{hint}");
    // JSON without a profile: the setting, and the profiles.
    let mask = "Invalid value for integer hex String: Encrypt|Decrypt (should start with 0x)";
    let json = written(
        ResultReason::InvalidMessage,
        mask,
        Sent::new(Encoding::Json, Settings::new(), None),
    );
    let hint = json.hint().unwrap();
    assert!(hint.starts_with("the server may not read masks"), "{hint}");
    assert!(hint.contains("MaskNames::Number"), "{hint}");
    assert!(hint.contains("ClientBuilder::profile"), "{hint}");
    // A connection with the profile, whose call wrote masks by name: the
    // setting alone.
    let overridden = written(
        ResultReason::InvalidMessage,
        mask,
        Sent::new(
            Encoding::Json,
            Settings::new().mask_names(MaskNames::ByName),
            Some(profile),
        ),
    );
    let hint = overridden.hint().unwrap();
    assert!(hint.contains("MaskNames::Number"), "{hint}");
    assert!(!hint.contains("ClientBuilder::profile"), "{hint}");
    let numbers = written(
        ResultReason::InvalidMessage,
        mask,
        Sent::new(
            Encoding::Json,
            Settings::new().mask_names(MaskNames::Number),
            None,
        ),
    );
    // Masks already written as numbers: not the reason. Something else
    // of how JSON was written may be, on a connection without a profile.
    let hint = numbers.hint().unwrap();
    assert!(!hint.contains("MaskNames"), "{hint}");
    assert!(hint.contains("`client.detect_profile()`"), "{hint}");
    // What a server that does not follow KMIP sends points at the profiles
    // too.
    let unreadable = Error::UnreadableAttributes {
        attributes: Vec::new(),
        error: protocol::Error::Invalid {
            tag: Tag::ShortUniqueIdentifier.into(),
            reason: "must be a Byte String".into(),
        },
    };
    let hint = unreadable.hint().unwrap();
    assert!(hint.contains("UnreadableAttributes::Keep"), "{hint}");
    assert!(hint.contains("profiles::cosmian_kms(\"5.30.0\")"), "{hint}");

    let handshake = Error::Transport(transport::Error::Handshake("unknown ca".into()));
    assert!(handshake.hint().unwrap().contains("ca_file"));
    let http = Error::Transport(transport::Error::Http("404".into()));
    assert!(http.hint().unwrap().contains("https_path"));
    // A hint is not part of the error's text.
    assert!(!handshake.to_string().contains("ca_file"));

    // A request XML cannot hold, and a response that is not KMIP in its
    // encoding.
    let unwritten = Error::Transport(transport::Error::Encoding(
        "Name: character U+0001 cannot be written in XML".into(),
    ));
    let hint = unwritten.hint().unwrap();
    assert!(hint.contains("not sent") && hint.contains("TTLV"), "{hint}");
    let unread = Error::DecodeText {
        encoding: transport::Encoding::Json,
        error: kmipkit::codec::Error::new(
            "ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType",
            "no enumeration names are known for this tag",
        ),
        answer: None,
    };
    assert_eq!(
        unread.to_string(),
        "KMIPKit: the server's answer is not KMIP in JSON: no enumeration names are known for \
         this tag"
    );
    // Where in the answer is technical detail, apart.
    assert_eq!(
        unread.detail().unwrap(),
        "ResponseMessage/BatchItem/ResponsePayload/OpaqueObject/OpaqueDataType: no \
         enumeration names are known for this tag"
    );
    // The hint says what to do: the raw send to see the answer (in TTLV,
    // since it cannot read this one either), and the profile of a server
    // that writes names of its own.
    let hint = unread.hint().unwrap();
    for what in [
        "Client::send_raw",
        "TTLV",
        "ClientBuilder::profile",
        "profiles::cosmian_kms(\"5.30.0\")",
        "ClientBuilder::encoding",
    ] {
        assert!(hint.contains(what), "{what} in: {hint}");
    }
    let lifted = Error::Transport(transport::Error::DecodeText {
        encoding: transport::Encoding::Xml,
        error: kmipkit::codec::Error::new("ResponseMessage", "x"),
        answer: None,
    });
    assert_eq!(lifted.hint(), Some(hint));

    // An operation the server does not have: the hint does not send the
    // reader back to the same refusal.
    let unsupported = server(ResultReason::OperationNotSupported, "no")
        .hint()
        .unwrap();
    assert!(unsupported.contains("QueryOperations"), "{unsupported}");
    assert!(unsupported.contains("documentation"), "{unsupported}");

    let io = |kind: std::io::ErrorKind| Error::Transport(transport::Error::Io(kind.into()));
    // TTLV spoken to an HTTPS port: the server waits for the rest of an
    // HTTP request, and the client times out.
    let timed_out = io(std::io::ErrorKind::TimedOut).hint().unwrap();
    assert!(timed_out.contains("HTTPS"), "{timed_out}");
    // A server that wants a client certificate may just close the
    // connection after the handshake.
    for kind in [
        std::io::ErrorKind::UnexpectedEof,
        std::io::ErrorKind::ConnectionReset,
    ] {
        let closed = io(kind).hint().unwrap();
        assert!(closed.contains("identity_files"), "{closed}");
    }
    let unknown_host = io(std::io::ErrorKind::NotFound);
    assert!(unknown_host.hint().unwrap().contains("DNS"));
    // Of a transport of the program the kind does not say when it came: only of
    // a connection that this library did not open is it known.
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::TimedOut,
        std::io::ErrorKind::ConnectionReset,
    ] {
        assert!(!io(kind).nothing_was_sent(), "{kind:?}");
    }
}

#[test]
fn attributes_are_given_by_variant_or_by_method_alike() {
    use kmipkit::client::WithAttributes;

    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared, Version::V2_1);
    let aes = CryptographicAlgorithm::Aes;
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;

    // The operation as KMIP defines it, with no shortcut, both ways.
    let by_variant = client
        .create(ObjectType::SymmetricKey)
        .attribute(Attribute::CryptographicAlgorithm(aes.into()))
        .attribute(Attribute::CryptographicLength(256))
        .attribute(Attribute::CryptographicUsageMask(usage))
        .attribute(Attribute::Extractable(false))
        .attribute(Attribute::Comment("backups".into()))
        .attribute(Attribute::ActivationDate(1_800_000_000))
        .into_request();
    let by_method = client
        .create(ObjectType::SymmetricKey)
        .cryptographic_algorithm(aes)
        .cryptographic_length(256)
        .cryptographic_usage_mask(usage)
        .extractable(false)
        .comment("backups")
        .activation_date(1_800_000_000)
        .into_request();
    assert_eq!(by_method, by_variant);

    // The shortcut is the same request, and both ways mix.
    let shortcut = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .usage(usage)
        .extractable(false)
        .attribute(Attribute::Comment("backups".into()))
        .activation_date(1_800_000_000)
        .into_request();
    assert_eq!(shortcut, by_variant);

    // Every call that takes attributes has the methods: those whose list is
    // optional, and the three lists of a key pair (the methods fill the
    // common one).
    let rekeyed = client.re_key("id").sensitive(true).into_request();
    assert_eq!(rekeyed.attributes, Some(vec![Attribute::Sensitive(true)]));
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
        .unwrap()
        .extractable(false)
        .into_request();
    assert_eq!(
        pair.common_attributes.unwrap().last(),
        Some(&Attribute::Extractable(false))
    );
    // Each key of a pair has a name of its own, also with the trait in scope.
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
        .unwrap()
        .name("signing", "verifying")
        .into_request();
    let named = |usage, name: &str| {
        Some(vec![
            Attribute::CryptographicUsageMask(usage),
            Attribute::Name(Name::new(name)),
        ])
    };
    let (sign, verify) = (CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
    assert_eq!(pair.private_key_attributes, named(sign, "signing"));
    assert_eq!(pair.public_key_attributes, named(verify, "verifying"));
    assert_eq!(pair.common_attributes.unwrap().len(), 2);
    let found = client.locate().object_type(ObjectType::SymmetricKey);
    let found = found.name("backups").into_request();
    assert_eq!(found.attributes.len(), 2);

    // A list on its own, for the calls that take one attribute or a list.
    let list = Vec::new().name("backups").sensitive(true);
    assert_eq!(list.len(), 2);
}

#[test]
fn the_test_server_carries_out_the_shortcuts_the_bindings_test() {
    // What the test server of the bindings (crates/kmipkit-test-server)
    // answers besides Create, Get, Get Attributes and Destroy, in every
    // version it speaks.
    for version in [Version::V2_1, Version::V3_0] {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        // Its answer to Get Attributes has one attribute against KMIP.
        client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
        let state = |client: &mut Client, id: &Identifier| {
            let read = client
                .get_attributes(id.clone())
                .attribute(Tag::State)
                .send()
                .unwrap();
            read.attributes
                .iter()
                .find_map(|attribute| match attribute {
                    Attribute::State(state) => state.known(),
                    _ => None,
                })
        };

        let key = KeyBlock::raw(vec![0x5A; 16], CryptographicAlgorithm::Aes, 128);
        let registered = client
            .register(ManagedObject::SymmetricKey(key))
            .name("rust-registered")
            .send()
            .unwrap()
            .unique_identifier;
        let created = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name("rust-created")
            .send()
            .unwrap()
            .unique_identifier;
        let found = client.locate().name("rust-registered").send().unwrap();
        assert_eq!(found.unique_identifiers, vec![registered.clone()]);
        assert_eq!(client.locate().send().unwrap().unique_identifiers.len(), 2);
        assert_eq!(
            client
                .locate()
                .maximum_items(1)
                .offset_items(1)
                .send()
                .unwrap()
                .unique_identifiers,
            vec![created.clone()]
        );

        assert_eq!(
            state(&mut client, &created),
            Some(kmipkit::spec::State::PreActive)
        );
        client.activate(created.clone()).send().unwrap();
        assert_eq!(
            state(&mut client, &created),
            Some(kmipkit::spec::State::Active)
        );

        let encrypted = client
            .encrypt(created.clone(), b"pay 100".to_vec())
            .send()
            .unwrap();
        let ciphertext = encrypted.data.unwrap().to_vec();
        assert_ne!(ciphertext, b"pay 100");
        let decrypted = client.decrypt(created.clone(), ciphertext).send().unwrap();
        assert_eq!(decrypted.data.unwrap().to_vec(), b"pay 100");

        let contact = |text: &str| Attribute::ContactInformation(text.into());
        let contacts = |client: &mut Client| {
            let read = client
                .get_attributes(created.clone())
                .attribute(Tag::ContactInformation)
                .send()
                .unwrap();
            read.attributes
                .into_iter()
                .filter(|a| a.tag().known() == Some(Tag::ContactInformation))
                .collect::<Vec<_>>()
        };
        client
            .add_attribute(created.clone(), contact("a"))
            .send()
            .unwrap();
        client
            .modify_attribute(created.clone(), contact("b"))
            .replacing(contact("a"))
            .send()
            .unwrap();
        assert_eq!(contacts(&mut client), vec![contact("b")]);
        client
            .set_attribute(created.clone(), contact("c"))
            .send()
            .unwrap();
        assert_eq!(contacts(&mut client), vec![contact("c")]);
        client
            .delete_attribute(created.clone(), Tag::ContactInformation)
            .send()
            .unwrap();
        assert!(contacts(&mut client).is_empty());
        assert!(
            client
                .delete_attribute(created.clone(), Tag::ContactInformation)
                .send()
                .is_err()
        );

        // A vendor's attribute, set, asked for, read and deleted by its name.
        let name = ("example", "tier");
        let tier = |client: &mut Client| {
            let read = client
                .get_attributes(created.clone())
                .attribute(name)
                .send()
                .unwrap();
            VendorAttribute::find(&read.attributes, name).cloned()
        };
        client
            .add_attribute(created.clone(), VendorAttribute::new(name, "gold"))
            .send()
            .unwrap();
        assert_eq!(tier(&mut client), Some("gold".into()));
        client
            .delete_attribute(created.clone(), name)
            .send()
            .unwrap();
        assert_eq!(tier(&mut client), None);

        let reason = RevocationReason {
            code: RevocationReasonCode::CessationOfOperation.into(),
            message: None,
        };
        client.revoke(created.clone(), reason).send().unwrap();
        // KMIP 3.0 makes whatever is revoked Compromised.
        assert_eq!(
            state(&mut client, &created),
            Some(if version == Version::V3_0 {
                kmipkit::spec::State::Compromised
            } else {
                kmipkit::spec::State::Deactivated
            })
        );

        // What it does not carry out, it reads and refuses.
        assert!(matches!(
            client.check(created.clone()).send(),
            Err(Error::Server { reason: Some(reason), .. })
                if reason.known() == Some(ResultReason::OperationNotSupported)
        ));
        client.destroy(created).send().unwrap();
        client.destroy(registered).send().unwrap();
        assert_eq!(shared.0.lock().unwrap().stored(), 0);
    }
}

#[test]
fn a_trace_that_is_cleared_is_called_no_more() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&count);
    client.set_trace(move |_| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.clear_trace();
    // Dropped: nothing else has it.
    let before = std::sync::Arc::into_inner(count).unwrap().into_inner();
    assert!(before > 0);
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
}

#[test]
fn retire_revokes_only_an_active_object_then_destroys_it() {
    let server = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(server.clone(), Version::V2_1);
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&sent);
    client.set_trace(move |event| {
        if let kmipkit::client::Event::Request { message } = event {
            seen.lock().unwrap().push(message.clone());
        }
    });
    let operations = |sent: &std::sync::Mutex<Vec<String>>| -> Vec<&'static str> {
        let messages = std::mem::take(&mut *sent.lock().unwrap());
        messages
            .iter()
            .map(|message| {
                ["Get Attributes", "Revoke", "Destroy"]
                    .into_iter()
                    .find(|name| {
                        let written = name.replace(' ', "");
                        message.contains(&format!("Operation: {name}"))
                            || message.contains(&format!("Operation: {written}"))
                    })
                    .unwrap_or("other")
            })
            .collect()
    };
    let reason = || RevocationReason::new(RevocationReasonCode::CessationOfOperation);

    // Pre-Active: read, then destroyed without a Revoke.
    let fresh = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    operations(&sent);
    let destroyed = client.retire(&fresh, reason()).send().unwrap();
    assert_eq!(destroyed.unique_identifier, fresh);
    assert_eq!(operations(&sent), ["Get Attributes", "Destroy"]);

    // Active: read, revoked, destroyed.
    let active = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&active).send().unwrap();
    operations(&sent);
    client.retire(&active, reason()).send().unwrap();
    assert_eq!(operations(&sent), ["Get Attributes", "Revoke", "Destroy"]);

    // A state the program knows: nothing is read.
    let known = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&known).send().unwrap();
    operations(&sent);
    client
        .retire(&known, reason())
        .state(kmipkit::spec::State::Active)
        .send()
        .unwrap();
    assert_eq!(operations(&sent), ["Revoke", "Destroy"]);
    assert_eq!(server.0.lock().unwrap().stored(), 0);
}

/// KMIP 3.0 makes whatever is revoked Compromised, so an object that is not
/// is deactivated.
#[test]
fn retire_deactivates_in_3_0_unless_the_reason_is_a_compromise() {
    let server = Shared::new(&[Version::V3_0]);
    let mut client = Client::over(server.clone(), Version::V3_0);
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&sent);
    client.set_trace(move |event| {
        if let kmipkit::client::Event::Request { message } = event {
            seen.lock().unwrap().push(message.clone());
        }
    });
    let mut retired_with = |reason: RevocationReason| -> Vec<String> {
        let key = client
            .create_aes_key(128, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        client.activate(&key).send().unwrap();
        sent.lock().unwrap().clear();
        client
            .retire(&key, reason)
            .state(kmipkit::spec::State::Active)
            .send()
            .unwrap();
        std::mem::take(&mut *sent.lock().unwrap())
    };

    let superseded = retired_with(RevocationReason::new(RevocationReasonCode::Superseded));
    assert!(
        superseded[0].contains("Operation: Deactivate"),
        "{superseded:?}"
    );
    assert!(superseded[0].contains("Superseded"), "{superseded:?}");
    let told = retired_with(
        RevocationReason::new(RevocationReasonCode::Superseded).message("the 2027 key is here"),
    );
    assert!(told[0].contains("the 2027 key is here"), "{told:?}");
    for code in [
        RevocationReasonCode::KeyCompromise,
        RevocationReasonCode::CaCompromise,
        RevocationReasonCode::AaCompromise,
    ] {
        let revoked = retired_with(RevocationReason::new(code));
        assert!(revoked[0].contains("Operation: Revoke"), "{revoked:?}");
    }
    assert_eq!(server.0.lock().unwrap().stored(), 0);
}

/// A name may pass to another object between two requests: what was read of
/// one object is not done to the other.
#[test]
fn retire_names_the_object_by_the_identifier_it_read() {
    /// Passes the name to `other` once the first request is answered.
    struct Moves(Shared, String, bool);
    impl kmipkit::transport::Transport for Moves {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            let tree = kmipkit::ttlv::decode(request).unwrap();
            let shown = format!("{tree:?}");
            if std::mem::replace(&mut self.2, true) {
                assert!(shown.contains(&self.1), "{shown}");
                assert!(!shown.contains("the-name"), "{shown}");
                return self.0.exchange(request);
            }
            assert!(shown.contains("the-name"), "{shown}");
            // The fake server does not know names: it is asked by identifier.
            let mut message = kmipkit::protocol::message::RequestMessage::decode(&tree).unwrap();
            for field in &mut message.batch_items[0].payload {
                if field.tag == kmipkit::spec::Tag::UniqueIdentifier {
                    field.value = kmipkit::ttlv::Value::Identifier(self.1.as_str().into());
                }
            }
            let request = kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap();
            self.0.exchange(&request)
        }
    }
    let server = Shared::new(&[Version::V3_0]);
    let mut client = Client::over(server.clone(), Version::V3_0);
    let key = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&key).send().unwrap();
    let Identifier::Id(id) = key else { panic!() };
    let mut client = Client::over(Moves(server.clone(), id, false), Version::V3_0);
    client
        .retire(
            Identifier::Name("the-name".into()),
            RevocationReason::new(RevocationReasonCode::Superseded),
        )
        .state(kmipkit::spec::State::Active)
        .send()
        .unwrap();
    assert_eq!(server.0.lock().unwrap().stored(), 0);
}

/// A server of KMIP 3.0 may name its objects by references and take nothing
/// else back; and the answer to a name may be one.
#[test]
fn retire_takes_back_the_reference_the_server_gave() {
    let reason = || RevocationReason::new(RevocationReasonCode::Superseded);
    let server = Shared::new(&[Version::V3_0]);
    server.0.lock().unwrap().refers = true;
    let mut client = Client::over(server.clone(), Version::V3_0);
    for state in [None, Some(kmipkit::spec::State::Active)] {
        let key = client
            .create_aes_key(128, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        assert!(matches!(key, Identifier::Reference(_)));
        client.activate(&key).send().unwrap();
        let mut call = client.retire(&key, reason());
        if let Some(state) = state {
            call = call.state(state);
        }
        assert_eq!(call.send().unwrap().unique_identifier, key);
    }
    assert_eq!(server.0.lock().unwrap().stored(), 0);
}

/// Each request goes in a message of its own: there is no earlier one that a
/// placeholder could name.
#[test]
fn retire_refuses_a_place_in_a_batch_before_it_sends() {
    let server = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(server.clone(), Version::V2_1);
    let sent = server.0.lock().unwrap().received.len();
    for place in [Identifier::placeholder(), Identifier::Index(0)] {
        let error = client
            .retire(
                place,
                RevocationReason::new(RevocationReasonCode::Superseded),
            )
            .state(kmipkit::spec::State::Active)
            .send()
            .unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
        assert!(
            error.to_string().contains("a message of its own"),
            "{error}"
        );
    }
    assert_eq!(server.0.lock().unwrap().received.len(), sent);
}

/// Each method of a call gives the field of its name, and no other: the request is
/// that of the call without it, but for that field.
#[test]
fn a_method_of_a_call_gives_its_field() {
    use kmipkit::protocol::attributes::{DeactivationReason, UsageLimits};
    use kmipkit::protocol::objects::{Certificate, CertificateRequest};
    use kmipkit::protocol::operations::{
        AsynchronousCorrelationValues, AttributeReference, ObjectGroups, Operations,
        ProtocolVersion,
    };
    use kmipkit::spec::{
        CertificateRequestType, CertificateType, DeactivationReasonCode, KeyWrapType,
        ObjectClassMask, ObjectGroupMember, ProtectionStorageMask, PutFunction, SecretDataType,
        StorageStatusMask, UsageLimitsUnit,
    };

    macro_rules! gives {
        ($start:expr, $($method:ident($($given:expr),*))+ => $($field:ident: $value:expr),+) => {{
            let mut expected = $start.into_request();
            $(expected.$field = $value;)+
            let made = $start$(.$method($($given),*))+.into_request();
            assert_eq!(made, expected, "{}", stringify!($($method)+));
        }};
    }
    let shared = Shared::new(&[Version::V3_0]);
    let client = &mut Client::over(shared, Version::V3_0);
    let object = || {
        ManagedObject::SymmetricKey(KeyBlock::raw(vec![7; 16], CryptographicAlgorithm::Aes, 128))
    };
    let comment = |text: &str| Attribute::Comment(text.into());
    let mask = ProtectionStorageMask::SOFTWARE;
    let hardware = ProtectionStorageMask::HARDWARE;
    let pair = CryptographicAlgorithm::Rsa;
    let certificate = || Certificate::new(CertificateType::X509, vec![1]);

    gives!(client.create_aes_key(128, KeyPurpose::Encrypt).unwrap(), protection_storage_masks([mask]) => protection_storage_masks: Some(vec![mask]));
    gives!(client.register(object()), protection_storage_masks([mask]) => protection_storage_masks: Some(vec![mask]));
    gives!(client.re_key("k"), protection_storage_masks([mask]) offset(9) => protection_storage_masks: Some(vec![mask]), offset: Some(9));
    gives!(client.certify("k"), protection_storage_masks([mask]) => protection_storage_masks: Some(vec![mask]));
    gives!(client.certify("k"), certificate_request_type(CertificateRequestType::Pkcs10) certificate_request_value([3]) =>
        certificate_request_type: Some(CertificateRequestType::Pkcs10.into()), certificate_request_value: Some(vec![3]));
    gives!(client.re_certify("k"), protection_storage_masks([mask]) offset(9) => protection_storage_masks: Some(vec![mask]), offset: Some(9));
    gives!(client.re_certify("k"), certificate_request_type(CertificateRequestType::Pkcs10) certificate_request_value([3]) =>
        certificate_request_type: Some(CertificateRequestType::Pkcs10.into()), certificate_request_value: Some(vec![3]));
    gives!(client.re_certify("k"), certificate_request_unique_identifier("csr") => certificate_request_unique_identifier: Some("csr".into()));
    gives!(client.create_split_key(3, 2, SplitKeyMethod::Xor), protection_storage_masks([mask]) prime_field_size([5]) =>
        protection_storage_masks: Some(vec![mask]), prime_field_size: Some(vec![5]));
    gives!(client.join_split_key(ObjectType::SecretData, ["a", "b"]), protection_storage_masks([mask]) secret_data_type(SecretDataType::Seed) =>
        protection_storage_masks: Some(vec![mask]), secret_data_type: Some(SecretDataType::Seed.into()));
    gives!(client.create_key_pair(pair, 2048, KeyPurpose::Sign).unwrap(),
        common_protection_storage_masks([mask]) private_protection_storage_masks([hardware]) public_protection_storage_masks([mask, hardware]) seed(vec![4]) =>
        common_protection_storage_masks: Some(vec![mask]), private_protection_storage_masks: Some(vec![hardware]),
        public_protection_storage_masks: Some(vec![mask, hardware]), seed: Some(vec![4].into()));
    gives!(client.re_key_key_pair("k"),
        common_protection_storage_masks([mask]) private_protection_storage_masks([hardware]) public_protection_storage_masks([mask, hardware]) offset(9) =>
        common_protection_storage_masks: Some(vec![mask]), private_protection_storage_masks: Some(vec![hardware]),
        public_protection_storage_masks: Some(vec![mask, hardware]), offset: Some(9));
    gives!(client.re_key_key_pair("k"), attribute(comment("c")) private_key_attribute(comment("p")) public_key_attribute(comment("q")) =>
        common_attributes: Some(vec![comment("c")]), private_key_attributes: Some(vec![comment("p")]), public_key_attributes: Some(vec![comment("q")]));
    gives!(client.import("k", object()), key_wrap_type(KeyWrapType::AsRegistered) => key_wrap_type: Some(KeyWrapType::AsRegistered.into()));
    gives!(client.locate(), storage_status_mask(StorageStatusMask::ON_LINE_STORAGE) object_group_member(ObjectGroupMember::GroupMemberFresh)
        object_class_mask(ObjectClassMask::USER) => storage_status_mask: Some(StorageStatusMask::ON_LINE_STORAGE),
        object_group_member: Some(ObjectGroupMember::GroupMemberFresh.into()), object_class_mask: Some(ObjectClassMask::USER));
    gives!(client.check("k"), usage_limits_count(5) lease_time(60) => usage_limits_count: Some(5), lease_time: Some(60));
    let why = || DeactivationReason {
        code: DeactivationReasonCode::UsageLimit.into(),
        message: None,
    };
    gives!(client.deactivate("k"), reason(why()) deactivation_date(77) => deactivation_reason: Some(why()), deactivation_date: Some(77));
    let derive = |client: &mut Client| {
        let parameters = DerivationParameters::default();
        client
            .derive_key(
                ObjectType::SymmetricKey,
                "k",
                DerivationMethod::Hmac,
                parameters,
            )
            .into_request()
    };
    let mut expected = derive(client);
    expected.unique_identifiers.extend(["l".into(), "m".into()]);
    let parameters = DerivationParameters::default();
    let made = client.derive_key(
        ObjectType::SymmetricKey,
        "k",
        DerivationMethod::Hmac,
        parameters,
    );
    assert_eq!(
        made.source("l").unique_identifiers(["m"]).into_request(),
        expected
    );
    let request = || CertificateRequest {
        certificate_request_type: CertificateRequestType::Pkcs10.into(),
        certificate_request_value: vec![3],
    };
    gives!(client.re_provision(), certificate_request(request()) => certificate_request: Some(request()));
    gives!(client.re_provision(), certificate(certificate()) => certificate: Some(certificate()));
    gives!(client.validate(), certificate(certificate()) certificates([certificate()]) unique_identifier("a")
        unique_identifiers(["b"]) validity_date(77) => certificates: vec![certificate(), certificate()],
        unique_identifiers: vec!["a".into(), "b".into()], validity_date: Some(77));
    gives!(client.put("k", object()), replacing("old") attribute(comment("c")) => put_function: PutFunction::Replace.into(),
        replaced_unique_identifier: Some("old".into()), attributes: Some(vec![comment("c")]));
    let named = || AttributeReference::from(Tag::Comment);
    gives!(client.notify("k", [comment("c")]), deleted_attribute(Tag::Comment) deleted_attributes([Tag::Comment]) => deleted_attributes: vec![named(), named()]);
    gives!(client.encapsulate("k"), attribute(comment("c")) => attributes: Some(vec![comment("c")]));
    gives!(client.decapsulate("k", vec![1]), attribute(comment("c")) => attributes: Some(vec![comment("c")]));
    gives!(client.get_attributes("k"), attributes([Tag::Comment, Tag::Comment]) => attribute_references: vec![named(), named()]);
    gives!(client.delete_attribute("k", Tag::Comment), current_attribute(comment("c")) => current_attribute: Some(comment("c")));
    gives!(client.sign("k", vec![1]), digested_data([2]) => data: None, digested_data: Some(vec![2]));
    gives!(client.signature_verify("k", vec![1], vec![9]), digested_data([2]) => data: None, digested_data: Some(vec![2]));
    let limits = || UsageLimits {
        total: 5,
        count: None,
        unit: UsageLimitsUnit::Byte.into(),
    };
    gives!(client.login(), usage_limits(limits()) => usage_limits: Some(limits()));
    gives!(client.delegated_login(Rights::default()), usage_limits(limits()) => usage_limits: Some(limits()));
    let version = || ProtocolVersion::from(Version::V2_1);
    gives!(client.discover_versions(), protocol_version(Version::V2_1) protocol_versions([Version::V2_1]) => protocol_versions: vec![version(), version()]);
    let groups = || ObjectGroups {
        groups: vec!["g".into()],
    };
    gives!(client.query([QueryFunction::QueryOperations]), object_groups(groups()) => object_groups: Some(groups()));
    let values = || AsynchronousCorrelationValues {
        values: vec![vec![1]],
    };
    let operations = || Operations {
        operations: vec![Operation::Create.into()],
    };
    gives!(client.query_asynchronous_requests(), asynchronous_correlation_values(values()) operations(operations()) =>
        asynchronous_correlation_values: Some(values()), operations: Some(operations()));
    gives!(client.pkcs11(1), interface("PKCS 11") => interface: Some("PKCS 11".into()));
}

//! The common tests: one for each case of `tests/common/cases.txt`, under the
//! same name in every language (docs/testing.md#the-common-tests).

mod cases;
mod certificates;
mod fake;
mod fips;
mod servers;

use std::fs;
use std::io;

use cases::{hex, rows};
use certificates::Certificates;
use fake::Shared;
use kmipkit::byok::{self, Cloud};
use kmipkit::client::{CallOptions, Event, HeaderFields, Retry, TimeStamp, Verdict};
#[cfg(feature = "profile-files")]
use kmipkit::codec::Naming;
use kmipkit::codec::describe;
use kmipkit::codec::{json, xml};
use kmipkit::envelope::{self, Envelope};
use kmipkit::jws::JwsKey;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    AlternativeName, ApplicationSpecificInformation, Attribute, CryptographicDomainParameters,
    CryptographicParameters, Link, Name, RevocationReason, VendorAttribute, WithAttributes,
};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    MessageExtension, RequestBatchItem, RequestHeader, RequestMessage, ResponseHeader,
    ResponseMessage,
};
use kmipkit::protocol::objects::{
    Certificate, KeyBlock, KeyInformation, ManagedObject, SecretData,
};
use kmipkit::protocol::operations::{
    AdjustmentValue, AttributeReference, CreateRequest, CredentialInformation, DefaultsInformation,
    DerivationParameters, DestroyRequest, DestroyResponse, DiscoverVersionsRequest,
    DiscoverVersionsResponse, EncryptRequest, EncryptResponse, GetRequest, GetResponse, KeyPurpose,
    KeyWrappingSpecification, NotifyRequest, Payload, PutRequest, QueryRequest, QueryResponse,
    RegisterRequest, RegisterResponse, SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit::protocol::{self, Enumerated, Item};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::{
    AdjustmentType, AlternativeNameType, AsynchronousIndicator, AttestationType,
    BatchErrorContinuationOption, CertificateType, CredentialType, CryptographicAlgorithm,
    CryptographicUsageMask, DerivationMethod, EndpointRole, Enumeration, HashingAlgorithm,
    InteropFunction, KeyFormatType, LinkType, Mask, ObjectType, Operation, ProtectionStorageMask,
    QueryFunction, ResultReason, ResultStatus, RevocationReasonCode, SecretDataType,
    SplitKeyMethod, State, Tag, WrappingMethod, value_from_name, value_in_version, value_name,
    value_wire_name, values_of,
};
use kmipkit::tape::{self, TapeFormat};
use kmipkit::transport::tls::TlsDetails;
use kmipkit::transport::{self, Encoding, Responder, Transport, UnreadAnswer};
use kmipkit::ttlv::{self, DecodeErrorKind, Limits, TagId, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use servers::serve;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// A client in memory of KMIP 2.1, and the server it speaks to.
fn in_memory() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V2_1]);
    (Client::over(shared.clone(), Version::V2_1), shared)
}

fn received(shared: &Shared) -> Vec<RequestMessage> {
    shared.0.lock().unwrap().received.clone()
}

fn destroy(id: impl Into<Identifier>) -> DestroyRequest {
    DestroyRequest::default().with(|made| made.unique_identifier = Some(id.into()))
}

/// What an error says, and what each of its causes does.
fn all_it_says(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        said += &format!(": {error}");
        cause = error.source();
    }
    said
}

// Items, structures and requests.

/// The value of a line, by the word of its type.
fn value(kind: &str, value: &str) -> Value {
    let text = |value: &str| String::from_utf8(hex(value)).unwrap();
    match kind {
        "integer" => Value::Integer(value.parse().unwrap()),
        "long" => Value::LongInteger(value.parse().unwrap()),
        "big" => Value::BigInteger(hex(value)),
        "number" => {
            let bytes = value.parse::<i64>().unwrap().to_be_bytes();
            let sign = |two: &&[u8]| matches!(two, [0, 0..=0x7f] | [0xff, 0x80..=0xff]);
            let spare = bytes.windows(2).take_while(sign).count();
            Value::BigInteger(bytes[spare..].to_vec())
        }
        "enumeration" => Value::Enumeration(value.parse().unwrap()),
        "boolean" => Value::Boolean(value == "true"),
        "text" => Value::TextString(text(value)),
        "bytes" => Value::ByteString(hex(value)),
        "date" => Value::DateTime(value.parse().unwrap()),
        "interval" => Value::Interval(value.parse().unwrap()),
        "date-micros" => Value::DateTimeExtended(value.parse().unwrap()),
        "identifier" => Value::Identifier(text(value)),
        "reference" => Value::Reference(text(value)),
        "name-reference" => Value::NameReference(text(value)),
        other => panic!("{other}"),
    }
}

#[test]
fn common_item_written_and_read() {
    for row in rows("item_written_and_read") {
        let bytes = hex(row[2]);
        let made = Ttlv::new(Tag::Comment, value(row[0], row[1]));
        assert_eq!(ttlv::encode(&made).unwrap(), bytes, "{row:?}");
        let read = ttlv::decode(&bytes).unwrap();
        assert!(read == made, "{row:?}");
        assert_eq!(ttlv::encode(&read).unwrap(), bytes, "{row:?}");
    }
}

#[test]
fn common_item_equal_to_another() {
    for row in rows("item_equal_to_another") {
        let one = Ttlv::new(Tag::Comment, value(row[0], row[1]));
        let other = Ttlv::new(Tag::Comment, value(row[2], row[3]));
        assert_eq!(one == other, row[4] == "equal", "{row:?}");
        let within = |item: &Ttlv| Ttlv::structure(Tag::Attributes, vec![item.clone()]);
        let same = within(&one) == within(&other);
        assert_eq!(same, row[4] == "equal", "{row:?}");
    }
}

#[test]
fn common_item_read_within_limits() {
    for row in rows("item_read_within_limits") {
        let mut limits = Limits::default();
        limits.max_message_size = row[1].parse().unwrap();
        limits.max_depth = row[2].parse().unwrap();
        limits.max_message_items = row[3].parse().unwrap();
        let said = match ttlv::decode_with(&hex(row[0]), &limits) {
            Ok(_) => "read".to_string(),
            Err(error) => error.to_string(),
        };
        assert!(said.contains(&row[4].replace('_', " ")), "{row:?}: {said}");
    }
}

#[test]
fn common_item_shown_to_a_person() {
    let shown = |bytes: &[u8]| {
        let text = describe(&ttlv::decode(bytes).unwrap());
        assert!(text.contains("hidden") && !text.contains("s3cr3t"));
        text
    };
    let rows = rows("item_shown_to_a_person");
    for row in &rows {
        shown(&hex(row[0]));
    }
    let nothing = Ttlv::new(Tag::Data, Value::ByteString(Vec::new()));
    let mut items = vec![nothing; 50_000];
    items.push(ttlv::decode(&hex(rows[0][0])).unwrap());
    let long = shown(&ttlv::encode(&Ttlv::structure(Tag::Attributes, items)).unwrap());
    let lines: Vec<&str> = long.lines().collect();
    let left = 50_002 - (lines.len() - 1);
    let last = format!("... (cut at 1 MiB, {left} items not shown whole)");
    assert_eq!(lines.last(), Some(&last.as_str()));
}

#[test]
fn common_respond_to_so_many_items() {
    let request = hex(rows("respond_to_so_many_items")[0][0]);
    for (items, refused) in [(2, true), (0, false)] {
        let mut limits = Limits::default();
        limits.max_message_items = items;
        let answer = s2c::respond_with(&mut Nobody, &request, 0, &limits).message;
        let text = describe(&ttlv::decode(&answer).unwrap());
        assert_eq!(text.contains("item limit"), refused, "{text}");
        assert_eq!(text.contains("OperationFailed"), refused, "{text}");
    }
}

struct Nobody;

impl Handler for Nobody {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        unreachable!()
    }
    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        unreachable!()
    }
}

#[test]
fn common_message_of_too_many_items() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut few = Limits::default();
    few.max_message_items = 2;
    let refused = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .limits(few)
        .connect()
        .unwrap_err();
    assert!(
        matches!(&refused, Error::Decode { error, .. }
            if error.kind == DecodeErrorKind::TooManyItems),
        "{refused:?}"
    );

    /// Gives one request, and keeps what it is answered.
    struct Asked(Option<Vec<u8>>, Limits, mpsc::Sender<Vec<u8>>);
    impl Transport for Asked {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(s2c::respond(&mut Nobody, request, 0).message)
        }
        fn responder(&mut self) -> Option<&mut dyn Responder> {
            Some(self)
        }
    }
    impl Responder for Asked {
        fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
            Ok(self.0.take())
        }
        fn reply(&mut self, response: &[u8]) -> Result<(), transport::Error> {
            self.2.send(response.to_vec()).unwrap();
            Ok(())
        }
        fn limits(&self) -> Limits {
            self.1
        }
    }
    let request = hex(rows("message_of_too_many_items")[0][0]);
    for (limits, refused) in [(few, true), (Limits::default(), false)] {
        let (answered, answers) = mpsc::channel();
        let asked = Asked(Some(request.clone()), limits, answered);
        let mut client = Client::over(asked, Version::V2_1);
        client.serve(&mut Nobody).unwrap();
        let answer = answers.recv().unwrap();
        let says = |text: &[u8]| answer.windows(text.len()).any(|part| part == text);
        assert_eq!(says(b"item limit"), refused);
    }
}

/// The handler of `answers_of_a_handler`: what it does is its word.
/// It counts how many times it is called.
struct Answers(&'static str, usize);

impl Answers {
    /// The extensions of the answer, or that there is none.
    fn asked(&mut self) -> Result<Vec<Ttlv>, Refusal> {
        self.1 += 1;
        match (self.0, self.1) {
            ("refuses", _) | ("once", 2..) => {
                Err(Refusal::new(ResultReason::PermissionDenied, "not now"))
            }
            ("kmip-tag", _) => Ok(vec![Ttlv::new(
                Tag::ApplicationNamespace,
                Value::from("ns"),
            )]),
            _ => Ok(Vec::new()),
        }
    }
}

impl Handler for Answers {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        self.1 += 1;
        Ok(())
    }
    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        let extensions = self.asked()?;
        let mut answer = s2c::default_query(&query, version);
        answer.extensions = extensions;
        match self.0 {
            "other" => answer.vendor_identification = Some("Example".into()),
            "namespaces" => answer.application_namespaces = vec!["ns".into()],
            "defaults" => {
                answer.defaults_information = Some(DefaultsInformation::default());
            }
            "masks" => {
                answer.protection_storage_masks = Some(vec![ProtectionStorageMask::SOFTWARE]);
            }
            "credentials" => {
                answer.credential_information =
                    Some(CredentialInformation::default().with(|made| {
                        made.credential_types = vec![CredentialType::UsernameAndPassword.into()]
                    }));
            }
            _ => {}
        }
        Ok(answer)
    }
    fn on_discover_versions(
        &mut self,
        request: DiscoverVersionsRequest,
        _: Version,
    ) -> Result<DiscoverVersionsResponse, Refusal> {
        let extensions = self.asked()?;
        let mut answer = s2c::default_discover_versions(&request);
        answer.extensions = extensions;
        match self.0 {
            "other" => answer.protocol_versions = vec![Version::V2_1.into()],
            "stranger" => answer.protocol_versions = vec![Version::V3_0.into()],
            _ => {}
        }
        Ok(answer)
    }
    fn on_set_endpoint_role(
        &mut self,
        request: SetEndpointRoleRequest,
        _: Version,
    ) -> Result<SetEndpointRoleResponse, Refusal> {
        let extensions = self.asked()?;
        let mut answer = s2c::default_set_endpoint_role(&request);
        answer.extensions = extensions;
        match self.0 {
            "other" => answer.endpoint_role = EndpointRole::Server.into(),
            "unknown" => answer.endpoint_role = Enumerated::Unknown(0x8000_0001),
            _ => {}
        }
        Ok(answer)
    }
}

#[test]
fn common_answers_of_a_handler() {
    for row in rows("answers_of_a_handler") {
        let mut handler = Answers(row[0], 0);
        let reply = s2c::respond(&mut handler, &hex(row[1]), 1_700_000_000);
        let answer: String = reply.message.iter().map(|b| format!("{b:02x}")).collect();
        let role = format!("{:?}", reply.role).to_lowercase();
        let said = [answer, role, handler.1.to_string()];
        assert_eq!(said, row[2..], "{row:?}");
    }
}

/// What a call of a client over a transport of the program sends.
fn sends(send: impl FnOnce(&mut Client)) -> Vec<u8> {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = Canned(Vec::new(), sent.clone());
    send(&mut Client::over(transport, Version::V2_1));
    let mut sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    sent.remove(0)
}

#[test]
fn common_structure_where_an_item_is_asked() {
    for row in rows("structure_where_an_item_is_asked") {
        let reason = RevocationReason::new(RevocationReasonCode::Superseded)
            .with(|made| made.message = Some("old".into()));
        let sent = sends(|client| match row[0] {
            "get" => {
                let specification =
                    KeyWrappingSpecification::new(WrappingMethod::Encrypt).with(|made| {
                        made.encryption_key_information = Some(KeyInformation::new("kek"))
                    });
                let call = client.get("a-key").key_format(KeyFormatType::Raw);
                call.wrapped_with(specification).send().unwrap_err();
            }
            "revoke" => drop(client.revoke("a-key", reason).send().unwrap_err()),
            "retire" => {
                let call = client.retire("a-key", reason).state(State::Active);
                call.send().unwrap_err();
            }
            "add-attribute" => {
                let name = Attribute::Name(Name::new("b-key"));
                client.add_attribute("a-key", name).send().unwrap_err();
            }
            "create-aes-key-for" => {
                let call = client.create_aes_key(128, KeyPurpose::Encrypt).unwrap();
                let name = Attribute::Name(Name::new("b-key"));
                call.attribute(name).send().unwrap_err();
            }
            "validate" => {
                let certificate = Certificate::new(CertificateType::X509, vec![1, 2]);
                let call = client.validate().certificates([certificate]);
                call.send().unwrap_err();
            }
            _ => {
                client.add_credential(Credential::username_and_password(
                    "user",
                    Some("pass".to_string().into()),
                ));
                client.get("a-key").send().unwrap_err();
            }
        });
        let bytes = hex(row[1]);
        if row[0] == "credential" {
            assert!(sent.windows(bytes.len()).any(|part| part == bytes));
            continue;
        }
        assert!(sent.ends_with(&bytes), "{sent:02x?}");
    }
}

#[test]
fn common_adjustment_of_each_type() {
    for row in rows("adjustment_of_each_type") {
        let amount = match row[0] {
            "integer" => AdjustmentValue::Integer(8),
            "long-integer" => AdjustmentValue::LongInteger(8),
            "big-integer" => AdjustmentValue::BigInteger(vec![1, 0, 0, 0, 0, 0, 0, 0, 0]),
            "interval" => AdjustmentValue::Interval(86_400),
            "date-time" => AdjustmentValue::DateTime(86_400),
            _ => AdjustmentValue::DateTimeExtended(1_000),
        };
        let sent = sends(|client| {
            let call =
                client.adjust_attribute("a-key", Tag::ActivationDate, AdjustmentType::Increment);
            call.by(amount).send().unwrap_err();
        });
        assert!(sent.ends_with(&hex(row[1])), "{sent:02x?}");
    }
}

#[test]
fn common_structure_that_is_registered() {
    let key: Vec<u8> = (0..16).collect();
    let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, 128);
    let sent = sends(|client| {
        let call = client.register(ManagedObject::SymmetricKey(key));
        call.send().unwrap_err();
    });
    let row = &rows("structure_that_is_registered")[0];
    assert!(sent.ends_with(&hex(row[0])), "{sent:02x?}");
}

#[test]
fn common_item_of_pkcs11_by_its_name() {
    for row in rows("item_of_pkcs11_by_its_name") {
        let text = String::from_utf8(hex(row[1])).unwrap();
        let read = match row[0] {
            "xml" => xml::decode(&text),
            _ => json::decode(&text),
        };
        if row[3] == "refused" {
            assert!(read.is_err(), "{text}");
            continue;
        }
        let item = read.unwrap();
        assert_eq!(ttlv::encode(&item).unwrap(), hex(row[2]), "{text}");
        let written = match row[0] {
            "xml" => xml::encode(&item),
            _ => json::encode(&item),
        };
        assert!(written.unwrap().contains(row[3]), "{text}");
    }
}

#[test]
fn common_payload_as_an_item() {
    fn there_and_back<P: Payload>(item: &Ttlv, id: impl Fn(&P) -> Identifier) -> Ttlv {
        let Value::Structure(fields) = &item.value else {
            panic!("not a structure")
        };
        let read = P::decode(fields, Version::V2_1).unwrap();
        assert_eq!(id(&read), "a-key".into());
        Ttlv::structure(
            Tag::from_value(item.tag.raw()).unwrap(),
            read.encode(Version::V2_1).unwrap(),
        )
    }
    let rows = rows("payload_as_an_item");
    for row in &rows {
        let item = ttlv::decode(&hex(row[1])).unwrap();
        let made = match row[0] {
            "get-request" => {
                there_and_back(&item, |r: &GetRequest| r.unique_identifier.clone().unwrap())
            }
            "encrypt-request" => there_and_back(&item, |r: &EncryptRequest| {
                r.unique_identifier.clone().unwrap()
            }),
            "get-response" => there_and_back(&item, |r: &GetResponse| r.unique_identifier.clone()),
            _ => there_and_back(&item, |r: &EncryptResponse| {
                r.unique_identifier.clone().unwrap()
            }),
        };
        assert_eq!(ttlv::encode(&made).unwrap(), hex(row[1]));
    }
    // A payload is given by its fields here: the tag of the item is the program's.
    let first = ttlv::decode(&hex(rows[0][1])).unwrap();
    let Value::Structure(fields) = &first.value else {
        panic!("not a structure")
    };
    assert!(CreateRequest::decode(fields, Version::V2_1).is_err());
    assert!(GetResponse::decode(fields, Version::V2_1).is_err());
    let by_name = GetRequest::default()
        .with(|made| made.unique_identifier = Some(Identifier::Name("a name".into())));
    assert!(matches!(
        by_name.encode(Version::V2_1),
        Err(protocol::Error::NotInVersion { .. })
    ));
}

#[test]
fn common_names_of_the_standard() {
    for row in rows("names_of_the_standard") {
        let name = String::from_utf8(hex(row[1])).unwrap();
        let expected = u32::from_str_radix(row[2], 16).ok();
        if row[0] == "tag" {
            let tag = Tag::from_name(&name).or_else(|| Tag::from_wire_name(&name));
            assert_eq!(tag.map(|tag| tag.value()), expected, "{name}");
            continue;
        }
        let tag = Tag::from_value(u32::from_str_radix(row[0], 16).unwrap()).unwrap();
        assert_eq!(value_from_name(tag, &name), expected, "{name}");
        if let Some(value) = expected {
            for &version in Version::ALL {
                let has = row[3].split(',').any(|each| each == version.to_string());
                assert_eq!(value_in_version(tag, value, version), has, "{name}");
            }
        }
        assert!(!value_in_version(tag, 0x7777, Version::V3_0));
    }
}

#[test]
fn common_names_in_json_and_xml() {
    let numbers = |text: &str| -> Vec<u32> {
        let each = text.split(',').filter(|text| *text != "-");
        each.map(|text| u32::from_str_radix(text, 16).unwrap())
            .collect()
    };
    for row in rows("names_in_json_and_xml") {
        if row[0] == "list" {
            let tag = Tag::from_value(numbers(row[1])[0]).unwrap();
            assert_eq!(values_of(tag).collect::<Vec<_>>(), numbers(row[2]));
            continue;
        }
        let name = |text| String::from_utf8(hex(text)).unwrap();
        let expected = (row[2] != "-").then(|| (name(row[2]), name(row[3])));
        let number = numbers(row[1])[0];
        let found = if row[0] == "tag" {
            Tag::from_value(number).map(|tag| (tag.name(), tag.wire_name()))
        } else {
            let tag = Tag::from_value(numbers(row[0])[0]).unwrap();
            value_name(tag, number).zip(value_wire_name(tag, number))
        };
        let found = found.map(|(name, wire_name)| (name.into(), wire_name.into()));
        assert_eq!(found, expected);
    }
    assert!(Tag::ENTRIES.is_sorted_by(|one, next| one.value < next.value));
    for tag in Tag::ENTRIES.iter().map(|entry| entry.item) {
        assert_eq!(Tag::from_wire_name(tag.wire_name()), Some(tag));
        for value in values_of(tag) {
            let name = value_wire_name(tag, value).unwrap();
            assert_eq!(value_from_name(tag, name), Some(value), "{name}");
        }
    }
}

#[test]
fn common_message_with_its_header() {
    let lines = rows("message_with_its_header");
    let payload = destroy("a-key").encode(Version::V2_1).unwrap();
    let mut item = RequestBatchItem::new(Operation::Destroy, payload);
    item.unique_batch_item_id = Some(vec![1]);
    let mut request = RequestMessage::new(Version::V2_1, vec![item]);
    let header = &mut request.header;
    header.maximum_response_size = Some(4096);
    header.client_correlation_value = Some("a-call".into());
    header.server_correlation_value = Some("a-log".into());
    header.asynchronous_indicator = Some(AsynchronousIndicator::Optional.into());
    header.attestation_capable_indicator = Some(true);
    header.attestation_types = vec![AttestationType::TpmQuote.into()];
    header.credentials = vec![Credential::username_and_password(
        "ana",
        Some("a-word".to_string().into()),
    )];
    header.batch_error_continuation_option = Some(BatchErrorContinuationOption::Continue.into());
    header.batch_order_option = Some(true);
    header.time_stamp = Some(1_700_000_000);
    let written = ttlv::encode(&request.encode().unwrap()).unwrap();
    assert_eq!(written, hex(lines[0][0]));

    let response = ResponseMessage::decode(&ttlv::decode(&hex(lines[1][0])).unwrap()).unwrap();
    let header = &response.header;
    assert_eq!(header.version, Version::V2_1);
    assert_eq!(header.time_stamp, 1_700_000_000);
    let nonce = header.nonce.as_ref().unwrap();
    assert_eq!((&nonce.id[..], &nonce.value[..]), (&[10][..], &[11][..]));
    assert_eq!(header.server_hashed_password.as_ref().unwrap()[..], [12]);
    assert_eq!(header.attestation_types, [AttestationType::TpmQuote]);
    assert_eq!(header.client_correlation_value.as_deref(), Some("a-call"));
    assert_eq!(header.server_correlation_value.as_deref(), Some("a-log"));
    let [item] = &response.batch_items[..] else {
        panic!("{response:?}");
    };
    assert_eq!(item.operation, Some(Operation::Destroy.into()));
    assert_eq!(item.unique_batch_item_id.as_deref(), Some(&[1][..]));
    assert_eq!(item.result_status, ResultStatus::Success);
    let payload = item.payload.as_ref().unwrap();
    let destroyed = DestroyResponse::decode(payload, Version::V2_1).unwrap();
    assert_eq!(destroyed.unique_identifier, "a-key".into());
}

#[test]
fn common_message_as_its_type() {
    fn again<T: Item>(item: &Ttlv, tag: Tag) -> Result<Ttlv, protocol::Error> {
        // The version that is asked for is not looked at: each says its own.
        T::decode(item, tag, Version::V2_0)?.encode(tag, Version::V2_0)
    }
    for row in rows("message_as_its_type") {
        let again = |item: &Ttlv| match row[0] {
            "request" => again::<RequestMessage>(item, Tag::RequestMessage),
            "response" => again::<ResponseMessage>(item, Tag::ResponseMessage),
            "request_header" => again::<RequestHeader>(item, Tag::RequestHeader),
            _ => again::<ResponseHeader>(item, Tag::ResponseHeader),
        };
        let item = ttlv::decode(&hex(row[1])).unwrap();
        if row[2] == "read_only" {
            let read = ResponseMessage::decode(&item).unwrap();
            let result = &read.batch_items[0];
            assert_eq!(result.result_status, ResultStatus::OperationFailed);
            assert_eq!(result.result_reason, None);
            let why = read.encode().unwrap_err().to_string();
            assert!(why.contains("Result Reason"), "{why}");
            assert!(result.encode(Tag::BatchItem, Version::V2_1).is_err());
            continue;
        }
        let made = again(&item);
        if row[2] == "refused" {
            assert!(made.is_err(), "{row:?}");
            continue;
        }
        let made = made.unwrap();
        let expected = hex(if row[2] == "same" { row[1] } else { row[2] });
        assert_eq!(ttlv::encode(&made).unwrap(), expected);
        let text = json::encode(&made).unwrap();
        assert_eq!(again(&json::decode(&text).unwrap()).unwrap(), made);
        let text = xml::encode(&made).unwrap();
        assert_eq!(again(&xml::decode(&text).unwrap()).unwrap(), made);
    }
    let wrapper = Ttlv::structure(
        Tag::RequestPayload,
        destroy("a-key").encode(Version::V2_1).unwrap(),
    );
    let item = RequestBatchItem::new(Operation::Destroy, vec![wrapper]);
    assert!(item.encode(Tag::BatchItem, Version::V2_1).is_err());
}

#[test]
fn common_structure_missing_or_unexpected() {
    for row in rows("structure_missing_or_unexpected") {
        let item = ttlv::decode(&hex(row[0])).unwrap();
        let tag = TagId::new(u32::from_str_radix(row[1], 16).unwrap()).unwrap();
        let said = match Name::decode(&item, Tag::Name, Version::V2_1).unwrap_err() {
            protocol::Error::Missing { tag, .. } => (tag.into(), "missing"),
            protocol::Error::Unexpected { tag, .. } => (tag, "unexpected"),
            other => panic!("{row:?}: {other}"),
        };
        assert_eq!(said, (tag, row[2]), "{row:?}");
    }
}

#[test]
fn common_vendor_attribute_by_its_name() {
    let name = ("example", "tier");
    let rows = rows("vendor_attribute_by_its_name");
    let written = |kind: &str| hex(rows.iter().find(|row| row[0] == kind).unwrap()[2]);
    for row in &rows {
        let value = match row[0] {
            "text" => Value::from(String::from_utf8(hex(row[1])).unwrap()),
            "integer" => row[1].parse::<i32>().unwrap().into(),
            "boolean" => (row[1] == "true").into(),
            "date" => {
                (SystemTime::UNIX_EPOCH + Duration::from_secs(row[1].parse().unwrap())).into()
            }
            "bytes" => hex(row[1]).into(),
            "long" => Value::LongInteger(row[1].parse().unwrap()),
            _ => continue,
        };
        let list: Vec<Attribute> = vec![
            VendorAttribute::new(("other", "tier"), "x").into(),
            Attribute::Vendor(
                VendorAttribute::new(name, "").with(|made| made.attribute_value = None),
            ),
            VendorAttribute::new(name, value.clone()).into(),
        ];
        let item = list[2].encode(Version::V2_1).unwrap();
        assert_eq!(ttlv::encode(&item).unwrap(), hex(row[2]), "{row:?}");
        assert_eq!(VendorAttribute::find(&list, name), Some(&value), "{row:?}");
        assert_eq!(VendorAttribute::find(&list, ("example", "other")), None);
    }
    let (mut client, shared) = in_memory();
    let _ = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .vendor_attribute(name, 365)
        .send();
    let _ = client.get_attributes("key").attribute(name).send();
    let _ = client.delete_attribute("key", name).send();
    for (sent, kind) in received(&shared)
        .iter()
        .zip(["integer", "reference", "reference"])
    {
        let bytes = ttlv::encode(&sent.encode().unwrap()).unwrap();
        let expected = written(kind);
        assert!(
            bytes.windows(expected.len()).any(|part| part == expected),
            "{kind}"
        );
    }
    assert_eq!(received(&shared).len(), 3);
}

/// Answers always the same, and keeps what it was sent.
struct Canned(Vec<u8>, Arc<Mutex<Vec<Vec<u8>>>>);

impl Transport for Canned {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.1.lock().unwrap().push(request.to_vec());
        Ok(self.0.clone())
    }
}

#[test]
fn common_message_extensions() {
    let rows = rows("message_extensions");
    let written = |kind: &str| hex(rows.iter().find(|row| row[0] == kind).unwrap()[1]);
    let extension = |vendor: &str, critical, tag, value| {
        MessageExtension::new(vendor, critical)
            .with(|made| made.vendor_extension = vec![Ttlv::new(TagId::new(tag).unwrap(), value)])
    };
    // A text of C would end there.
    let cut = || extension("Acme\0Other", false, 0x54_0001, Value::from("gold"));
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let refused = client.destroy("key").message_extension(cut()).send();
    let mut batch = client.batch();
    let one = batch.add(&destroy("key")).unwrap();
    batch.message_extensions(&one, vec![cut()]).unwrap();
    for refused in [refused.unwrap_err(), batch.send().unwrap_err()] {
        assert_eq!(refused.kind(), ErrorKind::InvalidRequest, "{refused}");
        assert!(refused.to_string().contains("zero byte"), "{refused}");
    }
    assert!(received(&shared).is_empty());
    let gold = extension("example", false, 0x54_0001, Value::from("gold"));
    let seven = extension("acme", true, 0x54_0002, Value::Integer(7));
    for (kind, read) in [("read", true), ("critical", false)] {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = Canned(written(kind), sent.clone());
        let mut client = Client::over(transport, Version::V2_1);
        let answer = client
            .destroy("key")
            .message_extension(gold.clone())
            .message_extension(seven.clone())
            .send();
        match answer {
            Ok(answer) => assert_eq!(
                (read, answer.message_extensions),
                (true, vec![gold.clone()])
            ),
            Err(error) => assert!(!read, "{error}"),
        }
        let mut batch = client.batch();
        batch.add(&destroy("key")).unwrap();
        let second = batch.add(&destroy("key")).unwrap();
        let both = vec![gold.clone(), seven.clone()];
        batch.message_extensions(&second, both).unwrap();
        let _ = batch.send();
        let (sent, request) = (sent.lock().unwrap(), written("request"));
        assert_eq!(sent.len(), 2);
        for message in sent.iter() {
            assert!(message.ends_with(&request));
            let times = message
                .windows(request.len())
                .filter(|part| *part == request);
            assert_eq!(times.count(), 1);
        }
    }
}

#[test]
fn common_refusal_in_another_version() {
    for row in rows("refusal_in_another_version") {
        let transport = Canned(hex(row[1]), Arc::default());
        let mut client = Client::over(transport, Version::V2_1);
        let alone = client.destroy("key").send().unwrap_err();
        let mut batch = client.batch();
        batch.add(&destroy("key")).unwrap();
        for error in [alone, batch.send().unwrap_err()] {
            if row[0] == "done" {
                assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");
                continue;
            }
            let said = error.to_string();
            assert!(
                said.contains("Destroy refused (Invalid Message) in KMIP 1.4"),
                "{said}"
            );
            assert!(!error.nothing_was_sent());
            assert!(error.hint().unwrap().contains("did not do what was asked"));
            let Error::Server {
                reason, message, ..
            } = error
            else {
                panic!("{said}");
            };
            assert_eq!(reason.unwrap(), ResultReason::InvalidMessage);
            assert_eq!(message.unwrap(), "it cannot be read");
        }
    }
}

#[cfg(feature = "profile-files")]
#[test]
fn common_vendor_of_the_program() {
    use kmipkit::vendors;

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vendors/example.yaml");
    let acme = vendors::load_file(path).unwrap();
    assert_eq!(acme.product, "Acme KMS");
    assert!(vendors::all().contains(&acme));
    let mut names = Naming::default();
    names.vendors = vec![acme];
    names.vendor_names = true;
    let limits = Limits::default();
    for row in rows("vendor_of_the_program") {
        let item = ttlv::decode(&hex(row[0])).unwrap();
        let text = json::encode_naming(&item, &names).unwrap();
        assert!(text.contains(row[1]), "{text}");
        assert_eq!(json::decode_naming(&text, &limits, &names).unwrap(), item);
    }
    let text = std::fs::read_to_string(path).unwrap();
    assert_eq!(vendors::load_str(&text), Ok(acme));
    let other = vendors::load_str(&text.replace("name: Rack Position", "name: Rack Place"));
    let other = other.unwrap_err().to_string();
    assert!(other.contains("something else"), "{other}");
    let wrong = (text.replace("\"54A001\"", "\"420001\"")).replace("8000A002", "00000002");
    let wrong = vendors::load_str(&wrong).unwrap_err().to_string();
    assert!(
        wrong.contains("420001") && wrong.contains("00000002"),
        "{wrong}"
    );
}

#[cfg(feature = "profile-files")]
#[test]
fn common_vendor_file_that_is_checked() {
    use kmipkit::vendors;

    let text = include_str!("../../../vendors/example.yaml");
    let text = text.replace("product: Acme KMS", "product: Acme KMS that is checked");
    vendors::check(&text).unwrap();
    assert!((vendors::all().iter()).all(|vendor| !vendor.product.contains("checked")));
    let wrong = (text.replace("\"54A001\"", "\"420001\"")).replace("8000A002", "00000002");
    let loaded = vendors::load_str(&wrong).unwrap_err();
    for refused in [vendors::check(&wrong).unwrap_err(), loaded] {
        let problems: Vec<_> = std::iter::once(&refused).chain(&refused.others).collect();
        let rows = rows("vendor_file_that_is_checked");
        assert_eq!(problems.len(), rows.len());
        assert!(problems[0].line < problems[1].line);
        for (problem, row) in problems.into_iter().zip(rows) {
            assert!(problem.column > 0);
            assert_eq!(problem.key, row[0]);
            assert!(problem.message.contains(row[1]), "{}", problem.message);
        }
    }
}

#[cfg(feature = "profile-files")]
#[test]
fn common_settings_as_a_naming() {
    use kmipkit::client::{
        EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers, MaskNames, Settings,
        StructureTypes, TagNames, TextReading, XmlNamespace,
    };

    let settings = Settings::new()
        .tag_names(TagNames::Hexadecimal)
        .enumeration_names(EnumerationNames::Hexadecimal)
        .mask_names(MaskNames::Number)
        .json_numbers(JsonNumbers::Hexadecimal)
        .json_date_times(JsonDateTimes::Hexadecimal)
        .extension_names(ExtensionNames::ByName)
        .structure_types(StructureTypes::Written)
        .xml_namespace(XmlNamespace::Written)
        .text_reading(TextReading::Strict);
    let cosmian = kmipkit::vendors::find("Cosmian KMS").unwrap();
    let names = settings.naming(&[cosmian.into()]);
    let row = &rows("settings_as_a_naming")[0];
    let item = ttlv::decode(&hex(row[0])).unwrap();
    let text = |hexadecimal| String::from_utf8(hex(hexadecimal)).unwrap();
    assert_eq!(json::encode_naming(&item, &names).unwrap(), text(row[1]));
    assert_eq!(xml::encode_naming(&item, &names).unwrap(), text(row[2]));
    let plain = Settings::new().naming(&[]);
    assert_eq!(json::encode_naming(&item, &plain), json::encode(&item));
    let username = r#"{"tag":"username","type":"TextString","value":"x"}"#;
    let limits = Limits::default();
    assert!(json::decode_naming(username, &limits, &names).is_err());
    assert!(json::decode_naming(username, &limits, &plain).is_ok());
}

#[cfg(feature = "profile-files")]
#[test]
fn common_profile_that_is_refused() {
    for row in rows("profile_that_is_refused") {
        let text = String::from_utf8(hex(row[0])).unwrap();
        let refused = kmipkit::profiles::load_str(&text).unwrap_err().to_string();
        assert!(refused.contains(row[1]), "{refused:?}");
        assert!(!refused.contains(|c: char| c.is_control() || c == '\u{2028}'));
    }
}

#[test]
fn common_request_with_an_empty_identifier() {
    let (mut client, shared) = in_memory();
    let mut batch = client.batch();
    batch.add(&destroy("")).unwrap();
    let none = DestroyRequest::default();
    batch.add(&none).unwrap();
    batch.send().unwrap();
    let sent = received(&shared).pop().unwrap();
    let identifiers: Vec<Option<Value>> = sent
        .batch_items
        .iter()
        .map(|item| {
            let mut fields = item.payload.iter();
            let found = fields.find(|field| field.tag == Tag::UniqueIdentifier);
            found.map(|field| field.value.clone())
        })
        .collect();
    assert_eq!(identifiers, [Some(Value::TextString(String::new())), None]);
}

#[test]
fn common_request_with_an_empty_text() {
    let (mut client, shared) = in_memory();
    let empty = CallOptions::new().client_correlation_value("");
    for call in [empty, CallOptions::new()] {
        client.send_with(&destroy("a-key"), &call).unwrap_err();
    }
    let values: Vec<Option<String>> = received(&shared)
        .into_iter()
        .map(|sent| sent.header.client_correlation_value)
        .collect();
    assert_eq!(values, [Some(String::new()), None]);
}

#[test]
fn common_request_with_limits_of_zero() {
    let (mut client, shared) = in_memory();
    let size = HeaderFields::new().maximum_response_size(0);
    let options = CallOptions::new();
    for call in [
        options.clone().header_fields(size),
        options.timeout(Some(Duration::ZERO)),
    ] {
        let refused = client.send_with(&destroy("a-key"), &call).unwrap_err();
        assert!(refused.nothing_was_sent(), "{refused}");
    }
    assert!(received(&shared).is_empty());
}

#[test]
fn common_request_of_re_provision() {
    let (mut client, shared) = in_memory();
    let certificate = Certificate::new(CertificateType::X509, b"der".to_vec());
    let refused = client
        .re_provision()
        .with(|request| request.certificate = Some(certificate.clone()))
        .send()
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Server);
    let sent = &received(&shared)[0].batch_items[0];
    assert_eq!(sent.operation, Operation::ReProvision);
    let item = certificate.encode(Tag::Certificate, Version::V2_1).unwrap();
    assert_eq!(sent.payload, [item]);
}

#[test]
fn common_helpers_take_a_reference() {
    let row = &rows("helpers_take_a_reference")[0];
    let key = Identifier::Reference("k1".into());
    let first = |ask: &dyn Fn(&mut Client)| {
        let shared = Shared::new(&[Version::V3_0]);
        ask(&mut Client::over(shared.clone(), Version::V3_0));
        received(&shared)[0].batch_items[0].payload[0].value.clone()
    };
    let asked = [
        first(&|client| {
            let reason = RevocationReason::new(RevocationReasonCode::Superseded);
            client.retire(key.clone(), reason).send().unwrap_err();
        }),
        first(&|client| {
            byok::wrap(client, key.clone(), Cloud::Aws, &hex(row[0])).unwrap_err();
        }),
        first(&|client| {
            JwsKey::read(client, key.clone(), None).unwrap_err();
        }),
        first(&|client| {
            let envelope = Envelope::new(key.clone());
            assert_eq!(envelope.key(), &key);
            envelope.seal(client, b"data", b"context").unwrap_err();
        }),
    ];
    for named in asked {
        assert_eq!(named, Value::Reference("k1".into()));
    }
}

#[test]
fn common_attribute_reference_of_a_tag() {
    let lines = rows("attribute_reference_of_a_tag");
    let of_a_vendor = AttributeReference::from(("example", "tier"));
    for (row, reference) in lines.iter().zip([Tag::State.into(), of_a_vendor]) {
        let item = reference
            .encode(Tag::AttributeReference, Version::V2_1)
            .unwrap();
        assert_eq!(ttlv::encode(&item).unwrap(), hex(row[0]));
    }
}

#[test]
fn common_link_to_a_name() {
    let link = |to| Link::new(LinkType::ReplacementObjectLink, to);
    let to_a_name = link(Identifier::Name("new-key".into()));
    let attribute = to_a_name.to_attribute(Version::V3_0).unwrap();
    let written = attribute.encode(Version::V3_0).unwrap();
    assert_eq!(
        ttlv::encode(&written).unwrap(),
        hex(rows("link_to_a_name")[0][0])
    );
    let read = Attribute::decode(&written, Version::V3_0).unwrap();
    assert_eq!(read.as_link(), Some(to_a_name.clone()));
    let to_an_id = link("new-key".into());
    let attribute = to_an_id.to_attribute(Version::V2_1).unwrap();
    assert_eq!(attribute.as_link(), Some(to_an_id));
    let refused = to_a_name.to_attribute(Version::V2_1);
    assert!(refused.and_then(|link| link.encode(Version::V2_1)).is_err());
}

#[test]
fn common_object_type_of_an_item() {
    let of = ManagedObject::object_type_of;
    assert_eq!(of(Tag::SymmetricKey), Some(ObjectType::SymmetricKey));
    assert_eq!(of(Tag::Name), None);
}

#[test]
fn common_header_fields_over_others() {
    let first = HeaderFields::new()
        .maximum_response_size(4096)
        .time_stamp(TimeStamp::Now);
    let rest = HeaderFields::new()
        .attestation_capable(true)
        .attestation_type(AttestationType::TpmQuote)
        .server_correlation_value("srv-1");
    let others = rest.clone().maximum_response_size(512);
    let others = others.time_stamp(TimeStamp::At(7));
    let both = rest.maximum_response_size(4096).time_stamp(TimeStamp::Now);
    assert_eq!(first.clone().or(&others), both);
    assert_eq!(HeaderFields::new().or(&first), first);
}

#[test]
fn common_structure_with_a_zero() {
    for length in [Some(0), None] {
        let mut block = KeyBlock::opaque(vec![1]);
        block.cryptographic_length = length;
        let item = block.encode(Tag::KeyBlock, Version::V2_1).unwrap();
        assert_eq!(field(&item, Tag::CryptographicLength), length);
        let read = KeyBlock::decode(&item, Tag::KeyBlock, Version::V2_1).unwrap();
        assert_eq!(read.cryptographic_length, length);

        let domain = CryptographicDomainParameters::default().with(|made| made.qlength = length);
        let tag = Tag::CryptographicDomainParameters;
        let item = domain.encode(tag, Version::V2_1).unwrap();
        assert_eq!(field(&item, Tag::Qlength), length);
        let read = CryptographicDomainParameters::decode(&item, tag, Version::V2_1).unwrap();
        assert_eq!(read.qlength, length);
    }
}

/// The Integer `tag` of a structure.
fn field(item: &Ttlv, tag: Tag) -> Option<i32> {
    let Value::Structure(fields) = &item.value else {
        panic!("{item:?}");
    };
    let found = fields.iter().find(|field| field.tag == tag)?;
    match found.value {
        Value::Integer(value) => Some(value),
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn common_request_with_a_zero_in_a_text() {
    let (mut client, shared) = in_memory();
    let text = "a\0b";
    let link = Attribute::Link(Link::new(LinkType::ReplacementObjectLink, text));
    let refused = [
        client.destroy(text).send().unwrap_err(),
        client
            .destroy("a-key")
            .client_correlation_value(text)
            .send()
            .unwrap_err(),
        client.add_attribute("a-key", link).send().unwrap_err(),
    ];
    for error in refused {
        assert_eq!(error.kind(), ErrorKind::InvalidRequest);
        assert!(error.to_string().contains("zero byte"), "{error}");
    }
    assert!(received(&shared).is_empty());
}

#[test]
fn common_secrets_are_not_shown() {
    let credential = Credential::username_and_password("ana", Some("hunter2".into()));
    let builder = Client::builder("localhost").credential(credential.clone());
    let secret = SecretData::new(
        SecretDataType::Password,
        KeyBlock::opaque(b"hunter2".to_vec()),
    );
    let request = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1)
        .register(ManagedObject::SecretData(secret))
        .into_request();
    let shown: String = builder
        .version(Version::V2_1)
        .pool(1)
        .unwrap()
        .preview_request::<RegisterRequest>(&request, &CallOptions::default())
        .unwrap();
    let printed = format!(
        "{:?} {credential:?} {request:?}",
        Client::builder("localhost").credential(credential.clone())
    );
    for text in [shown, printed] {
        for secret in ["hunter2", "68756e74657232", "aHVudGVyMg"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
}

/// The parameters that a line of `parameters_ready_to_use` asks for, in TTLV.
fn parameters_of(name: &str, args: &[&str]) -> Result<Vec<u8>, protocol::Error> {
    use CryptographicParameters as P;
    fn of<T: Enumeration>(text: &str) -> T {
        T::from_value(text.parse().unwrap()).unwrap()
    }
    let yes = |at: usize| args[at].parse::<bool>().unwrap();
    let number = |at: usize| args[at].parse::<i32>().unwrap();
    let made = match name {
        "aes_gcm" => P::aes_gcm(yes(0)),
        "aes_ccm" => P::aes_ccm(args[0].parse().unwrap(), number(1), number(2), yes(3))?,
        "aes_cbc_pkcs5" => P::aes_cbc_pkcs5(yes(0)),
        "aes_ctr" => {
            let start = (args[1] != "-").then(|| number(1));
            P::aes_ctr(number(0), start, yes(2))?
        }
        "aes_key_wrap" => P::aes_key_wrap(yes(0)),
        "chacha20_poly1305" => P::chacha20_poly1305(yes(0)),
        "rsa_oaep" => P::rsa_oaep(of(args[0]), of(args[1]), hex(args[2]))?,
        "rsa_pss" => P::rsa_pss(of(args[0]), number(1))?,
        "rsa_pkcs1_v15" => P::rsa_pkcs1_v15(of(args[0]))?,
        "ecdsa" => P::ecdsa(of(args[0]))?,
        "hmac" => P::hmac(of(args[0]))?,
        "cmac" => P::cmac(of(args[0]))?,
        "ml_dsa" => P::ml_dsa(of(args[0]), hex(args[1]), yes(2))?,
        "hash_ml_dsa" => P::hash_ml_dsa(of(args[0]), hex(args[1]), yes(2))?,
        "slh_dsa" => P::slh_dsa(of(args[0]), hex(args[1]), yes(2))?,
        other => panic!("{other}"),
    };
    let item = made.encode(Tag::CryptographicParameters, Version::V3_0)?;
    Ok(ttlv::encode(&item).unwrap())
}

#[test]
fn common_parameters_ready_to_use() {
    for row in rows("parameters_ready_to_use") {
        let (name, args, expected) = (row[0], &row[1..row.len() - 1], row[row.len() - 1]);
        let yes = |at: usize| args[at].parse::<bool>().unwrap();
        let category = || args[0].parse::<i32>().unwrap();
        let algorithm = match name {
            "ml_kem_algorithm" => Some(CryptographicAlgorithm::ml_kem(category())),
            "ml_dsa_algorithm" => Some(CryptographicAlgorithm::ml_dsa(category(), yes(1))),
            "slh_dsa_algorithm" => Some(CryptographicAlgorithm::slh_dsa(
                category(),
                yes(1),
                yes(2),
                yes(3),
            )),
            _ => None,
        };
        let made = match algorithm {
            Some(algorithm) => algorithm.map(|found| found.value().to_string()),
            None => parameters_of(name, args)
                .map(|bytes| bytes.iter().map(|byte| format!("{byte:02x}")).collect()),
        };
        match made {
            Ok(made) => assert_eq!(made, expected, "{row:?}"),
            Err(error) => {
                assert_eq!(expected, "refused", "{row:?}: {error}");
                assert!(matches!(error, protocol::Error::Invalid { .. }), "{error}");
            }
        }
    }
    // The error names the field that is wrong.
    let (good, bad) = (HashingAlgorithm::Sha256, HashingAlgorithm::Md4);
    for (hash, mask, field) in [
        (bad, good, Tag::HashingAlgorithm),
        (good, bad, Tag::MaskGeneratorHashingAlgorithm),
    ] {
        let refused = CryptographicParameters::rsa_oaep(hash, mask, []);
        assert!(
            matches!(&refused, Err(protocol::Error::Invalid { tag, .. }) if *tag == field),
            "{refused:?}"
        );
    }
}

#[test]
fn common_parameters_in_a_request() {
    for row in rows("parameters_in_a_request") {
        let version = [Version::V2_0, Version::V2_1, Version::V3_0]
            .into_iter()
            .find(|version| version.to_string() == row[0])
            .unwrap();
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        let sent = if row[1] == "aes_gcm" {
            let gcm = CryptographicParameters::aes_gcm(true);
            let call = client.encrypt("key-1", b"hello".to_vec());
            call.parameters(gcm).send().map(drop)
        } else {
            let of = CryptographicAlgorithm::MlDsa65;
            let context = if row[1] == "ml_dsa" { "payments" } else { "" };
            let ml_dsa = CryptographicParameters::ml_dsa(of, context, false).unwrap();
            let call = client.sign("key-1", b"hello".to_vec());
            call.parameters(ml_dsa).send().map(drop)
        };
        let received = received(&shared);
        if row[2] == "refused" {
            assert!(matches!(sent, Err(Error::InvalidRequest(_))), "{sent:?}");
            assert!(received.is_empty(), "{row:?}");
            continue;
        }
        assert_eq!(received.len(), 1, "{row:?}: {sent:?}");
        let message = ttlv::encode(&received[0].encode().unwrap()).unwrap();
        let parameters = hex(row[2]);
        assert!(
            message.windows(parameters.len()).any(|at| at == parameters),
            "{row:?}"
        );
    }
}

/// Asks for the key of a line of `keys_made_for_one_thing`, to be active.
fn make_the_key(client: &mut Client, kind: &str, args: &[&str]) -> Result<(), Error> {
    fn of<T: Enumeration>(text: &str) -> T {
        T::from_value(text.parse().unwrap()).unwrap()
    }
    let length = |at: usize| args[at].parse::<i32>().unwrap();
    let purpose_of = |text: &str| match text {
        "1" => KeyPurpose::Encrypt,
        "2" => KeyPurpose::Wrap,
        "3" => KeyPurpose::Sign,
        _ => KeyPurpose::KeyAgreement,
    };
    let purpose = || purpose_of(args[1]);
    match kind {
        "aes_key" => client
            .create_aes_key(length(0), purpose())?
            .active()
            .send()
            .map(drop),
        "hmac_key" => client
            .create_hmac_key(of(args[0]), length(1))?
            .active()
            .send()
            .map(drop),
        "rsa" => client
            .create_rsa_key_pair(length(0), purpose())?
            .active()
            .send()
            .map(drop),
        "ec" => client
            .create_ec_key_pair(of(args[0]), purpose())?
            .active()
            .send()
            .map(drop),
        "symmetric_key" => client
            .create_symmetric_key(
                Enumerated::from_value(args[0].parse().unwrap()),
                length(1),
                purpose_of(args[2]),
            )?
            .active()
            .send()
            .map(drop),
        "algorithm" => client
            .create_key_pair(
                Enumerated::from_value(args[0].parse().unwrap()),
                length(1),
                purpose_of(args[2]),
            )?
            .active()
            .send()
            .map(drop),
        "algorithm_of" => client
            .create_key_pair_of(of(args[0]))?
            .active()
            .send()
            .map(drop),
        _ => {
            let block = KeyBlock::raw(vec![0; 16], CryptographicAlgorithm::Aes, 128);
            let key = ManagedObject::SymmetricKey(block);
            client.register(key).active().send().map(drop)
        }
    }
}

/// `message` in hexadecimal, with its Activation Date, which has to be of one
/// hour ago, as 0.
fn without_its_date(message: &[u8]) -> String {
    let mut message = message.to_vec();
    let start = [0x42, 0, 1, 9, 0, 0, 0, 8];
    let at = message.windows(8).position(|found| found == start).unwrap() + 8;
    let date = i64::from_be_bytes(message[at..at + 8].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let ago = now.as_secs() as i64 - date;
    assert!((3600..3660).contains(&ago), "{ago} seconds ago");
    message[at..at + 8].fill(0);
    message.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn common_keys_made_for_one_thing() {
    for row in rows("keys_made_for_one_thing") {
        let version = [Version::V2_0, Version::V2_1, Version::V3_0]
            .into_iter()
            .find(|version| version.to_string() == row[0])
            .unwrap();
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        let sent = make_the_key(&mut client, row[1], &row[2..row.len() - 1]);
        let received = received(&shared);
        let expected = row[row.len() - 1];
        if expected == "refused" {
            assert!(
                matches!(sent, Err(Error::InvalidRequest(_))),
                "{row:?}: {sent:?}"
            );
            assert!(received.is_empty(), "{row:?}");
        } else {
            assert_eq!(received.len(), 1, "{row:?}: {sent:?}");
            let message = received[0].encode().unwrap();
            let item = message.child(Tag::BatchItem).unwrap();
            let payload = item.child(Tag::RequestPayload).unwrap();
            let written = ttlv::encode(payload).unwrap();
            assert_eq!(without_its_date(&written), expected, "{row:?}");
        }
    }
}

/// Asks for the *Register* of a line of `keys_and_certificates_registered`.
fn register_the_line(client: &mut Client, row: &[&str]) -> Result<RegisterResponse, Error> {
    let usage = CryptographicUsageMask::from_bits(row[2].parse().unwrap());
    let passphrase = String::from_utf8(hex(row[3])).unwrap();
    let passphrase = (!passphrase.is_empty()).then_some(passphrase.as_str());
    let data = hex(row[4]);
    match row[0] {
        "symmetric_key" => {
            let algorithm = CryptographicAlgorithm::from_value(row[1].parse().unwrap()).unwrap();
            client.register_symmetric_key(algorithm, data, usage)?
        }
        "private_key" => client.register_private_key(&data, usage, passphrase)?,
        "public_key" => client.register_public_key(&data, usage)?,
        _ => client.register_certificate(&data, usage)?,
    }
    .send()
}

#[test]
fn common_keys_and_certificates_registered() {
    for row in rows("keys_and_certificates_registered") {
        let (mut client, shared) = in_memory();
        let sent = register_the_line(&mut client, &row);
        let received = received(&shared);
        let without =
            row.last() == Some(&"not_in_fips") && fips::refuses("a line of the common cases");
        let said = match if without { "unreadable" } else { row[5] } {
            "unreadable" => matches!(sent, Err(Error::Key(_))),
            "refused" => matches!(sent, Err(Error::InvalidRequest(_))),
            expected => {
                assert_eq!(received.len(), 1, "{row:?}: {sent:?}");
                let message = received[0].encode().unwrap();
                let item = message.child(Tag::BatchItem).unwrap();
                let payload = item.child(Tag::RequestPayload).unwrap();
                assert_eq!(ttlv::encode(payload).unwrap(), hex(expected), "{row:?}");
                continue;
            }
        };
        assert!(said && received.is_empty(), "{row:?}: {sent:?}");
        assert!(!format!("{sent:?}").contains("another"), "{sent:?}");
    }
}

#[test]
fn common_objects_as_files() {
    for row in rows("objects_as_files") {
        let item = ttlv::decode(&hex(row[0])).unwrap();
        let object = ManagedObject::decode(&item, Version::V2_1).unwrap();
        let (der, pem) = (object.to_der(), object.to_pem());
        if row[1] == "unreadable" {
            for error in [der.err(), pem.err()] {
                let said = matches!(&error, Some(Error::Key(why)) if why.message.contains(row[2]));
                assert!(said, "{row:?}: {error:?}");
            }
        } else {
            assert_eq!(der.unwrap().to_vec(), hex(row[1]));
            assert_eq!(pem.unwrap().as_bytes(), hex(row[2]));
        }
    }
}

#[test]
fn common_usage_and_date_said_again() {
    use CryptographicUsageMask as U;
    let (mut client, shared) = in_memory();
    let key = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let _ = key.active().usage(U::ENCRYPT).activation_date(1000).send();
    let pair = client.create_rsa_key_pair(3072, KeyPurpose::Sign).unwrap();
    let _ = pair.usage(U::SIGN | U::CERTIFICATE_SIGN, U::VERIFY).send();
    let _ = client
        .locate()
        .activation_date(1000)
        .activation_date(2000)
        .send();
    let pair = client.create_rsa_key_pair(3072, KeyPurpose::Sign).unwrap();
    let both = pair.attribute(Attribute::CryptographicUsageMask(U::SIGN | U::VERIFY));
    let both = both.into_request();
    let mut batch = client.batch();
    batch.add(&both).unwrap();
    let _ = batch.send();
    let masks = |list: &Ttlv| -> Vec<_> {
        let all = list.children().iter();
        all.filter(|each| each.tag == Tag::CryptographicUsageMask)
            .map(|each| each.value.clone())
            .collect()
    };
    let dates = |list: &Ttlv| -> Vec<_> {
        let all = list.children().iter();
        all.filter(|each| each.tag == Tag::ActivationDate)
            .map(|each| each.value.clone())
            .collect()
    };
    let sent = received(&shared);
    let list = |at: usize, tag: Tag| {
        let message = sent[at].encode().unwrap();
        let item = message.child(Tag::BatchItem).unwrap();
        let payload = item.child(Tag::RequestPayload).unwrap();
        payload.child(tag).unwrap().clone()
    };
    let key = list(0, Tag::Attributes);
    assert_eq!(masks(&key), [Value::Integer(4)]);
    assert_eq!(dates(&key), [Value::DateTime(1000)]);
    let (private, public) = (Tag::PrivateKeyAttributes, Tag::PublicKeyAttributes);
    assert_eq!(masks(&list(1, private)), [Value::Integer(4097)]);
    assert_eq!(masks(&list(1, public)), [Value::Integer(2)]);
    let range = [Value::DateTime(1000), Value::DateTime(2000)];
    assert_eq!(dates(&list(2, Tag::Attributes)), range);
    let common = list(3, Tag::CommonAttributes);
    assert_eq!(masks(&common), [Value::Integer(3)]);
    let message = sent[3].encode().unwrap();
    let payload = message.child(Tag::BatchItem).unwrap();
    let payload = payload.child(Tag::RequestPayload).unwrap();
    assert!(payload.child(private).is_none() && payload.child(public).is_none());
}

// Functions of the program.

#[test]
fn common_hook_that_throws() {
    let (mut client, shared) = in_memory();
    client.set_request_hook(|_| panic!("the hook panics"));
    let error = client.destroy("a-key").send().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    let said = error.to_string();
    assert!(
        said.contains("the request hook failed: the hook panics"),
        "{said}"
    );
    assert!(received(&shared).is_empty());
}

#[test]
fn common_trace_that_throws() {
    let (mut client, _) = in_memory();
    client.set_trace(|_| panic!("the trace panics"));
    client.send(&DiscoverVersionsRequest::default()).unwrap();
}

/// Fails with what a line says, over either transport.
#[cfg(feature = "tokio")]
struct Failing(&'static str);

#[cfg(feature = "tokio")]
impl Failing {
    fn error(&self) -> transport::Error {
        let gone = "the tunnel is gone";
        match self.0 {
            "timeout" => io::Error::new(io::ErrorKind::TimedOut, gone).into(),
            "tls" => transport::Error::Handshake(gone.into()),
            "http" => transport::Error::Http(gone.into()),
            "invalid_response" => transport::Error::Framing(ttlv::DecodeError::other(gone)),
            "connection" => io::Error::other(gone).into(),
            other => panic!("{other}"),
        }
    }
}

#[cfg(feature = "tokio")]
impl Transport for Failing {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Err(self.error())
    }
}

#[cfg(feature = "tokio")]
fn is_said(line: &str, error: &Error) {
    assert_eq!(error.kind().name().to_lowercase(), line);
    let said = all_it_says(error);
    assert!(said.contains("the tunnel is gone"), "{said}");
}

struct Gone;

impl Transport for Gone {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Err(io::Error::other("the tunnel is gone").into())
    }
}

#[test]
fn common_transport_that_throws() {
    let error = Client::over(Gone, Version::V2_1)
        .destroy("a-key")
        .send()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    let said = all_it_says(&error);
    assert!(said.contains("the tunnel is gone"), "{said}");
}

#[test]
fn common_retry_without_a_wait() {
    let retries = Arc::new(Mutex::new(0));
    let count = Arc::clone(&retries);
    let minute = Retry::times(3).delay(Duration::from_secs(60));
    let started = Instant::now();
    let error = Client::builder("127.0.0.1")
        .port(1)
        .connect_retry(minute.max_delay(Duration::ZERO))
        .trace(move |event| {
            if matches!(event, Event::Retrying { .. }) {
                *count.lock().unwrap() += 1;
            }
        })
        .connect()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    assert_eq!(*retries.lock().unwrap(), 3);
    assert!(started.elapsed() < Duration::from_secs(30));
    let never = Retry::times(0).delay(Duration::ZERO).backoff(2);
    let count = Arc::clone(&retries);
    let error = Client::builder("127.0.0.1")
        .port(1)
        .connect_retry(never.max_delay(Duration::from_secs(30)))
        .trace(move |event| {
            if matches!(event, Event::Retrying { .. }) {
                *count.lock().unwrap() += 1;
            }
        })
        .connect()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    assert_eq!(*retries.lock().unwrap(), 3);
}

#[test]
fn common_nobody_listens() {
    let error = Client::builder("127.0.0.1").port(1).connect().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    assert!(error.nothing_was_sent());
}

/// Carries JSON, and gets an answer that is not KMIP.
struct NoKmip;

impl Transport for NoKmip {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Err(transport::Error::DecodeText {
            encoding: Encoding::Json,
            error: kmipkit::codec::Error::new("", "it is not a ResponseMessage"),
            answer: Some(UnreadAnswer::new(Encoding::Json, b"{}")),
        })
    }
}

#[test]
fn common_unread_answer_says_its_encoding() {
    let mut client = Client::over(NoKmip, Version::V2_1);
    for kept in [0, 1] {
        let options = CallOptions::new().keep_unread_answer(kept);
        let error = client
            .send_with(&DiscoverVersionsRequest::default(), &options)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        assert_eq!(error.unread_encoding(), Some(Encoding::Json));
        assert_eq!(error.unread_answer().is_some(), kept > 0);
    }
    for kept in [1, 0] {
        client.set_settings(kmipkit::client::Settings::new().keep_unread_answer(kept));
        let settings = client.settings();
        assert_eq!(settings.keep_unread_answer, Some(kept));
        client.set_settings(settings);
    }
    let nobody = Client::builder("127.0.0.1").port(1).connect().unwrap_err();
    assert_eq!(nobody.unread_encoding(), None);
}

/// Says that it is another connection each time it is asked.
struct Renewed(Mutex<u32>);

impl Transport for Renewed {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        panic!("nothing is sent")
    }

    fn tls_details(&self) -> Option<TlsDetails> {
        let mut asked = self.0.lock().unwrap();
        *asked += 1;
        let (version, of) = [("TLSv1.2", "one"), ("TLSv1.3", "two")][*asked as usize - 1];
        let mut details = TlsDetails::new(version);
        details.cipher_suite = Some(of.into());
        details.group = Some(of.into());
        Some(details)
    }
}

#[test]
fn common_tls_details_of_one_connection() {
    let client = Client::over(Renewed(Mutex::new(0)), Version::V2_1);
    for (version, of) in [("TLSv1.2", "one"), ("TLSv1.3", "two")] {
        let details = client.tls_details().unwrap();
        assert_eq!(details.version, version);
        assert_eq!(details.cipher_suite.as_deref(), Some(of));
        assert_eq!(details.group.as_deref(), Some(of));
    }
}

#[test]
fn common_refusal_says_how_it_was_sent() {
    use kmipkit::client::{MaskNames, Settings};

    struct Refuses;
    impl Transport for Refuses {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
            // The messages are TTLV here: this is what the transport says it carries.
            let text = String::from_utf8(hex(rows("refusal_says_how_it_was_sent")[0][0])).unwrap();
            Ok(ttlv::encode(&json::decode(&text).unwrap()).unwrap())
        }

        fn encoding(&self) -> Option<Encoding> {
            Some(Encoding::Json)
        }
    }
    let mut client = Client::over(Refuses, Version::V2_1);
    let get = GetRequest::default().with(|made| made.unique_identifier = Some("nothing".into()));
    let options = CallOptions::new().mask_names(MaskNames::Number);
    let Err(Error::Server { sent, .. }) = client.send_with(&get, &options) else {
        panic!("not refused by the server")
    };
    let sent = sent.unwrap();
    assert_eq!(sent.operation, Some(Operation::Get.into()));
    assert_eq!(sent.encoding, Some(Encoding::Json));
    assert_eq!(sent.settings, Settings::new().mask_names(MaskNames::Number));
    assert_eq!(sent.profile, None);
    let nobody = Client::builder("127.0.0.1").port(1).connect().unwrap_err();
    assert!(!matches!(nobody, Error::Server { .. }));
}

#[test]
fn common_error_with_a_long_identifier() {
    for row in rows("error_with_a_long_identifier") {
        let whole = "k".repeat(row[0].parse().unwrap());
        let transport = Canned(hex(row[1]), Arc::default());
        let mut client = Client::over(transport, Version::V2_1);
        let error = client.destroy("key").send().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        let said = error.to_string();
        assert!(said.contains(&"k".repeat(128)), "{said}");
        assert!(!said.contains(&"k".repeat(129)), "{said}");
        assert_eq!(said.contains("of 300 characters"), whole.len() > 128);
        assert!(
            matches!(&error, Error::IdentifierMismatch { answered, .. } if *answered == whole),
            "{error:?}"
        );
    }
}

// Batches.

/// Answers as the server does, with each Operation of *Query* an Integer.
struct IntegerOperations(Shared);

impl Transport for IntegerOperations {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        fn change(item: &mut Ttlv, inside: bool) {
            let payload = item.tag == Tag::ResponsePayload;
            if inside && item.tag == Tag::Operation {
                if let Value::Enumeration(operation) = item.value {
                    item.value = Value::Integer(operation as i32);
                }
            } else if let Value::Structure(items) = &mut item.value {
                items.iter_mut().for_each(|item| change(item, payload));
            }
        }
        let mut answer = ttlv::decode(&self.0.exchange(request)?).unwrap();
        change(&mut answer, false);
        Ok(ttlv::encode(&answer).unwrap())
    }
}

#[test]
fn common_batch_answer_that_cannot_be_read() {
    let transport = IntegerOperations(Shared::new(&[Version::V2_1]));
    let mut client = Client::over(transport, Version::V2_1);
    let mut batch = client.batch();
    let query = batch
        .add(
            &QueryRequest::default()
                .with(|made| made.query_functions = vec![QueryFunction::QueryOperations.into()]),
        )
        .unwrap();
    let versions = batch.add(&DiscoverVersionsRequest::default()).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(
        results.get(&query).unwrap_err().kind(),
        ErrorKind::InvalidResponse
    );
    let payload = results.payload(&query).unwrap();
    assert!(payload.child(Tag::Operation).is_some());
    results.get(&versions).unwrap();
}

#[test]
fn common_batch_with_the_request_as_it_was_added() {
    let (mut client, shared) = in_memory();
    let mut request = destroy("first");
    let mut batch = client.batch();
    batch.add(&request).unwrap();
    request.unique_identifier = Some("second".into());
    batch.add(&request).unwrap();
    batch.send().unwrap();
    let sent = received(&shared).pop().unwrap();
    let named: Vec<&Value> = sent
        .batch_items
        .iter()
        .map(|item| &item.payload[0].value)
        .collect();
    let expected = ["first", "second"].map(|id| Value::TextString(id.into()));
    assert_eq!(named, expected.iter().collect::<Vec<_>>());
}

#[test]
fn common_batch_with_the_receipt_of_another() {
    let (mut client, _) = in_memory();
    let mut batch = client.batch();
    let receipt = batch.add(&DiscoverVersionsRequest::default()).unwrap();
    batch.send().unwrap();
    let mut batch = client.batch();
    batch.add(&DiscoverVersionsRequest::default()).unwrap();
    assert!(batch.send().unwrap().get(&receipt).is_err());
}

#[test]
fn common_batch_is_sent_once() {
    let (mut client, shared) = in_memory();
    let mut batch = client.batch();
    let receipt = batch.add(&DiscoverVersionsRequest::default()).unwrap();
    batch.send().unwrap();
    batch.send().unwrap_err();
    batch.extensions(&receipt, Vec::new()).unwrap_err();
    assert_eq!(received(&shared).len(), 1);
}

#[test]
fn common_batch_setting_taken_back() {
    let (mut client, shared) = in_memory();
    let refuses = Arc::new(AtomicBool::new(true));
    let hook = refuses.clone();
    client.set_request_hook(move |_| {
        if hook.load(Ordering::SeqCst) {
            Verdict::Refuse("not now".to_string())
        } else {
            Verdict::Send
        }
    });
    let mut batch = client
        .batch()
        .on_error(BatchErrorContinuationOption::Continue)
        .client_correlation_value("first")
        .any_order();
    batch.add(&destroy("a-key")).unwrap();
    let refused = batch.send().unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Refused);
    assert!(refused.nothing_was_sent() && received(&shared).is_empty());
    refuses.store(false, Ordering::SeqCst);
    batch.clear_settings();
    batch.send().unwrap();
    let header = &received(&shared)[0].header;
    assert_eq!(header.client_correlation_value, None);
    assert_eq!(header.batch_error_continuation_option, None);
    assert_eq!(header.batch_order_option, None);
}

#[test]
fn common_batch_that_is_empty() {
    let (mut client, shared) = in_memory();
    client.batch().send().unwrap_err();
    assert!(received(&shared).is_empty());
}

#[test]
fn common_shortcut_of_each_operation() {
    let rows = rows("shortcut_of_each_operation");
    for row in &rows {
        let sent = Arc::<Mutex<Vec<Vec<u8>>>>::default();
        let mut client = Client::over(Canned(Vec::new(), Arc::clone(&sent)), Version::V3_0);
        let certificate =
            || ManagedObject::Certificate(Certificate::new(CertificateType::X509, b"der".to_vec()));
        // It is not answered: what is sent is what matters.
        let _ = match row[0] {
            "hash" => {
                let parameters = CryptographicParameters::default()
                    .with(|made| made.hashing_algorithm = Some(HashingAlgorithm::Sha256.into()));
                client.hash(parameters, b"abc").send().err()
            }
            "check" => client.check("k").send().err(),
            "encapsulate" => client.encapsulate("k").send().err(),
            "derive_key" => {
                let parameters = DerivationParameters::default()
                    .with(|made| made.derivation_data = vec![b"d".to_vec().into()]);
                let (of, method) = (ObjectType::SecretData, DerivationMethod::Hmac);
                client.derive_key(of, "k", method, parameters).send().err()
            }
            "import" => client.import("k", certificate()).send().err(),
            "put" => client.put("k", certificate()).send().err(),
            "create_split_key" => client
                .create_split_key(3, 2, SplitKeyMethod::Xor)
                .send()
                .err(),
            "query" => client.query([QueryFunction::QueryOperations]).send().err(),
            "adjust_attribute" => client
                .adjust_attribute("k", Tag::UsageLimitsCount, AdjustmentType::Increment)
                .send()
                .err(),
            "interop" => client.interop(InteropFunction::Begin, "m1").send().err(),
            "get_usage_allocation" => client.get_usage_allocation("k", 5).send().err(),
            "ping" => client.ping().send().err(),
            other => panic!("{other}"),
        };
        let message = ttlv::decode(&sent.lock().unwrap()[0]).unwrap();
        let payload = message
            .child(Tag::BatchItem)
            .and_then(|item| item.child(Tag::RequestPayload))
            .unwrap();
        assert_eq!(ttlv::encode(payload).unwrap(), hex(row[1]), "{}", row[0]);
    }
}

// Pools.

#[cfg(feature = "tokio")]
#[tokio::test]
async fn common_pool_of_size_zero() {
    let builder = || Client::builder("127.0.0.1").port(1).version(Version::V2_1);
    let refused = builder().pool(0).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Configuration);
    let refused = builder().pool_async(0).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Configuration);
}

#[test]
fn common_credentials_in_their_order() {
    let pool = Client::builder("127.0.0.1")
        .port(1)
        .version(Version::V2_1)
        .credential(Credential::username_and_password("ana", None))
        .credential(Credential::device(
            Some("serial-1".into()),
            None,
            None,
            None,
            None,
            None,
        ))
        .pool(1)
        .unwrap();
    let get = GetRequest::default().with(|made| made.unique_identifier = Some("a-key".into()));
    let shown = pool.preview_request(&get, &CallOptions::default()).unwrap();
    let place = |word: &str| {
        shown
            .find(word)
            .unwrap_or_else(|| panic!("{word}: {shown}"))
    };
    assert!(place("UsernameAndPassword") < place("Device"), "{shown}");
}

#[test]
fn common_pool_checks_without_a_connection() {
    let pool = Client::builder("127.0.0.1")
        .port(1)
        .version(Version::V2_1)
        .pool(1)
        .unwrap();
    let get = GetRequest::default().with(|made| made.unique_identifier = Some("a-key".into()));
    let options = CallOptions::default();
    pool.validate_request(&get, &options).unwrap();
    let shown = pool.preview_request(&get, &options).unwrap();
    assert!(shown.contains("a-key"), "{shown}");
    assert_eq!((pool.in_use(), pool.idle()), (0, 0));
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;
    use kmipkit::aio::{AsyncTransport, Exchange, Pool};
    use tokio::sync::Notify;

    impl AsyncTransport for Failing {
        fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
            Box::pin(async { Err(self.error()) })
        }
    }

    #[tokio::test]
    async fn common_transport_that_says_its_error() {
        for row in rows("transport_that_says_its_error") {
            let mut client = Client::over(Failing(row[0]), Version::V2_1);
            is_said(row[0], &client.destroy("a-key").send().unwrap_err());
            let pool = Pool::over(Failing(row[0]), Version::V2_1);
            is_said(row[0], &pool.send(&destroy("a-key")).await.unwrap_err());
        }
    }

    /// Answers once it is told to, and says when it was asked.
    #[derive(Clone)]
    struct Told {
        to: Shared,
        asked: Arc<Notify>,
        answers: Arc<Notify>,
        limit: Duration,
    }

    impl Told {
        fn new() -> Told {
            Told {
                to: Shared::new(&[Version::V2_1]),
                asked: Arc::default(),
                answers: Arc::default(),
                limit: Duration::from_secs(60),
            }
        }
    }

    impl AsyncTransport for Told {
        fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
            Box::pin(async move {
                self.asked.notify_one();
                self.answers.notified().await;
                let ttlv = self.to.exchange(request)?;
                Ok(transport::Received { ttlv, text: None })
            })
        }

        fn exchange_timeout(&self) -> Option<Duration> {
            Some(self.limit)
        }
    }

    #[tokio::test]
    async fn common_async_transport_with_a_time_of_its_own() {
        let mut never = Told::new();
        never.limit = Duration::from_millis(50);
        let started = Instant::now();
        let error = Pool::over(never, Version::V2_1)
            .send(&destroy("a-key"))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Timeout);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[tokio::test]
    async fn common_async_transport_with_a_wait_of_its_own() {
        let told = Told::new();
        let (asked, answers) = (Arc::clone(&told.asked), Arc::clone(&told.answers));
        let pool = Pool::over(told, Version::V2_1);
        pool.set_pool_wait(Some(Duration::from_millis(50)));
        let first = tokio::spawn({
            let pool = pool.clone();
            async move { pool.send(&destroy("a-key")).await }
        });
        asked.notified().await;
        let started = Instant::now();
        let error = pool.send(&destroy("a-key")).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PoolTimeout);
        assert!(started.elapsed() < Duration::from_secs(20));
        answers.notify_one();
        assert_eq!(first.await.unwrap().unwrap_err().kind(), ErrorKind::Server);
    }

    /// Gives the same answer to every request.
    #[derive(Clone)]
    struct Always(Vec<u8>);

    impl AsyncTransport for Always {
        fn exchange_keeping_text<'a>(&'a mut self, _request: &'a [u8]) -> Exchange<'a> {
            let ttlv = self.0.clone();
            Box::pin(async move { Ok(transport::Received { ttlv, text: None }) })
        }
    }

    /// `common_refusal_in_another_version`, with the asynchronous client and the pool, and
    /// the agreement on the version, which each of the two clients does by itself.
    #[tokio::test]
    async fn a_refusal_in_another_version_through_the_asynchronous_client() {
        for row in rows("refusal_in_another_version") {
            let always = || Always(hex(row[1]));
            let mut client = kmipkit::aio::Client::over(always(), Version::V2_1);
            let pool = Pool::over(always(), Version::V2_1);
            let mut errors = vec![
                client.destroy("key").send().await.unwrap_err(),
                client
                    .send_raw(&destroy("key"), &CallOptions::new())
                    .await
                    .unwrap_err(),
                pool.send(&destroy("key")).await.unwrap_err(),
            ];
            let mut batch = client.batch();
            batch.add(&destroy("key")).unwrap();
            errors.push(batch.send().await.unwrap_err());
            for error in errors {
                if row[0] == "done" {
                    assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");
                    continue;
                }
                let said = error.to_string();
                assert!(
                    said.contains("Destroy refused (Invalid Message) in KMIP 1.4"),
                    "{said}"
                );
                let Error::Server {
                    reason, message, ..
                } = error
                else {
                    panic!("{said}");
                };
                assert_eq!(reason.unwrap(), ResultReason::InvalidMessage);
                assert_eq!(message.unwrap(), "it cannot be read");
            }
            let agreed = [
                kmipkit::aio::Client::negotiate(always()).await.map(drop),
                Pool::negotiate(always()).await.map(drop),
            ];
            for error in agreed.map(Result::unwrap_err) {
                let expected = match row[0] {
                    "done" => ErrorKind::InvalidResponse,
                    _ => ErrorKind::NoCommonVersion,
                };
                assert_eq!(error.kind(), expected, "{error}");
            }
        }
    }

    #[tokio::test]
    async fn common_trace_of_a_cancelled_call() {
        let told = Told::new();
        let pool = Pool::over(told.clone(), Version::V2_1);
        let (events, seen) = mpsc::channel();
        pool.set_trace(move |event| {
            if let Event::Cancelled { sent, .. } = event {
                events.send(*sent).unwrap();
            }
        });
        let judged = Arc::new(Notify::new());
        let hook = Arc::clone(&judged);
        pool.set_request_hook(move |_| {
            hook.notify_one();
            Verdict::Send
        });
        let request = DiscoverVersionsRequest::default();
        tokio::select! {
            biased;
            () = judged.notified() => {}
            _ = pool.send(&request) => panic!("it ended"),
        }
        pool.clear_request_hook();
        tokio::select! {
            biased;
            () = told.asked.notified() => {}
            _ = pool.send(&request) => panic!("it ended"),
        }
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [false, true]);
    }

    #[tokio::test]
    async fn common_async_pool_closed_at_once() {
        for waits in [false, true] {
            let told = Told::new();
            let pool = Pool::over(told.clone(), Version::V2_1);
            let give = || {
                let pool = pool.clone();
                tokio::spawn(async move { pool.send(&DiscoverVersionsRequest::default()).await })
            };
            let first = give();
            told.asked.notified().await;
            let second = give();
            while pool.in_flight() < 2 {
                tokio::task::yield_now().await;
            }
            let closing = pool.clone();
            let closed = tokio::spawn(async move {
                if waits {
                    closing.close_and_wait().await;
                } else {
                    closing.close_now();
                }
            });
            while !pool.is_closed() {
                tokio::task::yield_now().await;
            }
            let refused = pool.send(&destroy("a-key")).await.unwrap_err();
            assert!(matches!(refused, Error::PoolClosed), "{refused:?}");
            assert_eq!(closed.is_finished(), !waits);
            told.answers.notify_one();
            first.await.unwrap().unwrap();
            if waits {
                told.asked.notified().await;
                assert!(!closed.is_finished());
                told.answers.notify_one();
                second.await.unwrap().unwrap();
            } else {
                let error = second.await.unwrap().unwrap_err();
                assert!(matches!(error, Error::PoolClosed), "{error:?}");
            }
            closed.await.unwrap();
            assert_eq!(pool.in_flight(), 0);
        }
        let pool = Pool::over(Told::new(), Version::V2_1);
        let mut client = pool.acquire().await.unwrap();
        pool.close_now();
        let refused = client.send(&destroy("a-key")).await.unwrap_err();
        assert!(matches!(refused, Error::PoolClosed), "{refused:?}");
    }

    #[tokio::test]
    async fn common_async_pool_closed_by_its_hook() {
        let pool = Pool::over(Told::new(), Version::V2_1);
        let closing = pool.clone();
        pool.set_request_hook(move |_| {
            closing.close_now();
            Verdict::Send
        });
        (pool.validate_request(&destroy("a-key"), &CallOptions::new())).unwrap();
        assert!(pool.is_closed());
        pool.close_and_wait().await;

        let pool = Pool::over(Told::new(), Version::V2_1);
        let (asked, waiting) = std::sync::mpsc::channel();
        let (tell, told) = std::sync::mpsc::channel::<()>();
        let told = std::sync::Mutex::new(told);
        pool.set_request_hook(move |_| {
            asked.send(()).unwrap();
            told.lock().unwrap().recv().unwrap();
            Verdict::Send
        });
        let checking = pool.clone();
        let check = std::thread::spawn(move || {
            checking.validate_request(&destroy("a-key"), &CallOptions::new())
        });
        waiting.recv().unwrap();
        pool.close_now();
        assert!(pool.is_closed() && !check.is_finished());
        tell.send(()).unwrap();
        check.join().unwrap().unwrap();
        pool.close_and_wait().await;
    }

    /// An opening is ended as any other future: it is dropped.
    #[tokio::test]
    async fn common_async_pool_opening_that_is_ended() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let minute = Some(Duration::from_secs(60));
        let opening = Client::builder("127.0.0.1")
            .port(silent.local_addr().unwrap().port())
            .connect_timeout(minute)
            .timeout(minute)
            .pool_async(1);
        let started = Instant::now();
        tokio::time::timeout(Duration::from_millis(200), opening)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    struct NeverAsked;

    impl AsyncTransport for NeverAsked {
        fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
            panic!("it was asked")
        }
    }

    #[test]
    fn common_pool_counts_after_closing() {
        let pool = Client::builder("127.0.0.1").port(1).pool(3).unwrap();
        let other = kmipkit::aio::Pool::over(NeverAsked, Version::V2_1);
        assert_eq!((pool.size(), other.size()), (3, 1));
        pool.close_now();
        other.close_now();
        assert_eq!((pool.size(), pool.idle(), pool.in_use()), (3, 0, 0));
        assert_eq!((other.size(), other.idle(), other.in_use()), (1, 0, 0));
        assert_eq!(other.in_flight(), 0);
    }

    #[test]
    fn common_async_pool_says_its_version() {
        let pool = Pool::over(NeverAsked, Version::V2_0);
        assert_eq!(pool.version(), Version::V2_0);
    }
}

// Envelope encryption, and what is made with it.

#[test]
fn common_envelope_vectors() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/envelope/vectors");
    let folder = std::path::Path::new(folder);
    let list = fs::read_to_string(folder.join("vectors.txt")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for line in list.lines().filter(|line| !line.starts_with('#')) {
        let words: Vec<&str> = line.split(' ').collect();
        let info = envelope::info(&fs::read(folder.join(words[1])).unwrap());
        if words[0] == "invalid" {
            assert_eq!(info.unwrap_err().kind(), ErrorKind::Integrity, "{line}");
            invalid += 1;
            continue;
        }
        let info = info.unwrap();
        assert_eq!(info.key, "vector-kms-key", "{line}");
        assert_eq!(info.segment_size.to_string(), words[2], "{line}");
        assert_eq!(info.plaintext_size as usize, hex(words[6]).len(), "{line}");
        valid += 1;
    }
    assert!(valid >= 8 && invalid >= 11, "{valid} {invalid}");
}

/// A setting takes the envelope by value: none can wait for a call.
#[test]
fn common_envelope_cleared_while_calls_run() {
    struct Late(mpsc::Sender<()>, mpsc::Receiver<()>, Arc<AtomicBool>);
    impl io::Read for Late {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.send(()).unwrap();
            let in_time = self.1.recv_timeout(Duration::from_secs(10)).is_ok();
            self.2.store(in_time, Ordering::SeqCst);
            Ok(0)
        }
    }
    let (mut client, shared) = in_memory();
    shared.0.lock().unwrap().authenticates = true;
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    let key = created.unique_identifier;
    client.activate(&key).send().unwrap();
    let envelope = Envelope::new(&key).reuse_data_key(100, Duration::from_secs(3600));
    let (reading, begun) = mpsc::channel();
    let (clearing, cleared) = mpsc::channel();
    let (in_time, done) = (Arc::new(AtomicBool::new(false)), AtomicBool::new(false));
    let late = Late(reading, cleared, Arc::clone(&in_time));
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut own = Client::over(shared.clone(), Version::V2_1);
                while !done.load(Ordering::SeqCst) {
                    envelope.seal(&mut own, b"value", b"").unwrap();
                }
            });
        }
        scope.spawn(|| {
            let sealed = envelope.seal_stream(&mut client, late, io::sink(), b"");
            done.store(true, Ordering::SeqCst);
            sealed.unwrap();
        });
        begun.recv().unwrap();
        thread::sleep(Duration::from_millis(200));
        envelope.clear_data_keys();
        clearing.send(()).unwrap();
    });
    assert!(
        in_time.load(Ordering::SeqCst),
        "it waited for the calls running"
    );
}

#[test]
fn common_envelope_time_under_a_millisecond() {
    let (mut client, shared) = in_memory();
    shared.0.lock().unwrap().authenticates = true;
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    let key = created.unique_identifier;
    client.activate(&key).send().unwrap();
    let envelope = Envelope::new(key.to_string()).reuse_data_key(200, Duration::from_micros(900));
    let start = Instant::now();
    for sealed in 1.. {
        envelope.seal(&mut client, b"", b"").unwrap();
        let encrypts = received(&shared)
            .iter()
            .filter(|message| message.batch_items[0].operation == Operation::Encrypt)
            .count();
        if encrypts < sealed {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no data key was used twice"
        );
    }
}

fn tape_format(name: &str) -> TapeFormat {
    match name {
        "lto" => TapeFormat::Lto,
        "lto4" => TapeFormat::Lto4,
        "lto5" => TapeFormat::Lto5,
        "lto6" => TapeFormat::Lto6,
        "lto7" => TapeFormat::Lto7,
        other => panic!("{other}"),
    }
}

#[test]
fn common_tape_key_attributes() {
    for row in rows("tape_key_attributes") {
        let (format, u, a) = (tape_format(row[0]), hex(row[1]), hex(row[2]));
        let barcode = String::from_utf8(hex(row[3])).unwrap();
        let name = Attribute::AlternativeName(AlternativeName::new(
            barcode.clone(),
            AlternativeNameType::UninterpretedTextString,
        ));
        let key = Attribute::ApplicationSpecificInformation(
            ApplicationSpecificInformation::new(row[4])
                .with(|made| made.data = Some(row[5].into())),
        );
        assert_eq!(tape::key_identifier(format, &u, &a).unwrap(), row[5]);
        let located = tape::attributes_to_locate(format, &u, &a).unwrap();
        assert_eq!(located, std::slice::from_ref(&key), "{row:?}");
        let created = tape::attributes_to_create(format, &u, &a, &barcode).unwrap();
        assert_eq!(created, [name, key], "{row:?}");
    }
}

#[test]
fn common_tape_key_refused() {
    // Of the wrong arguments this is the kind in Rust.
    let refused = |error: kmipkit::Error, words: &str| {
        assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{error}");
        assert!(error.to_string().contains(words), "{error}");
    };
    for row in rows("tape_key_refused") {
        let format = tape_format(row[0]);
        let [u, a] = [row[1], row[2]].map(|size| vec![171; size.parse().unwrap()]);
        let identifier = tape::key_identifier(format, &u, &a);
        let created = tape::attributes_to_create(format, &u, &a, "XXA012A1");
        let located = tape::attributes_to_locate(format, &u, &a);
        if let Ok(length) = row[3].parse::<usize>() {
            assert_eq!(identifier.unwrap().len(), length, "{row:?}");
            assert_eq!((created.unwrap().len(), located.unwrap().len()), (2, 1));
        } else {
            let words = row[3].replace('_', " ");
            refused(identifier.unwrap_err(), &words);
            refused(created.unwrap_err(), &words);
            refused(located.unwrap_err(), &words);
        }
    }
    let empty = tape::attributes_to_create(TapeFormat::Lto4, &[1], &[2], "");
    refused(empty.unwrap_err(), "the barcode of the tape is empty");
    let zero = tape::attributes_to_create(TapeFormat::Lto4, &[1], &[2], "XXA\x00012A1");
    refused(zero.unwrap_err(), "zero byte");
}

#[test]
fn common_envelope_limits() {
    let limits: Vec<Vec<String>> = [
        ("segment_size", u64::from(envelope::SEGMENT_SIZE)),
        ("min_segment_size", u64::from(envelope::MIN_SEGMENT_SIZE)),
        ("max_segment_size", u64::from(envelope::MAX_SEGMENT_SIZE)),
        ("reuse_bytes", envelope::REUSE_BYTES),
        ("max_reuse_messages", envelope::MAX_REUSE_MESSAGES),
        ("max_reuse_bytes", envelope::MAX_REUSE_BYTES),
    ]
    .map(|(name, value)| vec![name.to_string(), value.to_string()])
    .to_vec();
    assert_eq!(limits, rows("envelope_limits"));
    assert_eq!(Envelope::new("a-key").key().to_string(), "a-key");
}

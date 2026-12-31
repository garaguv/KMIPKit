//! What vendors add to KMIP: the client sends their items where the call
//! puts them, keeps the ones a response brings, reads them when asked by the
//! vendor's own types, and refuses to send what the product does not have.

mod fake;

use std::sync::{Arc, Mutex};

use fake::Shared;
use kmipkit::client::WithAttributes;
use kmipkit::codec::{Naming, json, xml};
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{
    CreateResponse, GetResponse, KeyPurpose, Payload, PollResponse,
};
use kmipkit::spec::{EXTENSION_TAGS, ItemType, ObjectType, Operation, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Limits, TagId, Ttlv, Value};
use kmipkit::vendors::cosmian::{self, Extensions};
use kmipkit::vendors::{
    ExtensionItems, Life, Product, ProductVersion, Since, TagEntry, ValueEntry, Vendor,
};
use kmipkit::{Client, Error, Version, protocol};

const VERSION: Version = Version::V2_1;

/// A transport that answers every request with the same message and keeps
/// what it was sent.
struct Canned {
    answer: Vec<u8>,
    sent: Arc<Mutex<Vec<Ttlv>>>,
}

impl Transport for Canned {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.sent
            .lock()
            .unwrap()
            .push(ttlv::decode(request).unwrap());
        Ok(self.answer.clone())
    }
}

/// A client whose server answers a Create with these payload fields, and
/// the messages it sends.
fn client_answered(payload: Vec<Ttlv>) -> (Client, Arc<Mutex<Vec<Ttlv>>>) {
    let message = ResponseMessage {
        header: ResponseHeader::new(VERSION, 0),
        batch_items: vec![ResponseBatchItem::success(Operation::Create, payload)],
    };
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = Canned {
        answer: ttlv::encode(&message.encode().unwrap()).unwrap(),
        sent: Arc::clone(&sent),
    };
    (Client::over(transport, VERSION), sent)
}

fn created() -> Vec<Ttlv> {
    CreateResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: "id-1".into(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    }
    .encode(VERSION)
    .unwrap()
}

fn text(tag: impl Into<TagId>, value: &str) -> Ttlv {
    Ttlv::new(tag, Value::TextString(value.into()))
}

/// A tag of the extension range that no vendor's tables have.
fn unlisted_tag() -> TagId {
    TagId::new(*EXTENSION_TAGS.end()).unwrap()
}

// A vendor an application describes by itself. Its tag has the number of
// Cosmian's *Certificate Attributes*, for another thing.
const fn since(major: u16, since_is: Since) -> Life {
    Life {
        since: ProductVersion::new(major, 0, 0),
        since_is,
        until: None,
    }
}
static EXAMPLE_TAGS: [TagEntry; 1] = [TagEntry {
    value: *EXTENSION_TAGS.start() + 1,
    name: "Tenant",
    wire_name: "Tenant",
    item_type: ItemType::TextString,
    life: since(2, Since::Introduced),
}];
static EXAMPLE_VALUES: [ValueEntry; 1] = [ValueEntry {
    enumeration: "Recommended Curve",
    tags: &[Tag::RecommendedCurve],
    value: 0x8000_0001,
    name: "Example Curve",
    wire_name: "ExampleCurve",
    life: since(1, Since::Verified),
}];
static EXAMPLE: Vendor = Vendor {
    product: "Example KMS",
    tags: &EXAMPLE_TAGS,
    values: &EXAMPLE_VALUES,
};

#[test]
fn a_response_keeps_the_fields_of_vendors() {
    let subject = text(Tag::CertificateSubjectCn, "kmipkit");
    let theirs = cosmian::Tag::CertificateAttributes.structure(vec![subject.clone()]);
    let unlisted = Ttlv::new(unlisted_tag(), Value::Integer(7));
    let mut payload = created();
    payload.insert(1, theirs.clone());
    payload.push(unlisted.clone());

    let (mut client, _) = client_answered(payload.clone());
    let response = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(response.unique_identifier, "id-1".into());
    assert_eq!(response.extensions, [theirs.clone(), unlisted.clone()]);

    // Nothing is interpreted until the caller says whose the items are.
    assert_eq!(
        response.cosmian_certificate_attributes().unwrap(),
        Some(&[subject][..])
    );
    assert_eq!(response.extension_item(unlisted_tag()), Some(&unlisted));
    // In a batch, too.
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let receipt = batch.add(&create).unwrap();
    let inside = batch.send().unwrap().get(&receipt).unwrap();
    assert_eq!(inside.extensions, response.extensions);

    // They are part of what the response says, and are written back.
    let mut fields = created();
    fields.extend([theirs, unlisted]);
    assert_eq!(response.encode(VERSION).unwrap(), fields);
    assert_ne!(
        response,
        CreateResponse::decode(&created(), VERSION).unwrap()
    );

    // A field of KMIP that does not belong is still an error.
    let mut wrong = created();
    wrong.push(text(Tag::Comment, "not a field of Create"));
    let (mut client, _) = client_answered(wrong);
    assert!(matches!(
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send(),
        Err(Error::InvalidResponse(protocol::Error::Unexpected { .. }))
    ));
}

#[test]
fn the_responses_written_by_hand_keep_them_too() {
    let extension = Ttlv::new(unlisted_tag(), Value::Integer(7));

    let mut client = Client::over(Shared::new(&[VERSION]), VERSION);
    let id = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    let key = client.get(&id).send().unwrap();
    let mut fields = key.encode(VERSION).unwrap();
    fields.insert(0, extension.clone());
    let read = GetResponse::decode(&fields, VERSION).unwrap();
    assert_eq!(read.extensions, std::slice::from_ref(&extension));
    assert_eq!(read.object, key.object);
    assert_eq!(read.encode(VERSION).unwrap().last(), Some(&extension));

    // Poll: the fields of the operation polled apart from the vendor's.
    let polled = PollResponse::decode(&fields, VERSION).unwrap();
    assert_eq!(polled.extensions, std::slice::from_ref(&extension));
    let payload: GetResponse = polled.payload(VERSION).unwrap();
    assert_eq!(payload.extensions, std::slice::from_ref(&extension));
    assert_eq!(payload.object, key.object);
    let whole: GetResponse = polled.response(VERSION).unwrap();
    assert_eq!(
        (whole.extensions, whole.object),
        (vec![extension], key.object)
    );
}

#[test]
fn vendor_items_are_sent_where_the_call_puts_them() {
    let attribute = cosmian::Tag::CertificateAttributes
        .structure(vec![text(Tag::CertificateSubjectCn, "kmipkit")]);
    let field = text(unlisted_tag(), "a field of the payload");

    let (mut client, sent) = client_answered(created());
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .cryptographic_algorithm(cosmian::CryptographicAlgorithm::Covercrypt)
        .attribute(attribute.clone())
        .extension_field(field.clone())
        .send()
        .unwrap();

    let message = RequestMessage::decode(&sent.lock().unwrap()[0]).unwrap();
    let payload = &message.batch_items[0].payload;
    assert_eq!(payload.last(), Some(&field));
    let attributes = payload
        .iter()
        .find(|item| item.tag == Tag::Attributes)
        .unwrap();
    let Value::Structure(attributes) = &attributes.value else {
        panic!("{attributes:?}");
    };
    assert_eq!(attributes.last(), Some(&attribute));
    let covercrypt = cosmian::CryptographicAlgorithm::Covercrypt.value();
    assert!(attributes.contains(&Ttlv::new(
        Tag::CryptographicAlgorithm,
        Value::Enumeration(covercrypt)
    )));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_product_told_to_an_asynchronous_pool_is_checked_too() {
    use kmipkit::aio::{AsyncTransport, Exchange, Pool};
    use kmipkit::client::CallOptions;
    use kmipkit::protocol::operations::DiscoverVersionsRequest;

    struct Unused;
    impl AsyncTransport for Unused {
        fn exchange_keeping_text<'a>(&'a mut self, _request: &'a [u8]) -> Exchange<'a> {
            panic!("nothing is sent")
        }
    }
    let request = DiscoverVersionsRequest {
        protocol_versions: Vec::new(),
    };
    let options = CallOptions::new().extension_field(text(EXAMPLE_TAGS[0].id(), "a tenant"));
    let pool = Pool::over(Unused, VERSION);
    pool.validate_request(&request, &options).unwrap();
    pool.add_vendor(Product::at(&EXAMPLE, ProductVersion::new(1, 0, 0)));
    let sent = pool
        .acquire()
        .await
        .unwrap()
        .send_with(&request, &options)
        .await;
    for refused in [pool.validate_request(&request, &options), sent.map(drop)] {
        assert!(matches!(refused, Err(Error::NotInProduct { .. })));
    }
    // It was not a failure of the connection.
    assert_eq!(pool.idle(), 1);

    let mut client = kmipkit::aio::Client::over(Unused, VERSION);
    client.add_vendor(Product::at(&EXAMPLE, ProductVersion::new(1, 0, 0)));
    let refused = client.send_with(&request, &options).await;
    assert!(matches!(refused, Err(Error::NotInProduct { .. })));
}

#[test]
fn what_the_product_does_not_have_is_not_sent() {
    let tenant = || text(EXAMPLE_TAGS[0].id(), "a tenant");
    let at = |major| Product::at(&EXAMPLE, ProductVersion::new(major, 0, 0));

    let (mut client, sent) = client_answered(created());
    client.add_vendor(at(1));
    match client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .extension_field(tenant())
        .send()
    {
        Err(Error::NotInProduct {
            what,
            product,
            version,
        }) => {
            assert_eq!((what, product), ("Tenant", "Example KMS"));
            assert_eq!(version.to_string(), "1.0.0");
        }
        other => panic!("{other:?}"),
    }
    assert!(sent.lock().unwrap().is_empty(), "nothing was sent");
    // As an attribute, too; and everything else goes on working.
    assert!(matches!(
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .attribute(tenant())
            .send(),
        Err(Error::NotInProduct { .. })
    ));
    // In a request of a batch, too.
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let receipt = batch.add(&create).unwrap();
    batch.extensions(&receipt, vec![tenant()]).unwrap();
    assert!(matches!(batch.send(), Err(Error::NotInProduct { .. })));
    assert!(sent.lock().unwrap().is_empty(), "nothing was sent");
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();

    // The version that has it; and a product whose version nobody said.
    for product in [at(2), Product::from(&EXAMPLE)] {
        let (mut client, sent) = client_answered(created());
        client.add_vendor(product);
        let call = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .extension_field(tenant());
        call.send().unwrap();
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    // Cosmian's tag has the same number: its tables decide for its server.
    let (mut client, sent) = client_answered(created());
    client.add_vendor(cosmian::version(5, 30, 0));
    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .extension_field(tenant());
    call.send().unwrap();
    assert_eq!(sent.lock().unwrap().len(), 1);
}

#[test]
fn vendor_names_in_json_and_xml() {
    let limits = Limits::default();
    let curve = Ttlv::new(Tag::RecommendedCurve, Value::Enumeration(0x8000_0001));
    let item = cosmian::Tag::CertificateAttributes.structure(vec![curve.clone()]);
    let nobody = Naming::default();
    let mut reading = Naming::default();
    reading.vendors = vec![&cosmian::VENDOR];
    let mut writing = reading.clone();
    writing.vendor_names = true;

    // Written in hexadecimal unless told otherwise, as the Profiles say.
    let hexadecimal = concat!(
        r#"{"tag":"0x540001","value":["#,
        r#"{"tag":"RecommendedCurve","type":"Enumeration","value":"0x80000001"}]}"#
    );
    let named = concat!(
        r#"{"tag":"CertificateAttributes","value":["#,
        r#"{"tag":"RecommendedCurve","type":"Enumeration","value":"CURVEED25519"}]}"#
    );
    assert_eq!(json::encode(&item).unwrap(), hexadecimal);
    assert_eq!(json::encode_naming(&item, &reading).unwrap(), hexadecimal);
    assert_eq!(json::encode_naming(&item, &writing).unwrap(), named);

    // Read both ways once the vendor is known; by name, not without it.
    for names in [&reading, &writing] {
        assert_eq!(json::decode_naming(named, &limits, names).unwrap(), item);
        let read = json::decode_naming(hexadecimal, &limits, names);
        assert_eq!(read.unwrap(), item);
    }
    assert_eq!(json::decode(hexadecimal).unwrap(), item);
    assert!(json::decode(named).is_err());
    assert!(json::decode_naming(named, &limits, &nobody).is_err());

    // XML: the name is the element.
    let xml_named = concat!(
        "<CertificateAttributes>\n",
        "  <RecommendedCurve type=\"Enumeration\" value=\"CURVEED25519\"/>\n",
        "</CertificateAttributes>\n"
    );
    assert_eq!(xml::encode_naming(&item, &writing).unwrap(), xml_named);
    assert!(
        xml::encode(&item)
            .unwrap()
            .starts_with("<TTLV tag=\"0x540001\">")
    );
    let read = xml::decode_naming(xml_named, &limits, &reading);
    assert_eq!(read.unwrap(), item);
    assert_eq!(xml::decode(&xml::encode(&item).unwrap()).unwrap(), item);
    assert!(xml::decode(xml_named).is_err());

    // Each vendor's names are its own: the first of the list that has one.
    let mut both = Naming::default();
    both.vendors = vec![&EXAMPLE, &cosmian::VENDOR];
    both.vendor_names = true;
    let text = json::encode_naming(&item, &both).unwrap();
    assert!(text.contains(r#""tag":"Tenant""#) && text.contains("ExampleCurve"));
    assert_eq!(json::decode_naming(named, &limits, &both).unwrap(), item);
}

#[test]
fn a_name_kmip_uses_stays_with_kmip() {
    // Cosmian KMS calls its 0x88800006 "X25519MLKEM768", the name KMIP 3.0
    // gives to another value: the table leaves the vendor's without a name.
    let algorithm = cosmian::CryptographicAlgorithm::X25519MlKem768;
    assert_eq!(algorithm.entry().wire_name, "");
    let mut names = Naming::default();
    names.vendors = vec![&cosmian::VENDOR];
    names.vendor_names = true;
    let item = Ttlv::new(
        Tag::CryptographicAlgorithm,
        Value::Enumeration(algorithm.value()),
    );
    let written = json::encode_naming(&item, &names).unwrap();
    assert!(written.contains("0x88800006"), "{written}");

    let standard = written.replace("0x88800006", "X25519MLKEM768");
    let read = json::decode_naming(&standard, &Limits::default(), &names).unwrap();
    assert_ne!(read, item);
    assert!(matches!(read.value, Value::Enumeration(value) if value < 0x8000_0000));
}

#[test]
fn a_preview_names_the_items_of_the_vendors_of_the_client() {
    let (mut client, sent) = client_answered(created());
    client.add_vendor(cosmian::version(5, 30, 0));
    let curve = Ttlv::new(Tag::RecommendedCurve, Value::Enumeration(0x8000_0001));
    let item = cosmian::Tag::CertificateAttributes.structure(vec![curve]);
    let preview = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .extension_field(item)
        .preview()
        .unwrap();
    // For people, whether or not JSON and XML write them by name.
    assert!(preview.contains("Certificate Attributes"), "{preview}");
    assert!(
        preview.contains("RecommendedCurve: CURVEED25519"),
        "{preview}"
    );
    assert!(!preview.contains("0x540001"), "{preview}");
    assert!(sent.lock().unwrap().is_empty(), "nothing was sent");
}

#[test]
fn an_item_of_a_vendor_is_described_by_its_name_only_with_its_naming() {
    let item = cosmian::Tag::CertificateAttributes.structure(vec![]);
    assert!(!kmipkit::codec::describe(&item).contains("Certificate Attributes"));
    let mut names = Naming::default();
    names.vendors = vec![&cosmian::VENDOR];
    assert_eq!(
        kmipkit::codec::describe_naming(&item, &names),
        "Certificate Attributes\n"
    );
}

//! Every operation, with every field, in every form of a call: the requests
//! and the answers of `crates/kmipkit-ffi/tests/operations.txt`, against
//! the server of the tests of every language (`servers::serve_operations`).
//! That the list says what the types have is seen where it is written,
//! `crates/kmipkit-ffi/src/operation_samples.rs`.

#[allow(dead_code)] // only its rows
mod cases;
mod certificates;
mod fake;
mod servers;
mod starts;

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Arc, Mutex};

use certificates::Certificates;
use kmipkit::client::{ClientBuilder, Pool};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{self, Operation, Payload, Response};
use kmipkit::spec::{self, Enumeration, Tag};
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, ErrorKind, Version};

/// Calls `$each::<Request>(given)` for each operation, and gives how many.
macro_rules! every_operation {
    ($each:ident $given:tt $($await:tt)*) => {
        every_operation!(@ $each $given [$($await)*]
            ActivateRequest AddAttributeRequest AdjustAttributeRequest ArchiveRequest CancelRequest
            CertifyRequest CheckRequest CreateRequest CreateCredentialRequest CreateGroupRequest
            CreateKeyPairRequest CreateSplitKeyRequest CreateUserRequest DeactivateRequest
            DecapsulateRequest DecryptRequest DelegatedLoginRequest DeleteAttributeRequest
            DeriveKeyRequest DestroyRequest DiscoverVersionsRequest EncapsulateRequest
            EncryptRequest ExportRequest GetRequest GetAttributeListRequest GetAttributesRequest
            GetConstraintsRequest GetUsageAllocationRequest HashRequest ImportRequest
            InteropRequest JoinSplitKeyRequest LocateRequest LogRequest LoginRequest LogoutRequest
            MacRequest MacVerifyRequest ModifyAttributeRequest NotifyRequest ObliterateRequest
            ObtainLeaseRequest PingRequest Pkcs11Request PollRequest ProcessRequest PutRequest
            QueryRequest QueryAsynchronousRequestsRequest ReCertifyRequest ReKeyRequest
            ReKeyKeyPairRequest ReProvisionRequest RecoverRequest RegisterRequest RevokeRequest
            RngRetrieveRequest RngSeedRequest SetAttributeRequest SetConstraintsRequest
            SetDefaultsRequest SetEndpointRoleRequest SignRequest SignatureVerifyRequest
            ValidateRequest)
    };
    (@ $each:ident $given:tt $await:tt $($request:ident)*) => {{
        $( every_operation!(# $each $given $await $request); )*
        assert_eq!([$(stringify!($request)),*].len(), 66);
    }};
    (# $each:ident ($($given:tt)*) [$($await:tt)*] $request:ident) => {
        $each::<operations::$request>($($given)*)$($await)*
    };
}

/// The payloads of the list, for one version.
struct List {
    payloads: HashMap<String, String>,
    version: Version,
}

impl List {
    fn new(version: Version) -> List {
        List {
            payloads: servers::operation_payloads(include_str!(
                "../../kmipkit-ffi/tests/operations.txt"
            )),
            version,
        }
    }

    /// The fields of a payload in a version, if it has the operation.
    fn fields<O: Operation>(&self, what: &str, version: Version) -> Option<Vec<Ttlv>> {
        let hex = self
            .payloads
            .get(&format!("{:?} {what} {version}", O::OPERATION))?;
        let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(digit).collect();
        let Value::Structure(fields) = &ttlv::decode(&bytes).unwrap().value else {
            panic!("not a payload");
        };
        Some(fields.clone())
    }

    /// The request of an operation, if the version has it.
    fn request<O: Operation>(&self) -> Option<O> {
        let fields = self.fields::<O>("request", self.version);
        assert_eq!(fields.is_some(), O::OPERATION.is_defined_in(self.version));
        Some(O::decode(&fields?, self.version).unwrap())
    }

    /// That an answer has every field of the list, and the one of a vendor.
    fn check<O: Operation>(&self, form: &str, response: Result<O::Response, impl Display>) {
        let response = response.unwrap_or_else(|why| panic!("{:?}, {form}: {why}", O::OPERATION));
        let expected = self.fields::<O>("response", self.version).unwrap();
        let read = response.encode(self.version).unwrap();
        assert_eq!(read, expected, "{:?}, {form}", O::OPERATION);
        let extension = &response.extensions()[0];
        assert!(extension.tag.is_extension() && extension.value == Value::Integer(7));
        assert!(
            response.unread_attributes().is_empty(),
            "{:?}",
            O::OPERATION
        );
    }
}

fn builder(certificates: &Certificates, version: Version) -> ClientBuilder {
    Client::builder("localhost")
        .port(servers::serve_operations(certificates))
        .tls(certificates.config())
        .version(version)
}

fn with_the_client<O: Operation>(client: &mut Client, list: &List) {
    if let Some(request) = list.request::<O>() {
        list.check::<O>("the client", client.send(&request));
    }
}

fn with_the_rest<O: Operation>(client: &mut Client, pool: &Pool, list: &List) {
    let Some(request) = list.request::<O>() else {
        return;
    };
    list.check::<O>("the pool", pool.send(&request));
    let mut batch = client.batch();
    let receipts = [batch.add(&request).unwrap(), batch.add(&request).unwrap()];
    let results = batch.send().unwrap();
    for receipt in &receipts {
        list.check::<O>("a batch", results.get(receipt));
    }
}

#[cfg(feature = "tokio")]
async fn without_waiting<O: Operation + Sync>(
    client: &mut kmipkit::aio::Client,
    pool: &kmipkit::aio::Pool,
    list: &List,
) {
    let Some(request) = list.request::<O>() else {
        return;
    };
    list.check::<O>("the asynchronous client", client.send(&request).await);
    list.check::<O>("the asynchronous pool", pool.send(&request).await);
    let mut batch = client.batch();
    let receipt = batch.add(&request).unwrap();
    let results = batch.send().await.unwrap();
    list.check::<O>("an asynchronous batch", results.get(&receipt));
}

#[test]
fn common_operations_in_every_form() {
    let certificates = Certificates::new();
    for &version in Version::ALL {
        let list = List::new(version);
        let builder = builder(&certificates, version);
        let mut client = builder.clone().connect().unwrap();
        let pool = builder.clone().pool(1).unwrap();
        every_operation!(with_the_client(&mut client, &list));
        every_operation!(with_the_rest(&mut client, &pool, &list));
        #[cfg(feature = "tokio")]
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut client = builder.clone().connect_async().await.unwrap();
            let pool = builder.pool_async(1).await.unwrap();
            every_operation!(without_waiting(&mut client, &pool, &list).await);
        });
    }
}

/// Sends what other versions have and this one has not.
fn is_refused<O: Operation>(client: &mut Client, list: &List, refused: &mut usize) {
    let here = list.version;
    for other in Version::ALL.iter().copied().filter(|other| *other != here) {
        let Some(fields) = list.fields::<O>("request", other) else {
            continue;
        };
        let request = O::decode(&fields, other).unwrap();
        let has_all = request.encode(here).is_ok();
        if has_all && O::OPERATION.is_defined_in(here) {
            continue;
        }
        let why = client.send(&request).map(drop).unwrap_err();
        assert_eq!(why.kind(), ErrorKind::InvalidRequest, "{why}");
        let says = format!("does not exist in KMIP {here}");
        assert!(why.to_string().contains(&says), "{why}");
        *refused += 1;
    }
}

#[test]
fn common_operations_refused_by_a_version() {
    let certificates = Certificates::new();
    let mut refused = 0;
    for &version in Version::ALL {
        let list = List::new(version);
        let mut client = builder(&certificates, version).connect().unwrap();
        every_operation!(is_refused(&mut client, &list, &mut refused));
    }
    assert!(refused > 20, "{refused} refused");
}

#[test]
fn common_operations_in_json_and_xml() {
    let certificates = Certificates::new();
    for &version in Version::ALL {
        let list = List::new(version);
        for encoding in [Encoding::Json, Encoding::Xml] {
            let builder = builder(&certificates, version).encoding(encoding);
            let mut client = builder.connect().unwrap();
            every_operation!(with_the_client(&mut client, &list));
        }
    }
}

/// Keeps what it is sent, and answers nothing.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<Vec<u8>>>>);

impl Transport for Kept {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.0.lock().unwrap().push(request.to_vec());
        Err(transport::Error::Io(
            std::io::ErrorKind::ConnectionReset.into(),
        ))
    }
}

fn is_without_an_identifier<O: Operation>(list: &List, tried: &mut Vec<String>) {
    let (name, version) = (format!("{:?}", O::OPERATION), list.version);
    let rows = cases::rows("operations_without_an_identifier");
    if !rows.iter().any(|row| row[0] == name) || !O::OPERATION.is_defined_in(version) {
        return;
    }
    // What 3.0 does not read without it, 2.1 does.
    let mut fields = list
        .fields::<O>("request", version.min(Version::V2_1))
        .unwrap();
    let all = fields.len();
    fields.retain(|field| field.tag != Tag::UniqueIdentifier);
    assert_eq!(fields.len(), all - 1, "{name}");
    let request = O::decode(&fields, version.min(Version::V2_1)).unwrap();
    let kept = Kept::default();
    let why = Client::over(kept.clone(), version).send(&request).map(drop);
    let why = why.unwrap_err();
    let sent = kept.0.lock().unwrap();
    if version == Version::V3_0 {
        assert_eq!(why.kind(), ErrorKind::InvalidRequest, "{name}: {why}");
        assert!(
            why.to_string().contains("Unique Identifier"),
            "{name}: {why}"
        );
        assert!(sent.is_empty(), "{name}");
    } else {
        assert_eq!(sent.len(), 1, "{name}: {why}");
        let message = ttlv::decode(&sent[0]).unwrap();
        let item = message.child(Tag::BatchItem).unwrap();
        let payload = item.child(Tag::RequestPayload).unwrap();
        assert!(payload.child(Tag::UniqueIdentifier).is_none(), "{name}");
    }
    tried.push(name);
}

#[test]
fn common_operations_without_an_identifier() {
    for &version in Version::ALL {
        let (list, mut tried) = (List::new(version), Vec::new());
        every_operation!(is_without_an_identifier(&list, &mut tried));
        assert_eq!(tried.len(), 25, "{version}: {tried:?}");
    }
}

fn is_polled<O: Operation>(client: &mut Client, list: &List) {
    if O::OPERATION.is_defined_in(list.version) {
        let polled = client.poll(format!("{:?}", O::OPERATION)).send().unwrap();
        list.check::<O>("polled", polled.response(list.version));
    }
}

#[test]
fn common_operations_polled() {
    let certificates = Certificates::new();
    for &version in Version::ALL {
        let list = List::new(version);
        let mut client = builder(&certificates, version).connect().unwrap();
        every_operation!(is_polled(&mut client, &list));
    }
}

fn there_and_back<O: Operation>(list: &List) {
    if let Some(fields) = list.fields::<O>("request", list.version) {
        let made = list.request::<O>().unwrap().encode(list.version).unwrap();
        assert_eq!(made, fields, "{:?}", O::OPERATION);
        let fields = list.fields::<O>("response", list.version).unwrap();
        list.check::<O>("read", O::Response::decode(&fields, list.version));
    }
}

/// A payload is made of its fields here: there is no item of the whole of it.
#[test]
fn common_operations_as_items() {
    for &version in Version::ALL {
        let list = List::new(version);
        every_operation!(there_and_back(&list));
    }
}

/// The shortcuts of a client, with the values of the requests of the list.
struct Starting<'a> {
    client: &'a mut Client,
    list: &'a List,
    seen: usize,
}

impl starts::Each for Starting<'_> {
    fn start<O: starts::Started>(&mut self) {
        let version = self.list.version;
        let Some(mut fields) = self.list.fields::<O>("request", version) else {
            return;
        };
        if O::OPERATION == spec::Operation::Import {
            // That of the list is wrapped, and the program says how.
            fields.retain(|field| field.tag != Tag::KeyWrapType);
            let key = KeyBlock::raw([7; 16], spec::CryptographicAlgorithm::Aes, 128);
            let key = ManagedObject::SymmetricKey(key).encode(version).unwrap();
            *fields.last_mut().unwrap() = key;
        }
        let full = O::decode(&fields, version).unwrap();
        let started = full.started(self.client).encode(version).unwrap();
        let mut rest = full.encode(version).unwrap();
        // Each field it has is one of the request, with its value.
        let mut placed = 0;
        for field in started {
            // A list that has to be there, and that nobody filled.
            if field.value == Value::Structure(Vec::new()) {
                continue;
            }
            let place = rest.iter().position(|each| *each == field);
            let place = place.unwrap_or_else(|| panic!("{:?}: {field:?}", O::OPERATION));
            rest.remove(place);
            placed += 1;
        }
        assert!(placed >= O::FIELDS, "{:?}: {placed} fields", O::OPERATION);
        self.seen += 1;
    }
}

/// What the asynchronous client's make is in `client_calls.rs`.
#[test]
fn every_shortcut_puts_its_values_in_their_fields() {
    let certificates = Certificates::new();
    for &version in Version::ALL {
        let list = List::new(version);
        let mut client = builder(&certificates, version).connect().unwrap();
        let mut each = Starting {
            client: &mut client,
            list: &list,
            seen: 0,
        };
        starts::all(&mut each);
        assert!(each.seen > 30, "{} shortcuts", each.seen);
    }
}

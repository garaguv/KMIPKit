//! What `docs/client-profiles.md` says of the client, tried: the client of
//! the library, with its own typed calls, sends the requests of the
//! mandatory cases of each client profile and reads their responses, over
//! TLS set as the authentication suites of KMIP Profiles ask.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fips/mod.rs"]
mod fips;

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;

use kmipkit::client::HeaderFields;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{self, Payload, ProfileInformation, QueryRequest};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::{self, ProfileName, QueryFunction, ResultReason};
use kmipkit::tape::{self, TapeFormat};
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::listener::{Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsTransport, TlsVersion};
use kmipkit::transport::{Encoding, Error as TransportError, Transport};
use kmipkit::{Client, Error, Version, ttlv};
use kmipkit_oasis_player::{Case, case_files, play, replay};

use certificates::Certificates;

/// The suites of TLS 1.3 that KMIP Profiles 3.1.2 lists, and no other.
static TLS_1_3: LazyLock<&str> =
    LazyLock::new(
        || match fips::refuses("the suite of TLS 1.3 with ChaCha20") {
            true => "TLS_AES_256_GCM_SHA384",
            false => "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        },
    );
/// The two suites of TLS 1.2 that 3.1.2 makes mandatory.
const TLS_1_2: &str = "AES256-SHA256:AES128-SHA256";
/// The groups that KMIP Profiles 3.0, 3.3.2, lists, and no other.
const HYBRID: &str = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";

/// The Basic Authentication Suite (3.1) with TLS 1.3 only.
fn basic(tls: TlsConfig) -> TlsConfig {
    tls.minimum_version(TlsVersion::Tls13)
        .cipher_suites(*TLS_1_3)
}

/// The Basic Authentication Suite (3.1) with TLS 1.2 too.
fn basic_with_1_2(tls: TlsConfig) -> TlsConfig {
    tls.cipher_suites(*TLS_1_3).cipher_list(TLS_1_2)
}

/// The Quantum Safe Authentication Suite (3.3 of KMIP Profiles 3.0).
fn quantum_safe(tls: TlsConfig) -> TlsConfig {
    basic(tls).groups(HYBRID)
}

/// The mandatory cases of the profiles of the three versions whose name
/// starts with `prefix`.
fn cases(prefix: &str) -> Vec<PathBuf> {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/oasis");
    let mut files = case_files(&vectors).unwrap();
    files.retain(|file| {
        let name = file.file_name().unwrap().to_str().unwrap();
        file.parent().unwrap().ends_with("mandatory") && name.starts_with(prefix)
    });
    files
}

/// Between the client and the connection. It checks that the request the
/// client wrote is the case's but for what KMIP Profiles, section 4.1.2,
/// leaves to the client (the value of *Unique Batch Item ID*) and for a
/// *Batch Order Option* of true, which is what its absence means; and it
/// keeps the answer.
struct Checking {
    connection: Box<dyn Transport>,
    seen: Arc<Mutex<Seen>>,
}

#[derive(Default)]
struct Seen {
    expected: Vec<u8>,
    answer: Vec<u8>,
}

impl Transport for Checking {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut seen = self.seen.lock().unwrap();
        let expected = RequestMessage::decode(&ttlv::decode(&seen.expected).unwrap()).unwrap();
        let mut sent = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        if expected.header.batch_order_option == Some(true) {
            sent.header.batch_order_option = Some(true);
        }
        let mut identifiers = Vec::new();
        for (item, theirs) in sent.batch_items.iter_mut().zip(&expected.batch_items) {
            identifiers.push(item.unique_batch_item_id.take());
            item.unique_batch_item_id = theirs.unique_batch_item_id.clone();
        }
        let sent = ttlv::encode(&sent.encode().unwrap()).unwrap();
        assert!(sent == seen.expected, "the client wrote another request");
        seen.answer = self.connection.exchange(&sent)?;
        let mut answer = ResponseMessage::decode(&ttlv::decode(&seen.answer).unwrap()).unwrap();
        for (item, identifier) in answer.batch_items.iter_mut().zip(identifiers) {
            item.unique_batch_item_id = identifier;
        }
        Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
    }
}

/// The client of the library in the place of the player's connection: it
/// sends each request with the typed request of its operation.
struct ThroughTheClient {
    client: Client,
    seen: Arc<Mutex<Seen>>,
}

impl ThroughTheClient {
    fn new(connection: Box<dyn Transport>, version: Version) -> ThroughTheClient {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let checking = Checking {
            connection,
            seen: seen.clone(),
        };
        ThroughTheClient {
            client: Client::over(checking, version),
            seen,
        }
    }
}

/// Reads the answer of one request of a batch in the type of its operation.
type Read1 = Box<dyn Fn(&kmipkit::client::BatchResults) -> Result<(), Error>>;

/// The operations of the cases: `Operation variant => request type`.
macro_rules! typed {
    ($( $operation:ident => $request:ident, )*) => {
        fn add(batch: &mut kmipkit::client::Batch<'_>, item: &RequestBatchItem, version: Version) -> Read1 {
            match item.operation.known() {
                $( Some(spec::Operation::$operation) => {
                    let request = operations::$request::decode(&item.payload, version).unwrap();
                    let receipt = batch.add(&request).unwrap();
                    Box::new(move |results| results.get(&receipt).map(drop))
                } )*
                other => panic!("no typed request here for {other:?}"),
            }
        }
    };
}

typed! {
    Activate => ActivateRequest,
    AddAttribute => AddAttributeRequest,
    Check => CheckRequest,
    Create => CreateRequest,
    CreateCredential => CreateCredentialRequest,
    CreateGroup => CreateGroupRequest,
    CreateKeyPair => CreateKeyPairRequest,
    CreateUser => CreateUserRequest,
    Decrypt => DecryptRequest,
    DeleteAttribute => DeleteAttributeRequest,
    Destroy => DestroyRequest,
    Encrypt => EncryptRequest,
    Get => GetRequest,
    GetAttributeList => GetAttributeListRequest,
    GetAttributes => GetAttributesRequest,
    Hash => HashRequest,
    Interop => InteropRequest,
    Locate => LocateRequest,
    Log => LogRequest,
    Mac => MacRequest,
    MacVerify => MacVerifyRequest,
    ModifyAttribute => ModifyAttributeRequest,
    Obliterate => ObliterateRequest,
    Pkcs11 => Pkcs11Request,
    Query => QueryRequest,
    Register => RegisterRequest,
    Revoke => RevokeRequest,
    RngRetrieve => RngRetrieveRequest,
    Sign => SignRequest,
    SignatureVerify => SignatureVerifyRequest,
}

impl Transport for ThroughTheClient {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.seen.lock().unwrap().expected = request.to_vec();
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        for credential in &message.header.credentials {
            self.client.add_credential(credential.clone());
        }
        let mut batch = self.client.batch();
        if let Some(option) = &message.header.batch_error_continuation_option {
            batch = batch.on_error(option.known().unwrap());
        }
        if let Some(value) = &message.header.client_correlation_value {
            batch = batch.client_correlation_value(value.clone());
        }
        if let Some(bytes) = message.header.maximum_response_size {
            batch = batch.header_fields(HeaderFields::new().maximum_response_size(bytes));
        }
        let version = message.header.version;
        let reads: Vec<Read1> = message
            .batch_items
            .iter()
            .map(|item| add(&mut batch, item, version))
            .collect();
        let results = batch.send().unwrap();
        for read in reads {
            // The case may expect a refusal; what it may not have is an
            // answer the client cannot read.
            match read(&results) {
                Ok(()) | Err(Error::Server { .. }) => {}
                Err(error) => panic!("{error}"),
            }
        }
        for credential in &message.header.credentials {
            self.client.remove_credential(credential);
        }
        Ok(self.seen.lock().unwrap().answer.clone())
    }
}

/// Plays `files` with the client: each on a connection of its own that
/// `connect` opens to a double with `listening`, which requires a client
/// certificate. The double is at `localhost`, as the client connects: on Windows it
/// is `::1` first, and a double at `127.0.0.1` alone costs two seconds for each case.
fn play_with_the_client(
    certificates: &Certificates,
    files: &[PathBuf],
    listening: impl Fn(ListenerConfig) -> ListenerConfig,
    connect: impl Fn(u16, TlsConfig) -> Box<dyn Transport>,
) {
    let mut chain = certificates.server.certificate_pem();
    if let Some(between) = &certificates.intermediate {
        chain.extend(between.certificate_pem());
    }
    let config = ListenerConfig::new()
        .identity_pem(chain, certificates.server.key_pem())
        .ca_pem(certificates.authority.certificate_pem());
    let listener = Listener::bind("localhost:0", &listening(config)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let cases: Arc<Vec<Case>> = Arc::new(files.iter().map(|f| Case::load(f).unwrap()).collect());
    let served = cases.clone();
    let double = thread::spawn(move || {
        for case in served.iter() {
            let mut connection = listener.accept().unwrap();
            assert_eq!(replay(case, &mut connection), Ok(()), "{}", case.name);
        }
    });
    for case in cases.iter() {
        println!("{}", case.name);
        let version = match case.name.rsplit('-').next() {
            Some("20") => Version::V2_0,
            Some("21") => Version::V2_1,
            Some("30") => Version::V3_0,
            other => panic!("{other:?}"),
        };
        let connection = connect(port, certificates.config());
        let mut client = ThroughTheClient::new(connection, version);
        assert_eq!(play(case, &mut client), Ok(()), "{}", case.name);
    }
    double.join().unwrap();
}

fn over_tls(port: u16, tls: &TlsConfig) -> Box<dyn Transport> {
    Box::new(TlsTransport::connect("localhost", port, tls).unwrap())
}

fn plays_over_tls(prefix: &str, count: usize) {
    let files = cases(prefix);
    assert_eq!(files.len(), count, "{prefix}");
    play_with_the_client(
        &Certificates::new(),
        &files,
        |config| config,
        |port, tls| over_tls(port, &basic(tls)),
    );
}

#[test]
fn baseline() {
    plays_over_tls("BL-M-", 47);
}

#[test]
fn symmetric_key_lifecycle() {
    plays_over_tls("SKLC-M-", 9);
}

#[test]
fn symmetric_key_foundry() {
    plays_over_tls("SKFF-M-", 36);
}

#[test]
fn asymmetric_key_lifecycle() {
    plays_over_tls("AKLC-M-", 9);
}

#[test]
fn basic_cryptographic() {
    plays_over_tls("CS-BC-M-", 64);
}

#[test]
fn advanced_cryptographic() {
    plays_over_tls("CS-AC-M-", 54);
}

#[test]
fn rng_cryptographic() {
    plays_over_tls("CS-RNG-M-", 3);
}

#[test]
fn opaque_managed_object_store() {
    plays_over_tls("OMOS-M-", 3);
}

#[test]
fn storage_array_with_self_encrypting_drives() {
    plays_over_tls("SASED-M-", 9);
}

#[test]
fn tape_library() {
    plays_over_tls("TL-M-", 9);
}

/// A program that gives the key of each tape the attributes of
/// `kmipkit::tape` does what 5.12.2, 5.12.3 and 5.12.4 ask of a client: they
/// are, for the barcode and the KAD of `TL-M-2`, the *Alternative Name* and the
/// *Application Specific Information* of its *Create*, and those to locate the
/// key are the ones by which the *Locate* of `TL-M-3` finds it.
#[test]
fn tape_library_attributes() {
    /// Keeps the first request of a case, and answers nothing.
    struct First(Vec<u8>);
    impl Transport for First {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0 = request.to_vec();
            Err(TransportError::ListenerClosed)
        }
    }
    let first = |file: &PathBuf| {
        let mut kept = First(Vec::new());
        assert!(play(&Case::load(file).unwrap(), &mut kept).is_err());
        let mut message = RequestMessage::decode(&ttlv::decode(&kept.0).unwrap()).unwrap();
        (message.batch_items.remove(0), message.header.version)
    };
    let kad: Vec<u8> = "123456789ABCDEF123456789123456789ABCDEF123456789ABCDEF1234000000"
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();

    let mut versions = Vec::new();
    for file in cases("TL-M-2-") {
        let (item, version) = first(&file);
        let mut create = operations::CreateRequest::decode(&item.payload, version).unwrap();
        create.attributes.retain(|attribute| {
            matches!(
                attribute,
                Attribute::AlternativeName(_) | Attribute::ApplicationSpecificInformation(_)
            )
        });
        let made = tape::attributes_to_create(TapeFormat::Lto, &kad, &[], "XXA012A1").unwrap();
        assert_eq!(made, create.attributes, "{version}");
        versions.push(version);
    }
    assert_eq!(versions.len(), 3);
    for file in cases("TL-M-3-") {
        let (item, version) = first(&file);
        let mut locate = operations::LocateRequest::decode(&item.payload, version).unwrap();
        locate
            .attributes
            .retain(|attribute| !matches!(attribute, Attribute::ObjectType(_)));
        let made = tape::attributes_to_locate(TapeFormat::Lto, &kad, &[]).unwrap();
        assert_eq!(made, locate.attributes, "{version}");
        versions.push(version);
    }
    let all = [Version::V2_0, Version::V2_1, Version::V3_0];
    assert_eq!(versions, [all, all].concat());
}

#[test]
fn aes_xts() {
    plays_over_tls("AX-M-", 6);
}

#[test]
fn pkcs11() {
    plays_over_tls("PKCS11-M-", 3);
}

/// The cases of the three encodings, each in its own: TTLV and JSON and
/// XML over HTTPS, and JSON and XML straight over TLS too.
#[test]
fn https_json_and_xml() {
    for (prefix, encoding) in [
        ("MSGENC-HTTPS-M-", Encoding::Ttlv),
        ("MSGENC-JSON-M-", Encoding::Json),
        ("MSGENC-XML-M-", Encoding::Xml),
    ] {
        let files = cases(prefix);
        assert_eq!(files.len(), 3, "{prefix}");
        play_with_the_client(
            &Certificates::new(),
            &files,
            ListenerConfig::https,
            |port, tls| {
                let https = HttpsTransport::connect("localhost", port, &basic(tls)).unwrap();
                Box::new(https.with_encoding(encoding))
            },
        );
        play_with_the_client(
            &Certificates::new(),
            &files,
            |config| config.encoding(encoding),
            |port, tls| {
                let tls = TlsTransport::connect("localhost", port, &basic(tls)).unwrap();
                Box::new(tls.with_encoding(encoding))
            },
        );
    }
}

/// The mandatory suites of TLS 1.2: a server that has only them.
#[test]
fn the_basic_suite_with_tls_1_2() {
    // docs/fips.md: some of its configurations refuse them.
    if fips::refuses("the suites of TLS 1.2 with RSA key transport") {
        return;
    }
    // In both the client encrypts with the RSA key of the server.
    let certificates = Certificates::rsa_chain();
    for suite in ["AES256-SHA256", "AES128-SHA256"] {
        play_with_the_client(
            &certificates,
            &cases("BL-M-1-"),
            |config| config.cipher_list(suite),
            |port, tls| {
                let tls = basic_with_1_2(tls).maximum_version(TlsVersion::Tls12);
                let connection = over_tls(port, &tls);
                let details = connection.tls_details().unwrap();
                assert_eq!(details.version, "TLSv1.2");
                assert_eq!(details.cipher_suite.as_deref(), Some(suite));
                connection
            },
        );
    }
}

/// TLS 1.3, and for KMIP 3.0 a hybrid group too.
#[test]
fn quantum_safe_cases() {
    let (hybrid, basic_suite): (Vec<_>, Vec<_>) = cases("QS-M-")
        .into_iter()
        .partition(|file| file.file_stem().unwrap().to_str().unwrap().ends_with("-30"));
    assert_eq!((hybrid.len(), basic_suite.len()), (2, 4));
    let certificates = Certificates::new();
    play_with_the_client(
        &certificates,
        &basic_suite,
        |config| config,
        |port, tls| {
            let connection = over_tls(port, &basic(tls));
            assert_eq!(connection.tls_details().unwrap().version, "TLSv1.3");
            connection
        },
    );
    if openssl::version::number() < 0x3050_0000 {
        println!("not tried: the hybrid groups need OpenSSL 3.5");
        return;
    }
    play_with_the_client(
        &certificates,
        &hybrid,
        |config| config,
        |port, tls| {
            let connection = over_tls(port, &quantum_safe(tls));
            let details = connection.tls_details().unwrap();
            assert_eq!(details.version, "TLSv1.3");
            assert_eq!(details.group.as_deref(), Some("X25519MLKEM768"));
            connection
        },
    );
}

/// What a client offers in its first message of TLS.
struct Offer {
    suites: Vec<u16>,
    versions: Vec<u16>,
    groups: Vec<u16>,
}

/// The *ClientHello* of a client with `set` over the settings of a test,
/// read from the socket (RFC 8446, 4.1.2).
fn offer(set: fn(TlsConfig) -> TlsConfig) -> Offer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = set(Certificates::new().config());
    let client = thread::spawn(move || TlsTransport::connect("localhost", port, &config));
    let (mut socket, _) = listener.accept().unwrap();
    let mut record = [0; 5];
    socket.read_exact(&mut record).unwrap();
    let mut hello = vec![0; usize::from(u16::from_be_bytes([record[3], record[4]]))];
    socket.read_exact(&mut hello).unwrap();
    drop(socket);
    assert!(client.join().unwrap().is_err());

    /// Takes a field with its length before it, of `width` bytes.
    fn field<'a>(from: &mut &'a [u8], width: usize) -> &'a [u8] {
        let (length, rest) = from.split_at(width);
        let length = length
            .iter()
            .fold(0, |sum, byte| sum * 256 + usize::from(*byte));
        let (field, rest) = rest.split_at(length);
        *from = rest;
        field
    }
    let numbers = |bytes: &[u8]| -> Vec<u16> {
        let (pairs, _) = bytes.as_chunks();
        pairs.iter().copied().map(u16::from_be_bytes).collect()
    };
    // The type and length of the message, its version and its random bytes.
    let mut rest = &hello[4 + 2 + 32..];
    field(&mut rest, 1);
    let mut suites = numbers(field(&mut rest, 2));
    // TLS_EMPTY_RENEGOTIATION_INFO_SCSV is a signal, not a suite.
    suites.retain(|suite| *suite != 0x00ff);
    field(&mut rest, 1);
    let mut extensions = field(&mut rest, 2);
    let (mut versions, mut groups) = (Vec::new(), Vec::new());
    while !extensions.is_empty() {
        let (kind, after) = extensions.split_at(2);
        extensions = after;
        let mut content = field(&mut extensions, 2);
        match kind {
            [0, 43] => versions = numbers(field(&mut content, 1)),
            [0, 10] => groups = numbers(field(&mut content, 2)),
            _ => {}
        }
    }
    Offer {
        suites,
        versions,
        groups,
    }
}

/// `offered` has something, and nothing out of `listed`. With the FIPS
/// provider OpenSSL offers less.
fn only(offered: &[u16], listed: &[u16]) {
    assert!(!offered.is_empty());
    assert!(
        offered.iter().all(|one| listed.contains(one)),
        "{offered:x?} is not within {listed:x?}"
    );
}

/// "SHALL NOT support any cipher suite not listed above": what is offered
/// with the settings of the page is what the suites list, and no more.
#[test]
fn only_what_the_suites_list_is_offered() {
    // AES-256-GCM and ChaCha20-Poly1305.
    const LISTED_1_3: [u16; 2] = [0x1302, 0x1303];

    let offered = offer(basic);
    assert_eq!(offered.versions, [0x0304]);
    only(&offered.suites, &LISTED_1_3);

    if openssl::version::number() >= 0x3050_0000 {
        let offered = offer(quantum_safe);
        assert_eq!(offered.versions, [0x0304]);
        only(&offered.suites, &LISTED_1_3);
        // SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024.
        only(&offered.groups, &[0x11eb, 0x11ec, 0x11ed]);
    }

    if !fips::refuses("the suites of TLS 1.2 with RSA key transport") {
        let mut offered = offer(basic_with_1_2);
        assert_eq!(offered.versions, [0x0304, 0x0303]);
        offered.suites.sort_unstable();
        assert_eq!(offered.suites, [0x003c, 0x003d, 0x1302, 0x1303]);
    }

    // Without them the client offers more: the page says so.
    let offered = offer(|tls| tls);
    assert!(offered.suites.contains(&0x1301), "TLS_AES_128_GCM_SHA256");
}

/// The place the standard has for a client to say its profiles: its answer
/// to a *Query* of the server.
#[test]
fn a_client_says_its_profiles_when_the_server_asks() {
    struct Says;
    impl Handler for Says {
        fn on_query(
            &mut self,
            query: QueryRequest,
            version: Version,
        ) -> Result<operations::QueryResponse, Refusal> {
            let mut answer = s2c::default_query(&query, version);
            if query
                .query_functions
                .contains(&QueryFunction::QueryProfiles.into())
            {
                answer.profile_information = vec![ProfileInformation {
                    profile_name: ProfileName::BaselineClient.into(),
                    profile_version: None,
                    server_uri: None,
                    server_port: None,
                }];
            }
            Ok(answer)
        }
        fn on_put(&mut self, _: operations::PutRequest) -> Result<(), Refusal> {
            Err(Refusal::new(ResultReason::OperationNotSupported, "no"))
        }
        fn on_notify(&mut self, _: operations::NotifyRequest) -> Result<(), Refusal> {
            Err(Refusal::new(ResultReason::OperationNotSupported, "no"))
        }
    }
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        let query = QueryRequest {
            query_functions: vec![QueryFunction::QueryProfiles.into()],
            ..QueryRequest::default()
        };
        let item = RequestBatchItem::new(spec::Operation::Query, query.encode(version).unwrap());
        let request = RequestMessage::new(version, vec![item]).encode().unwrap();
        let request = ttlv::encode(&request).unwrap();
        let reply = s2c::respond(&mut Says, &request, 0);
        let answer = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
        let payload = answer.batch_items[0].payload.as_ref().unwrap();
        let answer = operations::QueryResponse::decode(payload, version).unwrap();
        let [profile] = &answer.profile_information[..] else {
            panic!("{:?}", answer.profile_information);
        };
        assert_eq!(profile.profile_name, ProfileName::BaselineClient);
    }
}

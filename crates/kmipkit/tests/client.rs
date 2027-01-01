//! The client against the in-memory fake server (`fake/mod.rs`): version
//! negotiation, the first operations end to end, credentials, and how
//! failures are reported. `tls.rs` runs the same server behind real TLS.

mod fake;

use fake::Shared;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{CreateRequest, DestroyRequest, KeyPurpose, ProtocolVersion};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType, ObjectType, Operation,
    ResultReason, ResultStatus, Tag,
};
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};

#[test]
fn negotiation_picks_the_newest_shared_version() {
    for (server, expected, attempts) in [
        (&[Version::V3_0, Version::V2_1][..], Version::V3_0, 1),
        (&[Version::V2_1, Version::V2_0][..], Version::V2_1, 2),
        (&[Version::V2_0][..], Version::V2_0, 3),
    ] {
        let shared = Shared::new(server);
        let client = Client::negotiate(shared.clone()).unwrap();
        assert_eq!(client.version(), expected);
        // Refused requests are not recorded by the server; the accepted one
        // was written in the first version the server speaks.
        let server = shared.0.lock().unwrap();
        assert_eq!(server.received.len(), 1);
        let asked_in = server.received[0].header.version;
        assert_eq!(asked_in, Version::ALL[Version::ALL.len() - attempts]);
    }
}

#[test]
fn negotiation_fails_without_a_common_version() {
    let shared = Shared::new(&[Version::V3_0]);
    let old = vec![ProtocolVersion::new(1, 4)];
    shared.0.lock().unwrap().advertised = Some(old.clone());
    match Client::negotiate(shared) {
        Err(Error::NoCommonVersion { server }) => assert_eq!(server, old),
        other => panic!("{other:?}"),
    }

    // A server that refuses every version: its last refusal is the error.
    struct Refuses;
    impl Transport for Refuses {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(failure(Version::V2_0, ResultReason::InvalidMessage))
        }
    }
    assert!(matches!(
        Client::negotiate(Refuses),
        Err(Error::Server { .. })
    ));
}

/// The bytes of `answer` with the version of its header changed to KMIP 1.4.
fn in_1_4(answer: &[u8]) -> Vec<u8> {
    fn claim(item: &mut Ttlv) {
        match (item.tag.known(), &mut item.value) {
            (Some(Tag::ProtocolVersionMajor), value) => *value = Value::Integer(1),
            (Some(Tag::ProtocolVersionMinor), value) => *value = Value::Integer(4),
            (_, Value::Structure(children)) => children.iter_mut().for_each(claim),
            _ => {}
        }
    }
    let mut answer = ttlv::decode(answer).unwrap();
    claim(&mut answer);
    ttlv::encode(&answer).unwrap()
}

/// A server may leave out the *Result Reason* that KMIP requires: the refusal is read,
/// and whoever asked through the client ([`Client::relay`]) has it as it came.
#[test]
fn a_refusal_without_its_reason_is_read_and_relayed() {
    let mut answer = ttlv::decode(&failure(Version::V2_1, ResultReason::ItemNotFound)).unwrap();
    let Value::Structure(message) = &mut answer.value else {
        panic!("{answer:?}")
    };
    let Value::Structure(result) = &mut message[1].value else {
        panic!("{message:?}")
    };
    result.retain(|field| field.tag != Tag::ResultReason);
    let answer = ttlv::encode(&answer).unwrap();
    let mut client = Client::over(Canned(answer.clone()), Version::V2_1);
    let discover = RequestBatchItem::new(Operation::DiscoverVersions, vec![]);
    let refused = client.discover_versions().send().unwrap_err();
    assert!(
        matches!(refused, Error::Server { reason: None, .. }),
        "{refused:?}"
    );
    let request = RequestMessage::new(Version::V2_1, vec![discover]).encode();
    let request = ttlv::encode(&request.unwrap()).unwrap();
    assert_eq!(*client.relay(&request).unwrap(), answer);
}

/// A server of KMIP 1.x refuses the version of each question, in its own. What it says
/// of anything else is not that there is no version in common.
#[test]
fn negotiation_with_a_server_of_an_older_kmip() {
    struct Old(ResultReason);
    impl Transport for Old {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(in_1_4(&failure(Version::V2_0, self.0)))
        }
    }
    for reason in [
        ResultReason::InvalidMessage,
        ResultReason::UnsupportedProtocolVersion,
    ] {
        match Client::negotiate(Old(reason)) {
            Err(Error::NoCommonVersion { server }) => {
                assert_eq!(server, [ProtocolVersion::new(1, 4)]);
            }
            other => panic!("{other:?}"),
        }
        let mut client = Client::over(Old(reason), Version::V2_1);
        let refused = client.discover_versions().send().unwrap_err();
        let hint = refused.hint().expect("the version");
        assert!(hint.contains("that this library does not speak"), "{hint}");
    }
    let stranger = Client::negotiate(Old(ResultReason::AuthenticationNotSuccessful)).unwrap_err();
    assert_eq!(stranger.kind(), ErrorKind::Server);
    let said = stranger.to_string();
    assert!(
        said.contains("(Authentication Not Successful) in KMIP 1.4"),
        "{said}"
    );
    assert!(stranger.hint().unwrap().contains("certificate"));
}

/// A server that refuses who the client is in KMIP 2.1, answers what cannot be read, and
/// then refuses the version in 1.4: what it refused first is what is told.
#[test]
fn negotiation_tells_a_refusal_that_is_not_of_the_version() {
    let version = || in_1_4(&failure(Version::V2_0, ResultReason::InvalidMessage));
    let stranger = failure(Version::V2_1, ResultReason::AuthenticationNotSuccessful);
    let unsupported = failure(Version::V2_1, ResultReason::UnsupportedProtocolVersion);
    let odd = failure(Version::V2_1, ResultReason::InvalidMessage);
    let done = ResponseBatchItem::success(Operation::DiscoverVersions, vec![]);
    let unreadable = in_1_4(&response(Version::V2_1, vec![done]));
    for (answers, kind) in [
        ([stranger.clone(), version(), version()], ErrorKind::Server),
        ([version(), stranger.clone(), version()], ErrorKind::Server),
        ([odd, unreadable.clone(), version()], ErrorKind::Server),
        (
            [stranger.clone(), version(), unsupported.clone()],
            ErrorKind::Server,
        ),
        (
            [unsupported.clone(), version(), version()],
            ErrorKind::NoCommonVersion,
        ),
        (
            [version(), version(), unsupported],
            ErrorKind::NoCommonVersion,
        ),
        (
            [unreadable, version(), version()],
            ErrorKind::NoCommonVersion,
        ),
    ] {
        let error = Client::negotiate(InTurn(answers.to_vec())).unwrap_err();
        assert_eq!(error.kind(), kind, "{error}");
        if kind == ErrorKind::Server {
            assert!(!error.to_string().contains("Unsupported"), "{error}");
        }
        #[cfg(feature = "tokio")]
        {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let client = kmipkit::aio::Client::negotiate(InTurn(answers.to_vec()));
            assert_eq!(runtime.block_on(client).unwrap_err().kind(), kind);
        }
    }
}

/// The refusal says the version in every encoding: what is wrong is not a form of JSON
/// or XML.
#[test]
fn a_refusal_in_another_version_has_the_same_hint_in_every_encoding() {
    struct Speaks(Encoding);
    impl Transport for Speaks {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let mut item = ResponseBatchItem::success(Operation::Destroy, vec![]);
            item.result_status = ResultStatus::OperationFailed.into();
            item.result_reason = Some(ResultReason::InvalidMessage.into());
            (item.payload, item.result_message) = (None, Some("it cannot be read".into()));
            Ok(in_1_4(&response(Version::V2_1, vec![item])))
        }
        fn encoding(&self) -> Option<Encoding> {
            Some(self.0)
        }
    }
    let [ttlv, json, xml] = [Encoding::Ttlv, Encoding::Json, Encoding::Xml].map(|encoding| {
        let mut client = Client::over(Speaks(encoding), Version::V2_1);
        client.destroy("key").send().unwrap_err().hint().unwrap()
    });
    assert!(ttlv.contains("a version of KMIP that this library does not speak"));
    assert_eq!((&json, &xml), (&ttlv, &ttlv));
}

/// A transport of the program that does not say its encoding: the hint of the forms of
/// JSON and XML is that of a refusal in a version that the library speaks.
#[test]
fn a_refusal_in_another_version_over_an_encoding_nobody_said() {
    let mut item = ResponseBatchItem::success(Operation::Destroy, vec![]);
    item.result_status = ResultStatus::OperationFailed.into();
    item.result_reason = Some(ResultReason::InvalidField.into());
    item.payload = None;
    item.result_message = Some("unknown enumeration value: \"SHA_256\"".into());
    let answer = response(Version::V2_1, vec![item]);
    let [(hint, _), (other, sent)] = [answer.clone(), in_1_4(&answer)].map(|answer| {
        let mut client = Client::over(Canned(answer), Version::V2_1);
        let error = client.destroy("key").send().unwrap_err();
        let Error::Server { sent, .. } = &error else {
            panic!("not refused by the server: {error:?}")
        };
        let sent = sent.as_ref().map(|sent| sent.encoding);
        (error.hint().unwrap(), sent)
    });
    assert!(hint.contains("JSON"), "{hint}");
    assert_eq!(other, hint);
    // How it was sent is there, and its encoding is not said to be TTLV.
    assert_eq!(sent, Some(None));
}

/// Gives each answer once, in order.
struct InTurn(Vec<Vec<u8>>);

impl Transport for InTurn {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.remove(0))
    }
}

#[cfg(feature = "tokio")]
impl kmipkit::aio::AsyncTransport for InTurn {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        let ttlv = Transport::exchange(self, request);
        Box::pin(async move {
            Ok(transport::Received {
                ttlv: ttlv?,
                text: None,
            })
        })
    }
}

/// Nothing of an answer in another version is read but a refusal, and one that is not
/// as KMIP writes it is none.
#[test]
fn an_answer_in_another_version_is_read_only_if_all_of_it_is_a_refusal() {
    let refused = |id: &[u8]| {
        let mut item = ResponseBatchItem::success(Operation::Destroy, vec![]);
        item.result_status = ResultStatus::OperationFailed.into();
        item.result_reason = Some(ResultReason::PermissionDenied.into());
        (item.payload, item.unique_batch_item_id) = (None, Some(id.to_vec()));
        item
    };
    let mut done = ResponseBatchItem::success(Operation::Destroy, vec![]);
    done.unique_batch_item_id = Some(vec![2]);
    let mut pending = refused(&[1]);
    pending.result_status = ResultStatus::OperationPending.into();
    let send = |answer: Vec<u8>| {
        let mut client = Client::over(Canned(answer), Version::V2_1);
        client.destroy("key").send().unwrap_err().kind()
    };
    let answer = |items| in_1_4(&response(Version::V2_1, items));
    assert_eq!(send(answer(vec![refused(&[1])])), ErrorKind::Server);
    // More answers than requests, and the answer to another request.
    assert_eq!(
        send(answer(vec![refused(&[1]), refused(&[2])])),
        ErrorKind::InvalidResponse
    );
    let mut other = refused(&[1]);
    other.operation = Some(Operation::Get.into());
    assert_eq!(
        send(answer(vec![other.clone()])),
        ErrorKind::InvalidResponse
    );
    // A batch: a refusal of each request, or one of the message.
    let mut whole = refused(&[1]);
    whole.operation = None;
    for (items, kind) in [
        (vec![refused(&[1]), refused(&[2])], ErrorKind::Server),
        (vec![whole.clone()], ErrorKind::Server),
        (vec![refused(&[1])], ErrorKind::InvalidResponse),
        (vec![refused(&[1]), other], ErrorKind::InvalidResponse),
    ] {
        let mut client = Client::over(Canned(answer(items)), Version::V2_1);
        let mut batch = client.batch();
        for key in ["a", "b"] {
            let request =
                DestroyRequest::default().with(|made| made.unique_identifier = Some(key.into()));
            batch.add(&request).unwrap();
        }
        assert_eq!(batch.send().unwrap_err().kind(), kind);
    }
    assert_eq!(send(answer(vec![whole])), ErrorKind::Server);
    assert_eq!(
        send(answer(vec![refused(&[1]), done])),
        ErrorKind::InvalidResponse
    );
    assert_eq!(send(answer(vec![pending])), ErrorKind::InvalidResponse);
    // Without its Time Stamp.
    let mut odd = ttlv::decode(&answer(vec![refused(&[1])])).unwrap();
    let Value::Structure(parts) = &mut odd.value else {
        unreachable!()
    };
    let Value::Structure(header) = &mut parts[0].value else {
        unreachable!()
    };
    header.retain(|field| field.tag != Tag::TimeStamp);
    assert_eq!(
        send(ttlv::encode(&odd).unwrap()),
        ErrorKind::InvalidResponse
    );
}

/// The first question was sent, whatever happens to the second.
#[test]
fn negotiation_that_is_cut_does_not_say_that_nothing_was_sent() {
    struct AnswersOnce(bool);
    impl Transport for AnswersOnce {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            match std::mem::replace(&mut self.0, false) {
                true => Ok(failure(Version::V3_0, ResultReason::InvalidMessage)),
                // What a transport says of what it did not send.
                false => Err(transport::Error::Configuration("no way".into())),
            }
        }
    }
    for (answers, nothing_was_sent) in [(false, true), (true, false)] {
        let error = Client::negotiate(AnswersOnce(answers)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
}

/// INTEROP (Cosmian KMS 5.30.0): the server answers a KMIP 3.0 request with a
/// message that says 3.0 in its header but is laid out as in 2.x. See the
/// row `negotiation` of `profiles/cosmian-kms/profile.yaml`.
#[test]
fn negotiation_goes_on_after_an_unreadable_answer() {
    /// Sets the major version of every *Protocol Version* in `item` to 3.
    fn claim_3_0(item: &mut Ttlv) {
        if item.tag == Tag::ProtocolVersionMajor {
            item.value = Value::Integer(3);
        }
        if let Value::Structure(children) = &mut item.value {
            children.iter_mut().for_each(claim_3_0);
        }
    }

    struct MislabelsItsRefusal(Shared);
    impl Transport for MislabelsItsRefusal {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let asked_in_3_0 = ttlv::decode(request).is_ok_and(|request| {
                let header = request.child(Tag::RequestHeader);
                let version = header.and_then(|header| header.child(Tag::ProtocolVersion));
                let major = version.and_then(|version| version.child(Tag::ProtocolVersionMajor));
                major.is_some_and(|major| major.value == Value::Integer(3))
            });
            if !asked_in_3_0 {
                return self.0.exchange(request);
            }
            let refusal = failure(Version::V2_1, ResultReason::InvalidMessage);
            let mut refusal = ttlv::decode(&refusal).unwrap();
            claim_3_0(&mut refusal);
            Ok(ttlv::encode(&refusal).unwrap())
        }
    }

    let server = Shared::new(&[Version::V2_1, Version::V2_0]);
    let client = Client::negotiate(MislabelsItsRefusal(server)).unwrap();
    assert_eq!(client.version(), Version::V2_1);
}

#[test]
fn create_get_destroy_in_every_version() {
    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);

        let created = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name("backups")
            .send()
            .unwrap();
        assert_eq!(created.object_type, ObjectType::SymmetricKey);
        let id = &created.unique_identifier;
        assert_eq!(id.to_string(), "fake-1");

        let got = client
            .get(id)
            .key_format(KeyFormatType::Raw)
            .send()
            .unwrap();
        assert_eq!(&got.unique_identifier, id);
        assert_eq!(got.object.object_type(), ObjectType::SymmetricKey);
        assert_eq!(got.object.key_bytes(), Some(&[1; 32][..]));

        let destroyed = client.destroy(id).send().unwrap();
        assert_eq!(&destroyed.unique_identifier, id);
        assert_eq!(shared.0.lock().unwrap().stored(), 0);

        match client.get(id).send() {
            Err(Error::Server {
                status,
                reason,
                message,
                ..
            }) => {
                assert_eq!(status, ResultStatus::OperationFailed);
                assert_eq!(reason.unwrap(), ResultReason::ObjectDestroyed);
                assert_eq!(message.as_deref(), Some("fake-1 is destroyed"));
            }
            other => panic!("{other:?}"),
        }
        let server = shared.0.lock().unwrap();
        assert!(server.received.iter().all(|m| m.header.version == version));
        assert_eq!(server.received.len(), 4);
    }
}

#[test]
fn calls_only_fill_the_request() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let call = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 128, KeyPurpose::Encrypt)
        .unwrap()
        .name("k")
        .usage(CryptographicUsageMask::ENCRYPT);
    assert_eq!(
        call.request(),
        &CreateRequest::new(ObjectType::SymmetricKey).with(|made| made.attributes = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(128),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT),
            Attribute::Name(Name::new("k")),
        ])
    );
    // The same request, built by hand, through `Client::send`.
    let request = call.request().clone();
    let created = client.send(&request).unwrap();
    assert_eq!(created.unique_identifier, Identifier::from("fake-1"));

    let versions = client.discover_versions().send().unwrap();
    assert_eq!(versions.protocol_versions, [Version::V2_1.into()]);
}

#[test]
fn credentials_go_with_requests_but_not_with_negotiation() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::negotiate(shared.clone()).unwrap();
    let credential = Credential::username_and_password("ana", Some("secret".into()));
    client.add_credential(credential.clone());
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();

    let server = shared.0.lock().unwrap();
    let credentials: Vec<_> = server
        .received
        .iter()
        .map(|m| &m.header.credentials)
        .collect();
    assert_eq!(credentials.len(), 3);
    assert!(credentials[0].is_empty());
    assert_eq!(credentials[1], std::slice::from_ref(&credential));
    assert_eq!(credentials[2], std::slice::from_ref(&credential));
    assert!(!format!("{client:?}").contains("secret"));
}

#[test]
fn a_request_the_version_cannot_express_is_not_sent() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    // Finding an object by name is KMIP 3.0.
    let result = client.get(Identifier::Name("backups".into())).send();
    assert!(matches!(
        result,
        Err(Error::InvalidRequest(protocol::Error::NotInVersion { .. }))
    ));
    assert!(shared.0.lock().unwrap().received.is_empty());
}

/// A transport that answers every request with the same bytes.
struct Canned(Vec<u8>);

impl Transport for Canned {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.clone())
    }
}

fn response(version: Version, items: Vec<ResponseBatchItem>) -> Vec<u8> {
    let message =
        ResponseMessage::new(ResponseHeader::new(version, 0)).with(|made| made.batch_items = items);
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

fn failure(version: Version, reason: ResultReason) -> Vec<u8> {
    let mut item = ResponseBatchItem::success(Operation::DiscoverVersions, vec![]);
    item.result_status = ResultStatus::OperationFailed.into();
    item.result_reason = Some(reason.into());
    item.payload = None;
    response(version, vec![item])
}

#[test]
fn responses_that_do_not_answer_the_request_are_errors() {
    let version = Version::V2_1;
    let destroyed = || ResponseBatchItem::success(Operation::Destroy, vec![]);
    let mut first = destroyed();
    let mut second = destroyed();
    first.unique_batch_item_id = Some(vec![1]);
    second.unique_batch_item_id = Some(vec![2]);

    let send = |bytes: Vec<u8>| Client::over(Canned(bytes), version).get("id").send();
    assert!(matches!(
        send(response(version, vec![first, second])),
        Err(Error::UnexpectedResponse(_))
    ));
    let other_operation = send(response(version, vec![destroyed()])).unwrap_err();
    assert_eq!(
        other_operation.to_string(),
        "KMIPKit: the server's answer does not match the request: the result of Destroy for a \
         Get request"
    );
    // A Get result without the fields of a Get response.
    let mut empty = destroyed();
    empty.operation = Some(Operation::Get.into());
    assert!(matches!(
        send(response(version, vec![empty])),
        Err(Error::InvalidResponse(protocol::Error::Missing { .. }))
    ));
    assert!(matches!(send(vec![1, 2, 3]), Err(Error::Decode { .. })));

    let refused = send(failure(version, ResultReason::PermissionDenied)).unwrap_err();
    // A transport that does not say its encoding: the client does not say
    // how it wrote the request, nor its operation.
    assert_eq!(
        refused.to_string(),
        "KMIP server: request refused (Permission Denied)"
    );
    assert!(refused.is_server());
}

#[test]
fn transport_failures_are_reported() {
    struct Broken;
    impl Transport for Broken {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
        }
    }
    let error = Client::over(Broken, Version::V2_1)
        .destroy("id")
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Transport(transport::Error::Io(_))));
    assert!(std::error::Error::source(&error).is_some());
    assert!(matches!(
        Client::negotiate(Broken),
        Err(Error::Transport(_))
    ));
}

/// The fake server of the tests keeps working past 255 objects, as the
/// test server that the bindings' suites share must.
#[test]
fn the_fake_server_creates_more_than_255_objects() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let mut last = None;
    for _ in 0..300 {
        last = Some(
            client
                .create_aes_key(128, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .unwrap()
                .unique_identifier,
        );
    }
    assert_eq!(last, Some(Identifier::from("fake-300")));
}

/// TTLV that cannot be decoded is kept, as bytes, only when the connection
/// or the call says so, and as much as it says.
#[test]
fn bytes_that_are_not_ttlv_are_kept_only_when_asked() {
    use kmipkit::client::Settings;

    let answer = vec![0x42, 0x00, 0x7B, 0x01, 0xFF, 0xFF];
    let mut client = Client::over(Canned(answer.clone()), Version::V2_1);
    let error = client.get("id").send().unwrap_err();
    assert!(matches!(error, Error::Decode { answer: None, .. }));
    assert!(error.hint().unwrap().contains(".keep_unread_answer("));

    let error = client.get("id").keep_unread_answer(4).send().unwrap_err();
    let kept = error.unread_answer().unwrap();
    assert_eq!(kept.bytes(), &answer[..4]);
    assert_eq!(
        kept.text().as_str(),
        "42007B01\n[truncated: 4 of 6 bytes kept]"
    );
    assert!(!format!("{error:?}").contains("[66, 0"), "{error:?}");

    client.set_settings(Settings::new().keep_unread_answer(100));
    let error = client.get("id").send().unwrap_err();
    assert_eq!(error.unread_answer().unwrap().bytes(), answer);
    let error = client.get("id").keep_unread_answer(0).send().unwrap_err();
    assert!(error.unread_answer().is_none());
}

/// A transport over the fake server that fails the exchanges a test lines
/// up, before they reach the server, and counts the exchanges it is asked
/// for and the namings it is given.
struct Scripted {
    server: Shared,
    failures: std::collections::VecDeque<Option<transport::Error>>,
    exchanges: std::sync::Arc<std::sync::Mutex<Vec<Option<Vec<&'static str>>>>>,
}

impl Scripted {
    fn new(failures: Vec<Option<transport::Error>>) -> Scripted {
        Scripted {
            server: Shared::new(&[Version::V2_1]),
            failures: failures.into(),
            exchanges: Default::default(),
        }
    }

    fn answer(
        &mut self,
        request: &[u8],
        naming: Option<Vec<&'static str>>,
    ) -> Result<transport::Received, transport::Error> {
        self.exchanges.lock().unwrap().push(naming);
        if let Some(Some(error)) = self.failures.pop_front() {
            return Err(error);
        }
        let ttlv = self.server.0.lock().unwrap().handle(request);
        Ok(transport::Received { ttlv, text: None })
    }
}

impl Transport for Scripted {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.answer(request, None).map(|received| received.ttlv)
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &kmipkit::codec::Naming,
    ) -> Result<transport::Received, transport::Error> {
        let names = naming.vendors.iter().map(|vendor| vendor.product).collect();
        self.answer(request, Some(names))
    }
}

/// A client over a transport drops it after a failure that leaves the
/// connection in an unknown state: a late answer must not be read as the
/// answer to the next request. Every later call says why, and sends
/// nothing.
#[test]
fn a_client_over_a_transport_drops_a_broken_connection() {
    let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
    let transport = Scripted::new(vec![Some(timeout.into())]);
    let exchanges = std::sync::Arc::clone(&transport.exchanges);
    let mut client = Client::over(transport, Version::V2_1);

    let first = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(first.is_connection_failure(), "{first:?}");
    for _ in 0..2 {
        let lost = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap_err();
        assert!(lost.is_connection_failure(), "{lost:?}");
        assert!(lost.nothing_was_sent());
        assert!(lost.to_string().contains("cannot open another"), "{lost}");
        assert!(lost.hint().unwrap().contains("Client::builder"), "{lost:?}");
    }
    assert_eq!(exchanges.lock().unwrap().len(), 1, "nothing more was sent");
}

/// A message the encoding cannot hold (nothing was sent) and an answer
/// that cannot be read (it arrived whole) leave the connection usable.
#[test]
fn failures_that_leave_the_connection_as_it_was_keep_it() {
    let failures = vec![
        Some(transport::Error::Encoding("a control character".into())),
        Some(transport::Error::Configuration("a setting".into())),
    ];
    let transport = Scripted::new(failures);
    let exchanges = std::sync::Arc::clone(&transport.exchanges);
    let mut client = Client::over(transport, Version::V2_1);

    let unwritable = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(
        matches!(unwritable, Error::Transport(transport::Error::Encoding(_))),
        "{unwritable:?}"
    );
    let unusable = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(
        matches!(
            unusable,
            Error::Transport(transport::Error::Configuration(_))
        ),
        "{unusable:?}"
    );
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(exchanges.lock().unwrap().len(), 3);
}

/// A vendor added to a client tells the transport its names for JSON and
/// XML from the next exchange on, as a change of the settings does.
#[test]
fn a_vendor_added_later_reaches_the_transport() {
    use kmipkit::vendors::cosmian;

    let transport = Scripted::new(Vec::new());
    let exchanges = std::sync::Arc::clone(&transport.exchanges);
    let mut client = Client::over(transport, Version::V2_1);
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.add_vendor(cosmian::version(5, 30, 0));
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    let exchanges = exchanges.lock().unwrap();
    assert_eq!(exchanges[0], None);
    assert_eq!(exchanges[1], Some(vec!["Cosmian KMS"]));
}

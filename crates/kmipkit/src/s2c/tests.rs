//! `respond`: one request message in, its response out, without I/O.

use super::*;
use crate::protocol::attributes::Attribute;
use crate::protocol::objects::{KeyBlock, ManagedObject};
use crate::protocol::operations::{Operation as Request, PingRequest};
use crate::protocol::{Identifier, operations};
use crate::spec::{CryptographicAlgorithm, PutFunction, Tag};
use crate::ttlv::{TagId, Ttlv, Value};

const NOW: i64 = 1_800_000_000;

/// Keeps what it is given; refuses objects whose identifier is `refused`.
#[derive(Default)]
struct Recorder {
    puts: Vec<PutRequest>,
    notifications: Vec<NotifyRequest>,
    /// The version of each message, as `on_message` was told it.
    versions: Vec<Version>,
}

impl Handler for Recorder {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        if put.unique_identifier == Identifier::from("refused") {
            return Err(Refusal::new(ResultReason::PermissionDenied, "not that one"));
        }
        self.puts.push(put);
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        self.notifications.push(notification);
        Ok(())
    }

    fn on_message(&mut self, version: Version) {
        self.versions.push(version);
    }
}

fn put(id: &str) -> PutRequest {
    PutRequest {
        unique_identifier: id.into(),
        put_function: PutFunction::New.into(),
        replaced_unique_identifier: None,
        object: ManagedObject::SymmetricKey(KeyBlock::raw(
            vec![7; 16],
            CryptographicAlgorithm::Aes,
            128,
        )),
        attributes: Some(vec![Attribute::CryptographicLength(128)]),
    }
}

fn message(version: Version, mut items: Vec<RequestBatchItem>) -> Vec<u8> {
    // Two requests of a message need a number each, which 3.0 took away.
    if items.len() > 1 && version < Version::V3_0 {
        for (number, item) in (1u8..).zip(&mut items) {
            item.unique_batch_item_id.get_or_insert(vec![number]);
        }
    }
    let message = RequestMessage::new(version, items);
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

fn item<O: Request>(request: &O, version: Version) -> RequestBatchItem {
    RequestBatchItem::new(O::OPERATION, request.encode(version).unwrap())
}

/// Sends one request and returns the reply and its only batch item.
fn ask<O: Request>(
    handler: &mut dyn Handler,
    request: &O,
    version: Version,
) -> (Reply, ResponseBatchItem) {
    let reply = respond(
        handler,
        &message(version, vec![item(request, version)]),
        NOW,
    );
    let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
    assert_eq!(response.header.version, version);
    assert_eq!(response.header.time_stamp, NOW);
    let [item] = <[ResponseBatchItem; 1]>::try_from(response.batch_items).unwrap();
    assert_eq!(item.operation, Some(O::OPERATION.into()));
    (reply, item)
}

fn payload<O: Request>(item: &ResponseBatchItem, version: Version) -> O::Response {
    assert!(item.is_success(), "{item:?}");
    O::Response::decode(item.payload.as_deref().unwrap(), version).unwrap()
}

#[test]
fn put_and_notify_reach_the_handler_in_every_version() {
    for version in Version::ALL {
        let mut handler = Recorder::default();
        let request = put("key-1");
        let (reply, item) = ask(&mut handler, &request, version);
        assert_eq!(reply.role, EndpointRole::Server);
        assert_eq!(
            payload::<PutRequest>(&item, version),
            PutResponse::default()
        );
        assert_eq!(handler.puts, [request]);

        let notification = NotifyRequest {
            unique_identifier: "key-1".into(),
            attributes: Some(vec![Attribute::CryptographicLength(256)]),
            deleted_attributes: vec![Tag::Name.into()],
        };
        let (_, item) = ask(&mut handler, &notification, version);
        payload::<NotifyRequest>(&item, version);
        assert_eq!(handler.notifications, [notification]);
        // Told before each message, so that it knows what it was given.
        assert_eq!(handler.versions, [version, version]);
    }
}

#[test]
fn a_refusal_of_the_handler_is_the_result_of_the_batch_item() {
    let mut handler = Recorder::default();
    let (_, item) = ask(&mut handler, &put("refused"), Version::V2_1);
    assert_eq!(item.result_status, ResultStatus::OperationFailed);
    assert_eq!(
        item.result_reason,
        Some(ResultReason::PermissionDenied.into())
    );
    assert_eq!(item.result_message.as_deref(), Some("not that one"));
    assert!(item.payload.is_none());
    assert!(handler.puts.is_empty());
}

#[test]
fn discover_versions_lists_the_shared_versions_newest_first() {
    let mut handler = Recorder::default();
    let mut versions = |asked: Vec<ProtocolVersion>| {
        let request = DiscoverVersionsRequest {
            protocol_versions: asked,
        };
        let (_, item) = ask(&mut handler, &request, Version::V2_0);
        payload::<DiscoverVersionsRequest>(&item, Version::V2_0).protocol_versions
    };
    let all: Vec<ProtocolVersion> = [Version::V3_0, Version::V2_1, Version::V2_0]
        .map(Into::into)
        .to_vec();
    assert_eq!(versions(vec![]), all);
    let old = ProtocolVersion { major: 1, minor: 4 };
    assert_eq!(
        versions(vec![old, Version::V2_0.into(), Version::V2_1.into()]),
        all[1..]
    );
    assert_eq!(versions(vec![old]), []);
}

#[test]
fn query_is_answered_for_the_client() {
    let mut handler = Recorder::default();
    let mut query = |functions: &[QueryFunction], version| {
        let request = QueryRequest {
            query_functions: functions.iter().map(|f| (*f).into()).collect(),
            object_groups: None,
        };
        let (_, item) = ask(&mut handler, &request, version);
        payload::<QueryRequest>(&item, version)
    };
    let both = [QueryFunction::QueryOperations, QueryFunction::QueryObjects];
    let answer = query(&both, Version::V2_1);
    assert_eq!(answer.operations, OPERATIONS);
    // Users are objects only in KMIP 3.0.
    assert!(
        answer
            .object_types
            .contains(&ObjectType::SymmetricKey.into())
    );
    assert!(!answer.object_types.contains(&ObjectType::User.into()));
    assert!(
        query(&both, Version::V3_0)
            .object_types
            .contains(&ObjectType::User.into())
    );

    let only_objects = query(&[QueryFunction::QueryObjects], Version::V3_0);
    assert!(only_objects.operations.is_empty());
    assert_eq!(
        query(&[QueryFunction::QueryServerInformation], Version::V3_0),
        QueryResponse::default()
    );
}

#[test]
fn set_endpoint_role_gives_the_client_role_back() {
    let mut handler = Recorder::default();
    for role in [EndpointRole::Server, EndpointRole::Client] {
        let request = SetEndpointRoleRequest {
            endpoint_role: role.into(),
        };
        let (reply, item) = ask(&mut handler, &request, Version::V3_0);
        assert_eq!(reply.role, role);
        let accepted = payload::<SetEndpointRoleRequest>(&item, Version::V3_0);
        assert_eq!(accepted.endpoint_role, role);
    }
}

#[test]
fn what_a_client_does_not_perform_is_refused() {
    let mut handler = Recorder::default();
    let (_, item) = ask(&mut handler, &PingRequest::default(), Version::V3_0);
    assert_eq!(
        item.result_reason,
        Some(ResultReason::OperationNotSupported.into())
    );
    assert_eq!(
        item.result_message.as_deref(),
        Some("a client does not perform Ping")
    );

    // A Put without its fields.
    let empty = RequestBatchItem::new(Operation::Put, vec![]);
    let reply = respond(&mut handler, &message(Version::V3_0, vec![empty]), NOW);
    let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
    let item = &response.batch_items[0];
    assert_eq!(
        item.result_reason,
        Some(ResultReason::InvalidMessage.into())
    );
    assert!(handler.puts.is_empty());
}

/// What becomes of three objects, the second of them refused, in a batch
/// that says `on_error`: which are answered, whether well, and which are
/// stored.
fn batch(on_error: Option<BatchErrorContinuationOption>) -> (Vec<(Vec<u8>, bool)>, Vec<String>) {
    let version = Version::V2_1;
    let mut handler = Recorder::default();
    let mut items = vec![
        item(&put("a"), version),
        item(&put("refused"), version),
        item(&put("b"), version),
    ];
    for (index, item) in items.iter_mut().enumerate() {
        item.unique_batch_item_id = Some(vec![index as u8]);
    }
    let mut request = RequestMessage::new(version, items);
    request.header.batch_error_continuation_option = on_error.map(Into::into);
    let request = ttlv::encode(&request.encode().unwrap()).unwrap();
    let reply = respond(&mut handler, &request, NOW);
    let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
    let results = response
        .batch_items
        .iter()
        .map(|item| {
            (
                item.unique_batch_item_id.clone().unwrap(),
                item.is_success(),
            )
        })
        .collect();
    let stored = handler
        .puts
        .iter()
        .map(|put| put.unique_identifier.to_string())
        .collect();
    (results, stored)
}

#[test]
fn a_batch_stops_at_a_failure_unless_told_to_continue() {
    use BatchErrorContinuationOption as OnError;
    let (results, stored) = batch(Some(OnError::Continue));
    assert_eq!(
        results,
        [(vec![0], true), (vec![1], false), (vec![2], true)]
    );
    assert_eq!(stored, ["a", "b"]);

    for stop in [None, Some(OnError::Stop)] {
        let (results, stored) = batch(stop);
        assert_eq!(results, [(vec![0], true), (vec![1], false)]);
        assert_eq!(stored, ["a"]);
    }

    // What cannot be undone is not begun.
    let (results, stored) = batch(Some(OnError::Undo));
    assert_eq!(
        results,
        [(vec![0], false), (vec![1], false), (vec![2], false)]
    );
    assert!(stored.is_empty());
}

/// A server of KMIP 2.x cannot read an answer of 3.0, which has no *Batch
/// Count*, and would never learn the reason.
#[test]
fn a_request_that_cannot_be_read_is_answered_in_its_version() {
    let refused = |request: &Ttlv| {
        let request = ttlv::encode(request).unwrap();
        let reply = respond(&mut Recorder::default(), &request, NOW);
        let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
        let reason = response.batch_items[0].result_reason;
        assert_eq!(reason, Some(ResultReason::InvalidMessage.into()));
        response.header.version
    };
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        // Without a batch item.
        let header = Ttlv::structure(
            Tag::RequestHeader,
            vec![Ttlv::structure(
                Tag::ProtocolVersion,
                vec![
                    Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(version.major())),
                    Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(version.minor())),
                ],
            )],
        );
        assert_eq!(
            refused(&Ttlv::structure(Tag::RequestMessage, vec![header])),
            version
        );
    }
    // A version this library does not have.
    let old = Ttlv::structure(
        Tag::ProtocolVersion,
        vec![
            Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1)),
            Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(4)),
        ],
    );
    let old = Ttlv::structure(
        Tag::RequestMessage,
        vec![Ttlv::structure(Tag::RequestHeader, vec![old])],
    );
    assert_eq!(refused(&old), Version::LATEST);
}

#[test]
fn a_request_that_cannot_be_read_is_still_answered() {
    let mut handler = Recorder::default();
    // Not TTLV, and a response where a request should be.
    let response = ResponseMessage {
        header: ResponseHeader::new(Version::V2_1, NOW),
        batch_items: vec![ResponseBatchItem::success(Operation::Put, vec![])],
    };
    let not_a_request = ttlv::encode(&response.encode().unwrap()).unwrap();
    for request in [&b"GET / HTTP/1.1\r\n\r\n"[..], &not_a_request] {
        let reply = respond(&mut handler, request, NOW);
        assert_eq!(reply.role, EndpointRole::Server);
        let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
        assert_eq!(response.header.version, Version::LATEST);
        let item = &response.batch_items[0];
        assert_eq!(item.operation, None);
        assert_eq!(
            item.result_reason,
            Some(ResultReason::InvalidMessage.into())
        );
    }
}

#[test]
fn a_batch_whose_requests_cannot_be_told_apart_is_not_performed() {
    let version = Version::V2_1;
    let mut same = vec![item(&put("a"), version), item(&put("b"), version)];
    for item in &mut same {
        item.unique_batch_item_id = Some(vec![1]);
    }
    let request = RequestMessage::new(version, same);
    assert!(request.encode().is_err());
    let one = message(
        version,
        vec![item(&put("a"), version), item(&put("b"), version)],
    );
    let mut tree = ttlv::decode(&one).unwrap();
    let Value::Structure(parts) = &mut tree.value else {
        panic!()
    };
    for part in parts.iter_mut().filter(|part| part.tag == Tag::BatchItem) {
        let Value::Structure(fields) = &mut part.value else {
            panic!()
        };
        for field in fields {
            if field.tag == Tag::UniqueBatchItemId {
                field.value = Value::ByteString(vec![1]);
            }
        }
    }
    let mut handler = Recorder::default();
    let reply = respond(&mut handler, &ttlv::encode(&tree).unwrap(), NOW);
    assert_eq!(
        items(&reply)[0].result_reason,
        Some(ResultReason::InvalidMessage.into())
    );
    assert!(handler.puts.is_empty());
}

#[test]
fn handlers_can_answer_query_themselves() {
    struct Vendor;
    impl Handler for Vendor {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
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
            Ok(QueryResponse {
                vendor_identification: Some("Example".into()),
                // Performs CRL Checks in Capability Information is valid in
                // S-to-C Query responses in KMIP 3.0, and does not exist in 2.1.
                capability_information: vec![operations::CapabilityInformation {
                    performs_crl_checks: Some(true),
                    ..Default::default()
                }],
                ..default_query(&query, version)
            })
        }
    }
    let request = QueryRequest::default();
    let (_, item) = ask(&mut Vendor, &request, Version::V3_0);
    let answer = payload::<QueryRequest>(&item, Version::V3_0);
    assert_eq!(answer.vendor_identification.as_deref(), Some("Example"));

    // An answer the version cannot express is a failure, not a panic.
    let (_, item) = ask(&mut Vendor, &request, Version::V2_1);
    assert_eq!(
        item.result_reason,
        Some(ResultReason::GeneralFailure.into())
    );
}

/// The limits of the connection hold for what arrives on it: a request the
/// default limits read is refused by smaller ones, and one larger than the
/// default is read by larger ones.
#[test]
fn requests_are_read_within_the_limits_of_the_connection() {
    let version = Version::V2_1;
    let request = message(version, vec![item(&put("k"), version)]);
    let invalid = |reply: &Reply| {
        let response = ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap()).unwrap();
        let item = &response.batch_items[0];
        item.result_reason == Some(ResultReason::InvalidMessage.into())
    };

    let mut handler = Recorder::default();
    assert!(!invalid(&respond(&mut handler, &request, NOW)));
    let shallow = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    assert!(invalid(&respond_with(
        &mut handler,
        &request,
        NOW,
        &shallow
    )));
    let small = Limits {
        max_message_size: request.len() - 1,
        ..Limits::default()
    };
    assert!(invalid(&respond_with(&mut handler, &request, NOW, &small)));

    // `serve` takes them from the connection.
    struct Once {
        request: Option<Vec<u8>>,
        replies: Vec<Vec<u8>>,
        limits: Limits,
    }
    impl Responder for Once {
        fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
            Ok(self.request.take())
        }
        fn reply(&mut self, response: &[u8]) -> Result<(), transport::Error> {
            self.replies.push(response.to_vec());
            Ok(())
        }
        fn limits(&self) -> Limits {
            self.limits
        }
    }
    let mut connection = Once {
        request: Some(request),
        replies: Vec::new(),
        limits: shallow,
    };
    let mut handler = Recorder::default();
    assert!(matches!(
        serve(&mut connection, &mut handler),
        Ok(End::Closed)
    ));
    assert!(handler.puts.is_empty());
    let reply = Reply {
        message: connection.replies.remove(0),
        role: EndpointRole::Server,
    };
    assert!(invalid(&reply));
}

/// A response is as large as the request says and the limits allow, and what
/// has no room in it is not performed.
#[test]
fn a_response_is_no_larger_than_the_server_or_the_limits_say() {
    let too_large = |item: &ResponseBatchItem| {
        item.result_reason == Some(ResultReason::ResponseTooLarge.into())
    };
    for version in Version::ALL {
        let within = |room: Option<i32>, count: usize, go_on: bool| {
            let mut items = vec![item(&put("k"), version); count];
            if version < Version::V3_0 {
                for (number, item) in (0u32..).zip(&mut items) {
                    item.unique_batch_item_id = Some(number.to_be_bytes().to_vec());
                }
            }
            let mut request = RequestMessage::new(version, items);
            request.header.maximum_response_size = room;
            let option = go_on.then(|| BatchErrorContinuationOption::Continue.into());
            request.header.batch_error_continuation_option = option;
            let request = ttlv::encode(&request.encode().unwrap()).unwrap();
            let mut handler = Recorder::default();
            let reply = respond(&mut handler, &request, NOW);
            (reply, handler.puts.len())
        };
        let (reply, performed) = within(Some(4096), 10, false);
        assert!(items(&reply).iter().all(ResponseBatchItem::is_success));
        assert_eq!(performed, 10);
        for go_on in [false, true] {
            let (reply, performed) = within(Some(2048), 1000, go_on);
            assert!(reply.message.len() <= 2048, "{}", reply.message.len());
            let answers = items(&reply);
            assert!(performed > 10, "{performed}");
            assert_eq!(answers.len(), performed + 1);
            assert!(
                answers[..performed]
                    .iter()
                    .all(ResponseBatchItem::is_success)
            );
            assert!(too_large(&answers[performed]));
        }
        // As many bytes as the answer has are enough for it.
        let (whole, _) = within(None, 1, false);
        let exact = i32::try_from(whole.message.len()).unwrap();
        let (reply, performed) = within(Some(exact), 1, false);
        assert!(items(&reply)[0].is_success() && performed == 1);
        let (reply, performed) = within(Some(exact - 1), 1, false);
        assert!(too_large(&items(&reply)[0]) && performed == 0);
        // One that has room for nothing is told so.
        for room in [100, 0, -1, i32::MIN] {
            let (reply, performed) = within(Some(room), 1, false);
            assert!(too_large(&items(&reply)[0]));
            assert_eq!(performed, 0);
        }
    }

    // Without a word of the server, the limits.
    let version = Version::V3_0;
    let vendor = "\u{10FFFF}".repeat(64);
    let mut refused = vec![extended(
        item(&QueryRequest::default(), version),
        &vendor,
        true,
    )];
    refused.resize(1000, item(&QueryRequest::default(), version));
    let request = message(version, refused);
    let small = Limits {
        max_message_size: request.len(),
        ..Limits::default()
    };
    let reply = respond_with(&mut Recorder::default(), &request, NOW, &small);
    assert!(request.len() < 40_000 && reply.message.len() < 40_000);
    let answers = items(&reply);
    assert_eq!(answers.len(), 1);
    let reason = answers[0].result_reason;
    assert_eq!(reason, Some(ResultReason::UnknownMessageExtension.into()));
    // With room, each is answered.
    let reply = respond(&mut Recorder::default(), &request, NOW);
    assert_eq!(items(&reply).len(), 1000);
}

/// However little room there is and however long the numbers of the requests,
/// what was performed is answered.
#[test]
fn what_was_performed_is_always_answered() {
    for version in [Version::V2_0, Version::V2_1] {
        for room in (0..1500).step_by(4) {
            let mut requests = Vec::new();
            for (number, length) in [(1, 1), (2, 160), (3, 8), (4, 400)] {
                let mut request = item(&put("k"), version);
                request.unique_batch_item_id = Some(vec![number; length]);
                requests.push(request);
            }
            let mut request = RequestMessage::new(version, requests);
            request.header.maximum_response_size = Some(room);
            let request = ttlv::encode(&request.encode().unwrap()).unwrap();
            let mut handler = Recorder::default();
            let reply = respond(&mut handler, &request, NOW);
            let answers = items(&reply);
            let performed = answers.iter().filter(|answer| answer.is_success());
            assert_eq!(performed.count(), handler.puts.len(), "{version} {room}");
            let fits = i32::try_from(reply.message.len()).unwrap() <= room;
            assert!(fits || handler.puts.is_empty(), "{version} {room}");
        }
    }
}

/// One request that the version does not have, or whose answer cannot be
/// written, does not take the answers of the others.
#[test]
fn an_answer_that_cannot_be_written_leaves_the_others() {
    let version = Version::V2_0;
    let ping = RequestBatchItem::new(Operation::Ping, Vec::new());
    // KMIP 2.0 has no Ping: a server writes its number.
    let mut request = RequestMessage::new(version, vec![item(&put("a"), version); 3]);
    request.header.batch_error_continuation_option =
        Some(BatchErrorContinuationOption::Continue.into());
    for (number, item) in (1u8..).zip(&mut request.batch_items) {
        item.unique_batch_item_id = Some(vec![number]);
    }
    request.batch_items[1].operation = Enumerated::Unknown(Operation::Ping.value());
    let mut handler = Recorder::default();
    let request = ttlv::encode(&request.encode().unwrap()).unwrap();
    let answers = items(&respond(&mut handler, &request, NOW));
    assert_eq!(handler.puts.len(), 2);
    assert!(answers.len() == 3 && answers[0].is_success() && answers[2].is_success());
    assert_eq!(answers[1].operation, Some(ping.operation));
    let reason = answers[1].result_reason;
    assert_eq!(reason, Some(ResultReason::OperationNotSupported.into()));

    /// Answers an extension with one deeper than a message can be, or with what
    /// is no tag, and counts the objects it is given.
    struct Unwritable(bool, usize);
    impl Handler for Unwritable {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            self.1 += 1;
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_message_extensions(
            &mut self,
            _: Enumerated<Operation>,
            extensions: &[MessageExtension],
            _: Version,
        ) -> Result<Vec<MessageExtension>, Refusal> {
            let mut answer = extensions.to_vec();
            if !self.0 {
                answer[0].vendor_extension = vec![Ttlv::new(TagId::REFUSED, Value::Integer(1))];
                return Ok(answer);
            }
            // The message, its item and the extension are around it.
            for _ in 0..Limits::default().max_depth - 3 {
                let inside = std::mem::take(&mut answer[0].vendor_extension);
                answer[0].vendor_extension = vec![Ttlv::structure(Tag::VendorExtension, inside)];
            }
            Ok(answer)
        }
    }
    let version = Version::V2_1;
    let deep = extended(item(&put("b"), version), "example", false);
    let request = message(version, vec![item(&put("a"), version), deep]);
    for is_deep in [true, false] {
        let mut handler = Unwritable(is_deep, 0);
        let answers = items(&respond(&mut handler, &request, NOW));
        assert!(answers.len() == 2 && answers[0].is_success());
        let reason = answers[1].result_reason;
        assert_eq!(reason, Some(ResultReason::GeneralFailure.into()));
        assert_eq!(handler.1, 1);
    }
}

/// `request` with one extension of the vendor `vendor`.
fn extended(mut request: RequestBatchItem, vendor: &str, critical: bool) -> RequestBatchItem {
    request.message_extensions.push(MessageExtension {
        vendor_identification: vendor.into(),
        criticality_indicator: critical,
        vendor_extension: Vec::new(),
    });
    request
}

fn items(reply: &Reply) -> Vec<ResponseBatchItem> {
    ResponseMessage::decode(&ttlv::decode(&reply.message).unwrap())
        .unwrap()
        .batch_items
}

#[test]
fn a_critical_extension_not_understood_rejects_the_whole_message() {
    for version in Version::ALL {
        let mut handler = Recorder::default();
        // The first request has no extension: it is not performed either.
        let request = message(
            version,
            vec![
                item(&put("key-1"), version),
                extended(item(&put("key-2"), version), "example", true),
            ],
        );
        let answers = items(&respond(&mut handler, &request, NOW));
        assert_eq!(answers.len(), 2);
        for answer in &answers {
            assert_eq!(answer.operation, Some(Operation::Put.into()));
            assert_eq!(
                answer.result_reason,
                Some(ResultReason::UnknownMessageExtension.into())
            );
            let why = answer.result_message.as_deref().unwrap();
            assert!(why.contains("example"), "{why}");
        }
        if version < Version::V3_0 {
            assert_eq!(answers[0].unique_batch_item_id, Some(vec![1]));
            assert_eq!(answers[1].unique_batch_item_id, Some(vec![2]));
        }
        assert!(handler.puts.is_empty());

        // What the server wrote is not repeated whole.
        let long = extended(item(&put("k"), version), &"x".repeat(10_000), true);
        let answers = items(&respond(&mut handler, &message(version, vec![long]), NOW));
        assert!(answers[0].result_message.as_deref().unwrap().len() < 200);

        // Not critical: as if it were not there.
        let request = message(
            version,
            vec![extended(item(&put("key-1"), version), "example", false)],
        );
        let answers = items(&respond(&mut handler, &request, NOW));
        assert!(answers[0].is_success());
        assert!(answers[0].message_extensions.is_empty());
        assert_eq!(handler.puts.len(), 1);
    }
}

#[test]
fn a_critical_set_endpoint_role_not_understood_leaves_the_roles() {
    let version = Version::V2_1;
    let request = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Client.into(),
    };
    let request = message(
        version,
        vec![extended(item(&request, version), "example", true)],
    );
    let reply = respond(&mut Recorder::default(), &request, NOW);
    assert_eq!(reply.role, EndpointRole::Server);
}

#[test]
fn a_handler_that_knows_an_extension_answers_it() {
    /// Answers the extensions of the vendor `known` with themselves.
    #[derive(Default)]
    struct Knows(Vec<Enumerated<Operation>>);
    impl Handler for Knows {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_message_extensions(
            &mut self,
            operation: Enumerated<Operation>,
            extensions: &[MessageExtension],
            _: Version,
        ) -> Result<Vec<MessageExtension>, Refusal> {
            self.0.push(operation);
            let (known, others): (Vec<_>, Vec<_>) = extensions
                .iter()
                .cloned()
                .partition(|extension| extension.vendor_identification == "known");
            default_message_extensions(&others)?;
            Ok(known)
        }
    }
    let version = Version::V2_1;
    let mut handler = Knows::default();
    let request = message(
        version,
        vec![
            extended(item(&QueryRequest::default(), version), "known", true),
            item(&put("key-1"), version),
        ],
    );
    let answers = items(&respond(&mut handler, &request, NOW));
    assert!(answers.iter().all(ResponseBatchItem::is_success));
    assert_eq!(answers[0].message_extensions.len(), 1);
    assert_eq!(
        answers[0].message_extensions[0].vendor_identification,
        "known"
    );
    assert!(answers[1].message_extensions.is_empty());
    // Asked only of the request that has one.
    assert_eq!(handler.0, [Operation::Query]);
}

#[test]
fn query_response_rejects_server_only_fields_in_s2c() {
    struct BadQuery;
    impl Handler for BadQuery {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_query(&mut self, _: QueryRequest, _: Version) -> Result<QueryResponse, Refusal> {
            Ok(QueryResponse {
                application_namespaces: vec!["server-only".into()],
                ..QueryResponse::default()
            })
        }
    }
    let mut handler = BadQuery;
    let request = message(
        Version::V3_0,
        vec![item(&QueryRequest::default(), Version::V3_0)],
    );
    let answers = items(&respond(&mut handler, &request, NOW));
    assert_eq!(answers[0].result_status, ResultStatus::OperationFailed);
    assert_eq!(
        answers[0].result_reason,
        Some(ResultReason::InvalidField.into())
    );
}

#[test]
fn custom_discover_versions_and_set_endpoint_role_handlers_are_called() {
    struct Custom {
        discovered: bool,
        role_seen: Option<EndpointRole>,
    }
    impl Handler for Custom {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_discover_versions(
            &mut self,
            _: DiscoverVersionsRequest,
            _: Version,
        ) -> Result<DiscoverVersionsResponse, Refusal> {
            self.discovered = true;
            Ok(DiscoverVersionsResponse {
                protocol_versions: vec![ProtocolVersion::from(Version::V3_0)],
                ..DiscoverVersionsResponse::default()
            })
        }
        fn on_set_endpoint_role(
            &mut self,
            request: SetEndpointRoleRequest,
            _: Version,
        ) -> Result<SetEndpointRoleResponse, Refusal> {
            self.role_seen = request.endpoint_role.known();
            default_set_endpoint_role(&request)
        }
    }
    let mut handler = Custom {
        discovered: false,
        role_seen: None,
    };
    let req1 = message(
        Version::V3_0,
        vec![item(&DiscoverVersionsRequest::default(), Version::V3_0)],
    );
    let rep1 = respond(&mut handler, &req1, NOW);
    assert!(handler.discovered);
    assert!(items(&rep1)[0].is_success());

    let req2 = message(
        Version::V3_0,
        vec![item(
            &SetEndpointRoleRequest {
                endpoint_role: EndpointRole::Client.into(),
            },
            Version::V3_0,
        )],
    );
    let rep2 = respond(&mut handler, &req2, NOW);
    assert_eq!(handler.role_seen, Some(EndpointRole::Client));
    assert_eq!(rep2.role, EndpointRole::Client);
}

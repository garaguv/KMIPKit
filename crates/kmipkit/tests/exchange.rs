//! A message the program encoded itself, sent through the connection of a
//! client: `Client::exchange_message` and that of `aio::Client`.

mod certificates;
mod fake;
mod servers;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use certificates::Certificates;
use fake::Shared;
use kmipkit::client::{CallOptions, Event, Verdict};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::spec::{Operation, ResultStatus, Tag};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};

fn message(operation: Operation, payload: Vec<Ttlv>) -> Vec<u8> {
    let item = RequestBatchItem::new(operation, payload);
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

fn status(answer: &[u8]) -> ResultStatus {
    let answer = ResponseMessage::decode(&ttlv::decode(answer).unwrap()).unwrap();
    answer.batch_items[0].result_status.known().unwrap()
}

/// A client over a server in memory, with what it tells the trace.
fn traced() -> (Client, Shared, Arc<Mutex<Vec<String>>>) {
    let server = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(server.clone(), Version::V2_1);
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    client.set_trace(move |event: &Event| log.lock().unwrap().push(event.to_string()));
    (client, server, told)
}

#[test]
fn a_message_goes_as_it_is_and_its_answer_is_not_judged() {
    let (mut client, server, told) = traced();
    client.add_credential(Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("hunter2".to_string().into()),
    });
    let options = CallOptions::new();
    let answer = client
        .exchange_message(&message(Operation::Query, vec![]), &options)
        .unwrap();
    assert_eq!(status(&answer), ResultStatus::Success);
    let sent = server.0.lock().unwrap().received.last().unwrap().clone();
    assert!(sent.header.credentials.is_empty(), "none is added");

    // A refusal is an answer.
    let nobody = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("nobody".into()));
    let answer = client.exchange_message(&message(Operation::Get, vec![nobody]), &options);
    assert_eq!(status(&answer.unwrap()), ResultStatus::OperationFailed);

    let told = told.lock().unwrap();
    assert!(told[0].starts_with("kmip: request\n") && told[0].contains("Query"));
    assert!(told[1].starts_with("kmip: response"), "{}", told[1]);
    assert!(
        told[2].starts_with("kmip: call Message took"),
        "{}",
        told[2]
    );
    assert_eq!(told.len(), 6);
}

#[test]
fn what_would_change_the_message_is_refused() {
    let (mut client, server, _) = traced();
    let ping = message(Operation::Query, vec![]);
    for options in [
        CallOptions::new().client_correlation_value("order-1"),
        CallOptions::new().extension_field(Ttlv::new(Tag::Comment, Value::Integer(1))),
        CallOptions::new().asynchronous(kmipkit::spec::AsynchronousIndicator::Optional),
        CallOptions::new()
            .header_fields(kmipkit::client::HeaderFields::new().maximum_response_size(1000)),
    ] {
        let refused = client.exchange_message(&ping, &options);
        assert!(matches!(refused, Err(Error::InvalidRequest(_))));
    }
    let zero = CallOptions::new().timeout(Some(Duration::ZERO));
    let query = kmipkit::protocol::operations::QueryRequest::default();
    let refused = client.validate_request(&query, &zero).unwrap_err();
    assert_eq!(refused.kind(), kmipkit::ErrorKind::Configuration);
    let refused = client.exchange_message(&ping, &zero).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Configuration);
    assert!(server.0.lock().unwrap().received.is_empty());
}

/// The hook sees it, without the credentials the program wrote in it, and
/// only lets it go or refuses it.
#[test]
fn the_request_hook_lets_it_go_or_refuses_it() {
    let (mut client, server, _) = traced();
    let options = CallOptions::new();
    let mut asked = RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(Operation::Query, vec![])],
    );
    asked
        .header
        .credentials
        .push(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: None,
        });
    let query = ttlv::encode(&asked.encode().unwrap()).unwrap();
    client.set_request_hook(|message| {
        assert!(message.header.credentials.is_empty());
        if message.batch_items[0].operation == Operation::Destroy {
            Verdict::Refuse("this program never destroys keys".into())
        } else {
            // Filled with nothing: the same message.
            Verdict::Fill(message.clone())
        }
    });
    client.exchange_message(&query, &options).unwrap();
    let sent = server.0.lock().unwrap().received.len();
    assert_eq!(server.0.lock().unwrap().received[0], asked);

    let refused = |client: &mut Client, message: &[u8], why: &str| {
        let refused = client.exchange_message(message, &options).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Refused);
        assert!(refused.nothing_was_sent());
        assert!(refused.to_string().contains(why), "{refused}");
    };
    refused(
        &mut client,
        &message(Operation::Destroy, vec![]),
        "never destroys",
    );
    refused(&mut client, b"not a message", "cannot be shown");
    client.set_request_hook(|message| {
        let mut filled = message.clone();
        let more = Ttlv::new(Tag::Comment, Value::TextString("more".into()));
        filled.batch_items[0].payload.push(more);
        Verdict::Fill(filled)
    });
    refused(&mut client, &query, "adds fields");
    assert_eq!(server.0.lock().unwrap().received.len(), sent);
}

/// What says how to read an answer has nothing to read here.
#[test]
fn what_is_of_an_answer_that_is_read_is_refused() {
    use kmipkit::client::{IdentifierCheck, UnreadableAttributes};
    let (mut client, server, _) = traced();
    let query = message(Operation::Query, vec![]);
    for options in [
        CallOptions::new().identifier_check(IdentifierCheck::Match),
        CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep),
    ] {
        let refused = client.exchange_message(&query, &options).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidRequest, "{refused}");
        assert!(refused.nothing_was_sent());
    }
    assert!(server.0.lock().unwrap().received.is_empty());
    // What is so anyway is no reason to refuse it.
    let kept = CallOptions::new()
        .keep_unread_answer(64)
        .identifier_check(IdentifierCheck::Off)
        .unreadable_attributes(UnreadableAttributes::Fail);
    client.exchange_message(&query, &kept).unwrap();
}

/// On a connection in JSON or XML the program still writes and reads TTLV;
/// what is not TTLV cannot be translated, and nothing is sent.
#[test]
fn it_is_translated_on_a_connection_in_json_or_xml() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = servers::serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .version(Version::V2_1)
            .encoding(encoding)
            .connect()
            .unwrap();
        let options = CallOptions::new();
        let refused = client.exchange_message(b"not TTLV", &options).unwrap_err();
        assert!(refused.nothing_was_sent(), "{refused}");
        let query = message(Operation::Query, vec![]);
        let answer = client.exchange_message(&query, &options).unwrap();
        assert_eq!(status(&answer), ResultStatus::Success);
    }
}

/// The limits are those of the connection, and the time may be the call's.
#[test]
fn the_limits_of_the_connection_hold() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let query = message(Operation::Query, vec![]);
    let mut small = ttlv::Limits::default();
    small.max_message_size = 16;
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .limits(small)
        .connect()
        .unwrap();
    let refused = client.exchange_message(&query, &CallOptions::new());
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidResponse);

    let port = servers::serve_trickling(&certificates, Duration::from_millis(20));
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    let started = Instant::now();
    let short = CallOptions::new().timeout(Some(Duration::from_millis(300)));
    let late = client.exchange_message(&query, &short).unwrap_err();
    assert_eq!(late.kind(), ErrorKind::Timeout, "{late:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_sends_it_too() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let pool = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool_async(1)
        .await
        .unwrap();
    let options = CallOptions::new();
    let query = message(Operation::Query, vec![]);
    let mut client = pool.acquire().await.unwrap();
    let answer = client.exchange_message(&query, &options).await.unwrap();
    assert_eq!(status(&answer), ResultStatus::Success);
    client.set_request_hook(|_| Verdict::Refuse("no".into()));
    let refused = client.exchange_message(&query, &options).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Refused);
    client.clear_request_hook();
    let read = client
        .send_operation(
            kmipkit::spec::Enumeration::value(Operation::Query),
            vec![],
            &options,
        )
        .await
        .unwrap();
    assert_eq!(read.tag, Tag::ResponsePayload);
}

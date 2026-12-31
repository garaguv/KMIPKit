//! The client over HTTPS, and in the JSON and XML encodings: the listeners
//! of `servers/mod.rs` in front of the fake server.

mod certificates;
mod fake;
mod servers;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use certificates::Certificates;
use kmipkit::protocol::message::ResponseMessage;
use kmipkit::protocol::operations::{GetResponse, KeyPurpose, Payload};
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::{Client, Error, Version, codec, ttlv};
use openssl::ssl::SslVersion;
use servers::{Reply, serve_https, serve_https_as, serve_text};

/// Creates, fetches and destroys a key.
fn use_a_key(client: &mut Client, encoding: Encoding) {
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("a key")
        .send()
        .unwrap();
    let key = client.get(&created.unique_identifier).send().unwrap();
    assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    the_raw_message_is_the_one_received(&key, client.version(), encoding);
    client.destroy(&created.unique_identifier).send().unwrap();
    assert!(matches!(
        client.get(&created.unique_identifier).send(),
        Err(Error::Server { .. })
    ));
}

/// Only the field of the connection's encoding is filled, with the message
/// as the server sent it: reading it again gives the same response.
fn the_raw_message_is_the_one_received(key: &GetResponse, version: Version, encoding: Encoding) {
    let filled = [
        !key.raw_ttlv.is_empty(),
        !key.raw_json.is_empty(),
        !key.raw_xml.is_empty(),
    ];
    let tree = match encoding {
        Encoding::Ttlv => {
            assert_eq!(filled, [true, false, false]);
            assert_eq!(key.raw_ttlv.text(), None);
            ttlv::decode(key.raw_ttlv.bytes()).unwrap()
        }
        Encoding::Json => {
            assert_eq!(filled, [false, true, false]);
            codec::json::decode(key.raw_json.text().unwrap()).unwrap()
        }
        Encoding::Xml => {
            assert_eq!(filled, [false, false, true]);
            codec::xml::decode(key.raw_xml.text().unwrap()).unwrap()
        }
        other => panic!("no test of {other:?}"),
    };
    let message = ResponseMessage::decode(&tree).unwrap();
    let payload = message.batch_items[0].payload.as_ref().unwrap();
    assert_eq!(&GetResponse::decode(payload, version).unwrap(), key);
}

#[test]
fn create_get_destroy_over_https_in_every_encoding() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::KeepAlive);
    for (connection, encoding) in [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
        .into_iter()
        .enumerate()
    {
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https()
            .encoding(encoding)
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V3_0);
        use_a_key(&mut client, encoding);

        // Discover Versions and four requests, all on one connection and
        // with the Content-Type of the encoding.
        let seen: Vec<_> = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), 5);
        for request in seen {
            assert_eq!(request, (connection, encoding.content_type().to_string()));
        }
    }
}

#[test]
fn the_connection_is_reopened_when_the_server_closes_it() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Close);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .https()
        .connect()
        .unwrap();
    use_a_key(&mut client, Encoding::Ttlv);
    let connections: Vec<_> = seen.lock().unwrap().iter().map(|(c, _)| *c).collect();
    assert_eq!(connections, [0, 1, 2, 3, 4]);
    // What TLS agreed on is that of the last connection, though it is
    // closed.
    let details = client.tls_details().unwrap();
    assert_eq!(details.version, "TLSv1.3");
    assert!(details.group.is_some());
}

#[test]
fn a_request_whose_answer_is_lost_is_not_repeated() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Lost);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V3_0)
        .https()
        .connect()
        .unwrap();
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_connection_closed_while_idle_costs_no_request() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Idle);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V3_0)
        .https()
        .retry(kmipkit::client::Retry::never())
        .connect()
        .unwrap();
    for calls in 1..=3 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        servers::wait_closed(&seen, calls);
    }
}

/// A message says itself where it ends: a server that closes without the TLS
/// notice after it has answered.
#[test]
fn a_response_that_ends_with_the_connection_is_read() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Ttlv, Encoding::Json, Encoding::Xml] {
        let (port, _) = serve_https(&certificates, Reply::Abrupt);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https()
            .encoding(encoding)
            .connect()
            .unwrap();
        use_a_key(&mut client, encoding);
    }
}

/// The hint of a refusal does not advise what the builder says already.
#[test]
fn a_refused_negotiation_says_how_it_was_written() {
    let certificates = Certificates::new();
    let refuses = fake::FakeServer::new(&[Version::V2_0]);
    let (port, _) = serve_https_as(&certificates, Reply::KeepAlive, refuses);
    let refused = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .https()
        .encoding(Encoding::Json)
        .profile(kmipkit::profiles::cosmian_kms("5.30.0").unwrap())
        .versions([Version::V2_1])
        .connect();
    let Err(Error::Server {
        sent: Some(sent), ..
    }) = refused
    else {
        panic!("the server refuses every version");
    };
    assert!(sent.profile.is_some());
}

#[test]
fn chunked_responses_are_read() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Chunked);
    let transport = HttpsTransport::connect("localhost", port, &certificates.config())
        .unwrap()
        .with_encoding(Encoding::Xml);
    assert!(format!("{transport:?}").contains("path: \"/kmip\""));
    let mut client = Client::negotiate(transport).unwrap();
    use_a_key(&mut client, Encoding::Xml);
    assert!(seen.lock().unwrap().iter().all(|(c, _)| *c == 0));
}

#[test]
fn an_http_refusal_is_a_transport_error() {
    let certificates = Certificates::new();
    let (port, _) = serve_https(&certificates, Reply::KeepAlive);
    let connect = |path: &str| {
        Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https_path(path)
            .version(Version::V2_1)
            .connect()
            .unwrap()
    };
    let error = connect("/elsewhere")
        .discover_versions()
        .send()
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "KMIPKit: the HTTPS exchange failed: the server answered 404 Not Found"
    );
    assert!(matches!(error, Error::Transport(transport::Error::Http(_))));

    // A path cannot smuggle headers into the request.
    for path in ["kmip", "/kmip\r\nX-Injected: 1", "/k mip"] {
        let error = connect(path).discover_versions().send().unwrap_err();
        assert!(
            matches!(error, Error::Transport(transport::Error::Configuration(_))),
            "{path:?}"
        );
    }

    // A server that does not speak HTTP on that port.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    thread::spawn(move || {
        let mut stream = acceptor.accept(listener.accept().unwrap().0).unwrap();
        let mut request = [0; 16];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(b"220 not an HTTP server\r\n").unwrap();
    });
    let mut transport = HttpsTransport::connect("localhost", port, &certificates.config()).unwrap();
    match transport.exchange(&[]) {
        Err(transport::Error::Http(reason)) => assert!(reason.starts_with("not an HTTP response")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn json_and_xml_straight_over_tls() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V2_1);
        use_a_key(&mut client, encoding);
    }
}

/// What a raw send gives over JSON and XML is the message read from its
/// encoding and nothing else: the attribute the fake server writes against
/// KMIP is there although the connection keeps such attributes apart.
#[test]
fn a_raw_send_in_json_or_xml_keeps_every_attribute() {
    use kmipkit::client::{CallOptions, UnreadableAttributes};
    use kmipkit::protocol::operations::GetAttributesRequest;
    use kmipkit::spec::Tag;

    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .unreadable_attributes(UnreadableAttributes::Keep)
            .connect()
            .unwrap();
        let id = client
            .create_aes_key(128, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        let unreadable = fake::unreadable_attribute(&id.to_string());

        let typed = client.get_attributes(&id).send().unwrap();
        assert_eq!(typed.unread_attributes, std::slice::from_ref(&unreadable));

        let request = GetAttributesRequest {
            unique_identifier: Some(id.clone()),
            attribute_references: Vec::new(),
        };
        let payload = client.send_raw(&request, &CallOptions::new()).unwrap();
        assert_eq!(payload.tag.known(), Some(Tag::ResponsePayload));
        let attributes = payload.child(Tag::Attributes).unwrap();
        assert!(
            attributes.children().contains(&unreadable),
            "{encoding:?}: {payload:?}"
        );
        client.destroy(&id).send().unwrap();
    }
}

/// A JSON or XML answer that arrived whole and is not KMIP is a response
/// that cannot be read, of the client's own errors: not a transport error.
#[test]
fn a_text_answer_that_is_not_kmip_is_an_invalid_response() {
    use kmipkit::ErrorKind;

    let certificates = Certificates::new();
    for (encoding, answer) in [
        (
            Encoding::Json,
            &br#"{"tag":"ResponseMessage","type":"Structure","value":"not a list"}"#[..],
        ),
        (
            Encoding::Xml,
            &br#"<ResponseMessage type="NotAType" value="x"/>"#[..],
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
        thread::spawn(move || {
            let mut stream = acceptor.accept(listener.accept().unwrap().0).unwrap();
            let mut chunk = [0; 4096];
            let _ = stream.read(&mut chunk);
            stream.write_all(answer).unwrap();
            stream.write_all(b"\n").unwrap();
        });
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .version(Version::V2_1)
            .connect()
            .unwrap();
        let error = client.discover_versions().send().unwrap_err();
        assert!(
            matches!(&error, Error::DecodeText { encoding: found, .. } if *found == encoding),
            "{error:?}"
        );
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        let name = if encoding == Encoding::Json {
            "JSON"
        } else {
            "XML"
        };
        assert!(
            error.to_string().starts_with(&format!(
                "KMIPKit: the server's answer is not KMIP in {name}: "
            )),
            "{error}"
        );
        assert!(error.hint().unwrap().contains("ClientBuilder::encoding"));
    }
}

/// Answers that arrive whole and are not KMIP, with a secret in them.
const UNREADABLE: [(Encoding, &[u8]); 3] = [
    (Encoding::Json, servers::UNREADABLE_JSON),
    (Encoding::Xml, servers::UNREADABLE_XML),
    (Encoding::Ttlv, servers::UNREADABLE_TTLV),
];

/// Nothing of an answer that cannot be read is kept unless the connection
/// or the call says so; then its start is, up to the limit, and never in
/// what the error prints, its hint or the trace.
#[test]
fn an_unreadable_answer_is_kept_in_the_error_only_when_asked() {
    use std::sync::{Arc, Mutex};

    use kmipkit::client::{CallOptions, Settings};
    use kmipkit::protocol::operations::DiscoverVersionsRequest;

    let certificates = Certificates::new();
    for (encoding, answer) in UNREADABLE {
        let port = servers::serve_unreadable(&certificates);
        let events = Arc::new(Mutex::new(Vec::new()));
        let told = events.clone();
        let negotiating = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .trace(move |event| told.lock().unwrap().push(event.to_string()));
        let builder = negotiating.clone().version(Version::V2_1);
        let shown = |error: &Error| {
            let hint = error.hint().unwrap_or_default();
            for text in [error.to_string(), format!("{error:?}"), hint] {
                assert!(!text.contains("hunter2"), "{encoding:?}: {text}");
            }
        };

        // Off by default: the error says what is wrong, and has nothing.
        let mut client = builder.clone().connect().unwrap();
        let error = client.discover_versions().send().unwrap_err();
        assert!(
            matches!(
                error,
                Error::DecodeText { answer: None, .. } | Error::Decode { answer: None, .. }
            ),
            "{error:?}"
        );
        assert!(error.unread_answer().is_none());
        assert!(error.hint().unwrap().contains(".keep_unread_answer("));
        shown(&error);

        // The connection keeps 12 bytes: the start, and that it is cut.
        let mut client = builder.clone().keep_unread_answer(12).connect().unwrap();
        let error = client.discover_versions().send().unwrap_err();
        let kept = error.unread_answer().expect("kept");
        assert_eq!(kept.bytes(), &answer[..12]);
        assert_eq!(kept.length(), answer.len());
        assert!(kept.is_truncated());
        assert_eq!(kept.encoding(), encoding);
        let text = kept.text();
        assert!(
            text.ends_with(&format!("[truncated: 12 of {} bytes kept]", answer.len())),
            "{}",
            text.as_str()
        );
        shown(&error);

        // A call comes first: it keeps all of it, or nothing.
        let error = client
            .discover_versions()
            .keep_unread_answer(4096)
            .send()
            .unwrap_err();
        let kept = error.unread_answer().unwrap();
        assert_eq!(kept.bytes(), answer);
        assert!(!kept.is_truncated());
        if encoding != Encoding::Ttlv {
            assert!(kept.text().contains("hunter2"));
        }
        shown(&error);
        let error = client
            .discover_versions()
            .keep_unread_answer(0)
            .send()
            .unwrap_err();
        assert!(error.unread_answer().is_none());

        // A raw send, and the settings as a value on a live connection.
        let request = DiscoverVersionsRequest {
            protocol_versions: Vec::new(),
        };
        let raw = CallOptions::new().keep_unread_answer(8);
        let error = client.send_raw(&request, &raw).unwrap_err();
        assert_eq!(error.unread_answer().unwrap().bytes(), &answer[..8]);
        client.set_settings(Settings::new().keep_unread_answer(0));
        assert_eq!(client.settings().keep_unread_answer, Some(0));
        let error = client.discover_versions().send().unwrap_err();
        assert!(error.unread_answer().is_none());

        // The agreement on the version keeps it too, as the builder says.
        let error = negotiating
            .versions([Version::V2_1])
            .negotiation(kmipkit::client::Negotiation::OnlyRefusals)
            .keep_unread_answer(usize::MAX)
            .connect()
            .unwrap_err();
        assert_eq!(error.unread_answer().unwrap().bytes(), answer);

        // Nothing told to the trace has it.
        for event in events.lock().unwrap().iter() {
            assert!(!event.contains("hunter2"), "{event}");
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_keeps_an_unreadable_answer_as_told() {
    let certificates = Certificates::new();
    let (encoding, answer) = UNREADABLE[0];
    let port = servers::serve_unreadable(&certificates);
    let builder = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .encoding(encoding)
        .version(Version::V2_1);
    let mut client = builder.clone().connect_async().await.unwrap();
    let error = client.discover_versions().send().await.unwrap_err();
    assert!(error.unread_answer().is_none());
    let error = client
        .discover_versions()
        .keep_unread_answer(10)
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.unread_answer().unwrap().bytes(), &answer[..10]);
    let mut client = builder
        .keep_unread_answer(4096)
        .connect_async()
        .await
        .unwrap();
    let error = client.discover_versions().send().await.unwrap_err();
    assert_eq!(error.unread_answer().unwrap().bytes(), answer);
}

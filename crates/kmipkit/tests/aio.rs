//! The asynchronous client (`kmipkit::aio`, feature `tokio`), against the
//! same loopback servers as the synchronous one (`servers/mod.rs`): what it
//! shares with it must behave the same, and what is its own (carrying the
//! bytes, waiting) must work over real TLS and HTTPS.
#![cfg(feature = "tokio")]

mod certificates;
mod fake;
mod servers;

use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::aio::{AsyncHttpsTransport, AsyncTlsTransport, Client};
use kmipkit::client::{ClientBuilder, Connection, Event, Retry, Verdict};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{CryptographicParameters, RevocationReason};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{
    EncryptRequest, GetRequest, HashRequest, KeyPurpose, Pkcs11Request,
};
use kmipkit::spec::{HashingAlgorithm, RevocationReasonCode};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit::{Error, ErrorKind, Version};
use servers::{Reply, Server, serve, serve_https, serve_talkative, serve_text};

fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

/// A port nothing listens on. It is not one the system gives: a connection to
/// one of those may get it as its own port, and then it connects to itself.
const CLOSED_PORT: u16 = 1;

/// Creates, fetches and destroys a key.
async fn use_a_key(client: &mut Client) {
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("a key")
        .send()
        .await
        .unwrap();
    let key = client.get(&created.unique_identifier).send().await.unwrap();
    assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    client
        .destroy(&created.unique_identifier)
        .send()
        .await
        .unwrap();
    assert!(matches!(
        client.get(&created.unique_identifier).send().await,
        Err(Error::Server { .. })
    ));
}

#[tokio::test]
async fn the_calls_are_those_of_the_synchronous_client() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    // Without a version, it is agreed with the server.
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .connect_async()
        .await
        .unwrap();
    assert_eq!(client.version(), Version::V2_1);
    use_a_key(&mut client).await;
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    // What needs no server works without one, as in the synchronous client.
    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("backups");
    call.validate().unwrap();
    let preview = call.preview().unwrap();
    assert!(preview.contains("Operation: Create"), "{preview}");
    assert!(preview.contains("backups"), "{preview}");
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

/// As its equal in `connection.rs`.
#[tokio::test]
async fn a_request_sent_once_and_not_again_says_that_it_was_sent() {
    let certificates = Certificates::new();
    let port = servers::serve_once(&certificates);
    let retry = Retry::times(2).delay(Duration::ZERO);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .retry(retry.also([kmipkit::spec::Operation::Create]))
        .connect_async()
        .await
        .unwrap();
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Connection, "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    let refused = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(refused.nothing_was_sent(), "{refused:?}");
}

#[tokio::test]
async fn a_batch_travels_in_one_message() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();

    let first = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let second = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let missing = client.get("no such object").into_request();
    let mut batch = client.batch();
    let first = batch.add(&first).unwrap();
    let second = batch.add(&second).unwrap();
    let missing = batch.add(&missing).unwrap();
    let results = batch
        .on_error(kmipkit::spec::BatchErrorContinuationOption::Continue)
        .send()
        .await
        .unwrap();

    assert_eq!(results.len(), 3);
    let first = results.get(&first).unwrap().unique_identifier;
    let second = results.get(&second).unwrap().unique_identifier;
    assert_ne!(first, second);
    assert!(matches!(results.get(&missing), Err(Error::Server { .. })));
    assert_eq!(server.state.lock().unwrap().stored(), 2);
}

/// ML-KEM is of KMIP 3.0: in 2.1 it is refused before it is sent, unless the
/// call or the batch says that it goes as given.
#[tokio::test]
async fn a_value_of_a_later_version_is_sent_as_given_when_asked() {
    use kmipkit::client::{CallOptions, WithAttributes};
    use kmipkit::spec::CryptographicAlgorithm::MlKem768;
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    let later = client.locate().cryptographic_algorithm(MlKem768);
    let later = later.into_request();
    let refused = |error: Error| {
        assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{error}");
        assert!(error.nothing_was_sent());
    };
    refused(client.send(&later).await.unwrap_err());
    refused(client.batch().add(&later).unwrap_err());

    let as_given = CallOptions::new().values_as_given();
    let found = client.send_with(&later, &as_given).await.unwrap();
    assert!(found.unique_identifiers.is_empty());
    client.send_raw(&later, &as_given).await.unwrap();
    client.validate_request(&later, &as_given).unwrap();
    let call = client.locate().cryptographic_algorithm(MlKem768);
    call.values_as_given().send().await.unwrap();

    let mut batch = client.batch().values_as_given();
    let receipt = batch.add(&later).unwrap();
    let results = batch.send().await.unwrap();
    results.get(&receipt).unwrap();
    // It is of that call and of that batch, not of the client.
    refused(client.send(&later).await.unwrap_err());
}

#[tokio::test]
async fn an_ephemeral_request_keeps_its_data_on_the_server() {
    use kmipkit::protocol::operations::Data;
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap()
        .unique_identifier;
    client.activate(key.clone()).send().await.unwrap();
    let ciphertext = client
        .encrypt(key.clone(), b"secret".to_vec())
        .send()
        .await
        .unwrap();

    let decrypt = client
        .decrypt(key.clone(), ciphertext.data.unwrap().to_vec())
        .into_request();
    let encrypt = client
        .encrypt(
            key.clone(),
            Data::OutputOf(kmipkit::spec::Data::Decrypt.into()),
        )
        .into_request();
    let mut batch = client.batch();
    let decrypted = batch.add(&decrypt).unwrap();
    let encrypted = batch.add(&encrypt).unwrap();
    batch.ephemeral(&decrypted).unwrap();
    let results = batch.send().await.unwrap();
    assert_eq!(results.get(&decrypted).unwrap().data, None);
    let again = results.get(&encrypted).unwrap().data.unwrap().to_vec();
    let opened = client.decrypt(key.clone(), again).send().await.unwrap();
    assert_eq!(opened.data.unwrap().to_vec(), b"secret");
    let ended = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(key.clone(), ended).send().await.unwrap();
    client.destroy(key).send().await.unwrap();
}

#[tokio::test]
async fn a_field_of_a_vendor_goes_in_one_request_of_a_batch() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let field = Ttlv::new(TagId::new(0x54_FFFF).unwrap(), Value::Integer(7));
    let mut batch = client.batch();
    let first = batch.add(&create).unwrap();
    let second = batch.add(&create).unwrap();
    batch.extensions(&second, vec![field.clone()]).unwrap();
    let results = batch.send().await.unwrap();
    results.get(&first).unwrap();
    // The server of the tests has no such field.
    assert!(matches!(results.get(&second), Err(Error::Server { .. })));
    let state = server.state.lock().unwrap();
    let sent = &state.received.last().unwrap().batch_items;
    assert_eq!(sent[1].payload, [&sent[0].payload[..], &[field]].concat());
}

#[tokio::test]
async fn a_lost_connection_is_opened_again_and_reads_are_repeated() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    // A Get only reads: it is sent again on a new connection.
    for _ in 0..3 {
        server.lose(1);
        let key = client.get(&created.unique_identifier).send().await.unwrap();
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_request_that_changes_the_server_is_not_repeated() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();

    // The server performs the Create and its answer is lost.
    server.lose(1);
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    assert!(lost.hint().is_some());
    assert_eq!(server.state.lock().unwrap().stored(), 2);

    // It is not left unusable: the next call opens a connection.
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(server.state.lock().unwrap().stored(), 3);
}

/// The server may have taken it: sent again it would be the same part twice. So it
/// is in both clients, whatever the program says of the operation.
#[tokio::test]
async fn a_part_of_a_stream_is_not_repeated() {
    use kmipkit::spec::Operation::{Encrypt, Hash, Pkcs11};
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let retry = Retry::times(2).also([Encrypt, Hash, Pkcs11]);
    let build = || builder(&certificates, &server).retry(retry.clone());
    let mut client = build().connect_async().await.unwrap();
    let mut blocking = build().connect().unwrap();
    let encrypt = |first, last, correlation: Option<&[u8]>| EncryptRequest {
        unique_identifier: Some("nobody".into()),
        data: Some(b"part".to_vec().into()),
        init_indicator: first,
        final_indicator: last,
        correlation_value: correlation.map(<[u8]>::to_vec),
        ..EncryptRequest::default()
    };
    // How many times each arrives when the first answer is lost.
    macro_rules! arrives {
        ($times:expr, $request:expr) => {
            let request = $request;
            for asynchronous in [true, false] {
                let before = server.state.lock().unwrap().received.len();
                server.lose(1);
                let error = match asynchronous {
                    true => client.send(&request).await.map(drop).unwrap_err(),
                    false => blocking.send(&request).map(drop).unwrap_err(),
                };
                server.lose(0);
                let arrived = server.state.lock().unwrap().received.len() - before;
                assert_eq!(arrived, $times, "asynchronous: {asynchronous}, {request:?}");
                // Sent again, it is the server that answers.
                assert_eq!(error.is_connection_failure(), $times == 1, "{error:?}");
            }
        };
    }
    arrives!(2, encrypt(None, None, None));
    arrives!(2, encrypt(Some(false), Some(false), None));
    arrives!(1, encrypt(Some(true), None, None));
    arrives!(1, encrypt(None, None, Some(b"seven")));
    arrives!(1, encrypt(None, Some(true), Some(b"seven")));
    arrives!(1, encrypt(None, Some(true), None));
    let begins = HashRequest {
        cryptographic_parameters: CryptographicParameters::new()
            .hashing_algorithm(HashingAlgorithm::Sha256),
        data: Some(b"part".to_vec().into()),
        correlation_value: None,
        init_indicator: Some(true),
        final_indicator: None,
    };
    arrives!(1, begins);
    let goes_on = Pkcs11Request {
        interface: None,
        function: 1,
        correlation_value: Some(b"seven".to_vec()),
        input_parameters: None,
    };
    arrives!(1, goes_on);

    // One part is enough for its whole batch.
    for (request, times) in [
        (encrypt(None, None, None), 2),
        (encrypt(Some(true), None, None), 1),
    ] {
        let mut batch = client.batch();
        batch.add(&GetRequest::default()).unwrap();
        batch.add(&request).unwrap();
        let before = server.state.lock().unwrap().received.len();
        server.lose(1);
        let sent = batch.send().await;
        assert_eq!(sent.is_err(), times == 1);
        let arrived = server.state.lock().unwrap().received.len() - before;
        assert_eq!(arrived, times);
    }
}

/// What the tests of the same names check of the synchronous client. The
/// server closes while the only thread of the runtime is blocked, so that
/// the runtime has not been told either.
#[tokio::test]
async fn a_connection_closed_while_idle_costs_no_request() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 1);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    for calls in 1..=3 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(server.state.lock().unwrap().stored(), calls);
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
        server.wait_closed(calls);
    }

    let server = serve(&certificates, 1);
    let pool = builder(&certificates, &server)
        .retry(Retry::never())
        .pool_async(1)
        .await
        .unwrap();
    for calls in 1..=3 {
        let mut client = pool.acquire().await.unwrap();
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
        server.wait_closed(calls);
    }

    let (port, seen) = serve_https(&certificates, Reply::Idle);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V3_0)
        .https()
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    for calls in 1..=3 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        servers::wait_closed(&seen, calls);
    }
}

#[tokio::test]
async fn a_connection_with_bytes_nobody_asked_for_is_not_used_again() {
    let certificates = Certificates::new();
    let server = serve_talkative(&certificates);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    for calls in 1..=2 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
    }
}

#[tokio::test]
async fn a_connection_where_session_tickets_wait_is_used() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..2 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_request_whose_answer_is_lost_over_https_is_not_repeated() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Lost);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V3_0)
        .https()
        .connect_async()
        .await
        .unwrap();
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn retries_can_be_turned_off_and_a_client_over_a_transport_never_retries() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let id = &created.unique_identifier;
    server.lose(1);
    let lost = client.get(id).send().await.unwrap_err();
    assert!(lost.is_connection_failure());
    // Reconnecting does not depend on retrying.
    client.get(id).send().await.unwrap();

    let transport = AsyncTlsTransport::connect("localhost", server.port, &certificates.config())
        .await
        .unwrap();
    assert_eq!(transport.tls_version(), "TLSv1.3");
    let mut client = Client::over(transport, Version::V2_1);
    let details = client.tls_details().unwrap();
    assert_eq!(details.version, "TLSv1.3");
    assert!(details.cipher_suite.is_some() && details.group.is_some());
    client.get(id).send().await.unwrap();
    server.lose(1);
    assert!(client.get(id).send().await.is_err());
    assert!(
        client.get(id).send().await.is_err(),
        "it cannot connect again"
    );
}

#[tokio::test]
async fn retrying_waits_without_blocking() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .retry(Retry::times(1).delay(Duration::from_millis(150)))
        .connect_async()
        .await
        .unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    server.lose(1);

    // While the Get waits to be repeated, the only thread of this runtime
    // runs another task.
    let started = Instant::now();
    let other = tokio::spawn(async move { started.elapsed() });
    client.get(&created.unique_identifier).send().await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(other.await.unwrap() < Duration::from_millis(150));
}

#[tokio::test]
async fn nothing_is_repeated_when_the_server_is_gone() {
    let certificates = Certificates::new();
    let error = Client::builder("localhost")
        .port(CLOSED_PORT)
        .tls(certificates.config())
        .connect_async()
        .await
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert!(error.hint().unwrap().contains("port"));
    assert!(error.nothing_was_sent());

    // A host no DNS knows (RFC 6761 keeps `.invalid` for that).
    let unknown = Client::builder("no-such-host.invalid")
        .tls(certificates.config())
        .connect_async()
        .await
        .unwrap_err();
    assert!(
        unknown.to_string().contains("no-such-host.invalid"),
        "{unknown}"
    );
    assert!(unknown.hint().unwrap().contains("DNS"), "{unknown:?}");
    assert!(unknown.nothing_was_sent());
}

#[tokio::test]
async fn a_server_that_does_not_answer_is_a_timeout() {
    let certificates = Certificates::new();
    // It accepts the connection and says nothing: not even the handshake.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = certificates
        .config()
        .timeout(Some(Duration::from_millis(200)));
    let started = Instant::now();
    let error = Client::builder("localhost")
        .port(port)
        .tls(tls)
        .version(Version::V2_1)
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert_eq!(error.kind(), ErrorKind::Timeout);
    assert!(error.nothing_was_sent());
    assert_eq!(
        error.to_string(),
        format!("KMIPKit: could not connect to localhost:{port} in time")
    );
    let detail = error.detail().unwrap();
    assert!(
        detail.contains("the TLS handshake did not end in time"),
        "{detail}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(listener);
}

#[tokio::test]
async fn no_server_listens_on_port_0() {
    let certificates = Certificates::new();
    let error = Client::builder("localhost")
        .port(0)
        .tls(certificates.config())
        .connect_async()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error:?}");
    assert!(error.to_string().contains("the port is 0"), "{error}");
}

#[tokio::test]
async fn a_timeout_of_zero_is_refused_when_connecting() {
    let certificates = Certificates::new();
    let error = Client::builder("localhost")
        .port(1)
        .tls(certificates.config())
        .timeout(Some(Duration::ZERO))
        .connect_async()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error:?}");
    assert!(error.to_string().contains("timeout is zero"), "{error}");
}

/// What the tests of the same names check of the synchronous client.
#[tokio::test]
async fn a_connection_for_each_request_is_closed_after_a_failure() {
    let certificates = Certificates::new();
    let (port, connections) = servers::serve_empty_json(&certificates);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .encoding(Encoding::Json)
        .connection(Connection::PerRequest)
        .connect_async()
        .await
        .unwrap();
    // The server counts it on its own thread, maybe after the client has connected.
    servers::wait_for(&connections, 1);
    for connection in 2..=3 {
        let unread = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap_err();
        assert_eq!(unread.kind(), ErrorKind::InvalidResponse, "{unread:?}");
        assert_eq!(connections.load(Ordering::SeqCst), connection);
    }
}

#[tokio::test]
async fn a_question_for_the_version_that_was_sent_is_not_forgotten() {
    let certificates = Certificates::new();
    let port = servers::serve_once(&certificates);
    let builder = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .connect_retry(Retry::times(1).delay(Duration::ZERO));
    let lost = builder.clone().connect_async().await.unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Connection, "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    let refused = builder.connect_async().await.unwrap_err();
    assert!(refused.nothing_was_sent(), "{refused:?}");
}

#[tokio::test]
async fn a_connection_can_be_opened_and_closed_for_each_request() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .connection(Connection::PerRequest)
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect_async()
        .await
        .unwrap();
    // No connection is open: what TLS agreed on is that of the one closed.
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    client.get(&created.unique_identifier).send().await.unwrap();
    client
        .destroy(&created.unique_identifier)
        .send()
        .await
        .unwrap();
    // One connection each, and the one that checked the server is there.
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
    // Nothing was lost, so nothing is reported as reconnecting.
    let events = events.lock().unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Reconnecting { .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_shares_its_connections_between_tasks() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(2).await.unwrap();
    assert_eq!((pool.size(), pool.idle()), (2, 1));

    // Spawning them needs the futures of the calls to be `Send`.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..5 {
                let mut client = pool.acquire().await.unwrap();
                let created = client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .send()
                    .await
                    .unwrap();
                client.get(&created.unique_identifier).send().await.unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(server.state.lock().unwrap().stored(), 40);
    // Forty keys over at most two connections, both back in the pool.
    let opened = server.connections.load(Ordering::SeqCst);
    assert!((1..=2).contains(&opened), "{opened} connections");
    assert_eq!(pool.idle(), opened);

    // A pool that is full makes the next one wait, without blocking, until
    // a client comes back.
    let first = pool.acquire().await.unwrap();
    let second = pool.acquire().await.unwrap();
    let waiting = tokio::time::timeout(Duration::from_millis(100), pool.acquire()).await;
    assert!(waiting.is_err(), "a third client of a pool of two");
    drop(first);
    let third = tokio::time::timeout(Duration::from_secs(5), pool.acquire()).await;
    assert!(third.unwrap().is_ok());
    drop(second);
}

#[tokio::test]
async fn a_pool_that_cannot_connect_says_so_and_recovers() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    // It lets one connection through, and then nobody listens.
    let door = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
    let port = door.local_addr().unwrap().port();
    let target = server.port;
    tokio::spawn(async move {
        let (mut from, _) = door.accept().await.unwrap();
        drop(door);
        let to = tokio::net::TcpStream::connect(("localhost", target)).await;
        let _ = tokio::io::copy_bidirectional(&mut from, &mut to.unwrap()).await;
    });
    let pool = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool_async(2)
        .await
        .unwrap();
    let _first = pool.acquire().await.unwrap();
    // Each failure gives its place back: the pool never fills with nothing.
    for _ in 0..3 {
        assert!(matches!(pool.acquire().await, Err(Error::Transport(_))));
    }
}

#[tokio::test]
async fn a_trace_shows_every_exchange_without_its_secrets() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .credential(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("hunter2".into()),
        })
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect_async()
        .await
        .unwrap();

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("traced")
        .send()
        .await
        .unwrap();
    let id: &Identifier = &created.unique_identifier;
    client.get(id).send().await.unwrap();
    server.lose(1);
    client.get(id).send().await.unwrap();
    client.get("no such object").send().await.unwrap_err();

    let events = events.lock().unwrap();
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| match event {
            Event::Request { .. } => "request",
            Event::Response { .. } => "response",
            Event::Reconnecting { .. } => "reconnecting",
            Event::Retrying { .. } => "retrying",
            Event::Failed { .. } => "failed",
            Event::Call { .. } => "call",
            _ => "other",
        })
        .collect();
    // The same events, in the same order, as the synchronous client.
    assert_eq!(
        kinds,
        [
            "request",
            "response", // Create
            "call",
            "request",
            "response", // Get
            "call",
            "request",
            "retrying",
            "reconnecting",
            "response", // Get, on a lost connection
            "call",
            "request",
            "response",
            "failed", // Get of nothing
            "call",
        ]
    );
    let text: String = events.iter().map(|event| format!("{event}\n")).collect();
    assert!(text.contains("Password: (hidden)"), "{text}");
    assert!(!text.contains("hunter2"));
    assert!(text.contains("KeyMaterial: (32 bytes, hidden)"), "{text}");
}

#[tokio::test]
async fn create_get_destroy_over_https_in_every_encoding() {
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
            .connect_async()
            .await
            .unwrap();
        assert_eq!(client.version(), Version::V3_0);
        use_a_key(&mut client).await;

        // Discover Versions and four requests, all on one connection and
        // with the Content-Type of the encoding.
        let seen: Vec<_> = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), 5);
        for request in seen {
            assert_eq!(request, (connection, encoding.content_type().to_string()));
        }
    }
}

#[tokio::test]
async fn https_connections_the_server_closes_and_chunked_responses() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Close);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .https()
        .connect_async()
        .await
        .unwrap();
    use_a_key(&mut client).await;
    let connections: Vec<_> = seen.lock().unwrap().iter().map(|(c, _)| *c).collect();
    assert_eq!(connections, [0, 1, 2, 3, 4]);

    // Without a length nor the TLS notice: the message says where it ends.
    let (port, _) = serve_https(&certificates, Reply::Abrupt);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .https()
        .connect_async()
        .await
        .unwrap();
    use_a_key(&mut client).await;

    let (port, seen) = serve_https(&certificates, Reply::Chunked);
    let transport = AsyncHttpsTransport::connect("localhost", port, &certificates.config())
        .await
        .unwrap();
    let mut client = Client::over(transport, Version::V3_0);
    use_a_key(&mut client).await;
    assert_eq!(seen.lock().unwrap().len(), 4);
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");
    // The server serves one connection at a time.
    drop(client);

    // An answer that is not a KMIP message is a transport error.
    let transport = AsyncHttpsTransport::connect("localhost", port, &certificates.config())
        .await
        .unwrap()
        .with_path("/elsewhere");
    let mut client = Client::over(transport, Version::V3_0);
    let refused = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("404"), "{refused}");
}

#[tokio::test]
async fn json_and_xml_straight_over_tls() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .connect_async()
            .await
            .unwrap();
        assert_eq!(client.version(), Version::V2_1);
        use_a_key(&mut client).await;
        // The response is kept as it arrived, in the connection's encoding.
        let created = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        let key = client.get(&created.unique_identifier).send().await.unwrap();
        let filled = (key.raw_json.is_empty(), key.raw_xml.is_empty());
        assert_eq!(
            filled,
            (encoding != Encoding::Json, encoding != Encoding::Xml)
        );
        assert!(key.raw_ttlv.is_empty());
    }
}

/// Gives the same response to every request, without a network.
struct Canned(Vec<u8>);

impl kmipkit::aio::AsyncTransport for Canned {
    fn exchange_keeping_text<'a>(&'a mut self, _request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        let ttlv = self.0.clone();
        Box::pin(async move { Ok(kmipkit::transport::Received { ttlv, text: None }) })
    }
}

#[tokio::test]
async fn a_raw_send_gives_the_payload_whole_whatever_the_settings_say() {
    use kmipkit::client::{CallOptions, Settings, UnreadableAttributes};
    use kmipkit::protocol::attributes::Attribute;
    use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
    use kmipkit::protocol::operations::GetAttributesRequest;
    use kmipkit::spec::{Operation, ResultReason, ResultStatus, Tag};
    use kmipkit::ttlv::{self, Ttlv, Value};

    let version = Version::V2_0;
    let encoded = |item: ResponseBatchItem| {
        let message = ResponseMessage {
            header: ResponseHeader::new(version, 0),
            batch_items: vec![item],
        };
        ttlv::encode(&message.encode().unwrap()).unwrap()
    };
    // A Short Unique Identifier and a Rotate Generation are not attributes
    // of KMIP 2.0: a typed response sets them apart, a raw one does not.
    let short_id = Ttlv::new(Tag::ShortUniqueIdentifier, Value::TextString("ab12".into()));
    let later = Ttlv::new(Tag::RotateGeneration, Value::Integer(1));
    let good = Attribute::CryptographicLength(256).encode(version).unwrap();
    let id = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id-1".into()));
    let attributes = Ttlv::structure(Tag::Attributes, vec![short_id.clone(), good, later.clone()]);
    let fields = vec![id, attributes];
    let item = ResponseBatchItem::success(Operation::GetAttributes, fields.clone());
    let whole = Ttlv::structure(Tag::ResponsePayload, fields);
    let request = GetAttributesRequest {
        unique_identifier: Some("id-1".into()),
        attribute_references: Vec::new(),
    };

    let mut client = Client::over(Canned(encoded(item.clone())), version);
    let none = CallOptions::new();
    assert_eq!(client.send_raw(&request, &none).await.unwrap(), whole);
    let keep = none
        .clone()
        .unreadable_attributes(UnreadableAttributes::Keep);
    assert_eq!(client.send_raw(&request, &keep).await.unwrap(), whole);
    client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
    assert_eq!(client.send_raw(&request, &none).await.unwrap(), whole);
    // A typed send with the same client does set them apart.
    let read = client.send(&request).await.unwrap();
    assert_eq!(read.unread_attributes, [short_id, later]);

    // A refusal is one, as always.
    let refused = ResponseBatchItem {
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(ResultReason::ItemNotFound.into()),
        result_message: Some("no object id-1".into()),
        payload: None,
        ..item
    };
    let mut client = Client::over(Canned(encoded(refused)), version);
    assert!(matches!(
        client.send_raw(&request, &none).await,
        Err(Error::Server { .. })
    ));
}

/// Never answers, and keeps what it is told of the time.
struct Silent {
    usual: Option<std::time::Duration>,
    told: Arc<std::sync::Mutex<Vec<Option<std::time::Duration>>>>,
}

impl kmipkit::aio::AsyncTransport for Silent {
    fn exchange_keeping_text<'a>(&'a mut self, _request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        Box::pin(std::future::pending())
    }

    fn limit_next_exchange(&mut self, limit: Option<std::time::Duration>) {
        self.told.lock().unwrap().push(limit);
    }

    fn exchange_timeout(&self) -> Option<std::time::Duration> {
        self.usual
    }
}

#[tokio::test]
async fn a_transport_of_the_program_that_does_not_answer_is_a_timeout() {
    use kmipkit::aio::AsyncTransport;
    use std::time::Duration;

    // What it says if it says nothing.
    assert_eq!(
        Canned(Vec::new()).exchange_timeout(),
        Some(Duration::from_secs(120))
    );
    let soon = Duration::from_millis(50);
    let told = Arc::default();
    let silent = |usual| Silent {
        usual,
        told: Arc::clone(&told),
    };
    let mut client = Client::over(silent(Some(soon)), Version::V2_1);
    let late = client.ping().send().await.unwrap_err();
    assert_eq!(late.kind(), kmipkit::ErrorKind::Timeout);
    assert!(told.lock().unwrap().is_empty());
    // The transport is gone, as after any timeout.
    let gone = client.ping().send().await.unwrap_err();
    assert_eq!(gone.kind(), kmipkit::ErrorKind::Connection);
    // What the call says goes first, and the transport is told it.
    let mut client = Client::over(silent(None), Version::V2_1);
    let late = client.ping().timeout(Some(soon)).send().await.unwrap_err();
    assert_eq!(late.kind(), kmipkit::ErrorKind::Timeout);
    assert_eq!(*told.lock().unwrap(), [Some(soon)]);
}

#[tokio::test]
async fn a_raw_send_goes_through_a_pool_over_tls() {
    use kmipkit::client::CallOptions;
    use kmipkit::protocol::operations::GetRequest;
    use kmipkit::spec::Tag;

    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(2).await.unwrap();
    let mut client = pool.acquire().await.unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let request = GetRequest {
        unique_identifier: Some(created.unique_identifier.clone()),
        key_format_type: None,
        key_wrap_type: None,
        key_compression_type: None,
        key_wrapping_specification: None,
    };
    let payload = client
        .send_raw(&request, &CallOptions::new())
        .await
        .unwrap();
    assert_eq!(
        payload.tag,
        kmipkit::ttlv::TagId::from(Tag::ResponsePayload)
    );
    let symmetric_key = kmipkit::ttlv::TagId::from(Tag::SymmetricKey);
    assert!(
        payload
            .children()
            .iter()
            .any(|field| field.tag == symmetric_key),
        "{payload:?}"
    );
}

/// The loopback fake server, answering each request 300 ms late while
/// `slow` is set.
fn serve_slow(certificates: &Certificates, slow: Arc<std::sync::atomic::AtomicBool>) -> u16 {
    use std::io::Write;

    let acceptor = certificates
        .acceptor(openssl::ssl::SslVersion::TLS1_3)
        .build();
    let (port, connections) = servers::listen();
    let state = Arc::new(Mutex::new(fake::FakeServer::new(&[Version::V2_1])));
    std::thread::spawn(move || {
        for connection in connections {
            let Ok(mut stream) = acceptor.accept(connection) else {
                continue;
            };
            let (state, slow) = (Arc::clone(&state), Arc::clone(&slow));
            std::thread::spawn(move || {
                while let Some(request) = servers::read_message(&mut stream) {
                    if slow.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(300));
                    }
                    let response = state.lock().unwrap().handle(&request);
                    if stream.write_all(&response).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// A call whose future is dropped before it ends (a timeout, `select!`)
/// costs the connection: the client of a pool that took it back must not
/// read the abandoned call's answer as the answer to the next one.
#[tokio::test]
async fn a_cancelled_call_does_not_give_its_answer_to_the_next_one() {
    let certificates = Certificates::new();
    let slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let port = serve_slow(&certificates, Arc::clone(&slow));
    let pool = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool_async(1)
        .await
        .unwrap();

    let (a, b, b_bytes) = {
        let mut client = pool.acquire().await.unwrap();
        let a = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        let b = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        let (a, b) = (a.unique_identifier, b.unique_identifier);
        let got = client.get(&b).send().await.unwrap();
        (a, b, got.object.key_bytes().unwrap().to_vec())
    };

    slow.store(true, Ordering::SeqCst);
    {
        let mut client = pool.acquire().await.unwrap();
        let call = client.get(&a).send();
        let cancelled = tokio::time::timeout(Duration::from_millis(50), call).await;
        assert!(cancelled.is_err(), "the call should have been cancelled");
    }
    slow.store(false, Ordering::SeqCst);
    // The abandoned answer arrives meanwhile, on the old connection.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = pool.acquire().await.unwrap();
    let got = client.get(&b).send().await.unwrap();
    assert_eq!(got.unique_identifier, b);
    assert_eq!(got.object.key_bytes().unwrap(), &b_bytes[..]);

    // A client over a transport cannot open another connection: after a
    // cancelled call, it says so instead of reading the late answer.
    slow.store(true, Ordering::SeqCst);
    let transport = AsyncTlsTransport::connect("localhost", port, &certificates.config())
        .await
        .unwrap();
    let mut client = Client::over(transport, Version::V2_1);
    let get = client.get(&a).into_request();
    let mut batch = client.batch();
    batch.add(&get).unwrap();
    let call = batch.send();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), call)
            .await
            .is_err()
    );
    // It had left, so the batch is spent; one that finds no connection is not.
    assert!(batch.add(&get).is_err());
    let mut batch = client.batch();
    batch.add(&get).unwrap();
    assert!(batch.send().await.unwrap_err().nothing_was_sent());
    batch.add(&get).unwrap();
    slow.store(false, Ordering::SeqCst);
    let lost = client.get(&b).send().await.unwrap_err();
    assert!(lost.nothing_was_sent(), "{lost:?}");
    assert!(lost.to_string().contains("cannot open another"), "{lost}");
}

#[tokio::test]
async fn a_call_whose_future_is_dropped_tells_the_trace_it_was_cancelled() {
    let certificates = Certificates::new();
    let slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let port = serve_slow(&certificates, Arc::clone(&slow));
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let pool = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .trace(move |event| {
            if matches!(event, Event::Call { .. } | Event::Cancelled { .. }) {
                log.lock().unwrap().push(event.clone());
            }
        })
        .pool_async(1)
        .await
        .unwrap();

    let mut client = pool.acquire().await.unwrap();
    let id = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let id = id.unique_identifier;
    slow.store(true, Ordering::SeqCst);
    let call = client.get(&id).send();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), call)
            .await
            .is_err()
    );
    // It opens another connection, which takes seconds on Windows: the batch finds it open.
    slow.store(false, Ordering::SeqCst);
    client.get(&id).send().await.unwrap();
    slow.store(true, Ordering::SeqCst);
    let request = client.get(&id).into_request();
    let mut batch = client.batch();
    batch.add(&request).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), batch.send())
            .await
            .is_err()
    );
    slow.store(false, Ordering::SeqCst);
    // Dropped after its hook was asked and before anything left.
    client.set_request_hook(|_| kmipkit::client::Verdict::Send);
    {
        let mut unsent = std::pin::pin!(client.get(&id).send());
        for _ in 0..2 {
            std::future::poll_fn(|context| {
                assert!(unsent.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
    }
    drop(client);
    // A future dropped while it waits for a connection made no call.
    let held = pool.acquire().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), pool.acquire())
            .await
            .is_err()
    );
    drop(held);
    pool.acquire().await.unwrap().get(&id).send().await.unwrap();

    let events = events.lock().unwrap();
    let told: Vec<String> = events
        .iter()
        .map(|event| match event {
            Event::Call {
                operation, error, ..
            } => format!("call {operation} {error:?}"),
            Event::Cancelled {
                operation,
                duration,
                sent,
            } => {
                assert!(
                    !sent || *duration >= Duration::from_millis(50),
                    "{duration:?}"
                );
                assert!(*duration < Duration::from_secs(5), "{duration:?}");
                format!("cancelled {operation}, sent: {sent}")
            }
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        told,
        [
            "call Create None",
            "cancelled Get, sent: true",
            "call Get None",
            "cancelled Batch, sent: true",
            "cancelled Get, sent: false",
            "call Get None"
        ]
    );
    assert!(
        events[1].to_string().starts_with("kmip: call Get took ")
            && events[1].to_string().ends_with(": CANCELLED"),
        "{}",
        events[1]
    );
}

/// What `an_exchange_timeout_bounds_a_server_that_trickles` checks of the
/// synchronous client, for the asynchronous one, over TLS and HTTPS alike.
#[tokio::test]
async fn an_exchange_timeout_bounds_a_server_that_trickles() {
    let certificates = Certificates::new();
    let port = servers::serve_trickling(&certificates, Duration::from_millis(20));
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .timeout(Some(Duration::from_secs(60)))
        .exchange_timeout(Some(Duration::from_millis(300)))
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    // Timed from the request on: the connection is not what is measured
    // (resolving `localhost` alone can take seconds on Windows).
    let started = Instant::now();
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

/// What `a_call_has_a_time_of_its_own` checks of the synchronous client.
#[tokio::test]
async fn a_call_has_a_time_of_its_own() {
    let certificates = Certificates::new();
    let port = servers::serve_trickling(&certificates, Duration::from_millis(20));
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .timeout(Some(Duration::from_secs(60)))
        .exchange_timeout(None)
        .retry(Retry::never())
        .connect_async()
        .await
        .unwrap();
    let started = Instant::now();
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .timeout(Some(Duration::from_millis(300)))
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), kmipkit::ErrorKind::Timeout, "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // One of zero is refused, and nothing is sent.
    let zero = client.ping().timeout(Some(Duration::ZERO)).validate();
    assert_eq!(zero.unwrap_err().kind(), kmipkit::ErrorKind::Configuration);
    let error = client
        .ping()
        .timeout(Some(Duration::ZERO))
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), kmipkit::ErrorKind::Configuration, "{error:?}");
}

#[tokio::test]
async fn detect_profile_is_that_of_the_synchronous_client() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    server
        .state
        .lock()
        .unwrap()
        .identity("cosmian", "Cosmian KMS", "5.31.0");
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    let detected = client.detect_profile().await.unwrap();
    assert_eq!(detected.product, Some("Cosmian KMS"));
    assert_eq!(detected.profile(), None);
    assert_eq!(
        detected.nearest,
        Some(kmipkit::profiles::cosmian_kms("5.30.0").unwrap())
    );
}

/// As the blocking one: `common_later_request_refused` of tests/jws.rs.
#[tokio::test]
async fn a_later_request_refused_does_not_say_that_nothing_was_sent() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .connect_async()
        .await
        .unwrap();
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let key = key.unique_identifier;
    client.activate(&key).send().await.unwrap();
    let sent = Arc::new(Mutex::new(0));
    // The Revoke, the second of three, and then the first.
    for (spare, nothing_was_sent) in [(1, false), (0, true)] {
        *sent.lock().unwrap() = 0;
        let sent = Arc::clone(&sent);
        client.set_request_hook(move |_| {
            let mut sent = sent.lock().unwrap();
            *sent += 1;
            match *sent > spare {
                true => Verdict::Refuse("not now".into()),
                false => Verdict::Send,
            }
        });
        let reason = RevocationReason::new(RevocationReasonCode::Superseded);
        let error = client.retire(&key, reason).send().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Refused);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
}

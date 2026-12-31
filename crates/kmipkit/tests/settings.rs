//! Every decision that is the client's has a reasonable default and can be
//! changed: how long it waits, how many times and when it tries again and
//! what it sends again, which KMIP and TLS versions it accepts, how large a
//! response may be, how long a pool makes a caller wait.

mod certificates;
mod fake;
mod servers;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::client::{ClientBuilder, Event, Retry};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::Operation;
use kmipkit::transport::tls::{
    DEFAULT_EXCHANGE_TIMEOUT, DEFAULT_TIMEOUT, TlsConfig, TlsTransport, TlsVersion,
};
use kmipkit::ttlv::Limits;
use kmipkit::{Client, DEFAULT_POOL_WAIT, Error, Version, transport};
use openssl::ssl::SslVersion;
use servers::{Reply, Server, listen, serve, serve_https};

/// By address, not by name: these tests measure time, and where `localhost`
/// is also an IPv6 address nothing listens on, trying it first can take
/// seconds (it does on Windows).
fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("127.0.0.1")
        .port(server.port)
        .tls(certificates.config().server_name("localhost"))
        .version(Version::V2_1)
}

/// A port where connections are accepted and nothing is ever said.
fn silent_server() -> u16 {
    let (port, connections) = listen();
    thread::spawn(move || {
        let connections: Vec<_> = connections.collect();
        drop(connections);
    });
    port
}

#[test]
fn the_defaults_are_the_documented_ones() {
    assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(30));
    assert_eq!(Retry::DEFAULT_MAX_DELAY, Duration::from_secs(30));
    assert_eq!(Retry::default(), Retry::times(1));
    assert_eq!(TlsVersion::default(), TlsVersion::Tls12);
    let limits = Limits::default();
    assert_eq!((limits.max_message_size, limits.max_depth), (16 << 20, 64));
    let debug = format!("{:?}", TlsConfig::new());
    assert!(debug.contains("timeout: Some(30s)"), "{debug}");
    assert!(debug.contains("connect_timeout: Some(30s)"), "{debug}");
    // Unless set, opening the connection takes the timeout.
    let debug = format!("{:?}", TlsConfig::new().timeout(None));
    assert!(debug.contains("connect_timeout: None"), "{debug}");
    let debug = format!(
        "{:?}",
        TlsConfig::new().connect_timeout(Some(Duration::from_secs(3)))
    );
    assert!(debug.contains("timeout: Some(30s)"), "{debug}");
    assert!(debug.contains("connect_timeout: Some(3s)"), "{debug}");
    // A whole exchange: four times the timeout, unless set; None is no bound.
    assert_eq!(DEFAULT_EXCHANGE_TIMEOUT, 4 * DEFAULT_TIMEOUT);
    let debug = format!("{:?}", TlsConfig::new());
    assert!(debug.contains("exchange_timeout: Some(120s)"), "{debug}");
    let debug = format!("{:?}", TlsConfig::new().exchange_timeout(None));
    assert!(debug.contains("exchange_timeout: None"), "{debug}");
}

/// How long a client that retries `retry` waits in all, measured on a
/// server that loses the first answer to a Get.
fn time_retrying(retry: Retry) -> (Duration, u32) {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let retries = Arc::new(Mutex::new(0));
    let count = Arc::clone(&retries);
    let mut client = builder(&certificates, &server)
        .retry(retry)
        .trace(move |event| {
            if matches!(event, Event::Retrying { .. }) {
                *count.lock().unwrap() += 1;
            }
        })
        .connect()
        .unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    // The connection is lost: this Get is sent again, after the wait.
    server.lose(1);
    let started = Instant::now();
    client.get(&created.unique_identifier).send().unwrap();
    let retries = *retries.lock().unwrap();
    (started.elapsed(), retries)
}

#[test]
fn how_long_a_retry_waits_is_the_callers_to_say() {
    // By default, at once. The shortest of three, and with room: a busy machine
    // adds to each.
    assert_eq!(Retry::default(), Retry::times(1).delay(Duration::ZERO));
    let (waited, retries) = (0..3)
        .map(|_| time_retrying(Retry::default()))
        .min()
        .unwrap();
    assert_eq!(retries, 1);
    assert!(waited < Duration::from_secs(2), "{waited:?}");

    let (waited, _) = time_retrying(Retry::times(1).delay(Duration::from_millis(200)));
    assert!(waited >= Duration::from_millis(200), "{waited:?}");

    // The longest wait wins over the delay.
    let capped = Retry::times(1)
        .delay(Duration::from_secs(60))
        .max_delay(Duration::from_millis(100));
    let (waited, _) = time_retrying(capped);
    assert!(waited >= Duration::from_millis(100), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}

#[test]
fn more_operations_can_be_sent_again_if_the_caller_says_so() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);

    // By default a Create that may have reached the server is not repeated.
    let mut client = builder(&certificates, &server).connect().unwrap();
    server.lose(1);
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");

    // A caller that accepts what that means says so.
    let mut client = builder(&certificates, &server)
        .retry(Retry::times(2).also([Operation::Create]))
        .connect()
        .unwrap();
    server.lose(1);
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    // What it did not name is still not repeated.
    server.lose(1);
    let lost = client
        .destroy(&created.unique_identifier)
        .send()
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
}

#[test]
fn the_kmip_versions_to_agree_on_can_be_limited() {
    let certificates = Certificates::new();
    // The server offers 3.0 and 2.1.
    let (port, _seen) = serve_https(&certificates, Reply::KeepAlive);
    let connect = |versions: &[Version]| {
        let mut builder = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https();
        if !versions.is_empty() {
            builder = builder.versions(versions.iter().copied());
        }
        builder.connect()
    };
    assert_eq!(connect(&[]).unwrap().version(), Version::V3_0);
    assert_eq!(
        connect(&[Version::V2_0, Version::V2_1]).unwrap().version(),
        Version::V2_1
    );
    // The server does not speak the only version left: it refuses the
    // question asked in it, and nothing newer is tried.
    let none = connect(&[Version::V2_0]).unwrap_err();
    assert!(
        matches!(none, Error::Server { .. } | Error::NoCommonVersion { .. }),
        "{none:?}"
    );
    let hint = Error::NoCommonVersion { server: Vec::new() }.hint();
    assert!(hint.unwrap().contains("versions"));
}

#[test]
fn the_timeout_is_set_on_the_builder_whatever_the_tls_settings_say() {
    let certificates = Certificates::new();
    let port = silent_server();
    for builder in [
        // Before and after the TLS settings: the builder's counts.
        Client::builder("localhost")
            .timeout(Some(Duration::from_millis(300)))
            .tls(certificates.config()),
        Client::builder("localhost")
            .tls(
                certificates
                    .config()
                    .timeout(Some(Duration::from_secs(600))),
            )
            .timeout(Some(Duration::from_millis(300))),
    ] {
        let started = Instant::now();
        let result = builder.port(port).version(Version::V2_1).connect();
        assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn a_newer_tls_can_be_required() {
    let certificates = Certificates::new();
    // A server that only speaks TLS 1.2.
    let acceptor = certificates.acceptor(SslVersion::TLS1_2).build();
    let (port, connections) = listen();
    thread::spawn(move || {
        let mut open = Vec::new();
        for connection in connections {
            // Kept open for the client to look at.
            open.extend(acceptor.accept(connection).ok());
        }
    });

    // By default TLS 1.2 is accepted, as KMIP allows.
    let transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
    assert_eq!(transport.tls_version(), "TLSv1.2");

    let strict = certificates.config().minimum_version(TlsVersion::Tls13);
    let refused = TlsTransport::connect("localhost", port, &strict);
    assert!(
        matches!(refused, Err(transport::Error::Handshake(_))),
        "{refused:?}"
    );
}

#[test]
fn a_newest_tls_version_can_be_set() {
    let certificates = Certificates::new();
    // A server that accepts TLS 1.2 and 1.3.
    let mut acceptor = certificates.acceptor(SslVersion::TLS1_3);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    let acceptor = acceptor.build();
    let (port, connections) = listen();
    thread::spawn(move || {
        let mut open = Vec::new();
        for connection in connections {
            open.extend(acceptor.accept(connection).ok());
        }
    });

    let newest = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
    assert_eq!(newest.tls_version(), "TLSv1.3");
    let older = certificates.config().maximum_version(TlsVersion::Tls12);
    let older = TlsTransport::connect("localhost", port, &older).unwrap();
    assert_eq!(older.tls_version(), "TLSv1.2");

    let impossible = certificates
        .config()
        .minimum_version(TlsVersion::Tls13)
        .maximum_version(TlsVersion::Tls12);
    let refused = TlsTransport::connect("localhost", port, &impossible);
    assert!(
        matches!(
            refused,
            Err(transport::Error::Setting {
                setting: "maximum_tls_version",
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn the_largest_response_is_set_on_the_builder() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut small = Limits::default();
    small.max_message_size = 64;
    let mut client = builder(&certificates, &server)
        .limits(small)
        .connect()
        .unwrap();
    // The answer to any request is longer than 64 bytes.
    let refused = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(
        matches!(refused, Error::Transport(transport::Error::Framing(_))),
        "{refused:?}"
    );
    // They hold from the first answer, the one that agrees on the version.
    let mut shallow = Limits::default();
    shallow.max_depth = 2;
    let refused = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .limits(shallow)
        .connect()
        .unwrap_err();
    assert!(matches!(refused, Error::Decode { .. }), "{refused:?}");
    // And by default it is read.
    let mut client = builder(&certificates, &server).connect().unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
}

#[test]
fn a_pool_waits_for_as_long_as_it_is_told() {
    // The default is held where it is computed: a test would wait for it.
    assert_eq!(DEFAULT_POOL_WAIT, Duration::from_secs(30));

    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server)
        .pool_wait(Some(Duration::from_millis(150)))
        .pool(1)
        .unwrap();
    let held = pool.acquire().unwrap();
    let started = Instant::now();
    let timed_out = pool.acquire().map(drop).unwrap_err();
    assert!(
        matches!(timed_out, Error::PoolTimeout { waited } if waited == Duration::from_millis(150)),
        "{timed_out:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(timed_out.hint().unwrap().contains("pool"));
    assert!(!timed_out.is_connection_failure());
    // Nothing was opened for the one that gave up.
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    // It gets the client if one comes back in time.
    let pool = builder(&certificates, &server)
        .pool_wait(Some(Duration::from_secs(10)))
        .pool(1)
        .unwrap();
    let held_too = pool.acquire().unwrap();
    let waiter = {
        let pool = pool.clone();
        thread::spawn(move || pool.acquire().map(drop))
    };
    thread::sleep(Duration::from_millis(100));
    drop(held_too);
    waiter.join().unwrap().unwrap();
    drop(held);
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;

    #[tokio::test]
    async fn the_same_settings_hold_for_the_asynchronous_client() {
        let certificates = Certificates::new();

        // The KMIP versions to agree on.
        let (port, _seen) = serve_https(&certificates, Reply::KeepAlive);
        let client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https()
            .versions([Version::V2_1])
            .connect_async()
            .await
            .unwrap();
        assert_eq!(client.version(), Version::V2_1);
        drop(client);

        // The timeout of the builder.
        let started = Instant::now();
        let silent_port = silent_server();
        let silent = Client::builder("localhost")
            .port(silent_port)
            .tls(certificates.config())
            .timeout(Some(Duration::from_millis(300)))
            .version(Version::V2_1)
            .retry(Retry::never())
            .connect_async()
            .await
            .unwrap_err();
        assert_eq!(
            silent.to_string(),
            format!("KMIPKit: could not connect to localhost:{silent_port} in time")
        );
        assert!(
            silent.detail().unwrap().contains("did not end in time"),
            "{silent:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        // Operations added to those sent again, and the largest response.
        let server = serve(&certificates, 0);
        let mut client = builder(&certificates, &server)
            .retry(Retry::times(2).also([Operation::Create]))
            .connect_async()
            .await
            .unwrap();
        server.lose(1);
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap();
        let mut small = Limits::default();
        small.max_message_size = 64;
        let mut client = builder(&certificates, &server)
            .limits(small)
            .connect_async()
            .await
            .unwrap();
        assert!(
            client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .await
                .is_err()
        );

        // How long a pool waits.
        let server = serve(&certificates, 0);
        let pool = builder(&certificates, &server)
            .pool_wait(Some(Duration::from_millis(150)))
            .pool_async(1)
            .await
            .unwrap();
        let held = pool.acquire().await.unwrap();
        let timed_out = pool.acquire().await.map(drop).unwrap_err();
        assert!(
            matches!(timed_out, Error::PoolTimeout { .. }),
            "{timed_out:?}"
        );
        drop(held);
        pool.acquire().await.unwrap();
    }
}

//! The TLS sessions a client reuses, over real TLS on the loopback interface:
//! with whom, and with whom not
//! (docs/decisions/0088-the-client-reuses-tls-sessions.md). How long one is
//! kept is in the tests of `src/transport/sessions.rs`.

mod certificates;
mod fake;
mod servers;

use std::sync::atomic::Ordering;

use certificates::Certificates;
use fake::FakeServer;
use kmipkit::client::{ClientBuilder, Connection, Pool};
use kmipkit::protocol::operations::DiscoverVersionsRequest;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, ErrorKind, Version};
use openssl::ssl::{SniError, SslAlert, SslVersion};
use servers::{
    OTHER_CLIENT, Reply, Server, serve_accepting, serve_https_accepting, serve_with_sessions,
};

const BOTH: [SslVersion; 2] = [SslVersion::TLS1_2, SslVersion::TLS1_3];

/// A new connection for each request. The one that connecting opens may end
/// before the client reads what the server gave it, so the sessions are at
/// least those of the requests but the first.
fn builder(port: u16, tls: TlsConfig) -> ClientBuilder {
    Client::builder("127.0.0.1")
        .port(port)
        .tls(tls)
        .version(Version::V2_1)
        .connection(Connection::PerRequest)
}

fn config(certificates: &Certificates) -> TlsConfig {
    certificates.config().server_name("localhost")
}

fn discover() -> DiscoverVersionsRequest {
    DiscoverVersionsRequest {
        protocol_versions: Vec::new(),
    }
}

fn requests(builder: &ClientBuilder, how_many: usize) {
    let mut client = builder.clone().connect().unwrap();
    for _ in 0..how_many {
        client.send(&discover()).unwrap();
    }
}

fn counts(server: &Server) -> (usize, usize) {
    let count = |of: &std::sync::atomic::AtomicUsize| of.load(Ordering::SeqCst);
    (count(&server.connections), count(&server.resumed))
}

#[test]
fn common_tls_session_reused() {
    let certificates = Certificates::new();
    let server = serve_with_sessions(&certificates, SslVersion::TLS1_3);
    let resumed = |builder: ClientBuilder| {
        requests(&builder, 3);
        counts(&server).1
    };
    let reused = resumed(builder(server.port, config(&certificates)));
    assert!(reused > 0);
    let whole = config(&certificates).disable_session_reuse();
    assert_eq!(resumed(builder(server.port, whole)), reused);
    let other = certificates::identity(OTHER_CLIENT, Some(&certificates.authority), None);
    let other = config(&certificates).identity_pem(other.certificate_pem(), other.key_pem());
    let other = builder(server.port, other).connection(Connection::Persistent);
    assert_eq!(resumed(other), reused);
}

#[test]
fn every_request_after_the_first_reuses_a_session() {
    let certificates = Certificates::new();
    for tls in BOTH {
        let server = serve_with_sessions(&certificates, tls);
        requests(&builder(server.port, config(&certificates)), 4);
        assert!(counts(&server).1 >= 3, "{tls:?}: {:?}", counts(&server));

        // A connection that was lost, too, and those of a pool.
        let server = serve_with_sessions(&certificates, tls);
        let kept_open =
            builder(server.port, config(&certificates)).connection(Connection::Persistent);
        let pool = Pool::new(kept_open, 2).unwrap();
        pool.acquire().unwrap().send(&discover()).unwrap();
        server.lose(1);
        pool.acquire().unwrap().send(&discover()).unwrap();
        assert_eq!(counts(&server), (2, 1), "{tls:?}");
        let (mut one, mut two) = (pool.acquire().unwrap(), pool.acquire().unwrap());
        one.send(&discover()).unwrap();
        two.send(&discover()).unwrap();
        assert_eq!(counts(&server), (3, 2), "{tls:?}");

        let acceptor = certificates.acceptor_with_sessions(tls).build();
        let (port, seen) =
            serve_https_accepting(acceptor, Reply::Close, FakeServer::new(&[Version::V2_1]));
        requests(&builder(port, config(&certificates)).https(), 4);
        let seen = seen.lock().unwrap();
        let resumed = seen.iter().filter(|(_, what)| what == "resumed").count();
        assert!(resumed >= 3, "{tls:?}: {seen:?}");
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_reuses_sessions_too() {
    let certificates = Certificates::new();
    for tls in BOTH {
        let server = serve_with_sessions(&certificates, tls);
        let builder = builder(server.port, config(&certificates));
        let mut client = builder.connect_async().await.unwrap();
        for _ in 0..4 {
            client.send(&discover()).await.unwrap();
        }
        assert!(counts(&server).1 >= 3, "{tls:?}: {:?}", counts(&server));

        // One that fails at a session.
        let server = serve_failing(&certificates, tls);
        let builder = self::builder(server.port, config(&certificates));
        let mut client = builder.connect_async().await.unwrap();
        for _ in 0..4 {
            client.send(&discover()).await.unwrap();
        }
        // Connecting, the four requests, and one more: that which failed.
        assert_eq!(counts(&server), (6, 0), "{tls:?}");
    }
}

/// A session is not for a client with other settings, nor for the same ones
/// given again, which reads the files again.
#[test]
fn a_session_is_only_for_the_settings_it_was_made_with() {
    let certificates = Certificates::new();
    let second = certificates::identity(OTHER_CLIENT, Some(&certificates.authority), None);
    for tls in BOTH {
        let server = serve_with_sessions(&certificates, tls);
        let first = builder(server.port, config(&certificates));
        requests(&first, 1);
        let before = counts(&server).1;
        let whole = |tls: TlsConfig| {
            requests(
                &first.clone().tls(tls).connection(Connection::Persistent),
                1,
            );
            assert_eq!(counts(&server).1, before);
        };
        whole(config(&certificates));
        whole(config(&certificates).identity_pem(second.certificate_pem(), second.key_pem()));
        whole(config(&certificates).groups("P-256"));
        whole(config(&certificates).ca_pem(certificates.authority.certificate_pem()));

        // With a session of the first, these two would connect.
        let refused = |tls: TlsConfig| {
            let error = first.clone().tls(tls).connect().and_then(|mut client| {
                client.send(&discover())?;
                Ok(())
            });
            assert_eq!(error.unwrap_err().kind(), ErrorKind::Tls);
        };
        refused(config(&certificates).server_name("another"));
        let identity = &certificates.client;
        refused(
            TlsConfig::new()
                .ca_pem(Certificates::new().authority.certificate_pem())
                .identity_pem(identity.certificate_pem(), identity.key_pem())
                .server_name("localhost"),
        );

        // The clone of a builder has its settings, and its sessions.
        requests(&first.clone(), 1);
        assert!(counts(&server).1 > before);
    }
}

/// The name was looked for in the whole handshake alone: a session of a client
/// that takes the Common Name is not for one that does not.
#[test]
fn a_session_does_not_pass_a_common_name_for_who_does_not_take_it() {
    let certificates = Certificates::new().with_only_a_common_name();
    for tls in BOTH {
        let server = serve_with_sessions(&certificates, tls);
        let config = certificates.config().server_name("kms.example.com");
        let lax = builder(server.port, config.clone());
        requests(&lax, 2);
        let before = counts(&server).1;
        assert!(before > 0, "{tls:?}");
        let strict = lax.clone().tls(config.require_subject_alt_name());
        let error = strict.connect().and_then(|mut client| {
            client.send(&discover())?;
            Ok(())
        });
        let error = error.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Tls);
        assert!(
            error.to_string().contains("Subject Alternative Name"),
            "{error}"
        );
        assert_eq!(counts(&server).1, before, "{tls:?}");
        // Nor does the one that does not take it leave the other without its own.
        requests(&lax, 1);
        assert!(counts(&server).1 > before, "{tls:?}");
    }
}

#[test]
fn no_session_is_reused_if_told_so_or_with_revocation_lists() {
    let certificates = Certificates::new();
    let list = certificates.authority.revocation_list(&[], 7);
    let file = std::env::temp_dir().join(format!("kmipkit-sessions-{}.crl", std::process::id()));
    std::fs::write(&file, &list).unwrap();
    for tls in BOTH {
        for config in [
            config(&certificates).disable_session_reuse(),
            config(&certificates).crl_pem(list.clone()),
            config(&certificates).crl_file(&file),
        ] {
            let server = serve_with_sessions(&certificates, tls);
            requests(&builder(server.port, config), 3);
            assert_eq!(counts(&server).1, 0, "{tls:?}");
        }
    }
    std::fs::remove_file(&file).unwrap();
}

/// A server that does not know the session, restarted since or one of several
/// behind an address, makes a whole handshake in the same connection.
#[test]
fn a_server_that_forgot_the_session_makes_a_whole_handshake() {
    for tls in BOTH {
        let certificates = Certificates::new();
        let builder_of = config(&certificates);
        // New keys for the tickets each time.
        let acceptor = move || certificates.acceptor_with_sessions(tls).build();
        let server = serve_accepting(acceptor, 0, |_, response| response);
        let mut client = builder(server.port, builder_of).connect().unwrap();
        let before = counts(&server).0;
        for _ in 0..3 {
            client.send(&discover()).unwrap();
        }
        let (connections, resumed) = counts(&server);
        assert!(connections - before <= 3, "none was opened twice");
        assert_eq!(resumed, 0, "{tls:?}");
    }
}

/// A server that gives sessions and fails when one is offered to it. By itself,
/// as OpenSSL does it when it asks for a certificate and was not told what its
/// sessions are for: from 4.1 on it gives none then.
fn serve_failing(certificates: &Certificates, tls: SslVersion) -> Server {
    let mut acceptor = certificates.acceptor_with_sessions(tls);
    // Called once the session was looked at, and before the answer.
    acceptor.set_servername_callback(|ssl, alert| {
        if ssl.session_reused() {
            *alert = SslAlert::INTERNAL_ERROR;
            return Err(SniError::ALERT_FATAL);
        }
        Ok(())
    });
    let acceptor = acceptor.build();
    serve_accepting(move || acceptor.clone(), 0, |_, response| response)
}

/// A server that does not answer in time who offers it a session.
fn serve_silent(certificates: &Certificates, tls: SslVersion) -> Server {
    let mut acceptor = certificates.acceptor_with_sessions(tls);
    acceptor.set_servername_callback(|ssl, _| {
        if ssl.session_reused() {
            // For longer than the client waits. It makes one handshake after
            // another, and the next one waits for this.
            std::thread::sleep(PATIENCE + std::time::Duration::from_secs(1));
        }
        Ok(())
    });
    let acceptor = acceptor.build();
    serve_accepting(move || acceptor.clone(), 0, |_, response| response)
}

/// How long the client of [`serve_silent`] waits.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// Its silence is a failure like any other: a whole handshake follows.
#[test]
fn a_server_that_does_not_answer_a_session_is_connected_to_without_one() {
    let certificates = Certificates::new();
    let server = serve_silent(&certificates, SslVersion::TLS1_2);
    let config = config(&certificates).timeout(Some(PATIENCE));
    let mut client = builder(server.port, config).connect().unwrap();
    for _ in 0..3 {
        client.send(&discover()).unwrap();
    }
    // Connecting, the three requests, and one more: that which failed.
    assert_eq!(counts(&server).0, 5);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_connects_to_it_without_one_too() {
    let certificates = Certificates::new();
    let server = serve_silent(&certificates, SslVersion::TLS1_3);
    let builder = builder(server.port, config(&certificates).timeout(Some(PATIENCE)));
    let mut client = builder.connect_async().await.unwrap();
    for _ in 0..3 {
        client.send(&discover()).await.unwrap();
    }
    assert_eq!(counts(&server).0, 5);
}

/// The client connects again without one, once: it offers it none after that.
#[test]
fn a_server_that_fails_at_a_session_is_offered_none_again() {
    let certificates = Certificates::new();
    for tls in BOTH {
        let server = serve_failing(&certificates, tls);
        let mut client = builder(server.port, config(&certificates))
            .connect()
            .unwrap();
        client.send(&discover()).unwrap();
        client.send(&discover()).unwrap();
        // Connecting, the two requests, and one more: that which failed.
        let (before, _) = counts(&server);
        assert_eq!(before, 4, "{tls:?}");
        for _ in 0..3 {
            client.send(&discover()).unwrap();
        }
        assert_eq!(counts(&server), (before + 3, 0), "{tls:?}");
    }
}

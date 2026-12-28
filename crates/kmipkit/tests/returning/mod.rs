//! A client that comes back, and has a TLS session to offer: what every language
//! tests its listener with. The session is of another server, of the same name,
//! since a listener gives none. The client is rustls, which lets a program say
//! what it offers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use openssl::ssl::{SslOptions, SslSessionCacheMode, SslVersion};
use rustls::client::{Resumption, Tls12Resumption};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned};

use crate::certificates::Certificates;
use crate::servers;

/// What it offers: a ticket of TLS 1.3, one of TLS 1.2, and an id
/// of TLS 1.2.
pub const SESSIONS: [&str; 3] = ["ticket-1.3", "ticket-1.2", "id-1.2"];

/// Connects twice to a server over HTTPS on `port`, and offers it each time the last
/// `session` it was given: that of [`given_by_another`] or, the second time, that of
/// the first if there was one. Each time it posts a *Query* and reads the answer. Gives the two answers as [`servers::post_to`] does, `closed` if there was
/// none, and `resumed` before the answer of a connection that did not make a whole
/// handshake.
pub fn come_back(certificates: &Certificates, port: u16, session: &str) -> String {
    let (version, its, of_tls12) = match session {
        "ticket-1.3" => (&TLS13, SslVersion::TLS1_3, Tls12Resumption::Disabled),
        "ticket-1.2" => (
            &TLS12,
            SslVersion::TLS1_2,
            Tls12Resumption::SessionIdOrTickets,
        ),
        "id-1.2" => (&TLS12, SslVersion::TLS1_2, Tls12Resumption::SessionIdOnly),
        _ => panic!("one of {SESSIONS:?}, not {session}"),
    };
    let mut roots = RootCertStore::empty();
    let authority = certificates.authority.certificate.to_der().unwrap();
    roots.add(authority.into()).unwrap();
    let presented = certificates.client.certificate.to_der().unwrap();
    let key = certificates.client.key.private_key_to_pkcs8().unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.into());
    #[expect(deprecated, reason = "nothing here is for post-quantum algorithms")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![presented.into()], key)
        .unwrap();
    client.resumption = Resumption::in_memory_sessions(8).tls12_resumption(of_tls12);
    let client = Arc::new(client);
    given_by_another(&client, certificates, its);
    let mut went = Vec::new();
    for _ in ["first", "second"] {
        // The listener may have been closed, by a test that failed.
        let Ok(mut stream) = connected(&client, port) else {
            went.push("closed".to_string());
            continue;
        };
        let answer = servers::answers_to(&mut stream, &[servers::posted_query()]);
        if stream.conn.handshake_kind() == Some(HandshakeKind::Resumed) {
            went.push("resumed".to_string());
        }
        went.push(answer);
    }
    went.join(" ")
}

/// Has `client` given a session by a server that keeps them and gives tickets, which
/// ends here. It is taken up again once, to know that `client` offers what it has.
fn given_by_another(client: &Arc<ClientConfig>, certificates: &Certificates, version: SslVersion) {
    let mut keeps = certificates.acceptor(version);
    keeps.clear_options(SslOptions::NO_TICKET);
    keeps.set_num_tickets(2).unwrap();
    keeps.set_session_cache_mode(SslSessionCacheMode::SERVER);
    keeps.set_session_id_context(b"another").unwrap();
    let keeps = keeps.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = thread::spawn(move || {
        for _ in ["first", "second"] {
            let mut stream = keeps.accept(listener.accept().unwrap().0).unwrap();
            stream.write_all(b"!").unwrap();
            // Until the client closes.
            let _ = stream.read(&mut [0]);
            // OpenSSL forgets the id of a session whose connection is not closed so.
            let _ = stream.shutdown();
        }
    });
    let handshakes = ["first", "second"].map(|_| {
        let mut stream = connected(client, port).unwrap();
        // The tickets of TLS 1.3 come before it.
        stream.read_exact(&mut [0]).unwrap();
        stream.conn.handshake_kind()
    });
    assert_eq!(handshakes[1], Some(HandshakeKind::Resumed));
    serving.join().unwrap();
}

/// A connection of `client` to `port`, whose handshake is made when it is used.
fn connected(
    client: &Arc<ClientConfig>,
    port: u16,
) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    let name = "localhost".try_into().unwrap();
    let tls = ClientConnection::new(Arc::clone(client), name).unwrap();
    Ok(StreamOwned::new(tls, tcp))
}

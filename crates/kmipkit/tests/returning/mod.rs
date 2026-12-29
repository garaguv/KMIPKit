//! A client that comes back, and has a TLS session to offer: what every language
//! tests its listener with. The session is of another server, of the same name,
//! since a listener gives none. The client is rustls, which lets a program say
//! what it offers.

use std::io::{self, Read, Write};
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
/// `session` it was given: that of [`given_by_another`] or, the second time, that of the
/// first if there was one. Each time it posts a *Query* and reads the answer. Gives the
/// two answers as [`servers::post_to`] does, `closed` if there was none, and `resumed`
/// before the answer of a connection that did not make a whole handshake; and before them
/// why it had no session of another to offer, if it had none.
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
    let mut went = Vec::new();
    // Said in the answers, and the listener is gone to all the same: the test fails there,
    // and what runs this goes on for the tests that come after.
    if let Err(error) = given_by_another(&client, certificates, its, session) {
        went.push(format!("[no {session} to offer: {error}]"));
    }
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

/// Has `client` given a session, of the kind `session`, by a server that ends here: one
/// that gives tickets or, for an id, keeps the sessions. It is taken up again once, to
/// know that `client` offers what it has: if it does not, or a connection fails, the
/// error says it.
fn given_by_another(
    client: &Arc<ClientConfig>,
    certificates: &Certificates,
    version: SslVersion,
    session: &str,
) -> io::Result<()> {
    let mut keeps = certificates.acceptor(version);
    keeps.clear_options(SslOptions::NO_TICKET);
    keeps.set_num_tickets(2)?;
    // An id needs what the server keeps. A ticket does not, and TLS 1.2 would hide with
    // the id that there was none.
    keeps.set_session_cache_mode(match session {
        "id-1.2" => SslSessionCacheMode::SERVER,
        _ => SslSessionCacheMode::OFF,
    });
    keeps.set_session_id_context(b"another")?;
    let keeps = keeps.build();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    thread::spawn(move || {
        // One after another: it has done with a connection before it takes the next.
        for _ in ["first", "second"] {
            let mut stream = keeps.accept(listener.accept().unwrap().0).unwrap();
            stream.write_all(b"!").unwrap();
            // The client closes, and then this side. OpenSSL forgets the id of a session
            // whose connection ends in another way: if this side does not close and,
            // from 4.0 on, if the client does not.
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            stream.shutdown().unwrap();
        }
    });
    let mut handshake = None;
    for _ in ["first", "second"] {
        let mut stream = connected(client, port)?;
        // The tickets of TLS 1.3 come before it.
        stream.read_exact(&mut [0])?;
        handshake = stream.conn.handshake_kind();
        stream.conn.send_close_notify();
        // Until the server has closed: an end without its close is an error.
        stream.read_to_end(&mut Vec::new())?;
    }
    if handshake == Some(HandshakeKind::Resumed) {
        return Ok(());
    }
    Err(io::Error::other(format!("its handshake was {handshake:?}")))
}

/// A connection of `client` to `port`, whose handshake is made when it is used.
fn connected(
    client: &Arc<ClientConfig>,
    port: u16,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    let name = "localhost".try_into().unwrap();
    let tls = ClientConnection::new(Arc::clone(client), name).unwrap();
    Ok(StreamOwned::new(tls, tcp))
}

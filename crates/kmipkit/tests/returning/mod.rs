//! A client that comes back with the TLS session of its first connection: what
//! every language tests its listener with. It is rustls, which lets a program
//! say what it comes back with.

use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::{Resumption, Tls12Resumption};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned};

use crate::certificates::Certificates;
use crate::servers;

/// What it comes back with: a ticket of TLS 1.3, one of TLS 1.2, and an id
/// of TLS 1.2.
pub const SESSIONS: [&str; 3] = ["ticket-1.3", "ticket-1.2", "id-1.2"];

/// Connects twice to a server over HTTPS on `port`, the second time with the
/// `session` of the first, if it was given one. Each time it posts a *Query* and
/// reads the answer, with which a ticket of TLS 1.3 comes. Gives the two answers as
/// [`servers::post_to`] does, `closed` if there was none, and `resumed` before
/// the answer of a connection that did not make a whole handshake.
pub fn come_back(certificates: &Certificates, port: u16, session: &str) -> String {
    let (version, of_tls12) = match session {
        "ticket-1.3" => (&TLS13, Tls12Resumption::Disabled),
        "ticket-1.2" => (&TLS12, Tls12Resumption::SessionIdOrTickets),
        "id-1.2" => (&TLS12, Tls12Resumption::SessionIdOnly),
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
    for _ in ["first", "second"] {
        // The listener may have been closed, by a test that failed.
        let Ok(tcp) = TcpStream::connect(("127.0.0.1", port)) else {
            went.push("closed".to_string());
            continue;
        };
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let name = "localhost".try_into().unwrap();
        let tls = ClientConnection::new(Arc::clone(&client), name).unwrap();
        let mut stream = StreamOwned::new(tls, tcp);
        let answer = servers::answers_to(&mut stream, &[servers::posted_query()]);
        if stream.conn.handshake_kind() == Some(HandshakeKind::Resumed) {
            went.push("resumed".to_string());
        }
        went.push(answer);
    }
    went.join(" ")
}

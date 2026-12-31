//! Retiring an object when the connection is lost between the look at its state and
//! what is asked for, with both clients, over TLS and over HTTPS.

mod certificates;
mod fake;
mod servers;

use certificates::Certificates;
use fake::FakeServer;
use fake::line::{How, Line};
use kmipkit::client::{ClientBuilder, Connection, Retry};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{Operation, RevocationReasonCode, State};
use kmipkit::{Client, Version};

fn reason() -> RevocationReason {
    RevocationReason::new(RevocationReasonCode::CessationOfOperation)
}

/// Retires `id` with the synchronous client, or the asynchronous one.
fn retire(asynchronous: bool, builder: ClientBuilder, id: &Identifier) {
    #[cfg(feature = "tokio")]
    if asynchronous {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut client = builder.connect_async().await.unwrap();
                client.retire(id, reason()).send().await.unwrap();
            });
        return;
    }
    assert!(!asynchronous);
    let mut client = builder.connect().unwrap();
    client.retire(id, reason()).send().unwrap();
}

const EACH: &[bool] = if cfg!(feature = "tokio") {
    &[false, true]
} else {
    &[false]
};

/// While the connection is away another program activates the key: what was read of it
/// is read again, on the connection that the rest goes on.
#[test]
fn it_is_looked_at_again_on_another_connection() {
    use Operation::{Destroy, GetAttributes, Revoke};
    let certificates = Certificates::new();
    for asynchronous in EACH {
        for persistent in [true, false] {
            let line = Line::new(FakeServer::new(&[Version::V2_1]));
            let builder = Client::builder("localhost")
                .port(servers::serve_line(&certificates, &line))
                .tls(certificates.config())
                .version(Version::V2_1)
                .request_hook(line.once_closed())
                .retry(Retry::times(3).delay(std::time::Duration::ZERO));
            let mut maker = builder.clone().connect().unwrap();
            let id = maker
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .unwrap()
                .unique_identifier;
            line.sent.lock().unwrap().clear();
            let builder = match persistent {
                true => builder,
                false => builder.connection(Connection::PerRequest),
            };
            if persistent {
                line.fail(0, How::Closes);
                let of = id.to_string();
                line.between(1, move |server| {
                    server.0.lock().unwrap().change(&of, |_, state| {
                        *state = State::Active;
                        true
                    });
                });
            }
            retire(*asynchronous, builder, &id);
            let sent = line.sent.lock().unwrap();
            let sent: Vec<Operation> = (sent.iter())
                .map(|message| message.batch_items[0].operation.known().unwrap())
                .collect();
            match persistent {
                true => assert_eq!(sent, [GetAttributes, GetAttributes, Revoke, Destroy]),
                false => assert_eq!(sent, [GetAttributes, Destroy]),
            }
            assert_eq!(line.server.0.lock().unwrap().stored(), 0);
        }
    }
}

/// An HTTPS server that closes after each answer: each request has a connection of its
/// own, inside the exchange.
#[test]
fn a_server_that_closes_after_each_answer() {
    let certificates = Certificates::new();
    for asynchronous in EACH {
        let (port, seen) = servers::serve_https(&certificates, servers::Reply::Close);
        let builder = Client::builder("localhost")
            .port(port)
            .https()
            .tls(certificates.config())
            .version(Version::V2_1);
        let mut maker = builder.clone().connect().unwrap();
        let id = maker
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        maker.activate(&id).send().unwrap();
        retire(*asynchronous, builder, &id);
        // Beside the two of the maker: the step does not open a connection by itself, so
        // it is looked at twice more, and then each request opens its own.
        assert_eq!(seen.lock().unwrap().len(), 2 + 3 + 2);
        assert!(maker.get(&id).send().is_err());
    }
}

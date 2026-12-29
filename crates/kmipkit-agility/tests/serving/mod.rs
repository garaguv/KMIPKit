//! What the tests of the central server share: its settings, a store that
//! listens to it, and waiting for what it does.
#![allow(dead_code)] // each test binary uses a different part

use std::path::Path;
use std::time::{Duration, Instant};

use kmipkit::Client;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit_agility::{CentralBuilder, CentralServer, Source, Store, StoreBuilder};

use crate::certificates::{self, Certificates};

/// A server of `folder` on a port of its own, asking every hour and
/// pinging every 200 ms. At `localhost`, as the stores connect: on Windows it is
/// `::1` first, and a server at `127.0.0.1` alone costs them two seconds for each
/// connection.
pub fn builder(certificates: &Certificates, folder: &Path) -> CentralBuilder {
    let listener = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem());
    CentralServer::builder(folder, listener)
        .address("localhost:0")
        .every(Duration::from_secs(3600))
        .ping_every(Duration::from_millis(200))
}

/// A store of the central server `server`, as the program `client`.
pub fn store(certificates: &Certificates, server: &CentralServer) -> StoreBuilder {
    store_as(certificates, server, "client")
}

/// A store of the central server `server`, whose certificate has the
/// Common Name `cn`.
pub fn store_as(certificates: &Certificates, server: &CentralServer, cn: &str) -> StoreBuilder {
    let config = if cn == "client" {
        certificates.config()
    } else {
        let program = certificates::identity(cn, Some(&certificates.authority), None);
        kmipkit::transport::tls::TlsConfig::new()
            .ca_pem(certificates.authority.certificate_pem())
            .identity_pem(program.certificate_pem(), program.key_pem())
            .timeout(Some(Duration::from_secs(10)))
    };
    let port = server.local_addr().port();
    Store::builder(Source::central(move || {
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .reconnect_between(Duration::from_millis(50), Duration::from_millis(200))
}

/// Waits up to 30 seconds for `ready` to give something.
pub fn eventually<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = ready() {
            return found;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "never: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

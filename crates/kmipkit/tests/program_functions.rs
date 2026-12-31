//! The functions a program gives to the library (a logger, a trace, a
//! transport) are called while the library holds none of its locks: each
//! can use the library, and take a lock of the program's that another thread
//! holds while it uses it. And what a server sends cannot break a line of
//! what they are given.
//!
//! The logger of a process is set once, so this file is a process of its
//! own with one test.

mod certificates;
mod fake;
mod servers;

use std::cell::Cell;
use std::net::TcpStream;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use certificates::Certificates;
use fake::Shared;
use kmipkit::client::Pool;
use kmipkit::logging::LevelFilter;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::transport::listener::{Listener, ListenerConfig};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, Version, profiles};
use log::{Log, Metadata, Record};

/// What the functions of the program look at: the pools of the test, and
/// what they found.
#[derive(Default)]
struct Watched {
    pools: Vec<Pool>,
    #[cfg(feature = "tokio")]
    asynchronous: Vec<kmipkit::aio::Pool>,
    listener: Option<Arc<Listener>>,
    lines: Vec<String>,
    held: Vec<String>,
}

static WATCHED: Mutex<Option<Watched>> = Mutex::new(None);

fn watched<T>(look: impl FnOnce(&mut Watched) -> T) -> T {
    look(WATCHED.lock().unwrap().get_or_insert_default())
}

thread_local! {
    /// Whether this thread is asking the library something from a function
    /// of the program: what that logs is not looked at again.
    static ASKING: Cell<bool> = const { Cell::new(false) };
}

/// Asks the library, from another thread, everything that takes a lock of
/// its own. An answer that does not come means that the library called this
/// function while it held one.
fn no_lock_is_held(during: &str) {
    if ASKING.get() {
        return;
    }
    let pools = watched(|watched| watched.pools.clone());
    #[cfg(feature = "tokio")]
    let asynchronous = watched(|watched| watched.asynchronous.clone());
    // Only here: the listener is of no use after it.
    let refuses = during.contains("too many handshakes");
    let listener = watched(|watched| watched.listener.take_if(|_| refuses));
    let (done, answered) = mpsc::channel();
    std::thread::spawn(move || {
        ASKING.set(true);
        for pool in &pools {
            pool.idle();
        }
        #[cfg(feature = "tokio")]
        for pool in &asynchronous {
            pool.idle();
        }
        profiles::tables();
        if let Some(listener) = listener {
            listener.close();
        }
        // The last clones of a pool would log that it closes: the test's own
        // are dropped later.
        drop(pools);
        let _ = done.send(());
    });
    if answered.recv_timeout(Duration::from_secs(2)).is_err() {
        watched(|watched| watched.held.push(during.to_string()));
    }
}

struct Logger;

impl Log for Logger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        let line = record.args().to_string();
        no_lock_is_held(&line);
        watched(|watched| watched.lines.push(line));
    }

    fn flush(&self) {}
}

/// What a hostile server puts in a text: a line of its own, and what moves a
/// terminal's cursor.
const FORGED: &str = "x\nERROR kmipkit::client: forged\r\u{1b}[2J\u{2028}";

/// A server in memory whose every answer says [`FORGED`] where the object of
/// the request should be.
struct Hostile(Shared);

impl Transport for Hostile {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        no_lock_is_held("the program's transport");
        let answer = self.0.exchange(request)?;
        let mut tree = ttlv::decode(&answer).unwrap();
        forge(&mut tree);
        Ok(ttlv::encode(&tree).unwrap())
    }
}

fn forge(item: &mut Ttlv) {
    match &mut item.value {
        Value::Structure(items) => items.iter_mut().for_each(forge),
        Value::TextString(text) | Value::Identifier(text) if text == "fake-1" => {
            *text = FORGED.into()
        }
        _ => {}
    }
}

#[test]
fn no_function_of_the_program_is_called_with_a_lock_held_nor_given_a_forged_line() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    log::set_logger(&Logger).unwrap();
    log::set_max_level(LevelFilter::Trace);

    let builder = || {
        Client::builder("localhost")
            .port(server.port)
            .tls(certificates.config())
            .pool_wait(Some(Duration::from_millis(20)))
            .trace(|event| no_lock_is_held(&event.to_string()))
    };

    // A pool: made, its connection opened, lent again, waited for in vain.
    let pool = builder().pool(1).unwrap();
    watched(|watched| watched.pools.push(pool.clone()));
    drop(pool.acquire().unwrap());
    let lent = pool.acquire().unwrap();
    assert!(matches!(pool.acquire(), Err(Error::PoolTimeout { .. })));
    drop(lent);
    drop(pool.try_acquire().unwrap().unwrap());

    // And one that cannot open any.
    let closed = Client::builder("127.0.0.1")
        .port(1)
        .trace(|event| no_lock_is_held(&event.to_string()))
        .pool(1)
        .unwrap();
    watched(|watched| watched.pools.push(closed.clone()));
    assert!(closed.acquire().is_err());

    #[cfg(feature = "tokio")]
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let pool = builder().pool_async(1).await.unwrap();
            watched(|watched| watched.asynchronous.push(pool.clone()));
            drop(pool.acquire().await.unwrap());
            let lent = pool.acquire().await.unwrap();
            assert!(matches!(
                pool.acquire().await,
                Err(Error::PoolTimeout { .. })
            ));
            drop(lent);
        });

    // A listener that closes a connection for want of a place, and says so.
    let config = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .insecure_accept_anyone()
        .max_handshakes(1);
    let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
    watched(|watched| watched.listener = Some(Arc::clone(&listener)));
    let connect = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _silent = [connect(), connect()];
    let ended = listener.accept();
    assert!(
        matches!(ended, Err(transport::Error::ListenerClosed)),
        "{ended:?}"
    );

    #[cfg(feature = "profile-files")]
    {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/profile-files/example-kms.yaml"
        );
        profiles::load_file(path).unwrap();
        profiles::load_file(path).unwrap();
    }

    // A transport of the program's, with a server that forges lines.
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(Hostile(shared), Version::V2_1);
    let id = client
        .create_symmetric_key(
            kmipkit::spec::CryptographicAlgorithm::Aes,
            256,
            KeyPurpose::Encrypt,
        )
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    assert_eq!(
        id.to_string(),
        FORGED,
        "the server's text is as it came, as data"
    );
    let error = client.activate("fake-1").send().unwrap_err();
    assert!(
        matches!(error, Error::IdentifierMismatch { .. }),
        "{error:?}"
    );
    drop(client);
    log::set_max_level(LevelFilter::Off);

    let Watched { lines, held, .. } = WATCHED.lock().unwrap().take().unwrap();
    assert!(held.is_empty(), "called with a lock held: {held:#?}");
    for expected in [
        "lends this connection",
        "had no free connection",
        "too many handshakes",
        "connected to",
        "the server's answer is about the object",
    ] {
        assert!(
            lines.iter().any(|line| line.contains(expected)),
            "{expected}: {lines:#?}"
        );
    }
    for line in &lines {
        // Only a message at `trace` has several lines, and all but the
        // first are of one item each, as `codec::describe` writes them.
        let message = line.contains(" message:\n");
        assert!(message || !line.contains('\n'), "{line}");
        assert!(
            line.chars()
                .all(|c| !c.is_control() && c != '\u{2028}' || (message && c == '\n')),
            "{line:?}"
        );
        assert!(!line.contains("\nERROR"), "{line}");
    }
}

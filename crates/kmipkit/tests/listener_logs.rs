//! What a program may do from its logger while a listener is at work, and the times
//! of a listener whose thread is kept busy, which the logger does here.
//!
//! The logger of a process is set once, so this file is a process of its own, whose
//! tests run one after another.

mod certificates;

use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::transport::listener::{self, Listener, ListenerConfig};
use kmipkit::transport::{Error, Responder};
use log::{LevelFilter, Log, Metadata, Record};
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};

type Told = Arc<dyn Fn() + Send + Sync>;

/// Calls the program back at each line that has a text.
struct Calls(Mutex<Option<(&'static str, Told)>>);

static CALLS: Calls = Calls(Mutex::new(None));

impl Log for Calls {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        let told = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some((text, told)) = told
            && record.args().to_string().contains(text)
        {
            told();
        }
    }

    fn flush(&self) {}
}

fn at_each(text: &'static str, told: impl Fn() + Send + Sync + 'static) {
    *CALLS.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((text, Arc::new(told)));
}

fn config(certificates: &Certificates) -> ListenerConfig {
    ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
}

fn connect(listener: &Listener) -> TcpStream {
    TcpStream::connect(listener.local_addr().unwrap()).unwrap()
}

/// The TLS handshake of a server that connected.
fn shake(certificates: &Certificates, tcp: TcpStream) -> Option<SslStream<TcpStream>> {
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let its = &certificates.client;
    tls.set_certificate(&its.certificate).unwrap();
    tls.set_private_key(&its.key).unwrap();
    tls.build().connect("localhost", tcp).ok()
}

/// The logger is of one test at a time.
fn alone() -> (MutexGuard<'static, ()>, Certificates) {
    static ONE: Mutex<()> = Mutex::new(());
    let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    // Set already, from the second test on.
    let _ = log::set_logger(&CALLS);
    log::set_max_level(LevelFilter::Debug);
    (one, Certificates::new())
}

/// The time of a handshake goes on while `accept` is busy with another connection.
#[test]
fn time_in_accept_counts() {
    let (_alone, certificates) = alone();
    let limit = Duration::from_secs(2);
    let config = config(&certificates)
        .max_handshakes(1)
        .handshake_timeout(Some(limit));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let first = connect(&listener);
    let _closed = connect(&listener);
    let (busy, is_busy) = mpsc::channel();
    at_each("too many handshakes", move || {
        busy.send(()).unwrap();
        thread::sleep(limit * 2);
    });
    let its = certificates.clone();
    let shaking = thread::spawn(move || {
        is_busy.recv().unwrap();
        shake(&its, first)
    });
    let error = listener.accept().unwrap_err();
    assert!(
        matches!(&error, Error::Handshake(why) if why.contains("in time")),
        "{error:?}"
    );
    drop(listener);
    shaking.join().unwrap();
}

/// Who is closed for want of a place does not keep `accept` nor `incoming` beyond
/// their time.
#[test]
fn connections_that_are_closed_do_not_stretch_the_time() {
    let (_alone, certificates) = alone();
    const MANY: usize = 40;
    let config = config(&certificates)
        .max_handshakes(1)
        .accept_timeout(Some(Duration::from_millis(300)));
    for incoming in [true, false] {
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let _peer = connect(&listener);
        let _place = listener.incoming().unwrap();
        let _more = Vec::from_iter((0..MANY).map(|_| connect(&listener)));
        let closed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&closed);
        at_each("too many handshakes", move || {
            count.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(100));
        });
        let error = match incoming {
            true => listener.incoming().unwrap_err(),
            false => listener.accept().unwrap_err(),
        };
        assert!(listener::is_accept_timeout(&error), "{error:?}");
        assert!(closed.load(Ordering::SeqCst) < MANY);
    }
}

/// A program that wants one connection closes the listener when it is told of it, and
/// the connection is of use.
#[test]
fn closing_at_the_first_connection_leaves_it() {
    let (_alone, certificates) = alone();
    for config in [
        config(&certificates),
        config(&certificates).handshake_timeout(None),
    ] {
        let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
        let its = Arc::clone(&listener);
        at_each("a server connected from", move || its.close());
        let tcp = connect(&listener);
        let authority = certificates.clone();
        let server = thread::spawn(move || {
            let mut stream = shake(&authority, tcp).unwrap();
            // It says goodbye: an end, and not a connection that was cut.
            stream.shutdown().unwrap();
            stream
        });
        let mut connection = listener.accept().unwrap();
        let _stream = server.join().unwrap();
        assert!(matches!(connection.receive(), Ok(None)));
        assert!(matches!(listener.accept(), Err(Error::ListenerClosed)));
    }
}

/// The program is told that the listener stopped once nothing waits in it.
#[test]
fn closing_waits_for_nobody() {
    let (_alone, certificates) = alone();
    let config = config(&certificates).timeout(None).handshake_timeout(None);
    let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
    let _silent = connect(&listener);
    let (ended, has_ended) = mpsc::channel();
    let its = Arc::clone(&listener);
    let accepting = thread::spawn(move || {
        let accepted = its.accept();
        ended.send(()).unwrap();
        accepted
    });
    thread::sleep(Duration::from_millis(500));
    let (seen, was_seen) = mpsc::channel();
    let has_ended = Mutex::new(has_ended);
    at_each("stopped", move || {
        let waited = has_ended
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(20));
        seen.send(waited.is_ok()).unwrap();
    });
    let started = Instant::now();
    listener.close();
    assert!(was_seen.recv().unwrap(), "{:?}", started.elapsed());
    assert!(matches!(
        accepting.join().unwrap(),
        Err(Error::ListenerClosed)
    ));
}

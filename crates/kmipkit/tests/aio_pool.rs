//! What an asynchronous pool (`kmipkit::aio::Pool`) lets a program change
//! while it is used, and the pool over a transport of the program.
#![cfg(feature = "tokio")]

mod certificates;
mod fake;
mod servers;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use certificates::Certificates;
use fake::Shared;
use kmipkit::aio::{AsyncTransport, Client, Exchange, Pool};
use kmipkit::client::{
    CallOptions, ClientBuilder, MaskNames, Settings, TagNames, UnreadableAttributes, Verdict,
};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{DiscoverVersionsRequest, KeyPurpose};
use kmipkit::spec::{CryptographicUsageMask, Tag};
use kmipkit::transport::{self, Encoding, Received};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Error, ErrorKind, Version};
use servers::{Server, serve};

fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

fn user(name: &str) -> Credential {
    Credential::UsernameAndPassword {
        username: name.into(),
        password: Some("hunter2".into()),
    }
}

/// The credentials of the last request the server read.
fn last_sent(server: &Server) -> Vec<Credential> {
    let state = server.state.lock().unwrap();
    state.received.last().unwrap().header.credentials.clone()
}

fn discover() -> DiscoverVersionsRequest {
    DiscoverVersionsRequest {
        protocol_versions: Vec::new(),
    }
}

/// What TLS agreed on is known from the moment the pool is made, also while
/// every connection is in use; asking takes none away.
#[tokio::test]
async fn a_pool_says_what_tls_agreed_on() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(1).await.unwrap();
    let details = pool.tls_details();
    assert_eq!(details.as_ref().unwrap().version, "TLSv1.3");
    let client = pool.acquire().await.unwrap();
    assert_eq!(client.tls_details(), details);
    assert_eq!(pool.tls_details(), details, "it is in use");
    drop(client);
    assert_eq!(pool.tls_details(), details);
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));
}

/// A request without taking a client, with what it is sent with.
#[tokio::test]
async fn a_pool_sends_by_itself() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(1).await.unwrap();
    pool.send(&discover()).await.unwrap();
    let mut options = CallOptions::new();
    options.client_correlation_value = Some("by-the-pool".into());
    pool.send_with(&discover(), &options).await.unwrap();
    let state = server.state.lock().unwrap();
    let header = &state.received.last().unwrap().header;
    assert_eq!(
        header.client_correlation_value.as_deref(),
        Some("by-the-pool")
    );
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));
}

/// The first connection is opened when the pool is made: the version is
/// agreed, and a server that is not there is known then.
#[tokio::test]
async fn a_pool_connects_when_it_is_made() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server)
        .versions([Version::V2_0, Version::V2_1])
        .pool_async(2)
        .await
        .unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));
    let version = pool.acquire().await.unwrap().version();
    assert_eq!(pool.version(), version);

    let nobody = Client::builder("localhost").port(1);
    let error = nobody.clone().pool_async(1).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    for (builder, size) in [
        (nobody.clone().port(0), 0),
        (nobody.clone(), 0),
        (nobody.clone(), usize::MAX),
    ] {
        let error = builder.pool_async(size).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
    }
}

/// Closed by its own trace, as a task that waited is given its connection: it
/// opens no other.
#[tokio::test]
async fn a_pool_closed_as_it_lends_opens_nothing() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let to_close: Arc<Mutex<Option<Pool>>> = Arc::default();
    let closing = Arc::clone(&to_close);
    let pool = builder(&certificates, &server)
        .trace(move |event| {
            if let kmipkit::client::Event::PoolWaited { .. } = event
                && let Some(pool) = closing.lock().unwrap().take()
            {
                pool.close_now();
            }
        })
        .pool_async(1)
        .await
        .unwrap();
    let lent = pool.acquire().await.unwrap();
    let waits = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire().await.map(drop) }
    });
    tokio::task::yield_now().await;
    *to_close.lock().unwrap() = Some(pool.clone());
    drop(lent);
    let error = waits.await.unwrap().unwrap_err();
    assert!(matches!(error, kmipkit::Error::PoolClosed), "{error}");
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

/// Closing a pool closes the clients it lent, and wakes who waits for one.
/// What is not finished is counted: a call, and a task that waits.
#[tokio::test]
async fn a_closed_pool_closes_the_clients_it_lent() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(1).await.unwrap();
    let mut lent = pool.acquire().await.unwrap();
    assert_eq!((pool.in_flight(), pool.in_use()), (0, 1));
    let waits = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire().await.map(drop) }
    });
    tokio::task::yield_now().await;
    assert_eq!(pool.in_flight(), 1, "the task that waits");
    {
        let request = discover();
        let mut call = std::pin::pin!(lent.send(&request));
        while pool.in_flight() < 2 {
            let polled = std::future::poll_fn(|context| {
                std::task::Poll::Ready(call.as_mut().poll(context).is_pending())
            });
            assert!(polled.await, "answered before it was counted");
        }
        call.await.unwrap();
    }
    assert_eq!(pool.in_flight(), 1);

    pool.close_now();
    pool.close_now();
    assert!(pool.is_closed());
    let woken = waits.await.unwrap();
    assert!(matches!(woken, Err(Error::PoolClosed)), "{woken:?}");
    let refused = lent.send(&discover()).await.unwrap_err();
    assert!(matches!(refused, Error::PoolClosed), "{refused:?}");
    assert!(refused.nothing_was_sent());
    drop(lent);
    assert_eq!((pool.idle(), pool.in_use(), pool.in_flight()), (0, 0, 0));
    assert_eq!(pool.version(), Version::V2_1);
    assert!(pool.tls_details().is_some());
    let refused = pool.acquire().await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Configuration);
}

/// With a connection for each request none is open between two: the pool
/// says what TLS agreed on for the last one.
#[tokio::test]
async fn a_pool_with_a_connection_for_each_request_says_what_tls_agreed_on() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server)
        .connection(kmipkit::client::Connection::PerRequest)
        .pool_async(1)
        .await
        .unwrap();
    let mut client = pool.acquire().await.unwrap();
    client.send(&discover()).await.unwrap();
    drop(client);
    assert_eq!(pool.tls_details().unwrap().version, "TLSv1.3");
}

/// A transport of the program that panics when asked takes no connection
/// away from the pool.
#[tokio::test]
async fn a_transport_that_panics_about_tls_stays_in_the_pool() {
    struct Panics;
    impl AsyncTransport for Panics {
        fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
            Box::pin(async { Err(transport::Error::Io(io::Error::other("never asked"))) })
        }

        fn tls_details(&self) -> Option<transport::tls::TlsDetails> {
            panic!("the transport panics")
        }
    }
    let pool = Pool::over(Panics, Version::V2_1);
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pool.tls_details()));
    assert!(asked.is_err());
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));
}

#[tokio::test]
async fn a_credential_changed_on_the_pool_goes_with_every_later_client() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let (ana, eva) = (user("ana"), user("eva"));
    let pool = builder(&certificates, &server)
        .credential(ana.clone())
        .pool_async(2)
        .await
        .unwrap();
    let options = CallOptions::new();

    // One connection is open and idle when the pool changes.
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(last_sent(&server), [user("ana")]);
    pool.add_credential(eva.clone());
    assert_eq!(pool.idle(), 1);
    let mut first = pool.acquire().await.unwrap();
    first.send(&discover()).await.unwrap();
    assert_eq!(last_sent(&server), [ana.clone(), eva.clone()]);

    // A client already lent keeps what it had; a new connection does not.
    assert!(pool.remove_credential(&ana));
    assert!(!pool.remove_credential(&ana));
    let preview = pool.preview_request(&discover(), &options).unwrap();
    assert!(preview.contains("eva") && !preview.contains("ana"));
    let mut second = pool.acquire().await.unwrap();
    second.send(&discover()).await.unwrap();
    assert_eq!(last_sent(&server), [user("eva")]);
    first.send(&discover()).await.unwrap();
    assert_eq!(last_sent(&server), [ana.clone(), eva.clone()]);

    // What is changed on a client ends with it.
    second.add_credential(ana);
    drop((first, second));
    let clone = pool.clone();
    let lent = (
        clone.acquire().await.unwrap(),
        clone.acquire().await.unwrap(),
    );
    for mut client in [lent.0, lent.1] {
        client.send(&discover()).await.unwrap();
        assert_eq!(last_sent(&server), [user("eva")]);
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_settings_of_the_pool_reach_open_and_new_connections() {
    let certificates = Certificates::new();
    let pool = Client::builder("localhost")
        .port(servers::serve_echo(&certificates))
        .tls(certificates.config())
        .version(Version::V2_1)
        .encoding(Encoding::Json)
        .pool_async(2)
        .await
        .unwrap();
    // What the echo server received for a request with a mask.
    async fn written(client: &mut Client) -> String {
        let sent = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .usage(CryptographicUsageMask::ENCRYPT)
            .send()
            .await;
        match sent {
            Err(Error::Server { message, .. }) => message.unwrap(),
            other => panic!("{other:?}"),
        }
    }
    let mut open = pool.acquire().await.unwrap();
    let by_default = written(&mut open).await;
    drop(open);

    pool.set_settings(Settings::new().mask_names(MaskNames::Number));
    pool.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
    // What is not said stays as it was.
    assert_eq!(
        pool.settings(),
        Settings::new()
            .mask_names(MaskNames::Number)
            .unreadable_attributes(UnreadableAttributes::Keep)
    );
    let mut open = pool.acquire().await.unwrap();
    let mut new = pool.acquire().await.unwrap();
    assert_eq!(open.settings(), pool.settings());
    let changed = written(&mut open).await;
    assert_ne!(changed, by_default);
    assert_eq!(written(&mut new).await, changed);

    // One client's own, until it goes back.
    open.set_settings(Settings::new().tag_names(TagNames::Hexadecimal));
    assert_ne!(written(&mut open).await, changed);
    drop((open, new));
    let (mut a, mut b) = (pool.acquire().await.unwrap(), pool.acquire().await.unwrap());
    assert_eq!(written(&mut a).await, changed);
    assert_eq!(written(&mut b).await, changed);
}

#[tokio::test]
async fn the_trace_of_the_pool_is_replaced_and_the_old_one_dropped() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let (old, new) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counted = |count: &Arc<AtomicUsize>| {
        let count = Arc::clone(count);
        move |_: &kmipkit::client::Event| {
            count.fetch_add(1, Ordering::SeqCst);
        }
    };
    let pool = builder(&certificates, &server)
        .trace(counted(&old))
        .pool_async(2)
        .await
        .unwrap();
    drop((pool.acquire().await.unwrap(), pool.acquire().await.unwrap()));

    let mut lent = pool.acquire().await.unwrap();
    pool.set_trace(counted(&new));
    // A request, a response and the call.
    lent.send(&discover()).await.unwrap();
    assert_eq!(
        (old.load(Ordering::SeqCst), new.load(Ordering::SeqCst)),
        (3, 0)
    );
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(
        (old.load(Ordering::SeqCst), new.load(Ordering::SeqCst)),
        (3, 3)
    );
    // With its last client back, nothing of the pool has the old function.
    assert_eq!(Arc::strong_count(&old), 2);
    drop(lent);
    assert_eq!(Arc::strong_count(&old), 1);
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(
        (old.load(Ordering::SeqCst), new.load(Ordering::SeqCst)),
        (3, 6)
    );

    // Cleared, on a client and on the pool: dropped, and called no more.
    let mut lent = pool.acquire().await.unwrap();
    pool.clear_trace();
    assert_eq!(Arc::strong_count(&new), 2);
    lent.clear_trace();
    assert_eq!(Arc::strong_count(&new), 1);
    lent.send(&discover()).await.unwrap();
    drop(lent);
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(new.load(Ordering::SeqCst), 6);
}

/// A hook that refuses with `reason`, or sends if there is none, and counts
/// what it is asked.
fn judge(
    asked: &Arc<AtomicUsize>,
    reason: Option<&'static str>,
) -> impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static {
    let asked = Arc::clone(asked);
    move |_| {
        asked.fetch_add(1, Ordering::SeqCst);
        reason.map_or(Verdict::Send, |reason| Verdict::Refuse(reason.into()))
    }
}

#[tokio::test]
async fn the_hook_of_the_pool_is_replaced_and_the_old_one_dropped() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let (old, new) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let pool = builder(&certificates, &server)
        .request_hook(judge(&old, None))
        .pool_async(2)
        .await
        .unwrap();
    drop((pool.acquire().await.unwrap(), pool.acquire().await.unwrap()));

    let mut lent = pool.acquire().await.unwrap();
    pool.set_request_hook(judge(&new, Some("not now")));
    // The one already lent is still judged, by the hook it had.
    lent.send(&discover()).await.unwrap();
    assert_eq!(old.load(Ordering::SeqCst), 1);
    let before = server.state.lock().unwrap().received.len();
    for _ in 0..2 {
        let refused = pool.acquire().await.unwrap().send(&discover()).await;
        assert!(refused.unwrap_err().to_string().contains("not now"));
    }
    let refused = pool.validate_request(&discover(), &CallOptions::new());
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Refused);
    assert_eq!(server.state.lock().unwrap().received.len(), before);
    assert_eq!(new.load(Ordering::SeqCst), 3);
    assert_eq!(Arc::strong_count(&old), 2);
    drop(lent);
    assert_eq!(Arc::strong_count(&old), 1);

    pool.clear_request_hook();
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(Arc::strong_count(&new), 1);
    assert_eq!(new.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_request_goes_unjudged_while_the_hook_is_replaced() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let asked = Arc::new(AtomicUsize::new(0));
    let pool = builder(&certificates, &server)
        .request_hook(judge(&asked, None))
        .pool_async(2)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (pool, asked) = (pool.clone(), Arc::clone(&asked));
        tasks.push(tokio::spawn(async move {
            for _ in 0..10 {
                pool.set_request_hook(judge(&asked, None));
                let mut client = pool.acquire().await.unwrap();
                client.send(&discover()).await.unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(asked.load(Ordering::SeqCst), 80);
    // The one of the pool and this one: every other was dropped.
    assert_eq!(Arc::strong_count(&asked), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tasks_change_the_pool_while_others_use_it() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool_async(2).await.unwrap();
    let mut tasks = Vec::new();
    for task in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mine = user(&format!("task {task}"));
            for _ in 0..10 {
                pool.add_credential(mine.clone());
                pool.set_settings(Settings::new().mask_names(MaskNames::Number));
                pool.set_trace(|_| {});
                let mut client = pool.acquire().await.unwrap();
                client.send(&discover()).await.unwrap();
                assert!(pool.remove_credential(&mine));
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(last_sent(&server), []);
    assert_eq!(
        pool.settings(),
        Settings::new().mask_names(MaskNames::Number)
    );
}

/// Carries messages to a fake server in memory, until it is told to fail.
struct InMemory {
    server: Shared,
    fails: Arc<Mutex<bool>>,
    dropped: Arc<AtomicUsize>,
}

impl AsyncTransport for InMemory {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            if *self.fails.lock().unwrap() {
                return Err(transport::Error::Io(io::Error::other("the tunnel is down")));
            }
            let ttlv = self.server.0.lock().unwrap().handle(request);
            Ok(Received { ttlv, text: None })
        })
    }
}

impl Drop for InMemory {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_pool_over_a_transport_shares_it_and_cannot_open_it_again() {
    let server = Shared::new(&[Version::V2_0]);
    let (fails, dropped) = (Arc::new(Mutex::new(false)), Arc::new(AtomicUsize::new(0)));
    let in_memory = || InMemory {
        server: server.clone(),
        fails: Arc::clone(&fails),
        dropped: Arc::clone(&dropped),
    };
    let pool = Pool::negotiate(in_memory()).await.unwrap();
    assert_eq!((pool.size(), pool.idle()), (1, 1));
    assert_eq!(pool.acquire().await.unwrap().version(), Version::V2_0);

    pool.add_credential(user("ana"));
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut client = pool.acquire().await.unwrap();
            client.send(&discover()).await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let sent = server.0.lock().unwrap().received.last().unwrap().clone();
    assert_eq!(sent.header.credentials, [user("ana")]);

    // It has no builder to say a hook in: it is given one later.
    let received = || server.0.lock().unwrap().received.clone();
    let before = received().len();
    pool.set_request_hook(|_| Verdict::Refuse("read only".into()));
    let refused = pool.acquire().await.unwrap().send(&discover()).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Refused);
    assert_eq!(received().len(), before);
    pool.set_request_hook(|message| {
        let mut filled = message.clone();
        let number = |tag, number| Ttlv::new(tag, Value::Integer(number));
        filled.batch_items[0].payload.push(Ttlv::structure(
            Tag::ProtocolVersion,
            vec![
                number(Tag::ProtocolVersionMajor, 2),
                number(Tag::ProtocolVersionMinor, 0),
            ],
        ));
        Verdict::Fill(filled)
    });
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    let sent = received().pop().unwrap();
    assert_eq!(sent.batch_items[0].payload.len(), 1);
    assert_eq!(sent.header.credentials, [user("ana")]);
    pool.clear_request_hook();
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert!(received().pop().unwrap().batch_items[0].payload.is_empty());

    *fails.lock().unwrap() = true;
    let failed = pool.acquire().await.unwrap().send(&discover()).await;
    assert!(
        failed
            .unwrap_err()
            .to_string()
            .contains("the tunnel is down")
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    *fails.lock().unwrap() = false;
    let before = server.0.lock().unwrap().received.len();
    for _ in 0..2 {
        let failed = pool.acquire().await.unwrap().send(&discover()).await;
        assert_eq!(failed.unwrap_err().kind(), ErrorKind::Connection);
    }
    assert_eq!(server.0.lock().unwrap().received.len(), before);
    drop(pool);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);

    // With the version named, the server is not asked.
    let pool = Pool::over(in_memory(), Version::V2_1);
    assert_eq!(server.0.lock().unwrap().received.len(), before);
    assert_eq!(pool.acquire().await.unwrap().version(), Version::V2_1);
    drop(pool);
    assert_eq!(dropped.load(Ordering::SeqCst), 2);

    *fails.lock().unwrap() = true;
    Pool::negotiate(in_memory()).await.unwrap_err();
    assert_eq!(dropped.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_client_put_in_the_place_of_the_one_lent_does_not_enter_the_pool() {
    let certificates = Certificates::new();
    let (server, another) = (serve(&certificates, 0), serve(&certificates, 0));
    let pool = builder(&certificates, &server).pool_async(1).await.unwrap();
    let mut foreign = builder(&certificates, &another)
        .connect_async()
        .await
        .unwrap();
    std::mem::swap(&mut *pool.acquire().await.unwrap(), &mut foreign);
    assert_eq!(pool.idle(), 0);
    let mut client = pool.acquire().await.unwrap();
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(server.state.lock().unwrap().stored(), 1);
    assert_eq!(another.state.lock().unwrap().stored(), 0);
}

#[tokio::test]
async fn a_wait_for_a_connection_of_the_pool_is_traced() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let waits = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&waits);
    let pool = builder(&certificates, &server)
        .pool_wait(Some(Duration::from_millis(20)))
        .trace(move |event| {
            if let kmipkit::client::Event::PoolWaited { waited } = event {
                log.lock().unwrap().push(*waited);
            }
        })
        .pool_async(1)
        .await
        .unwrap();
    assert_eq!(pool.in_use(), 0);
    let lent = pool.acquire().await.unwrap();
    assert_eq!(pool.in_use(), 1);
    assert!(waits.lock().unwrap().is_empty());
    let refused = pool.acquire().await.err().unwrap();
    assert_eq!(refused.kind(), ErrorKind::PoolTimeout);
    let waited = waits.lock().unwrap().clone();
    assert_eq!(waited.len(), 1);
    assert!(waited[0] >= Duration::from_millis(20));
    drop(lent);
    assert_eq!((pool.in_use(), pool.idle()), (0, 1));
}

/// What the C library makes of a client a program keeps: calls take it as a
/// pool, one after the other over its connection, and it goes back when the
/// last is done.
#[tokio::test]
async fn a_client_kept_is_a_pool_of_one_that_goes_back() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server)
        .credential(user("ana"))
        .pool_wait(Some(Duration::from_millis(1)))
        .pool_async(2)
        .await
        .unwrap();
    let kept = Pool::kept(pool.acquire().await.unwrap());
    assert_eq!((pool.in_use(), pool.idle()), (1, 0));
    assert_eq!((kept.size(), kept.idle(), kept.in_use()), (1, 1, 0));
    assert!(kept.tls_details().is_some());

    // Two calls at once: the second waits as long as it takes.
    let slow = kept.acquire().await.unwrap();
    let second = tokio::spawn({
        let kept = kept.clone();
        async move {
            kept.acquire()
                .await
                .unwrap()
                .send(&discover())
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!second.is_finished());
    drop(slow);
    second.await.unwrap();
    assert_eq!(last_sent(&server), [user("ana")]);

    // What is changed on it is its own, and gone when it is given back.
    kept.add_credential(user("eva"));
    kept.set_request_hook(|_| Verdict::Refuse("kept".into()));
    let refused = kept.acquire().await.unwrap().send(&discover()).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Refused);
    kept.clear_request_hook();
    kept.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(last_sent(&server), [user("ana"), user("eva")]);
    let last = kept.acquire().await.unwrap();
    drop(kept);
    assert_eq!((pool.in_use(), pool.idle()), (1, 0), "a call has it");
    drop(last);
    assert_eq!((pool.in_use(), pool.idle()), (0, 1));
    pool.acquire()
        .await
        .unwrap()
        .send(&discover())
        .await
        .unwrap();
    assert_eq!(last_sent(&server), [user("ana")]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

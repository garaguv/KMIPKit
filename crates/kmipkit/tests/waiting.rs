//! Waiting for a deferred answer (`wait_for`): every way in which it ends, with
//! the clients and the pools, blocking and not, over TLS to a server whose answers
//! are lost where each test says.

mod certificates;
mod fake;
mod servers;

use std::time::{Duration, Instant};

use certificates::Certificates;
use fake::line::{How, Line, VALUE};
use fake::{FakeServer, Shared};
use kmipkit::byok;
use kmipkit::client::{ClientBuilder, Done, Interrupted, Retry, UnreadableAttributes, Verdict};
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{CreateResponse, KeyPurpose, PollResponse};
use kmipkit::spec::{
    AsynchronousIndicator, Enumeration as _, ObjectType, Operation, ResultReason, Tag,
};
use kmipkit::ttlv::Value;
use kmipkit::{Client, Error, ErrorKind, Version};

const MOMENT: Duration = Duration::from_millis(20);

/// The four that wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Client,
    Pool,
    #[cfg(feature = "tokio")]
    AsyncClient,
    #[cfg(feature = "tokio")]
    AsyncPool,
}

const EACH: &[Who] = &[
    Who::Client,
    Who::Pool,
    #[cfg(feature = "tokio")]
    Who::AsyncClient,
    #[cfg(feature = "tokio")]
    Who::AsyncPool,
];

/// How long to wait, with which pause and how long in silence.
#[derive(Clone, Copy)]
struct Told {
    up_to: Option<Duration>,
    every: Option<Duration>,
    silence: Option<Duration>,
}

/// Up to `milliseconds`, asking each moment.
fn up_to(milliseconds: u64) -> Told {
    Told {
        up_to: Some(Duration::from_millis(milliseconds)),
        every: Some(MOMENT),
        silence: None,
    }
}

macro_rules! waited {
    ($by:expr, $told:expr) => {{
        let told: Told = $told;
        let wait = $by.wait_for(VALUE, told.up_to).silence(told.silence);
        match told.every {
            Some(pause) => wait.every(pause),
            None => wait,
        }
        .send()
    }};
}

fn wait(who: Who, builder: &ClientBuilder, told: Told) -> Result<PollResponse, Error> {
    let builder = builder.clone();
    match who {
        Who::Client => {
            let mut client = builder.connect().unwrap();
            waited!(client, told)
        }
        Who::Pool => {
            let pool = builder.pool(1).unwrap();
            waited!(pool, told)
        }
        #[cfg(feature = "tokio")]
        Who::AsyncClient => blocking(async {
            let mut client = builder.connect_async().await.unwrap();
            waited!(client, told).await
        }),
        #[cfg(feature = "tokio")]
        Who::AsyncPool => blocking(async {
            let pool = builder.pool_async(1).await.unwrap();
            waited!(pool, told).await
        }),
    }
}

#[cfg(feature = "tokio")]
fn blocking<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn builder(certificates: &Certificates, port: u16) -> ClientBuilder {
    Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

/// A key asked for, whose answer comes after `more` *Poll*s.
fn asked(certificates: &Certificates, more: usize) -> (Line, ClientBuilder) {
    let line = Line::new(FakeServer::new(&[Version::V2_1]));
    let port = servers::serve_line(certificates, &line);
    let builder = builder(certificates, port);
    line.cut(Operation::Create, 0, How::Defers(more));
    let mut client = builder.clone().connect().unwrap();
    let asked = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .asynchronous(AsynchronousIndicator::Optional)
        .send();
    assert!(matches!(asked, Err(Error::Pending(value)) if value == VALUE));
    (line, builder)
}

/// Waits with each of the four after the cuts of the *Poll*s, and looks at how it
/// ended.
fn each(
    more: usize,
    cuts: &[How],
    told: Told,
    look: impl Fn(Who, &Line, Result<PollResponse, Error>),
) {
    let certificates = Certificates::new();
    for who in EACH {
        let (line, builder) = asked(&certificates, more);
        for how in cuts {
            line.cut(Operation::Poll, 0, *how);
        }
        // One whose time ends with a Pending; the others say what they lose.
        let ended = match cuts {
            [] | [How::LostBefore] => patiently(|| wait(*who, &builder, told), cut_short),
            _ => wait(*who, &builder, told),
        };
        // The value goes in every request.
        for message in line.sent.lock().unwrap().iter() {
            let item = &message.batch_items[0];
            if item.operation == Operation::Poll {
                assert_eq!(item.payload.len(), 1);
                assert_eq!(item.payload[0].value, Value::ByteString(VALUE.into()));
                assert_eq!(message.header.asynchronous_indicator, None);
            }
        }
        look(*who, &line, ended);
    }
}

fn interrupted(who: Who, ended: Result<PollResponse, Error>) -> Box<Interrupted> {
    match ended {
        Err(Error::Interrupted(of)) => {
            assert_eq!(of.during, Operation::Poll, "{who:?}");
            assert_eq!(of.correlation_value.as_deref(), Some(VALUE), "{who:?}");
            assert!(of.left.is_empty(), "{who:?}");
            of
        }
        other => panic!("{who:?}: {other:?}"),
    }
}

/// Whether the *Poll* that it says is sure; `None` if it says none.
fn polled(done: &[Done]) -> Option<bool> {
    let [done] = done else {
        assert!(done.is_empty(), "{done:?}");
        return None;
    };
    assert_eq!((done.operation, &done.object), (Operation::Poll, &None));
    Some(done.sure)
}

fn pending(ended: &Result<PollResponse, Error>) -> bool {
    matches!(ended, Err(Error::Pending(value)) if value == VALUE)
}

#[test]
fn the_answer_comes() {
    each(3, &[], up_to(5_000), |who, line, ended| {
        let created = ended.unwrap().response::<CreateResponse>(Version::V2_1);
        assert_eq!(created.unwrap().unique_identifier.to_string(), "fake-1");
        assert_eq!(line.sent(Operation::Poll), 4, "{who:?}");
    });
}

/// *Pending* without a value, or with another: the one there is goes on.
#[test]
fn a_pending_with_another_value_or_none_is_a_pending() {
    let cuts = [How::PendingUnnamed, How::Pending];
    // What the line answers itself to those two has gone: the third is told no.
    each(5, &cuts, up_to(5_000), |who, line, ended| {
        ended.unwrap();
        assert!(line.sent(Operation::Poll) > 3, "{who:?}");
    });
}

#[test]
fn the_time_ends_with_the_value() {
    each(1_000, &[], up_to(500), |who, _, ended| {
        assert!(pending(&ended), "{who:?}: {ended:?}");
    });
    // One lost before, and then the server answers: nothing was delivered.
    each(1_000, &[How::LostBefore], up_to(500), |who, _, ended| {
        assert!(pending(&ended), "{who:?}: {ended:?}");
    });
}

#[test]
fn zero_is_one_poll() {
    let zero = Told {
        up_to: Some(Duration::ZERO),
        ..up_to(0)
    };
    each(1_000, &[], zero, |who, line, ended| {
        assert!(pending(&ended), "{who:?}: {ended:?}");
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
    });
    each(0, &[], zero, |_, _, ended| assert!(ended.is_ok()));
    each(0, &[How::LostAfter], zero, |who, line, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), true));
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
    });
}

#[test]
fn a_poll_without_an_answer_is_never_told_as_pending() {
    each(1_000, &[How::LostAfter; 60], up_to(500), |who, _, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), true));
        assert_eq!(of.error.kind(), ErrorKind::Connection);
        let error = Error::Interrupted(of);
        assert_eq!(error.kind(), ErrorKind::Connection);
        assert!(!error.nothing_was_sent() && !error.is_connection_failure());
        assert!(error.to_string().contains("may have been lost"), "{error}");
    });
}

/// The answer was in the *Poll* that was lost: the server knows the value no more.
#[test]
fn a_lost_answer_is_told() {
    each(0, &[How::LostAfter], up_to(5_000), |who, line, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), false));
        assert!(of.message.contains("was perhaps in the Poll before"));
        assert_eq!(of.error.kind(), ErrorKind::Server);
        assert_eq!(line.sent(Operation::Poll), 2, "{who:?}");
    });
}

#[test]
fn a_value_the_server_does_not_know_is_not_repeated() {
    let certificates = Certificates::new();
    for who in EACH {
        let (_, builder) = asked(&certificates, 0);
        wait(*who, &builder, up_to(5_000)).unwrap();
        let of = interrupted(*who, wait(*who, &builder, up_to(5_000)));
        assert_eq!((polled(&of.done), of.may_repeat), (None, false));
        assert!(!of.message.contains("perhaps"), "{}", of.message);
    }
}

#[test]
fn a_refusal_says_of_what_it_is() {
    let denied = ResultReason::PermissionDenied;
    let of_the_request = How::Refuses(denied, Some(Operation::Create));
    each(9, &[of_the_request], up_to(5_000), |who, line, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(true), false));
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
        assert!(of.error.to_string().contains("Create refused"));
    });
    for named in [Some(Operation::Poll), None] {
        let refusal = How::Refuses(denied, named);
        each(9, &[refusal], up_to(5_000), |who, _, ended| {
            let of = interrupted(who, ended);
            assert_eq!((polled(&of.done), of.may_repeat), (Some(false), false));
        });
        // Of a server that did not read the Poll: the value is as good as before.
        let refusal = How::Refuses(ResultReason::CodecError, named);
        each(9, &[refusal], up_to(5_000), |who, _, ended| {
            let of = interrupted(who, ended);
            assert_eq!((polled(&of.done), of.may_repeat), (None, true));
        });
    }
    let cuts = [How::LostAfter, How::Refuses(denied, None)];
    each(9, &cuts, up_to(5_000), |who, _, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), false));
    });
}

#[test]
fn an_answer_that_cannot_be_read_is_not_asked_for_again() {
    each(9, &[How::Garbled], up_to(5_000), |who, line, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(true), false));
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
    });
}

/// Without a limit it does not wait for ever for a server that says nothing.
#[test]
fn silence_ends_it() {
    let told = Told {
        up_to: None,
        every: Some(MOMENT),
        silence: Some(Duration::from_millis(150)),
    };
    each(1_000, &[How::LostBefore; 99], told, |who, _, ended| {
        let of = interrupted(who, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), true));
    });
    // Counted from the last answer: these come for longer than that.
    each(12, &[], told, |_, _, ended| assert!(ended.is_ok()));
}

/// `Retry` sends no *Poll* again, even if it is told to.
#[test]
fn a_poll_is_not_repeated_by_retry() {
    let certificates = Certificates::new();
    for who in EACH {
        let (line, builder) = asked(&certificates, 1_000);
        line.cut(Operation::Poll, 0, How::LostAfter);
        let builder = builder.retry(Retry::times(3).also([Operation::Poll]));
        let zero = Told {
            up_to: Some(Duration::ZERO),
            ..up_to(0)
        };
        let of = interrupted(*who, wait(*who, &builder, zero));
        assert_eq!(polled(&of.done), Some(false));
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
    }
}

fn in_time(who: Who, builder: &ClientBuilder) -> Box<Interrupted> {
    let started = Instant::now();
    let ended = wait(who, builder, up_to(300));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "{who:?}: {took:?}");
    interrupted(who, ended)
}

/// A server that takes the *Poll* and says nothing more.
#[test]
fn a_server_that_never_answers_does_not_pass_the_time() {
    let certificates = Certificates::new();
    let port = servers::serve_tls(&certificates, Duration::ZERO, |stream| {
        std::thread::sleep(Duration::from_secs(5));
        drop(stream);
    });
    for who in EACH {
        let of = in_time(*who, &builder(&certificates, port));
        assert_eq!((polled(&of.done), of.may_repeat), (Some(false), true));
        assert_eq!(of.error.kind(), ErrorKind::Timeout);
    }
}

/// A host that takes the connection and never ends the handshake, with the time of
/// a *Poll* that is of a pool: nothing left, and it says so.
#[test]
fn a_connection_that_does_not_open_does_not_pass_the_time() {
    let certificates = Certificates::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let nobody = Client::builder("127.0.0.1")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1);
    let of = in_time(Who::Pool, &nobody);
    assert_eq!((polled(&of.done), of.may_repeat), (None, true));
    assert_eq!(of.error.kind(), ErrorKind::Timeout);
    assert!(of.error.nothing_was_sent());
    // The three attempts of `connect_retry` are not made after it either.
    let of = in_time(Who::Pool, &nobody.port(1).connect_retry(Retry::times(9)));
    assert_eq!(polled(&of.done), None);
    assert!(of.error.nothing_was_sent());
}

/// Over HTTPS a server that closes after each answer has the connection opened again
/// inside the exchange: that too has only what is left.
#[test]
fn https_opens_again_within_the_time() {
    let certificates = Certificates::new();
    let acceptor = (certificates.acceptor(openssl::ssl::SslVersion::TLS1_3)).build();
    let (port, connections) = servers::listen();
    std::thread::spawn(move || {
        let mut connections = connections;
        drop(acceptor.accept(connections.next().unwrap()));
        // It takes the others, and says nothing.
        let _kept: Vec<_> = connections.collect();
    });
    let mut client = (builder(&certificates, port).https()).connect().unwrap();
    // Until the end of the first is here, or the Poll would go by it.
    std::thread::sleep(MOMENT * 5);
    let started = Instant::now();
    let ended = client.wait_for(VALUE, Duration::from_millis(300)).send();
    assert!(started.elapsed() < Duration::from_secs(5), "{ended:?}");
    let of = interrupted(Who::Client, ended);
    assert_eq!(polled(&of.done), None, "{of:?}");
    assert!(of.error.nothing_was_sent(), "{of:?}");
}

/// A connection opened with little time left keeps nothing of it.
#[test]
fn a_wait_leaves_the_connection_as_it_was() {
    let certificates = Certificates::new();
    for who in [Who::Client, Who::Pool] {
        let (line, builder) = asked(&certificates, 1_000);
        line.server.0.lock().unwrap().attributes_take = Duration::from_millis(600);
        // Its connection is lost, and opened again within the wait.
        line.cut(Operation::Poll, 0, How::LostBefore);
        let told = up_to(400);
        match who {
            Who::Client => {
                let mut client = builder.connect().unwrap();
                assert!(pending(&waited!(client, told)));
                let state = client.get_attributes("fake-1").attribute(Tag::State);
                let keep = UnreadableAttributes::Keep;
                state.unreadable_attributes(keep).send().unwrap();
            }
            _ => {
                let pool = builder.pool(1).unwrap();
                assert!(pending(&waited!(pool, told)));
                assert_eq!((pool.idle(), pool.in_use()), (1, 0));
                let mut client = pool.acquire().unwrap();
                let state = client.get_attributes("fake-1").attribute(Tag::State);
                let keep = UnreadableAttributes::Keep;
                state.unreadable_attributes(keep).send().unwrap();
            }
        }
    }
}

/// A pool with no connection and no version told asks for the version first. That it
/// goes badly says nothing of what is waited for: no *Poll* left.
#[test]
fn what_a_pool_asks_before_is_not_the_answer() {
    let certificates = Certificates::new();
    let refusal = How::Refuses(
        ResultReason::GeneralFailure,
        Some(Operation::DiscoverVersions),
    );
    for how in [refusal, How::Garbled, How::LostAfter] {
        for (times, more) in [(1, 0), (100, 0)] {
            let (line, _) = asked(&certificates, more);
            let port = servers::serve_line(&certificates, &line);
            for _ in 0..times {
                line.cut(Operation::DiscoverVersions, 0, how);
            }
            let pool = Client::builder("localhost")
                .port(port)
                .tls(certificates.config())
                .pool(1)
                .unwrap();
            let ended = waited!(pool, up_to(300));
            // One that cannot be read is not tried again.
            if times == 1 && !matches!(how, How::Garbled) {
                ended.unwrap();
                continue;
            }
            let of = interrupted(Who::Pool, ended);
            assert_eq!((polled(&of.done), of.may_repeat), (None, true), "{of:?}");
            assert_eq!(line.sent(Operation::Poll), 0);
        }
    }
}

/// While a pool has no connection free the program can stop the wait, and the silence
/// and the time count.
#[test]
fn a_full_pool_does_not_hold_the_wait() {
    let certificates = Certificates::new();
    let (_, builder) = asked(&certificates, 1_000);
    // Longer than the test lets it take: without what it proves it fails, and does not hang.
    let builder = builder.pool_wait(Some(Duration::from_secs(9)));
    let pool = builder.clone().pool(1).unwrap();
    let kept = pool.acquire().unwrap();
    let within = |started: Instant, ended: Result<PollResponse, Error>| {
        assert!(started.elapsed() < Duration::from_secs(5), "{ended:?}");
        let of = interrupted(Who::Pool, ended);
        assert_eq!((polled(&of.done), of.may_repeat), (None, true), "{of:?}");
    };
    let wait = || pool.wait_for(VALUE, None).silence(None);
    let started = Instant::now();
    within(
        started,
        wait().stop(|| started.elapsed() > MOMENT * 5).send(),
    );
    within(Instant::now(), wait().silence(MOMENT * 5).send());
    let started = Instant::now();
    within(started, pool.wait_for(VALUE, MOMENT * 10).send());
    drop(kept);
    #[cfg(feature = "tokio")]
    blocking(async {
        let pool = builder.pool_async(1).await.unwrap();
        let _kept = pool.acquire().await.unwrap();
        let started = Instant::now();
        let wait = pool.wait_for(VALUE, None).silence(MOMENT * 5);
        within(started, wait.send().await);
    });
}

/// A machine that stops just before a *Poll* leaves, until the time has ended: nothing
/// was sent and the server had said that it is not done, so it is *Pending*, and not a
/// failure of the connection.
#[test]
fn a_poll_that_comes_late_is_the_end_of_the_time() {
    let certificates = Certificates::new();
    for who in EACH {
        let (line, builder) = asked(&certificates, 1_000);
        let polls = std::sync::atomic::AtomicUsize::new(0);
        // It is asked before each request, on its way out.
        let builder = builder.request_hook(move |message: &RequestMessage| {
            if message.batch_items[0].operation == Operation::Poll
                && polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1
            {
                std::thread::sleep(Duration::from_millis(600));
            }
            Verdict::Send
        });
        let ended = wait(*who, &builder, up_to(500));
        assert!(pending(&ended), "{who:?}: {ended:?}");
        assert_eq!(line.sent(Operation::Poll), 1, "{who:?}");
    }
}

/// A wait whose end depends on the machine: it may stop while the last *Poll* is under
/// way, whose answer may then be lost, and that is said. It is tried again then, and
/// what is always so is still found.
fn patiently<T>(mut wait: impl FnMut() -> T, unlucky: impl Fn(&T) -> bool) -> T {
    for _ in 0..4 {
        let ended = wait();
        if !unlucky(&ended) {
            return ended;
        }
    }
    wait()
}

fn cut_short(ended: &Result<PollResponse, Error>) -> bool {
    matches!(ended, Err(Error::Interrupted(of)) if of.may_repeat && polled(&of.done) != Some(true))
}

/// Who cancels a wait from outside asks whether its answer may be lost: with a *Poll*
/// under way, or one before that had no answer; not in the pause after a *Pending*.
#[cfg(feature = "tokio")]
#[test]
fn a_wait_cancelled_with_a_poll_under_way_says_that_it_may_be_lost() {
    let certificates = Certificates::new();
    for (cut, lost) in [
        (None, None),
        (Some(How::Holds), Some(false)),
        (Some(How::LostAfter), Some(false)),
    ] {
        let (line, builder) = asked(&certificates, 1_000);
        cut.into_iter()
            .for_each(|how| line.cut(Operation::Poll, 0, how));
        let error = blocking(async {
            let pool = builder.pool_async(1).await.unwrap();
            let wait = pool.wait_for(VALUE, None).every(Duration::from_secs(9));
            let doubt = wait.doubt();
            let cancelled = tokio::time::timeout(MOMENT * 10, wait.send()).await;
            assert!(cancelled.is_err());
            doubt.cancelled(VALUE.into())
        });
        let of = interrupted(Who::AsyncPool, Err(error));
        assert_eq!((polled(&of.done), of.may_repeat), (lost, true));
    }
}

/// A first *Poll* that took long does not take the time of the others.
#[test]
fn a_slow_poll_does_not_end_the_wait() {
    // It takes half a second of one and a half; the answer is in the second.
    each(1, &[How::Holds], up_to(1_500), |who, line, ended| {
        assert!(ended.is_ok(), "{who:?}: {ended:?}");
        assert_eq!(line.sent(Operation::Poll), 2, "{who:?}");
    });
}

/// A pool has its connection back in the pauses.
#[test]
fn a_pool_lends_its_connection_between_two_polls() {
    let certificates = Certificates::new();
    let (line, builder) = asked(&certificates, 1_000);
    let pool = builder.pool(1).unwrap();
    let other = pool.clone();
    let using = std::thread::spawn(move || {
        let mut done = 0;
        while done < 3 {
            other
                .acquire()
                .unwrap()
                .create_aes_key(128, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .unwrap();
            done += 1;
            std::thread::sleep(MOMENT);
        }
    });
    let told = Told {
        every: Some(Duration::from_millis(100)),
        ..up_to(400)
    };
    assert!(pending(&waited!(pool, told)));
    using.join().unwrap();
    assert_eq!(line.sent(Operation::Create), 4);
    // Closed, no Poll leaves.
    pool.close_now();
    let of = interrupted(Who::Pool, waited!(pool, told));
    assert_eq!((polled(&of.done), of.may_repeat), (None, true));
}

#[test]
fn of_two_that_wait_one_gets_the_answer() {
    let certificates = Certificates::new();
    let (_, builder) = asked(&certificates, 4);
    let waits = [(); 2].map(|()| {
        let builder = builder.clone();
        std::thread::spawn(move || wait(Who::Client, &builder, up_to(5_000)))
    });
    let ended = waits.map(|wait| wait.join().unwrap());
    let (good, bad): (Vec<_>, Vec<_>) = ended.into_iter().partition(Result::is_ok);
    assert_eq!((good.len(), bad.len()), (1, 1));
    for ended in bad {
        assert!(!interrupted(Who::Client, ended).may_repeat);
    }
}

#[test]
fn the_program_stops_it() {
    let certificates = Certificates::new();
    let (line, builder) = asked(&certificates, 1_000);
    let mut client = builder.connect().unwrap();
    let none = None::<Duration>;
    let stopped = |ended| {
        let of = interrupted(Who::Client, ended);
        assert_eq!(of.error.kind(), ErrorKind::Refused);
        assert!(of.may_repeat);
        polled(&of.done)
    };
    // Before the first.
    let ended = client.wait_for(VALUE, none).stop(|| true).send();
    assert_eq!(stopped(ended), None);
    assert_eq!(line.sent(Operation::Poll), 0);
    // In a pause of ten seconds.
    let at = Instant::now() + Duration::from_millis(100);
    let wait = client.wait_for(VALUE, none).every(Duration::from_secs(10));
    assert_eq!(stopped(wait.stop(|| Instant::now() >= at).send()), None);
    assert!(at.elapsed() < Duration::from_millis(400));
    // After one that was lost.
    line.cut(Operation::Poll, 0, How::LostAfter);
    let before = line.sent(Operation::Poll);
    let wait = client.wait_for(VALUE, none).every(Duration::from_secs(10));
    let ended = wait.stop(|| line.sent(Operation::Poll) > before).send();
    assert_eq!(stopped(ended), Some(false));
}

#[test]
fn what_cannot_be_waited_for_sends_nothing() {
    let line = Line::new(FakeServer::new(&[Version::V2_1]));
    let mut client = Client::over(line.clone(), Version::V2_1);
    let second = Duration::from_secs(1);
    let mut one_request = kmipkit::client::CallOptions::new();
    one_request.asynchronous = Some(AsynchronousIndicator::Optional);
    let refused = [
        client.wait_for(b"", second).send(),
        client.wait_for(VALUE, second).every(Duration::ZERO).send(),
        client.wait_for(VALUE, second).options(one_request).send(),
        client
            .wait_for(VALUE, second)
            .timeout(Some(Duration::ZERO))
            .send(),
    ];
    for ended in refused {
        let error = ended.unwrap_err();
        assert!(error.nothing_was_sent(), "{error:?}");
    }
    assert!(line.sent.lock().unwrap().is_empty());
    // A transport that cannot limit an exchange has no deadline to keep.
    let server = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(server.clone(), Version::V2_1);
    let of = interrupted(Who::Client, client.wait_for(VALUE, second).send());
    assert_eq!(of.error.kind(), ErrorKind::Configuration);
    assert!(server.0.lock().unwrap().received.is_empty());
}

/// A future that is dropped sends nothing more, and leaves the client as it was.
#[cfg(feature = "tokio")]
#[test]
fn a_wait_that_is_dropped_sends_nothing_more() {
    let certificates = Certificates::new();
    let (line, builder) = asked(&certificates, 3);
    blocking(async {
        let mut client = builder.connect_async().await.unwrap();
        let wait = client.wait_for(VALUE, None).every(MOMENT * 5).send();
        let ended = tokio::time::timeout(MOMENT * 2, wait).await;
        assert!(ended.is_err());
        let sent = line.sent(Operation::Poll);
        assert_eq!(sent, 1);
        tokio::time::sleep(MOMENT * 6).await;
        assert_eq!(line.sent(Operation::Poll), sent);
        waited!(client, up_to(5_000)).await.unwrap();
    });
}

/// The futures go to other threads.
#[cfg(feature = "tokio")]
#[test]
fn the_futures_can_be_sent() {
    fn sent<T: Send>(_: T) {}
    fn of(client: &mut kmipkit::aio::Client, pool: &kmipkit::aio::Pool) {
        sent(client.wait_for(VALUE, None).send());
        sent(pool.wait_for(VALUE, None).send());
    }
    let _ = of;
}

/// The fields of each `data` line of the case `name` (`tests/common/cases.txt`).
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    // By lines: on Windows they may end in another way.
    let mut lines = list.lines();
    assert!(lines.any(|line| line.strip_prefix("case ") == Some(name)));
    let of = lines.take_while(|line| !line.starts_with("case "));
    of.filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect()
}

/// A wait for the key that the server of `script` answers later, as `told`, with each
/// of the four; and how many *Poll*s it was sent.
fn scripted(script: &str, told: Told) -> Vec<(Who, Result<PollResponse, Error>, usize)> {
    let certificates = Certificates::new();
    let one = |who: &Who| {
        let line = Line::script(script);
        let port = servers::serve_line(&certificates, &line);
        let retry = Retry::times(2)
            .delay(Duration::ZERO)
            .also([Operation::Poll]);
        let builder = builder(&certificates, port).retry(retry);
        let asked = (builder.clone().connect().unwrap())
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .asynchronous(AsynchronousIndicator::Optional)
            .send();
        assert!(matches!(asked, Err(Error::Pending(value)) if value == VALUE));
        let ended = patiently(|| wait(*who, &builder, told), cut_short);
        (*who, ended, line.sent(Operation::Poll))
    };
    EACH.iter().map(one).collect()
}

#[test]
fn common_wait_gives_the_answer() {
    for row in rows("wait_gives_the_answer") {
        for (who, ended, polls) in scripted(row[0], up_to(5_000)) {
            let created = ended.unwrap().response::<CreateResponse>(Version::V2_1);
            assert!(!created.unwrap().unique_identifier.to_string().is_empty());
            assert_eq!(polls.to_string(), row[1], "{who:?}");
        }
    }
}

#[test]
fn common_wait_ends_with_the_value() {
    for row in rows("wait_ends_with_the_value") {
        assert_eq!(
            row[1],
            VALUE.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        for (who, ended, _) in scripted(row[0], up_to(500)) {
            assert!(pending(&ended), "{who:?}: {ended:?}");
        }
    }
}

#[test]
fn common_wait_says_a_lost_answer() {
    for row in rows("wait_says_a_lost_answer") {
        for (who, ended, polls) in scripted(row[0], up_to(5_000)) {
            // With the value, which `interrupted` looks at.
            let of = interrupted(who, ended);
            assert_eq!((polled(&of.done), of.may_repeat), (Some(false), false));
            assert_eq!(polls.to_string(), row[2], "{who:?}");
        }
    }
}

#[test]
fn common_wait_of_zero() {
    for row in rows("wait_of_zero") {
        for (who, ended, polls) in scripted(row[0], up_to(0)) {
            assert_eq!(ended.is_ok(), row[1] == "answer", "{who:?}: {ended:?}");
            assert_eq!(pending(&ended), row[1] == "pending", "{who:?}: {ended:?}");
            assert_eq!(polls, 1, "{who:?}");
        }
    }
}

#[test]
fn common_wait_stopped_keeps_the_value() {
    use std::sync::atomic::{AtomicBool, Ordering};
    for row in rows("wait_stopped_keeps_the_value") {
        let certificates = Certificates::new();
        let port = servers::serve_line(&certificates, &Line::script(row[0]));
        let pool = builder(&certificates, port).pool(1).unwrap();
        let mut client = pool.acquire().unwrap();
        let asked = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .asynchronous(AsynchronousIndicator::Optional)
            .send();
        assert!(matches!(asked, Err(Error::Pending(_))));
        let stopped = |wait: &dyn Fn(&AtomicBool) -> Result<PollResponse, Error>| {
            let (stop, began) = (AtomicBool::new(false), Instant::now());
            let ended = std::thread::scope(|threads| {
                threads.spawn(|| {
                    std::thread::sleep(MOMENT * 2);
                    stop.store(true, Ordering::Relaxed);
                });
                wait(&stop)
            });
            assert!(began.elapsed() < Duration::from_secs(5));
            let of = interrupted(Who::Client, ended);
            assert_eq!(of.error.kind(), ErrorKind::Refused, "{of:?}");
            // A Poll may have gone: it does not say that nothing did.
            assert!(
                !of.error.to_string().contains("before it was sent"),
                "{of:?}"
            );
        };
        let client = std::cell::RefCell::new(client);
        stopped(&|stop| {
            let mut client = client.borrow_mut();
            let wait = client.wait_for(VALUE, None).every(MOMENT);
            wait.stop(|| stop.load(Ordering::Relaxed)).send()
        });
        drop(client);
        stopped(&|stop| {
            let wait = pool.wait_for(VALUE, None).every(MOMENT);
            wait.stop(|| stop.load(Ordering::Relaxed)).send()
        });
        assert!(pending(&pool.wait_for(VALUE, Duration::ZERO).send()));
    }
}

#[test]
fn common_interrupted_says_what_is_left() {
    let certificates = Certificates::new();
    let public = fake::wrapping::CLOUD_KEY.public_key_to_pem().unwrap();
    for row in rows("interrupted_says_what_is_left") {
        let port = servers::serve_line(&certificates, &Line::script(row[0]));
        let mut client = builder(&certificates, port).connect().unwrap();
        let key = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        let ended = byok::wrap(&mut client, &key, byok::Cloud::Aws, &public);
        let Err(Error::Interrupted(of)) = ended else {
            panic!("{row:?}: {ended:?}");
        };
        assert_eq!(of.during.value().to_string(), row[1]);
        assert!(!of.may_repeat && of.done.is_empty(), "{of:?}");
        let [left] = &of.left[..] else {
            panic!("{of:?}");
        };
        let sure = row[2] == "yes";
        assert_eq!((left.sure, left.object.is_some()), (sure, sure), "{of:?}");
        assert_eq!(left.object_type, ObjectType::PublicKey);
        assert!(left.name.as_ref().unwrap().starts_with("kmipkit-byok-"));
        assert!(!left.why.is_empty());
    }
}

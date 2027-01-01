//! Destroying an object and all trace of it (`plan_purge`, `purge`): each request
//! lost, late, refused or unreadable, and another program between every two, with
//! the synchronous client and the asynchronous one, over TLS.

mod certificates;
mod fake;
mod servers;

use std::time::Duration;

use certificates::Certificates;
use fake::line::{Change, How, Line};
use fake::moving::key_attributes;
use fake::{FakeServer, Shared};
#[cfg(feature = "tokio")]
use kmipkit::client::Purging;
use kmipkit::client::{CallOptions, ClientBuilder, Connection, Done, PurgePlan, Purged, Retry};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::message::ResponseBatchItem;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::ServerInformation;
use kmipkit::spec::{
    AsynchronousIndicator, CryptographicAlgorithm, CryptographicUsageMask, ObjectType, Operation,
    ResultReason, RevocationReasonCode, State, Tag,
};
use kmipkit::ttlv::Value;
use kmipkit::{Client, Error, ErrorKind, Version};

const STATES: [State; 6] = [
    State::PreActive,
    State::Active,
    State::Deactivated,
    State::Compromised,
    State::Destroyed,
    State::DestroyedCompromised,
];

/// The two clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Client,
    #[cfg(feature = "tokio")]
    Async,
}

const EACH: &[Who] = &[
    Who::Client,
    #[cfg(feature = "tokio")]
    Who::Async,
];

/// A client of one of the two kinds.
enum Any {
    Client(Client),
    #[cfg(feature = "tokio")]
    Async(tokio::runtime::Runtime, kmipkit::aio::Client),
}

impl Any {
    fn plan(&mut self, id: &str, reason: Option<RevocationReason>) -> Result<PurgePlan, Error> {
        match self {
            Any::Client(client) => client.plan_purge(id, reason),
            #[cfg(feature = "tokio")]
            Any::Async(runtime, client) => runtime.block_on(client.plan_purge(id, reason)),
        }
    }

    fn purge(&mut self, plan: &PurgePlan) -> Result<Purged, Error> {
        match self {
            Any::Client(client) => client.purge(plan),
            #[cfg(feature = "tokio")]
            Any::Async(runtime, client) => runtime.block_on(client.purge(plan)),
        }
    }
}

/// Of a client that would send every step again after an answer that is lost.
fn builder(certificates: &Certificates, line: &Line, version: Version) -> ClientBuilder {
    let port = servers::serve_line(certificates, line);
    builder_to(port, certificates, line, version)
}

fn builder_to(
    port: u16,
    certificates: &Certificates,
    line: &Line,
    version: Version,
) -> ClientBuilder {
    use Operation::{Deactivate, Destroy, Obliterate, Revoke};
    Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(version)
        .request_hook(line.once_closed())
        .retry(
            Retry::times(1)
                .delay(Duration::ZERO)
                .also([Deactivate, Destroy, Obliterate, Revoke]),
        )
}

fn client(who: Who, certificates: &Certificates, line: &Line, version: Version) -> Any {
    made(who, builder(certificates, line, version))
}

fn made(who: Who, builder: ClientBuilder) -> Any {
    match who {
        Who::Client => Any::Client(builder.connect().unwrap()),
        #[cfg(feature = "tokio")]
        Who::Async => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = runtime.block_on(builder.connect_async()).unwrap();
            Any::Async(runtime, client)
        }
    }
}

fn put(server: &mut FakeServer, id: &str, name: &str, state: State) {
    let usage = CryptographicUsageMask::ENCRYPT;
    let aes = CryptographicAlgorithm::Aes;
    let key = ManagedObject::SymmetricKey(KeyBlock::raw(vec![7; 32], aes, 256));
    server.place(id, key, state, key_attributes(name, aes, 256, usage));
}

/// A server that says who it is, with `k` in this state and `other`, *Active*.
fn line(state: State) -> Line {
    let mut server = FakeServer::new(&[Version::V3_0, Version::V2_1]);
    server.units = Some(0);
    server.vendor_identification = Some("a vendor".into());
    server.server_information = Some(ServerInformation::default().with(|made| {
        made.server_name = Some("a server".into());
        made.server_serial_number = Some("7".into());
    }));
    put(&mut server, "k", "orders", state);
    put(&mut server, "other", "payments", State::Active);
    Line::new(server)
}

fn state_of(line: &Line, id: &str) -> Option<State> {
    Some(line.server.0.lock().unwrap().look(id)?.1)
}

/// What was sent since the last time.
fn sent(line: &Line) -> Vec<Operation> {
    let sent = std::mem::take(&mut *line.sent.lock().unwrap());
    let operation = |item: &kmipkit::protocol::message::RequestBatchItem| item.operation.known();
    sent.iter()
        .map(|message| operation(&message.batch_items[0]).unwrap())
        .collect()
}

fn is_step(operation: &Operation) -> bool {
    !matches!(operation, Operation::Query | Operation::GetAttributes)
}

fn is_destroyed(state: State) -> bool {
    [State::Destroyed, State::DestroyedCompromised].contains(&state)
}

fn steps(state: State) -> Vec<Operation> {
    use Operation::{Deactivate, Destroy, Obliterate};
    match state {
        State::Active => vec![Deactivate, Destroy, Obliterate],
        State::Destroyed | State::DestroyedCompromised => vec![Obliterate],
        _ => vec![Destroy, Obliterate],
    }
}

#[test]
fn a_plan_changes_nothing_and_a_purge_does_what_it_says() {
    let certificates = Certificates::new();
    for who in EACH {
        for state in STATES {
            let line = line(state);
            let mut client = client(*who, &certificates, &line, Version::V3_0);
            let plan = client.plan("k", None).unwrap();
            assert_eq!(sent(&line), [Operation::Query, Operation::GetAttributes]);
            assert_eq!(state_of(&line, "k"), Some(state));
            assert_eq!((plan.state, &plan.steps), (state, &steps(state)));
            assert_eq!(plan.version, Version::V3_0);
            assert_eq!(plan.names, [Name::new("orders")]);
            assert_eq!(plan.object_type, ObjectType::SymmetricKey);
            assert_eq!(plan.cryptographic_length, Some(256));
            assert_eq!(plan.server_serial_number.as_deref(), Some("7"));

            let purged = client.purge(&plan).unwrap();
            assert!(purged.confirmed);
            let done: Vec<Operation> = purged.done.iter().map(|done| done.operation).collect();
            assert_eq!(done, plan.steps);
            assert!(
                purged
                    .done
                    .iter()
                    .all(|done| { done.sure && done.object == Some(Identifier::from("k")) })
            );
            let mut requests = vec![Operation::Query, Operation::GetAttributes];
            for step in steps(state) {
                if step == Operation::Obliterate {
                    requests.push(Operation::GetAttributes);
                }
                requests.push(step);
            }
            requests.push(Operation::GetAttributes);
            assert_eq!(sent(&line), requests);
            assert_eq!(state_of(&line, "k"), None);
            assert_eq!(state_of(&line, "other"), Some(State::Active));

            // The same plan again, with nothing there and with another in its place.
            let again = client.purge(&plan).unwrap_err();
            assert_eq!(again.kind(), ErrorKind::PlanChanged, "{again}");
            put(&mut line.server.0.lock().unwrap(), "k", "orders", state);
            let made = Attribute::InitialDate(plan.initial_date + 1);
            line.server.0.lock().unwrap().change("k", |attributes, _| {
                attributes.retain(|attribute| attribute.tag() != Tag::InitialDate);
                attributes.push(made);
                true
            });
            let again = client.purge(&plan).unwrap_err();
            assert_eq!(again.kind(), ErrorKind::PlanChanged, "{again}");
            assert_eq!(state_of(&line, "k"), Some(state));
        }
    }
}

/// How a purge ended, against what the server did.
fn check(said: &str, line: &Line, state: State, ended: &Result<Purged, Error>) {
    let requests = sent(line);
    for step in steps(state) {
        let count = requests.iter().filter(|other| **other == step).count();
        assert!(count <= 1, "{said}: {step:?} went {count} times");
    }
    let asked: Vec<Operation> = requests.iter().copied().filter(is_step).collect();
    let now = state_of(line, "k");
    assert_eq!(state_of(line, "other"), Some(State::Active), "{said}");
    let of = match ended {
        Ok(purged) => {
            assert_eq!(now, None, "{said}");
            assert_eq!(asked, steps(state), "{said}");
            assert!(purged.done.iter().all(|done| done.sure), "{said}");
            return;
        }
        Err(Error::Interrupted(of)) => of,
        Err(error) => {
            // Nothing was touched, and it does not say that it may have been.
            assert!(asked.is_empty(), "{said}: {error}");
            assert_eq!(now, Some(state), "{said}: {error}");
            return;
        }
    };
    assert!(!of.may_repeat && of.left.is_empty(), "{said}");
    assert!(of.message.contains("make another plan"), "{said}");
    // What was asked for and not refused is told, and nothing else.
    let told: Vec<Operation> = of.done.iter().map(|done| done.operation).collect();
    let refused = usize::from(told.last() != asked.last());
    assert_eq!(told, asked[..asked.len() - refused], "{said}: {of:?}");
    assert!(asked.len() <= steps(state).len(), "{said}");
    let of_step = |operation: Operation| {
        (of.done.iter())
            .find(|done| done.operation == operation)
            .map(|done: &Done| done.sure)
    };
    let was = |state: State| now.is_none_or(|now| now == state || is_destroyed(now));
    if of_step(Operation::Deactivate) == Some(true) {
        assert!(was(State::Deactivated), "{said}: {now:?}");
    }
    if of_step(Operation::Destroy) == Some(true) {
        assert!(now.is_none_or(is_destroyed), "{said}: {now:?}");
    }
    // What the server did is told, sure or not.
    if now != Some(state) {
        assert!(!of.done.is_empty(), "{said}: {now:?} {of:?}");
    }
    if now.is_none_or(is_destroyed) && !is_destroyed(state) {
        assert!(of_step(Operation::Destroy).is_some(), "{said}: {of:?}");
    }
    if now.is_none() {
        assert_eq!(of_step(Operation::Obliterate), Some(false), "{said}");
    }
    let record = "the object is destroyed; its record stays";
    if of.message.starts_with(record) {
        assert!(now.is_some_and(is_destroyed), "{said}");
    }
}

/// Each request of a purge fails in each way, and then each of those that follow.
#[test]
fn whatever_fails_the_error_says_what_was_done() {
    let certificates = Certificates::new();
    let hows = [
        How::LostAfter,
        How::LostBefore,
        How::Unavailable,
        How::Pending,
        How::Refuses(ResultReason::PermissionDenied, None),
        How::Refuses(ResultReason::WrongKeyLifecycleState, None),
        How::Empty,
        How::Garbled,
        How::LateAfter(1),
        How::LateAfter(2),
    ];
    // One server for all: each has threads that end with the process, and these are
    // thousands.
    let current = std::sync::Arc::new(std::sync::Mutex::new(line(State::Active)));
    let port = servers::serve_lines(&certificates, &current);
    let run = |who: Who, state: State, cuts: &[(usize, How)]| {
        let line = line(state);
        *current.lock().unwrap() = line.clone();
        let builder = builder_to(port, &certificates, &line, Version::V3_0);
        let mut client = made(who, builder);
        let plan = client.plan("k", None).unwrap();
        sent(&line);
        for (at, how) in cuts {
            line.fail(*at, *how);
        }
        let ended = client.purge(&plan);
        let count = line.sent.lock().unwrap().len();
        // What came late is done before looking: told, or not touched.
        line.settle();
        let said = format!("{who:?} {state:?} {cuts:?}");
        check(&said, &line, state, &ended);
        (count, ended)
    };
    for who in EACH {
        for state in STATES {
            let (count, good) = run(*who, state, &[]);
            assert!(good.unwrap().confirmed);
            for at in 0..count {
                for how in hows {
                    let (after, _) = run(*who, state, &[(at, how)]);
                    for next in at + 1..after {
                        for how_next in [
                            How::LostAfter,
                            How::Refuses(ResultReason::PermissionDenied, None),
                            How::Garbled,
                        ] {
                            let _ = run(*who, state, &[(at, how), (next, how_next)]);
                        }
                    }
                }
            }
        }
    }
}

type Action = fn(&mut FakeServer);

fn named_again(server: &mut FakeServer) {
    server.change("k", |attributes, _| {
        attributes.push(Attribute::Name(Name::new("payments-again")));
        true
    });
}

fn another_state(server: &mut FakeServer) {
    server.change("k", |_, state| {
        *state = match state {
            State::PreActive => State::Active,
            State::Active => State::Compromised,
            State::Destroyed => State::DestroyedCompromised,
            _ => State::Destroyed,
        };
        true
    });
}

fn another_object(server: &mut FakeServer) {
    server.change("k", |_, _| false);
    put(server, "k", "of another", State::Destroyed);
    server.change("k", |attributes, _| {
        attributes.retain(|attribute| attribute.tag() != Tag::InitialDate);
        attributes.push(Attribute::InitialDate(12));
        true
    });
}

fn no_object(server: &mut FakeServer) {
    server.change("k", |_, _| false);
}

/// Another program does something before each request of a purge. Up to the reading
/// it is found and nothing is touched; after it, KMIP gives no way to know (what the
/// documentation warns of), and an object that is another is still not erased.
#[test]
fn another_program_in_the_middle() {
    let certificates = Certificates::new();
    let actions: [(&str, Action); 4] = [
        ("a name", named_again),
        ("a state", another_state),
        ("an object", another_object),
        ("nothing", no_object),
    ];
    for who in EACH {
        for state in STATES {
            for (what, action) in actions {
                let requests = 2 + steps(state).len() + 2;
                for at in 0..requests {
                    let said = format!("{who:?} {state:?} {what} {at}");
                    let line = line(state);
                    let mut client = client(*who, &certificates, &line, Version::V3_0);
                    let plan = client.plan("k", None).unwrap();
                    sent(&line);
                    line.between(at, move |server: &Shared| {
                        let mut server = server.0.lock().unwrap();
                        if server.look("k").is_some() {
                            action(&mut server);
                        }
                    });
                    let ended = client.purge(&plan);
                    let asked: Vec<Operation> = sent(&line).into_iter().filter(is_step).collect();
                    assert_eq!(state_of(&line, "other"), Some(State::Active));
                    if at < 2 {
                        let error = ended.unwrap_err();
                        assert_eq!(error.kind(), ErrorKind::PlanChanged, "{said}: {error}");
                        assert!(asked.is_empty(), "{said}: {asked:?}");
                        continue;
                    }
                    // The reading before Obliterate is of the object that was.
                    let before_last = requests - 3;
                    if what == "an object" && at <= before_last {
                        assert!(!asked.contains(&Operation::Obliterate), "{said}: {asked:?}");
                        assert!(ended.is_err(), "{said}");
                        assert!(state_of(&line, "k").is_some(), "{said}");
                    }
                    if let Err(Error::Interrupted(of)) = &ended {
                        let told: Vec<_> = of.done.iter().map(|done| done.operation).collect();
                        assert!(asked.starts_with(&told), "{said}: {told:?} {asked:?}");
                    }
                    if ended.is_ok() {
                        assert_eq!(asked, plan.steps, "{said}");
                    }
                }
            }
        }
    }
}

/// A *Pre-Active* key that somebody activated is not deactivated to be destroyed.
#[test]
fn what_the_plan_did_not_say_is_not_done() {
    let certificates = Certificates::new();
    let line = line(State::PreActive);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    sent(&line);
    line.between(2, |server| another_state(&mut server.0.lock().unwrap()));
    let Err(Error::Interrupted(of)) = client.purge(&plan) else {
        panic!("it was destroyed");
    };
    assert!(
        of.done.is_empty() && of.during == Operation::Destroy,
        "{of:?}"
    );
    assert_eq!(state_of(&line, "k"), Some(State::Active));
    let asked: Vec<_> = sent(&line).into_iter().filter(is_step).collect();
    assert_eq!(asked, [Operation::Destroy]);
}

/// The name that went to another key does not lead a purge to it, and one that
/// came back stops it.
#[test]
fn a_name_that_moves() {
    let certificates = Certificates::new();
    let line = line(State::Active);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    {
        let mut server = line.server.0.lock().unwrap();
        server.change("k", |attributes, _| {
            attributes.retain(|attribute| attribute.tag() != Tag::Name);
            true
        });
        server.change("other", |attributes, _| {
            attributes.push(Attribute::Name(Name::new("orders")));
            true
        });
    }
    // One name less is no change.
    assert!(client.purge(&plan).unwrap().confirmed);
    assert_eq!(state_of(&line, "other"), Some(State::Active));

    let plan = client.plan("other", None).unwrap();
    named_as(&line, "other", "in use again");
    let error = client.purge(&plan).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PlanChanged);
    assert!(error.to_string().contains("in use again"), "{error}");
    assert!(!error.nothing_was_sent());
    assert!(error.hint().unwrap().contains("another plan"));
    assert_eq!(state_of(&line, "other"), Some(State::Active));
}

fn named_as(line: &Line, id: &str, name: &str) {
    line.server.0.lock().unwrap().change(id, |attributes, _| {
        attributes.push(Attribute::Name(Name::new(name)));
        true
    });
}

/// Another server behind the same address, or another node of a cluster.
#[test]
fn another_server_is_not_touched() {
    let certificates = Certificates::new();
    let change: [fn(&mut FakeServer); 4] = [
        |server| server.vendor_identification = Some("another".into()),
        |server| server.server_information.as_mut().unwrap().server_name = None,
        |server| {
            server
                .server_information
                .as_mut()
                .unwrap()
                .server_serial_number = Some("8".into());
        },
        |server| server.server_information = None,
    ];
    for (index, change) in change.into_iter().enumerate() {
        let line = line(State::Active);
        let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
        let plan = client.plan("k", None).unwrap();
        change(&mut line.server.0.lock().unwrap());
        let error = client.purge(&plan).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PlanChanged, "{index}: {error}");
        assert_eq!(error.to_string().contains("cluster"), index == 2, "{error}");
        assert_eq!(state_of(&line, "k"), Some(State::Active));
    }
    // What changes in a server that is the same.
    let line = line(State::Active);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    let mut server = line.server.0.lock().unwrap();
    server.server_information.as_mut().unwrap().server_load = Some("90 %".into());
    drop(server);
    assert!(client.purge(&plan).unwrap().confirmed);
}

/// Before KMIP 3.0, on a server without *Obliterate*, and with options that are of
/// one request.
#[test]
fn what_cannot_be_purged_is_refused_first() {
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let mut newer = client(*who, &certificates, &line, Version::V3_0);
        let plan = newer.plan("k", None).unwrap();
        let mut older = client(*who, &certificates, &line, Version::V2_1);
        sent(&line);
        for error in [
            older.plan("k", None).unwrap_err(),
            older.purge(&plan).unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::InvalidRequest);
            assert!(error.nothing_was_sent());
            assert!(error.to_string().contains("Obliterate"), "{error}");
            assert!(error.hint().unwrap().contains("retire"), "{error}");
        }
        assert!(sent(&line).is_empty());

        line.server.0.lock().unwrap().units = None;
        let error = newer.plan("k", None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidRequest);
        assert!(error.to_string().contains("Obliterate"), "{error}");
        assert!(error.hint().unwrap().contains("retire"), "{error}");
        assert_eq!(state_of(&line, "k"), Some(State::Active));
    }
    let line = line(State::Active);
    let mut client = builder(&certificates, &line, Version::V3_0)
        .connect()
        .unwrap();
    let plan = client.plan_purge("k", None).unwrap();
    sent(&line);
    let mut options = CallOptions::new();
    options.asynchronous = Some(AsynchronousIndicator::Optional);
    for error in [
        client.plan_purge_with("k", None, &options).unwrap_err(),
        client.purge_with(&plan, &options).unwrap_err(),
        client
            .plan_purge(Identifier::placeholder(), None)
            .unwrap_err(),
    ] {
        assert!(error.nothing_was_sent(), "{error}");
    }
    assert!(sent(&line).is_empty());
    // Those of a call go in every request.
    let mut options = CallOptions::new();
    options.client_correlation_value = Some("the ticket".into());
    client.purge_with(&plan, &options).unwrap();
    let sent = line.sent.lock().unwrap();
    assert!((sent.iter()).all(|message| {
        message.header.client_correlation_value.as_deref() == Some("the ticket")
    }));
}

/// A type, a date, a state or a name that the server does not say, or says so that
/// it cannot be read, is not taken for good.
#[test]
fn what_cannot_be_read_stops_both() {
    let certificates = Certificates::new();
    for tag in [Tag::ObjectType, Tag::InitialDate, Tag::State, Tag::Name] {
        for garbled in [false, true] {
            if !garbled && tag == Tag::Name {
                // An object need not have one.
                continue;
            }
            let line = line(State::Active);
            let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
            let plan = client.plan("k", None).unwrap();
            {
                let mut server = line.server.0.lock().unwrap();
                match garbled {
                    true => server.garbles = vec![tag],
                    false => server.hides = vec![tag],
                }
            }
            let error = client.purge(&plan).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PlanChanged, "{tag:?}: {error}");
            let error = client.plan("k", None).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{tag:?}: {error}");
            assert_eq!(state_of(&line, "k"), Some(State::Active));
        }
    }
}

/// The server answers about another object: to the plan, and to the reading.
#[test]
fn an_answer_about_another_object() {
    let certificates = Certificates::new();
    let other = |item: &mut ResponseBatchItem| {
        let mut fields = item.payload.iter_mut().flatten();
        let id = fields.find(|field| field.tag == Tag::UniqueIdentifier);
        id.unwrap().value = Value::Identifier("other".into());
    };
    let line = line(State::Active);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    line.cut(Operation::GetAttributes, 0, How::Changes(Change(other)));
    assert!(client.plan("k", None).is_err());
    line.cut(Operation::GetAttributes, 0, How::Changes(Change(other)));
    assert!(client.purge(&plan).is_err());
    assert_eq!(state_of(&line, "k"), Some(State::Active));
    assert_eq!(state_of(&line, "other"), Some(State::Active));
}

/// It says that *Destroy* went well, and the object is as it was.
#[test]
fn a_server_that_says_it_destroyed_and_did_not() {
    let certificates = Certificates::new();
    let line = line(State::Deactivated);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    sent(&line);
    line.between(3, |server| {
        server.0.lock().unwrap().change("k", |_, state| {
            *state = State::Deactivated;
            true
        });
    });
    let Err(Error::Interrupted(of)) = client.purge(&plan) else {
        panic!("it was erased");
    };
    assert!(of.done.len() == 1 && !of.done[0].sure, "{of:?}");
    assert!(!sent(&line).contains(&Operation::Obliterate));
}

/// *Obliterate* went well, and what the server says after is not that there is no such
/// object: it is done, and not confirmed.
#[test]
fn what_is_not_confirmed_is_said() {
    let certificates = Certificates::new();
    for how in [
        How::LostBefore,
        How::Refuses(ResultReason::PermissionDenied, None),
    ] {
        let line = line(State::Deactivated);
        let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
        let plan = client.plan("k", None).unwrap();
        // The third of the purge; one that is lost is asked for again.
        line.cut(Operation::GetAttributes, 2, how);
        line.cut(Operation::GetAttributes, 0, how);
        let purged = client.purge(&plan).unwrap();
        assert!(!purged.confirmed && purged.done.len() == 2, "{purged:?}");
    }
    // The server says that it erased it, and shows it.
    let line = line(State::Destroyed);
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    sent(&line);
    line.between(4, |server| {
        put(
            &mut server.0.lock().unwrap(),
            "k",
            "orders",
            State::Destroyed,
        );
    });
    assert!(!client.purge(&plan).unwrap().confirmed);
}

/// Two purges at once: whatever the moment, one of them does it and what each says
/// is true.
#[test]
fn two_at_once() {
    let certificates = Certificates::new();
    for state in STATES {
        for at in 0..steps(state).len() + 4 {
            let line = line(state);
            let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
            let plan = client.plan("k", None).unwrap();
            sent(&line);
            line.between(at, |server| {
                let mut second = Client::over(server.clone(), Version::V3_0);
                if let Ok(plan) = second.plan_purge("k", None) {
                    let purged = second.purge(&plan).unwrap();
                    assert!(purged.confirmed);
                }
            });
            let ended = client.purge(&plan);
            assert_eq!(state_of(&line, "k"), None);
            assert_eq!(state_of(&line, "other"), Some(State::Active));
            match ended {
                // It ended before the second began.
                Ok(purged) => assert!(purged.confirmed && at > steps(state).len() + 2),
                Err(Error::PlanChanged(_)) => assert!(at < 3, "{state:?} {at}"),
                Err(Error::Interrupted(of)) => {
                    let sure = of.done.iter().filter(|done| done.sure).count();
                    assert_eq!(sure, of.done.len(), "{state:?} {at}: {of:?}");
                }
                Err(error) => panic!("{state:?} {at}: {error}"),
            }
        }
    }
}

/// A reason that is a compromise is a *Revoke*, any other the message of the
/// *Deactivate*, and none says nothing.
#[test]
fn the_reason_goes_with_the_first_step() {
    let certificates = Certificates::new();
    let code = RevocationReasonCode::Superseded;
    let superseded = RevocationReason::new(code).message("by k2");
    let compromise = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    for (reason, first, said) in [
        (None, Operation::Deactivate, None),
        (
            Some(superseded),
            Operation::Deactivate,
            Some(Tag::DeactivationReason),
        ),
        (
            Some(compromise),
            Operation::Revoke,
            Some(Tag::RevocationReason),
        ),
    ] {
        let line = line(State::Active);
        let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
        let plan = client.plan("k", reason).unwrap();
        assert_eq!(plan.steps[0], first);
        sent(&line);
        assert!(client.purge(&plan).unwrap().confirmed);
        let sent = line.sent.lock().unwrap();
        let mut items = sent.iter().map(|message| &message.batch_items[0]);
        let item = items.find(|item| item.operation == first).unwrap();
        let reasons: Vec<_> = item.payload[1..].iter().map(|field| field.tag).collect();
        assert_eq!(reasons.len(), usize::from(said.is_some()));
        assert!(said.is_none_or(|said| reasons[0] == said));
    }
}

/// The plan as text and as bytes; what a server says cannot break its lines.
#[test]
fn the_plan_can_be_read() {
    let certificates = Certificates::new();
    let line = line(State::Active);
    named_as(&line, "k", "two\nState: Destroyed");
    named_as(&line, "k", "a\", \"b");
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    line.server.0.lock().unwrap().change("k", |attributes, _| {
        attributes.push(Attribute::PublicKeyLink(Identifier::Reference("p".into())));
        true
    });
    let plan = client.plan("k", None).unwrap();
    let text = plan.to_string();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 8, "{text}");
    assert!(lines[0].starts_with("Object: `k`, Symmetric Key, AES, 256 bits, made on "));
    assert_eq!(lines[1], "State: Active");
    assert!(
        lines[2].starts_with("Names: \"orders\", \"two\\n"),
        "{text}"
    );
    assert!(lines[2].ends_with(r#", "a\", \"b""#), "{text}");
    assert_eq!(lines[3], "Links, which stay: Public Key Link `p`");
    assert_eq!(
        lines[4],
        "Server: KMIP 3.0, \"a vendor\", name \"a server\", serial number \"7\""
    );
    assert_eq!(lines[5], "Steps: Deactivate, Destroy, Obliterate");
    assert!(lines[6].starts_with("What is lost for ever: "), "{text}");
    assert!(lines[6].contains("every key wrapped with it"), "{text}");
    assert!(lines[7].starts_with("What stays: "), "{text}");

    let read = PurgePlan::from_bytes(&plan.to_bytes().unwrap()).unwrap();
    let mut shown = plan.clone();
    shown.links.clear();
    (shown.cryptographic_algorithm, shown.cryptographic_length) = (None, None);
    assert_eq!(read, shown);
    assert!(PurgePlan::from_bytes(b"not a plan").is_none());
    assert!(client.purge(&read).unwrap().confirmed);

    // A server that says nothing of itself.
    line.server.0.lock().unwrap().vendor_identification = None;
    line.server.0.lock().unwrap().server_information = None;
    let plan = client.plan("other", None).unwrap();
    assert!(plan.to_string().contains("cannot be told from it"));
    assert!(client.purge(&plan).unwrap().confirmed);
}

/// Of a server that says only its product, as keytend does, the plan says that another
/// cannot be told from it; and an identifier is whole however long it is.
#[test]
fn what_the_plan_warns_of() {
    let certificates = Certificates::new();
    let line = line(State::Active);
    let long = "k".repeat(300);
    {
        let mut server = line.server.0.lock().unwrap();
        server.server_information = None;
        server.renumber("k", &long);
    }
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let text = client.plan(&long, None).unwrap().to_string();
    assert!(text.contains("cannot be told from it"), "{text}");
    assert!(text.contains(&format!("`{long}`")), "{text}");
}

/// A key that others were derived from, and one that wraps: KMIP lists the first, and
/// not what the second wrapped. Those stay.
#[test]
fn what_was_derived_or_wrapped_stays() {
    let certificates = Certificates::new();
    let line = line(State::Active);
    let to = |id: &str| Identifier::Reference(id.into());
    for (id, link) in [
        ("k", Attribute::DerivedObjectLink(to("other"))),
        ("other", Attribute::DerivationObjectLink(to("k"))),
    ] {
        line.server.0.lock().unwrap().change(id, |attributes, _| {
            attributes.push(link);
            true
        });
    }
    {
        let mut server = line.server.0.lock().unwrap();
        let (aes, wrap) = (
            CryptographicAlgorithm::Aes,
            CryptographicUsageMask::WRAP_KEY,
        );
        let key = ManagedObject::SymmetricKey(KeyBlock::raw(vec![9; 32], aes, 256));
        server.place(
            "w",
            key,
            State::Active,
            key_attributes("wraps", aes, 256, wrap),
        );
    }
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let derived = client.plan("other", None).unwrap();
    assert!(derived.to_string().contains("Link `k`"), "{derived}");
    let base = client.plan("k", None).unwrap();
    assert!(base.to_string().contains("Link `other`"), "{base}");
    let wraps = client.plan("w", None).unwrap().to_string();
    assert!(wraps.contains("Links, which stay: none"), "{wraps}");
    assert!(
        wraps.contains("no links is not that nothing depends on it"),
        "{wraps}"
    );
    assert!(client.purge(&base).unwrap().confirmed);
    assert_eq!(state_of(&line, "other"), Some(State::Active));
}

/// The connection is closed after each request in turn: the purge looks again before it
/// goes on, at the server too.
#[test]
fn a_connection_that_is_closed_is_looked_at_again() {
    let certificates = Certificates::new();
    for who in EACH {
        let requests = 7;
        for at in 0..requests {
            let line = line(State::Active);
            let mut client = client(*who, &certificates, &line, Version::V3_0);
            let plan = client.plan("k", None).unwrap();
            sent(&line);
            line.fail(at, How::Closes);
            let purged = client.purge(&plan).unwrap();
            assert!(purged.confirmed && purged.done.len() == 3, "{at}");
            let sent = sent(&line);
            let asked: Vec<_> = sent.iter().copied().filter(is_step).collect();
            assert_eq!(asked, plan.steps, "{at}: {sent:?}");
            // What was closed after the last request is not used again.
            if at < requests - 1 {
                assert_eq!(sent[at + 1], Operation::Query, "{at}: {sent:?}");
            }
        }
    }
}

/// While the connection is away another program gives the key a name, or another
/// server takes the address: no step goes that was not looked at.
#[test]
fn what_changed_while_the_connection_was_away() {
    let certificates = Certificates::new();
    let another_server: Action = |server| {
        server
            .server_information
            .as_mut()
            .unwrap()
            .server_serial_number = Some("8".into());
    };
    for who in EACH {
        for (is_name, action) in [(true, named_again as Action), (false, another_server)] {
            // After the look, after Deactivate, and after the look before Obliterate.
            for (at, steps) in [(1, 0), (2, 1), (4, 2)] {
                if at == 4 && is_name {
                    // The name of what is destroyed already is of no use.
                    continue;
                }
                let line = line(State::Active);
                let mut client = client(*who, &certificates, &line, Version::V3_0);
                let plan = client.plan("k", None).unwrap();
                sent(&line);
                line.fail(at, How::Closes);
                line.between(at + 1, move |server: &Shared| {
                    action(&mut server.0.lock().unwrap());
                });
                let error = client.purge(&plan).unwrap_err();
                let asked: Vec<_> = sent(&line).into_iter().filter(is_step).collect();
                assert_eq!(asked, plan.steps[..steps], "{at}: {error}");
                match &error {
                    Error::PlanChanged(_) => assert_eq!(steps, 0),
                    Error::Interrupted(of) => {
                        assert!(of.done.len() == steps && of.done.iter().all(|done| done.sure));
                        assert!(
                            !error.to_string().contains("nothing was touched")
                                && !error.to_string().contains("does not match the request"),
                            "{error}"
                        );
                    }
                    _ => panic!("{error}"),
                }
            }
        }
    }
}

/// The connection is lost after each look, more times than it is looked again, and then
/// another server takes the address: no step goes to who was not asked who it is.
#[test]
fn a_connection_that_is_always_lost_after_the_look() {
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let mut client = client(*who, &certificates, &line, Version::V3_0);
        let plan = client.plan("k", None).unwrap();
        sent(&line);
        for look in [1, 3, 5] {
            line.fail(look, How::Closes);
        }
        line.between(6, |server| {
            let mut server = server.0.lock().unwrap();
            let information = server.server_information.as_mut().unwrap();
            information.server_serial_number = Some("8".into());
        });
        let error = client.purge(&plan).unwrap_err();
        let sent = sent(&line);
        assert!(!sent.iter().any(is_step), "{sent:?}: {error}");
        assert!(error.cause().is_connection_failure(), "{error:?}");
        assert!(
            error.to_string().contains("Deactivate could not be sent"),
            "{error}"
        );
        assert_eq!(state_of(&line, "k"), Some(State::Active));
    }
}

/// The connection is lost while it is planned, after the server said who it is, and
/// another server takes the address: the plan is of the one whose object it read.
#[test]
fn a_plan_is_of_one_server() {
    use Operation::{GetAttributes, Query};
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let mut client = client(*who, &certificates, &line, Version::V3_0);
        sent(&line);
        line.fail(0, How::Closes);
        line.between(1, |server| {
            let mut server = server.0.lock().unwrap();
            let information = server.server_information.as_mut().unwrap();
            information.server_serial_number = Some("8".into());
        });
        let plan = client.plan("k", None).unwrap();
        assert_eq!(plan.server_serial_number.as_deref(), Some("8"));
        assert_eq!(sent(&line), [Query, Query, GetAttributes]);

        // The answer about the object is lost: both are asked again too.
        line.fail(1, How::LostAfter);
        client.plan("k", None).unwrap();
        assert_eq!(sent(&line), [Query, GetAttributes, Query, GetAttributes]);

        for query in 0..3 {
            line.fail(query, How::Closes);
        }
        let error = client.plan("k", None).unwrap_err();
        assert!(error.is_connection_failure(), "{error:?}");
        assert_eq!(sent(&line), [Query; 3]);

        // Nor does a purge go on.
        let plan = client.plan("k", None).unwrap();
        sent(&line);
        for query in 0..3 {
            line.fail(query, How::Closes);
        }
        let error = client.purge(&plan).unwrap_err();
        assert!(error.to_string().contains("go only on that one"), "{error}");
        assert_eq!(sent(&line), [Query; 3]);
    }
}

/// Lost for the last time just before *Obliterate*, which does not leave: it still says
/// first that the object is destroyed.
#[test]
fn a_connection_lost_before_obliterate_says_that_it_is_destroyed() {
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let mut client = client(*who, &certificates, &line, Version::V3_0);
        let plan = client.plan("k", None).unwrap();
        sent(&line);
        for look in [1, 3, 8] {
            line.fail(look, How::Closes);
        }
        let Err(Error::Interrupted(of)) = client.purge(&plan) else {
            panic!("it is interrupted");
        };
        assert!(!sent(&line).contains(&Operation::Obliterate));
        assert_eq!(said(&of.done), "64:yes,20:yes");
        let begins = "the object is destroyed; its record stays";
        assert!(of.message.starts_with(begins), "{of:?}");
        assert_eq!(state_of(&line, "k"), Some(State::Destroyed));
    }
}

/// With a connection for each request what destroys cannot go where it was looked at: it
/// is refused before anything is sent, and so is the plan.
#[test]
fn a_connection_for_each_request_is_refused() {
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let plan = client(*who, &certificates, &line, Version::V3_0)
            .plan("k", None)
            .unwrap();
        let each = builder(&certificates, &line, Version::V3_0).connection(Connection::PerRequest);
        let mut each = made(*who, each);
        sent(&line);
        for error in [
            each.purge(&plan).unwrap_err(),
            each.plan("k", None).unwrap_err(),
        ] {
            assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
            assert!(error.nothing_was_sent(), "{error}");
        }
        assert_eq!(sent(&line), []);
    }
}

/// Over HTTPS, a server that keeps the connection, and one that closes it after each
/// answer: that one cannot be planned, nor so purged.
#[test]
fn over_https() {
    let certificates = Certificates::new();
    for who in EACH {
        for reply in [servers::Reply::KeepAlive, servers::Reply::Close] {
            let keeps = matches!(reply, servers::Reply::KeepAlive);
            let mut server = FakeServer::new(&[Version::V3_0]);
            server.units = Some(0);
            put(&mut server, "k", "orders", State::Active);
            let (port, _) = servers::serve_https_as(&certificates, reply, server);
            let builder = Client::builder("localhost")
                .port(port)
                .https()
                .tls(certificates.config())
                .version(Version::V3_0);
            let mut client = made(*who, builder);
            if keeps {
                let plan = client.plan("k", None).unwrap();
                assert!(client.purge(&plan).unwrap().confirmed);
                assert!(client.plan("k", None).is_err());
                continue;
            }
            let error = client.plan("k", None).unwrap_err();
            assert!(error.is_connection_failure(), "{error:?}");
            assert!(error.to_string().contains("go only on that one"), "{error}");
        }
    }
}

/// Of a pair, the other key stays, with its link.
#[test]
fn what_it_is_linked_to_stays() {
    let certificates = Certificates::new();
    let line = line(State::Active);
    let to = |id: &str| Attribute::ReplacementObjectLink(Identifier::Reference(id.into()));
    for (id, link) in [("k", to("other")), ("other", to("k"))] {
        line.server.0.lock().unwrap().change(id, |attributes, _| {
            attributes.push(link);
            true
        });
    }
    let mut client = client(Who::Client, &certificates, &line, Version::V3_0);
    let plan = client.plan("k", None).unwrap();
    assert_eq!(plan.links.len(), 1);
    assert!(client.purge(&plan).unwrap().confirmed);
    let (attributes, state, _) = line.server.0.lock().unwrap().look("other").unwrap();
    assert_eq!(state, State::Active);
    assert!(attributes.contains(&to("k")));
}

/// The fields of each `data` line of the case `name` (`tests/common/cases.txt`).
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    // By lines: on Windows they may end in another way.
    let mut lines = include_str!("../../../tests/common/cases.txt").lines();
    assert!(lines.any(|line| line.strip_prefix("case ") == Some(name)));
    let of = lines.take_while(|line| !line.starts_with("case "));
    of.filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect()
}

/// With each client, the key of the common tests on the server of `script`.
fn each_scripted(script: &str, test: impl Fn(&Line, &mut Any, &str)) {
    let certificates = Certificates::new();
    for who in EACH {
        let line = Line::script(script);
        put(
            &mut line.server.0.lock().unwrap(),
            "key-1",
            "purged",
            State::Active,
        );
        let mut client = client(*who, &certificates, &line, Version::V3_0);
        test(&line, &mut client, "key-1");
    }
}

fn numbers(steps: &[Operation]) -> String {
    let steps = steps.iter();
    let steps = steps.map(|step| kmipkit::spec::Enumeration::value(*step).to_string());
    steps.collect::<Vec<_>>().join(",")
}

fn said(done: &[Done]) -> String {
    let done = done.iter().map(|done| {
        let sure = if done.sure { "yes" } else { "no" };
        format!("{}:{sure}", numbers(&[done.operation]))
    });
    done.collect::<Vec<_>>().join(",")
}

#[test]
fn common_purge_does_what_the_plan_says() {
    for row in rows("purge_does_what_the_plan_says") {
        each_scripted(row[0], |line, client, key| {
            let plan = client.plan(key, None).unwrap();
            assert_eq!((plan.version, plan.state), (Version::V3_0, State::Active));
            assert_eq!(plan.names, [Name::new("purged")]);
            assert!(plan.to_string().contains(key));
            assert_eq!(numbers(&plan.steps), row[1]);
            assert_eq!(state_of(line, key), Some(State::Active));
            let purged = client.purge(&plan).unwrap();
            assert!(purged.confirmed && purged.unique_identifier == key.into());
            let done: Vec<_> = purged.done.iter().map(|done| done.operation).collect();
            assert_eq!(numbers(&done), row[1]);
            let of = |done: &Done| done.sure && done.object == Some(key.into());
            assert!(purged.done.iter().all(of));
            assert_eq!(state_of(line, key), None);
        });
    }
}

#[test]
fn common_purge_refuses_a_changed_object() {
    for row in rows("purge_refuses_a_changed_object") {
        each_scripted(row[0], |line, client, key| {
            let plan = client.plan(key, None).unwrap();
            line.server.0.lock().unwrap().change(key, |_, state| {
                *state = State::Deactivated;
                true
            });
            let error = client.purge(&plan).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PlanChanged);
            assert_eq!(state_of(line, key), Some(State::Deactivated));
            let plan = client.plan(key, None).unwrap();
            assert_eq!(numbers(&plan.steps), row[1]);
            assert!(client.purge(&plan).unwrap().confirmed);
            let error = client.purge(&plan).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PlanChanged);
        });
    }
}

#[test]
fn common_purge_of_a_key_with_a_new_name_refused() {
    for row in rows("purge_of_a_key_with_a_new_name_refused") {
        each_scripted(row[0], |line, client, key| {
            let plan = client.plan(key, None).unwrap();
            named_as(line, key, "in-use-again");
            let error = client.purge(&plan).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PlanChanged);
            assert!(error.to_string().contains("in-use-again"), "{error}");
            assert_eq!(state_of(line, key), Some(State::Active));
        });
    }
}

#[test]
fn common_purge_says_what_was_done() {
    for row in rows("purge_says_what_was_done") {
        each_scripted(row[0], |_, client, key| {
            let plan = client.plan(key, None).unwrap();
            let Err(Error::Interrupted(of)) = client.purge(&plan) else {
                panic!("{row:?}");
            };
            assert!(!of.may_repeat && of.left.is_empty(), "{of:?}");
            assert_eq!(numbers(&[of.during]), row[1]);
            let done = said(&of.done);
            assert_eq!(if done.is_empty() { "-" } else { &done }, row[2]);
            let begins = of
                .message
                .starts_with("the object is destroyed; its record stays");
            assert_eq!(begins, row[0].contains("Obliterate:Refuses"), "{of:?}");
        });
    }
}

/// In Rust the future is dropped, and nobody is told: what it had done is what the C
/// library tells.
#[cfg(feature = "tokio")]
#[test]
fn common_purge_cancelled_says_what_was_done() {
    for row in rows("purge_cancelled_says_what_was_done") {
        each_scripted(row[0], |line, client, key| {
            let Any::Async(runtime, client) = client else {
                return;
            };
            let plan = runtime.block_on(client.plan_purge(key, None)).unwrap();
            let (options, purging) = (CallOptions::new(), Purging::default());
            assert!(purging.cancelled(&plan).is_none());
            runtime.block_on(async {
                let arrives = async {
                    while state_of(line, key) != Some(State::Destroyed) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::select! {
                    ended = client.purge_told(&plan, &options, &purging) => panic!("{ended:?}"),
                    () = arrives => {}
                }
            });
            let error = purging.cancelled(&plan).unwrap();
            assert!(!error.nothing_was_sent());
            assert!(!error.to_string().contains("before it was sent"), "{error}");
            let Error::Interrupted(of) = error else {
                panic!("{error}");
            };
            assert_eq!(said(&of.done), row[1]);
            let left = runtime.block_on(client.plan_purge(key, None)).unwrap();
            assert_eq!(left.state, State::Destroyed);
            assert_eq!(numbers(&left.steps), row[2]);
        });
    }
}

#[test]
fn common_purge_refused_by_an_older_version() {
    let certificates = Certificates::new();
    for who in EACH {
        let line = line(State::Active);
        let mut client = client(*who, &certificates, &line, Version::V2_1);
        let error = client.plan("k", None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidRequest);
        assert!(error.nothing_was_sent() && error.to_string().contains("Obliterate"));
        assert!(error.hint().unwrap().contains("`client.retire()`"));
    }
}

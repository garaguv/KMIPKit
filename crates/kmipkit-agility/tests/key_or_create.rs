//! [`Guard::key_or_create`]: every ending, a failure of each kind at each request,
//! and two programs at once. Whatever happens, no other object is touched, and a
//! key that was made, or may have been, is told.

#[path = "../../kmipkit/tests/cases/mod.rs"]
#[allow(dead_code)] // only its rows
mod cases;
mod keys;

use std::collections::BTreeMap;

use keys::fake::FakeServer;
use keys::fake::line::{Change, How, Line};
use keys::{after, before, payload, servers, set_refers};
use kmipkit::client::{CallOptions, Left, UnreadableAttributes};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::protocol::message::ResponseBatchItem;
use kmipkit::spec::{Enumeration, Operation, ResultReason, RevocationReasonCode, State, Tag};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Asked, Done, Guard, KeyError, Mode, Next, Policy, SendAnswer, SendFailure, Steps, StepsError,
};

const NAME: &str = "orders";

fn line(version: Version) -> Line {
    Line::new(FakeServer::new(&[version]))
}

fn guard() -> Guard {
    Guard::new(before(), Mode::Enforce)
}

/// A client of the server itself, for what goes before and after.
fn direct(line: &Line) -> Client {
    Client::over(line.server.clone(), version(line))
}

fn version(line: &Line) -> Version {
    line.server.0.lock().unwrap().versions[0]
}

fn made(line: &Line, guard: &Guard, recipe: &str, name: &str, active: bool) -> Identifier {
    let mut client = direct(line);
    let key = guard.create_key(&mut client, recipe, name).unwrap();
    if active {
        client.activate(&key.unique_identifier).send().unwrap();
    }
    key.unique_identifier
}

fn deactivate(line: &Line, key: &Identifier) {
    let mut client = direct(line);
    if version(line) < Version::V3_0 {
        let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
        client.revoke(key, reason).send().unwrap();
    } else {
        client.deactivate(key).send().unwrap();
    }
}

/// Every object, with its names and its state.
fn records(line: &Line) -> BTreeMap<String, (Vec<String>, State)> {
    let mut client = direct(line);
    let all = client.locate().send().unwrap().unique_identifiers;
    let read = |id: Identifier| {
        let its = client
            .get_attributes(&id)
            .attribute(Tag::Name)
            .attribute(Tag::State)
            .unreadable_attributes(UnreadableAttributes::Keep)
            .send()
            .unwrap()
            .attributes;
        let names = its.iter().filter_map(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value.clone()),
            _ => None,
        });
        let state = its.iter().find_map(|attribute| match attribute {
            Attribute::State(state) => state.known(),
            _ => None,
        });
        (id.to_string(), (names.collect(), state.unwrap()))
    };
    all.into_iter().map(read).collect()
}

fn sent(line: &Line) -> Vec<Operation> {
    let sent = line.sent.lock().unwrap();
    let operations = sent.iter().map(|message| message.batch_items[0].operation);
    operations.map(|it| it.known().unwrap()).collect()
}

/// Who calls: each has to say and do the same.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Way {
    Client,
    #[cfg(feature = "tokio")]
    Async,
    /// Another language: a request at a time.
    Steps,
}

const WAYS: &[Way] = &[
    Way::Client,
    #[cfg(feature = "tokio")]
    Way::Async,
    Way::Steps,
];

#[cfg(feature = "tokio")]
struct Here(Line);

#[cfg(feature = "tokio")]
impl kmipkit::aio::AsyncTransport for Here {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        let answer = kmipkit::transport::Transport::exchange(&mut self.0, request);
        let received = answer.map(|ttlv| kmipkit::transport::Received { ttlv, text: None });
        Box::pin(std::future::ready(received))
    }
}

/// What it gave, whoever called.
#[derive(Debug)]
struct Given {
    key: Identifier,
    created: bool,
    left: Vec<Left>,
}

fn call(way: Way, line: &Line, guard: &Guard) -> Result<Given, KeyError> {
    let found = match way {
        Way::Client => {
            let mut client = Client::over(line.clone(), version(line));
            client.set_request_hook(guard.hook());
            guard.key_or_create(&mut client, "dek", NAME)
        }
        #[cfg(feature = "tokio")]
        Way::Async => {
            let mut client = kmipkit::aio::Client::over(Here(line.clone()), version(line));
            client.set_request_hook(guard.hook());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(guard.key_or_create_async(&mut client, "dek", NAME))
        }
        Way::Steps => return Program::new(line, guard).end(),
    }?;
    Ok(Given {
        key: found.key,
        created: found.created,
        left: found.left,
    })
}

/// A program that sends the requests itself.
struct Program {
    client: Client,
    steps: Steps,
    next: Option<Result<Next, StepsError>>,
    failures: Vec<SendFailure>,
}

impl Program {
    fn new(line: &Line, guard: &Guard) -> Program {
        let mut client = Client::over(line.clone(), version(line));
        client.set_request_hook(guard.hook());
        let asked = Asked::KeyOrCreate {
            recipe: "dek".into(),
            name: NAME.into(),
        };
        let mut steps = guard.steps(asked, client.version());
        let next = Some(steps.next(None));
        Program {
            client,
            steps,
            next,
            failures: Vec::new(),
        }
    }

    /// Sends one request; false if there is none.
    fn go(&mut self) -> bool {
        let Some(Ok(Next::Send(step))) = &self.next else {
            return false;
        };
        let mut options = CallOptions::default();
        options.once = step.send_once;
        let fields = payload(step, self.client.version());
        let operation = Enumeration::value(step.operation);
        let answer = self.client.send_operation(operation, fields, &options);
        self.next = Some(match answer {
            Ok(answer) => {
                let answer = ttlv::encode(&answer).unwrap();
                self.steps.next(Some(SendAnswer::Payload(&answer)))
            }
            Err(why) => {
                let why = SendFailure::from(&why);
                self.failures.push(why.clone());
                self.steps.next(Some(SendAnswer::Failed(&why)))
            }
        });
        true
    }

    fn end(mut self) -> Result<Given, KeyError> {
        while self.go() {}
        let failed = |back: usize| &self.failures[self.failures.len() - back];
        let cause = self.steps.cause();
        match self.next.unwrap() {
            Ok(Next::Done(done)) => {
                assert_eq!(cause, 0);
                let Done {
                    key, created, left, ..
                } = *done;
                let key = key.unwrap().unique_identifier;
                Ok(Given { key, created, left })
            }
            Ok(other) => panic!("{other:?}"),
            Err(StepsError::Sending) => {
                // The caller has the error itself.
                let why = failed(cause);
                Err(KeyError::Client(Error::Refused(why.message.clone())))
            }
            Err(StepsError::Key(KeyError::Interrupted(why))) => {
                if cause > 0 {
                    assert!(why.error.to_string().contains(&failed(cause).message));
                }
                Err(KeyError::Interrupted(why))
            }
            Err(StepsError::Key(other)) => Err(other),
            Err(other) => panic!("{other}"),
        }
    }
}

const HOWS: [How; 11] = [
    How::LostAfter,
    How::LostBefore,
    How::Unavailable,
    How::Pending,
    How::PendingUnnamed,
    How::Limited,
    How::Empty,
    How::Garbled,
    How::LateAfter(1),
    How::LateAfter(3),
    How::LateAfter(100),
];

/// What is true of every ending, `was` being what there was before: nothing of
/// others changed; the *Create* went once; and what the server has now, or will
/// have, is told.
fn is_true(
    line: &Line,
    was: &BTreeMap<String, (Vec<String>, State)>,
    ended: &Result<Given, KeyError>,
    what: &str,
) {
    let creates = sent(line)
        .iter()
        .filter(|it| **it == Operation::Create)
        .count();
    assert!(creates <= 1, "{what}");
    line.settle();
    let now = records(line);
    for (id, its) in was {
        assert_eq!(now.get(id), Some(its), "{what}");
    }
    let new: Vec<&String> = now.keys().filter(|id| !was.contains_key(*id)).collect();
    assert!(new.len() <= 1, "{what}");
    match ended {
        Ok(given) => {
            let key = given.key.to_string();
            assert_eq!(now[&key], (vec![NAME.to_string()], State::Active), "{what}");
            if given.created {
                assert_eq!((new, given.left.len()), (vec![&key], 0), "{what}");
            } else if !new.is_empty() {
                // It is of a Create without an answer.
                assert!(!given.left[0].sure, "{what}");
                assert_eq!(given.left[0].name.as_deref(), Some(NAME), "{what}");
            }
        }
        Err(KeyError::Interrupted(why)) => {
            let [left] = &why.left[..] else {
                panic!("{what}: {why:?}")
            };
            assert_eq!(left.name.as_deref(), Some(NAME), "{what}");
            assert!(why.done.is_empty() && !why.message.is_empty(), "{what}");
            if left.sure {
                assert_eq!(left.object.as_ref().unwrap().to_string(), *new[0], "{what}");
            }
            if why.may_repeat {
                assert!(left.sure, "{what}");
            }
        }
        Err(KeyError::Several { made, ids, .. }) => {
            assert!(ids.len() > 1, "{what}");
            assert!(new.is_empty() || made.is_some(), "{what}");
        }
        Err(other) => assert!(new.is_empty(), "{what}: {other:?}, and there is {new:?}"),
    }
}

#[test]
fn common_agility_key_or_create_finds() {
    for way in WAYS {
        for (version, how) in servers() {
            let (line, guard) = (line(version), guard());
            set_refers(&line.server, how);
            let key = made(&line, &guard, "dek", NAME, true);
            // A name that stayed on an old key is not a doubt.
            line.server.0.lock().unwrap().repeats_names = true;
            let old = made(&line, &guard, "dek", NAME, true);
            deactivate(&line, &old);
            let was = records(&line);
            let given = call(*way, &line, &guard).unwrap();
            assert_eq!(
                (given.key.to_string(), given.created),
                (key.to_string(), false)
            );
            assert_eq!(given.left, []);
            assert_eq!(records(&line), was);
            use Operation::{GetAttributes, Locate};
            assert_eq!(
                sent(&line),
                [Locate, GetAttributes, GetAttributes],
                "{way:?}"
            );
        }
    }
}

#[test]
fn common_agility_key_or_create_makes() {
    for way in WAYS {
        for (version, how) in servers() {
            let (line, guard) = (line(version), guard());
            set_refers(&line.server, how);
            let given = call(*way, &line, &guard).unwrap();
            assert!(given.created && given.left.is_empty());
            is_true(&line, &BTreeMap::new(), &Ok(given), "made");
            use Operation::{Create, GetAttributes, Locate};
            let asked =
                [Locate; 5]
                    .into_iter()
                    .chain([Create, GetAttributes, Locate, GetAttributes]);
            assert_eq!(sent(&line), asked.collect::<Vec<_>>(), "{way:?}");
            // The next program finds it.
            let again = call(*way, &line, &guard).unwrap();
            assert!(!again.created);
        }
    }
}

#[test]
fn common_agility_key_or_create_stopped() {
    let (line, guard) = (line(Version::V2_1), guard());
    let mut program = Program::new(&line, &guard);
    while !sent(&line).contains(&Operation::Create) {
        if let Some(Ok(Next::Send(step))) = &program.next {
            assert_eq!(step.send_once, step.operation == Operation::Create);
        }
        assert!(program.go());
    }
    let mut why = SendFailure::new("the task was closed");
    (why.connection_lost, why.nothing_was_sent) = (true, true);
    program.failures.push(why.clone());
    program.next = Some(program.steps.next(Some(SendAnswer::Failed(&why))));
    let Err(KeyError::Interrupted(why)) = program.end() else {
        panic!("it was not interrupted")
    };
    assert!(why.may_repeat && why.left[0].sure);
    let key = why.left[0].object.clone();
    let again = call(Way::Client, &line, &guard).unwrap();
    assert_eq!((Some(again.key), again.created), (key, false));
}

/// A failure of each kind at each request, then at each two; the server gives names
/// once, or repeats them, and what is told is true.
#[test]
fn a_failure_at_each_request_is_told_as_it_is() {
    let guard = guard();
    for way in WAYS {
        for how in HOWS {
            for version in [Version::V2_1, Version::V3_0] {
                for first in 0..9 {
                    for second in (first..15).map(|at| (at > first).then_some(at)) {
                        let line = line(version);
                        line.fail(first, how);
                        if let Some(second) = second {
                            line.fail(second, How::LostAfter);
                        }
                        let ended = call(*way, &line, &guard);
                        let what =
                            format!("{way:?} {version} {how:?} at {first}, {second:?}: {ended:?}");
                        is_true(&line, &BTreeMap::new(), &ended, &what);
                        let asked = sent(&line);
                        if let (Err(KeyError::Interrupted(why)), None) = (&ended, second) {
                            assert_eq!(why.during, asked[first], "{what}");
                            // An empty Locate says that nobody has the name.
                            let is_seen = why.during != Operation::Create && how != How::Empty
                                || why.during == Operation::GetAttributes;
                            assert_eq!(why.may_repeat, is_seen, "{what}");
                            let is_value = how == How::Pending;
                            assert_eq!(why.correlation_value.is_some(), is_value, "{what}");
                        }
                        // Again, where it says so: one key all the same.
                        let repeats =
                            matches!(&ended, Err(KeyError::Interrupted(why)) if why.may_repeat);
                        if repeats {
                            line.heal();
                            let left = records(&line);
                            let again = call(*way, &line, &guard).unwrap();
                            assert!(!again.created, "{what}");
                            assert_eq!(records(&line), left, "{what}");
                        }
                        if second.is_some_and(|second| second >= asked.len()) {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// An ending with nothing made, and why.
fn refused(line: &Line, guard: &Guard, way: Way) -> KeyError {
    let was = records(line);
    let ended = call(way, line, guard);
    is_true(line, &was, &ended, "refused");
    assert_eq!(records(line), was);
    assert!(!sent(line).contains(&Operation::Create));
    ended.unwrap_err()
}

#[test]
fn common_agility_key_or_create_several() {
    for way in WAYS {
        for (active, version) in [(true, Version::V2_1), (false, Version::V3_0)] {
            let (line, guard) = (line(version), guard());
            line.server.0.lock().unwrap().repeats_names = true;
            let mut both = [(); 2].map(|()| made(&line, &guard, "dek", NAME, active).to_string());
            let why = refused(&line, &guard, *way);
            let KeyError::Several {
                ids, made, message, ..
            } = why
            else {
                panic!("{why:?}")
            };
            let mut ids: Vec<String> = ids.iter().map(Identifier::to_string).collect();
            ids.sort();
            both.sort();
            assert_eq!((&ids[..], made), (&both[..], None));
            assert!(message.contains(&both[0]) && message.contains(&both[1]));
        }
    }
}

/// The two requests that move a name: between them nobody has it.
#[test]
fn common_agility_key_or_create_during_a_migration() {
    for way in WAYS {
        for &version in Version::ALL {
            let (line, guard) = (line(version), guard());
            let old = made(&line, &guard, "dek", NAME, true).to_string();
            guard.set_policy(after());
            // It stops at each request, before the server has it.
            let mut stopped = 0;
            let mut unfinished = 0;
            loop {
                let line = Line::new(FakeServer::new(&[version]));
                let guard = self::guard();
                let old = made(&line, &guard, "dek", NAME, true);
                guard.set_policy(after());
                line.fail(stopped, How::LostBefore);
                for more in 1..20 {
                    line.fail(stopped + more, How::LostBefore);
                }
                let mut client = Client::over(line.clone(), version);
                let migrated = guard.migrate(&mut client, "dek", NAME);
                let is_whole = matches!(&migrated, Ok(Some(it)) if it.problems.is_empty());
                let line = Line::new(std::mem::replace(
                    &mut line.server.0.lock().unwrap(),
                    FakeServer::new(&[]),
                ));
                let was = records(&line);
                let ended = call(*way, &line, &guard);
                is_true(&line, &was, &ended, "during a migration");
                assert_eq!(records(&line), was);
                match ended {
                    Ok(given) => {
                        assert!(!given.created && given.key.to_string() != old.to_string())
                    }
                    Err(KeyError::NotAsRecipe(_)) => {}
                    Err(KeyError::Unfinished(it)) => {
                        unfinished += 1;
                        let first = it.message.find("call migrate again").unwrap();
                        assert!(first < it.message.find("give the name back").unwrap());
                        assert_eq!((it.named, it.waiting.len()), (None, 1));
                        assert_eq!(it.replaced[0].to_string(), old.to_string());
                        // It is so: that ends it, and the name leads to the new key.
                        let mut client = direct(&line);
                        let ended = guard.migrate(&mut client, "dek", NAME).unwrap().unwrap();
                        assert_eq!(ended.problems, []);
                        let given = call(*way, &line, &guard).unwrap();
                        assert_eq!(given.key, ended.created.unique_identifier);
                    }
                    Err(other) => panic!("{other:?}"),
                }
                if is_whole {
                    break;
                }
                stopped += 1;
            }
            assert!(unfinished > 0, "{old}: nothing was found half way");
        }
    }
}

/// A migration that ends while the call looks.
#[test]
fn a_migration_that_ends_meanwhile_gives_its_key() {
    for at in 0..6 {
        let (line, guard) = (line(Version::V2_1), guard());
        let waiting = format!("{NAME}-migrating");
        let key = made(&line, &guard, "dek", &waiting, true);
        let its = key.clone();
        line.between(at, move |server| {
            let mut client = Client::over(server.clone(), Version::V2_1);
            keys::set(&mut client, &its, Attribute::Name(NAME.into()));
        });
        let was = 1;
        let ended = call(Way::Client, &line, &guard);
        assert_eq!(records(&line).len(), was, "{at}: {ended:?}");
        match ended {
            Ok(given) => assert_eq!((given.key, given.created), (key, false)),
            Err(KeyError::Unfinished(_)) | Err(KeyError::NotKnown(_)) => {}
            Err(other) => panic!("{at}: {other:?}"),
        }
    }
}

/// What somebody has with the name and is no key in use.
#[test]
fn what_is_not_a_key_in_use_is_told_and_not_touched() {
    for way in WAYS {
        for &version in Version::ALL {
            // Another recipe, or an older one.
            let (line, guard) = (line(version), guard());
            made(&line, &guard, "other", NAME, true);
            let why = refused(&line, &guard, *way);
            assert!(matches!(why, KeyError::NotAsRecipe(_)), "{why:?}");
            // Pre-Active, and Deactivated.
            for active in [false, true] {
                let line = self::line(version);
                let key = made(&line, &guard, "dek", NAME, active);
                if active {
                    deactivate(&line, &key);
                }
                let why = refused(&line, &guard, *way);
                let KeyError::NotFound(text) = &why else {
                    panic!("{why:?}")
                };
                assert!(text.contains(&key.to_string()) && text.contains("ctivated") == active);
            }
            // Past its Protect Stop Date.
            let line = self::line(version);
            let key = made(&line, &guard, "dek", NAME, true);
            keys::set(&mut direct(&line), &key, Attribute::ProtectStopDate(1000));
            let why = refused(&line, &guard, *way);
            assert!(matches!(why, KeyError::Expired(_)), "{why:?}");
            // Archived; and one that waits for the name.
            for name in [NAME.to_string(), format!("{NAME}-migrating")] {
                let line = self::line(version);
                let key = made(&line, &guard, "dek", &name, true).to_string();
                line.server.0.lock().unwrap().archived.push(key.clone());
                let ended = call(*way, &line, &guard).unwrap_err();
                match &ended {
                    KeyError::NotFound(text) => assert!(name == NAME && text.contains(&key)),
                    KeyError::Unfinished(it) => {
                        assert!(name != NAME && it.waiting[0].to_string() == key);
                    }
                    other => panic!("{other:?}"),
                }
                assert!(!sent(&line).contains(&Operation::Create));
                line.server.0.lock().unwrap().archived.clear();
                assert_eq!(records(&line).len(), 1);
            }
        }
    }
}

/// A server that does not take the mask of the archived objects: one that cannot
/// archive has none, and of another it is not known.
#[test]
fn a_server_that_does_not_list_what_is_archived() {
    for way in WAYS {
        for archives in [true, false] {
            let (line, guard) = (line(Version::V2_1), guard());
            line.server.0.lock().unwrap().refuses_storage = true;
            if archives {
                let archive = |item: &mut ResponseBatchItem| {
                    let value = Value::Enumeration(Enumeration::value(Operation::Archive));
                    let more = Ttlv::new(Tag::Operation, value);
                    item.payload.as_mut().unwrap().insert(0, more);
                };
                line.cut(Operation::Query, 0, How::Changes(Change(archive)));
            }
            let ended = call(*way, &line, &guard);
            let asks = |it: &&Operation| **it == Operation::Query;
            assert_eq!(sent(&line).iter().filter(asks).count(), 1);
            match archives {
                true => assert!(matches!(ended, Err(KeyError::NotKnown(_))), "{ended:?}"),
                false => assert!(ended.unwrap().created),
            }
        }
    }
}

/// What the server hides or garbles is not known, before and after making a key.
#[test]
fn what_the_server_does_not_say_is_not_known() {
    let policy = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt], Sensitive: true, Extractable: false}\n";
    let guard = Guard::new(Policy::from_yaml(policy).unwrap(), Mode::Enforce);
    let tags = [
        Tag::ObjectType,
        Tag::State,
        Tag::Name,
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::CryptographicUsageMask,
        Tag::Sensitive,
        Tag::Extractable,
        Tag::ProtectStopDate,
        Tag::DeactivationDate,
    ];
    for (tag, garbles) in tags.into_iter().flat_map(|tag| [(tag, false), (tag, true)]) {
        let is_date = matches!(tag, Tag::ProtectStopDate | Tag::DeactivationDate);
        if is_date && !garbles {
            continue; // It has none.
        }
        for is_there in [true, false] {
            let line = line(Version::V2_1);
            if is_there {
                made(&line, &guard, "dek", NAME, true);
            }
            let was = records(&line);
            let hide = |on: bool| {
                let mut server = line.server.0.lock().unwrap();
                let tags = if on { vec![tag] } else { Vec::new() };
                match garbles {
                    true => server.garbles = tags,
                    false => server.hides = tags,
                }
            };
            hide(true);
            let ended = call(Way::Client, &line, &guard);
            hide(false);
            let what = format!("{tag:?} {garbles} {is_there}: {ended:?}");
            is_true(&line, &was, &ended, &what);
            match &ended {
                Err(KeyError::NotKnown(_)) => assert!(is_there, "{what}"),
                Err(KeyError::Interrupted(why)) => {
                    assert!(!is_there && !why.may_repeat && why.left[0].sure, "{what}");
                }
                // The date that it does not have is not garbled either.
                Ok(_) => assert!(is_date, "{what}"),
                other => panic!("{what}: {other:?}"),
            }
        }
    }
}

/// What nobody can change is compared, if the server gives it; an *Object Group*,
/// which anybody may have changed, is not.
#[test]
fn what_nobody_can_change_is_compared() {
    use kmipkit::spec::{NistKeyType, ProtectionStorageMask};
    let policy = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256, Protection Storage Mask: [Hardware, On System], NIST Key Type: Symmetric data encryption key, Object Group: secret}\n";
    let guard = Guard::new(Policy::from_yaml(policy).unwrap(), Mode::Enforce);
    let hardware = ProtectionStorageMask::HARDWARE;
    let other = NistKeyType::SymmetricKeyWrappingKey;
    for (its, is_so) in [
        (None, true),
        (Some(Attribute::ObjectGroup("another".into())), true),
        (Some(Attribute::ProtectionStorageMask(hardware)), true),
        (
            Some(Attribute::ProtectionStorageMask(
                ProtectionStorageMask::SOFTWARE,
            )),
            false,
        ),
        (Some(Attribute::NistKeyType(other.into())), false),
    ] {
        let line = line(Version::V2_1);
        // By a policy of before, that asked for less.
        let less = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n";
        let less = Guard::new(Policy::from_yaml(less).unwrap(), Mode::Enforce);
        let key = made(&line, &less, "dek", NAME, true);
        if let Some(its) = its.clone() {
            keys::set(&mut direct(&line), &key, its);
        }
        match call(Way::Client, &line, &guard) {
            Ok(given) => assert!(is_so && given.key == key, "{its:?}"),
            Err(KeyError::NotAsRecipe(why)) => assert!(!is_so && why.contains("says"), "{why}"),
            other => panic!("{its:?}: {other:?}"),
        }
    }
}

/// More than 16 with the name are not looked at, and it is said.
#[test]
fn too_many_with_the_name_are_told() {
    let (line, guard) = (line(Version::V2_1), guard());
    line.server.0.lock().unwrap().repeats_names = true;
    for _ in 0..17 {
        made(&line, &guard, "dek", NAME, false);
    }
    let why = refused(&line, &guard, Way::Client);
    let KeyError::NotKnown(why) = &why else {
        panic!("{why:?}")
    };
    assert!(
        why.contains("16") && why.contains("Take the name away"),
        "{why}"
    );
}

/// A key that the server left *Pre-Active* and did not activate: what to do is said,
/// then and in the calls after.
#[test]
fn a_new_key_that_is_not_activated_is_told() {
    for way in WAYS {
        let (line, guard) = (line(Version::V2_1), guard());
        // Not Active in the Create: a server that leaves its date out.
        line.server.0.lock().unwrap().leaves_pre_active = true;
        line.server.0.lock().unwrap().refuses = vec![Operation::Activate];
        let Err(KeyError::Interrupted(why)) = call(*way, &line, &guard) else {
            panic!("it was given")
        };
        assert_eq!(why.during, Operation::Activate);
        let key = why.left[0].object.as_ref().unwrap().to_string();
        assert!(why.message.contains(&key) && why.message.contains("Pre-Active"));
        let Err(KeyError::NotFound(why)) = call(*way, &line, &guard) else {
            panic!("it was found")
        };
        assert!(why.contains(&key) && why.contains("Pre-Active") && why.contains("activate it"));
    }
}

/// A future that is dropped at each request, before the server has it or once it did
/// it: at most one key, which the next call gives, and nothing else changed.
#[cfg(feature = "tokio")]
#[test]
fn a_future_dropped_at_each_request_leaves_one_key_at_most() {
    use std::task::{Context, Poll, Waker};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    for done in [false, true] {
        for at in 0..9 {
            let (line, guard) = (line(Version::V2_1), guard());
            let waits = Waits(line.clone(), at, done);
            let mut client = kmipkit::aio::Client::over(waits, Version::V2_1);
            client.set_request_hook(guard.hook());
            let mut call_ = Box::pin(guard.key_or_create_async(&mut client, "dek", NAME));
            // The client gives way to others between requests: more than one poll.
            for _ in 0..100 {
                let polled = call_.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                assert!(matches!(polled, Poll::Pending), "{at} {done}: {polled:?}");
            }
            assert_eq!(sent(&line).len(), at + usize::from(done));
            drop(call_);
            let left = records(&line);
            let is_made = at > 5 || at == 5 && done;
            assert_eq!(left.len(), usize::from(is_made), "{at} {done}");
            let given = call(Way::Client, &line, &guard).unwrap();
            assert_eq!(given.created, !is_made, "{at} {done}");
            assert_eq!(records(&line).len(), 1);
        }
    }
}

/// A connection that never answers the request of this number, done or not.
#[cfg(feature = "tokio")]
struct Waits(Line, usize, bool);

#[cfg(feature = "tokio")]
impl kmipkit::aio::AsyncTransport for Waits {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        let waits = sent(&self.0).len() == self.1;
        if waits && !self.2 {
            return Box::pin(std::future::pending());
        }
        let answer = kmipkit::transport::Transport::exchange(&mut self.0, request);
        if waits {
            return Box::pin(std::future::pending());
        }
        let received = answer.map(|ttlv| kmipkit::transport::Received { ttlv, text: None });
        Box::pin(std::future::ready(received))
    }
}

/// What the server answers is of another object, or makes another key.
#[test]
fn what_is_not_as_asked_is_not_given() {
    let guard = guard();
    for way in WAYS {
        // The key it makes is shorter, or its answer names another object.
        for misnames in [false, true] {
            let line = line(Version::V2_1);
            let other = made(&line, &guard, "other", "another", true).to_string();
            let mut server = line.server.0.lock().unwrap();
            match misnames {
                true => server.misnames = Some(Operation::Create),
                false => server.makes_length = Some(192),
            }
            drop(server);
            let was = records(&line);
            let Err(KeyError::Interrupted(why)) = call(*way, &line, &guard) else {
                panic!("it was given")
            };
            assert_eq!(why.during, Operation::GetAttributes);
            assert!(!why.may_repeat && why.left[0].sure);
            let left = why.left[0].object.as_ref().unwrap().to_string();
            assert_eq!(left == other, misnames);
            assert_eq!(
                records(&line)[&other],
                was[&other],
                "not activated, nor another"
            );
        }
        // Get Attributes about another object.
        let line = line(Version::V2_1);
        made(&line, &guard, "dek", NAME, true);
        let another = |item: &mut ResponseBatchItem| {
            let id = item
                .payload
                .iter_mut()
                .flatten()
                .find(|it| it.tag == Tag::UniqueIdentifier);
            id.unwrap().value = Value::TextString("another".into());
        };
        line.fail(1, How::Changes(Change(another)));
        let ended = call(*way, &line, &guard);
        assert!(ended.is_err(), "{ended:?}");
    }
}

/// Refused before anything is sent.
#[test]
fn what_cannot_be_made_is_refused_first() {
    // Of KMIP 3.0.
    let newer = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: ML-KEM-768, Cryptographic Length: 256}\n";
    let pair = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Key Pair\n    attributes: {Cryptographic Algorithm: EC, Cryptographic Length: 256}\n";
    let denied = "format: 1\nname: p\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\nrules:\n  - {rule: none, operations: [Create], field: Name, deny: orders}\n";
    let guards = [pair, denied, newer]
        .map(|policy| Guard::new(Policy::from_yaml(policy).unwrap(), Mode::Enforce));
    for way in WAYS {
        for (number, guard) in guards.iter().enumerate() {
            let line = line(Version::V2_1);
            let Err(KeyError::Client(why)) = call(*way, &line, guard) else {
                panic!("{number}")
            };
            assert!(why.nothing_was_sent(), "{number}: {why:?}");
            assert_eq!(sent(&line), [], "{number}");
        }
    }
}

/// Another makes the key at each point of the call.
#[test]
fn a_key_made_by_another_meanwhile() {
    let policy = guard();
    for way in WAYS {
        for repeats in [false, true] {
            for at in 0..12 {
                let line = line(Version::V2_1);
                line.server.0.lock().unwrap().repeats_names = repeats;
                let guard = policy.clone();
                line.between(at, move |server| {
                    let mut client = Client::over(server.clone(), Version::V2_1);
                    if let Ok(key) = guard.create_key(&mut client, "dek", NAME) {
                        client.activate(&key.unique_identifier).send().unwrap();
                    }
                });
                let ended = call(*way, &line, &policy);
                let now = records(&line);
                match &ended {
                    Ok(given) => {
                        assert!(now.contains_key(&given.key.to_string()));
                        assert!(given.left.is_empty());
                    }
                    Err(KeyError::Several { ids, .. }) => {
                        assert!(repeats && ids.len() == 2 && now.len() == 2, "{ended:?}");
                    }
                    other => panic!("{at} {repeats}: {other:?}"),
                }
                assert!(repeats || now.len() == 1, "{now:?}");
            }
        }
    }
}

/// Two programs, the one stopped at every request of the other and the other way
/// round.
#[test]
fn two_programs_at_once() {
    let guard = guard();
    for repeats in [false, true] {
        for first in 0..10 {
            for second in 0..10 {
                let line = line(Version::V2_1);
                line.server.0.lock().unwrap().repeats_names = repeats;
                let mut both = [(); 2].map(|()| Program::new(&line, &guard));
                for (program, requests) in both.iter_mut().zip([first, second]) {
                    for _ in 0..requests {
                        program.go();
                    }
                }
                let ended = both.map(Program::end);
                let now = records(&line);
                let what = format!("{repeats} {first} {second}: {ended:?}");
                let several =
                    |it: &Result<Given, KeyError>| matches!(it, Err(KeyError::Several { .. }));
                for one in &ended {
                    let is_there = |key: &Identifier| now.contains_key(&key.to_string());
                    match one {
                        Ok(given) => assert!(is_there(&given.key), "{what}"),
                        Err(_) => assert!(several(one) && repeats, "{what}"),
                    }
                }
                match now.len() {
                    1 => assert!(ended.iter().all(Result::is_ok), "{what}"),
                    2 => assert!(repeats && ended.iter().any(several), "{what}"),
                    _ => panic!("{what}"),
                }
            }
        }
    }
}

/// The same a request of each at a time, as every language does it.
#[test]
fn common_agility_key_or_create_at_once() {
    for row in cases::rows("agility_key_or_create_at_once") {
        let (line, guard) = (line(Version::V2_1), guard());
        line.server.0.lock().unwrap().repeats_names = row[0] == "repeats";
        let mut both = [(); 2].map(|()| Program::new(&line, &guard));
        while {
            let [one, other] = &mut both;
            one.go() | other.go()
        } {}
        let ended = both.map(Program::end);
        let there: Vec<String> = records(&line).into_keys().collect();
        if row[0] == "once" {
            let [Ok(one), Ok(other)] = &ended else {
                panic!("{ended:?}")
            };
            assert_eq!(there, [one.key.to_string()]);
            assert_eq!((&one.key, one.created), (&other.key, !other.created));
            assert!(one.left.is_empty() && other.left.is_empty());
            continue;
        }
        let made = ended.map(|ended| {
            let Err(KeyError::Several { ids, made, .. }) = ended else {
                panic!("{ended:?}")
            };
            let mut ids: Vec<String> = ids.iter().map(Identifier::to_string).collect();
            ids.sort();
            assert_eq!(ids, there);
            made.unwrap().object.unwrap().to_string()
        });
        assert!(made[0] != made[1] && made.iter().all(|id| there.contains(id)));
    }
}

/// A *Create* that the server refuses for a reason of its own.
#[test]
fn a_create_that_is_refused_gives_its_reason() {
    for way in WAYS {
        let (line, guard) = (line(Version::V2_1), guard());
        let why = How::Refuses(ResultReason::PermissionDenied, Some(Operation::Create));
        line.cut(Operation::Create, 0, why);
        let ended = call(*way, &line, &guard);
        let Err(KeyError::Client(error)) = &ended else {
            panic!("{ended:?}")
        };
        assert!(error.to_string().contains("Permission Denied"), "{error}");
        assert_eq!(records(&line).len(), 0);
        // The next call makes it.
        assert!(call(*way, &line, &guard).unwrap().created);
    }
}

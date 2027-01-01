//! Rotating a key or a pair in one call (`rotate_key`): each request lost, late or
//! refused, with the synchronous client and the asynchronous one, over TLS.

#[allow(dead_code)] // the bytes of a line
mod cases;
mod certificates;
mod fake;
mod servers;

use std::time::Duration;

use cases::rows;
use certificates::Certificates;
use fake::line::{How, Line};
#[cfg(feature = "tokio")]
use kmipkit::client::Rotating;
use kmipkit::client::{
    CallOptions, Connection, Done, Interrupted, KeyProblemKind, Retry, RotatedKey,
};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    AsynchronousIndicator, CryptographicUsageMask, Enumeration, LinkType, ObjectType, Operation,
    RecommendedCurve, ResultReason, State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind};

/// A client of one of the two kinds, and a synchronous one to look with.
struct Way {
    line: Line,
    look: Client,
    by: By,
}

enum By {
    Client(Box<Client>),
    #[cfg(feature = "tokio")]
    Async(tokio::runtime::Runtime, Box<kmipkit::aio::Client>),
}

impl Way {
    /// Both kinds, each on a server of its own, which fails as `script` says. They would
    /// send a *Re-key* again after an answer that is lost.
    fn each(script: &str, test: impl Fn(&mut Way)) {
        let certificates = Certificates::new();
        let kinds = if cfg!(feature = "tokio") { 2 } else { 1 };
        for kind in 0..kinds {
            let line = Line::script(script);
            let version = line.server.0.lock().unwrap().versions[0];
            let port = servers::serve_line(&certificates, &line);
            let builder = || {
                let again = Retry::times(1).delay(Duration::ZERO);
                Client::builder("localhost")
                    .port(port)
                    .tls(certificates.config())
                    .version(version)
                    .request_hook(line.once_closed())
                    .retry(again.also([Operation::ReKey, Operation::Activate]))
            };
            let by = match kind {
                0 => By::Client(Box::new(builder().connect().unwrap())),
                #[cfg(feature = "tokio")]
                _ => {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let client = runtime.block_on(builder().connect_async()).unwrap();
                    By::Async(runtime, Box::new(client))
                }
                #[cfg(not(feature = "tokio"))]
                _ => unreachable!(),
            };
            let look = builder().connect().unwrap();
            test(&mut Way { line, look, by });
        }
    }

    fn rotate(&mut self, key: impl Into<Identifier>) -> Result<RotatedKey, Error> {
        match &mut self.by {
            By::Client(client) => client.rotate_key(key).send(),
            #[cfg(feature = "tokio")]
            By::Async(runtime, client) => runtime.block_on(client.rotate_key(key).send()),
        }
    }

    fn key(&mut self) -> Identifier {
        self.key_with(|_| {}, true)
    }

    fn key_with(&mut self, more: impl FnOnce(&mut Vec<Attribute>), active: bool) -> Identifier {
        let call = self.look.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
        let call = call.name("rotated");
        let call = if active { call.active() } else { call };
        let call = call.with(|request| more(&mut request.attributes));
        call.send().unwrap().unique_identifier
    }

    fn pair(&mut self) -> [Identifier; 2] {
        let call = (self.look).create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::Sign);
        let call = call.unwrap().name("rotated", "rotated-public").active();
        let pair = call.send().unwrap();
        [
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        ]
    }

    /// The key that a line of the common tests rotates, or its pair, and how.
    fn old_of(&mut self, script: &str) -> (Identifier, Operation) {
        match script.contains("ReKeyKeyPair") {
            true => (self.pair()[0].clone(), Operation::ReKeyKeyPair),
            false => (self.key(), Operation::ReKey),
        }
    }

    fn sent(&self, operation: Operation) -> usize {
        self.line.sent(operation)
    }

    /// How many keys the server has made.
    fn keys(&self) -> usize {
        self.line.server.0.lock().unwrap().count()
    }
}

fn kinds(rotated: &RotatedKey) -> String {
    let kinds = rotated.problems.iter().map(|problem| match problem.kind {
        KeyProblemKind::NameNotMoved => "1",
        KeyProblemKind::NotActive => "2",
        KeyProblemKind::Dates => "3",
        KeyProblemKind::Unread => "4",
        KeyProblemKind::NotAsReplaced => "5",
        _ => "?",
    });
    match kinds.collect::<Vec<_>>().join(",") {
        none if none.is_empty() => "-".into(),
        some => some,
    }
}

fn sure(is: bool) -> &'static str {
    if is { "yes" } else { "no" }
}

fn said(done: &[Done]) -> String {
    let done = done.iter();
    done.map(|done| format!("{}:{}", done.operation.value(), sure(done.sure)))
        .collect::<Vec<_>>()
        .join(",")
}

/// What is left is the new key, or both of a pair, with the names of the old ones.
fn assert_left(of: &Interrupted, operation: Operation) {
    let left = of.left.iter();
    let left: Vec<_> = left
        .map(|left| (left.object_type, left.name.as_deref()))
        .collect();
    let pair = [
        (ObjectType::PrivateKey, Some("rotated")),
        (ObjectType::PublicKey, Some("rotated-public")),
    ];
    match operation {
        Operation::ReKeyKeyPair => assert_eq!(left, pair),
        _ => assert_eq!(left, [(ObjectType::SymmetricKey, Some("rotated"))]),
    }
}

fn interrupted(error: Error) -> Interrupted {
    match error {
        Error::Interrupted(of) => *of,
        other => panic!("{other}"),
    }
}

const ACTIVE: Option<State> = Some(State::Active);

#[test]
fn common_rotate_key_takes_the_place_of_the_old() {
    for row in rows("rotate_key_takes_the_place_of_the_old") {
        Way::each(row[0], |way| {
            let old = way.key();
            let first = way.rotate(&old).unwrap();
            assert_eq!((&first.replaced, kinds(&first).as_str()), (&old, "-"));
            assert_ne!(first.unique_identifier, old);
            let second = way.rotate(Identifier::Name("rotated".into())).unwrap();
            assert_eq!(
                second.replaced.to_string(),
                first.unique_identifier.to_string()
            );
            for rotated in [first, second] {
                assert_eq!((rotated.state, rotated.replaced_state), (ACTIVE, ACTIVE));
                assert_eq!(
                    (rotated.public_key, rotated.replaced_public_key),
                    (None, None)
                );
                assert!(rotated.problems.is_empty(), "{:?}", rotated.problems);
            }
            assert_eq!(way.sent(Operation::ReKey), 2);
        });
    }
}

#[test]
fn common_rotate_key_of_a_pair() {
    for row in rows("rotate_key_of_a_pair") {
        Way::each(row[0], |way| {
            let [private, public] = way.pair();
            let rotated = way.rotate(&private).unwrap();
            assert!(rotated.problems.is_empty(), "{:?}", rotated.problems);
            assert_eq!(rotated.replaced, private);
            let old_public = rotated.replaced_public_key.unwrap();
            assert_eq!(old_public.to_string(), public.to_string());
            let new = [rotated.unique_identifier, rotated.public_key.unwrap()];
            assert!(new[0] != new[1] && !new.contains(&private) && !new.contains(&public));
            let (new, old) = (
                [rotated.state, rotated.public_state],
                [rotated.replaced_state, rotated.replaced_public_state],
            );
            assert_eq!((new, old), ([ACTIVE; 2], [ACTIVE; 2]));
        });
    }
}

#[test]
fn common_rotate_key_says_the_problems() {
    for row in rows("rotate_key_says_the_problems") {
        Way::each(row[0], |way| {
            let old = way.key();
            let rotated = way.rotate(&old).unwrap();
            assert_eq!(kinds(&rotated), row[1], "{row:?}: {:?}", rotated.problems);
            let state = rotated
                .state
                .map_or("-".into(), |it| it.value().to_string());
            assert_eq!(state, row[2], "{row:?}");
            let ids = [&rotated.unique_identifier, &old].map(Identifier::to_string);
            for problem in &rotated.problems {
                let text = problem.to_string();
                assert!(ids.iter().any(|id| text.contains(id)), "{text}");
            }
        });
    }
}

#[test]
fn common_rotate_key_refused_before() {
    for row in rows("rotate_key_refused_before") {
        Way::each("rotates", |way| {
            let key = match row[0] {
                "pre-active" => way.key_with(|_| {}, false),
                "stopped" => way.key_with(|own| own.push(Attribute::ProtectStopDate(1)), true),
                "public" => way.pair()[1].clone(),
                "several" => {
                    way.key();
                    way.key();
                    Identifier::Name("rotated".into())
                }
                "replaced" => way.key(),
                _ => Identifier::Name("nothing".into()),
            };
            let (mut words, mut before) = (row[1].replace('_', " "), 0);
            if row[0] == "replaced" {
                let new = way.rotate(&key).unwrap().unique_identifier;
                (words, before) = (format!("{words} {new}"), 1);
            }
            let error = way.rotate(key).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Refused, "{error}");
            assert!(error.to_string().contains(&words), "{error}");
            assert_eq!(way.sent(Operation::ReKey), before);
            assert_eq!(way.sent(Operation::ReKeyKeyPair), 0);
            // That of a refusal is of a request hook, and there is none.
            assert_eq!(error.hint(), None);
        });
    }
}

#[test]
fn common_rotate_key_without_an_answer() {
    for row in rows("rotate_key_without_an_answer") {
        Way::each(row[0], |way| {
            let (old, operation) = way.old_of(row[0]);
            let error = way.rotate(&old).unwrap_err();
            assert!(!error.nothing_was_sent());
            let of = interrupted(error);
            assert!(!of.may_repeat);
            assert_eq!(of.during.value().to_string(), row[1]);
            assert_eq!(said(&of.done), row[2]);
            assert_eq!(of.done[0].object, Some(old.clone()));
            assert_left(&of, operation);
            for left in &of.left {
                assert_eq!(sure(left.sure), row[3]);
                assert_eq!(sure(left.object.is_some()), row[4]);
                assert_ne!(left.object, Some(old.clone()));
            }
            assert_eq!(way.sent(operation), 1);
        });
    }
}

/// In Rust the future is dropped, and nobody is told: what it had done is what the C
/// library tells.
#[cfg(feature = "tokio")]
#[test]
fn common_rotate_key_cancelled_says_what_was_done() {
    for row in rows("rotate_key_cancelled_says_what_was_done") {
        Way::each(row[0], |way| {
            let (old, operation) = way.old_of(row[0]);
            let (line, By::Async(runtime, client)) = (&way.line, &mut way.by) else {
                return;
            };
            let rotating = Rotating::default();
            assert!(rotating.cancelled().is_none());
            let asked = || line.sent(operation) == 1;
            runtime.block_on(async {
                tokio::select! {
                    ended = client.rotate_key(&old).told(&rotating).send() => panic!("{ended:?}"),
                    () = async {
                        while !asked() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    } => {}
                }
            });
            let error = rotating.cancelled().unwrap();
            assert!(!error.to_string().contains("before it was sent"), "{error}");
            let of = interrupted(error);
            assert_eq!(said(&of.done), row[1]);
            assert_left(&of, operation);
            assert!(of.left.iter().all(|left| !left.sure));
        });
    }
}

/// Whatever request fails and however, the *Re-key* goes once; and if there is no new key
/// the error does not say that there may be, nor the other way round.
#[test]
fn whatever_is_lost_a_key_is_asked_for_once_and_told() {
    for how in [
        How::LostBefore,
        How::LostAfter,
        How::Garbled,
        How::Closes,
        How::Unavailable,
    ] {
        for number in 0..8 {
            Way::each("rotates,PreActive", |way| {
                let old = way.key();
                let before = way.keys();
                way.line.fail(number, how);
                let end = way.rotate(&old);
                let made = way.keys() - before;
                let what = format!("{how:?} at {number}: {end:?}");
                assert!(made <= 1 && way.sent(Operation::ReKey) <= 1, "{what}");
                match end {
                    Ok(rotated) => {
                        assert_eq!(made, 1, "{what}");
                        assert_ne!(rotated.unique_identifier, old);
                        // Nothing that went wrong is silent.
                        let fine = rotated.state == ACTIVE && rotated.replaced_state == ACTIVE;
                        assert!(fine || !rotated.problems.is_empty(), "{what}");
                    }
                    Err(Error::Interrupted(of)) => {
                        assert_eq!(of.left.len(), 1, "{what}");
                        assert!(made == 1 || !of.left[0].sure, "{what}");
                    }
                    Err(_) => assert_eq!(made, 0, "{what}"),
                }
            });
        }
    }
}

/// The connection is closed after the key was read: it is read again on the next one, and
/// what another program did meanwhile counts.
#[test]
fn a_key_is_read_again_on_the_connection_that_replaces_it() {
    Way::each("rotates", |way| {
        let old = way.key();
        way.line.fail(0, How::Closes);
        let reads = way.sent(Operation::GetAttributes);
        let rotated = way.rotate(&old).unwrap();
        assert!(rotated.problems.is_empty(), "{:?}", rotated.problems);
        // Twice before, and once each key after.
        assert_eq!(way.sent(Operation::GetAttributes) - reads, 4);
        assert_eq!(way.sent(Operation::ReKey), 1);
    });
    Way::each("rotates", |way| {
        let old = way.key();
        way.line.fail(0, How::Closes);
        let id = old.to_string();
        way.line.between(1, move |server| {
            server.0.lock().unwrap().change(&id, |_, state| {
                *state = State::Deactivated;
                true
            });
        });
        let error = way.rotate(&old).unwrap_err();
        assert!(error.to_string().contains("is Deactivated"), "{error}");
        assert_eq!(way.sent(Operation::ReKey), 0);
    });
    // Always: it is not sent where nobody looked.
    Way::each("rotates", |way| {
        let old = way.key();
        for number in 0..6 {
            way.line.fail(number, How::Closes);
        }
        let error = way.rotate(&old).unwrap_err();
        assert!(error.is_connection_failure(), "{error:?}");
        assert_eq!(way.sent(Operation::ReKey), 0);
    });
}

/// With a connection for each request the key is read on another one than that which
/// replaces it, as the program asked.
#[test]
fn with_a_connection_for_each_request_it_goes_too() {
    let certificates = Certificates::new();
    let line = Line::script("rotates,PreActive");
    let port = servers::serve_line(&certificates, &line);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .connection(Connection::PerRequest)
        .connect()
        .unwrap();
    let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let old = call.active().send().unwrap().unique_identifier;
    let rotated = client.rotate_key(old).send().unwrap();
    assert_eq!((rotated.state, kinds(&rotated).as_str()), (ACTIVE, "-"));
}

/// A server that refuses the *Re-key* made nothing, and its error is as it came.
#[test]
fn a_refusal_is_the_error_of_the_server() {
    Way::each("rotates,ReKey:Refuses:PermissionDenied", |way| {
        let old = way.key();
        let error = way.rotate(&old).unwrap_err();
        assert!(matches!(error, Error::Server { .. }), "{error:?}");
    });
}

#[test]
fn what_is_of_one_request_and_what_names_no_object_are_refused() {
    Way::each("rotates", |way| {
        let options = CallOptions::new().asynchronous(AsynchronousIndicator::Optional);
        let call = way.look.rotate_key("a").options(options);
        let error = call.send().unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
        let error = way.rotate(Identifier::Index(1)).unwrap_err();
        assert!(error.nothing_was_sent(), "{error:?}");
    });
}

/// Of a pair, both keys are read on one connection, and the *Re-key Key Pair* goes there.
#[test]
fn both_keys_of_a_pair_are_read_where_they_are_replaced() {
    Way::each("rotates", |way| {
        let [private, _] = way.pair();
        way.line.fail(0, How::Closes);
        let id = private.to_string();
        way.line.between(1, move |server| {
            server.0.lock().unwrap().change(&id, |_, state| {
                *state = State::Deactivated;
                true
            });
        });
        let error = way.rotate(&private).unwrap_err();
        assert!(error.to_string().contains("is Deactivated"), "{error}");
        assert_eq!(way.sent(Operation::ReKeyKeyPair), 0);
    });
    Way::each("rotates", |way| {
        let [private, _] = way.pair();
        for number in 0..6 {
            way.line.fail(number, How::Closes);
        }
        let error = way.rotate(&private).unwrap_err();
        assert!(error.is_connection_failure(), "{error:?}");
        assert_eq!(way.sent(Operation::ReKeyKeyPair), 0);
    });
}

/// What is not known of the old key is not known to be right in the new one.
#[test]
fn what_the_server_does_not_say_of_the_old_key_is_told() {
    Way::each("rotates,PreActive", |way| {
        let old = way.key();
        way.line.server.0.lock().unwrap().hides = vec![Tag::CryptographicUsageMask];
        let rotated = way.rotate(&old).unwrap();
        assert_eq!((kinds(&rotated).as_str(), rotated.state), ("4", ACTIVE));
        let text = rotated.problems[0].to_string();
        assert!(
            text.contains("Cryptographic Usage Mask of the replaced key"),
            "{text}"
        );
    });
}

/// Cancelled once both new keys are known, while the first is read.
#[cfg(feature = "tokio")]
#[test]
fn both_new_keys_of_a_pair_are_told_if_it_is_cancelled_after() {
    Way::each("rotates", |way| {
        let [private, _] = way.pair();
        let (line, By::Async(runtime, client)) = (&way.line, &mut way.by) else {
            return;
        };
        let reads = line.sent(Operation::GetAttributes);
        line.fail(3, How::Silent);
        let rotating = Rotating::default();
        runtime.block_on(async {
            tokio::select! {
                ended = client.rotate_key(&private).told(&rotating).send() => panic!("{ended:?}"),
                () = async {
                    while line.sent(Operation::GetAttributes) < reads + 3 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } => {}
            }
        });
        let error = rotating.cancelled().unwrap();
        let text = error.to_string();
        let of = interrupted(error);
        assert_left(&of, Operation::ReKeyKeyPair);
        for left in &of.left {
            assert!(left.sure && left.object != Some(private.clone()));
            assert!(
                text.contains(&left.object.as_ref().unwrap().to_string()),
                "{text}"
            );
        }
    });
}

/// Of a pair, one of whose keys was replaced is not replaced again; and a key that says that
/// it takes its own place was not replaced.
#[test]
fn the_link_of_each_key_is_looked_at_and_one_to_itself_is_none() {
    let linked = |way: &Way, from: &Identifier, to: &str| {
        let link = Link::new(LinkType::ReplacementObjectLink, Identifier::from(to));
        let mut server = way.line.server.0.lock().unwrap();
        server.change(&from.to_string(), |attributes, _| {
            attributes.push(Attribute::Link(link));
            true
        });
    };
    Way::each("rotates", |way| {
        let [private, public] = way.pair();
        linked(way, &public, "another");
        let error = way.rotate(&private).unwrap_err();
        let said = "was already replaced by another";
        assert!(error.to_string().contains(said), "{error}");
        assert_eq!(way.sent(Operation::ReKeyKeyPair), 0);
    });
    Way::each("rotates,ReKey:LateAfter:9", |way| {
        let old = way.key();
        linked(way, &old, &old.to_string());
        // Nor is it the new one of an answer that is lost.
        let of = interrupted(way.rotate(&old).unwrap_err());
        assert!(!of.left[0].sure && of.left[0].object.is_none(), "{of:?}");
        assert_eq!(way.sent(Operation::ReKey), 1);
    });
}

/// Of a pair whose answer was lost, which of the new keys is known.
#[test]
fn the_new_key_that_is_not_known_is_named() {
    for (number, known, text) in [
        (3, [false, true], "the new private key is not known"),
        (4, [true, false], "its public key is not known"),
    ] {
        Way::each("rotates,ReKeyKeyPair:LostAfter", |way| {
            let [private, _] = way.pair();
            way.line
                .fail(number, How::Refuses(ResultReason::PermissionDenied, None));
            let error = way.rotate(&private).unwrap_err();
            assert!(error.to_string().contains(text), "{error}");
            let of = interrupted(error);
            assert_eq!([of.left[0].sure, of.left[1].sure], known);
        });
    }
}

/// What another server has under the identifier of a new key.
type Another = fn(&mut Vec<Attribute>, &mut State);

/// Before the request `number` the key that is made `after` so many others since `old` is,
/// in another server, what `another` says.
fn elsewhere(way: &Way, number: usize, (old, after): (&Identifier, usize), another: Another) {
    let old = old.to_string();
    let (name, last) = old.rsplit_once('-').unwrap();
    let new = format!("{name}-{}", last.parse::<usize>().unwrap() + after);
    way.line.between(number, move |server| {
        server.0.lock().unwrap().change(&new, |attributes, state| {
            another(attributes, state);
            true
        });
    });
}

/// The connection is lost between the look at the new key and its *Activate*: on another one
/// the identifier may be of another key, which is not activated.
#[test]
fn a_new_key_is_looked_at_again_on_the_connection_that_activates_it() {
    let others: [Another; 2] = [
        |attributes, _| {
            attributes.retain(|one| one.tag() != Tag::CryptographicUsageMask);
            attributes.push(Attribute::CryptographicUsageMask(
                CryptographicUsageMask::MAC_GENERATE,
            ));
        },
        // One like it, which was made at another time.
        |attributes, _| {
            attributes.retain(|one| one.tag() != Tag::InitialDate);
            attributes.push(Attribute::InitialDate(1));
        },
    ];
    for another in others {
        Way::each("rotates,PreActive", |way| {
            let old = way.key();
            // The old key, the Re-key and the new one.
            way.line.fail(2, How::Closes);
            elsewhere(way, 3, (&old, 1), another);
            let rotated = way.rotate(&old).unwrap();
            assert_eq!(way.sent(Operation::Activate), 0, "{:?}", rotated.problems);
            assert_eq!(kinds(&rotated), "2", "{:?}", rotated.problems);
            assert_eq!(rotated.state, Some(State::PreActive));
        });
    }
}

/// The link of a pair may be a name, which is looked for where the key was read.
#[test]
fn a_public_key_that_is_linked_by_its_name_is_looked_for_where_the_private_one_was_read() {
    let linked = |way: &Way, private: &Identifier| {
        let link = Identifier::Name("rotated-public".into());
        let mut server = way.line.server.0.lock().unwrap();
        server.change(&private.to_string(), |attributes, _| {
            attributes.retain(|one| one.tag() != Tag::PublicKeyLink);
            attributes.push(Attribute::PublicKeyLink(link));
            true
        });
    };
    Way::each("rotates-3.0", |way| {
        let [private, _] = way.pair();
        linked(way, &private);
        way.line.fail(0, How::Closes);
        let id = private.to_string();
        way.line.between(1, move |server| {
            server.0.lock().unwrap().change(&id, |_, state| {
                *state = State::Deactivated;
                true
            });
        });
        let error = way.rotate(&private).unwrap_err();
        assert!(error.to_string().contains("is Deactivated"), "{error}");
        assert_eq!(way.sent(Operation::ReKeyKeyPair), 0);
    });
}

/// A link that cannot be read may say that the key was replaced; one of another kind, whose
/// object cannot be read, does not.
#[test]
fn a_replacement_link_that_cannot_be_read_is_not_none() {
    for (script, tag) in [
        ("rotates", Tag::Link),
        ("rotates-3.0", Tag::ReplacementObjectLink),
    ] {
        Way::each(script, |way| {
            let old = way.key();
            way.rotate(&old).unwrap();
            way.line.server.0.lock().unwrap().garbles = vec![tag];
            let error = way.rotate(&old).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{error}");
            assert!(
                error.to_string().contains("was already replaced"),
                "{error}"
            );
            assert_eq!(way.sent(Operation::ReKey), 1);
        });
    }
    Way::each("rotates", |way| {
        let old = way.key();
        let kind = LinkType::ParentLink.value();
        let fields = vec![
            Ttlv::new(Tag::LinkType, Value::Enumeration(kind)),
            Ttlv::new(Tag::LinkedObjectIdentifier, Value::Boolean(true)),
        ];
        let mut server = way.line.server.0.lock().unwrap();
        server.change(&old.to_string(), |attributes, _| {
            attributes.push(Attribute::Other(Ttlv::structure(Tag::Link, fields)));
            true
        });
        drop(server);
        assert_eq!(way.rotate(&old).unwrap().state, ACTIVE);
    });
}

/// One that has another name, and did not take the place of this key.
fn of_another(attributes: &mut Vec<Attribute>, _: &mut State) {
    attributes.retain(|one| !matches!(one, Attribute::Name(_) | Attribute::Link(_)));
    attributes.push(Attribute::Name("of-another".into()));
}

/// The connection is lost right after the *Re-key*: on the next one the new key is activated
/// only if it says that it took the place of the old one, or has its names.
#[test]
fn a_new_key_that_is_first_seen_on_another_connection_has_to_be_the_one_that_was_made() {
    Way::each("rotates,PreActive", |way| {
        let old = way.key();
        way.line.fail(1, How::Closes);
        elsewhere(way, 2, (&old, 1), of_another);
        let rotated = way.rotate(&old).unwrap();
        assert_eq!(way.sent(Operation::Activate), 0, "{:?}", rotated.problems);
        assert_eq!(kinds(&rotated), "1,2", "{:?}", rotated.problems);
        assert_eq!(rotated.state, Some(State::PreActive));
    });
    // Another node of the same servers; and one that does not move the name, by the link.
    for (script, problems) in [
        ("rotates,PreActive", "-"),
        ("rotates-3.0,PreActive", "-"),
        ("rotates,PreActive,KeepsNames", "1,1"),
        ("rotates-3.0,PreActive,KeepsNames", "1,1"),
    ] {
        Way::each(script, |way| {
            let old = way.key();
            way.line.fail(1, How::Closes);
            let rotated = way.rotate(&old).unwrap();
            assert_eq!(
                (kinds(&rotated).as_str(), rotated.state),
                (problems, ACTIVE)
            );
        });
    }
    // Of a pair, the public one too, though the private one was found there.
    Way::each("rotates,PreActive", |way| {
        let [private, public] = way.pair();
        way.line.fail(2, How::Closes);
        elsewhere(way, 3, (&public, 2), of_another);
        let rotated = way.rotate(&private).unwrap();
        assert_eq!(way.sent(Operation::Activate), 1, "{:?}", rotated.problems);
        let states = (rotated.state, rotated.public_state);
        assert_eq!(states, (ACTIVE, Some(State::PreActive)));
    });
}

/// Somebody else activated the new key while the connection was lost.
#[test]
fn a_new_key_that_is_active_at_the_second_look_is_not_activated_again() {
    Way::each("rotates,PreActive", |way| {
        let old = way.key();
        way.line.fail(2, How::Closes);
        elsewhere(way, 3, (&old, 1), |_, state| *state = State::Active);
        let rotated = way.rotate(&old).unwrap();
        assert_eq!((kinds(&rotated).as_str(), rotated.state), ("-", ACTIVE));
        assert_eq!(way.sent(Operation::Activate), 0);
    });
}

//! An AES key from a KEM (`encapsulate_aes_key`, `decapsulate_aes_key`): the requests, the
//! same key on both sides, and what is left in the server after every failure, at every
//! request and at every request of the recovery that follows.

mod certificates;
mod fake;
mod servers;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use certificates::Certificates;
use fake::line::{How, Line};
use fake::{FakeServer, Shared, post_quantum};
use kmipkit::client::{CallOptions, ClientBuilder, SharedKey};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    AsynchronousIndicator, BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask,
    Enumeration as _, Mask as _, Operation, ResultReason, State, Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};

const INFORMATION: &[u8] = b"orders, 2027";

fn server() -> FakeServer {
    let mut server = FakeServer::new(Version::ALL);
    server.post_quantum = true;
    // For real where there is what makes it.
    server.pretends_kem = !post_quantum::available();
    server
}

/// An ML-KEM pair: the public key and the private one.
fn pair(client: &mut Client) -> (Identifier, Identifier) {
    let pair = client.create_key_pair_of(CryptographicAlgorithm::MlKem768);
    let pair = pair.unwrap().send().unwrap();
    let ids = (
        pair.public_key_unique_identifier,
        pair.private_key_unique_identifier,
    );
    for id in [&ids.0, &ids.1] {
        client.activate(id).send().unwrap();
    }
    ids
}

/// The names of the flow that are in the server and can be used, and whether each is a key.
fn names(server: &Shared) -> BTreeSet<(String, bool)> {
    let live = server.0.lock().unwrap().live();
    let name = |of: &String| {
        let at = of.find("kmipkit-kem-")?;
        let end = of[at..].find('"').unwrap_or(of.len() - at);
        Some((of[at..at + end].to_string(), of.contains("SymmetricKey")))
    };
    live.iter().filter_map(name).collect()
}

/// The bytes of a key that the server gives out.
fn bytes(client: &mut Client, id: &Identifier) -> Vec<u8> {
    let object = client.get(id).send().unwrap().object;
    object.key_bytes().unwrap().to_vec()
}

fn line(certificates: &Certificates) -> (Line, ClientBuilder) {
    let line = Line::new(server());
    let builder = Client::builder("localhost")
        .port(servers::serve_line(certificates, &line))
        .tls(certificates.config())
        .version(Version::V3_0);
    (line, builder)
}

fn operations(line: &Line) -> Vec<Operation> {
    let sent = std::mem::take(&mut *line.sent.lock().unwrap());
    let of = |message: &RequestMessage| message.batch_items[0].operation.known().unwrap();
    sent.iter().map(of).collect()
}

const GOOD: [Operation; 7] = [
    Operation::Encapsulate,
    Operation::GetAttributes,
    Operation::DeriveKey,
    Operation::GetAttributes,
    // The secret, just before it is taken away.
    Operation::GetAttributes,
    Operation::Deactivate,
    Operation::Destroy,
];

#[test]
fn both_sides_have_the_same_key_and_no_secret_is_left() {
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let mut client = builder.connect().unwrap();
    let (public, private) = pair(&mut client);
    for bits in [128, 192, 256] {
        operations(&line);
        let sent = client
            .encapsulate_aes_key(&public, bits, INFORMATION)
            .send()
            .unwrap();
        assert_eq!(operations(&line), GOOD);
        assert_eq!((sent.encapsulated.len(), &sent.kem_key), (1088, &public));
        assert!(sent.left.is_empty());
        let got = client
            .decapsulate_aes_key(&private, sent.encapsulated.clone(), bits, INFORMATION)
            .send()
            .unwrap();
        let received: Vec<_> = [Operation::Decapsulate].into_iter().chain(GOOD).collect();
        assert_eq!(operations(&line)[1..], received[2..]);
        assert!(got.encapsulated.is_empty() && got.left.is_empty());
        // What one encrypts the other opens.
        let gcm = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Gcm)
            .tag_length(16);
        let message = client
            .encrypt(&sent.key, b"an order")
            .parameters(gcm.clone())
            .iv(vec![7; 12])
            .send()
            .unwrap();
        let opened = client
            .decrypt(&got.key, message.data.unwrap())
            .parameters(gcm)
            .iv(vec![7; 12])
            .tag(message.authenticated_encryption_tag.unwrap())
            .send()
            .unwrap();
        assert_eq!(opened.data.unwrap()[..], b"an order"[..]);
        for key in [&sent.key, &got.key] {
            client.deactivate(key).send().unwrap();
            client.destroy(key).send().unwrap();
        }
        assert!(names(&line.server).is_empty());
    }
    // Another information, another key: it does not say so.
    let sent = client
        .encapsulate_aes_key(&public, 256, INFORMATION)
        .send()
        .unwrap();
    let got = client
        .decapsulate_aes_key(&private, sent.encapsulated, 256, b"invoices")
        .send()
        .unwrap();
    assert_ne!(got.key, sent.key);
}

/// A request: its operation and its payload.
type Asked = (Operation, Vec<Ttlv>);
/// The requests, field by field, over a wire that may change each answer.
type Change = Box<dyn FnMut(Operation, &mut ResponseMessage) + Send>;

#[derive(Clone)]
struct Wire {
    server: Shared,
    sent: Arc<Mutex<Vec<Asked>>>,
    change: Arc<Mutex<Option<Change>>>,
}

impl Transport for Wire {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let item = message.batch_items.into_iter().next().unwrap();
        let operation = item.operation.known().unwrap();
        self.sent.lock().unwrap().push((operation, item.payload));
        let answer = self.server.exchange(request)?;
        let Some(change) = &mut *self.change.lock().unwrap() else {
            return Ok(answer);
        };
        let mut answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        change(operation, &mut answer);
        Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
    }
}

impl Wire {
    fn new() -> (Wire, Client, Identifier, Identifier) {
        let wire = Wire {
            server: Shared(Arc::new(Mutex::new(server()))),
            sent: Arc::default(),
            change: Arc::default(),
        };
        let mut client = Client::over(wire.clone(), Version::V3_0);
        let (public, private) = pair(&mut client);
        wire.sent.lock().unwrap().clear();
        (wire, client, public, private)
    }

    fn change(&self, change: impl FnMut(Operation, &mut ResponseMessage) + Send + 'static) {
        *self.change.lock().unwrap() = Some(Box::new(change));
    }

    fn operations(&self) -> Vec<Operation> {
        let sent = std::mem::take(&mut *self.sent.lock().unwrap());
        sent.into_iter().map(|(operation, _)| operation).collect()
    }
}

/// The attributes that a request gives to what it makes, but its name and its dates.
fn asked(fields: &[Ttlv]) -> Vec<String> {
    let attributes = fields.iter().find(|field| field.tag == Tag::Attributes);
    let Value::Structure(attributes) = &attributes.unwrap().value else {
        panic!("no attributes");
    };
    let dates = [Tag::ActivationDate, Tag::DeactivationDate];
    attributes
        .iter()
        .filter(|of| of.tag != Tag::Name && !dates.iter().any(|date| of.tag == *date))
        .map(|of| format!("{:?} {:?}", of.tag.known().unwrap(), of.value))
        .collect()
}

#[test]
fn the_requests_say_what_was_agreed() {
    let (wire, mut client, public, private) = Wire::new();
    let sent = client.encapsulate_aes_key(&public, 256, INFORMATION);
    let sent = sent.send().unwrap();
    let requests = std::mem::take(&mut *wire.sent.lock().unwrap());
    let secret = asked(&requests[0].1);
    assert_eq!(
        secret,
        [
            "CryptographicUsageMask Integer(512)",
            "Sensitive Boolean(true)",
            "Extractable Boolean(false)"
        ]
    );
    let tags: Vec<_> = (requests[2].1.iter())
        .filter_map(|field| field.tag.known())
        .collect();
    assert_eq!(
        tags,
        [
            Tag::ObjectType,
            Tag::UniqueIdentifier,
            Tag::DerivationMethod,
            Tag::DerivationParameters,
            Tag::Attributes
        ]
    );
    let text = format!("{:?}", requests[2].1);
    assert!(text.contains("DerivationData") && !text.contains("Salt"));
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let key = asked(&requests[2].1);
    assert_eq!(key[1], "CryptographicLength Integer(256)");
    assert_eq!(
        key[2],
        format!("CryptographicUsageMask Integer({})", usage.bits())
    );
    assert_eq!(key[3..], secret[1..]);
    // Without a reason, which is optional.
    assert_eq!(requests[5].0, Operation::Deactivate);
    assert_eq!(requests[5].1.len(), 1);
    let got = client.decapsulate_aes_key(&private, sent.encapsulated, 256, INFORMATION);
    let wraps = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    got.usage(wraps).send().unwrap();
    let requests = std::mem::take(&mut *wire.sent.lock().unwrap());
    assert_eq!(requests[0].0, Operation::Decapsulate);
    assert_eq!(asked(&requests[0].1), secret);
    let usage = format!("CryptographicUsageMask Integer({})", wraps.bits());
    assert!(asked(&requests[2].1).contains(&usage));
}

/// What the flow says is there, and what is there. `late`: something is done after it ended.
fn looks(
    ended: &Result<SharedKey, Error>,
    there: &BTreeSet<(String, bool)>,
    late: bool,
    run: &str,
) {
    let left = match ended {
        Ok(shared) => {
            assert_eq!(there.iter().filter(|(_, key)| *key).count(), 1, "{run}");
            &shared.left
        }
        Err(Error::Interrupted(of)) => {
            assert_eq!(of.may_repeat, of.left.is_empty(), "{run}");
            for left in &of.left {
                // Only what is proved is told by its identifier, and to be destroyed.
                let id = left.object.as_ref().map(ToString::to_string);
                let said = id.or(left.name.clone()).unwrap();
                assert!(of.message.contains(&said), "{run}: {}", of.message);
            }
            let proved = of
                .left
                .iter()
                .any(|left| left.sure && left.object.is_some());
            let destroy = of.message.contains("destroy it");
            assert_eq!(destroy, proved, "{run}: {}", of.message);
            &of.left
        }
        Err(_) => {
            assert!(there.is_empty(), "{run}: {there:?}");
            return;
        }
    };
    let said: Vec<_> = left.iter().map(|left| left.name.clone().unwrap()).collect();
    for (name, key) in there {
        let given = ended.is_ok() && *key;
        assert!(given || said.contains(name), "{run}: {name} is not told");
    }
    for (left, name) in left.iter().zip(&said) {
        let is_there = there.iter().any(|(there, _)| there == name);
        assert!(is_there || !left.sure || late, "{run}: {name} is not there");
    }
}

/// So many requests of the operation at `at` were sent before it.
fn before(sent: &[Operation], at: usize) -> usize {
    sent[..at].iter().filter(|of| **of == sent[at]).count()
}

const FAILURES: [How; 8] = [
    How::LostAfter,
    How::LostBefore,
    How::Refuses(ResultReason::PermissionDenied, None),
    How::Pending,
    // Done when two requests more have come.
    How::LateAfter(2),
    How::Empty,
    How::Garbled,
    How::Refuses(ResultReason::ObjectNotFound, None),
];

/// Every failure at every request, and then every failure at every request that the
/// recovery sends.
#[test]
fn what_is_left_is_said_after_every_failure() {
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let mut client = builder.connect().unwrap();
    let (public, private) = pair(&mut client);
    let sent = client.encapsulate_aes_key(&public, 256, INFORMATION);
    let encapsulated = sent.send().unwrap().encapsulated;
    let mut runs = 0;
    for receives in [false, true] {
        let mut run = |cuts: &[(Operation, usize, How)]| {
            let before = names(&line.server);
            operations(&line);
            for (at, spare, how) in cuts {
                line.cut(*at, *spare, *how);
            }
            let ended = match receives {
                false => client.encapsulate_aes_key(&public, 256, INFORMATION).send(),
                true => client
                    .decapsulate_aes_key(&private, encapsulated.clone(), 256, INFORMATION)
                    .send(),
            };
            line.cuts.lock().unwrap().clear();
            line.settle();
            runs += 1;
            let there = names(&line.server).difference(&before).cloned().collect();
            let late = cuts
                .iter()
                .any(|(.., how)| matches!(how, How::LateAfter(_)));
            looks(&ended, &there, late, &format!("{receives} {cuts:?}"));
            if let (Err(Error::Interrupted(of)), [(.., How::Pending)]) = (&ended, cuts) {
                assert_eq!(of.correlation_value.as_deref(), Some(&[1][..]), "{cuts:?}");
            }
            operations(&line)
        };
        let good = run(&[]);
        assert_eq!(good.len(), GOOD.len());
        for at in 0..good.len() {
            for first in FAILURES {
                let cut = (good[at], before(&good, at), first);
                let after = run(&[cut]);
                assert_eq!(after[..=at], good[..=at], "{cut:?}");
                for next in at + 1..after.len() {
                    // Of the same operation, those that come once the first happened.
                    let skipped = match after[next] == after[at] {
                        true => before(&after, next) - before(&after, at) - 1,
                        false => before(&after, next),
                    };
                    for second in &FAILURES[..5] {
                        run(&[cut, (after[next], skipped, *second)]);
                    }
                }
            }
        }
    }
    assert!(runs > 200, "{runs}");
}

/// The key is good, and the secret could not be destroyed: that is no error.
#[test]
fn a_secret_that_stays_is_told_with_the_key() {
    let (wire, mut client, public, _) = Wire::new();
    wire.server
        .0
        .lock()
        .unwrap()
        .refuses
        .push(Operation::Destroy);
    let shared = client.encapsulate_aes_key(&public, 256, INFORMATION);
    let shared = shared.send().unwrap();
    let [left] = &shared.left[..] else {
        panic!("{:?}", shared.left);
    };
    assert!(left.sure && left.object.is_some() && left.why.contains("Permission Denied"));
    let ends = [
        Operation::GetAttributes,
        Operation::Deactivate,
        Operation::Destroy,
    ];
    assert_eq!(wire.operations()[4..], ends);
}

fn attributes(answer: &mut ResponseMessage) -> &mut Vec<Ttlv> {
    let payload = answer.batch_items[0].payload.as_mut().unwrap();
    let list = payload
        .iter_mut()
        .find(|field| field.tag == Tag::Attributes);
    match &mut list.unwrap().value {
        Value::Structure(list) => list,
        _ => panic!("no attributes"),
    }
}

/// What the server says of what it made is looked at: of the secret (the first *Get
/// Attributes*) and of the key (the second).
#[test]
fn what_was_not_made_as_asked_is_not_given() {
    let changes: [(&str, Tag, Option<Value>, bool); 8] = [
        ("its State is not said", Tag::State, None, true),
        ("Sensitive is not said", Tag::Sensitive, None, true),
        ("Extractable not said", Tag::Extractable, None, true),
        (
            "Extractable true",
            Tag::Extractable,
            Some(Value::Boolean(true)),
            true,
        ),
        (
            "Sensitive is false",
            Tag::Sensitive,
            Some(Value::Boolean(false)),
            true,
        ),
        (
            "clock",
            Tag::State,
            Some(Value::Enumeration(State::Deactivated as u32 + 1)),
            true,
        ),
        // Of somebody else, perhaps: it is not touched.
        ("its name and its type", Tag::Name, None, false),
        ("its name and its type", Tag::ObjectType, None, false),
    ];
    for (why, tag, value, cleaned) in changes {
        for of_the_key in [false, true] {
            let (wire, mut client, public, _) = Wire::new();
            let (mut read, value) = (0, value.clone());
            wire.change(move |operation, answer| {
                if operation != Operation::GetAttributes {
                    return;
                }
                read += 1;
                if (read == 2) == of_the_key && read <= 2 {
                    let list = attributes(answer);
                    list.retain(|of| of.tag != tag);
                    list.extend(value.clone().map(|value| Ttlv::new(tag, value)));
                }
            });
            let ended = client.encapsulate_aes_key(&public, 256, INFORMATION).send();
            let there = names(&wire.server);
            looks(&ended, &there, false, why);
            let text = ended.unwrap_err().to_string();
            assert!(text.contains(why), "{why}: {text}");
            assert_eq!(there.is_empty(), cleaned, "{why} {of_the_key}: {there:?}");
        }
    }
    // The length, the algorithm and the usage, only of the key: also if they are not said.
    for (why, tag, value) in [
        (
            "its bits 128",
            Tag::CryptographicLength,
            Some(Value::Integer(128)),
        ),
        ("its bits not said", Tag::CryptographicLength, None),
        (
            "AES, 256",
            Tag::CryptographicAlgorithm,
            Some(Value::Enumeration(1)),
        ),
        ("algorithm is not said", Tag::CryptographicAlgorithm, None),
        (
            "its usage 0x230",
            Tag::CryptographicUsageMask,
            Some(Value::Integer(0x230)),
        ),
        ("its usage not said", Tag::CryptographicUsageMask, None),
    ] {
        let (wire, mut client, public, _) = Wire::new();
        wire.change(move |operation, answer| {
            if operation == Operation::GetAttributes {
                let list = attributes(answer);
                list.retain(|of| of.tag != tag);
                list.extend(value.clone().map(|value| Ttlv::new(tag, value)));
            }
        });
        let ended = client.encapsulate_aes_key(&public, 256, INFORMATION).send();
        let text = ended.unwrap_err().to_string();
        assert!(text.contains(why), "{why}: {text}");
        assert!(names(&wire.server).is_empty(), "{why}");
    }
}

/// An answer that names an object that was there: it is not destroyed, nor is the program told
/// to do it. What was made is told by its name alone.
#[test]
fn an_object_of_somebody_else_is_not_touched() {
    for at in [Operation::Encapsulate, Operation::DeriveKey] {
        let (wire, mut client, public, _) = Wire::new();
        let other = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name("of somebody else")
            .send();
        let other = other.unwrap().unique_identifier;
        for named in [&other, &public] {
            let before = names(&wire.server);
            let id = named.to_string();
            wire.change(move |operation, answer| {
                if operation == at {
                    let payload = answer.batch_items[0].payload.as_mut().unwrap();
                    payload[0].value = Value::Identifier(id.clone());
                }
            });
            let ended = client.encapsulate_aes_key(&public, 256, INFORMATION).send();
            *wire.change.lock().unwrap() = None;
            let Err(Error::Interrupted(of)) = ended else {
                panic!("{at:?} {ended:?}");
            };
            let [left] = &of.left[..] else {
                panic!("{at:?} {of:?}");
            };
            let there: Vec<_> = names(&wire.server).difference(&before).cloned().collect();
            assert_eq!(
                there[..],
                [(left.name.clone().unwrap(), at == Operation::DeriveKey)]
            );
            assert!(left.object.is_none(), "{at:?} {left:?}");
            assert!(of.message.contains("was not touched"), "{}", of.message);
            let end = "ook for it by its name";
            assert!(of.message.ends_with(end), "{}", of.message);
            assert!(!of.message.contains("destroy it"), "{}", of.message);
            let destroyed = wire.server.0.lock().unwrap().records();
            for id in [&other, &public] {
                let of = format!("{id}: ");
                assert!(!destroyed.iter().any(|record| record.starts_with(&of)));
            }
        }
    }
}

/// Not found is not destroyed: the *Destroy* was lost before it arrived, and the server says
/// that it does not find the secret. And it is sent once, whatever `Retry` says.
#[test]
fn what_is_not_found_is_told_and_nothing_goes_twice() {
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let also = [
        Operation::Destroy,
        Operation::Deactivate,
        Operation::DeriveKey,
    ];
    let retry = kmipkit::client::Retry::times(3).also(also);
    let mut client = builder.retry(retry).connect().unwrap();
    let (public, _) = pair(&mut client);
    operations(&line);
    line.cut(Operation::Destroy, 0, How::LostBefore);
    let not_found = How::Refuses(ResultReason::ObjectNotFound, None);
    line.cut(Operation::GetAttributes, 3, not_found);
    let shared = client.encapsulate_aes_key(&public, 256, INFORMATION);
    let shared = shared.send().unwrap();
    let [left] = &shared.left[..] else {
        panic!("{shared:?}");
    };
    assert!(!left.sure && left.object.is_some(), "{left:?}");
    assert_eq!(names(&line.server).len(), 2);
    let sent = operations(&line);
    let destroys = sent.iter().filter(|sent| **sent == Operation::Destroy);
    assert_eq!(destroys.count(), 1, "{sent:?}");
}

/// The answer of *Deactivate* is lost: the secret is destroyed all the same if it is seen
/// *Deactivated*, and if it is not, nothing is asked for again.
#[test]
fn a_lost_deactivation_does_not_leave_the_secret() {
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let mut client = builder.connect().unwrap();
    let (public, _) = pair(&mut client);
    for (how, left, destroys) in [(How::LostAfter, 0, 1), (How::LostBefore, 1, 0)] {
        let before = names(&line.server);
        operations(&line);
        line.cut(Operation::Deactivate, 0, how);
        let shared = client.encapsulate_aes_key(&public, 256, INFORMATION);
        let shared = shared.send().unwrap();
        assert_eq!(shared.left.len(), left, "{how:?} {shared:?}");
        let there = names(&line.server).difference(&before).count();
        assert_eq!(there, 1 + left, "{how:?}");
        let sent = operations(&line);
        let count = |of| sent.iter().filter(|sent| **sent == of).count();
        let ends = (count(Operation::Deactivate), count(Operation::Destroy));
        assert_eq!(ends, (1, destroys), "{how:?} {sent:?}");
    }
}

/// A server whose clock is behind makes them *Pre-Active*: they are activated once.
#[test]
fn what_is_not_active_yet_is_activated_once() {
    let (wire, mut client, public, _) = Wire::new();
    let mut reads = 0;
    wire.change(move |operation, answer| {
        reads += usize::from(operation == Operation::GetAttributes);
        if operation == Operation::GetAttributes && matches!(reads, 1 | 3) {
            for of in attributes(answer)
                .iter_mut()
                .filter(|of| of.tag == Tag::State)
            {
                of.value = Value::Enumeration(1);
            }
        }
    });
    client
        .encapsulate_aes_key(&public, 256, INFORMATION)
        .send()
        .unwrap();
    let sent = wire.operations();
    let count = |of| sent.iter().filter(|sent| **sent == of).count();
    assert_eq!(
        (count(Operation::Activate), count(Operation::GetAttributes)),
        (2, 5)
    );
}

/// What cannot be is said before anything is sent.
#[test]
fn what_cannot_be_is_refused_before() {
    let (wire, mut client, public, private) = Wire::new();
    let refused = |ended: Result<SharedKey, Error>, why: &str| {
        let error = ended.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{why}: {error:?}");
        assert!(error.to_string().contains(why), "{why}: {error}");
        assert!(error.nothing_was_sent());
    };
    refused(
        client.encapsulate_aes_key(&public, 512, INFORMATION).send(),
        "128, 192 or 256",
    );
    refused(
        client.encapsulate_aes_key(&public, 256, b"").send(),
        "the information is empty",
    );
    let short = client.decapsulate_aes_key(&private, vec![1; 32], 256, INFORMATION);
    refused(short.send(), "768, 1088 or 1568");
    let nothing = CryptographicUsageMask::from_bits(0);
    let useless = client.encapsulate_aes_key(&public, 256, INFORMATION);
    refused(useless.usage(nothing).send(), "may be used for");
    let later = CallOptions::new().asynchronous(AsynchronousIndicator::Optional);
    let later = client
        .encapsulate_aes_key(&public, 256, INFORMATION)
        .options(later);
    refused(later.send(), "several requests");
    let place = client.encapsulate_aes_key(Identifier::placeholder(), 256, INFORMATION);
    refused(place.send(), "");
    for version in [Version::V2_0, Version::V2_1] {
        let mut older = Client::over(wire.clone(), version);
        let name = Identifier::Name("by its name".into());
        for id in [public.clone(), name] {
            refused(older.encapsulate_aes_key(id, 256, INFORMATION).send(), "");
        }
    }
    assert!(wire.operations().is_empty());
}

/// The key is what HKDF gives, which any other client can compute.
#[test]
fn the_key_is_that_of_hkdf() {
    let (wire, mut client, public, _) = Wire::new();
    let secret = Arc::new(Mutex::new(Vec::new()));
    let (kept, server) = (Arc::clone(&secret), wire.server.clone());
    wire.change(move |operation, answer| {
        // Read from the server before it is destroyed.
        if operation == Operation::Encapsulate {
            let payload = answer.batch_items[0].payload.as_ref().unwrap();
            let Value::Identifier(id) = &payload[0].value else {
                panic!("{payload:?}");
            };
            *kept.lock().unwrap() = server.0.lock().unwrap().bytes_of(id);
        }
    });
    let shared = client.encapsulate_aes_key(&public, 256, INFORMATION);
    let shared = shared.send().unwrap();
    let expected = post_quantum::hkdf(&secret.lock().unwrap(), INFORMATION);
    let id = shared.key.to_string();
    assert_eq!(wire.server.0.lock().unwrap().bytes_of(&id), expected);
    // A server that gives it out: it was asked not to, and the fake one does not look.
    assert_eq!(bytes(&mut client, &shared.key), expected);
}

#[cfg(feature = "tokio")]
#[test]
fn the_asynchronous_client_does_the_same() {
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let (public, private) = pair(&mut builder.clone().connect().unwrap());
    operations(&line);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut client = builder.connect_async().await.unwrap();
        let sent = client.encapsulate_aes_key(&public, 256, INFORMATION);
        let sent = sent.send().await.unwrap();
        assert_eq!(operations(&line), GOOD);
        let got = client.decapsulate_aes_key(&private, sent.encapsulated, 256, INFORMATION);
        got.send().await.unwrap();
        for at in GOOD {
            let before = names(&line.server);
            line.cut(at, 0, How::LostAfter);
            let ended = client.encapsulate_aes_key(&public, 256, INFORMATION);
            let ended = ended.send().await;
            let there = names(&line.server).difference(&before).cloned().collect();
            looks(&ended, &there, false, &format!("{at:?}"));
        }
    });
}

/// What is logged as a warning in this process.
#[cfg(feature = "tokio")]
static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[cfg(feature = "tokio")]
struct Warnings;

#[cfg(feature = "tokio")]
impl log::Log for Warnings {
    fn enabled(&self, of: &log::Metadata<'_>) -> bool {
        of.level() == log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            WARNED.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

/// A future that is dropped tells nobody what it had made but the log, by its names: at each
/// request.
#[cfg(feature = "tokio")]
#[test]
fn a_dropped_future_leaves_its_names_in_the_log() {
    log::set_logger(&Warnings).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    let certificates = Certificates::new();
    let (line, builder) = line(&certificates);
    let (public, _) = pair(&mut builder.clone().connect().unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        for (at, spare) in [
            (Operation::Encapsulate, 0),
            (Operation::GetAttributes, 0),
            (Operation::DeriveKey, 0),
            (Operation::GetAttributes, 1),
            (Operation::GetAttributes, 2),
            (Operation::Deactivate, 0),
            (Operation::Destroy, 0),
        ] {
            let mut client = builder.clone().connect_async().await.unwrap();
            let before = names(&line.server);
            operations(&line);
            line.cut(at, spare, How::Holds);
            let mut call = Box::pin(client.encapsulate_aes_key(&public, 256, INFORMATION).send());
            // Until its request is with the server, which holds its answer.
            loop {
                let pause = std::time::Duration::from_millis(1);
                assert!(
                    tokio::time::timeout(pause, &mut call).await.is_err(),
                    "{at:?}"
                );
                let sent = line.sent.lock().unwrap();
                let of = |sent: &&RequestMessage| sent.batch_items[0].operation == at;
                if sent.iter().filter(of).count() > spare {
                    break;
                }
            }
            drop(call);
            // The server ends what it was doing.
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            let warned = WARNED.lock().unwrap().join("\n");
            let there = names(&line.server);
            for (name, _) in there.difference(&before) {
                assert!(warned.contains(name.as_str()), "{at:?} {name}: {warned}");
            }
            assert_ne!(there, before, "{at:?}");
        }
    });
}

// The common tests (`tests/common/cases.txt`).

fn rows(case: &str) -> Vec<Vec<String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/common/cases.txt");
    let all = std::fs::read_to_string(path).unwrap();
    let of = |line: &&str| *line == format!("case {case}");
    let lines = all.lines().skip_while(|line| !of(line)).skip(1);
    lines
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').map(String::from).collect())
        .collect()
}

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim_start_matches('-');
    (0..text.len() / 2)
        .map(|at| u8::from_str_radix(&text[2 * at..][..2], 16).unwrap())
        .collect()
}

fn scripted(certificates: &Certificates, script: &str) -> (Line, ClientBuilder) {
    let line = Line::script(script);
    let version = match script.starts_with("KEM") {
        true => Version::V3_0,
        false => Version::V2_1,
    };
    let builder = Client::builder("localhost")
        .port(servers::serve_line(certificates, &line))
        .tls(certificates.config())
        .version(version);
    (line, builder)
}

/// What one side encrypts the other opens.
macro_rules! talk {
    ($client:expr, $from:expr, $to:expr $(, $await:tt)?) => {{
        let gcm = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Gcm)
            .tag_length(16);
        let said = $client.encrypt($from, b"an order").parameters(gcm.clone());
        let said = said.iv(vec![7; 12]).send()$(.$await)?.unwrap();
        let heard = $client.decrypt($to, said.data.unwrap().to_vec()).parameters(gcm);
        let heard = heard.iv(vec![7; 12]).tag(said.authenticated_encryption_tag.unwrap());
        assert_eq!(heard.send()$(.$await)?.unwrap().data.unwrap()[..], *b"an order");
    }};
}

#[test]
fn common_kem_key_the_same_on_both_sides() {
    let certificates = Certificates::new();
    for row in rows("kem_key_the_same_on_both_sides") {
        let (line, builder) = scripted(&certificates, &row[0]);
        let (bits, information) = (row[1].parse().unwrap(), hex(&row[2]));
        let mut client = builder.clone().connect().unwrap();
        let (public, private) = pair(&mut client);
        let sent = client.encapsulate_aes_key(&public, bits, information.clone());
        let sent = sent.send().unwrap();
        let got =
            client.decapsulate_aes_key(&private, sent.encapsulated, bits, information.clone());
        let got = got.send().unwrap();
        assert!(sent.left.is_empty() && got.left.is_empty() && got.encapsulated.is_empty());
        assert_ne!(sent.key, got.key);
        talk!(client, &sent.key, &got.key);
        assert_eq!(line.sent(Operation::Destroy), 2);
        #[cfg(feature = "tokio")]
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut client = builder.connect_async().await.unwrap();
            let sent = client.encapsulate_aes_key(&public, bits, information.clone());
            let sent = sent.send().await.unwrap();
            let got =
                client.decapsulate_aes_key(&private, sent.encapsulated, bits, information.clone());
            let got = got.send().await.unwrap();
            talk!(client, &sent.key, &got.key, await);
            assert_eq!(line.sent(Operation::Destroy), 4);
        });
    }
}

#[test]
fn common_kem_key_says_what_is_left() {
    let certificates = Certificates::new();
    for row in rows("kem_key_says_what_is_left") {
        let (_line, builder) = scripted(&certificates, &row[0]);
        let mut client = builder.connect().unwrap();
        let (public, _) = pair(&mut client);
        let ended = client.encapsulate_aes_key(&public, 256, INFORMATION).send();
        let left = match (&row[1][..], ended) {
            ("key", Ok(shared)) => shared.left,
            ("error", Err(Error::Interrupted(of))) => {
                assert_eq!(of.may_repeat, of.left.is_empty());
                of.left
            }
            (_, ended) => panic!("{row:?}: {ended:?}"),
        };
        let said: Vec<_> = left
            .iter()
            .map(|left| {
                assert!(left.name.as_ref().unwrap().starts_with("kmipkit-kem-"));
                assert!(left.sure && left.object.is_some() && !left.why.is_empty());
                left.object_type.name().replace(' ', "")
            })
            .collect();
        let expected: Vec<_> = row[2].split(',').filter(|of| *of != "-").collect();
        assert_eq!(said, expected, "{row:?}");
    }
}

#[test]
fn common_kem_key_refused_before_sending() {
    let certificates = Certificates::new();
    for row in rows("kem_key_refused_before_sending") {
        let (line, builder) = scripted(&certificates, &row[0]);
        let (bits, information) = (row[1].parse().unwrap(), hex(&row[2]));
        let mut client = builder.connect().unwrap();
        let encapsulated = vec![0; row[3].parse().unwrap()];
        let sends = client
            .encapsulate_aes_key("key", bits, information.clone())
            .send();
        if row[4] == "both" {
            assert!(sends.unwrap_err().nothing_was_sent(), "{row:?}");
        }
        let for_nothing = client
            .encapsulate_aes_key("key", 256, b"orders")
            .usage(CryptographicUsageMask::empty())
            .send();
        assert!(for_nothing.unwrap_err().nothing_was_sent());
        let receives = client.decapsulate_aes_key("key", encapsulated, bits, information);
        assert!(receives.send().unwrap_err().nothing_was_sent(), "{row:?}");
        assert_eq!(line.sent(Operation::Decapsulate), 0);
    }
}

#[test]
fn common_kem_key_of_fixed_bytes() {
    let certificates = Certificates::new();
    for row in rows("kem_key_of_fixed_bytes") {
        let (_line, builder) = scripted(&certificates, &row[0]);
        let mut client = builder.connect().unwrap();
        let (_, private) = pair(&mut client);
        let (bits, sealed) = (row[1].parse().unwrap(), hex(&row[3]));
        let got = client.decapsulate_aes_key(&private, vec![7; 1088], bits, hex(&row[2]));
        let key = got.send().unwrap().key;
        let gcm = CryptographicParameters::aes_gcm(false);
        let said = client.encrypt(key, b"an order");
        let said = said.parameters(gcm).iv(vec![7; 12]).send().unwrap();
        let mut all = said.data.unwrap().to_vec();
        all.extend(said.authenticated_encryption_tag.unwrap());
        assert_eq!(all, sealed, "{row:?}");
    }
}

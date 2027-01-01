//! What the tests of decision 0040 share: a policy before and after it
//! changed, a guard, and a connection that fails or changes the server at a
//! request of its choice.
#![allow(dead_code)] // each test binary uses a different part

#[path = "../../../kmipkit/tests/fake/mod.rs"]
pub mod fake;

use fake::Shared;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::SetAttributeRequest;
use kmipkit::spec::{Operation, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use kmipkit_agility::{Created, Guard, KeyError, Mode, Policy, Step};

/// Before: `dek` is AES-128 and `signing` ECDSA.
pub fn before() -> Policy {
    policy(1, 128, "ECDSA")
}

/// After: `dek` is AES-256 and `signing` Ed25519.
pub fn after() -> Policy {
    policy(2, 256, "Ed25519")
}

fn policy(serial: u64, length: i32, signature: &str) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: payments
serial: {serial}
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: {length}, Cryptographic Usage Mask: [Encrypt, Decrypt]}}
  other:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 192}}
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {signature}, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  token:
    object_type: Secret Data
    attributes: {{Cryptographic Length: 256}}
"
    ))
    .unwrap()
}

/// Whether it was refused, with a text that `says` that, once the server had
/// been asked something: it does not say that nothing was sent.
pub fn is_refused<T>(result: &Result<T, KeyError>, says: &str) -> bool {
    let Err(KeyError::Client(why @ Error::LaterRequest(_))) = result else {
        return false;
    };
    why.kind() == ErrorKind::Refused && !why.nothing_was_sent() && why.to_string().contains(says)
}

/// 0, 1, 2…: the request to fail at, for a loop that ends once the work gets
/// past it. If it never does, the test fails here instead of never ending.
pub fn turns() -> impl Iterator<Item = usize> {
    (0..100).chain(std::iter::from_fn(|| panic!("still going after 100 turns")))
}

/// Each version of KMIP, and two servers of 3.0 that name their objects by
/// references and take nothing else back; the second writes the links with the
/// name of the object: what goes in the `refers` and the `links_by_name` of the
/// server.
pub fn servers() -> impl Iterator<Item = (Version, (bool, bool))> {
    let each = Version::ALL
        .iter()
        .map(|version| (*version, (false, false)));
    each.chain([
        (Version::V3_0, (true, false)),
        (Version::V3_0, (true, true)),
    ])
}

pub fn set_refers(shared: &Shared, how: (bool, bool)) {
    let mut server = shared.0.lock().unwrap();
    (server.refers, server.links_by_name) = how;
}

/// A client with the guard of [`before`], and its server.
pub fn connected(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(before(), Mode::Enforce);
    let shared = Shared::new(&[version]);
    let mut server = shared.0.lock().unwrap();
    (server.certifies, server.signs) = (true, true);
    drop(server);
    let client = over(&guard, shared.clone(), version);
    (client, shared, guard)
}

pub fn over(guard: &Guard, transport: impl Transport + 'static, version: Version) -> Client {
    let mut client = Client::over(transport, version);
    client.set_request_hook(guard.hook());
    client
}

/// An *Active* key of `recipe` named `name`.
pub fn active(client: &mut Client, guard: &Guard, recipe: &str, name: &str) -> Created {
    let made = guard.create_key(client, recipe, name).unwrap();
    for id in std::iter::once(&made.unique_identifier).chain(&made.public_key) {
        client.activate(id).send().unwrap();
    }
    made
}

/// The operations the server received.
pub fn sent(shared: &Shared) -> Vec<Operation> {
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    items.map(|item| item.operation.known().unwrap()).collect()
}

pub fn read(client: &mut Client, id: &Identifier, tag: Tag) -> Vec<Attribute> {
    let call = client.get_attributes(id).attribute(tag);
    let call = call.unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep);
    let mut attributes = call.send().unwrap().attributes;
    attributes.retain(|attribute| attribute.tag() == tag);
    attributes
}

pub fn names(client: &mut Client, id: &Identifier) -> Vec<String> {
    let names = read(client, id, Tag::Name).into_iter();
    names
        .map(|attribute| match attribute {
            Attribute::Name(name) => name.value,
            other => panic!("{other:?}"),
        })
        .collect()
}

pub fn set(client: &mut Client, id: &Identifier, new_attribute: Attribute) {
    client
        .send(
            &SetAttributeRequest::new(new_attribute)
                .with(|made| made.unique_identifier = Some(id.clone())),
        )
        .unwrap();
}

/// A connection that does something to the server before the request number
/// `turn`, counted from 0.
pub struct At<F>(pub Shared, pub usize, pub F);

impl<F: FnMut(&Shared, usize) + Send> Transport for At<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        (self.2)(&self.0, self.1);
        self.1 += 1;
        self.0.exchange(request)
    }
}

/// A connection that changes the answers of the server: each *Response
/// Payload*, with its number in its message and how many there are.
pub struct Answers<F>(pub Shared, pub F);

impl<F: FnMut(usize, usize, &mut Vec<Ttlv>) + Send> Transport for Answers<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let mut answer = ttlv::decode(&self.0.exchange(request)?).unwrap();
        let Value::Structure(items) = &mut answer.value else {
            panic!("{answer:?}")
        };
        items.retain(|item| item.tag == Tag::ResponseHeader || item.tag == Tag::BatchItem);
        let all = items.len() - 1;
        for (number, item) in items[1..].iter_mut().enumerate() {
            let Value::Structure(fields) = &mut item.value else {
                panic!("{item:?}")
            };
            for field in fields {
                if let (true, Value::Structure(payload)) =
                    (field.tag == Tag::ResponsePayload, &mut field.value)
                {
                    (self.1)(number, all, payload);
                }
            }
        }
        Ok(ttlv::encode(&answer).unwrap())
    }
}

/// A connection lost at the request number `at`, for good: before the server
/// does it, or after, with its answer.
pub struct Lost {
    pub shared: Shared,
    pub at: usize,
    pub done: bool,
}

impl Transport for Lost {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let lost = || transport::Error::Io(std::io::ErrorKind::ConnectionReset.into());
        match self.at {
            0 => {
                if std::mem::take(&mut self.done) {
                    let _ = self.shared.exchange(request);
                }
                Err(lost())
            }
            _ => {
                self.at -= 1;
                self.shared.exchange(request)
            }
        }
    }
}

/// The *Request Payload* of `step`, as another language puts it together.
pub fn payload(step: &Step, version: Version) -> Vec<Ttlv> {
    let id = |tag| {
        let id = step.unique_identifier.clone().unwrap();
        let value = match version {
            Version::V3_0 if step.reference => Value::Reference(id),
            Version::V3_0 => Value::Identifier(id),
            _ => Value::TextString(id),
        };
        Ttlv::new(tag, value)
    };
    let mut fields = match step.operation {
        Operation::Locate | Operation::Create | Operation::CreateKeyPair | Operation::Query => {
            Vec::new()
        }
        Operation::Certify if step.unique_identifier.is_none() => Vec::new(),
        Operation::ReKeyKeyPair if version < Version::V3_0 => {
            vec![id(Tag::PrivateKeyUniqueIdentifier)]
        }
        _ => vec![id(Tag::UniqueIdentifier)],
    };
    if let Some(offset) = step.offset {
        assert_ne!(step.operation, Operation::Certify);
        fields.push(Ttlv::new(Tag::Offset, Value::Interval(offset)));
    }
    let one = |tag, index: usize| Ttlv::structure(tag, vec![step.items[index].clone()]);
    match step.operation {
        Operation::Locate => {
            let numbers = [
                (Tag::MaximumItems, step.maximum_items),
                (Tag::OffsetItems, step.offset_items),
            ];
            // The Storage Status Mask.
            fields.extend(step.fields.clone());
            for (tag, number) in numbers {
                fields.extend(number.map(|number| Ttlv::new(tag, Value::Integer(number))));
            }
            fields.push(Ttlv::structure(Tag::Attributes, step.items.clone()));
        }
        Operation::GetAttributes => fields.extend(step.items.clone()),
        Operation::AddAttribute => fields.push(one(Tag::NewAttribute, 0)),
        Operation::ModifyAttribute => {
            fields.push(one(Tag::CurrentAttribute, 1));
            fields.push(one(Tag::NewAttribute, 0));
        }
        Operation::DeleteAttribute => fields.push(one(Tag::CurrentAttribute, 0)),
        Operation::Create => {
            fields.extend(step.fields.clone()); // the Object Type goes first
            fields.push(Ttlv::structure(Tag::Attributes, step.items.clone()));
        }
        _ => {
            assert_eq!(step.items, []);
            fields.extend(step.fields.clone());
        }
    }
    fields
}

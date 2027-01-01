//! Data in parts (`in_parts`): the requests, field by field; the result, which is that
//! of one request; and every way in which it stops, over a wire that changes or loses
//! the answer that each test says.

mod certificates;
mod fake;
mod servers;

use std::sync::{Arc, Mutex};

use certificates::Certificates;
use fake::line::{How, Line};
use fake::{FakeServer, Shared};
use kmipkit::client::{ClientBuilder, Interrupted, Parts, Retry, Unverified, Verdict};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    AsynchronousIndicator, BlockCipherMode as Mode, CryptographicAlgorithm, HashingAlgorithm,
    Operation, PaddingMethod, ResultReason, ResultStatus, Tag, ValidityIndicator,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};

type Change = Box<dyn FnMut(usize, &mut ResponseMessage) -> bool + Send>;

/// A wire to a server that keeps what it was sent. `change` is told each answer, by its
/// number, and says whether it arrives.
#[derive(Clone)]
struct Wire {
    server: Shared,
    sent: Arc<Mutex<Vec<RequestMessage>>>,
    change: Arc<Mutex<Option<Change>>>,
    named: Option<(Value, Value)>,
}

impl Transport for Wire {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let number = {
            let mut sent = self.sent.lock().unwrap();
            sent.push(message);
            sent.len() - 1
        };
        // The server knows its keys by their identifier: a name is found here.
        let request = match &self.named {
            Some((name, id)) => {
                let mut message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
                for field in &mut message.batch_items[0].payload {
                    if field.tag == Tag::UniqueIdentifier && field.value == *name {
                        field.value = id.clone();
                    }
                }
                ttlv::encode(&message.encode().unwrap()).unwrap()
            }
            None => request.to_vec(),
        };
        let answer = self.server.exchange(&request)?;
        let Some(change) = &mut *self.change.lock().unwrap() else {
            return Ok(answer);
        };
        let mut message = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        if !change(number, &mut message) {
            return Err(transport::Error::Io(std::io::ErrorKind::TimedOut.into()));
        }
        Ok(ttlv::encode(&message.encode().unwrap()).unwrap())
    }
}

impl Wire {
    fn new() -> Wire {
        let mut server = FakeServer::new(Version::ALL);
        (server.computes, server.hashes, server.streams) = (true, true, true);
        Wire {
            server: Shared(Arc::new(Mutex::new(server))),
            sent: Arc::default(),
            change: Arc::default(),
            named: None,
        }
    }

    fn client(&self, version: Version) -> Client {
        Client::over(self.clone(), version)
    }

    fn change(&self, change: impl FnMut(usize, &mut ResponseMessage) -> bool + Send + 'static) {
        self.sent.lock().unwrap().clear();
        *self.change.lock().unwrap() = Some(Box::new(change));
    }

    /// The fields of each request, without the name of the key, and how long the data
    /// of each is.
    fn fields(&self) -> Vec<(Vec<Tag>, Option<usize>)> {
        let sent = std::mem::take(&mut *self.sent.lock().unwrap());
        sent.iter()
            .map(|message| {
                assert_eq!(message.header.asynchronous_indicator, None);
                let fields = &message.batch_items[0].payload;
                let data = fields.iter().find_map(|field| match &field.value {
                    Value::ByteString(data) if field.tag == Tag::Data => Some(data.len()),
                    _ => None,
                });
                let tags = fields.iter().filter_map(|field| field.tag.known());
                (tags.collect(), data)
            })
            .collect()
    }
}

fn field(message: &mut ResponseMessage, tag: Tag) -> Option<&mut Ttlv> {
    let payload = message.batch_items[0].payload.as_mut()?;
    payload.iter_mut().find(|field| field.tag == tag)
}

fn put(message: &mut ResponseMessage, tag: Tag, value: Value) {
    let payload = message.batch_items[0].payload.as_mut().unwrap();
    payload.retain(|field| field.tag != tag);
    payload.push(Ttlv::new(tag, value));
}

fn take(message: &mut ResponseMessage, tag: Tag) {
    let payload = message.batch_items[0].payload.as_mut().unwrap();
    payload.retain(|field| field.tag != tag);
}

const DATA: &[u8] = b"what is long enough to go in as many parts as a test asks for, or in one";

/// The data in so many parts, with one of nothing at the beginning, in the middle and at
/// the end.
fn split(parts: usize) -> Vec<&'static [u8]> {
    let mut all: Vec<&[u8]> = match parts {
        0 => Vec::new(),
        parts => DATA.chunks(DATA.len().div_ceil(parts)).collect(),
    };
    all.insert(all.len() / 2, b"");
    all.insert(0, b"");
    all.push(b"");
    all
}

fn whole(parts: usize) -> &'static [u8] {
    if parts == 0 { b"" } else { DATA }
}

fn cbc() -> CryptographicParameters {
    CryptographicParameters::new()
        .block_cipher_mode(Mode::Cbc)
        .padding_method(PaddingMethod::Pkcs5)
}

fn gcm() -> CryptographicParameters {
    CryptographicParameters::new()
        .block_cipher_mode(Mode::Gcm)
        .tag_length(16)
}

fn rsa() -> CryptographicParameters {
    CryptographicParameters::new()
        .padding_method(PaddingMethod::Pkcs1V1_5)
        .hashing_algorithm(HashingAlgorithm::Sha256)
        .digital_signature_algorithm(
            kmipkit::spec::DigitalSignatureAlgorithm::Sha256WithRsaEncryption,
        )
}

fn sha256() -> CryptographicParameters {
    CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256)
}

fn aes(client: &mut Client) -> Identifier {
    let made = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    made.unique_identifier
}

fn hmac(client: &mut Client) -> Identifier {
    let made = client
        .create_hmac_key(HashingAlgorithm::Sha256, 256)
        .unwrap();
    let made = made.send().unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    made.unique_identifier
}

fn interrupted<T>(ended: Result<T, Error>) -> Box<Interrupted> {
    match ended {
        Err(Error::Interrupted(of)) => {
            assert!(of.left.is_empty() && of.may_repeat && of.done.len() == 1);
            assert_eq!(of.during, of.done[0].operation);
            of
        }
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("it ended well"),
    }
}

/// The tags of the requests of a stream of `parts`, whose first has `first` and the rest
/// `then`, both after the data.
fn requests(parts: usize, before: &[Tag], first: &[Tag], rest: &[Tag]) -> Vec<Vec<Tag>> {
    let with = |before: &[Tag], after: &[&[Tag]]| {
        let mut all = before.to_vec();
        all.push(Tag::Data);
        after.iter().for_each(|tags| all.extend_from_slice(tags));
        all
    };
    let value = &[Tag::CorrelationValue][..];
    match parts {
        0 | 1 => vec![with(before, &[first])],
        parts => (0..parts)
            .map(|part| match part {
                0 => with(before, &[first, &[Tag::InitIndicator]]),
                part if part + 1 == parts => with(rest, &[value, &[Tag::FinalIndicator]]),
                _ => with(rest, &[value]),
            })
            .collect(),
    }
}

/// Adds the data in parts, some of it given to the call, and finishes.
macro_rules! in_parts {
    ($call:expr, $parts:expr, |$piece:ident| $each:expr) => {{
        let mut parts = $call.in_parts().unwrap();
        for part in split($parts) {
            let $piece = parts.add(part).unwrap();
            let _ = $each;
        }
        parts.finish().unwrap()
    }};
}

fn sorted(mut tags: Vec<Tag>) -> Vec<Tag> {
    tags.sort_by_key(|tag| format!("{tag:?}"));
    tags
}

fn looks(wire: &Wire, parts: usize, expected: Vec<Vec<Tag>>) {
    let sent = wire.fields();
    let lengths: usize = sent.iter().map(|(_, data)| data.unwrap()).sum();
    assert_eq!(lengths, whole(parts).len(), "{parts}");
    let sent: Vec<_> = sent.into_iter().map(|(tags, _)| sorted(tags)).collect();
    let expected: Vec<_> = expected.into_iter().map(sorted).collect();
    assert_eq!(sent, expected, "{parts}");
}

/// Each operation, in each version, with none, one, two and five parts: the requests
/// have the fields that KMIP asks for in each, and the result is that of one request.
#[test]
fn the_parts_give_what_one_request_gives() {
    let id = Tag::UniqueIdentifier;
    let parameters = Tag::CryptographicParameters;
    for &version in Version::ALL {
        for parts in [0, 1, 2, 5] {
            let wire = Wire::new();
            let mut client = wire.client(version);
            let (key, mac_key) = (aes(&mut client), hmac(&mut client));
            let one = [id];
            let two = [id, parameters];
            // Encrypt and Decrypt, with a tag and without.
            for (cipher, tagged) in [(cbc(), false), (gcm(), true)] {
                let iv = vec![7; if tagged { 12 } else { 16 }];
                let once = client
                    .encrypt(&key, whole(parts))
                    .parameters(cipher.clone())
                    .iv(iv.clone());
                let once = once.send().unwrap();
                wire.fields();
                let call = client
                    .encrypt(&key, b"")
                    .parameters(cipher.clone())
                    .iv(iv.clone());
                let mut ciphertext = Vec::new();
                let end = in_parts!(call, parts, |piece| ciphertext.extend(piece));
                looks(
                    &wire,
                    parts,
                    requests(parts, &two, &[Tag::IvCounterNonce], &one),
                );
                ciphertext.extend_from_slice(end.data.as_deref().map_or(&[], |data| data));
                assert_eq!(ciphertext, once.data.unwrap().to_vec(), "{version} {parts}");
                assert_eq!(
                    end.authenticated_encryption_tag,
                    once.authenticated_encryption_tag
                );
                // The IV that was given is told too: all that opens it is together.
                assert_eq!(end.iv_counter_nonce, Some(iv.clone()));

                let mut call = client
                    .decrypt(&key, b"")
                    .parameters(cipher.clone())
                    .iv(iv.clone());
                let mut first = vec![Tag::IvCounterNonce];
                if let Some(tag) = &end.authenticated_encryption_tag {
                    call = call.tag(tag.clone());
                    first.push(Tag::AuthenticatedEncryptionTag);
                }
                let mut opened = Vec::new();
                let mut stream = call.in_parts().unwrap();
                let chunk = ciphertext.len().div_ceil(parts.max(1)).max(1);
                let mut count = 0;
                for part in ciphertext.chunks(chunk) {
                    opened.extend_from_slice(stream.add(part).unwrap().unverified_bytes());
                    count += 1;
                }
                let end = stream.finish().unwrap();
                opened.extend_from_slice(end.data.as_deref().map_or(&[], |data| data));
                assert_eq!(opened, whole(parts));
                let sent: Vec<_> = wire.fields();
                let expected = requests(count, &two, &first, &one);
                let sent: Vec<_> = sent.into_iter().map(|(tags, _)| sorted(tags)).collect();
                assert_eq!(sent, expected.into_iter().map(sorted).collect::<Vec<_>>());
            }
            // MAC, MAC Verify and Hash.
            let once = client.mac(&mac_key, whole(parts)).send().unwrap();
            let once = once.mac_data.unwrap();
            wire.fields();
            let end = in_parts!(client.mac(&mac_key, b""), parts, |none| none);
            assert_eq!(end.mac_data.as_ref(), Some(&once));
            looks(&wire, parts, requests(parts, &one, &[], &one));
            let call = client.mac_verify(&mac_key, b"", once);
            let end = in_parts!(call, parts, |none| none);
            assert_eq!(
                end.validity_indicator,
                Some(ValidityIndicator::Valid.into())
            );
            looks(&wire, parts, requests(parts, &one, &[Tag::MacData], &one));
            let end = in_parts!(client.hash(sha256(), b""), parts, |none| none);
            let digest = openssl::sha::sha256(whole(parts));
            assert_eq!(end.data.unwrap()[..], digest);
            looks(
                &wire,
                parts,
                requests(parts, &[parameters], &[], &[parameters]),
            );
        }
    }
}

/// Sign and Signature Verify, with a key pair.
#[test]
fn a_signature_of_parts_is_of_the_whole() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
        .unwrap();
    let pair = pair.send().unwrap();
    for id in [
        &pair.private_key_unique_identifier,
        &pair.public_key_unique_identifier,
    ] {
        client.activate(id).send().unwrap();
    }
    wire.fields();
    for parts in [1, 2, 5] {
        let call = client
            .sign(&pair.private_key_unique_identifier, b"")
            .parameters(rsa());
        let signature = in_parts!(call, parts, |none| none).signature_data.unwrap();
        let two = [Tag::UniqueIdentifier, Tag::CryptographicParameters];
        looks(&wire, parts, requests(parts, &two, &[], &two[..1]));
        for (data, valid) in [
            (DATA, ValidityIndicator::Valid),
            (b"no", ValidityIndicator::Invalid),
        ] {
            let public = &pair.public_key_unique_identifier;
            // What the call has is the first part.
            let (begins, rest) = data.split_at(1);
            let mut stream = client
                .signature_verify(public, begins, signature.clone())
                .parameters(rsa())
                .in_parts()
                .unwrap();
            stream.add(rest).unwrap();
            let end = stream.finish().unwrap();
            assert_eq!(end.validity_indicator, Some(valid.into()));
            looks_two(&wire);
        }
    }
}

fn looks_two(wire: &Wire) {
    let sent = wire.fields();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].0.contains(&Tag::SignatureData) && !sent[1].0.contains(&Tag::SignatureData));
    assert_eq!(sent[0].1, Some(1));
}

/// A key named by its *Name* goes by it in the first request alone: the name may pass to
/// another key, and the rest go by the identifier that the first answer said.
#[test]
fn a_key_by_its_name_is_the_same_until_the_end() {
    let mut wire = Wire::new();
    let key = aes(&mut wire.client(Version::V3_0));
    let named = |id: &Identifier| {
        let request = kmipkit::protocol::operations::ActivateRequest::default()
            .with(|made| made.unique_identifier = Some(id.clone()));
        let fields = kmipkit::protocol::operations::Payload::encode(&request, Version::V3_0);
        fields.unwrap()[0].value.clone()
    };
    let name = Identifier::Name("backups".into());
    wire.named = Some((named(&name), named(&key)));
    wire.sent.lock().unwrap().clear();
    let mut client = wire.client(Version::V3_0);
    let mut stream = client
        .encrypt(name.clone(), b"")
        .parameters(cbc())
        .iv(vec![7; 16])
        .in_parts()
        .unwrap();
    for _ in 0..3 {
        let _ = stream.add(&DATA[..32]).unwrap();
    }
    stream.finish().unwrap();
    let sent = wire.sent.lock().unwrap();
    let ids: Vec<_> = (sent.iter())
        .map(|message| message.batch_items[0].payload[0].value.clone())
        .collect();
    assert_eq!(ids, [named(&name), named(&key), named(&key)]);
}

/// What the stream says when an answer is not as it has to be, or does not come.
#[test]
fn every_answer_is_looked_at() {
    // The request whose answer changes, of three; what changes; and what is said.
    let cases: Vec<(&str, usize, Change, &str)> = vec![
        ("lost", 0, Box::new(|_, _| false), "did not answer in time"),
        ("lost", 1, Box::new(|_, _| false), "did not answer in time"),
        ("lost", 2, Box::new(|_, _| false), "did not answer in time"),
        (
            "no value",
            0,
            Box::new(|_, answer| without(answer, Tag::CorrelationValue)),
            "does not take data in parts",
        ),
        (
            "an empty value",
            0,
            Box::new(move |_, answer| {
                put(answer, Tag::CorrelationValue, Value::ByteString(vec![]));
                true
            }),
            "does not take data in parts",
        ),
        (
            "a tag before the end",
            1,
            Box::new(move |_, answer| {
                let tag = Value::ByteString(vec![1; 16]);
                put(answer, Tag::AuthenticatedEncryptionTag, tag);
                true
            }),
            "before the end",
        ),
        (
            "no tag",
            2,
            Box::new(|_, answer| without(answer, Tag::AuthenticatedEncryptionTag)),
            "has no Authenticated Encryption Tag",
        ),
        (
            "a short tag",
            2,
            Box::new(move |_, answer| {
                put(
                    answer,
                    Tag::AuthenticatedEncryptionTag,
                    Value::ByteString(vec![1; 12]),
                );
                true
            }),
            "has 12 bytes, not 16",
        ),
        (
            "another IV",
            1,
            Box::new(move |_, answer| {
                put(answer, Tag::IvCounterNonce, Value::ByteString(vec![9; 12]));
                true
            }),
            "IV is another",
        ),
        (
            "a byte less",
            1,
            Box::new(move |_, answer| {
                put(answer, Tag::Data, Value::ByteString(vec![1]));
                true
            }),
            "came out",
        ),
    ];
    for (said, at, mut change, why) in cases {
        let wire = Wire::new();
        let mut client = wire.client(Version::V2_1);
        let key = aes(&mut client);
        wire.change(move |number, answer| number != at || change(number, answer));
        let mut stream = client
            .encrypt(&key, b"")
            .parameters(gcm())
            .iv(vec![7; 12])
            .in_parts()
            .unwrap();
        let mut ended = Ok(());
        for part in DATA.chunks(DATA.len().div_ceil(3)) {
            ended = stream.add(part).map(drop);
            if ended.is_err() {
                break;
            }
        }
        // Closed: nothing more is sent.
        let error = match ended {
            Ok(()) => stream.finish().map(drop),
            Err(error) => {
                let sent = wire.sent.lock().unwrap().len();
                for after in [stream.add(b"more").map(drop), stream.finish().map(drop)] {
                    let after = after.unwrap_err();
                    assert!(matches!(after, Error::Closed), "{after:?}");
                    assert_eq!(after.kind(), ErrorKind::Configuration);
                    assert!(after.nothing_was_sent());
                }
                assert_eq!(wire.sent.lock().unwrap().len(), sent);
                Err(error)
            }
        };
        let of = interrupted(error);
        assert_eq!(of.done[0].object.as_ref(), Some(&key), "{said}");
        // Of the first that is lost, nobody knows.
        assert_eq!(of.done[0].sure, (said, at) != ("lost", 0), "{said}");
        let text = Error::Interrupted(of).to_string();
        assert!(
            text.contains(why) && text.contains("begin again"),
            "{said}: {text}"
        );
    }
}

/// Takes a field away, which was there.
fn without(answer: &mut ResponseMessage, tag: Tag) -> bool {
    assert!(field(answer, tag).is_some());
    take(answer, tag);
    true
}

/// The results of the others are never missing at the end, nor there before it.
#[test]
fn a_result_is_at_the_end_and_never_missing() {
    let results = [
        (Operation::Hash, Tag::Data),
        (Operation::Mac, Tag::MacData),
        (Operation::MacVerify, Tag::ValidityIndicator),
    ];
    for (operation, tag) in results {
        for early in [true, false] {
            let wire = Wire::new();
            let mut client = wire.client(Version::V2_1);
            let key = hmac(&mut client);
            wire.change(move |number, answer| {
                match (number, early) {
                    (0, true) if tag == Tag::ValidityIndicator => {
                        put(answer, tag, Value::Enumeration(1))
                    }
                    (0, true) => put(answer, tag, Value::ByteString(vec![1])),
                    (1, false) => take(answer, tag),
                    _ => {}
                }
                true
            });
            macro_rules! ended {
                ($call:expr) => {{
                    let mut stream = $call.in_parts().unwrap();
                    stream.add(b"one").unwrap();
                    match stream.add(b"two") {
                        Ok(()) => stream.finish().map(drop),
                        Err(error) => Err(error),
                    }
                }};
            }
            let ended = match operation {
                Operation::Hash => ended!(client.hash(sha256(), b"")),
                Operation::Mac => ended!(client.mac(&key, b"")),
                _ => ended!(client.mac_verify(&key, b"", vec![1])),
            };
            let of = interrupted(ended);
            let why = if early {
                "before the end"
            } else {
                "the last has no"
            };
            assert!(of.error.to_string().contains(why), "{of:?}");
        }
    }
    // A digest that is not as long as its hash.
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    wire.change(|_, answer| {
        put(answer, Tag::Data, Value::ByteString(vec![1; 20]));
        true
    });
    let ended = client.hash(sha256(), b"x").in_parts().unwrap().finish();
    assert!(
        interrupted(ended)
            .error
            .to_string()
            .contains("20 bytes, not 32")
    );
}

/// A server that gives plaintext before it looks at the tag, and then refuses it.
#[test]
fn plaintext_that_came_before_a_wrong_tag_is_not_whole() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let key = aes(&mut client);
    let once = client.encrypt(&key, DATA).parameters(gcm()).iv(vec![7; 12]);
    let ciphertext = once.send().unwrap().data.unwrap();
    wire.change(|number, answer| {
        if number == 0 {
            put(answer, Tag::Data, Value::ByteString(DATA[..32].to_vec()));
        }
        true
    });
    let call = client.decrypt(&key, b"").parameters(gcm()).iv(vec![7; 12]);
    let mut parts = call.tag(vec![0; 16]).in_parts().unwrap();
    assert!(
        parts
            .add(&ciphertext[..32])
            .unwrap()
            .unverified_bytes()
            .is_empty()
    );
    let early = parts.add(&ciphertext[32..]).unwrap();
    assert_eq!(early.unverified_bytes(), &DATA[..32]);
    let of = interrupted(parts.finish());
    let reason = Some(ResultReason::CryptographicFailure.into());
    assert!(
        matches!(*of.error, Error::Server { reason: found, .. } if found == reason),
        "{of:?}"
    );
}

/// What the server refuses at the beginning is its error, as in one request; later, the
/// stream stopped.
#[test]
fn a_refusal_is_plain_only_if_nothing_was_done() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let key = hmac(&mut client);
    wire.change(|_, answer| {
        let item = &mut answer.batch_items[0];
        item.result_status = ResultStatus::OperationFailed.into();
        item.result_reason = Some(ResultReason::PermissionDenied.into());
        item.payload = None;
        true
    });
    let mut stream = client.mac(&key, b"").in_parts().unwrap();
    stream.add(b"one").unwrap();
    let refused = stream.add(b"two").unwrap_err();
    assert!(matches!(refused, Error::Server { .. }), "{refused:?}");
    assert!(matches!(stream.add(b"three"), Err(Error::Closed)));
    *wire.change.lock().unwrap() = None;
    let mut stream = client.mac(&key, b"").in_parts().unwrap();
    stream.add(b"one").unwrap();
    stream.add(b"two").unwrap();
    wire.server.0.lock().unwrap().forget_streams();
    let of = interrupted(stream.finish());
    assert!(of.done[0].sure);
    let reason = Some(ResultReason::InvalidCorrelationValue.into());
    assert!(matches!(*of.error, Error::Server { reason: found, .. } if found == reason));
}

/// Whatever the retry says, no part goes twice, not even the only one.
#[test]
fn no_part_is_sent_again() {
    let certificates = Certificates::new();
    let mut server = FakeServer::new(&[Version::V2_1]);
    (server.computes, server.streams) = (true, true);
    let line = Line::new(server);
    let mut client = Client::builder("localhost")
        .port(servers::serve_line(&certificates, &line))
        .tls(certificates.config())
        .version(Version::V2_1)
        .retry(Retry::times(3).also([Operation::Encrypt]))
        .connect()
        .unwrap();
    let key = aes(&mut client);
    for (lost, sent) in [(0, 1), (1, 2), (2, 3)] {
        let before = line.sent(Operation::Encrypt);
        line.cut(Operation::Encrypt, lost, How::LostAfter);
        let mut stream = client
            .encrypt(&key, b"")
            .parameters(cbc())
            .iv(vec![7; 16])
            .in_parts()
            .unwrap();
        // One in all; or three.
        let parts = if lost == 0 { 1 } else { 3 };
        let ended = (DATA.chunks(DATA.len().div_ceil(parts)))
            .try_for_each(|part| stream.add(part).map(drop))
            .and_then(|()| stream.finish().map(drop));
        assert_eq!(interrupted(ended).done[0].sure, lost > 0);
        assert_eq!(line.sent(Operation::Encrypt) - before, sent);
    }
}

/// What cannot go in parts is said before anything is sent.
#[test]
fn what_has_no_parts_is_refused_before() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let new = CryptographicParameters::new;
    let refused = |ended: Result<(), Error>, why: &str| {
        let error = ended.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{error:?}");
        assert!(error.to_string().contains(why), "{why}: {error}");
        assert!(error.nothing_was_sent());
    };
    let iv = || vec![7; 12];
    for (parameters, why) in [
        (None, "Block Cipher Mode has to be said"),
        (Some(new()), "Block Cipher Mode has to be said"),
        (
            Some(new().block_cipher_mode(Mode::Ccm).tag_length(16)),
            "CCM",
        ),
        (
            Some(new().block_cipher_mode(Mode::Gcm)),
            "Tag Length has to be said",
        ),
        (
            Some(new().block_cipher_mode(Mode::NISTKeyWrap)),
            "not of a stream",
        ),
        (Some(new().block_cipher_mode(Mode::Cmac)), "not of a stream"),
        (
            Some(new().cryptographic_algorithm(CryptographicAlgorithm::Rsa)),
            "does not take data in parts",
        ),
    ] {
        let mut call = client.encrypt("key", b"").iv(iv());
        if let Some(parameters) = parameters {
            call = call.parameters(parameters);
        }
        refused(call.in_parts().map(drop), why);
    }
    let encrypt = client.encrypt("key", b"").parameters(gcm());
    refused(encrypt.in_parts().map(drop), "needs an IV");
    let decrypt = client.decrypt("key", b"").parameters(gcm()).iv(iv());
    refused(decrypt.in_parts().map(drop), "without it nothing says");
    let decrypt = client
        .decrypt("key", b"")
        .parameters(gcm())
        .iv(iv())
        .tag(vec![1; 12]);
    refused(decrypt.in_parts().map(drop), "12 bytes");
    let decrypt = client
        .decrypt("key", b"")
        .parameters(cbc())
        .iv(iv())
        .tag(vec![1; 16]);
    refused(decrypt.in_parts().map(drop), "has none");
    let sign = client.sign("key", b"").digested_data(vec![1; 32]);
    refused(sign.in_parts().map(drop), "a digest has no parts");
    let mac = client.mac("key", b"").first_part();
    refused(mac.in_parts().map(drop), "their own indicators");
    let mac = client
        .mac("key", b"")
        .asynchronous(AsynchronousIndicator::Optional);
    refused(mac.in_parts().map(drop), "a call of several requests");
    refused(
        client
            .mac(Identifier::placeholder(), b"")
            .in_parts()
            .map(drop),
        "",
    );
    assert!(wire.sent.lock().unwrap().is_empty());
}

/// Plaintext that nobody verified says that it is, and shows nothing.
#[test]
fn what_is_not_verified_does_not_show_itself() {
    let unverified = Unverified::default();
    assert_eq!(format!("{unverified:?}"), "<unverified>");
    assert!(unverified.unverified_bytes().is_empty());
}

/// A file in parts, and one that cannot be read.
#[test]
fn a_file_goes_in_parts() {
    let folder = std::env::temp_dir().join(format!("kmipkit-parts-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("data");
    std::fs::write(&path, DATA).unwrap();
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let digest = |stream: Parts<'_, _>, path| stream.file(path);
    let stream = client.hash(sha256(), b"").in_parts().unwrap();
    let whole = digest(stream.part_size(16), &path).unwrap();
    assert_eq!(whole.data.unwrap()[..], openssl::sha::sha256(DATA));
    assert_eq!(wire.fields().len(), DATA.len().div_ceil(16));
    let stream = client.hash(sha256(), b"").in_parts().unwrap();
    digest(stream.part_size(0), &path).unwrap();
    assert_eq!(
        wire.fields().len(),
        1,
        "0 is the size there is if none is said"
    );
    for (size, path, why) in [
        (16, &folder.join("none"), "cannot be read"),
        (15, &path, "from 16"),
    ] {
        let stream = client.hash(sha256(), b"").in_parts().unwrap();
        let error = stream.part_size(size).file(path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.to_string().contains(why), "{error}");
    }
    assert!(wire.fields().is_empty());
    std::fs::remove_dir_all(&folder).unwrap();
}

/// The same without blocking, and what a future that is dropped leaves: closed.
#[cfg(feature = "tokio")]
#[test]
fn the_asynchronous_client_does_the_same() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let wire = Wire::new();
        let key = aes(&mut wire.client(Version::V2_1));
        wire.fields();
        let mut client = kmipkit::aio::Client::over(Slow(wire.clone()), Version::V2_1);
        let call = client.encrypt(&key, b"").parameters(gcm()).iv(vec![7; 12]);
        let mut stream = call.in_parts().unwrap();
        let mut ciphertext = Vec::new();
        for part in split(5) {
            ciphertext.extend(stream.add(part).await.unwrap());
        }
        let end = stream.finish().await.unwrap();
        ciphertext.extend_from_slice(&end.data.unwrap());
        assert_eq!((ciphertext.len(), wire.fields().len()), (DATA.len(), 5));

        let mut stream = client.hash(sha256(), b"one").in_parts().unwrap();
        {
            // Begun, and dropped with its request under way.
            let mut add = std::pin::pin!(stream.add(b"two"));
            let once = |context: &mut std::task::Context<'_>| {
                std::task::Poll::Ready(add.as_mut().poll(context).is_pending())
            };
            assert!(std::future::poll_fn(once).await);
        }
        assert!(matches!(stream.add(b"three").await, Err(Error::Closed)));
        assert!(matches!(stream.finish().await, Err(Error::Closed)));
    });
}

/// The wire without blocking, whose answers come the second time that they are asked for.
#[cfg(feature = "tokio")]
struct Slow(Wire);

#[cfg(feature = "tokio")]
impl kmipkit::aio::AsyncTransport for Slow {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            let ttlv = self.0.exchange(request)?;
            Ok(transport::Received { ttlv, text: None })
        })
    }
}

// ---------------------------------------------------------------------------
// The common tests (common_cases.rs)
// ---------------------------------------------------------------------------

/// The fields of each `data` line of the case `name` (`tests/common/cases.txt`).
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let mut lines = include_str!("../../../tests/common/cases.txt").lines();
    assert!(lines.any(|line| line.strip_prefix("case ") == Some(name)));
    let of = lines.take_while(|line| !line.starts_with("case "));
    of.filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn scripted(certificates: &Certificates, script: &str) -> (Line, ClientBuilder) {
    let line = Line::script(script);
    let builder = Client::builder("localhost")
        .port(servers::serve_line(certificates, &line))
        .tls(certificates.config())
        .version(Version::V2_1);
    (line, builder)
}

/// Each of the seven with a client, blocking or awaited, against one request.
macro_rules! gives_the_same {
    ($on:expr, $client:expr, $data:expr, $count:expr $(, $await:tt)?) => {{
        let (data, client) = ($data, $client);
        let pieces = || data.chunks(data.len().div_ceil($count));
        let (key, mac_key) = (aes(client), hmac(client));
        macro_rules! all {
            ($call:expr) => {{
                let mut parts = $call.in_parts().unwrap();
                for piece in pieces() {
                    parts.add(piece)$(.$await)?.unwrap();
                }
                parts.finish()$(.$await)?.unwrap()
            }};
        }
        let iv = || vec![7; 12];
        let once = client.encrypt(&key, data).parameters(gcm()).iv(iv());
        let once = once.send().unwrap();
        let (ciphertext, tag) = (once.data.unwrap(), once.authenticated_encryption_tag);
        let call = $on.encrypt(&key, b"").parameters(gcm()).iv(iv());
        let mut parts = call.in_parts().unwrap();
        let mut out = Vec::new();
        for piece in pieces() {
            out.extend(parts.add(piece)$(.$await)?.unwrap());
        }
        let end = parts.finish()$(.$await)?.unwrap();
        out.extend_from_slice(end.data.as_deref().map_or(&[], |data| data));
        assert_eq!((&out[..], &end.authenticated_encryption_tag), (&ciphertext[..], &tag));

        let call = $on.decrypt(&key, b"").parameters(gcm()).iv(iv());
        let mut parts = call.tag(tag.unwrap()).in_parts().unwrap();
        let mut plain = Vec::new();
        for piece in ciphertext.chunks(ciphertext.len().div_ceil($count)) {
            let given = parts.add(piece)$(.$await)?.unwrap();
            plain.extend_from_slice(given.unverified_bytes());
        }
        let end = parts.finish()$(.$await)?.unwrap();
        plain.extend_from_slice(end.data.as_deref().map_or(&[], |data| data));
        assert_eq!(plain, data);

        let digest = openssl::sha::sha256(data);
        assert_eq!(all!($on.hash(sha256(), b"")).data.unwrap()[..], digest);
        let mac = client.mac(&mac_key, data).send().unwrap().mac_data.unwrap();
        assert_eq!(all!($on.mac(&mac_key, b"")).mac_data.as_ref(), Some(&mac));
        let valid = Some(ValidityIndicator::Valid.into());
        let end = all!($on.mac_verify(&mac_key, b"", mac));
        assert_eq!(end.validity_indicator, valid);
        let pair = client.create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign).unwrap();
        let pair = pair.send().unwrap();
        let ids = [&pair.private_key_unique_identifier, &pair.public_key_unique_identifier];
        for id in ids {
            client.activate(id).send().unwrap();
        }
        let signed = all!($on.sign(ids[0], b"").parameters(rsa())).signature_data.unwrap();
        let end = all!($on.signature_verify(ids[1], b"", signed).parameters(rsa()));
        assert_eq!(end.validity_indicator, valid);
    }};
}

#[test]
fn common_parts_give_what_one_request_gives() {
    let certificates = Certificates::new();
    for row in rows("parts_give_what_one_request_gives") {
        let (_, builder) = scripted(&certificates, row[0]);
        let (count, data) = (row[1].parse().unwrap(), &unhex(row[2])[..]);
        let mut client = builder.clone().connect().unwrap();
        let mut on = builder.clone().connect().unwrap();
        gives_the_same!(on, &mut client, data, count);
        #[cfg(feature = "tokio")]
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let pool = builder.pool_async(1).await.unwrap();
            let mut on = pool.acquire().await.unwrap();
            gives_the_same!(on, &mut client, data, count, await);
        });
    }
}

#[test]
fn common_parts_of_nothing() {
    let certificates = Certificates::new();
    for row in rows("parts_of_nothing") {
        for pieces in [&[][..], &[&b""[..]]] {
            let (line, builder) = scripted(&certificates, row[0]);
            let mut client = builder.connect().unwrap();
            let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
            pieces.iter().for_each(|piece| parts.add(piece).unwrap());
            let digest = parts.finish().unwrap().data.unwrap();
            assert_eq!(digest[..], unhex(row[1]));
            assert_eq!(line.sent(Operation::Hash), 1);
        }
    }
}

#[test]
fn common_parts_closed_by_an_error() {
    let certificates = Certificates::new();
    for row in rows("parts_closed_by_an_error") {
        let (line, builder) = scripted(&certificates, row[0]);
        let retry = Retry::times(2).delay(std::time::Duration::ZERO);
        let builder = builder.retry(retry.also([Operation::Hash]));
        let mut client = builder.connect().unwrap();
        let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
        parts.add(b"one").unwrap();
        assert_eq!(interrupted(parts.add(b"two")).during, Operation::Hash);
        assert!(parts.add(b"three").unwrap_err().nothing_was_sent());
        assert!(parts.finish().unwrap_err().nothing_was_sent());
        assert_eq!(line.sent(Operation::Hash).to_string(), row[1]);
    }
}

#[test]
fn common_parts_decrypted_are_unverified() {
    let certificates = Certificates::new();
    for row in rows("parts_decrypted_are_unverified") {
        let mut client = scripted(&certificates, row[0]).1.connect().unwrap();
        let (key, data) = (aes(&mut client), unhex(row[1]));
        let once = client.encrypt(&key, data).parameters(gcm()).iv(vec![7; 12]);
        let ciphertext = once.send().unwrap().data.unwrap();
        let call = client.decrypt(&key, b"").parameters(gcm()).iv(vec![7; 12]);
        let mut parts = call.tag(vec![0; 16]).in_parts().unwrap();
        for piece in ciphertext.chunks(ciphertext.len().div_ceil(2)) {
            let given: Unverified = parts.add(piece).unwrap();
            assert_eq!(format!("{given:?}"), "<unverified>");
        }
        parts.finish().unwrap_err();
    }
}

#[test]
fn common_parts_say_a_missing_result() {
    let certificates = Certificates::new();
    for row in rows("parts_say_a_missing_result") {
        let mut client = scripted(&certificates, row[0]).1.connect().unwrap();
        let key = hmac(&mut client);
        let mut parts = client.mac(&key, b"").in_parts().unwrap();
        parts.add(b"one").unwrap();
        let of = interrupted(parts.finish());
        let says = String::from_utf8(unhex(row[1])).unwrap();
        assert!(of.error.to_string().contains(&says), "{of:?}");
    }
}

/// The parts have the client: that it sends meanwhile, or goes before them, does not
/// compile (`InParts::in_parts`).
#[test]
fn common_parts_refuse_the_client_meanwhile() {
    let certificates = Certificates::new();
    for row in rows("parts_refuse_the_client_meanwhile") {
        let mut client = scripted(&certificates, row[0]).1.connect().unwrap();
        let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
        parts.add(b"one").unwrap();
        drop(parts);
        client.query([]).send().unwrap();
    }
}

/// Whatever stops a part, what comes after it is not joined to what came before.
#[cfg(feature = "tokio")]
#[test]
fn a_part_that_is_dropped_before_it_begins_closes_them() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let wire = Wire::new();
        // The first only stays here, and is dropped too.
        for before in 0..3 {
            let mut client = kmipkit::aio::Client::over(Slow(wire.clone()), Version::V2_1);
            let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
            for _ in 0..before {
                parts.add(b"one").await.unwrap();
            }
            let sent = wire.sent.lock().unwrap().len();
            drop(parts.add(b"LOST"));
            assert!(matches!(parts.add(b"three").await, Err(Error::Closed)));
            assert!(matches!(parts.finish().await, Err(Error::Closed)));
            assert_eq!(wire.sent.lock().unwrap().len(), sent);
        }
    });
}

/// How much comes out is looked at in every mode, as far as the mode lets one know it.
#[test]
fn output_that_is_missing_is_noticed() {
    let modes = [(Mode::Cbc, Some(PaddingMethod::Pkcs5)), (Mode::Gcm, None)];
    for (mode, padding) in modes {
        let mut how = CryptographicParameters::new().block_cipher_mode(mode);
        if let Some(padding) = padding {
            how = how.padding_method(padding);
        }
        if mode == Mode::Gcm {
            how = how.tag_length(16);
        }
        let iv = vec![7; if mode == Mode::Gcm { 12 } else { 16 }];
        let wire = Wire::new();
        let mut client = wire.client(Version::V2_1);
        let key = aes(&mut client);
        let whole = client.encrypt(&key, DATA).parameters(how.clone());
        let whole = whole.iv(iv.clone()).send().unwrap();
        let ciphertext = whole.data.unwrap();
        for decrypts in [false, true] {
            // The second of three answers loses its data, or that of the last is cut. (The
            // fake server gives plaintext only at the end.)
            let cuts: &[(usize, usize)] = if decrypts {
                &[(2, 1)]
            } else {
                &[(1, 0), (2, 1)]
            };
            for &(at, left) in cuts {
                wire.change(move |number, answer| {
                    if number == at {
                        let had = field(answer, Tag::Data).map(|data| data.value.clone());
                        if let Some(Value::ByteString(had)) = &had {
                            let less = had[..had.len().min(left)].to_vec();
                            put(answer, Tag::Data, Value::ByteString(less));
                        }
                    }
                    true
                });
                let size = ciphertext.len().div_ceil(3).next_multiple_of(16);
                let ended = if decrypts {
                    let mut call = client.decrypt(&key, b"").parameters(how.clone());
                    if let Some(tag) = &whole.authenticated_encryption_tag {
                        call = call.tag(tag.clone());
                    }
                    let mut parts = call.iv(iv.clone()).in_parts().unwrap();
                    (ciphertext.chunks(size))
                        .try_for_each(|part| parts.add(part).map(drop))
                        .and_then(|()| parts.finish().map(drop))
                } else {
                    let call = client.encrypt(&key, b"").parameters(how.clone());
                    let mut parts = call.iv(iv.clone()).in_parts().unwrap();
                    (DATA.chunks(size))
                        .try_for_each(|part| parts.add(part).map(drop))
                        .and_then(|()| parts.finish().map(drop))
                };
                assert!(ended.is_err(), "{mode:?} {padding:?} {decrypts} {at}");
                let text = interrupted(ended).error.to_string();
                assert!(
                    text.contains("came out"),
                    "{mode:?} {decrypts} {at}: {text}"
                );
            }
        }
    }
}

/// A server that does not stream answers the first part as if it were all: it is told so.
#[test]
fn a_server_that_does_not_stream_is_told_as_such() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    let key = hmac(&mut client);
    wire.change(|_, answer| {
        take(answer, Tag::CorrelationValue);
        put(answer, Tag::MacData, Value::ByteString(vec![1; 32]));
        true
    });
    let mut parts = client.mac(&key, b"one").in_parts().unwrap();
    let text = interrupted(parts.add(b"two")).error.to_string();
    assert!(text.contains("does not take data in parts"), "{text}");
    drop(parts);
    // Or it refuses the first part, with an error that says nothing of it.
    let certificates = Certificates::new();
    let (line, builder) = scripted(&certificates, "Streams");
    let mut client = builder.connect().unwrap();
    let key = hmac(&mut client);
    let refusal = How::Refuses(ResultReason::InvalidMessage, Some(Operation::Mac));
    line.cut(Operation::Mac, 0, refusal);
    let mut parts = client.mac(&key, b"one").in_parts().unwrap();
    let refused = parts.add(b"two").unwrap_err();
    let hint = refused.hint().unwrap();
    assert!(hint.contains("may not take data in parts"), "{hint}");
    drop(parts);
    // A reason that is of something else has its own hint alone.
    for reason in [ResultReason::ObjectNotFound, ResultReason::PermissionDenied] {
        line.cut(
            Operation::Mac,
            0,
            How::Refuses(reason, Some(Operation::Mac)),
        );
        let mut parts = client.mac(&key, b"one").in_parts().unwrap();
        let hint = parts.add(b"two").unwrap_err().hint().unwrap_or_default();
        assert!(!hint.contains("in parts"), "{hint}");
    }
    // In one request it is not what is wrong.
    line.cut(Operation::Mac, 0, refusal);
    let parts = client.mac(&key, b"one").in_parts().unwrap();
    let hint = parts.finish().unwrap_err().hint().unwrap_or_default();
    assert!(!hint.contains("in parts"), "{hint}");
}

/// The value is that of the first answer (KMIP 2.1, 6.1, "Streaming"), whatever others say.
#[test]
fn the_value_is_that_of_the_first_answer() {
    let wire = Wire::new();
    let mut client = wire.client(Version::V2_1);
    wire.change(|number, answer| {
        if number > 0 && field(answer, Tag::CorrelationValue).is_some() {
            put(answer, Tag::CorrelationValue, Value::ByteString(vec![9; 9]));
        }
        true
    });
    let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
    DATA.chunks(16).for_each(|part| parts.add(part).unwrap());
    let digest = parts.finish().unwrap().data.unwrap();
    assert_eq!(digest[..], openssl::sha::sha256(DATA));
}

#[test]
fn common_parts_closed_by_a_cancellation() {
    let certificates = Certificates::new();
    for row in rows("parts_closed_by_a_cancellation") {
        let (line, builder) = scripted(&certificates, row[0]);
        #[cfg(feature = "tokio")]
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let pool = builder.pool_async(1).await.unwrap();
            let mut client = pool.acquire().await.unwrap();
            let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
            parts.add(b"one").await.unwrap();
            parts.add(b"two").await.unwrap();
            drop(parts.add(b"LOST"));
            assert!(parts.add(b"three").await.unwrap_err().nothing_was_sent());
            assert!(parts.finish().await.unwrap_err().nothing_was_sent());
            assert_eq!(line.sent(Operation::Hash).to_string(), row[1]);
        });
        #[cfg(not(feature = "tokio"))]
        let _ = (line, builder);
    }
}

#[test]
fn common_async_pool_closed_with_parts_kept() {
    let certificates = Certificates::new();
    for row in rows("async_pool_closed_with_parts_kept") {
        let (_line, builder) = scripted(&certificates, row[0]);
        #[cfg(feature = "tokio")]
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let pool = builder.pool_async(1).await.unwrap();
            let mut client = pool.acquire().await.unwrap();
            let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
            parts.add(b"one").await.unwrap();
            let other = pool.clone();
            let query = kmipkit::protocol::operations::QueryRequest::default();
            let waiting = tokio::spawn(async move { other.send(&query).await });
            while pool.in_flight() < 1 {
                tokio::task::yield_now().await;
            }
            let closing = pool.close_and_wait();
            tokio::time::timeout(std::time::Duration::from_secs(20), closing)
                .await
                .unwrap();
            let refused = waiting.await.unwrap().unwrap_err();
            assert!(matches!(refused, Error::PoolClosed), "{refused:?}");
            assert_eq!(pool.in_use(), 0);
        });
        #[cfg(not(feature = "tokio"))]
        let _ = builder;
    }
}

#[test]
fn common_parts_closed_by_what_was_not_added() {
    let certificates = Certificates::new();
    for row in rows("parts_closed_by_what_was_not_added") {
        let (line, builder) = scripted(&certificates, row[0]);
        let mut client = (builder.clone())
            .request_hook(|_| Verdict::Refuse("not now".into()))
            .connect()
            .unwrap();
        let mut parts = client.hash(sha256(), b"").in_parts().unwrap();
        parts.add(b"one").unwrap();
        parts.add(b"two").unwrap_err();
        assert!(matches!(parts.add(b"three"), Err(Error::Closed)));
        assert!(matches!(parts.finish(), Err(Error::Closed)));
        let parts = client.hash(sha256(), b"one").in_parts().unwrap();
        assert!(parts.file("there-is-none").unwrap_err().nothing_was_sent());
        assert_eq!(line.sent(Operation::Hash).to_string(), row[1]);
    }
}

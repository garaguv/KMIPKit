//! The streams of the OASIS cases, sent again by data in parts: the requests have the
//! fields of the case, in every version, and its answers are understood.
//!
//! Three differences, none of which KMIP forbids:
//!
//! - A case that sends a request without data, only to begin or to end, is sent with the
//!   mark on the first or the last that has data.
//! - `CS-BC-M-GCM-3` repeats the *Cryptographic Parameters* in the last request. Only a
//!   *Hash* has to, so only a *Hash* does.
//! - `TC-STREAM-ENC-1` leaves the *Block Cipher Mode* to the key, which data in parts
//!   refuses. It is sent with `first_part`, `next_part` and `last_part`.

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use kmipkit::client::{CallOptions, InParts, Machine};
use kmipkit::codec::xml;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{
    DecryptRequest, EncryptRequest, HashRequest, MacRequest, MacVerifyRequest, Payload as _,
    SignRequest, SignatureVerifyRequest,
};
use kmipkit::spec::{Operation, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Version};

/// Gives the answers of a case, and keeps what it was sent.
#[derive(Clone, Default)]
struct Replay {
    answers: Arc<Mutex<VecDeque<ResponseMessage>>>,
    sent: Arc<Mutex<Vec<Vec<Ttlv>>>>,
}

impl Transport for Replay {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let request = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let item = request.batch_items.into_iter().next().unwrap();
        self.sent.lock().unwrap().push(item.payload);
        let answer = self.answers.lock().unwrap().pop_front().unwrap();
        Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
    }
}

/// One request of a stream of a case, and its answer.
struct Step {
    fields: Vec<Ttlv>,
    answer: ResponseMessage,
}

fn has(fields: &[Ttlv], tag: Tag) -> bool {
    fields.iter().any(|field| field.tag == tag)
}

fn data(fields: &[Ttlv]) -> &[u8] {
    let data = fields.iter().find(|field| field.tag == Tag::Data);
    match data.map(|field| &field.value) {
        Some(Value::ByteString(data)) => data,
        _ => &[],
    }
}

fn sorted(mut fields: Vec<Ttlv>) -> Vec<Ttlv> {
    fields.sort_by_key(|field| format!("{:?}", field.tag));
    fields
}

/// The steps with data, the first and the last marked as such, and what the answers of
/// the others gave with the last one's.
fn without_empty(steps: Vec<Step>) -> Vec<Step> {
    let value = steps.iter().skip(1).flat_map(|step| &step.fields);
    let mut value = value.filter(|field| field.tag == Tag::CorrelationValue);
    let value = value.next().cloned().unwrap();
    // What the first says besides its data goes in the first that has some.
    let begins = steps[0].fields.clone();
    let begins = begins.into_iter().filter(|field| field.tag != Tag::Data);
    let begins: Vec<_> = begins.collect();
    let last_answer = steps.last().unwrap().answer.clone();
    let output: Vec<u8> = (steps.iter())
        .flat_map(|step| data(step.answer.batch_items[0].payload.as_deref().unwrap()))
        .copied()
        .collect();
    let mut kept: Vec<_> = (steps.into_iter())
        .filter(|step| !data(&step.fields).is_empty())
        .collect();
    let first_data = Ttlv::new(Tag::Data, Value::ByteString(data(&kept[0].fields).to_vec()));
    kept[0].fields = begins;
    kept[0].fields.push(first_data);
    let last = kept.len() - 1;
    for step in &mut kept[1..] {
        step.fields
            .retain(|field| field.tag != Tag::FinalIndicator && field.tag != Tag::CorrelationValue);
        step.fields.push(value.clone());
    }
    let ends = Ttlv::new(Tag::FinalIndicator, Value::Boolean(true));
    kept[last].fields.push(ends);
    // The answers: nothing until the last, which has it all.
    for (at, step) in kept.iter_mut().enumerate() {
        let of_the_end = at == last;
        if of_the_end {
            step.answer = last_answer.clone();
        }
        let payload = step.answer.batch_items[0].payload.as_mut().unwrap();
        payload.retain(|field| {
            !(field.tag == Tag::Data && !(of_the_end && output.is_empty()))
                && field.tag != Tag::CorrelationValue
        });
        if !of_the_end {
            payload.push(value.clone());
        } else if !output.is_empty() {
            payload.push(Ttlv::new(Tag::Data, Value::ByteString(output.clone())));
        }
    }
    kept
}

/// Sends a stream again, and compares each request with that of the case.
fn replay<O: InParts>(name: &str, steps: Vec<Step>, version: Version) {
    let empty = steps.iter().any(|step| data(&step.fields).is_empty());
    let is_hash = O::OPERATION == Operation::Hash;
    // A digest is the answer, and not output of the parts.
    let steps = match empty {
        true if is_hash => {
            let last = steps.last().unwrap().answer.clone();
            let mut kept = without_empty(steps);
            kept.last_mut().unwrap().answer = last;
            kept
        }
        true => without_empty(steps),
        false => steps,
    };
    // The call as a program makes it: without the mark, and its data goes in parts.
    let mut call = steps[0].fields.clone();
    call.retain(|field| field.tag != Tag::InitIndicator && field.tag != Tag::Data);
    call.push(Ttlv::new(Tag::Data, Value::ByteString(Vec::new())));
    let call = O::decode(&call, version).unwrap();
    let wire = Replay::default();
    let mut client = Client::over(wire.clone(), version);
    let answers = steps.iter().map(|step| step.answer.clone());
    wire.answers.lock().unwrap().extend(answers);
    let mut machine =
        Machine::new(call, CallOptions::new()).unwrap_or_else(|error| panic!("{name}: {error}"));
    for step in &steps {
        machine
            .add_with(&mut client, data(&step.fields))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    machine
        .finish_with(&mut client)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    let sent = std::mem::take(&mut *wire.sent.lock().unwrap());
    assert_eq!(sent.len(), steps.len(), "{name}");
    for (at, (sent, step)) in sent.into_iter().zip(steps).enumerate() {
        let mut expected = step.fields;
        if at > 0 && !is_hash && has(&expected, Tag::CryptographicParameters) {
            assert!(name.starts_with("CS-BC-M-GCM-3"), "{name}");
            expected.retain(|field| field.tag != Tag::CryptographicParameters);
        }
        assert_eq!(sorted(sent), sorted(expected), "{name}, request {at}");
    }
}

/// `TC-STREAM-ENC-1`: request by request, with the low level.
fn by_hand(name: &str, steps: Vec<Step>, version: Version) {
    let wire = Replay::default();
    let mut client = Client::over(wire.clone(), version);
    for (at, step) in steps.into_iter().enumerate() {
        wire.answers.lock().unwrap().push_back(step.answer);
        let request = EncryptRequest::decode(&step.fields, version).unwrap();
        let mut call = client.encrypt(
            request.unique_identifier.unwrap(),
            data(&step.fields).to_vec(),
        );
        if request.init_indicator == Some(true) {
            call = call.first_part();
        }
        if let Some(value) = request.correlation_value {
            call = call.next_part(value);
        }
        if request.final_indicator == Some(true) {
            call = call.last_part();
        }
        call.send()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let mut sent = wire.sent.lock().unwrap().pop().unwrap();
        // One without data says that it has none.
        sent.retain(|field| field.value != Value::ByteString(Vec::new()));
        assert_eq!(sorted(sent), sorted(step.fields), "{name}, request {at}");
    }
}

#[test]
fn the_streams_of_oasis_go_in_parts() {
    let mut streams = BTreeMap::<String, usize>::new();
    let mut open: Vec<Step> = Vec::new();
    let mut waiting: Option<(Operation, Version, Vec<Ttlv>)> = None;
    common::for_each_message(|name, message| {
        if !name.starts_with("TC-STREAM-") && !name.starts_with("CS-BC-M-GCM-3") {
            return;
        }
        let tree = xml::decode(message).unwrap();
        if tree.tag == Tag::RequestMessage {
            let request = RequestMessage::decode(&tree).unwrap();
            let item = request.batch_items.into_iter().next().unwrap();
            let marks = [
                Tag::InitIndicator,
                Tag::CorrelationValue,
                Tag::FinalIndicator,
            ];
            let of_a_stream = marks.iter().any(|mark| has(&item.payload, *mark));
            waiting = of_a_stream.then(|| {
                let operation = item.operation.known().unwrap();
                (operation, request.header.version, item.payload)
            });
            return;
        }
        let Some((operation, version, fields)) = waiting.take() else {
            return;
        };
        let ends = has(&fields, Tag::FinalIndicator);
        let answer = ResponseMessage::decode(&tree).unwrap();
        open.push(Step { fields, answer });
        if !ends {
            return;
        }
        let steps = std::mem::take(&mut open);
        if name.starts_with("TC-STREAM-ENC-1-") {
            by_hand(name, steps, version);
        } else {
            match operation {
                Operation::Encrypt => replay::<EncryptRequest>(name, steps, version),
                Operation::Decrypt => replay::<DecryptRequest>(name, steps, version),
                Operation::Hash => replay::<HashRequest>(name, steps, version),
                Operation::Mac => replay::<MacRequest>(name, steps, version),
                Operation::MacVerify => replay::<MacVerifyRequest>(name, steps, version),
                Operation::Sign => replay::<SignRequest>(name, steps, version),
                Operation::SignatureVerify => {
                    replay::<SignatureVerifyRequest>(name, steps, version);
                }
                other => panic!("{name}: {other:?}"),
            }
        }
        *streams.entry(format!("{version}")).or_default() += 1;
    });
    // In each version: three of each ENC, two of ENCDEC, one of each HASH, two of MAC, one
    // of SIGN and of SIGNVFY, and one of GCM.
    let each = 3 + 3 + 2 + 3 + 2 + 1 + 1 + 1;
    let versions = Version::ALL.iter();
    let versions: BTreeMap<_, _> = versions
        .map(|each_of| (each_of.to_string(), each))
        .collect();
    assert_eq!(streams, versions);
}

//! What the library costs without a network: a call made against a server
//! in the same process, and each step of writing and reading a message.

use std::hint::black_box;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::{Client, Version, codec, ttlv};

use crate::harness::{self, Plan};
use crate::instant::Answers;

/// The last request a client sent and the answer it got.
type Seen = Arc<Mutex<Option<(Vec<u8>, Vec<u8>)>>>;

/// The instant server's answers, without a network: what is left of a call
/// is the library.
struct InProcess {
    answers: Arc<Answers>,
    /// The last request and its answer, for the steps measured one by one.
    seen: Seen,
}

impl Transport for InProcess {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let answer = self.answers.answer(Encoding::Ttlv, request).to_vec();
        *self.seen.lock().unwrap() = Some((request.to_vec(), answer.clone()));
        Ok(answer)
    }
}

/// A call through the whole library, without a network.
pub struct CallRow {
    /// What was called.
    pub call: String,
    /// The time of one call.
    pub time: Duration,
}

/// One step of writing or reading one message.
pub struct StepRow {
    /// Which message.
    pub message: String,
    /// Its size in TTLV, in bytes.
    pub bytes: usize,
    /// Which step.
    pub step: &'static str,
    /// The time of one run of the step.
    pub time: Duration,
}

/// What the measurements without a network found.
pub struct Found {
    /// Whole calls.
    pub calls: Vec<CallRow>,
    /// Steps.
    pub steps: Vec<StepRow>,
}

/// Measures everything, giving each line to `progress`.
pub fn run(plan: &Plan, only: Option<&str>, progress: &dyn Fn(&str, Duration)) -> Found {
    let answers = Answers::new();
    let seen: Seen = Arc::default();
    let mut client = Client::over(
        InProcess {
            answers,
            seen: Arc::clone(&seen),
        },
        Version::V2_1,
    );
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .expect("a key to encrypt")
        .send()
        .expect("the in-process server creates a key");
    let key = created.unique_identifier;
    client.activate(&key).send().expect("and activates it");
    let wanted = |name: &str| only.is_none_or(|only| name.contains(only));

    let mut found = Found {
        calls: Vec::new(),
        steps: Vec::new(),
    };
    let last = || -> (Vec<u8>, Vec<u8>) { seen.lock().unwrap().clone().expect("a call was made") };
    let mut messages: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();

    let name = "Get (AES-256 key)";
    if wanted(name) {
        let time = harness::repeat(plan, || {
            black_box(client.get(&key).send().expect("Get"));
        });
        progress(name, time);
        found.calls.push(CallRow {
            call: name.into(),
            time,
        });
    }
    client.get(&key).send().expect("Get");
    let (request, response) = last();
    messages.push(("Get".into(), request, response));

    for (label, length) in [("1 KiB", 1024), ("64 KiB", 65536)] {
        let name = format!("Encrypt {label}");
        let data = vec![0x5a; length];
        if wanted(&name) {
            let time = harness::repeat(plan, || {
                black_box(client.encrypt(&key, data.clone()).send().expect("Encrypt"));
            });
            progress(&name, time);
            found.calls.push(CallRow {
                call: name.clone(),
                time,
            });
        }
        client.encrypt(&key, data).send().expect("Encrypt");
        let (request, response) = last();
        messages.push((name, request, response));
    }

    let name = "Create (AES-256 key)";
    if wanted(name) {
        let time = harness::repeat(plan, || {
            black_box(
                client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .expect("a key to encrypt")
                    .usage(CryptographicUsageMask::ENCRYPT)
                    .send()
                    .expect("Create"),
            );
        });
        progress(name, time);
        found.calls.push(CallRow {
            call: name.into(),
            time,
        });
    }

    let name = "Batch of 100 Get";
    let get = client.get(&key).into_request();
    let mut batch_of_100 = || {
        let mut batch = client.batch();
        let receipts: Vec<_> = (0..100).map(|_| batch.add(&get).expect("add")).collect();
        let results = batch.send().expect("Batch");
        for receipt in &receipts {
            black_box(results.get(receipt).expect("Get"));
        }
    };
    if wanted(name) {
        let time = harness::repeat(plan, &mut batch_of_100);
        progress(name, time);
        found.calls.push(CallRow {
            call: name.into(),
            time,
        });
    }
    batch_of_100();
    let (request, response) = last();
    messages.push((name.into(), request, response));

    for (message, request, response) in &messages {
        for (side, bytes) in [("request", request), ("response", response)] {
            let label = format!("{message}, {side}");
            if !wanted(&label) {
                continue;
            }
            for (step, time) in steps(plan, side, bytes) {
                progress(&format!("{label}: {step}"), time);
                found.steps.push(StepRow {
                    message: label.clone(),
                    bytes: bytes.len(),
                    step,
                    time,
                });
            }
        }
    }
    found
}

/// Each step of a message: the client writes a request (typed message to
/// TTLV tree, tree to bytes, or tree to JSON or XML text) and reads a
/// response (bytes or text to tree, tree to typed message).
fn steps(plan: &Plan, side: &str, bytes: &[u8]) -> Vec<(&'static str, Duration)> {
    let tree = ttlv::decode(bytes).expect("TTLV");
    let json = codec::json::encode(&tree).expect("JSON");
    let xml = codec::xml::encode(&tree).expect("XML");
    let mut steps = Vec::new();
    if side == "request" {
        let message = RequestMessage::decode(&tree).expect("a request");
        steps.push((
            "typed message to tree",
            harness::repeat(plan, || {
                black_box(message.encode().expect("encode"));
            }),
        ));
        steps.push((
            "tree to TTLV bytes",
            harness::repeat(plan, || {
                black_box(ttlv::encode(&tree).expect("encode"));
            }),
        ));
        steps.push((
            "tree to JSON text",
            harness::repeat(plan, || {
                black_box(codec::json::encode(&tree).expect("JSON"));
            }),
        ));
        steps.push((
            "tree to XML text",
            harness::repeat(plan, || {
                black_box(codec::xml::encode(&tree).expect("XML"));
            }),
        ));
    } else {
        steps.push((
            "TTLV bytes to tree",
            harness::repeat(plan, || {
                black_box(ttlv::decode(bytes).expect("TTLV"));
            }),
        ));
        steps.push((
            "JSON text to tree",
            harness::repeat(plan, || {
                black_box(codec::json::decode(&json).expect("JSON"));
            }),
        ));
        steps.push((
            "XML text to tree",
            harness::repeat(plan, || {
                black_box(codec::xml::decode(&xml).expect("XML"));
            }),
        ));
        steps.push((
            "tree to typed message",
            harness::repeat(plan, || {
                black_box(ResponseMessage::decode(&tree).expect("a response"));
            }),
        ));
    }
    steps
}

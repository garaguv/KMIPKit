//! `--dry-run`: a command does what it does, and the first request that would
//! change something is shown and not sent. It is in one place, the request hook
//! of the client, and not in each command.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::client::Verdict;
use kmipkit::codec::describe;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::spec::Operation;
use serde_json::{Value, json};

use crate::{Done, Failure};

/// The operations that change nothing. They are sent in a dry run too: a command
/// needs their answers to know what it would do.
const READS: &[Operation] = &[
    Operation::Check,
    Operation::DiscoverVersions,
    Operation::Export,
    Operation::Get,
    Operation::GetAttributeList,
    Operation::GetAttributes,
    Operation::GetConstraints,
    Operation::Locate,
    Operation::Ping,
    Operation::Query,
    Operation::QueryAsynchronousRequests,
    Operation::Validate,
];

/// What was not sent: the operations of each message, and its text without its
/// secrets.
static NOT_SENT: Mutex<Vec<(Vec<String>, String)>> = Mutex::new(Vec::new());

/// Why a message is not sent.
const DRY: &str = "this is a dry run: nothing is changed";

/// Whether the connection is made: what is sent from then on is of the command.
static CONNECTED: AtomicBool = AtomicBool::new(false);

/// Says that the connection is made.
pub fn connected() {
    CONNECTED.store(true, Ordering::Relaxed);
}

/// Whether an operation changes nothing.
pub fn reads(operation: Enumerated<Operation>) -> bool {
    READS.iter().any(|read| operation == *read)
}

/// What the hook says of a message, once the policies said `verdict`: with
/// `all`, nothing is sent but what the connection needs to agree on a version.
pub fn stop(message: &RequestMessage, verdict: Verdict, all: bool) -> Verdict {
    let message = match &verdict {
        Verdict::Refuse(_) => return verdict,
        Verdict::Fill(filled) => filled,
        _ => message,
    };
    let sent = |operation: Enumerated<Operation>| {
        if all {
            operation == Operation::DiscoverVersions && !CONNECTED.load(Ordering::Relaxed)
        } else {
            reads(operation)
        }
    };
    let mut operations = message.batch_items.iter().map(|item| item.operation);
    if operations.all(sent) {
        return verdict;
    }
    let operations = message
        .batch_items
        .iter()
        .map(|item| item.operation.to_string());
    let text = message
        .encode()
        .map_or_else(|error| error.to_string(), |item| describe(&item));
    NOT_SENT
        .lock()
        .expect("nothing fails with it")
        .push((operations.collect(), text));
    Verdict::Refuse(DRY.into())
}

/// How a command ended: in a dry run, where it would have changed something. An
/// error of another kind is still one.
pub fn ended(done: Result<Done, Failure>) -> Result<Done, Failure> {
    match (told(), done) {
        (Some(_), Err(failure)) if !failure.said().1.contains(DRY) => Err(failure),
        (Some(told), _) => Ok(told),
        (None, done) => done,
    }
}

/// What the dry run stopped, if it stopped something.
fn told() -> Option<Done> {
    let not_sent = std::mem::take(&mut *NOT_SENT.lock().expect("nothing fails with it"));
    if not_sent.is_empty() {
        return None;
    }
    let requests: Vec<Value> = not_sent
        .iter()
        .map(|(operations, text)| json!({"operations": operations, "message": text}))
        .collect();
    let text: String = not_sent
        .iter()
        .map(|(operations, text)| {
            format!(
                "not sent, as this is a dry run: {}\n{text}\n",
                operations.join(", ")
            )
        })
        .collect();
    Some(Done::ok(
        json!({"dry_run": true, "requests": requests}),
        text,
    ))
}

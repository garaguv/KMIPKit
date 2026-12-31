//! The line to a server, which fails where a test says: the server is one of
//! these tests, and what travels is kept.

use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::Version;
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::spec::{Enumeration, Operation, ResultReason, ResultStatus};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Value};

use super::wrapping::Wraps;
use super::{FakeServer, NOW, Shared, failure};

/// A server, all that travels to and from it, and where it is cut. A clone is
/// the same line.
#[derive(Clone)]
pub struct Line {
    pub server: Shared,
    pub travelled: Arc<Mutex<Vec<u8>>>,
    /// Every request that was sent, answered or not.
    pub sent: Arc<Mutex<Vec<RequestMessage>>>,
    cuts: Arc<Mutex<Vec<Cut>>>,
    deferred: Arc<Mutex<Option<Deferred>>>,
}

/// The value of the request that [`How::Defers`].
pub const VALUE: &[u8] = b"deferred";

/// The answer of a request that was done, and how many *Poll*s are told that it is
/// not yet. The one that gives it takes it away, as a server may.
struct Deferred {
    answer: ResponseBatchItem,
    more: usize,
}

/// What happens to one request of an operation, once `spare` of them went well.
#[derive(Clone, Copy)]
struct Cut {
    at: Operation,
    spare: usize,
    how: How,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The connection is lost, and the server does it.
    LostAfter,
    /// The connection is lost before the server has it.
    LostBefore,
    /// A gateway answers that the server is not available.
    Unavailable,
    /// The server does it, and says that it is not done yet.
    Pending,
    /// The same, without the value to ask for it with.
    PendingUnnamed,
    /// The server refuses it for now: *Server Limit Exceeded*.
    Limited,
    /// The server refuses it with this reason, naming this operation, or none.
    Refuses(ResultReason, Option<Operation>),
    /// The server does it, and its answer takes half a second.
    Holds,
    /// The server does it, and its answer is a success without a payload.
    Empty,
    /// What comes is not a message.
    Garbled,
    /// The server does it, says that it is not done yet, with [`VALUE`], and tells
    /// so many *Poll*s the same before the one that gets its answer.
    Defers(usize),
}

impl Line {
    pub fn new(server: FakeServer) -> Line {
        Line {
            server: Shared(Arc::new(Mutex::new(server))),
            travelled: Arc::default(),
            sent: Arc::default(),
            cuts: Arc::default(),
            deferred: Arc::default(),
        }
    }

    /// A line that fails as `script` says, to a server that wraps keys for real:
    /// what happens to each next request of an operation, separated by commas. For
    /// the common tests, whose list has the scripts: `Create:Defers:2`,
    /// `Poll:LostAfter`, `Destroy:Refuses:PermissionDenied`.
    pub fn script(script: &str) -> Line {
        let mut server = FakeServer::new(&[Version::V2_1]);
        server.wraps = Wraps::Well;
        server.authenticates = true;
        let line = Line::new(server);
        for step in script.split(',') {
            let mut words = step.split(':');
            let operation = words.next().and_then(Operation::from_wire_name);
            let how = match (words.next(), words.next()) {
                (Some("LostAfter"), None) => How::LostAfter,
                (Some("Holds"), None) => How::Holds,
                (Some("Defers"), Some(more)) => How::Defers(more.parse().unwrap()),
                (Some("Refuses"), Some(reason)) => {
                    How::Refuses(ResultReason::from_wire_name(reason).unwrap(), operation)
                }
                _ => panic!("not a step of a script: {step}"),
            };
            line.cut(operation.unwrap(), 0, how);
        }
        line
    }

    /// What happens to the next request of `at` after `spare` of them, once those
    /// told before have happened.
    pub fn cut(&self, at: Operation, spare: usize, how: How) {
        self.cuts.lock().unwrap().push(Cut { at, spare, how });
    }

    pub fn sent(&self, operation: Operation) -> usize {
        let sent = self.sent.lock().unwrap();
        let of = |message: &&RequestMessage| message.batch_items[0].operation == operation;
        sent.iter().filter(of).count()
    }

    /// What *Poll* is answered here: `None` if nothing was ever deferred.
    fn poll(&self, message: &RequestMessage) -> ResponseBatchItem {
        let payload = &message.batch_items[0].payload;
        let named = payload.first().map(|field| field.value.clone());
        let mut deferred = self.deferred.lock().unwrap();
        match deferred.as_mut() {
            Some(of) if named == Some(Value::ByteString(VALUE.into())) => {
                if of.more == 0 {
                    return deferred.take().unwrap().answer;
                }
                of.more -= 1;
                pending(Operation::Poll, Some(VALUE.into()))
            }
            _ => {
                let reason = ResultReason::InvalidAsynchronousCorrelationValue;
                failure(Some(Operation::Poll), (reason, "no such request".into()))
            }
        }
    }

    fn next(&self, operation: Operation) -> Option<How> {
        let mut cuts = self.cuts.lock().unwrap();
        let at = cuts.iter().position(|cut| cut.at == operation)?;
        if cuts[at].spare > 0 {
            cuts[at].spare -= 1;
            return None;
        }
        Some(cuts.remove(at).how)
    }
}

fn pending(operation: Operation, value: Option<Vec<u8>>) -> ResponseBatchItem {
    let why = (ResultReason::GeneralFailure, String::new());
    ResponseBatchItem {
        result_status: ResultStatus::OperationPending.into(),
        result_reason: None,
        result_message: None,
        asynchronous_correlation_value: value,
        ..failure(Some(operation), why)
    }
}

impl Transport for Line {
    // It answers at once: every limit is kept.
    fn limit_next_exchange(&mut self, _: Option<Duration>) -> bool {
        true
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let operation = message.batch_items[0].operation.known().unwrap();
        self.sent.lock().unwrap().push(message.clone());
        let how = self.next(operation);
        let answered = |item| {
            let header = ResponseHeader::new(message.header.version, NOW);
            let batch_items = vec![item];
            let answer = ResponseMessage {
                header,
                batch_items,
            };
            Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
        };
        let refused = |operation, reason| failure(operation, (reason, "later".into()));
        let refusal = refused(Some(operation), ResultReason::ServerLimitExceeded);
        match how {
            Some(How::LostBefore) => {
                return Err(transport::Error::Io(ErrorKind::ConnectionReset.into()));
            }
            Some(How::Unavailable) => return Err(transport::Error::Http("status 503".into())),
            Some(How::Limited) => return answered(refusal),
            Some(How::Refuses(reason, named)) => return answered(refused(named, reason)),
            _ => {}
        }
        let answer = match operation {
            Operation::Poll => answered(self.poll(&message))?,
            _ => self.server.exchange(request)?,
        };
        match how {
            Some(How::Pending | How::PendingUnnamed) => {
                let value = (how == Some(How::Pending)).then(|| vec![1]);
                return answered(pending(operation, value));
            }
            Some(How::Defers(more)) => {
                let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
                let answer = answer.batch_items[0].clone();
                *self.deferred.lock().unwrap() = Some(Deferred { answer, more });
                return answered(pending(operation, Some(VALUE.into())));
            }
            Some(How::Holds) => std::thread::sleep(Duration::from_millis(500)),
            Some(How::Empty) => return answered(ResponseBatchItem::success(operation, vec![])),
            Some(How::Garbled) => return Ok(b"not a message of KMIP".to_vec()),
            Some(_) => return Err(transport::Error::Io(ErrorKind::ConnectionReset.into())),
            None => {}
        }
        let mut travelled = self.travelled.lock().unwrap();
        travelled.extend_from_slice(request);
        travelled.extend_from_slice(&answer);
        Ok(answer)
    }
}

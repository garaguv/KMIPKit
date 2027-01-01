//! The line to a server, which fails where a test says: the server is one of
//! these tests, and what travels is kept.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::spec::{Enumeration, Operation, ResultReason, ResultStatus, State};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Value};

use super::wrapping::Wraps;
use super::{FakeServer, NOW, Rekeys, Shared, failure};

/// A server, all that travels to and from it, and where it is cut. A clone is
/// the same line.
#[derive(Clone)]
pub struct Line {
    pub server: Shared,
    pub travelled: Arc<Mutex<Vec<u8>>>,
    /// Every request that was sent, answered or not.
    pub sent: Arc<Mutex<Vec<RequestMessage>>>,
    pub cuts: Arc<Mutex<Vec<Cut>>>,
    deferred: Arc<Mutex<Option<Deferred>>>,
    turns: Arc<Mutex<Vec<(usize, Turn)>>>,
    late: Arc<Mutex<Vec<Late>>>,
    /// Whether the connection is to be closed, and is not yet ([`How::Closes`]).
    pub closes: Arc<AtomicBool>,
}

/// A request that [`How::LateAfter`] keeps, done before the request number `at`.
struct Late {
    at: usize,
    request: Vec<u8>,
}

/// What happens at a request by its number, whatever it asks for.
#[derive(Clone)]
enum Turn {
    Fails(How),
    /// What another program does before it.
    Does(Arc<dyn Fn(&Shared) + Send + Sync>),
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
pub struct Cut {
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
    /// The server does it and answers, and closes the connection after it.
    Closes,
    /// The server does it, and its answer takes half a second.
    Holds,
    /// The server does it and never answers, for what is cancelled meanwhile: longer
    /// than any client waits.
    Silent,
    /// The server does it, and its answer is a success without a payload.
    Empty,
    /// What comes is not a message.
    Garbled,
    /// The server does it, says that it is not done yet, with [`VALUE`], and tells
    /// so many *Poll*s the same before the one that gets its answer.
    Defers(usize),
    /// The connection is lost, and the server does it once this many requests more
    /// came ([`Line::settle`]: or at the end).
    LateAfter(usize),
    /// The server does it, and its answer comes changed.
    Changes(Change),
}

/// What [`How::Changes`] does to an answer.
#[derive(Clone, Copy)]
pub struct Change(pub fn(&mut ResponseBatchItem));

impl PartialEq for Change {
    fn eq(&self, _: &Change) -> bool {
        false
    }
}

impl Eq for Change {}

impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Change")
    }
}

impl Line {
    pub fn new(server: FakeServer) -> Line {
        Line {
            server: Shared(Arc::new(Mutex::new(server))),
            travelled: Arc::default(),
            sent: Arc::default(),
            cuts: Arc::default(),
            deferred: Arc::default(),
            turns: Arc::default(),
            late: Arc::default(),
            closes: Arc::default(),
        }
    }

    /// What happens to the request `number` from now, the first being 0.
    pub fn fail(&self, number: usize, how: How) {
        self.turn(number, Turn::Fails(how));
    }

    /// What another program does before the request `number` from now is sent, the
    /// first being 0.
    pub fn between(&self, number: usize, action: impl Fn(&Shared) + Send + Sync + 'static) {
        self.turn(number, Turn::Does(Arc::new(action)));
    }

    fn turn(&self, number: usize, turn: Turn) {
        let at = self.sent.lock().unwrap().len() + number;
        self.turns.lock().unwrap().push((at, turn));
    }

    /// Nothing else that a test said by its number happens.
    pub fn heal(&self) {
        self.turns.lock().unwrap().clear();
    }

    /// A request hook that lets each request go once the connection that
    /// [`How::Closes`] is closed: the client sees it always, and not only at times.
    pub fn once_closed(&self) -> impl Fn(&RequestMessage) -> Verdict + Send + Sync + use<> {
        let closes = Arc::clone(&self.closes);
        move |_| {
            while closes.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            Verdict::Send
        }
    }

    /// The server does what [`How::LateAfter`] still keeps.
    pub fn settle(&self) {
        self.do_late(usize::MAX);
    }

    fn do_late(&self, at: usize) {
        let due = |kept: &mut Late| kept.at <= at;
        let late: Vec<_> = self.late.lock().unwrap().extract_if(.., due).collect();
        for Late { request, .. } in late {
            self.server.clone().exchange(&request).unwrap();
        }
    }

    /// A line that fails as `script` says, to a server that wraps keys for real:
    /// what happens to each next request of an operation, separated by commas. For
    /// the common tests, whose list has the scripts: `Create:Defers:2`,
    /// `Poll:LostAfter`, `Destroy:Refuses:PermissionDenied`. One that begins with
    /// `3.0` is of KMIP 3.0, and has *Obliterate*; `rotates` and `rotates-3.0`, of what
    /// is rotated, makes pairs for real and lets two objects have one name.
    pub fn script(script: &str) -> Line {
        let mut steps = script.split(',').peekable();
        let rotates = steps.next_if(|step| step.starts_with("rotates"));
        let newer = rotates == Some("rotates-3.0") || steps.next_if_eq(&"3.0").is_some();
        let version = if newer { Version::V3_0 } else { Version::V2_1 };
        let mut server = FakeServer::new(&[version]);
        server.units = newer.then_some(0);
        server.wraps = Wraps::Well;
        server.authenticates = true;
        if rotates.is_some() {
            (server.computes, server.repeats_names) = (true, true);
        }
        let line = Line::new(server);
        for step in steps {
            // Its cryptography is real, and it takes data in parts.
            if step == "Streams" {
                let mut server = line.server.0.lock().unwrap();
                (server.computes, server.hashes, server.streams) = (true, true, true);
                continue;
            }
            // KMIP 3.0, with a KEM that needs no program.
            if step == "KEM" {
                let mut server = line.server.0.lock().unwrap();
                server.versions = vec![Version::V3_0];
                (server.post_quantum, server.pretends_kem) = (true, true);
                continue;
            }
            if rotates.is_some() && !step.contains(':') {
                let mut server = line.server.0.lock().unwrap();
                match step {
                    "PreActive" => server.rekeyed_state = Some(State::PreActive),
                    "KeepsNames" => server.keeps_names = true,
                    "SameKey" => server.rekeys = Some(Rekeys::None),
                    "OtherKey" => server.rekeys = Some(Rekeys::Shorter),
                    // The public one of a new pair, in an identifier that C text cannot hold.
                    "ZeroByte" => {
                        drop(server);
                        let change = Change(|item| {
                            let fields = item.payload.as_mut().unwrap();
                            let public = fields.last_mut().unwrap();
                            public.value = Value::TextString("public\0key".into());
                        });
                        line.cut(Operation::ReKeyKeyPair, 0, How::Changes(change));
                    }
                    "Hides" => server.refuses_once_rekeyed = vec![Operation::GetAttributes],
                    _ => panic!("not a step of a script: {step}"),
                }
                continue;
            }
            let mut words = step.split(':');
            let operation = words.next().and_then(Operation::from_wire_name);
            let how = match (words.next(), words.next()) {
                (Some("LostAfter"), None) => How::LostAfter,
                // After so many others.
                (Some("Closes"), Some(spare)) => {
                    line.cut(operation.unwrap(), spare.parse().unwrap(), How::Closes);
                    continue;
                }
                (Some("Holds"), None) => How::Holds,
                (Some("Silent"), None) => How::Silent,
                (Some("Empty"), None) => How::Empty,
                (Some("Defers"), Some(more)) => How::Defers(more.parse().unwrap()),
                (Some("LateAfter"), Some(more)) => How::LateAfter(more.parse().unwrap()),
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
    (failure(Some(operation), why)).with(|made| {
        made.result_status = ResultStatus::OperationPending.into();
        made.result_reason = None;
        made.result_message = None;
        made.asynchronous_correlation_value = value;
    })
}

impl Transport for Line {
    // It answers at once: every limit is kept.
    fn limit_next_exchange(&mut self, _: Option<Duration>) -> bool {
        true
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let operation = message.batch_items[0].operation.known().unwrap();
        let at = self.sent.lock().unwrap().len();
        let turns: Vec<Turn> = (self.turns.lock().unwrap())
            .extract_if(.., |(turn, _)| *turn == at)
            .map(|(_, turn)| turn)
            .collect();
        self.sent.lock().unwrap().push(message.clone());
        self.do_late(at);
        let mut how = self.next(operation);
        for turn in turns {
            match turn {
                Turn::Fails(fails) => how = Some(fails),
                Turn::Does(action) => action(&self.server),
            }
        }
        let answered = |item| {
            let header = ResponseHeader::new(message.header.version, NOW);
            let batch_items = vec![item];
            let answer = ResponseMessage::new(header).with(|made| made.batch_items = batch_items);
            Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
        };
        let refused = |operation, reason| failure(operation, (reason, "later".into()));
        let refusal = refused(Some(operation), ResultReason::ServerLimitExceeded);
        match how {
            Some(How::LostBefore) => {
                return Err(transport::Error::Io(ErrorKind::ConnectionReset.into()));
            }
            Some(How::LateAfter(more)) => {
                self.late.lock().unwrap().push(Late {
                    at: at + more,
                    request: request.to_vec(),
                });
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
            Some(How::Silent) => std::thread::sleep(Duration::from_secs(600)),
            Some(How::Empty) => return answered(ResponseBatchItem::success(operation, vec![])),
            Some(How::Changes(change)) => {
                let mut answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
                change.0(&mut answer.batch_items[0]);
                return Ok(ttlv::encode(&answer.encode().unwrap()).unwrap());
            }
            Some(How::Garbled) => return Ok(b"not a message of KMIP".to_vec()),
            Some(How::Closes) => self.closes.store(true, Ordering::SeqCst),
            Some(_) => return Err(transport::Error::Io(ErrorKind::ConnectionReset.into())),
            None => {}
        }
        let mut travelled = self.travelled.lock().unwrap();
        travelled.extend_from_slice(request);
        travelled.extend_from_slice(&answer);
        Ok(answer)
    }
}

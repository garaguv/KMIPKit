//! What the server of the tests answers of its administration, once it is told
//! which requests it answers later ([`FakeServer::later`]): Ping, Log, Delegated
//! Login, Logout, Query Asynchronous Requests, Poll, Cancel and Process.

use kmipkit::protocol::message::{RequestBatchItem, ResponseBatchItem};
use kmipkit::spec::{
    CancellationResult, Enumeration, Operation, ProcessingStage, ResultReason, ResultStatus, Tag,
    TicketType,
};
use kmipkit::ttlv::{Ttlv, Value};

use super::{Failure, FakeServer, NOW, failure};

/// A request that is answered later: a *Decrypt*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Later {
    /// Its *Asynchronous Correlation Value*.
    pub correlation_value: Vec<u8>,
    /// Whether it is done, and a Poll gives its result.
    pub done: bool,
}

/// What it decrypted.
pub const DATA: &[u8] = b"decrypted much later";

impl FakeServer {
    /// Its answer, if the operation is one of these and it does them.
    pub(super) fn administration(&mut self, item: &RequestBatchItem) -> Option<ResponseBatchItem> {
        let later = self.later.as_mut()?;
        let operation = item.operation.known()?;
        let named = item.payload.iter().find_map(|field| match &field.value {
            Value::ByteString(value) if field.tag == Tag::AsynchronousCorrelationValue => {
                Some(value)
            }
            _ => None,
        });
        let place = later
            .iter()
            .position(|one| Some(&one.correlation_value) == named);
        let place = place.ok_or_else(|| {
            let why = "no such request".to_string();
            (ResultReason::InvalidAsynchronousCorrelationValue, why)
        });
        let answer: Result<Vec<Ttlv>, Failure> = match operation {
            Operation::Ping | Operation::Log | Operation::Logout => Ok(Vec::new()),
            Operation::DelegatedLogin => {
                let kind = Value::Enumeration(TicketType::Login.value());
                let ticket = vec![
                    Ttlv::new(Tag::TicketType, kind),
                    Ttlv::new(Tag::TicketValue, Value::ByteString(vec![9; 32])),
                ];
                Ok(vec![Ttlv::structure(Tag::Ticket, ticket)])
            }
            Operation::QueryAsynchronousRequests => Ok(later.iter().map(told).collect()),
            Operation::Process => place.map(|at| later[at].done = true).map(|()| Vec::new()),
            Operation::Cancel => place.map(|at| {
                let of = later.remove(at);
                let result = match of.done {
                    true => CancellationResult::Completed,
                    false => CancellationResult::Canceled,
                };
                let result = Value::Enumeration(result.value());
                vec![correlation(&of), Ttlv::new(Tag::CancellationResult, result)]
            }),
            Operation::Poll => match place {
                Ok(at) if !later[at].done => {
                    let mut answer = ResponseBatchItem::success(Operation::Decrypt, Vec::new());
                    answer.result_status = ResultStatus::OperationPending.into();
                    answer.asynchronous_correlation_value = named.cloned();
                    answer.payload = None;
                    return Some(answer);
                }
                place => {
                    let answer = place.map(|_| {
                        let id = Value::TextString("fake-1".into());
                        vec![
                            Ttlv::new(Tag::UniqueIdentifier, id),
                            Ttlv::new(Tag::Data, Value::ByteString(DATA.into())),
                        ]
                    });
                    return Some(match answer {
                        Ok(payload) => ResponseBatchItem::success(Operation::Decrypt, payload),
                        Err(why) => failure(Some(Operation::Decrypt), why),
                    });
                }
            },
            _ => return None,
        };
        Some(match answer {
            Ok(payload) => ResponseBatchItem::success(operation, payload),
            Err(why) => failure(Some(operation), why),
        })
    }
}

fn correlation(of: &Later) -> Ttlv {
    let value = Value::ByteString(of.correlation_value.clone());
    Ttlv::new(Tag::AsynchronousCorrelationValue, value)
}

/// An *Asynchronous Request*.
fn told(of: &Later) -> Ttlv {
    let stage = match of.done {
        true => ProcessingStage::Completed,
        false => ProcessingStage::Submitted,
    };
    let fields = vec![
        correlation(of),
        Ttlv::new(
            Tag::Operation,
            Value::Enumeration(Operation::Decrypt.value()),
        ),
        Ttlv::new(
            Tag::SubmissionDate,
            Value::DateTimeExtended(NOW * 1_000_000),
        ),
        Ttlv::new(Tag::ProcessingStage, Value::Enumeration(stage.value())),
    ];
    Ttlv::structure(Tag::AsynchronousRequest, fields)
}

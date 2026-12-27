//! What a client can tell about each exchange as it happens: see
//! [`ClientBuilder::trace`](super::ClientBuilder::trace).

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use crate::logging;

/// Something a client did, given to the function set with
/// [`ClientBuilder::trace`](super::ClientBuilder::trace).
///
/// The messages are text made by [`codec::describe`](crate::codec::describe):
/// readable, and without the values that may be secret (keys, data,
/// passwords), so an event can be written to a log as it is.
/// `to_string()` gives the whole event as text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A request message is about to be sent.
    Request {
        /// The message.
        message: String,
    },
    /// A response message arrived and is valid TTLV, JSON or XML. It may
    /// still say that the server refused the request.
    Response {
        /// The message.
        message: String,
        /// The time since the request was first sent.
        elapsed: Duration,
    },
    /// The connection was lost and another is being opened.
    Reconnecting {
        /// The server's host.
        host: String,
        /// The server's port.
        port: u16,
    },
    /// An exchange failed and the request is being sent again; or the first
    /// connection could not be opened and is being tried again
    /// ([`ClientBuilder::connect_retry`](super::ClientBuilder::connect_retry)).
    Retrying {
        /// Which repetition this is, from 1.
        attempt: u32,
        /// How many the client was told it may make.
        attempts: u32,
        /// Why the exchange failed.
        error: String,
    },
    /// A call failed: this is the error it returns.
    Failed {
        /// The error.
        error: String,
        /// What may fix it ([`Error::hint`](super::Error::hint)).
        hint: Option<String>,
    },
    /// A call ended, well or not: one per call of the program (a batch is
    /// one call), after its `Failed` if it failed. What metrics are made
    /// of: see `kmipkit::telemetry` (feature `opentelemetry`). From 1.2.0 on.
    Call {
        /// The operation, as KMIP names it (`Create`, `Get`); `Batch` for
        /// a batch, and `Message` for one the program encoded itself.
        operation: String,
        /// How long the whole call took, retries and waits included.
        duration: Duration,
        /// The kind of error it failed with; `None` if it succeeded.
        error: Option<super::ErrorKind>,
        /// The server's *Result Reason*, as KMIP names it (`Item Not
        /// Found`), when the server refused and said why.
        reason: Option<String>,
    },
    /// The future of an asynchronous call was dropped before the call
    /// ended: by `tokio::time::timeout`, by `select!`, by a task that was
    /// aborted. One per such call, in the place of its `Call`: if it was
    /// `sent`, the server may have done what was asked. It is told by whoever drops the future. A
    /// future dropped while it waited for a connection of a pool had made
    /// no call yet, and has none: nothing was sent. From 1.4.0 on.
    Cancelled {
        /// The operation, as [`Call`](Event::Call) names it.
        operation: String,
        /// How long the call had taken when it was dropped.
        duration: Duration,
        /// Whether any of it may have been sent: false if the server
        /// certainly received nothing, as
        /// [`Error::nothing_was_sent`](super::Error::nothing_was_sent) says of
        /// an error. From 1.5.0 on.
        sent: bool,
    },
    /// A pool had every connection in use, and the call that asked for one
    /// waited this long for it (and perhaps got none: then the call fails
    /// with `PoolTimeout`). From 1.2.0 on.
    PoolWaited {
        /// How long it waited.
        waited: Duration,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Request { message } => write!(f, "kmip: request\n{message}"),
            Event::Response { message, elapsed } => {
                let elapsed = crate::logging::Time(*elapsed);
                write!(f, "kmip: response after {elapsed}\n{message}")
            }
            Event::Reconnecting { host, port } => {
                write!(
                    f,
                    "kmip: connection lost, connecting to {host}:{port} again"
                )
            }
            Event::Retrying {
                attempt,
                attempts,
                error,
            } => write!(f, "kmip: retry {attempt} of {attempts} after: {error}"),
            Event::Failed { error, hint } => {
                write!(f, "kmip: failed: {error}")?;
                if let Some(hint) = hint {
                    write!(f, "\nkmip: hint: {hint}")?;
                }
                Ok(())
            }
            Event::Call {
                operation,
                duration,
                error,
                reason,
            } => {
                let duration = crate::logging::Time(*duration);
                write!(f, "kmip: call {operation} took {duration}")?;
                match (error, reason) {
                    (None, _) => f.write_str(": ok"),
                    (Some(error), None) => write!(f, ": {}", error.name()),
                    (Some(error), Some(reason)) => write!(f, ": {} ({reason})", error.name()),
                }
            }
            Event::Cancelled {
                operation,
                duration,
                ..
            } => {
                let duration = crate::logging::Time(*duration);
                write!(f, "kmip: call {operation} took {duration}: CANCELLED")
            }
            Event::PoolWaited { waited } => {
                let waited = crate::logging::Time(*waited);
                write!(f, "kmip: waited {waited} for a connection of the pool")
            }
        }
    }
}

/// The function events are given to. Shared by the clients of a pool.
#[derive(Clone)]
pub(crate) struct Tracer(Arc<dyn Fn(&Event) + Send + Sync>);

impl Tracer {
    pub(super) fn new(function: impl Fn(&Event) + Send + Sync + 'static) -> Tracer {
        Tracer(Arc::new(function))
    }

    /// A panic of the function does not end the call: the server may have done
    /// its work, and the answer would be lost.
    pub(super) fn emit(&self, event: &Event) {
        if catch_unwind(AssertUnwindSafe(|| (self.0)(event))).is_err() {
            log::error!(target: logging::CLIENT, "a trace failed; the call goes on");
        }
    }
}

impl fmt::Debug for Tracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tracer")
    }
}

#[cfg(test)]
mod tests {
    use crate::client::ErrorKind;
    use crate::protocol::operations::DiscoverVersionsRequest;
    use crate::transport::{Error, Transport};
    use crate::{Client, Version};

    struct NotTheAnswer;

    impl Transport for NotTheAnswer {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_trace_that_panics_does_not_end_the_call() {
        let mut client = Client::over(NotTheAnswer, Version::V2_1);
        client.set_trace(|_| panic!("the trace panics"));
        let error = client
            .send(&DiscoverVersionsRequest::default())
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
    }
}

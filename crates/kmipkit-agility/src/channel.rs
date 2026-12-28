//! The connection a [`Store`](crate::Store) keeps to a central server
//! ([`Source::central`](crate::Source::central)): the store hands the
//! server its turn (*Set Endpoint Role*) and answers what it sends.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Weak};
use std::time::Duration;

use kmipkit::Version;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest, QueryRequest, QueryResponse};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::{Operation, ResultReason};

use crate::LOG_TARGET;
use crate::check;
use crate::store::{Connect, Pushed, Shared, kept_fingerprint, value_fingerprint};
use crate::yaml::MAX_BYTES;

/// How long a connection must have lasted for the next wait to start again
/// from the shortest.
const HELD: Duration = Duration::from_secs(60);

/// The store, unless it is closed or gone.
pub(crate) fn live(shared: &Weak<Shared>) -> Option<Arc<Shared>> {
    let shared = shared.upgrade()?;
    (!shared.closed.load(Ordering::SeqCst)).then_some(shared)
}

/// Starts the thread that keeps the connection open, opening it again
/// after a wait between `shortest` and `longest` when it is lost. Dropping
/// the sender returned stops it between connections; while connected, it
/// ends once the store is gone and the server sends anything.
pub(crate) fn start(
    shared: Weak<Shared>,
    connect: Connect,
    (shortest, longest): (Duration, Duration),
) -> Sender<()> {
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("kmipkit-agility-central".into())
        .spawn(move || {
            let mut wait = shortest;
            while live(&shared).is_some() {
                let mut channel = Channel {
                    shared: shared.clone(),
                    served: false,
                    closed: false,
                };
                let opened = std::time::Instant::now();
                listen(&connect, &mut channel);
                if channel.closed {
                    break;
                }
                // Only a connection that held: one the server closes as
                // soon as it is open is opened again less and less often.
                if channel.served && opened.elapsed() >= HELD {
                    wait = shortest;
                }
                if let Ok(()) | Err(RecvTimeoutError::Disconnected) =
                    stopped.recv_timeout(cut(wait))
                {
                    break;
                }
                wait = (wait * 2).min(longest);
            }
        })
        .expect("a thread for the store's central server");
    stop
}

/// One connection, from opening it to losing it.
fn listen(connect: &Connect, channel: &mut Channel) {
    let mut client = match connect() {
        Ok(client) => client,
        Err(error) => {
            log::warn!(target: LOG_TARGET, "cannot connect to the central server: {error}");
            find_out(channel);
            return;
        }
    };
    match std::panic::catch_unwind(AssertUnwindSafe(|| client.serve(channel))) {
        Ok(_) if channel.closed => {}
        Ok(Ok(end)) => {
            log::info!(target: LOG_TARGET, "the central server ended the connection ({end:?})")
        }
        Ok(Err(error)) => {
            log::warn!(target: LOG_TARGET, "the connection to the central server was lost: {error}")
        }
        Err(_) => {
            log::error!(target: LOG_TARGET, "serving the central server panicked; the connection is opened again")
        }
    }
    // Opened and lost without a word of the server: as if it had not been.
    if !channel.served {
        find_out(channel);
    }
}

/// The store may have nothing else that finds out that its server is gone:
/// reading its policies now says they cannot be had, if so it is, once.
/// `on_message` reads them again when the server is back.
fn find_out(channel: &Channel) {
    if let Some(shared) = live(&channel.shared)
        && !shared.lost()
    {
        shared.refresh();
    }
}

/// `wait`, less a random part of up to half of it.
fn cut(wait: Duration) -> Duration {
    let mut random = [0u8; 4];
    if openssl::rand::rand_bytes(&mut random).is_err() {
        return wait;
    }
    let part = f64::from(u32::from_le_bytes(random)) / f64::from(u32::MAX);
    wait.mul_f64(1.0 - part / 2.0)
}

/// What the store answers the server.
struct Channel {
    shared: Weak<Shared>,
    /// The server sent something on this connection.
    served: bool,
    /// The store is gone: the connection ends with the next request.
    closed: bool,
}

impl Channel {
    fn store(&mut self) -> Result<Arc<Shared>, Refusal> {
        live(&self.shared).ok_or_else(|| {
            self.closed = true;
            Refusal::new(
                ResultReason::PermissionDenied,
                "the program no longer follows policies: its store was closed",
            )
        })
    }
}

impl Handler for Channel {
    fn over(&self) -> bool {
        self.closed
    }

    fn on_message(&mut self, _: Version) {
        // The first message of the server on a connection: it pushes to it
        // from now on, so what changed before (a policy withdrawn since the
        // first read, or while the connection was lost) is read now. And so
        // it is while the policies cannot be had: the server is there, and
        // may give them again (a line of its assignments put back).
        let first = !std::mem::replace(&mut self.served, true);
        if let Some(shared) = live(&self.shared)
            && (first || shared.lost())
        {
            shared.refresh();
        }
    }

    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        let shared = self.store()?;
        let ManagedObject::OpaqueObject(object) = &put.object else {
            return Err(Refusal::new(
                ResultReason::InvalidObjectType,
                "a policy is sent as an Opaque Object",
            ));
        };
        let attributes = put.attributes.as_deref().unwrap_or_default();
        let name = attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Name(name) => Some(name.value.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                Refusal::new(ResultReason::MissingData, "a policy is sent with its Name")
            })?;
        let bytes = &object.opaque_data_value[..];
        if bytes.len() > MAX_BYTES {
            return Err(Refusal::new(
                ResultReason::InvalidField,
                format!("the policy {name:?} is over {MAX_BYTES} bytes"),
            ));
        }
        let id = put.unique_identifier.to_string();
        let fingerprint = kept_fingerprint(&id, attributes)
            .map_or_else(|| value_fingerprint(&id, bytes), Ok)
            .map_err(|why| Refusal::new(ResultReason::GeneralFailure, why))?;
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
            Refusal::new(
                ResultReason::InvalidField,
                format!("the policy {name:?} is not UTF-8 text"),
            )
        })?;
        shared
            .pushed(&name, fingerprint, text)
            .map_err(|refused| match refused {
                Pushed::Invalid(why) => Refusal::new(ResultReason::InvalidField, why),
                // Why is the program's alone, as in `check::told`: its logs have it.
                Pushed::Unread => Refusal::new(
                    ResultReason::GeneralFailure,
                    format!(
                        "whether the policy {name:?} is still given is not known, since the policies cannot be read; it is not put in force until they can"
                    ),
                ),
            })
    }

    fn on_notify(&mut self, notify: NotifyRequest) -> Result<(), Refusal> {
        let shared = self.store()?;
        shared.refresh();
        // A policy it still applies after reading its set again: kept, and
        // the server is told why.
        match shared.keeps(&notify.unique_identifier.to_string()) {
            Some(why) => Err(Refusal::new(ResultReason::PermissionDenied, why)),
            None => Ok(()),
        }
    }

    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        self.store()?;
        Ok(s2c::default_query(&query, version))
    }

    /// A *Query* with the extension of a check is a question about a policy
    /// (decision 0038): checked, never applied.
    fn on_message_extensions(
        &mut self,
        operation: Enumerated<Operation>,
        extensions: &[MessageExtension],
        _: Version,
    ) -> Result<Vec<MessageExtension>, Refusal> {
        let (questions, others): (Vec<_>, Vec<_>) =
            extensions.iter().cloned().partition(|extension| {
                extension.vendor_identification == check::VENDOR
                    && operation.known() == Some(Operation::Query)
            });
        s2c::default_message_extensions(&others)?;
        let Some(question) = questions.first() else {
            return Ok(Vec::new());
        };
        let shared = self.store()?;
        let answer = check::carried(question, check::MAX_QUESTION)
            .and_then(|question| check::answer(&shared, &question))
            .map(|answer| check::extension(&answer))
            .and_then(|answer| {
                // What the server would not read is not sent.
                check::carried(&answer, check::MAX_ANSWER)?;
                Ok(answer)
            })
            .map_err(|why| {
                let why = format!("the policy cannot be checked: {why}");
                Refusal::new(ResultReason::InvalidField, why)
            })?;
        Ok(vec![answer])
    }
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::objects::{KeyBlock, OpaqueObject};
    use kmipkit::spec::{CryptographicAlgorithm, PutFunction};

    use super::*;

    #[test]
    fn an_extension_that_is_not_a_question_is_not_understood() {
        let mut channel = Channel {
            shared: Weak::new(),
            served: false,
            closed: false,
        };
        let mut ask = |operation: Operation, vendor: &str, critical| {
            let mut extension = check::extension(&serde_json::json!({}));
            extension.vendor_identification = vendor.into();
            extension.criticality_indicator = critical;
            channel.on_message_extensions(operation.into(), &[extension], Version::V2_1)
        };
        assert!(ask(Operation::Query, "other", false).unwrap().is_empty());
        assert!(
            ask(Operation::Put, check::VENDOR, false)
                .unwrap()
                .is_empty()
        );
        for (operation, vendor) in [(Operation::Query, "other"), (Operation::Put, check::VENDOR)] {
            let refusal = ask(operation, vendor, true).unwrap_err();
            assert_eq!(refusal.reason, ResultReason::UnknownMessageExtension);
        }
    }

    #[test]
    fn what_is_not_a_policy_is_refused_and_a_policy_is_taken() {
        let store = crate::Store::builder(crate::Source::folder("nowhere")).build();
        let mut channel = Channel {
            shared: Arc::downgrade(&store.shared),
            served: false,
            closed: false,
        };
        let opaque = |bytes: &[u8]| {
            ManagedObject::OpaqueObject(OpaqueObject {
                opaque_data_type: 0x8000_0001,
                opaque_data_value: bytes.to_vec().into(),
            })
        };
        let mut put = |object, name: Option<&str>| {
            channel.on_put(PutRequest {
                unique_identifier: "1".into(),
                put_function: PutFunction::New.into(),
                replaced_unique_identifier: None,
                object,
                attributes: name.map(|name| vec![Attribute::Name(name.into())]),
            })
        };
        let policy: &[u8] = b"format: 1\nname: payments\n";
        let key = ManagedObject::SymmetricKey(KeyBlock::raw(
            vec![7; 16],
            CryptographicAlgorithm::Aes,
            128,
        ));
        for (object, name, reason, says) in [
            (
                key,
                Some("payments"),
                ResultReason::InvalidObjectType,
                "Opaque Object",
            ),
            (opaque(policy), None, ResultReason::MissingData, "its Name"),
            (
                opaque(&vec![b'#'; MAX_BYTES + 1]),
                Some("payments"),
                ResultReason::InvalidField,
                "bytes",
            ),
            (
                opaque(b"\xff"),
                Some("payments"),
                ResultReason::InvalidField,
                "not UTF-8",
            ),
            (
                opaque(b"format: 2\n"),
                Some("payments"),
                ResultReason::InvalidField,
                "format",
            ),
        ] {
            let refusal = put(object, name).unwrap_err();
            assert_eq!(refusal.reason, reason, "{says}");
            assert!(format!("{refusal:?}").contains(says), "{refusal:?}");
        }
        assert!(store.policies().is_empty());
        put(opaque(policy), Some("payments")).unwrap();
        assert_eq!(store.policies().len(), 1);

        // Without its store, it ends, and the connection with the answer.
        drop(store);
        let refusal = put(opaque(policy), Some("payments")).unwrap_err();
        assert_eq!(refusal.reason, ResultReason::PermissionDenied);
        assert!(channel.over());
    }
}

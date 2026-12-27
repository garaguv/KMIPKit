//! What a message can ask for beyond one operation: batches, the ID
//! Placeholder, what to do when a request of a batch fails, the
//! Asynchronous Indicator, and the most bytes of the answer.

use kmipkit::client::HeaderFields;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::message::MessageExtension;
use kmipkit::spec::{
    AsynchronousIndicator, BatchErrorContinuationOption, QueryFunction, ResultReason, ResultStatus,
    State,
};
use kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit::{Error, Version, codec};

use super::versions::finish;
use crate::harness::{Area, Fail, Outcome, Session, ensure};
use crate::kit::{self, cipher_usage};

const AREA: Area = Area::Message;

pub fn run(s: &mut Session) {
    batches(s);
    asynchronous(s);
    maximum_response_size(s);
    client_correlation_value(s);
    message_extension(s);
}

/// Whether the object exists, by asking for its attributes.
fn exists(s: &mut Session, id: &Identifier) -> bool {
    s.go("Get Attributes", |c| c.get_attributes(id)).is_ok() || kit::all_attributes(s, id).is_ok()
}

fn batches(s: &mut Session) {
    s.check(
        AREA,
        "Batch: several operations in one message",
        "Create, Create and Query",
        "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then Get of each key",
        |s| {
            let (first_name, second_name) = (s.name(), s.name());
            let client = s.client()?;
            let first = client
                .create_aes_key(256)
                .name(first_name)
                .usage(cipher_usage())
                .into_request();
            let second = client
                .create_aes_key(128)
                .name(second_name)
                .usage(cipher_usage())
                .into_request();
            let query = client.query([QueryFunction::QueryOperations]).into_request();
            let mut batch = client.batch();
            let (first, second, query) = (
                batch.add(&first).map_err(|e| s_fail("Batch", e))?,
                batch.add(&second).map_err(|e| s_fail("Batch", e))?,
                batch.add(&query).map_err(|e| s_fail("Batch", e))?,
            );
            let results = batch.send().map_err(|e| s_fail("Batch", e))?;
            ensure(results.len() == 3, || {
                format!("{} answers for 3 requests", results.len())
            })?;
            let first = results.get(&first);
            let second = results.get(&second);
            for created in [&first, &second].into_iter().flatten() {
                s.track(&created.unique_identifier);
            }
            let first = first.map_err(|e| s_fail("Create (1st)", e))?;
            let second = second.map_err(|e| s_fail("Create (2nd)", e))?;
            let query = results.get(&query).map_err(|e| s_fail("Query", e))?;
            ensure(!query.operations.is_empty(), || "Query returned no operations".into())?;
            let key = kit::get_bytes(s, &first.unique_identifier)?;
            ensure(key.len() == 32, || format!("the first key has {} bytes", key.len()))?;
            let key = kit::get_bytes(s, &second.unique_identifier)?;
            ensure(key.len() == 16, || format!("the second key has {} bytes", key.len()))
        },
    );

    for (variant, omitted) in [
        (
            "written as the Unique Identifier Enumeration value ID Placeholder",
            false,
        ),
        ("by leaving the Unique Identifier out", true),
    ] {
        s.check(
            AREA,
            "Batch: ID Placeholder",
            variant,
            "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes (State)",
            |s| {
                // 2.x reads a request without it as the ID Placeholder; in
                // 3.0 the placeholder is always written.
                if omitted && s.version() >= Version::V3_0 {
                    return Err(Fail(Outcome::NotInVersion(
                        "KMIP 3.0 requires the Unique Identifier".into(),
                    )));
                }
                let name = s.name();
                let client = s.client()?;
                let create = client
                    .create_aes_key(256)
                    .name(name)
                    .usage(cipher_usage())
                    .into_request();
                let mut activate = client.activate(Identifier::placeholder()).into_request();
                let mut get = client.get(Identifier::placeholder()).into_request();
                if omitted {
                    activate.unique_identifier = None;
                    get.unique_identifier = None;
                }
                let mut batch = client.batch();
                let created = batch.add(&create).map_err(|e| s_fail("Batch", e))?;
                let activated = batch.add(&activate).map_err(|e| s_fail("Batch", e))?;
                let got = batch.add(&get).map_err(|e| s_fail("Batch", e))?;
                let results = batch.send().map_err(|e| s_fail("Batch", e))?;
                let id = results
                    .get(&created)
                    .map_err(|e| s_fail("Create", e))?
                    .unique_identifier;
                s.track(&id);
                if let Err(error) = results.get(&activated) {
                    let message = match results.raw_json().text() {
                        Some(text) if !results.raw_json().is_empty() => Some(text.to_string()),
                        _ => kmipkit::ttlv::decode(results.raw_ttlv().bytes())
                            .ok()
                            .and_then(|tree| codec::json::encode(&tree).ok()),
                    };
                    if let Some(message) = message {
                        s.note(format!("the response message: `{message}`"));
                    }
                    return Err(s_fail("Activate", error));
                }
                let key = results.get(&got).map_err(|e| s_fail("Get", e))?;
                ensure(key.unique_identifier == id, || {
                    format!("Get returned {} after creating {id}", key.unique_identifier)
                })?;
                ensure(key.object.key_bytes().map(<[u8]>::len) == Some(32), || {
                    format!("Get returned {}", kit::describe(&key.object))
                })?;
                kit::expect_state(s, &id, State::Active)
            },
        );
    }

    for (variant, option) in [
        ("no Batch Error Continuation Option", None),
        ("Stop", Some(BatchErrorContinuationOption::Stop)),
    ] {
        s.check(
            AREA,
            "Batch Error Continuation Option: Stop (and the default)",
            variant,
            "One message with Create, Get of an object that does not exist, and Create; then Get Attributes of the first key and Locate (the Name of the second, which must find nothing)",
            |s| {
                let (first_name, second_name) = (s.name(), s.name());
                let client = s.client()?;
                let first = client.create_aes_key(256).name(first_name).into_request();
                let missing = client.get("kmipkit-interop-no-such-object").into_request();
                let last = client.create_aes_key(256).name(&second_name).into_request();
                let mut batch = client.batch();
                if let Some(option) = option {
                    batch = batch.on_error(option);
                }
                let first = batch.add(&first).map_err(|e| s_fail("Batch", e))?;
                let missing = batch.add(&missing).map_err(|e| s_fail("Batch", e))?;
                let last = batch.add(&last).map_err(|e| s_fail("Batch", e))?;
                let results = batch.send().map_err(|e| s_fail("Batch", e))?;
                let first = results.get(&first).map_err(|e| s_fail("Create (1st)", e))?;
                s.track(&first.unique_identifier);
                let failed = results.get(&missing);
                let after = results.get(&last);
                if let Ok(created) = &after {
                    s.track(&created.unique_identifier);
                }
                ensure(matches!(failed, Err(Error::Server { .. })), || {
                    format!("Get of an object that does not exist: {failed:?}")
                })?;
                s.note(format!(
                    "the request after the failure: {}",
                    describe(&after)
                ));
                ensure(
                    matches!(after, Err(Error::NotPerformed | Error::Server { .. })),
                    || "the server did not stop at the request that failed".into(),
                )?;
                let found = s.go("Locate", |c| c.locate().name(&second_name))?;
                for id in &found.unique_identifiers {
                    s.track(id);
                }
                ensure(found.unique_identifiers.is_empty(), || {
                    "the server performed the request after the one that failed".into()
                })?;
                ensure(exists(s, &first.unique_identifier), || {
                    "the object created before the failure does not exist".into()
                })
            },
        );
    }

    s.check(
        AREA,
        "Batch Error Continuation Option: Continue",
        "a failure in the middle",
        "One message (Continue) with Create, Get of an object that does not exist, and Create; then Get Attributes of both keys",
        |s| {
            let (first_name, second_name) = (s.name(), s.name());
            let client = s.client()?;
            let first = client.create_aes_key(256).name(first_name).into_request();
            let missing = client.get("kmipkit-interop-no-such-object").into_request();
            let last = client.create_aes_key(256).name(second_name).into_request();
            let mut batch = client
                .batch()
                .on_error(BatchErrorContinuationOption::Continue);
            let first = batch.add(&first).map_err(|e| s_fail("Batch", e))?;
            let missing = batch.add(&missing).map_err(|e| s_fail("Batch", e))?;
            let last = batch.add(&last).map_err(|e| s_fail("Batch", e))?;
            let results = batch.send().map_err(|e| s_fail("Batch", e))?;
            let first = results.get(&first);
            let last = results.get(&last);
            for created in [&first, &last].into_iter().flatten() {
                s.track(&created.unique_identifier);
            }
            let failed = results.get(&missing);
            ensure(matches!(failed, Err(Error::Server { .. })), || {
                format!("Get of an object that does not exist: {failed:?}")
            })?;
            let first = first.map_err(|e| s_fail("Create (1st)", e))?;
            let last = last.map_err(|e| s_fail("Create (after the failure)", e))?;
            ensure(first.unique_identifier != last.unique_identifier, || {
                "both Create answer with the same Unique Identifier".into()
            })?;
            for created in [&first, &last] {
                ensure(exists(s, &created.unique_identifier), || {
                    format!("{} was created and does not exist", created.unique_identifier)
                })?;
            }
            Ok(())
        },
    );

    s.check(
        AREA,
        "Batch Error Continuation Option: Undo",
        "a failure after a Create",
        "One message (Undo) with Create and Get of an object that does not exist; then Locate (the Name of the key)",
        |s| {
            let name = s.name();
            let client = s.client()?;
            let create = client.create_aes_key(256).name(&name).into_request();
            let missing = client.get("kmipkit-interop-no-such-object").into_request();
            let mut batch = client.batch().on_error(BatchErrorContinuationOption::Undo);
            let created = batch.add(&create).map_err(|e| s_fail("Batch", e))?;
            let missing = batch.add(&missing).map_err(|e| s_fail("Batch", e))?;
            let results = batch.send().map_err(|e| s_fail("Batch", e))?;
            let created = results.get(&created);
            if let Ok(created) = &created {
                s.track(&created.unique_identifier);
            }
            s.note(format!("the Create that was undone: {}", describe(&created)));
            let failed = results.get(&missing);
            ensure(matches!(failed, Err(Error::Server { .. })), || {
                format!("Get of an object that does not exist: {failed:?}")
            })?;
            ensure(
                matches!(&created, Err(Error::Server { status, .. }) if *status == ResultStatus::OperationUndone),
                || format!("the Create before the failure is answered with {}", describe(&created)),
            )?;
            let found = s.go("Locate", |c| c.locate().name(&name))?;
            ensure(found.unique_identifiers.is_empty(), || {
                "the object of the undone Create still exists".into()
            })
        },
    );
}

fn asynchronous(s: &mut Session) {
    for (row, indicator) in [
        (
            "Asynchronous Indicator: Prohibited",
            AsynchronousIndicator::Prohibited,
        ),
        (
            "Asynchronous Indicator: Optional",
            AsynchronousIndicator::Optional,
        ),
        (
            "Asynchronous Indicator: Mandatory",
            AsynchronousIndicator::Mandatory,
        ),
    ] {
        s.check(
            AREA,
            row,
            "on a Create",
            "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, Poll, whose answer must be that of the Create, and Locate (the Name)",
            |s| {
                let name = s.name();
                let answer = s
                    .client()?
                    .create_aes_key(256)
                    .name(&name)
                    .usage(cipher_usage())
                    .asynchronous(indicator)
                    .send();
                if let Ok(created) = &answer {
                    s.track(&created.unique_identifier);
                }
                s.note(format!("the server's answer: {}", describe(&answer)));
                // The key of a pending Create must not be left behind.
                let finished = match &answer {
                    Err(Error::Pending(correlation)) => finish(s, &name, correlation).map(|_| ()),
                    _ => Ok(()),
                };
                match (indicator, answer) {
                    (AsynchronousIndicator::Mandatory, Ok(_)) => Err(Fail::wrong(
                        "the server performed the request synchronously, with no Asynchronous Correlation Value",
                    )),
                    (_, Ok(_)) => Ok(()),
                    (AsynchronousIndicator::Prohibited, Err(Error::Pending(_))) => Err(Fail::wrong(
                        "the server answered Operation Pending to a request that prohibits it",
                    )),
                    (_, Err(Error::Pending(_))) => finished,
                    (_, Err(error)) => Err(s_fail("Create", error)),
                }
            },
        );
    }
}

/// A *Message Extension* of a vendor that no server knows. If it is critical
/// the server has to reject the whole message; if it is not, KMIP says that it
/// may go on as if it were not there, and does not oblige it (2.1, 9.13).
fn message_extension(s: &mut Session) {
    for (variant, critical, sent) in [
        (
            "not critical",
            false,
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is not critical: the server may pass over it",
        ),
        (
            "critical",
            true,
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is critical: the server must refuse the message",
        ),
    ] {
        s.check(AREA, "Message Extension", variant, sent, |s| {
            let extension = MessageExtension {
                vendor_identification: "kmipkit.interop".into(),
                criticality_indicator: critical,
                vendor_extension: vec![Ttlv::new(
                    TagId::new(0x54_F001).expect("an extension tag"),
                    Value::TextString("kmipkit-interop".into()),
                )],
            };
            let answer = s
                .client()?
                .query([QueryFunction::QueryOperations])
                .message_extension(extension)
                .send();
            match s.keep(answer) {
                Ok(_) if critical => Err(Fail::wrong(
                    "the server did what was asked, and did not refuse a critical extension that it does not know",
                )),
                Ok(_) => {
                    s.note("the server passed over the extension");
                    Ok(())
                }
                Err(Error::Server { reason, .. }) => {
                    let reason = reason.map_or("no Result Reason".into(), |reason| reason.to_string());
                    s.note(format!("the server refused the message: {reason}"));
                    Ok(())
                }
                Err(error) => Err(s_fail("Query", error)),
            }
        });
    }
}

/// Whether the server minds the most bytes the client says it can receive.
fn maximum_response_size(s: &mut Session) {
    s.check(
        AREA,
        "Maximum Response Size",
        "on a Query",
        "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: it must be refused with Response Too Large",
        |s| {
            let answer = s
                .client()?
                .query([QueryFunction::QueryOperations])
                .header_fields(HeaderFields::new().maximum_response_size(64))
                .send();
            match answer {
                Ok(_) => Err(Fail::wrong(
                    "the server answered with more bytes than the Maximum Response Size of the request",
                )),
                Err(Error::Server {
                    reason: Some(reason),
                    ..
                }) if reason == ResultReason::ResponseTooLarge => Ok(()),
                Err(error) => Err(s_fail("Query", error)),
            }
        },
    );
}

/// The server logs it, which nobody sees from here: what is tried is that it
/// is no obstacle.
fn client_correlation_value(s: &mut Session) {
    s.check(
        AREA,
        "Client Correlation Value",
        "on a Query",
        "Query (Query Operations) with a Client Correlation Value",
        |s| {
            let answer = s
                .client()?
                .query([QueryFunction::QueryOperations])
                .client_correlation_value("kmipkit-interop")
                .send();
            let answer = s.keep(answer).map_err(|error| s_fail("Query", error))?;
            ensure(!answer.operations.is_empty(), || {
                "the answer has no operations".into()
            })
        },
    );
}

/// A failure of a step, classified as the harness does.
fn s_fail(step: &str, error: Error) -> Fail {
    Session::fail(step, error)
}

fn describe<T>(result: &Result<T, Error>) -> String {
    match result {
        Ok(_) => "Success".into(),
        Err(Error::Server {
            status,
            reason,
            message,
            ..
        }) => format!(
            "{status}{}{}",
            reason.map_or(String::new(), |r| format!(", {r}")),
            message.as_ref().map_or(String::new(), |m| format!(": {m}"))
        ),
        Err(Error::NotPerformed) => "no answer (not performed)".into(),
        Err(Error::Pending(_)) => "Operation Pending".into(),
        Err(other) => other.to_string(),
    }
}

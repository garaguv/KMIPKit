//! The general door: any operation of KMIP or of a vendor, and any message,
//! sent as it is written in a file; and the messages themselves, read without a
//! server.

use std::fs::File;

use kmipkit::client::{CallOptions, Receipt};
use kmipkit::codec::{Naming, describe_naming, json, xml};
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::message::{
    EphemeralSetting, RequestBatchItem, RequestMessage, ResponseMessage,
};
use kmipkit::spec::{
    AsynchronousIndicator, BatchErrorContinuationOption, Operation, ResultStatus, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Limits, Ttlv, Value as Is};
use kmipkit::{Client, Error, Secret, Version};
use serde_json::{Value, json};

use super::{DRY_RUN, OUT, OWNER_ONLY, YES, fill, hex, named, owner_file};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag};
use crate::connection::Settings;
use crate::{Done, FAILED, Failure, OK, dry_run, items, one_line, plain};

const OPERATION: Flag = flag(
    "operation",
    "NAME|NUMBER",
    "What a file with only a Request Payload asks for: an operation of KMIP or of a vendor (--vendor) by its name, or by its number, as 0x80000001.",
);
const ON_ERROR: Flag = flag(
    "on-error",
    "stop|continue|undo",
    "Of several operations: what the server does with the rest when one fails. Default: stop.",
);
const ASYNCHRONOUS: Flag = flag(
    "asynchronous",
    "optional|mandatory",
    "The server may answer later, or has to: the answer is then a correlation value, with which Poll asks for the result.",
);
const AS: Flag = flag(
    "as",
    "json|xml|ttlv",
    "The encoding of what is written. Default: that of the file read.",
);
const SHOW: Flag = flag(
    "show",
    "",
    "Print it whole on standard output, with its keys, data and passwords.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "send",
        "FILE|-",
        &[
            OPERATION,
            ON_ERROR,
            ASYNCHRONOUS,
            AS,
            OUT,
            SHOW,
            YES,
            DRY_RUN,
        ],
        "Sends what no other command does: any operation, or several, written in JSON, XML or TTLV. A Request Payload with --operation, a Batch Item, a Request Message without header (the connection gives it), or a whole one, sent as it is. The answer is told without its secrets, unless --out or --show. Asks first, but for what changes nothing.",
        "kmipkit send ping.json --operation Ping",
        Run::Settings(send),
    ),
    command(
        "message show",
        "FILE|-",
        &[],
        "A message or any item of KMIP, in JSON, XML or TTLV, as text for a person, without its secrets. Needs no server.",
        "kmipkit message show answer.ttlv",
        Run::Settings(show),
    ),
    command(
        "message convert",
        "FILE|-",
        &[AS, OUT, SHOW],
        "Writes a message or any item of KMIP in another encoding. Needs no server.",
        "kmipkit message convert request.xml --as json --out request.json",
        Run::Settings(convert),
    ),
];

/// The operations `send` does not ask about, besides those that change nothing:
/// they use a key, or make something new.
const HARMLESS: &[Operation] = &[
    Operation::Create,
    Operation::CreateKeyPair,
    Operation::Decapsulate,
    Operation::Decrypt,
    Operation::DeriveKey,
    Operation::Encapsulate,
    Operation::Encrypt,
    Operation::Hash,
    Operation::Log,
    Operation::Mac,
    Operation::MacVerify,
    Operation::ObtainLease,
    Operation::Poll,
    Operation::Register,
    Operation::RngRetrieve,
    Operation::Sign,
    Operation::SignatureVerify,
];

/// What the file has.
enum Given {
    /// The fields of a *Request Payload*, for this operation.
    Payload(Enumerated<Operation>, Vec<Ttlv>),
    /// *Batch Items*, for which the connection writes the header.
    Items(Vec<Ttlv>),
    /// A message with its header, or bytes that are none: sent as they are.
    Whole(Secret<Vec<u8>>, Result<Ttlv, String>),
}

fn send(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    // Before the server does anything: an answer that cannot be written is lost.
    let out = args.value("out").filter(|_| !args.on("dry-run"));
    let file = out.map(owner_file).transpose()?;
    exchange(args, settings, file).inspect_err(|_| {
        if let Some(out) = out {
            let _ = std::fs::remove_file(out);
        }
    })
}

fn exchange(args: &Args, settings: &Settings, out: Option<File>) -> Result<Done, Failure> {
    let path = args.operand()?;
    let names = settings.names()?;
    let on_error = args
        .value("on-error")
        .map(|text| named::<BatchErrorContinuationOption>("on-error", text))
        .transpose()?;
    let asynchronous = args
        .value("asynchronous")
        .map(|text| named::<AsynchronousIndicator>("asynchronous", text))
        .transpose()?;
    let chosen = encoding(args)?;
    let (given, read) = given(args, &items::bytes(path)?, path, &names)?;
    if matches!(given, Given::Whole(..)) && (on_error.is_some() || asynchronous.is_some()) {
        return Err(Failure::Usage(format!(
            "{path} has its own header, which is sent as it is: --on-error and --asynchronous go in it"
        )));
    }
    let (mut client, _) = settings.connect(args)?;
    let version = client.version();
    let alone = matches!(given, Given::Payload(..));
    // How many results there have to be, if what was sent says it.
    let mut asked_for = Some(1);
    let (answer, sent) = match given {
        Given::Whole(bytes, message) => {
            let (what, told) = match &message {
                Ok(message) => (operations_of(message), describe_naming(message, &names)),
                Err(why) => (
                    None,
                    format!("{path} is no message that can be read ({why})\n"),
                ),
            };
            ask(args, what, &told)?;
            asked_for = message.ok().map(|message| {
                let items = message.children_with(Tag::BatchItem);
                items.count()
            });
            let answer = client.exchange_message(&bytes, &CallOptions::new())?;
            let answer = ttlv::decode(&answer).map_err(|error| {
                Failure::Other(format!("the answer is not TTLV: {error}"), None)
            })?;
            (answer, None)
        }
        Given::Payload(operation, payload) => {
            let item = RequestBatchItem::new(operation, payload);
            batch(
                args,
                &mut client,
                vec![item],
                on_error,
                asynchronous,
                &names,
            )?
        }
        Given::Items(items) => {
            let items = typed(&items, version).map_err(|why| wrong(path, &why))?;
            asked_for = Some(items.len());
            batch(args, &mut client, items, on_error, asynchronous, &names)?
        }
    };
    // Its error, with what may fix it, as that of any other command.
    if let Some(error) = sent {
        return Err(error.into());
    }
    let results: Vec<&Ttlv> = answer.children_with(Tag::BatchItem).collect();
    let whole = match (alone, results.as_slice()) {
        (true, [only]) => only.child(Tag::ResponsePayload),
        _ => Some(&answer),
    };
    let mut done = told(args, &results, whole, out, chosen.unwrap_or(read), &names)?;
    if let Some(why) = incomplete(&answer, results.len(), asked_for).filter(|_| done.code == OK) {
        eprintln!("kmipkit: {}", one_line(&why));
        done.code = FAILED;
    }
    Ok(done)
}

/// Reads the file: what it has, by its root, and its encoding.
fn given(
    args: &Args,
    bytes: &[u8],
    path: &str,
    names: &Naming,
) -> Result<(Given, Encoding), Failure> {
    let operation = args.value("operation");
    let (item, encoding) = match items::item(bytes, names) {
        Ok(read) => read,
        // Bytes that are no TTLV are for who tests what a server does with them.
        Err(why) if operation.is_none() && why.starts_with("not TTLV") => {
            let whole = Given::Whole(Secret::new(bytes.to_vec()), Err(why));
            return Ok((whole, Encoding::Json));
        }
        Err(why) => return Err(wrong(path, &why)),
    };
    let fields = || item.children().to_vec();
    let given = match (item.tag.known(), operation) {
        (Some(Tag::RequestPayload), Some(text)) => {
            Given::Payload(operation_named(text, names)?, fields())
        }
        (Some(Tag::RequestPayload), None) => {
            return Err(wrong(path, "a Request Payload needs --operation NAME"));
        }
        (_, Some(_)) => {
            return Err(wrong(
                path,
                "--operation is for a file that is a Request Payload",
            ));
        }
        (Some(Tag::BatchItem), _) => Given::Items(vec![item]),
        (Some(Tag::RequestMessage), _) if item.child(Tag::RequestHeader).is_none() => {
            Given::Items(fields())
        }
        (Some(Tag::RequestMessage), _) => {
            // Of TTLV the very bytes: a field a person wrote wrong is sent wrong.
            let whole = match encoding {
                Encoding::Ttlv => Secret::new(bytes.to_vec()),
                _ => items::write(&item, Encoding::Ttlv, names)?,
            };
            Given::Whole(whole, Ok(item))
        }
        _ => {
            return Err(wrong(
                path,
                "what is sent is a Request Message, a Batch Item, or a Request Payload with --operation",
            ));
        }
    };
    Ok((given, encoding))
}

fn wrong(path: &str, why: &str) -> Failure {
    Failure::Usage(format!("{path}: {why}"))
}

/// An operation by its name, of KMIP or of a vendor, or by its number.
fn operation_named(text: &str, names: &Naming) -> Result<Enumerated<Operation>, Failure> {
    let number = match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    };
    let of_a_vendor = || {
        let values = names.vendors.iter().flat_map(|vendor| vendor.values);
        let mut own = values.filter(|value| value.tags.contains(&Tag::Operation));
        own.find(|value| value.name.eq_ignore_ascii_case(text) || value.wire_name == text)
            .map(|value| value.value)
    };
    number
        .or_else(of_a_vendor)
        .map(Enumerated::from_value)
        .or_else(|| items::find::<Operation>(text).map(Enumerated::from))
        .ok_or_else(|| {
            Failure::Usage(format!(
                "--operation {text}: no operation of KMIP; one of a vendor has a number, as 0x80000001, or a name with --vendor"
            ))
        })
}

/// The items as the library has them. Each is read in a message of its own, of
/// `version`: in one with several KMIP 2.x wants their identifiers, which the
/// connection gives.
fn typed(items: &[Ttlv], version: Version) -> Result<Vec<RequestBatchItem>, String> {
    if items.is_empty() {
        return Err("it has no Batch Item".into());
    }
    let space = RequestBatchItem::new(Operation::Ping, Vec::new());
    let message = RequestMessage::new(version, vec![space]).encode();
    let message = message.map_err(|error| error.to_string())?;
    let header = message.child(Tag::RequestHeader).cloned();
    let mut read = Vec::new();
    for item in items {
        let fields = header.iter().chain([item]).cloned().collect();
        let message = RequestMessage::decode(&Ttlv::structure(Tag::RequestMessage, fields));
        read.extend(message.map_err(|error| error.to_string())?.batch_items);
    }
    if read.iter().any(|item| item.unique_batch_item_id.is_some()) {
        return Err("the connection gives each Batch Item its Unique Batch Item ID: leave it out, or write the header too".into());
    }
    Ok(read)
}

/// Sends the items in a message with the header of the connection, and gives the
/// *Response Message*; and the refusal, if there was one item and it was.
fn batch(
    args: &Args,
    client: &mut Client,
    items: Vec<RequestBatchItem>,
    on_error: Option<BatchErrorContinuationOption>,
    asynchronous: Option<AsynchronousIndicator>,
    names: &Naming,
) -> Result<(Ttlv, Option<Error>), Failure> {
    let version = client.version();
    let operations = items.iter().map(|item| item.operation).collect();
    let shown: Vec<Ttlv> = (items.iter())
        .map(|item| Ttlv::structure(Tag::RequestPayload, item.payload.clone()))
        .collect();
    let shown: String = shown
        .iter()
        .map(|item| describe_naming(item, names))
        .collect();
    ask(args, Some(operations), &shown)?;
    let mut batch = client.batch();
    if let Some(option) = on_error {
        batch = batch.on_error(option);
    }
    if let Some(indicator) = asynchronous {
        batch = batch.asynchronous(indicator);
    }
    let mut receipts: Vec<Receipt<Ttlv>> = Vec::new();
    for item in items {
        let receipt = batch.add_operation(item.operation.value(), item.payload)?;
        match item.ephemeral {
            None | Some(EphemeralSetting::Flag(false)) => {}
            Some(of) if of == EphemeralSetting::Flag(true) || is_data(of) => {
                batch.ephemeral(&receipt)?;
            }
            Some(_) => {
                return Err(Failure::Usage(format!(
                    "this Ephemeral of KMIP {version} goes in a message with its header"
                )));
            }
        }
        batch.message_extensions(&receipt, item.message_extensions)?;
        receipts.push(receipt);
    }
    let results = batch.send()?;
    let refused = match receipts.as_slice() {
        [only] => results.payload(only).err(),
        _ => None,
    };
    let refused = refused.filter(|error| !matches!(error, Error::Pending(_)));
    // It is only in the encoding of the connection, which has read it already.
    let limits = Limits::default();
    let answer = match (results.raw_json().text(), results.raw_xml().text()) {
        (Some(text), _) => json::decode_naming(text, &limits, names).map_err(|e| e.to_string()),
        (_, Some(text)) => xml::decode_naming(text, &limits, names).map_err(|e| e.to_string()),
        _ => ttlv::decode(results.raw_ttlv().bytes()).map_err(|e| e.to_string()),
    };
    let answer = answer.map_err(|error| {
        let why = one_line(&error);
        Failure::Other(format!("the answer cannot be read: {why}"), None)
    })?;
    Ok((answer, refused))
}

fn is_data(of: EphemeralSetting) -> bool {
    use kmipkit::spec::Ephemeral;
    matches!(of, EphemeralSetting::Mode(mode) if mode == Ephemeral::Data)
}

/// The operations of a *Request Message*; `None` if one is not said.
fn operations_of(message: &Ttlv) -> Option<Vec<Enumerated<Operation>>> {
    let items = message.children_with(Tag::BatchItem);
    items
        .map(|item| match item.child(Tag::Operation)?.value {
            Is::Enumeration(number) => Some(Enumerated::from_value(number)),
            _ => None,
        })
        .collect()
}

/// Asks before anything but what is known to change nothing, to use a key or to
/// make something new. Nobody knows what an operation of a vendor does.
fn ask(
    args: &Args,
    operations: Option<Vec<Enumerated<Operation>>>,
    message: &str,
) -> Result<(), Failure> {
    let harmless = |operation: &Enumerated<Operation>| {
        dry_run::reads(*operation) || HARMLESS.iter().any(|known| operation == known)
    };
    let asked = match &operations {
        Some(all) if !all.is_empty() && all.iter().all(harmless) => return Ok(()),
        Some(all) => all
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        None => "what it cannot read".into(),
    };
    confirm(
        args,
        &format!("{message}This asks the server for {asked}, which may not be undone."),
    )
}

/// The encoding of `--as`.
fn encoding(args: &Args) -> Result<Option<Encoding>, Failure> {
    match args.value("as") {
        None => Ok(None),
        Some("json") => Ok(Some(Encoding::Json)),
        Some("xml") => Ok(Some(Encoding::Xml)),
        Some("ttlv") => Ok(Some(Encoding::Ttlv)),
        Some(other) => Err(Failure::Usage(format!("--as {other}: json, xml or ttlv"))),
    }
}

fn encoding_name(encoding: Encoding) -> &'static str {
    match encoding {
        Encoding::Json => "json",
        Encoding::Xml => "xml",
        _ => "ttlv",
    }
}

/// Why an answer without a failure is not a success either, if it is not.
fn incomplete(answer: &Ttlv, results: usize, asked_for: Option<usize>) -> Option<String> {
    if let Err(error) = ResponseMessage::decode(answer) {
        return Some(format!("the answer is not as KMIP says: {error}"));
    }
    match asked_for {
        Some(asked) if asked != results => Some(format!(
            "the answer has {results} results, and {asked} operations were asked for"
        )),
        None if results == 0 => Some("the answer has no result".into()),
        _ => None,
    }
}

/// What was answered: each result, and the answer whole where it was asked for.
fn told(
    args: &Args,
    results: &[&Ttlv],
    whole: Option<&Ttlv>,
    file: Option<File>,
    encoding: Encoding,
    names: &Naming,
) -> Result<Done, Failure> {
    let show = args.on("show");
    let (mut answers, mut text, mut code) = (Vec::new(), String::new(), OK);
    for result in results {
        let field = |tag: Tag| result.child(tag);
        let said = |tag: Tag| field(tag).map(|item| items::shown_value(item, names));
        let is = |status: ResultStatus| {
            let status = Enumerated::from(status).value();
            field(Tag::ResultStatus).is_some_and(|item| item.value == Is::Enumeration(status))
        };
        // Nor is one that KMIP does not have a success.
        if !is(ResultStatus::Success) && !is(ResultStatus::OperationPending) {
            code = FAILED;
        }
        let correlation = match field(Tag::AsynchronousCorrelationValue).map(|item| &item.value) {
            Some(Is::ByteString(bytes)) => Some(hex(bytes)),
            _ => None,
        };
        let payload = field(Tag::ResponsePayload);
        let (operation, status) = (said(Tag::Operation), said(Tag::ResultStatus));
        let (reason, message) = (said(Tag::ResultReason), said(Tag::ResultMessage));
        let word = |value: &Option<Value>| value.as_ref().map_or("-".into(), items::in_a_line);
        text.push_str(&format!("{}: {}", word(&operation), word(&status)));
        if let Some(reason) = &reason {
            text.push_str(&format!(" ({})", items::in_a_line(reason)));
        }
        if let Some(message) = &message {
            text.push_str(&format!(": {}", items::in_a_line(message)));
        }
        if let Some(correlation) = &correlation {
            text.push_str(&format!(", correlation value {correlation}"));
        }
        text.push('\n');
        if let Some(payload) = payload {
            text.push_str(&describe_naming(payload, names));
        }
        answers.push(
            json!({"operation": operation, "status": status, "reason": reason,
            "message": message, "correlation_value": correlation,
            "payload": payload.filter(|_| show).map(|item| in_json(item, names)).transpose()?}),
        );
    }
    let mut json = json!({"answers": answers, "hidden": !show, "file": null, "bytes": null});
    let empty = Ttlv::structure(Tag::ResponsePayload, Vec::new());
    let whole = whole.unwrap_or(&empty);
    if let (Some(file), Some(out)) = (file, args.value("out")) {
        let bytes = items::write(whole, encoding, names)?;
        fill(file, out, &bytes)?;
        json["file"] = json!(out);
        json["bytes"] = json!(bytes.len());
        text.push_str(&format!(
            "{} bytes written to {out}{OWNER_ONLY}\n",
            bytes.len()
        ));
    }
    if show && !args.on("json") {
        text = printed(whole, encoding, names)?;
    }
    Ok(Done { json, text, code })
}

/// An item in the JSON of KMIP.
fn in_json(item: &Ttlv, names: &Naming) -> Result<Value, Failure> {
    let bytes = items::write(item, Encoding::Json, names)?;
    serde_json::from_slice(&bytes).map_err(|error| Failure::Other(error.to_string(), None))
}

/// An item as it is written on the standard output: TTLV in hexadecimal, which a
/// terminal can show and `xxd -r -p` reads.
fn printed(item: &Ttlv, encoding: Encoding, names: &Naming) -> Result<String, Failure> {
    let bytes = items::write(item, encoding, names)?;
    Ok(match encoding {
        Encoding::Ttlv => hex(&bytes) + "\n",
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    })
}

fn show(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let path = args.operand()?;
    let names = settings.names()?;
    let (item, encoding) = items::item(&items::bytes(path)?, &names)
        .map_err(|why| Failure::Other(format!("{path}: {why}"), None))?;
    let text = describe_naming(&item, &names);
    Ok(Done::ok(
        json!({"file": path, "encoding": encoding_name(encoding), "text": plain(&text)}),
        text,
    ))
}

fn convert(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let path = args.operand()?;
    let names = settings.names()?;
    let (out, show) = (args.value("out"), args.on("show"));
    let to = encoding(args)?
        .ok_or_else(|| Failure::Usage("message convert needs --as json, xml or ttlv".into()))?;
    if out.is_none() && !show {
        return Err(Failure::Usage(
            "message convert writes to --out FILE; to the terminal only with --show, as a message may have keys"
                .into(),
        ));
    }
    let (item, _) = items::item(&items::bytes(path)?, &names)
        .map_err(|why| Failure::Other(format!("{path}: {why}"), None))?;
    let bytes = items::write(&item, to, &names)?;
    let mut text = String::new();
    if let Some(out) = out {
        fill(owner_file(out)?, out, &bytes)?;
        text = format!(
            "{path}: {} bytes written to {out}{OWNER_ONLY}\n",
            bytes.len()
        );
    }
    let printed = show.then(|| printed(&item, to, &names)).transpose()?;
    if let Some(printed) = &printed {
        text.push_str(printed);
    }
    Ok(Done::ok(
        json!({"file": path, "out": out, "encoding": encoding_name(to), "bytes": bytes.len(),
            "text": printed}),
        text,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_without_its_results_is_no_success() {
        let version = Ttlv::structure(
            Tag::ProtocolVersion,
            vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Is::Integer(2)),
                Ttlv::new(Tag::ProtocolVersionMinor, Is::Integer(1)),
            ],
        );
        let item = Ttlv::structure(
            Tag::BatchItem,
            vec![
                Ttlv::new(
                    Tag::Operation,
                    Is::Enumeration(Enumerated::from(Operation::Ping).value()),
                ),
                Ttlv::new(
                    Tag::ResultStatus,
                    Is::Enumeration(Enumerated::from(ResultStatus::Success).value()),
                ),
            ],
        );
        let answer = |items: usize| {
            let header = vec![
                version.clone(),
                Ttlv::new(Tag::TimeStamp, Is::DateTime(1)),
                Ttlv::new(Tag::BatchCount, Is::Integer(items as i32)),
            ];
            let mut fields = vec![Ttlv::structure(Tag::ResponseHeader, header)];
            fields.extend(vec![item.clone(); items]);
            Ttlv::structure(Tag::ResponseMessage, fields)
        };
        assert_eq!(incomplete(&answer(1), 1, Some(1)), None);
        assert_eq!(incomplete(&answer(1), 1, None), None);
        assert!(incomplete(&answer(0), 0, None).is_some());
        assert!(incomplete(&answer(1), 1, Some(2)).is_some());
        assert!(incomplete(&item, 1, Some(1)).is_some());
    }
}

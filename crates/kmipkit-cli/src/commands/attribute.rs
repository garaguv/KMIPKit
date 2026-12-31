//! The attributes of an object, one by one: which it has, read, added, set,
//! changed, deleted and adjusted.

use kmipkit::client::{CallOptions, UnreadableAttributes};
use kmipkit::codec::Naming;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{
    AdjustmentValue, DeleteAttributeRequest, GetAttributesRequest,
};
use kmipkit::spec::AdjustmentType;
use kmipkit::ttlv;
use kmipkit::{Client, Version};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::{DRY_RUN, YES};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag};
use crate::connection::Settings;
use crate::{Done, Failure, items, one_line};

const CURRENT: Flag = flag(
    "current",
    "NAME=VALUE",
    "Which value to change, of an attribute that has several.",
);
const BY: Flag = flag(
    "by",
    "N",
    "How much to add; a negative number takes away. Default: 1.",
);
const AS: Flag = flag(
    "as",
    "TYPE",
    "What --by is: integer, long-integer, big-integer, interval, date-time (seconds) or date-time-extended (microseconds). Default: what the attribute is; one of a vendor, integer or long-integer.",
);
const NEGATE: Flag = flag(
    "negate",
    "",
    "Change the sign of a number, or true for false, in the place of adding.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "attribute list",
        "ID|-",
        &[],
        "The names of the attributes an object has, without their values.",
        "kmipkit attribute list 1f0c2a",
        Run::Client(list),
    ),
    command(
        "attribute get",
        "ID|- [NAME...]",
        &[],
        "The attributes of an object with their values: those named, or all. One of a vendor is VENDOR:NAME.",
        "kmipkit attribute get 1f0c2a state \"activation date\" example:tier",
        Run::Client(get),
    ),
    command(
        "attribute add",
        "ID|- NAME=VALUE",
        &[DRY_RUN],
        "Gives an object an attribute it does not have, or one more value of one that can have several. Also VENDOR:NAME=VALUE, and @FILE with the attribute in JSON, XML or TTLV.",
        "kmipkit attribute add 1f0c2a name=payments",
        Run::Client(add),
    ),
    command(
        "attribute set",
        "ID|- NAME=VALUE",
        &[DRY_RUN],
        "Gives an attribute of an object this value, whether it had one or not. Written as in attribute add.",
        "kmipkit attribute set 1f0c2a example:tier=gold",
        Run::Client(set),
    ),
    command(
        "attribute modify",
        "ID|- NAME=VALUE",
        &[CURRENT, DRY_RUN],
        "Changes the value of an attribute an object already has. Written as in attribute add.",
        "kmipkit attribute modify 1f0c2a name=payments-2028 --current name=payments",
        Run::Client(modify),
    ),
    command(
        "attribute delete",
        "ID|- NAME[=VALUE]",
        &[YES, DRY_RUN],
        "Removes an attribute from an object, with all its values; or with NAME=VALUE only that one. Asks first.",
        "kmipkit attribute delete 1f0c2a example:tier --yes",
        Run::Client(delete),
    ),
    command(
        "attribute adjust",
        "ID|- NAME",
        &[BY, AS, NEGATE, DRY_RUN],
        "Adds to a number, an interval or a date of an object in the server, without reading it first; or negates it.",
        "kmipkit attribute adjust 1f0c2a \"rotate interval\" --by 86400",
        Run::Client(adjust),
    ),
];

/// The one attribute that `text` writes.
fn one(text: &str, version: Version, names: &Naming) -> Result<Attribute, Failure> {
    let mut read = items::attribute(text, version, names)?;
    match (read.pop(), read.is_empty()) {
        (Some(attribute), true) => Ok(attribute),
        _ => Err(Failure::Usage(format!(
            "{text}: it has to have one attribute, and only one"
        ))),
    }
}

/// One line for people, whatever the server wrote.
fn line(id: &str, name: &str, value: &str) -> String {
    one_line(&format!("{id}  {name}: {value}")) + "\n"
}

fn list(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let names = Settings::read(args)?.names()?;
    let has = client.get_attribute_list(id).send()?.attribute_references;
    let has: Vec<String> = has
        .iter()
        .map(|reference| items::name_of(reference, &names))
        .collect();
    let text = one_line(&format!("{id}  {}", has.join(", "))) + "\n";
    Ok(Done::ok(json!({"id": id, "attributes": has}), text))
}

fn get(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let [id, wanted @ ..] = args.operands.as_slice() else {
        return Err(args.wrong_operands());
    };
    let names = Settings::read(args)?.names()?;
    let version = client.version();
    let mut references = Vec::new();
    for name in wanted {
        let reference = items::reference(name, version)?;
        // KMIP does not let a request name one twice.
        if !references.contains(&reference) {
            references.push(reference);
        }
    }
    let request = GetAttributesRequest {
        unique_identifier: Some(id.as_str().into()),
        attribute_references: references,
    };
    // One that cannot be read does not hide the others: it is shown apart.
    let keep = CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep);
    let read = client.send_with(&request, &keep)?;
    let unread = read.unread_attributes.iter().cloned();
    let unread: Vec<Attribute> = unread.map(Attribute::Other).collect();
    let mut text = String::new();
    let mut shown = |all: &[Attribute], note: &str| {
        let mut shown = Vec::new();
        for attribute in all {
            let (name, value) = items::shown(attribute, version, &names)?;
            text.push_str(&line(id, &name, &(items::in_a_line(&value) + note)));
            shown.push(json!({"name": name, "value": value}));
        }
        Ok::<_, Failure>(Value::Array(shown))
    };
    let attributes = shown(&read.attributes, "")?;
    let unreadable = shown(&unread, "  (not as KMIP defines it)")?;
    if text.is_empty() {
        text = format!("{id}  has none\n");
    }
    Ok(Done::ok(
        json!({"id": id, "attributes": attributes, "unreadable": unreadable}),
        text,
    ))
}

/// What the three that give a value do: `send` sends it.
fn give(
    args: &Args,
    client: &mut Client,
    send: impl FnOnce(&mut Client, &str, Attribute, &Naming) -> Result<(), Failure>,
) -> Result<Done, Failure> {
    let (id, text) = args.two()?;
    let names = Settings::read(args)?.names()?;
    let attribute = one(text, client.version(), &names)?;
    let (name, value) = items::shown(&attribute, client.version(), &names)?;
    send(client, id, attribute, &names)?;
    let text = line(id, &name, &items::in_a_line(&value));
    Ok(Done::ok(
        json!({"id": id, "name": name, "value": value}),
        text,
    ))
}

fn add(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    give(args, client, |client, id, attribute, _| {
        client.add_attribute(id, attribute).send()?;
        Ok(())
    })
}

fn set(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    give(args, client, |client, id, attribute, _| {
        client.set_attribute(id, attribute).send()?;
        Ok(())
    })
}

fn modify(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    give(args, client, |client, id, attribute, names| {
        let version = client.version();
        let current = args.value("current");
        let current = current.map(|text| one(text, version, names)).transpose()?;
        client
            .modify_attribute(id, attribute)
            .with(|request| request.current_attribute = current)
            .send()?;
        Ok(())
    })
}

fn delete(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let (id, text) = args.two()?;
    let version = client.version();
    let names = Settings::read(args)?.names()?;
    let mut request = DeleteAttributeRequest {
        unique_identifier: Some(id.into()),
        current_attribute: None,
        attribute_reference: None,
    };
    let (name, value) = if text.contains('=') || text.starts_with('@') {
        let current = request
            .current_attribute
            .insert(one(text, version, &names)?);
        items::shown(current, version, &names)?
    } else {
        let all = items::reference(text, version)?;
        let name = items::name_of(request.attribute_reference.insert(all), &names);
        (name, Value::Null)
    };
    let what = match &value {
        Value::Null => format!("the attribute {name}, with all its values"),
        value => format!(
            "the value {} of the attribute {name}",
            items::in_a_line(value)
        ),
    };
    let what = one_line(&format!("This deletes {what}, of the object {id}"));
    confirm(args, &format!("{what}\nIt cannot be read again."))?;
    client.send(&request)?;
    let text = match &value {
        Value::Null => "deleted".into(),
        value => format!("{} deleted", items::in_a_line(value)),
    };
    Ok(Done::ok(
        json!({"id": id, "name": name, "value": value}),
        line(id, &name, &text),
    ))
}

/// The number of `--by` in the type of KMIP that the attribute has.
fn amount(
    name: &str,
    by: u128,
    kind: Option<&str>,
    version: Version,
    names: &Naming,
) -> Result<AdjustmentValue, Failure> {
    use ttlv::Value as V;
    let wrong = || Failure::Usage(format!("{name}: --by {by} is not for this attribute"));
    let long = || i64::try_from(by).map_err(|_| wrong());
    match kind {
        None => {}
        Some("integer") => {
            let by = i32::try_from(by).map_err(|_| wrong())?;
            return Ok(AdjustmentValue::Integer(by));
        }
        Some("long-integer") => return Ok(AdjustmentValue::LongInteger(long()?)),
        // shortcut: up to 38 digits; read the bytes from the text if a longer one is needed.
        Some("big-integer") => {
            let by = i128::try_from(by).map_err(|_| wrong())?;
            return Ok(AdjustmentValue::BigInteger(by.to_be_bytes().to_vec()));
        }
        Some("interval") => {
            let by = u32::try_from(by).map_err(|_| wrong())?;
            return Ok(AdjustmentValue::Interval(by));
        }
        Some("date-time") => return Ok(AdjustmentValue::DateTime(long()?)),
        Some("date-time-extended") => return Ok(AdjustmentValue::DateTimeExtended(long()?)),
        Some(other) => {
            return Err(Failure::Usage(format!(
                "--as {other}: it is integer, long-integer, big-integer, interval, date-time or date-time-extended"
            )));
        }
    }
    // A number is no date: one stands for the type.
    let attribute = one(&format!("{name}={by}"), version, names)
        .or_else(|error| one(&format!("{name}=1970-01-01"), version, names).map_err(|_| error))?;
    let value = match &attribute {
        // Nothing says the type of one of a vendor: the first that has room.
        Attribute::Vendor(_) => match i32::try_from(by) {
            Ok(by) => V::Integer(by),
            Err(_) => V::LongInteger(long()?),
        },
        attribute => attribute.encode(version).map_err(|_| wrong())?.value,
    };
    match value {
        V::Integer(by) => Ok(AdjustmentValue::Integer(by)),
        V::LongInteger(by) => Ok(AdjustmentValue::LongInteger(by)),
        V::Interval(by) => Ok(AdjustmentValue::Interval(by)),
        V::DateTime(_) => long().map(AdjustmentValue::DateTime),
        _ => Err(wrong()),
    }
}

fn adjust(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let (id, text) = args.two()?;
    let version = client.version();
    let names = Settings::read(args)?.names()?;
    let reference = items::reference(text, version)?;
    let name = items::name_of(&reference, &names);
    let by = match args.value("by") {
        _ if args.on("negate") && args.value("by").is_some() => {
            return Err(Failure::Usage("--by or --negate, not both".into()));
        }
        None => 1,
        Some(by) => by
            .parse::<i128>()
            .ok()
            .filter(|by| *by != 0)
            .ok_or_else(|| Failure::Usage(format!("--by {by}: a number that is not 0")))?,
    };
    let (kind, done) = match by {
        _ if args.on("negate") => (AdjustmentType::Negate, "negated".into()),
        1.. => (AdjustmentType::Increment, format!("{by} more")),
        _ => (
            AdjustmentType::Decrement,
            format!("{} less", by.unsigned_abs()),
        ),
    };
    // Without it KMIP adds one, of whatever type.
    let value = match args.value("by") {
        Some(_) => Some(amount(
            text,
            by.unsigned_abs(),
            args.value("as"),
            version,
            &names,
        )?),
        None if args.value("as").is_some() => {
            return Err(Failure::Usage("--as says what --by is: give it".into()));
        }
        None => None,
    };
    client
        .adjust_attribute(id, reference, kind)
        .with(|request| request.adjustment_value = value)
        .send()?;
    let by = (kind != AdjustmentType::Negate).then_some(by);
    // A number of JSON has no more than 64 bits here.
    let by = by.map(|by| i64::try_from(by).map_or_else(|_| json!(by.to_string()), Value::from));
    Ok(Done::ok(
        json!({"id": id, "name": name, "by": by, "negated": by.is_none()}),
        line(id, &name, &done),
    ))
}

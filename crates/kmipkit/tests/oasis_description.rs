//! Compares every request and response payload of the OASIS vectors
//! (`tests/vectors/oasis`) with `protocol::description`: a payload that the
//! library reads has no field, no type and no repetition the description does
//! not say, and has every field the description says is required.
//!
//! It uses the public API alone, as a program would.

mod common;

use std::collections::BTreeMap;

use kmipkit::Version;
use kmipkit::codec::xml;
use kmipkit::protocol::description::{self, FieldDescription, Form, MadeOf, OperationDescription};
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};

/// What the vectors have and the description does not say, because the library
/// does not read it either (`oasis_operations.rs` says why): it must still occur.
const KNOWN_DEVIATIONS: &[&str] = &["Certificate Request is not a field"];

/// What `items` have that `fields` do not say.
fn differences(items: &[Ttlv], fields: &[FieldDescription], version: Version) -> Vec<String> {
    let of = |field: &FieldDescription, item: &Ttlv| match (field.tag, item.tag.known()) {
        (Some(tag), found) => found == Some(tag),
        // An object, or the items a vendor defines.
        (None, Some(found)) => ManagedObject::is_object_tag(found) || field.repeated,
        (None, None) => field.repeated,
    };
    let mut found = Vec::new();
    for item in items {
        // A field with its own tag before the one for any other.
        let own = fields
            .iter()
            .find(|field| field.tag.is_some() && of(field, item));
        let Some(field) = own.or_else(|| fields.iter().find(|field| of(field, item))) else {
            if !item.tag.is_extension() {
                found.push(format!("{} is not a field", item.tag));
            }
            continue;
        };
        let tag = item.tag;
        let forms = field.forms.iter();
        let forms = forms.filter(|form| form.item_type == item.value.item_type());
        // An object is the form with its name, a key that of its format: the
        // one that has nothing to say, or the first.
        let differences = forms.map(|form| within(item, form, version));
        match differences.min_by_key(Vec::len) {
            None => found.push(format!("{tag} is a {}", item.value.item_type().name())),
            Some(inside) => found.extend(inside),
        }
    }
    for field in fields {
        let count = items.iter().filter(|item| of(field, item)).count();
        let tag = field.tag.map_or("the object", Tag::name);
        if field.required && count == 0 {
            found.push(format!("{tag} is not there"));
        }
        if !field.repeated && count > 1 {
            found.push(format!("{tag} is there {count} times"));
        }
    }
    found
}

fn within(item: &Ttlv, form: &Form, version: Version) -> Vec<String> {
    match (&item.value, form.made_of) {
        (Value::Structure(items), MadeOf::Structure(structure)) => {
            differences(items, &structure.fields(version), version)
        }
        (Value::Structure(items), MadeOf::Attributes) => {
            differences(items, &description::attributes(version), version)
        }
        (Value::Structure(items), MadeOf::Attribute) => {
            assert_eq!(items.len(), 1, "{}", item.tag);
            differences(items, &description::attributes(version), version)
        }
        (Value::Enumeration(value), MadeOf::Enumeration(values)) => {
            let known = values
                .entries(version)
                .iter()
                .any(|entry| entry.value == *value);
            let vendor = *value >= 0x8000_0000;
            let what = || format!("{} has no value {value:#X}", item.tag);
            (!known && !vendor).then(what).into_iter().collect()
        }
        (Value::Integer(bits), MadeOf::Mask(values)) => {
            let entries = values.entries(version);
            let known = entries.iter().fold(0, |bits, entry| bits | entry.value);
            let unknown = *bits as u32 & !known;
            let what = || format!("{} has no bits {unknown:#X}", item.tag);
            (unknown != 0).then(what).into_iter().collect()
        }
        _ => Vec::new(),
    }
}

/// A payload: its operation, whether it is of a request, and its fields.
type Payload = (Operation, bool, Vec<Ttlv>);

/// The version of a message and its payloads.
fn payloads(tree: &Ttlv) -> Option<(Version, Vec<Payload>)> {
    if tree.tag == Tag::RequestMessage {
        let request = RequestMessage::decode(tree).ok()?;
        let items = request.batch_items.into_iter();
        let items = items.filter_map(|item| Some((item.operation.known()?, true, item.payload)));
        return Some((request.header.version, items.collect()));
    }
    let response = ResponseMessage::decode(tree).ok()?;
    let items = response.batch_items.into_iter();
    let items = items.filter_map(|item| Some((item.operation?.known()?, false, item.payload?)));
    Some((response.header.version, items.collect()))
}

#[test]
fn oasis_description() {
    let mut described = BTreeMap::<(Version, u32), OperationDescription>::new();
    let mut compared = 0;
    let mut fields = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    common::for_each_message(|name, message| {
        let Some((version, payloads)) = xml::decode(message).ok().as_ref().and_then(payloads)
        else {
            return; // a known deviation of oasis_vectors.rs or oasis_messages.rs
        };
        for (operation, is_request, payload) in payloads {
            let described = described
                .entry((version, operation.value()))
                .or_insert_with(|| {
                    description::operation(operation, version)
                        .unwrap_or_else(|| panic!("{name}: {operation:?} of KMIP {version}"))
                });
            let side = if is_request {
                &described.request
            } else {
                &described.response
            };
            compared += 1;
            fields += payload.len();
            for difference in differences(&payload, side, version) {
                match KNOWN_DEVIATIONS
                    .iter()
                    .position(|known| difference == *known)
                {
                    Some(known) => deviations_seen[known] += 1,
                    None => failures.push(format!("{name}: {}: {difference}", operation.name())),
                }
            }
        }
    });
    failures.sort();
    failures.dedup();
    assert!(
        failures.is_empty(),
        "{}:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for (known, seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {known}");
    }
    assert!(compared > 2500, "only {compared} payloads were compared");
    println!("{compared} payloads, {fields} fields, known deviations {deviations_seen:?}");
}

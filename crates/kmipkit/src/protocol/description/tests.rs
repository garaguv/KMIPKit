//! The description says what the library writes and reads, for every
//! operation and version: payloads are built from the description and nothing
//! else, and the library is given them as they are, and with one fault each.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::protocol::Error;
use crate::protocol::objects::ManagedObject;
use crate::spec::{KeyFormatType, value_name};
use crate::ttlv::{TagId, Ttlv, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Request,
    Response,
}

/// What the library makes of the fields of a payload: reads them, and writes
/// what it read.
fn again(
    (operation, side): (Name, Side),
    fields: &[Ttlv],
    version: Version,
) -> Result<Vec<Ttlv>, Error> {
    type ResponseOf<O> = <O as operations::Operation>::Response;
    for_request!(operation, Request => match side {
        Side::Request => Request::decode(fields, version)?.encode(version),
        Side::Response => <ResponseOf<Request>>::decode(fields, version)?.encode(version),
    })
}

/// Every payload of a version, with its description.
fn payloads(version: Version) -> Vec<((Name, Side), Vec<FieldDescription>)> {
    let sides = |of: OperationDescription| {
        [
            ((of.operation, Side::Request), of.request),
            ((of.operation, Side::Response), of.response),
        ]
    };
    operations(version).into_iter().flat_map(sides).collect()
}

// --- Payloads from a description --------------------------------------------------

/// An item built from the description.
#[derive(Debug, Clone)]
struct Node {
    tag: TagId,
    /// Of an item that is not a structure.
    value: Value,
    /// Of one that is.
    children: Vec<Node>,
    form: Form,
    /// The value an enumeration beside this item, or beside the one it is in,
    /// has to have: the one rule the names of the structures say.
    needs: Option<(Tag, u32)>,
}

impl Node {
    fn leaf(tag: impl Into<TagId>, item_type: ItemType) -> Node {
        Node {
            tag: tag.into(),
            value: sample(item_type),
            children: Vec::new(),
            form: Form::plain(item_type),
            needs: None,
        }
    }

    fn item(&self) -> Ttlv {
        match self.value {
            Value::Structure(_) => Ttlv::new(self.tag, Value::Structure(items(&self.children))),
            _ => Ttlv::new(self.tag, self.value.clone()),
        }
    }
}

fn items(nodes: &[Node]) -> Vec<Ttlv> {
    nodes.iter().map(Node::item).collect()
}

/// A value of a type.
fn sample(item_type: ItemType) -> Value {
    match item_type {
        ItemType::Structure => Value::Structure(Vec::new()),
        ItemType::Integer => Value::Integer(7),
        ItemType::LongInteger => Value::LongInteger(8),
        ItemType::BigInteger => Value::BigInteger(vec![0, 0, 0, 0, 0, 0, 0, 9]),
        ItemType::Enumeration => Value::Enumeration(0x8000_0001),
        ItemType::Boolean => Value::Boolean(true),
        ItemType::TextString => Value::TextString("text".into()),
        ItemType::ByteString => Value::ByteString(vec![1, 2, 3]),
        ItemType::DateTime => Value::DateTime(1_800_000_000),
        ItemType::Interval => Value::Interval(60),
        ItemType::DateTimeExtended => Value::DateTimeExtended(1_800_000_000_000_000),
        ItemType::Identifier => Value::Identifier("id".into()),
        ItemType::Reference => Value::Reference("id".into()),
        ItemType::NameReference => Value::NameReference("name".into()),
    }
}

/// The fields of what an item with this form has inside, and whether it takes
/// any number of them, or exactly one, and not each as it says.
fn inside(form: Form, version: Version) -> Vec<FieldDescription> {
    match form.made_of {
        MadeOf::Structure(structure) => structure.fields(version),
        MadeOf::Attributes | MadeOf::Attribute if form.item_type == ItemType::Structure => {
            attributes(version)
        }
        _ => Vec::new(),
    }
}

/// The item of a field in one of its forms, with these items inside.
fn node(field: &FieldDescription, form: Form, children: Vec<Node>, version: Version) -> Node {
    let value = match form.made_of {
        MadeOf::Enumeration(values) => Value::Enumeration(values.entries(version)[0].value),
        MadeOf::Attribute if form.item_type == ItemType::Enumeration => {
            Value::Enumeration(Tag::State.value())
        }
        _ => sample(form.item_type),
    };
    let mut needs = children.iter().find_map(|child| child.needs);
    let mut tag = field.tag;
    if let MadeOf::Structure(structure) = form.made_of {
        if field.tag.is_none() {
            tag = Tag::from_wire_name(structure.name);
            let of = tag.and_then(ManagedObject::object_type_of);
            let of = of.unwrap_or_else(|| panic!("{} is not an object", structure.name));
            needs = Some((Tag::ObjectType, of.value()));
        }
        if field.tag == Some(Tag::KeyMaterial) {
            let format = KeyFormatType::from_wire_name(structure.name);
            let format = format.unwrap_or_else(|| panic!("{} is no format", structure.name));
            needs = Some((Tag::KeyFormatType, format.value()));
        }
    }
    // An item of any tag: a vendor's.
    let any = || TagId::new(0x54_0001).expect("a tag");
    Node {
        tag: tag.map_or_else(any, TagId::from),
        value,
        children,
        form,
        needs,
    }
}

/// The items of a structure, with what one needs of another set.
fn agreed(mut children: Vec<Node>) -> Vec<Node> {
    if let Some((tag, needed)) = children.iter().find_map(|child| child.needs)
        && let Some(beside) = children.iter_mut().find(|child| child.tag == tag)
    {
        beside.value = Value::Enumeration(needed);
        children.iter_mut().for_each(|child| child.needs = None);
    }
    children
}

/// The items of the fields that are required.
fn least(fields: &[FieldDescription], version: Version) -> Vec<Node> {
    let required = fields.iter().filter(|field| field.required);
    agreed(required.map(|field| least_of(field, version)).collect())
}

fn least_of(field: &FieldDescription, version: Version) -> Node {
    let form = field.forms[0];
    let children = match form.made_of {
        MadeOf::Attribute => vec![Node::leaf(Tag::Comment, ItemType::TextString)],
        _ => least(&inside(form, version), version),
    };
    node(field, form, children, version)
}

/// The items of every field, twice those that repeat.
fn all(fields: &[FieldDescription], version: Version) -> Vec<Node> {
    let of = |field: &FieldDescription| {
        let form = field.forms[0];
        let children = match form.made_of {
            MadeOf::Attribute => least_of(field, version).children,
            _ => all(&inside(form, version), version),
        };
        vec![node(field, form, children, version); 1 + usize::from(field.repeated)]
    };
    agreed(fields.iter().flat_map(of).collect())
}

/// What a structure with these fields may have: the least, everything, and the
/// least with each field in each of its forms, and so on inside it.
fn contents(fields: &[FieldDescription], version: Version) -> Vec<Vec<Node>> {
    let mut contents = vec![least(fields, version), all(fields, version)];
    for (place, field) in fields.iter().enumerate() {
        for form in &field.forms {
            let children = match form.made_of {
                MadeOf::Attribute if form.item_type == ItemType::Structure => {
                    let one = |attribute: &FieldDescription| vec![least_of(attribute, version)];
                    attributes(version).iter().map(one).collect()
                }
                _ => match inside(*form, version) {
                    inside if inside.is_empty() => vec![Vec::new()],
                    inside => self::contents(&inside, version),
                },
            };
            contents.extend(children.into_iter().map(|children| {
                let with = |(other, each): (usize, &FieldDescription)| {
                    if other == place {
                        return Some(node(field, *form, children.clone(), version));
                    }
                    each.required.then(|| least_of(each, version))
                };
                agreed(fields.iter().enumerate().filter_map(with).collect())
            }));
        }
    }
    contents
}

// --- The tests --------------------------------------------------------------------

/// What went wrong, each once, so that a run shows all of it.
#[derive(Default)]
struct Failures(BTreeSet<String>);

impl Failures {
    fn check(&mut self, right: bool, what: impl FnOnce() -> String) {
        if !right {
            self.0.insert(what());
        }
    }

    fn end(self) {
        let all: Vec<&str> = self.0.iter().map(String::as_str).collect();
        assert!(
            all.is_empty(),
            "{} failures:\n{}",
            all.len(),
            all.join("\n")
        );
    }
}

/// The one thing that is not written as it was read: an *Attributes* with
/// nothing in it inside a *Key Value* is, for the library, none.
fn without_empty_attributes(items: &mut [Ttlv]) {
    for item in items {
        let Value::Structure(inside) = &mut item.value else {
            continue;
        };
        if item.tag == Tag::KeyValue {
            let empty = Value::Structure(Vec::new());
            inside.retain(|item| item.tag != Tag::Attributes || item.value != empty);
        }
        without_empty_attributes(inside);
    }
}

#[test]
fn what_is_built_from_the_description_is_written_and_read() {
    let mut built = 0;
    let mut failures = Failures::default();
    for version in Version::ALL {
        for (payload, fields) in payloads(version) {
            for contents in contents(&fields, version) {
                let mut sent = items(&contents);
                let read = again(payload, &sent, version);
                without_empty_attributes(&mut sent);
                failures.check(read.as_ref() == Ok(&sent), || match read {
                    Err(error) => format!("{payload:?} of KMIP {version}: {error}"),
                    Ok(read) => format!("{payload:?} of KMIP {version}: {sent:?} is {read:?}"),
                });
                built += 1;
            }
        }
    }
    failures.end();
    assert!(built > 10_000, "only {built} payloads were built");
    println!("{built} payloads");
}

/// The types the library reads in a field though the standard, and so the
/// description, does not have them there: what each must still be.
fn read_too() -> BTreeSet<String> {
    let mut known = BTreeSet::new();
    let mut add = |field: &str, version: Version, types: &[ItemType]| {
        for other in types {
            known.insert(format!("{field} of KMIP {version} as {}", other.name()));
        }
    };
    // A link of 3.0 that names the object as a request does.
    for attribute in attributes(Version::V3_0) {
        if attribute.forms[0].item_type == ItemType::Reference {
            let link = attribute.tag.expect("an attribute has a tag").name();
            let field = format!("{link} in @attributes");
            add(&field, Version::V3_0, &[ItemType::Identifier]);
        }
    }
    // A group is read as any other identifier.
    let of_a_batch = [ItemType::Enumeration, ItemType::Integer];
    let group = "Group Link in ObjectGroups";
    add(group, Version::V3_0, &[ItemType::Identifier]);
    add(group, Version::V3_0, &of_a_batch);
    // The types of 3.0, in the one field that takes any.
    let new = [
        ItemType::Identifier,
        ItemType::Reference,
        ItemType::NameReference,
    ];
    let group = "Object Group in ObjectGroups"; // KMIP 2.0 has none
    add(group, Version::V2_1, &of_a_batch);
    for version in [Version::V2_0, Version::V2_1] {
        add("Attribute Value in VendorAttribute", version, &new);
    }
    known
}

#[test]
fn the_library_takes_nothing_that_the_description_does_not_say() {
    let mut found = BTreeSet::new();
    let mut failures = Failures::default();
    let mut faults = BTreeMap::<&str, usize>::new();
    for version in Version::ALL {
        let mut seen = BTreeSet::new();
        for (payload, fields) in payloads(version) {
            for contents in contents(&fields, version) {
                let mut places = Vec::new();
                structures(&contents, &mut Vec::new(), &mut places);
                for (path, form) in places {
                    let (name, inside) = match form {
                        None => (format!("{payload:?}"), fields.clone()),
                        Some(form) => match form.made_of {
                            MadeOf::Structure(structure) => {
                                (structure.name.into(), structure.fields(version))
                            }
                            MadeOf::Attributes => ("@attributes".into(), attributes(version)),
                            _ => continue, // its own test, below
                        },
                    };
                    if !seen.insert(name.clone()) {
                        continue;
                    }
                    let given = |change: &dyn Fn(&mut Vec<Node>)| {
                        let mut contents = contents.clone();
                        change(at(&mut contents, &path));
                        again(payload, &items(&contents), version)
                    };
                    let said = |what: &str| format!("{what} in {name} of KMIP {version}");
                    let of = |field: &FieldDescription, node: &Node| match field.tag {
                        Some(tag) => node.tag == tag,
                        None => node.tag.known().is_some_and(ManagedObject::is_object_tag),
                    };
                    for field in &inside {
                        let tag = field.tag.map_or("the object", Tag::name);
                        if field.required {
                            let left_out = given(&|nodes| nodes.retain(|node| !of(field, node)));
                            let refused = match (&left_out, field.tag) {
                                (Err(Error::Missing { tag, .. }), Some(left)) => *tag == left,
                                (Err(Error::Invalid { .. }), None) => true,
                                _ => false,
                            };
                            failures
                                .check(refused, || format!("without {}: {left_out:?}", said(tag)));
                            *faults.entry("a required field left out").or_default() += 1;
                        }
                        // The end of *Server Information* takes the second.
                        if !field.repeated && !inside.iter().any(is_any_item) {
                            let twice = given(&|nodes| {
                                nodes.retain(|node| !of(field, node));
                                let one = least_of(field, version);
                                nodes.extend([one.clone(), one]);
                                *nodes = agreed(std::mem::take(nodes));
                            });
                            let refused = matches!(twice, Err(Error::Unexpected { .. }));
                            failures.check(refused, || format!("two of {}: {twice:?}", said(tag)));
                            *faults
                                .entry("a field that does not repeat, twice")
                                .or_default() += 1;
                        }
                        let Some(tag) = field.tag else { continue };
                        for other in ItemType::ENTRIES.iter().map(|entry| entry.item) {
                            if field.forms.iter().any(|form| form.item_type == other) {
                                continue;
                            }
                            let other_type = given(&|nodes| {
                                nodes.retain(|node| !of(field, node));
                                nodes.push(Node::leaf(tag, other));
                            });
                            if other_type.is_ok() {
                                found.insert(format!("{} as {}", said(tag.name()), other.name()));
                            }
                            *faults.entry("a type that is not said").or_default() += 1;
                        }
                    }
                    if name == "@attributes" || inside.iter().any(is_any_item) {
                        continue; // what the library does not know is kept there
                    }
                    let said_tags: BTreeSet<_> = inside
                        .iter()
                        .filter_map(|f| f.tag)
                        .map(Tag::value)
                        .collect();
                    let has_object = inside.iter().any(|field| field.tag.is_none());
                    for other in Tag::ENTRIES.iter().map(|entry| entry.item) {
                        if !other.is_defined_in(version)
                            || said_tags.contains(&other.value())
                            || has_object && ManagedObject::is_object_tag(other)
                        {
                            continue;
                        }
                        let added =
                            given(&|nodes| nodes.push(Node::leaf(other, ItemType::Integer)));
                        let refused =
                            matches!(added, Err(Error::Unexpected { tag, .. }) if tag == other);
                        failures.check(refused, || format!("{}: {added:?}", said(other.name())));
                        *faults.entry("a tag that is not said").or_default() += 1;
                    }
                }
            }
        }
    }
    failures.end();
    println!("{faults:?}");
    assert_eq!(found, read_too(), "what is read and not said");
}

#[test]
fn a_structure_with_one_attribute_has_neither_none_nor_two() {
    let version = Version::V3_0;
    let field = |tag| Node::leaf(tag, ItemType::Reference).item();
    let request = |attributes: Vec<Ttlv>| {
        let one = Ttlv::new(Tag::NewAttribute, Value::Structure(attributes));
        let payload = (Name::AddAttribute, Side::Request);
        again(payload, &[field(Tag::UniqueIdentifier), one], version)
    };
    let comment = || Node::leaf(Tag::Comment, ItemType::TextString).item();
    assert!(request(vec![comment()]).is_ok());
    for attributes in [vec![], vec![comment(), comment()]] {
        assert!(matches!(request(attributes), Err(Error::Invalid { .. })));
    }
}

/// Calls `see` with each field of a version, wherever it is.
fn every_field(version: Version, see: &mut dyn FnMut(&FieldDescription)) {
    fn walk(
        fields: &[FieldDescription],
        version: Version,
        seen: &mut BTreeMap<&'static str, &'static [Row]>,
        see: &mut dyn FnMut(&FieldDescription),
    ) {
        for field in fields {
            see(field);
            for form in &field.forms {
                let MadeOf::Structure(structure) = form.made_of else {
                    continue;
                };
                // A name is of one structure alone.
                match seen.insert(structure.name, structure.rows) {
                    None => walk(&structure.fields(version), version, seen, see),
                    Some(rows) => {
                        let docs = |rows: &[Row]| -> Vec<_> {
                            rows.iter().map(|row| (row.tag, row.doc)).collect()
                        };
                        assert_eq!(docs(rows), docs(structure.rows), "{}", structure.name);
                    }
                }
            }
        }
    }
    let mut seen = BTreeMap::new();
    for (_, fields) in payloads(version) {
        walk(&fields, version, &mut seen, see);
    }
    walk(&attributes(version), version, &mut seen, see);
}

/// The fields that may have a value of *Unique Identifier* and whose tag the
/// JSON and XML encodings do not take for one: they write its number.
const WITHOUT_NAMES: [&str; 5] = [
    "Certificate Request Unique Identifier",
    "Derivation Object Link",
    "Private Key Unique Identifier",
    "Public Key Unique Identifier",
    "Replaced Unique Identifier",
];

#[test]
fn the_values_of_a_field_are_those_the_encodings_name() {
    let mut named = 0;
    let mut unnamed = BTreeSet::new();
    for version in Version::ALL {
        every_field(version, &mut |field| {
            for form in &field.forms {
                let (MadeOf::Enumeration(values) | MadeOf::Mask(values)) = form.made_of else {
                    continue;
                };
                let tag = field.tag.expect("an enumeration has a tag");
                let entries = values.entries(version);
                assert!(!entries.is_empty(), "{}", values.name);
                for entry in entries {
                    match value_name(tag, entry.value) {
                        Some(name) => assert_eq!(name, entry.name, "{}", tag.name()),
                        None => _ = unnamed.insert(tag.name()),
                    }
                    named += 1;
                }
            }
        });
    }
    let known = BTreeSet::from(WITHOUT_NAMES);
    assert_eq!(
        unnamed, known,
        "whose values JSON and XML have no names for"
    );
    println!("{named} values");
}

#[test]
fn each_field_says_what_it_is() {
    for version in Version::ALL {
        every_field(version, &mut |field| {
            assert!(!field.doc.is_empty(), "{:?}", field.tag);
            assert!(!field.forms.is_empty(), "{:?}", field.tag);
        });
        for operation in operations(version) {
            assert!(!operation.doc.is_empty(), "{:?}", operation.operation);
        }
    }
}

#[test]
fn the_type_of_each_operation_is_its_own() {
    fn of<Request: operations::Operation>() -> Name {
        Request::OPERATION
    }
    for operation in Name::ENTRIES.iter().map(|entry| entry.item) {
        assert_eq!(
            for_request!(operation, Request => of::<Request>()),
            operation
        );
    }
}

/// The end of *Server Information*, and the response of *Poll*.
fn is_any_item(field: &FieldDescription) -> bool {
    field.tag.is_none() && field.repeated
}

/// The place of each structure in a payload, the payload itself the first.
fn structures(nodes: &[Node], path: &mut Vec<usize>, found: &mut Vec<(Vec<usize>, Option<Form>)>) {
    if path.is_empty() {
        found.push((Vec::new(), None));
    }
    for (place, node) in nodes.iter().enumerate() {
        if node.form.item_type == ItemType::Structure {
            path.push(place);
            found.push((path.clone(), Some(node.form)));
            structures(&node.children, path, found);
            path.pop();
        }
    }
}

/// The items of the structure in a place.
fn at<'a>(nodes: &'a mut Vec<Node>, path: &[usize]) -> &'a mut Vec<Node> {
    path.iter()
        .fold(nodes, |nodes, place| &mut nodes[*place].children)
}

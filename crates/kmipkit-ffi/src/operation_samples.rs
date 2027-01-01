//! A request and a response of every operation (`samples::operations`), and
//! the list of them that the tests of every language read,
//! `tests/operations.txt`: what each builds with its own classes has to be
//! the bytes Rust writes, and what it reads of the answer the values that
//! Rust put there. The server that compares and answers is
//! `serve_operations` of `kmipkit/tests/servers/mod.rs`.

use std::collections::BTreeMap;
use std::fmt::{Debug, Write as _};
use std::{env, fs};

use kmipkit::Version;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, PasswordCredential};
use kmipkit::protocol::operations::{
    CapabilityInformation, DerivationParameters, Operation, Payload, Response, Rights,
};
use kmipkit::protocol::{Error, Item};
use kmipkit::spec::{Enumeration, Tag};
use kmipkit::ttlv::{self, Ttlv, Value};

use crate::convert::Context;
use crate::memory::kmip_owner;
use crate::operations::Structure;
use crate::samples;

/// The list the tests of the bindings read.
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/operations.txt");

/// Whether an optional field is given.
pub(crate) type Given<'a> = &'a dyn Fn(&str) -> bool;

/// A payload with the fields it is told, as a version has them.
type Make<P> = fn(Version, Given<'_>) -> P;

/// A field: its name, the kind of its value and that value, if it is the same
/// in every version; its tag, unless it is an object; and whether it is
/// optional.
type Field = (&'static str, &'static str, &'static str, Option<Tag>, bool);

/// An operation, by its name in Rust, and what the list says of its request
/// and of its response in each version.
pub(crate) struct OperationSample {
    name: &'static str,
    request: Vec<(Version, String)>,
    response: Vec<(Version, String)>,
}

/// The first of two values of a structure, with every field, or the second,
/// with the required ones, if the version lacks one of them.
pub(crate) fn fit<T: Item>(version: Version, tag: Tag, values: [fn() -> T; 2]) -> T {
    let full = values[0]();
    match full.encode(tag, version) {
        Ok(_) => full,
        Err(_) => values[1](),
    }
}

/// Eight bytes in a row, from `first`.
pub(crate) fn eight(first: u8) -> Vec<u8> {
    (first..first + 8).collect()
}

/// Gives `made` the fields that are given: with `?` one that may be absent, and with
/// `*` a list, which may be empty.
macro_rules! fields_given {
    ($made:ident $given:ident) => {};
    ($made:ident $given:ident $field:ident? $value:expr, $($rest:tt)*) => {
        $made.$field = $given(stringify!($field)).then(|| $value);
        $crate::operation_samples::fields_given! { $made $given $($rest)* }
    };
    ($made:ident $given:ident $field:ident* $value:expr, $($rest:tt)*) => {
        $made.$field = $given(stringify!($field)).then(|| $value).unwrap_or_default();
        $crate::operation_samples::fields_given! { $made $given $($rest)* }
    };
}
pub(crate) use fields_given;

/// [`fit`] of the two samples of a structure, each made by its function.
macro_rules! fitted {
    ($version:ident, $tag:ident, $full:path, $less:path) => {
        $crate::operation_samples::fit(
            $version,
            Tag::$tag,
            [
                || $full().try_into().unwrap(),
                || $less().try_into().unwrap(),
            ],
        )
    };
}
pub(crate) use fitted;

/// Structures with every field but those of a later version.
pub(crate) fn cryptographic_parameters_of_2() -> CryptographicParameters {
    samples::cryptographic_parameters_full().with(|made| {
        made.kem_algorithm = None;
        made.deterministic = None;
        made.context_string = None;
        made.input_key_material = None;
        made.internal = None;
        made.external_mu = None;
        made.random = None;
    })
}

pub(crate) fn derivation_parameters_of_2() -> DerivationParameters {
    samples::derivation_parameters_full()
        .with(|made| made.cryptographic_parameters = Some(cryptographic_parameters_of_2()))
}

pub(crate) fn rights_of_2() -> Rights {
    let right = samples::right_full().with(|made| made.object_groups = None);
    Rights::default().with(|made| made.rights = vec![right])
}

pub(crate) fn capability_information_of_2() -> CapabilityInformation {
    samples::capability_information_full().with(|made| made.performs_crl_checks = None)
}

/// The object of *Create Credential*.
pub(crate) fn password() -> ManagedObject {
    ManagedObject::PasswordCredential(
        PasswordCredential::default().with(|made| made.password = Some("hunter2".into())),
    )
}

/// The object of *Import*, which is wrapped if the request says how.
pub(crate) fn imported(given: Given<'_>) -> ManagedObject {
    if !given("key_wrap_type") {
        return ManagedObject::SymmetricKey(samples::key_block_full().try_into().unwrap());
    }
    let mut key: KeyBlock = samples::key_block_wrapped().try_into().unwrap();
    // With what every version has.
    key.key_wrapping_data = Some(samples::key_wrapping_data_minimal());
    ManagedObject::SymmetricKey(key)
}

/// A field with a vendor's tag, which every response has.
pub(crate) fn vendor_field() -> Ttlv {
    crate::types::tests::item("54000102000000040000000700000000")
}

fn hex(item: &Ttlv) -> String {
    let bytes = ttlv::encode(item).unwrap();
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// The value of a field, from the fields of a payload that has it.
fn text(field: &Field, payload: &[Ttlv]) -> String {
    let (_, kind, text, tag, _) = field;
    if !text.is_empty() {
        return text.to_string();
    }
    let is_it = |item: &&Ttlv| match tag {
        Some(tag) => item.tag == *tag,
        None => item.tag.known().is_some_and(ManagedObject::is_object_tag),
    };
    let items: Vec<&Ttlv> = payload.iter().filter(is_it).collect();
    let inside = |item: &Ttlv| match &item.value {
        Value::Structure(items) => items.iter().map(hex).collect::<Vec<_>>().join("|"),
        _ => panic!("{} is not a structure", field.0),
    };
    match *kind {
        "attribute" | "attributes" => inside(items[0]),
        _ => items.into_iter().map(hex).collect::<Vec<_>>().join("|"),
    }
}

/// What the list says of a payload in each version that has the operation.
fn in_each_version<P: Payload + PartialEq + Debug, S: Structure<Rust = P>>(
    name: &str,
    versions: &[Version],
    (make, fields): (Make<P>, &[Field]),
    tag: Tag,
) -> Vec<(Version, String)> {
    let each = |version: &Version| {
        let version = *version;
        let refused = refused(version, make, fields);
        let payload = make(version, &|field| !refused.contains_key(field));
        let items = payload.encode(version);
        let items = items.unwrap_or_else(|why| panic!("{name}, {version}: {why}"));
        assert_eq!(
            P::decode(&items, version).as_ref(),
            Ok(&payload),
            "{name}, {version}"
        );

        // The structure of C has all of it, and gives it back.
        let mut owner = kmip_owner::default();
        let mut structure = S::empty();
        let context = Context { version };
        structure.write(&payload, &mut owner, context).unwrap();
        let again = structure.read(context).unwrap().encode(version).unwrap();
        assert_eq!(again, items, "{name}, {version}");

        let mut said = String::new();
        for field in fields {
            if !refused.contains_key(field.0) {
                said += &line(name, version, make, field);
            }
        }
        let _ = writeln!(said, "= {}", hex(&Ttlv::structure(tag, items)));
        for field in fields {
            if let Some(why) = refused.get(field.0) {
                assert!(
                    matches!(why, Error::NotInVersion { .. }),
                    "{name}.{}: {why}",
                    field.0
                );
                let _ = writeln!(
                    said,
                    "without {}refused: {why}",
                    line(name, version, make, field)
                );
            }
        }
        (version, said)
    };
    versions.iter().map(each).collect()
}

/// A field with the value that is for `version`, as the first of the versions
/// that have the field writes it, that one before the others.
fn line<P: Payload>(name: &str, version: Version, make: Make<P>, field: &Field) -> String {
    // The object of Import is the one that goes with its Key Wrap Type.
    let with = |each: &str| each == field.0 || (field.0, each) == ("object", "key_wrap_type");
    let payload = make(version, &|each| is_needed(each) || with(each));
    let others = Version::ALL
        .iter()
        .copied()
        .filter(|other| *other != version);
    let mut tried = [version].into_iter().chain(others);
    let items = tried.find_map(|version| payload.encode(version).ok());
    let items = items.unwrap_or_else(|| panic!("{name}.{}: in no version", field.0));
    format!("{} {} {}\n", field.0, field.1, text(field, &items))
}

/// What one of the versions has to have, and another may leave out: the object
/// in KMIP 3.0, the reason of *Revoke* in the others.
fn is_needed(field: &str) -> bool {
    matches!(
        field,
        "unique_identifier" | "private_key_unique_identifier" | "revocation_reason"
    )
}

/// The fields that a version refuses, each with why.
fn refused<P: Payload>(
    version: Version,
    make: Make<P>,
    fields: &[Field],
) -> BTreeMap<&'static str, Error> {
    let optional = fields.iter().filter(|field| field.4 && !is_needed(field.0));
    let why = |field: &Field| {
        let given = |each: &str| is_needed(each) || each == field.0;
        let why = make(version, &given).encode(version).err()?;
        Some((field.0, why))
    };
    optional.filter_map(why).collect()
}

pub(crate) fn operation<Rq, Rs>(
    name: &'static str,
    request: (Make<Rq::Rust>, &[Field]),
    response: (Make<Rs::Rust>, &[Field]),
) -> OperationSample
where
    Rq: Structure<Rust: Operation<Response = Rs::Rust> + PartialEq + Debug>,
    Rs: Structure<Rust: Response + PartialEq + Debug>,
{
    let operation = Rq::Rust::OPERATION;
    let is_in = |version: &Version| operation.is_defined_in(*version);
    let (versions, others): (Vec<_>, Vec<_>) = Version::ALL.iter().copied().partition(is_in);
    let mut requests = in_each_version::<_, Rq>(name, &versions, request, Tag::RequestPayload);
    // What a version without the operation says of the request of one that has it.
    let absent = refused(versions[0], request.0, request.1);
    for version in others {
        let whole = (request.0)(version, &|field| !absent.contains_key(field));
        let mut said = String::new();
        for field in request.1 {
            if !absent.contains_key(field.0) {
                said += &line(name, version, request.0, field);
            }
        }
        let sent = |payload| {
            let item = RequestBatchItem::new(operation, payload);
            RequestMessage::new(version, vec![item]).encode()
        };
        let why = whole.encode(version).and_then(sent).unwrap_err();
        requests.push((version, format!("{said}refused: {why}\n")));
    }
    OperationSample {
        name,
        request: requests,
        response: in_each_version::<_, Rs>(name, &versions, response, Tag::ResponsePayload),
    }
}

#[test]
fn every_operation_has_its_lines_and_is_the_same_in_c_as_in_rust() {
    let mut list = String::from(
        "# A request and a response of every operation, with every field that each version of\n\
         # KMIP has: the fields, one to a line (name, kind, value), and the payload Rust writes.\n\
         # `without` is a field that the version refuses, given with the others, and `refused`\n\
         # what the error says. The values are chosen by `cargo xtask ffi`; the bytes are written\n\
         # by `KMIPKIT_WRITE_TYPES=1 cargo test -p kmipkit-ffi --lib every_operation`. The tests\n\
         # of every language build each request, send it to `serve_operations`, which compares\n\
         # it with these bytes, and look at every field of the answer.\n",
    );
    let samples = crate::samples::operations();
    assert_eq!(samples.len(), 66);
    for sample in samples {
        for (what, versions) in [("request", sample.request), ("response", sample.response)] {
            // The versions that say the same go together.
            let mut said: Vec<(String, String)> = Vec::new();
            for (version, lines) in versions {
                match said.iter_mut().find(|(_, other)| *other == lines) {
                    Some((versions, _)) => *versions += &format!(" {version}"),
                    None => said.push((version.to_string(), lines)),
                }
            }
            for (versions, lines) in said {
                let _ = write!(list, "\n[{} {what} {versions}]\n{lines}", sample.name);
            }
        }
    }
    if env::var_os("KMIPKIT_WRITE_TYPES").is_some() {
        fs::write(LIST, &list).unwrap();
    }
    assert_eq!(fs::read_to_string(LIST).unwrap_or_default(), list);
}

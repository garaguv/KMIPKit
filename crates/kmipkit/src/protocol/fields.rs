//! Reading and writing the fields of a structure.
//!
//! Every typed structure in `protocol` is decoded with a [`Reader`] and encoded
//! with a [`Writer`]. They are the only place where a field's presence is
//! checked against the KMIP version, using the generated `VersionSet` of its
//! tag, so the types built on them contain no version comparisons for that.

use std::cell::Cell;

use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{Enumeration, ItemType, Tag};
use crate::ttlv::{TagId, Ttlv, Value};

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// A value that is written as one item, under a tag chosen by its user (the
/// same structure can appear under several tags).
///
/// Every structure of the protocol implements it, so that one can be written
/// or read on its own, outside a message: it is how the C ABI passes them.
pub trait Item: Sized {
    /// Writes the value as an item with tag `tag`.
    fn encode(&self, tag: Tag, version: Version) -> std::result::Result<Ttlv, Error>;
    /// Reads the value from `item`, whose tag must be `tag`. As in
    /// [`Item::encode`], a structure whose `tag` `version` does not have is
    /// an [`Error::NotInVersion`] that names it, not one of its fields.
    fn decode(item: &Ttlv, tag: Tag, version: Version) -> std::result::Result<Self, Error>;
}

thread_local! {
    /// Whether what is being written was received ([`as_received`]).
    static RECEIVED: Cell<bool> = const { Cell::new(false) };
}

/// Writes, with `write`, something that was read from a message of the
/// other side, as it was received.
///
/// Reading accepts a value of an enumeration that the version of the
/// message does not define (a server that answers with a *Cryptographic
/// Algorithm* of KMIP 3.0 on a 2.1 connection), and writing refuses it,
/// because writing is what a request is made by. A program that reads a
/// structure and has to write it again as an item (the C ABI, to give a
/// response to C) would then fail on what the library itself accepted.
/// Inside `write`, on this thread, such values are written as their
/// numbers, which is what was received. Everything else is checked as
/// always.
///
/// ```
/// use kmipkit::Version;
/// use kmipkit::protocol::as_received;
/// use kmipkit::protocol::attributes::Attribute;
/// use kmipkit::spec::CryptographicAlgorithm;
///
/// let later = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::MlKem768.into());
/// assert!(later.encode(Version::V2_1).is_err());
/// assert!(as_received(|| later.encode(Version::V2_1)).is_ok());
/// ```
pub fn as_received<T>(write: impl FnOnce() -> T) -> T {
    /// Puts back what was there, also if `write` panics.
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            RECEIVED.with(|received| received.set(self.0));
        }
    }
    let _restore = Restore(RECEIVED.with(|received| received.replace(true)));
    write()
}

/// Takes the fields of a structure one by one; [`Reader::finish`] fails if any
/// was not taken.
pub(crate) struct Reader<'a> {
    parent: TagId,
    version: Version,
    items: Vec<Option<&'a Ttlv>>,
}

impl<'a> Reader<'a> {
    /// Starts reading `item`, which must be a structure with tag `tag`, a tag
    /// of `version`. A structure is read as [`Writer::new`] writes it: its
    /// own tag is checked before its fields, so that a structure the version
    /// does not have is reported by its name, not by its first field's.
    pub(crate) fn new(item: &'a Ttlv, tag: Tag, version: Version) -> Result<Reader<'a>> {
        if item.tag != tag {
            return Err(Error::WrongTag {
                expected: tag,
                found: item.tag,
            });
        }
        check_version(tag, version)?;
        Ok(Reader {
            parent: item.tag,
            version,
            items: structure(item)?.iter().map(Some).collect(),
        })
    }

    /// Starts reading `fields`, the contents of a structure with tag `parent`
    /// (a payload, which `message` keeps as its list of fields).
    pub(crate) fn of_fields(parent: Tag, fields: &'a [Ttlv], version: Version) -> Reader<'a> {
        Reader {
            parent: parent.into(),
            version,
            items: fields.iter().map(Some).collect(),
        }
    }

    /// The tag of this structure.
    pub(crate) fn parent(&self) -> TagId {
        self.parent
    }

    /// The version this structure is read in.
    pub(crate) fn version(&self) -> Version {
        self.version
    }

    /// The first remaining field whose tag satisfies `wanted`.
    pub(crate) fn optional_where(&mut self, wanted: impl Fn(Tag) -> bool) -> Option<&'a Ttlv> {
        let tag = self
            .items
            .iter()
            .flatten()
            .find_map(|item| item.tag.known().filter(|tag| wanted(*tag)))?;
        self.optional(tag)
    }

    /// The first remaining field with this tag. A tag that does not exist in
    /// the reader's version is never taken, so `finish` reports it.
    pub(crate) fn optional(&mut self, tag: Tag) -> Option<&'a Ttlv> {
        if !tag.is_defined_in(self.version) {
            return None;
        }
        self.items
            .iter_mut()
            .find(|slot| slot.is_some_and(|item| item.tag == tag))?
            .take()
    }

    /// Like [`Reader::optional`], failing if the field is absent.
    pub(crate) fn required(&mut self, tag: Tag) -> Result<&'a Ttlv> {
        self.optional(tag).ok_or(Error::Missing {
            parent: self.parent,
            tag,
        })
    }

    /// Every remaining field with this tag, in order.
    pub(crate) fn repeated(&mut self, tag: Tag) -> Vec<&'a Ttlv> {
        if !tag.is_defined_in(self.version) {
            return Vec::new();
        }
        self.items
            .iter_mut()
            .filter(|slot| slot.is_some_and(|item| item.tag == tag))
            .filter_map(Option::take)
            .collect()
    }

    /// Every remaining field, in order: for the structures that hold items
    /// the specification does not define.
    pub(crate) fn rest(&mut self) -> Vec<&'a Ttlv> {
        self.items.iter_mut().filter_map(Option::take).collect()
    }

    /// Every remaining field whose tag is in the range KMIP reserves for
    /// vendors, in order: what a response keeps in its `extensions` field
    /// instead of failing for it.
    pub(crate) fn extensions(&mut self) -> Vec<Ttlv> {
        self.items
            .iter_mut()
            .filter(|slot| slot.is_some_and(|item| item.tag.is_extension()))
            .filter_map(Option::take)
            .cloned()
            .collect()
    }

    /// Fails if a field was left: one that does not exist in this version, one
    /// that does not belong in this structure, or an extra copy.
    pub(crate) fn finish(self) -> Result<()> {
        let Some(item) = self.items.into_iter().flatten().next() else {
            return Ok(());
        };
        Err(match item.tag.known() {
            Some(tag) if !tag.is_defined_in(self.version) => not_in_version(tag, self.version),
            _ => Error::Unexpected {
                parent: self.parent,
                tag: item.tag,
            },
        })
    }
}

/// Builds a structure field by field, in the order of the calls.
pub(crate) struct Writer {
    tag: Tag,
    version: Version,
    items: Vec<Ttlv>,
}

impl Writer {
    /// Starts a structure with tag `tag`.
    pub(crate) fn new(tag: Tag, version: Version) -> Result<Writer> {
        check_version(tag, version)?;
        Ok(Writer {
            tag,
            version,
            items: Vec::new(),
        })
    }

    /// The version this structure is written for.
    pub(crate) fn version(&self) -> Version {
        self.version
    }

    /// Adds a field. Fails if `tag` does not exist in this version.
    pub(crate) fn put(&mut self, tag: Tag, value: Value) -> Result<()> {
        check_version(tag, self.version)?;
        self.items.push(Ttlv::new(tag, value));
        Ok(())
    }

    /// Adds a field if it has a value.
    pub(crate) fn put_optional(&mut self, tag: Tag, value: Option<Value>) -> Result<()> {
        value.map_or(Ok(()), |value| self.put(tag, value))
    }

    /// Adds an enumeration field (see [`enumeration_item`]).
    pub(crate) fn put_enumeration<T: Enumeration>(
        &mut self,
        tag: Tag,
        value: Enumerated<T>,
    ) -> Result<()> {
        self.items.push(enumeration_item(tag, value, self.version)?);
        Ok(())
    }

    /// Adds an enumeration field if it has a value.
    pub(crate) fn put_optional_enumeration<T: Enumeration>(
        &mut self,
        tag: Tag,
        value: Option<Enumerated<T>>,
    ) -> Result<()> {
        value.map_or(Ok(()), |value| self.put_enumeration(tag, value))
    }

    /// Adds an already encoded structure.
    pub(crate) fn put_item(&mut self, item: Ttlv) {
        self.items.push(item);
    }

    /// The fields written, without the structure around them.
    pub(crate) fn into_fields(self) -> Vec<Ttlv> {
        self.items
    }

    /// The finished structure.
    pub(crate) fn finish(self) -> Ttlv {
        Ttlv::structure(self.tag, self.items)
    }
}

/// One item, after checking that its tag exists in `version`.
pub(crate) fn item(tag: Tag, value: Value, version: Version) -> Result<Ttlv> {
    check_version(tag, version)?;
    Ok(Ttlv::new(tag, value))
}

/// One enumeration item. Fails if the tag, or a value this library knows,
/// does not exist in `version`; unknown values are written as they are.
pub(crate) fn enumeration_item<T: Enumeration>(
    tag: Tag,
    value: Enumerated<T>,
    version: Version,
) -> Result<Ttlv> {
    if let Enumerated::Known(known) = value
        && !known.is_defined_in(version)
        && !RECEIVED.with(Cell::get)
    {
        return Err(Error::NotInVersion {
            what: format!("{} {}", T::SPEC_NAME, known.name()),
            version,
        });
    }
    item(tag, Value::Enumeration(value.value()), version)
}

/// Refuses a text of a request that has a zero byte: what is written in C ends
/// it there, and would read the name of another object. What the program gives
/// as an item is sent as it is: an item of a vendor, and the value of a vendor
/// attribute.
pub(crate) fn no_zero(items: &[Ttlv]) -> Result<()> {
    for item in items {
        if item.tag == Tag::AttributeValue || item.tag.is_extension() {
            continue;
        }
        match &item.value {
            Value::Structure(inside) => no_zero(inside)?,
            Value::TextString(text)
            | Value::Identifier(text)
            | Value::Reference(text)
            | Value::NameReference(text) => no_zero_in(item.tag, text)?,
            _ => {}
        }
    }
    Ok(())
}

/// The same of one text, that of the item `tag`.
pub(crate) fn no_zero_in(tag: impl Into<TagId>, text: &str) -> Result<()> {
    if text.contains('\0') {
        return Err(Error::Invalid {
            tag: tag.into(),
            reason: "the text has a zero byte: only an item can have one".into(),
        });
    }
    Ok(())
}

/// Fails if `tag` does not exist in `version`.
pub(crate) fn check_version(tag: Tag, version: Version) -> Result<()> {
    if tag.is_defined_in(version) {
        Ok(())
    } else {
        Err(not_in_version(tag, version))
    }
}

fn not_in_version(tag: Tag, version: Version) -> Error {
    Error::NotInVersion {
        what: tag.name().to_string(),
        version,
    }
}

pub(crate) fn wrong_type(item: &Ttlv, expected: ItemType) -> Error {
    Error::WrongType {
        tag: item.tag,
        expected,
        found: item.value.item_type(),
    }
}

// --- Typed values -------------------------------------------------------------

/// The children of a structure.
pub(crate) fn structure(item: &Ttlv) -> Result<&[Ttlv]> {
    match &item.value {
        Value::Structure(children) => Ok(children),
        _ => Err(wrong_type(item, ItemType::Structure)),
    }
}

pub(crate) fn integer(item: &Ttlv) -> Result<i32> {
    match item.value {
        Value::Integer(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::Integer)),
    }
}

pub(crate) fn long_integer(item: &Ttlv) -> Result<i64> {
    match item.value {
        Value::LongInteger(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::LongInteger)),
    }
}

/// A duration in seconds.
pub(crate) fn interval(item: &Ttlv) -> Result<u32> {
    match item.value {
        Value::Interval(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::Interval)),
    }
}

/// A big integer: big-endian two's complement bytes, as a `Vec<u8>` or a
/// [`Secret`](crate::Secret); the field it is read into decides.
pub(crate) fn big_integer<B: From<Vec<u8>>>(item: &Ttlv) -> Result<B> {
    match &item.value {
        Value::BigInteger(value) => Ok(value.clone().into()),
        _ => Err(wrong_type(item, ItemType::BigInteger)),
    }
}

pub(crate) fn boolean(item: &Ttlv) -> Result<bool> {
    match item.value {
        Value::Boolean(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::Boolean)),
    }
}

pub(crate) fn enumeration<T: Enumeration>(item: &Ttlv) -> Result<Enumerated<T>> {
    match item.value {
        Value::Enumeration(value) => Ok(Enumerated::from_value(value)),
        _ => Err(wrong_type(item, ItemType::Enumeration)),
    }
}

/// The value of an Enumeration for which the specification defines no values,
/// only the extension range.
pub(crate) fn extension_enumeration(item: &Ttlv) -> Result<u32> {
    match item.value {
        Value::Enumeration(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::Enumeration)),
    }
}

/// Text, as a `String` or a [`Secret`](crate::Secret); the field it is read
/// into decides.
pub(crate) fn text<S: From<String>>(item: &Ttlv) -> Result<S> {
    match &item.value {
        Value::TextString(value) => Ok(value.clone().into()),
        _ => Err(wrong_type(item, ItemType::TextString)),
    }
}

/// Bytes, as a `Vec<u8>` or a [`Secret`](crate::Secret); the field they are
/// read into decides.
pub(crate) fn bytes<B: From<Vec<u8>>>(item: &Ttlv) -> Result<B> {
    match &item.value {
        Value::ByteString(value) => Ok(value.clone().into()),
        _ => Err(wrong_type(item, ItemType::ByteString)),
    }
}

/// Seconds since the Unix epoch.
pub(crate) fn date_time(item: &Ttlv) -> Result<i64> {
    match item.value {
        Value::DateTime(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::DateTime)),
    }
}

/// Microseconds since the Unix epoch.
pub(crate) fn date_time_extended(item: &Ttlv) -> Result<i64> {
    match item.value {
        Value::DateTimeExtended(value) => Ok(value),
        _ => Err(wrong_type(item, ItemType::DateTimeExtended)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::operations::{Constraint, Constraints};

    /// *Constraints* and the *Constraint* in it are both KMIP 2.1: writing
    /// and reading say so by the name of the structure, the same in both
    /// directions (the C ABI reads what C gives it).
    #[test]
    fn a_structure_the_version_lacks_is_named_by_its_own_tag() {
        let constraints = Constraints {
            constraints: vec![Constraint::default()],
        };
        let item = constraints
            .encode(Tag::Constraints, Version::V2_1)
            .expect("KMIP 2.1 has it");
        let written = constraints
            .encode(Tag::Constraints, Version::V2_0)
            .map(drop);
        let read = Constraints::decode(&item, Tag::Constraints, Version::V2_0).map(drop);
        for result in [written, read] {
            match result {
                Err(Error::NotInVersion { what, version }) => {
                    assert_eq!(what, "Constraints");
                    assert_eq!(version, Version::V2_0);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            Constraints::decode(&item, Tag::Constraints, Version::V2_1).expect("read"),
            constraints
        );
    }
}

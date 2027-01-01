//! Between the fields of the C structures and the fields of the Rust ones.
//!
//! The generated code (`generated.rs`) calls one function of `get` to read
//! each field C gives and one of `put` to write each field given to C. The
//! Rust structures are the ones of `kmipkit::protocol::operations`, so what
//! the protocol says of each field (its tag, its type, the versions that
//! have it) is decided there and nowhere else.

use std::ffi::c_char;

use kmipkit::Version;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::EphemeralSetting;
use kmipkit::protocol::{Identifier, Item};
use kmipkit::spec::Tag;
use kmipkit::ttlv::{Ttlv, Value};

use crate::item::kmip_item;
use crate::memory::{kmip_bytes, kmip_list, kmip_owner};
use crate::operations::Structure;
use crate::status::Failure;

/// What a conversion needs to know of where it happens.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Context {
    /// The version of the protocol in use.
    pub(crate) version: Version,
}

/// A *Unique Identifier*: almost always the text a server gave
/// (`kind` 0); the other forms of the specification are the other kinds.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_id {
    /// The text, for the kinds that have one. Null with kind 0: no identifier.
    pub text: *const c_char,
    /// `KMIP_ID_*`.
    pub kind: u32,
    /// The value of the *Unique Identifier* enumeration (`KMIP_ID_PLACEHOLDER`)
    /// or the index (`KMIP_ID_INDEX`).
    pub number: i32,
}

impl kmip_id {
    /// No identifier.
    pub(crate) const NONE: kmip_id = kmip_id {
        text: std::ptr::null(),
        kind: KMIP_ID_TEXT,
        number: 0,
    };
}

/// The identifier is `text`: what a server returned.
pub const KMIP_ID_TEXT: u32 = 0;
/// A *Reference* (KMIP 3.0).
pub const KMIP_ID_REFERENCE: u32 = 1;
/// A *Name Reference* (KMIP 3.0): the *Name* of the object.
pub const KMIP_ID_NAME: u32 = 2;
/// A value of the *Unique Identifier* enumeration: `number` (ID
/// Placeholder...).
pub const KMIP_ID_PLACEHOLDER: u32 = 3;
/// The nth identifier of the batch: `number`.
pub const KMIP_ID_INDEX: u32 = 4;

/// *Data* of a cryptographic operation: the bytes (`kind` 0) or, in a
/// batch, data an earlier item of it produced.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_data {
    /// The bytes, with `KMIP_DATA_BYTES`. Null: no data.
    pub data: *const u8,
    /// How many bytes.
    pub len: usize,
    /// `KMIP_DATA_*`.
    pub kind: u32,
    /// The value of the *Data* enumeration (`KMIP_DATA_OUTPUT_OF`) or the
    /// index (`KMIP_DATA_INDEX`).
    pub number: i32,
}

/// The data is the bytes.
pub const KMIP_DATA_BYTES: u32 = 0;
/// The output of an earlier operation of the batch: `number` is a value of
/// the *Data* enumeration.
pub const KMIP_DATA_OUTPUT_OF: u32 = 1;
/// The nth data of the batch: `number`.
pub const KMIP_DATA_INDEX: u32 = 2;

type Tried<T> = Result<T, kmipkit::protocol::Error>;

/// Reads something of the caller as `version` writes it, or as an earlier
/// one does: an item is built before it is known which connection it is for
/// (`kmip_type_to_item` writes the form of KMIP 2.x if it can), and KMIP 3.0
/// writes a *Unique Identifier* or a *Rotate Name* in another. What is read
/// is then sent as `version` writes it. The error is the one of `version`.
pub(crate) fn or_earlier<T>(version: Version, read: impl Fn(Version) -> Tried<T>) -> Tried<T> {
    let earlier = Version::ALL.iter().copied().rev().filter(|v| *v < version);
    read(version).or_else(|why| earlier.map(read).find_map(Result::ok).ok_or(why))
}

/// Does `each` in the first version that can: 2.1, 2.0 or 3.0. If none can,
/// the error is the first that says more than that the version has no such
/// field.
pub(crate) fn in_any_version<T>(each: impl Fn(Version) -> Tried<T>) -> Tried<T> {
    use kmipkit::protocol::Error::NotInVersion;
    let mut why = None;
    for version in [Version::V2_1, Version::V2_0, Version::V3_0] {
        match each(version) {
            Ok(done) => return Ok(done),
            Err(error) => {
                let says_more = !matches!(error, NotInVersion { .. });
                if matches!(why, None | Some(NotInVersion { .. })) && (why.is_none() || says_more) {
                    why = Some(error);
                }
            }
        }
    }
    Err(why.expect("there is a version"))
}

fn missing() -> Failure {
    Failure::argument("is required")
}

/// An identifier that an object of this library keeps and lends.
pub(crate) struct KeptId {
    id: kmip_id,
    /// Where its text lives.
    _owner: kmip_owner,
}

impl KeptId {
    pub(crate) fn new(id: &Identifier) -> Result<KeptId, Failure> {
        let mut owner = kmip_owner::default();
        // An identifier is written the same whatever the version.
        let context = Context {
            version: Version::V3_0,
        };
        Ok(KeptId {
            id: put::id(id, &mut owner, context)?,
            _owner: owner,
        })
    }

    pub(crate) fn lent(&self) -> *const kmip_id {
        &raw const self.id
    }
}

/// From C to Rust.
pub(crate) mod get {
    use kmipkit::Secret;
    use kmipkit::protocol::Enumerated;
    use kmipkit::protocol::attributes::Attribute;
    use kmipkit::protocol::objects::ManagedObject;
    use kmipkit::protocol::operations::Data;
    use kmipkit::spec::{Enumeration, Mask};
    use kmipkit::ttlv::Ttlv;

    use super::*;
    use crate::attributes::kmip_attributes;
    use crate::{item, memory};

    type Get<T> = Result<T, Failure>;

    pub(crate) fn value<T: Copy>(c: &T, _: Context) -> Get<T> {
        Ok(*c)
    }

    pub(crate) fn optional<T: Copy>(c: &*const T, _: Context) -> Get<Option<T>> {
        // SAFETY: null, or a value of the caller (kmipkit.h).
        Ok(unsafe { c.as_ref() }.copied())
    }

    pub(crate) fn optional_id(c: &kmip_id, _: Context) -> Get<Option<Identifier>> {
        of_any_version(c)
    }

    fn of_any_version(c: &kmip_id) -> Get<Option<Identifier>> {
        // SAFETY: null, or C text (kmipkit.h).
        let text = unsafe { memory::text(c.text) }?;
        let needs_text = || text.clone().ok_or_else(|| Failure::argument("has no text"));
        Ok(Some(match c.kind {
            KMIP_ID_TEXT => match text {
                Some(text) => Identifier::Id(text),
                None => return Ok(None),
            },
            KMIP_ID_REFERENCE => Identifier::Reference(needs_text()?),
            KMIP_ID_NAME => Identifier::Name(needs_text()?),
            KMIP_ID_PLACEHOLDER => Identifier::Placeholder(Enumerated::from_value(c.number as u32)),
            KMIP_ID_INDEX => Identifier::Index(c.number),
            _ => return Err(Failure::argument("its kind is not one of KMIP_ID_*")),
        }))
    }

    pub(crate) fn id(c: &kmip_id, context: Context) -> Get<Identifier> {
        optional_id(c, context)?.ok_or_else(missing)
    }

    /// The identifier a function that is not a request takes: `field` is the
    /// name of its parameter.
    pub(crate) fn given_id(c: *const kmip_id, field: &'static str) -> Get<Identifier> {
        // SAFETY: null, or an identifier of the caller (kmipkit.h).
        let given = unsafe { c.as_ref() }.map(of_any_version);
        (given.unwrap_or(Ok(None)))
            .and_then(|given| given.ok_or_else(missing))
            .map_err(|failure| failure.at(field))
    }

    pub(crate) fn ids(c: &kmip_list<kmip_id>, context: Context) -> Get<Vec<Identifier>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let ids = unsafe { c.values() }?.iter();
        ids.map(|c| id(c, context)).collect()
    }

    pub(crate) fn optional_bytes(c: &kmip_bytes, _: Context) -> Get<Option<Vec<u8>>> {
        // SAFETY: bytes of the caller (kmipkit.h).
        unsafe { c.read() }
    }

    pub(crate) fn bytes(c: &kmip_bytes, context: Context) -> Get<Vec<u8>> {
        optional_bytes(c, context)?.ok_or_else(missing)
    }

    pub(crate) fn optional_secret(
        c: &kmip_bytes,
        context: Context,
    ) -> Get<Option<Secret<Vec<u8>>>> {
        Ok(optional_bytes(c, context)?.map(Secret::new))
    }

    pub(crate) fn secret(c: &kmip_bytes, context: Context) -> Get<Secret<Vec<u8>>> {
        bytes(c, context).map(Secret::new)
    }

    pub(crate) fn bytes_list(c: &kmip_list<kmip_bytes>, context: Context) -> Get<Vec<Vec<u8>>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| bytes(c, context)).collect()
    }

    pub(crate) fn secrets(
        c: &kmip_list<kmip_bytes>,
        context: Context,
    ) -> Get<Vec<Secret<Vec<u8>>>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| secret(c, context)).collect()
    }

    pub(crate) fn optional_text(c: &*const c_char, _: Context) -> Get<Option<String>> {
        // SAFETY: null, or C text (kmipkit.h).
        unsafe { memory::text(*c) }
    }

    pub(crate) fn text(c: &*const c_char, context: Context) -> Get<String> {
        optional_text(c, context)?.ok_or_else(missing)
    }

    pub(crate) fn texts(c: &kmip_list<*const c_char>, context: Context) -> Get<Vec<String>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| text(c, context)).collect()
    }

    pub(crate) fn optional_enumeration<T: Enumeration>(
        c: &u32,
        _: Context,
    ) -> Get<Option<Enumerated<T>>> {
        // Zero marks an absent optional enumeration.
        Ok((*c != 0).then(|| Enumerated::from_value(*c)))
    }

    pub(crate) fn version(c: &u32, _: Context) -> Get<Version> {
        crate::client::version(*c)
    }

    // Success is zero.
    pub(crate) fn result_status(
        c: &u32,
        _: Context,
    ) -> Get<Enumerated<kmipkit::spec::ResultStatus>> {
        Ok(Enumerated::from_value(*c))
    }

    pub(crate) fn credentials(
        c: &kmip_list<*const kmip_item>,
        version: Version,
    ) -> Get<Vec<Credential>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| Ok(Credential::decode(item::required(*c)?, version)?))
            .collect()
    }

    pub(crate) fn ephemeral(c: &*const kmip_item, _: Context) -> Get<Option<EphemeralSetting>> {
        let Some(item) = item::given(*c)? else {
            return Ok(None);
        };
        match (item.tag.known(), &item.value) {
            (Some(Tag::Ephemeral), Value::Boolean(flag)) => Ok(Some(EphemeralSetting::Flag(*flag))),
            (Some(Tag::Ephemeral), Value::Enumeration(mode)) => {
                Ok(Some(EphemeralSetting::Mode(Enumerated::from_value(*mode))))
            }
            _ => Err(Failure::argument(
                "expected an Ephemeral Boolean or Enumeration",
            )),
        }
    }

    pub(crate) fn response_payload(c: &*const kmip_item, _: Context) -> Get<Option<Vec<Ttlv>>> {
        let Some(item) = item::given(*c)? else {
            return Ok(None);
        };
        match &item.value {
            Value::Structure(fields) if item.tag == Tag::ResponsePayload => {
                Ok(Some(fields.clone()))
            }
            _ => Err(Failure::argument("expected a Response Payload structure")),
        }
    }

    pub(crate) fn enumeration<T: Enumeration>(c: &u32, context: Context) -> Get<Enumerated<T>> {
        optional_enumeration(c, context)?.ok_or_else(missing)
    }

    pub(crate) fn enumerations<T: Enumeration>(
        c: &kmip_list<u32>,
        _: Context,
    ) -> Get<Vec<Enumerated<T>>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        Ok(all.map(|c| Enumerated::from_value(*c)).collect())
    }

    pub(crate) fn optional_mask<T: Mask>(c: &*const u32, _: Context) -> Get<Option<T>> {
        // SAFETY: null, or a value of the caller (kmipkit.h).
        Ok(unsafe { c.as_ref() }.map(|bits| T::from_bits(*bits)))
    }

    pub(crate) fn optional_masks<T: Mask>(c: &kmip_list<u32>, _: Context) -> Get<Option<Vec<T>>> {
        if c.is_none() && c.count == 0 {
            return Ok(None);
        }
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        Ok(Some(all.map(|bits| T::from_bits(*bits)).collect()))
    }

    pub(crate) fn optional_attributes(
        c: &*const kmip_attributes,
        context: Context,
    ) -> Get<Option<Vec<Attribute>>> {
        // SAFETY: null, or a list of this library that is alive (kmipkit.h).
        match unsafe { c.as_ref() } {
            Some(attributes) => attributes.read(context.version).map(Some),
            None => Ok(None),
        }
    }

    /// Those of one key of a pair, beside those of both.
    pub(crate) fn attributes_of_key(
        c: &*const kmip_attributes,
        common: *const kmip_attributes,
        context: Context,
    ) -> Get<Option<Vec<Attribute>>> {
        // SAFETY: each is null, or a list of this library that is alive (kmipkit.h).
        match unsafe { (c.as_ref(), common.as_ref()) } {
            (Some(own), common) => own.read_beside(common, context.version),
            (None, _) => Ok(None),
        }
    }

    pub(crate) fn attributes(c: &*const kmip_attributes, context: Context) -> Get<Vec<Attribute>> {
        Ok(optional_attributes(c, context)?.unwrap_or_default())
    }

    pub(crate) use attributes as attributes_if_any;

    pub(crate) fn optional_attribute(
        c: &*const kmip_item,
        context: Context,
    ) -> Get<Option<Attribute>> {
        // An attribute is read in the form it was written in, and sent in
        // the connection's (`kmip_item_name` writes the form of KMIP 2.x).
        match item::given(*c)? {
            Some(item) => Ok(Some(or_earlier(
                crate::attributes::written_in(item, context.version),
                |version| Attribute::decode(item, version),
            )?)),
            None => Ok(None),
        }
    }

    pub(crate) fn attribute(c: &*const kmip_item, context: Context) -> Get<Attribute> {
        optional_attribute(c, context)?.ok_or_else(missing)
    }

    pub(crate) fn object(c: &*const kmip_item, context: Context) -> Get<ManagedObject> {
        let item = item::given(*c)?.ok_or_else(missing)?;
        Ok(or_earlier(context.version, |version| {
            ManagedObject::decode(item, version)
        })?)
    }

    pub(crate) fn optional_data(c: &kmip_data, _: Context) -> Get<Option<Data>> {
        let bytes = kmip_bytes {
            data: c.data,
            len: c.len,
        };
        Ok(match c.kind {
            // SAFETY: bytes of the caller (kmipkit.h).
            KMIP_DATA_BYTES => unsafe { bytes.read() }?.map(Data::from),
            KMIP_DATA_OUTPUT_OF => Some(Data::OutputOf(Enumerated::from_value(c.number as u32))),
            KMIP_DATA_INDEX => Some(Data::Index(c.number)),
            _ => return Err(Failure::argument("its kind is not one of KMIP_DATA_*")),
        })
    }

    pub(crate) fn items(c: &kmip_list<*const kmip_item>, _: Context) -> Get<Vec<Ttlv>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| item::required(*c).cloned()).collect()
    }

    pub(crate) fn optional_structure<T: Item>(
        c: &*const kmip_item,
        tag: Tag,
        context: Context,
    ) -> Get<Option<T>> {
        match item::given(*c)? {
            Some(item) => Ok(Some(or_earlier(context.version, |version| {
                T::decode(item, tag, version)
            })?)),
            None => Ok(None),
        }
    }

    pub(crate) fn structure<T: Item>(c: &*const kmip_item, tag: Tag, context: Context) -> Get<T> {
        optional_structure(c, tag, context)?.ok_or_else(missing)
    }

    pub(crate) fn structures<T: Item>(
        c: &kmip_list<*const kmip_item>,
        tag: Tag,
        context: Context,
    ) -> Get<Vec<T>> {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| structure(c, tag, context)).collect()
    }

    pub(crate) fn optional_secret_text(
        c: &*const c_char,
        context: Context,
    ) -> Get<Option<Secret<String>>> {
        Ok(optional_text(c, context)?.map(Secret::new))
    }

    pub(crate) fn secret_text(c: &*const c_char, context: Context) -> Get<Secret<String>> {
        text(c, context).map(Secret::new)
    }

    pub(crate) fn optional_item(c: &*const kmip_item, _: Context) -> Get<Option<Ttlv>> {
        Ok(item::given(*c)?.cloned())
    }

    /// A structure inside another, given as its own C structure.
    pub(crate) fn optional_nested<S: Structure, T>(c: &*const S, context: Context) -> Get<Option<T>>
    where
        S::Rust: TryInto<T>,
        Failure: From<<S::Rust as TryInto<T>>::Error>,
    {
        if c.is_null() {
            return Ok(None);
        }
        // SAFETY: a structure of the caller that starts with its size.
        let structure = unsafe { memory::sized(*c) }?;
        Ok(Some(structure.read(context)?.try_into()?))
    }

    pub(crate) fn nested<S: Structure, T>(c: &*const S, context: Context) -> Get<T>
    where
        S::Rust: TryInto<T>,
        Failure: From<<S::Rust as TryInto<T>>::Error>,
    {
        optional_nested(c, context)?.ok_or_else(missing)
    }

    pub(crate) fn nested_list<S: Structure, T>(
        c: &kmip_list<*const S>,
        context: Context,
    ) -> Get<Vec<T>>
    where
        S::Rust: TryInto<T>,
        Failure: From<<S::Rust as TryInto<T>>::Error>,
    {
        // SAFETY: a list of the caller (kmipkit.h).
        let all = unsafe { c.values() }?.iter();
        all.map(|c| nested(c, context)).collect()
    }
}

/// The item of something the other side sent, which the library read and
/// C is given as an item again: written as it was received
/// (`kmipkit::protocol::as_received`), so that C sees what Rust sees. The
/// other side may have answered in another version than `version`, the
/// connection's, with what only that one defines: it is written in that one
/// then. What cannot be written is what the other side sent, not a request.
pub(crate) fn as_received(
    version: Version,
    encode: impl Fn(Version) -> Result<Ttlv, kmipkit::protocol::Error>,
) -> Result<Ttlv, Failure> {
    use kmipkit::protocol::Error::NotInVersion;
    let write = |version| kmipkit::protocol::as_received(|| encode(version));
    write(version)
        .or_else(|error| match error {
            NotInVersion { .. } => Version::ALL
                .iter()
                .copied()
                .rev()
                .find_map(|version| write(version).ok())
                .ok_or(error),
            error => Err(error),
        })
        .map_err(|error| Failure::Library(kmipkit::Error::InvalidResponse(error)))
}

/// From Rust to C: what is written lives in the owner.
pub(crate) mod put {
    use std::ptr;

    use kmipkit::Secret;
    use kmipkit::protocol::Enumerated;
    use kmipkit::protocol::attributes::Attribute;
    use kmipkit::protocol::objects::ManagedObject;
    use kmipkit::protocol::operations::{Data, Raw};
    use kmipkit::spec::{Enumeration, Mask, Tag};
    use kmipkit::ttlv::{TagId, Ttlv};

    use super::*;
    use crate::attributes::kmip_attributes;
    use crate::types::Typed;

    type Put<T> = Result<T, Failure>;
    type Owner<'a> = &'a mut kmip_owner;

    const NO_ID: kmip_id = kmip_id::NONE;

    pub(crate) fn value<T: Copy>(rust: &T, _: Owner<'_>, _: Context) -> Put<T> {
        Ok(*rust)
    }

    pub(crate) fn optional<T: Copy + 'static>(
        rust: &Option<T>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const T> {
        Ok(rust.map_or(ptr::null(), |value| owner.keep(value)))
    }

    pub(crate) fn id(rust: &Identifier, owner: Owner<'_>, _: Context) -> Put<kmip_id> {
        let text = |kind, text: &str, owner: Owner<'_>| {
            // Changed or cut, it would name another object.
            if text.contains('\0') {
                return Err(Failure::Library(kmipkit::Error::InvalidResponse(
                    kmipkit::protocol::Error::Invalid {
                        tag: Tag::UniqueIdentifier.into(),
                        reason: format!("{text:?} has a zero byte, which C text cannot hold"),
                    },
                )));
            }
            Ok(kmip_id {
                text: owner.text(text),
                kind,
                number: 0,
            })
        };
        Ok(match rust {
            Identifier::Id(id) => text(KMIP_ID_TEXT, id, owner)?,
            Identifier::Reference(id) => text(KMIP_ID_REFERENCE, id, owner)?,
            Identifier::Name(name) => text(KMIP_ID_NAME, name, owner)?,
            Identifier::Placeholder(placeholder) => kmip_id {
                kind: KMIP_ID_PLACEHOLDER,
                number: placeholder.value() as i32,
                ..NO_ID
            },
            Identifier::Index(index) => kmip_id {
                kind: KMIP_ID_INDEX,
                number: *index,
                ..NO_ID
            },
            _ => {
                return Err(Failure::argument(
                    "a form of identifier the C ABI has no kind for",
                ));
            }
        })
    }

    pub(crate) fn optional_id(
        rust: &Option<Identifier>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<kmip_id> {
        rust.as_ref()
            .map_or(Ok(NO_ID), |rust| id(rust, owner, context))
    }

    pub(crate) fn ids(
        rust: &[Identifier],
        owner: Owner<'_>,
        context: Context,
    ) -> Put<kmip_list<kmip_id>> {
        let mut all = Vec::with_capacity(rust.len());
        for rust in rust {
            all.push(id(rust, owner, context)?);
        }
        Ok(owner.list(all))
    }

    pub(crate) fn bytes(rust: &[u8], owner: Owner<'_>, _: Context) -> Put<kmip_bytes> {
        Ok(owner.bytes(rust))
    }

    /// A response as it arrived: none when it arrived in another encoding,
    /// which the library keeps as no bytes. Not copied but shared, and alive
    /// until the last owner is freed: every response of a batch has the same.
    pub(crate) fn raw(rust: &Raw, owner: Owner<'_>) -> kmip_bytes {
        if rust.is_empty() {
            return kmip_bytes::NONE;
        }
        owner.keep(rust.clone());
        kmip_bytes::of(rust.bytes())
    }

    pub(crate) fn optional_bytes(
        rust: &Option<Vec<u8>>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_bytes> {
        Ok(rust
            .as_ref()
            .map_or(kmip_bytes::NONE, |rust| owner.bytes(rust)))
    }

    pub(crate) fn secret(rust: &Secret<Vec<u8>>, owner: Owner<'_>, _: Context) -> Put<kmip_bytes> {
        Ok(owner.bytes(rust))
    }

    pub(crate) fn optional_secret(
        rust: &Option<Secret<Vec<u8>>>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_bytes> {
        Ok(rust
            .as_ref()
            .map_or(kmip_bytes::NONE, |rust| owner.bytes(rust)))
    }

    pub(crate) fn bytes_list(
        rust: &[Vec<u8>],
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<kmip_bytes>> {
        let all = rust.iter().map(|rust| owner.bytes(rust)).collect();
        Ok(owner.list(all))
    }

    pub(crate) fn secrets(
        rust: &[Secret<Vec<u8>>],
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<kmip_bytes>> {
        let all = rust.iter().map(|rust| owner.bytes(rust)).collect();
        Ok(owner.list(all))
    }

    pub(crate) fn text(rust: &str, owner: Owner<'_>, _: Context) -> Put<*const c_char> {
        Ok(owner.text(rust))
    }

    pub(crate) fn optional_text(
        rust: &Option<String>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const c_char> {
        Ok(rust.as_ref().map_or(ptr::null(), |rust| owner.text(rust)))
    }

    pub(crate) fn texts(
        rust: &[String],
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<*const c_char>> {
        let all = rust.iter().map(|rust| owner.text(rust)).collect();
        Ok(owner.list(all))
    }

    pub(crate) fn version(rust: &Version, _: Owner<'_>, _: Context) -> Put<u32> {
        Ok(crate::client::version_number(*rust))
    }

    pub(crate) fn credentials(
        rust: &[Credential],
        owner: Owner<'_>,
        version: Version,
    ) -> Put<kmip_list<*const kmip_item>> {
        let mut all = Vec::new();
        for credential in rust {
            let item = kmipkit::protocol::as_received(|| credential.encode(version))?;
            all.push(owner.keep(item));
        }
        Ok(owner.list(all))
    }

    pub(crate) fn ephemeral(
        rust: &Option<EphemeralSetting>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const kmip_item> {
        let value = match rust {
            None => return Ok(ptr::null()),
            Some(EphemeralSetting::Flag(flag)) => Value::Boolean(*flag),
            Some(EphemeralSetting::Mode(mode)) => Value::Enumeration(mode.value()),
            Some(_) => return Err(Failure::argument("unknown form of Ephemeral")),
        };
        Ok(owner.keep(Ttlv::new(Tag::Ephemeral, value)))
    }

    pub(crate) fn response_payload(
        rust: &Option<Vec<Ttlv>>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const kmip_item> {
        Ok(rust.as_ref().map_or(ptr::null(), |fields| {
            owner.keep(Ttlv::structure(Tag::ResponsePayload, fields.clone()))
        }))
    }

    pub(crate) fn enumeration<T: Enumeration>(
        rust: &Enumerated<T>,
        _: Owner<'_>,
        _: Context,
    ) -> Put<u32> {
        Ok(rust.value())
    }

    pub(crate) fn optional_enumeration<T: Enumeration>(
        rust: &Option<Enumerated<T>>,
        _: Owner<'_>,
        _: Context,
    ) -> Put<u32> {
        Ok(rust.map_or(0, |rust| rust.value()))
    }

    pub(crate) fn enumerations<T: Enumeration>(
        rust: &[Enumerated<T>],
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<u32>> {
        Ok(owner.list(rust.iter().map(|rust| rust.value()).collect()))
    }

    pub(crate) fn optional_mask<T: Mask>(
        rust: &Option<T>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const u32> {
        Ok(rust.map_or(ptr::null(), |rust| owner.keep(rust.bits())))
    }

    pub(crate) fn optional_masks<T: Mask>(
        rust: &Option<Vec<T>>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<u32>> {
        Ok(match rust {
            Some(rust) => owner.list(rust.iter().map(|rust| rust.bits()).collect()),
            None => kmip_list::NONE,
        })
    }

    pub(crate) fn attributes(
        rust: &[Attribute],
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_attributes> {
        Ok(owner.keep(kmip_attributes::of(rust, context.version)?))
    }

    /// Null rather than an empty list: what a structure with none is built
    /// with.
    pub(crate) fn attributes_if_any(
        rust: &[Attribute],
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_attributes> {
        if rust.is_empty() {
            return Ok(ptr::null());
        }
        attributes(rust, owner, context)
    }

    pub(crate) fn optional_attributes(
        rust: &Option<Vec<Attribute>>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_attributes> {
        match rust {
            Some(rust) => attributes(rust, owner, context),
            None => Ok(ptr::null()),
        }
    }

    pub(crate) fn attribute(
        rust: &Attribute,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_item> {
        Ok(owner.keep(as_received(context.version, |v| rust.encode(v))?))
    }

    pub(crate) fn optional_attribute(
        rust: &Option<Attribute>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_item> {
        match rust {
            Some(rust) => attribute(rust, owner, context),
            None => Ok(ptr::null()),
        }
    }

    pub(crate) fn object(
        rust: &ManagedObject,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_item> {
        Ok(owner.keep(as_received(context.version, |v| rust.encode(v))?))
    }

    pub(crate) fn optional_data(
        rust: &Option<Data>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_data> {
        let other = |kind, number| kmip_data {
            data: ptr::null(),
            len: 0,
            kind,
            number,
        };
        Ok(match rust {
            Some(Data::Bytes(bytes)) => {
                let bytes = owner.bytes(bytes);
                kmip_data {
                    data: bytes.data,
                    len: bytes.len,
                    ..other(KMIP_DATA_BYTES, 0)
                }
            }
            Some(Data::OutputOf(operation)) => other(KMIP_DATA_OUTPUT_OF, operation.value() as i32),
            Some(Data::Index(index)) => other(KMIP_DATA_INDEX, *index),
            Some(_) => {
                return Err(Failure::argument(
                    "a form of data the C ABI has no kind for",
                ));
            }
            None => other(KMIP_DATA_BYTES, 0),
        })
    }

    pub(crate) fn items(
        rust: &[Ttlv],
        owner: Owner<'_>,
        _: Context,
    ) -> Put<kmip_list<*const kmip_item>> {
        let all = rust.iter().map(|rust| owner.keep(rust.clone())).collect();
        Ok(owner.list(all))
    }

    pub(crate) fn structure<T: Item>(
        rust: &T,
        tag: Tag,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_item> {
        Ok(owner.keep(as_received(context.version, |v| rust.encode(tag, v))?))
    }

    pub(crate) fn optional_structure<T: Item>(
        rust: &Option<T>,
        tag: Tag,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const kmip_item> {
        match rust {
            Some(rust) => structure(rust, tag, owner, context),
            None => Ok(ptr::null()),
        }
    }

    pub(crate) fn structures<T: Item>(
        rust: &[T],
        tag: Tag,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<kmip_list<*const kmip_item>> {
        let mut all = Vec::with_capacity(rust.len());
        for rust in rust {
            all.push(structure(rust, tag, owner, context)?);
        }
        Ok(owner.list(all))
    }

    /// Text of a structure read on its own (`types.rs`), which must be the
    /// text the item has: C text cannot hold a zero byte, and what cannot be
    /// given whole is refused. The item still has it.
    pub(crate) fn whole_text(rust: &str, owner: Owner<'_>, _: Context) -> Put<*const c_char> {
        if rust.contains('\0') {
            return Err(Failure::argument(
                "a text of the item has a zero byte, which C text cannot hold: read it with \
                 kmip_item_get_text",
            ));
        }
        Ok(owner.text(rust))
    }

    pub(crate) fn optional_whole_text(
        rust: &Option<String>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const c_char> {
        rust.as_ref()
            .map_or(Ok(ptr::null()), |rust| whole_text(rust, owner, context))
    }

    pub(crate) fn whole_texts(
        rust: &[String],
        owner: Owner<'_>,
        context: Context,
    ) -> Put<kmip_list<*const c_char>> {
        let mut all = Vec::with_capacity(rust.len());
        for rust in rust {
            all.push(whole_text(rust, owner, context)?);
        }
        Ok(owner.list(all))
    }

    pub(crate) fn secret_text(
        rust: &Secret<String>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const c_char> {
        whole_text(rust, owner, context)
    }

    pub(crate) fn optional_secret_text(
        rust: &Option<Secret<String>>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const c_char> {
        rust.as_ref()
            .map_or(Ok(ptr::null()), |rust| whole_text(rust, owner, context))
    }

    pub(crate) fn optional_item(
        rust: &Option<Ttlv>,
        owner: Owner<'_>,
        _: Context,
    ) -> Put<*const kmip_item> {
        Ok(rust
            .as_ref()
            .map_or(ptr::null(), |rust| owner.keep(rust.clone())))
    }

    /// A structure inside another, given as its own C structure.
    pub(crate) fn nested<S: Structure, T>(
        rust: &T,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const S>
    where
        T: Clone + TryInto<S::Rust>,
        Failure: From<<T as TryInto<S::Rust>>::Error>,
    {
        let mut structure = S::empty();
        structure.write(&rust.clone().try_into()?, owner, context)?;
        Ok(owner.keep(structure))
    }

    pub(crate) fn optional_nested<S: Structure, T>(
        rust: &Option<T>,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const S>
    where
        T: Clone + TryInto<S::Rust>,
        Failure: From<<T as TryInto<S::Rust>>::Error>,
    {
        match rust {
            Some(rust) => nested(rust, owner, context),
            None => Ok(ptr::null()),
        }
    }

    /// One whose item may have more than one tag, and here has not the first.
    pub(crate) fn optional_nested_as<S: Typed, T>(
        rust: &Option<T>,
        tag: Tag,
        owner: Owner<'_>,
        context: Context,
    ) -> Put<*const S>
    where
        T: Clone + TryInto<S::Rust>,
        Failure: From<<T as TryInto<S::Rust>>::Error>,
    {
        let Some(rust) = rust else {
            return Ok(ptr::null());
        };
        let mut structure = S::empty();
        structure.write(&rust.clone().try_into()?, owner, context)?;
        if let Some(place) = structure.tag() {
            *place = TagId::from(tag).raw();
        }
        Ok(owner.keep(structure))
    }

    pub(crate) fn nested_list<S: Structure, T>(
        rust: &[T],
        owner: Owner<'_>,
        context: Context,
    ) -> Put<kmip_list<*const S>>
    where
        T: Clone + TryInto<S::Rust>,
        Failure: From<<T as TryInto<S::Rust>>::Error>,
    {
        let mut all = Vec::with_capacity(rust.len());
        for rust in rust {
            all.push(nested(rust, owner, context)?);
        }
        Ok(owner.list(all))
    }
}

/// How a structure of C is read and filled, from its fields in order. Each says the
/// functions of [`get`] and of [`put`] it crosses with, once if they have one name, with
/// the tag they take, and before them the type of one that `new` needs.
macro_rules! structure {
    (
        $name:ident = $($rust:ident)::+, $start:ident($($need:ident),*) $(, $response:ident)?;
        $($field:ident $how:tt,)*
    ) => {
        // SAFETY: integers, booleans and pointers: all valid when zero.
        unsafe impl $crate::operations::Structure for $name {
            type Rust = $($rust)::+;

            fn read(
                &self,
                context: $crate::convert::Context,
            ) -> Result<Self::Rust, $crate::status::Failure> {
                $crate::convert::read_fields! {
                    $start self context [$($rust)::+] [$($need)*] [$($response)?]
                    $($field $how)*
                }
            }

            fn write(
                &mut self,
                rust: &Self::Rust,
                owner: &mut kmip_owner,
                context: $crate::convert::Context,
            ) -> Result<(), $crate::status::Failure> {
                $( $crate::convert::write_field! { self rust owner context $field $how } )*
                $crate::convert::every_response! { write self rust owner context $($response)? }
                // A structure the library fills says how much of it there is, whether
                // the caller's or one the library lends.
                self.size = size_of::<Self>();
                Ok(())
            }
        }
    };
}

/// The body of `read`: one of the library is not a literal outside it, and one of
/// `mirror.rs` is.
macro_rules! read_fields {
    (
        literal $own:ident $context:ident [$($rust:ident)::+] [] []
        $($field:ident $how:tt)*
    ) => {
        Ok($($rust)::+ {
            $( $field: $crate::convert::read_field!($own $context $field $how), )*
        })
    };
    (
        new $own:ident $context:ident [$($rust:ident)::+] [$($need:ident)*] [$($response:ident)?]
        $($field:ident $how:tt)*
    ) => {{
        $( $crate::convert::if_needed! { let $own $context $field $how } )*
        #[allow(unused_mut)]
        let mut made = $crate::convert::started!([$($rust)::+] $($need)*);
        $( $crate::convert::if_needed! { made $own $context $field $how } )*
        $crate::convert::every_response! { read $own made $context $($response)? }
        Ok(made)
    }};
}

macro_rules! started {
    ([kmipkit::protocol::message::RequestMessage] $header:ident $items:ident) => {
        kmipkit::protocol::message::RequestMessage::new($header.version, $items)
            .with(|message| message.header = $header)
    };
    ([$($rust:ident)::+]) => { $($rust)::+::default() };
    ([$($rust:ident)::+] $($need:ident)+) => { $($rust)::+::new($($need),+) };
}

/// The value of a field that `new` needs, before it; that of another, after.
macro_rules! if_needed {
    ($to:ident $own:ident $context:ident $field:ident
        ($function:ident $([$tag:ident])? $(/ $($written:tt)+)?)) => {
        $crate::convert::if_needed! { @other $to $own $context $field
            ($function $([$tag])? $(/ $($written)+)?) }
    };
    (let $own:ident $context:ident $field:ident ($of:ty: $($how:tt)+)) => {
        let $field: $of = $crate::convert::read_field!($own $context $field ($($how)+));
    };
    ($made:ident $own:ident $context:ident $field:ident ($of:ty: $($how:tt)+)) => {};
    (@other let $($field:tt)+) => {};
    (@other $made:ident $own:ident $context:ident $field:ident $how:tt) => {
        $made.$field = $crate::convert::read_field!($own $context $field $how);
    };
}

macro_rules! read_field {
    ($own:ident $context:ident $field:ident (credentials)) => {
        $crate::convert::get::credentials(&$own.$field, $crate::client::version($own.version)?)
            .map_err(|failure| failure.at(stringify!($field)))?
    };
    ($own:ident $context:ident $field:ident (of_key)) => {
        $crate::convert::get::attributes_of_key(&$own.$field, $own.common_attributes, $context)
            .map_err(|failure| failure.at(stringify!($field)))?
    };
    ($own:ident $context:ident $field:ident
        ($function:ident $([$tag:ident])? / $written:ident $([$other:ident])? as $c:ident)) => {
        $crate::convert::get::$function(&$own.$c, $(kmipkit::spec::Tag::$tag,)? $context)
            .map_err(|failure| failure.at(stringify!($field)))?
    };
    ($own:ident $context:ident $field:ident
        ($function:ident $([$tag:ident])? $(/ $written:ident $([$other:ident])?)?)) => {
        $crate::convert::get::$function(&$own.$field, $(kmipkit::spec::Tag::$tag,)? $context)
            .map_err(|failure| failure.at(stringify!($field)))?
    };
}

macro_rules! write_field {
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident (credentials)) => {
        $own.$field = $crate::convert::put::credentials(&$rust.$field, $owner, $rust.version)?;
    };
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident (of_key)) => {
        $own.$field = $crate::convert::put::optional_attributes(&$rust.$field, $owner, $context)?;
    };
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident
        ($function:ident $([$tag:ident])?)) => {
        $own.$field = $crate::convert::put::$function(
            &$rust.$field, $(kmipkit::spec::Tag::$tag,)? $owner, $context,
        )?;
    };
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident
        ($read:ident $([$other:ident])? / $function:ident $([$tag:ident])? as $c:ident)) => {
        $own.$c = $crate::convert::put::$function(
            &$rust.$field, $(kmipkit::spec::Tag::$tag,)? $owner, $context,
        )?;
    };
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident
        ($read:ident $([$other:ident])? / $function:ident $([$tag:ident])?)) => {
        $crate::convert::write_field! {
            $own $rust $owner $context $field ($function $([$tag])?)
        }
    };
    ($own:ident $rust:ident $owner:ident $context:ident $field:ident ($of:ty: $($how:tt)+)) => {
        $crate::convert::write_field! { $own $rust $owner $context $field ($($how)+) }
    };
}

/// What every response has, besides the fields of its operation.
macro_rules! every_response {
    (read $own:ident $made:ident $context:ident response) => {
        $made.extensions = $crate::convert::get::items(&$own.extensions, $context)?;
        $made.unread_attributes = $crate::convert::get::items(&$own.unread_attributes, $context)?;
        $made.message_extensions = $crate::convert::get::structures(
            &$own.message_extensions,
            kmipkit::spec::Tag::MessageExtension,
            $context,
        )?;
    };
    (write $own:ident $rust:ident $owner:ident $context:ident response) => {
        $own.raw_ttlv = $crate::convert::put::raw(&$rust.raw_ttlv, $owner);
        $own.raw_json = $crate::convert::put::raw(&$rust.raw_json, $owner);
        $own.raw_xml = $crate::convert::put::raw(&$rust.raw_xml, $owner);
        $own.extensions = $crate::convert::put::items(&$rust.extensions, $owner, $context)?;
        $own.unread_attributes =
            $crate::convert::put::items(&$rust.unread_attributes, $owner, $context)?;
        $own.message_extensions = $crate::convert::put::structures(
            &$rust.message_extensions,
            kmipkit::spec::Tag::MessageExtension,
            $owner,
            $context,
        )?;
    };
    ($($none:tt)*) => {};
}

pub(crate) use {
    every_response, if_needed, read_field, read_fields, started, structure, write_field,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_with_a_count_and_no_items_are_refused() {
        let context = Context {
            version: Version::LATEST,
        };
        let read = |count| {
            let items = std::ptr::null();
            get::optional_masks::<kmipkit::spec::ProtectionStorageMask>(
                &kmip_list { items, count },
                context,
            )
        };
        assert!(read(0).unwrap().is_none());
        let why = format!("{:?}", read(1).err());
        assert!(why.contains("its pointer is null"), "{why}");
    }
}

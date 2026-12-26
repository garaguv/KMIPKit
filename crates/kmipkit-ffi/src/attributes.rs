//! `kmip_attributes`: a list of attributes, the one structure of KMIP that
//! almost every request and response carries.
//!
//! An attribute is an item whose tag says which one it is, so the list is
//! built with the tag and the value. The library checks each against the
//! specification (type, and version of the protocol in use) when the list
//! is sent, as the Rust API does when it is written.

use std::ffi::c_char;
use std::ptr;

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{Enumeration, NameType, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};

use crate::convert::or_earlier;
use crate::item::{self, kmip_item};
use crate::memory::{self, kmip_bytes};
use crate::status::{Failure, guard_pointer, guard_value, guard_void};

/// A list of attributes. One the caller made (`kmip_attributes_new`) is
/// freed with `kmip_attributes_free`; the one of a response belongs to the
/// response.
#[derive(Debug, Default, Clone)]
pub struct kmip_attributes {
    pub(crate) items: Vec<Ttlv>,
    /// Which of them (by position) are sent as they are.
    as_they_are: Vec<usize>,
    /// The first thing that could not be added, and why: the list is not
    /// sent without it.
    refused: Option<String>,
}

impl kmip_attributes {
    /// What the Rust API calls the list, in `version`.
    pub(crate) fn read(&self, version: Version) -> Result<Vec<Attribute>, Failure> {
        if let Some(refused) = &self.refused {
            return Err(Failure::argument(refused));
        }
        let attributes = self.items.iter().enumerate();
        attributes
            .map(|(position, item)| {
                item::whole(item)?;
                if self.as_they_are.contains(&position) {
                    Ok(Attribute::Other(item.clone()))
                } else {
                    // Read in the form it was written in, and sent as the
                    // connection writes it: a list is filled before it is
                    // known which connection it is for.
                    Ok(or_earlier(written_in(item, version), |v| {
                        Attribute::decode(item, v)
                    })?)
                }
            })
            .collect()
    }

    /// Puts `items` before the attributes already in the list: those a
    /// shortcut fills come first, as in Rust (`shortcuts.rs`).
    pub(crate) fn put_first(&mut self, items: Vec<Ttlv>) {
        let count = items.len();
        self.items.splice(0..0, items);
        for position in &mut self.as_they_are {
            *position += count;
        }
    }

    /// The list of what the Rust API returned, in `version`.
    pub(crate) fn of(attributes: &[Attribute], version: Version) -> Result<Self, Failure> {
        let attributes = attributes.iter();
        Ok(kmip_attributes {
            items: attributes
                .map(|attribute| crate::convert::as_received(version, |v| attribute.encode(v)))
                .collect::<Result<_, _>>()?,
            ..Self::default()
        })
    }
}

/// The version an attribute of the caller is read in. A *Name* is a
/// structure in KMIP 2.x and a Text String in 3.0, and a list is filled
/// before it is known which connection it is for
/// (`kmip_attributes_add_name`): a name is read in the version it is
/// written as, and then sent as the connection writes it. A *Rotate Name*
/// is the same, and the recipe of a policy has it as a text.
pub(crate) fn written_in(item: &Ttlv, version: Version) -> Version {
    if item.tag != Tag::Name && item.tag != Tag::RotateName {
        return version;
    }
    match &item.value {
        Value::Structure(_) if version >= Version::V3_0 => Version::V2_1,
        Value::TextString(_) if version < Version::V3_0 => Version::V3_0,
        _ => version,
    }
}

fn list<'a>(attributes: *const kmip_attributes) -> Option<&'a kmip_attributes> {
    // SAFETY: null, or a list of this library that is alive (kmipkit.h).
    unsafe { attributes.as_ref() }
}

fn add(attributes: *mut kmip_attributes, tag: u32, value: Value) -> bool {
    let Ok(tag) = TagId::new(tag) else {
        return refuse(attributes, &format!("{tag:#08X}"), "it is not a tag");
    };
    // SAFETY: null, or a list the caller owns (kmipkit.h).
    let Some(attributes) = (unsafe { attributes.as_mut() }) else {
        return false;
    };
    attributes.items.push(Ttlv::new(tag, value));
    true
}

/// Keeps in the list that it does not have `what`, and `why`, for the
/// request that would be sent without it. False, for the function to
/// return.
fn refuse(attributes: *mut kmip_attributes, what: &str, why: &str) -> bool {
    // SAFETY: null, or a list the caller owns (kmipkit.h).
    if let Some(attributes) = unsafe { attributes.as_mut() } {
        attributes
            .refused
            .get_or_insert_with(|| format!("{what} was not added to the list: {why}"));
    }
    false
}

/// `refuse` for the attribute `tag`, whose value cannot be read.
fn refuse_value(attributes: *mut kmip_attributes, tag: u32, why: &str) -> bool {
    let tag = TagId::new(tag).map_or_else(|_| format!("{tag:#08X}"), |tag| tag.to_string());
    refuse(attributes, &tag, why)
}

/// The text of an attribute, or why there is none.
///
/// # Safety
/// `text` is C text.
unsafe fn text(text: *const c_char) -> Result<String, &'static str> {
    // SAFETY: the caller's promise.
    match unsafe { memory::text(text) } {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Err("the text is null"),
        Err(_) => Err("the text is not UTF-8"),
    }
}

/// An empty list, for the caller to free with `kmip_attributes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_new() -> *mut kmip_attributes {
    guard_pointer(|| Some(Box::into_raw(Box::default())))
}

/// Frees a list the caller owns. Null is accepted.
///
/// # Safety
/// `attributes` is null or a list `kmip_attributes_new` returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_free(attributes: *mut kmip_attributes) {
    guard_void(|| {
        if !attributes.is_null() {
            // SAFETY: the caller's promise.
            drop(unsafe { Box::from_raw(attributes) });
        }
    })
}

/// Adds an attribute whose value is an Integer (*Cryptographic Length*...;
/// for a bit mask, `kmip_attributes_add_mask`).
///
/// Like every `kmip_attributes_add_*`, returns false if it adds nothing:
/// the list is null, `tag` is not a tag, a text is null or not UTF-8, the
/// bytes or an item are null. A list that is not null remembers it: from
/// then on every call that would send it, or check it, fails with
/// `KMIP_STATUS_INVALID_ARGUMENT` before anything is sent, and the error
/// says what was not added and why. Looking at each answer is not needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_integer(
    attributes: *mut kmip_attributes,
    tag: u32,
    value: i32,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::Integer(value)))
}

/// Adds an attribute whose value is a bit mask (*Cryptographic Usage Mask*
/// with `KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`...): an Integer, given unsigned
/// as the constants of the header are.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_mask(
    attributes: *mut kmip_attributes,
    tag: u32,
    bits: u32,
) -> bool {
    guard_value(false, || {
        add(attributes, tag, Value::Integer(bits.cast_signed()))
    })
}

/// Adds the attribute *Cryptographic Usage Mask*: what the new object may
/// be used for, the `KMIP_CRYPTOGRAPHIC_USAGE_MASK_*` it is given joined
/// with `|` (`ENCRYPT` and `DECRYPT`, for example). Rust's `.usage(mask)`
/// of a call (docs/shortcuts.md). False only if the list is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_usage(
    attributes: *mut kmip_attributes,
    bits: u32,
) -> bool {
    guard_value(false, || {
        add(
            attributes,
            Tag::CryptographicUsageMask.value(),
            Value::Integer(bits.cast_signed()),
        )
    })
}

/// Adds an attribute whose value is a Long Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_long_integer(
    attributes: *mut kmip_attributes,
    tag: u32,
    value: i64,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::LongInteger(value)))
}

/// Adds an attribute whose value is an Enumeration (*Cryptographic
/// Algorithm*, *Object Type*, *State*...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_enumeration(
    attributes: *mut kmip_attributes,
    tag: u32,
    value: u32,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::Enumeration(value)))
}

/// Adds an attribute whose value is a Boolean (*Sensitive*, *Extractable*...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_boolean(
    attributes: *mut kmip_attributes,
    tag: u32,
    value: bool,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::Boolean(value)))
}

/// Adds an attribute whose value is a Text String (*Object Group*,
/// *Contact Information*...).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_text(
    attributes: *mut kmip_attributes,
    tag: u32,
    text: *const c_char,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promise.
        match unsafe { self::text(text) } {
            Ok(text) => add(attributes, tag, Value::TextString(text)),
            Err(why) => refuse_value(attributes, tag, why),
        }
    })
}

/// Adds an attribute whose value is a Byte String.
///
/// # Safety
/// `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_bytes(
    attributes: *mut kmip_attributes,
    tag: u32,
    data: *const u8,
    len: usize,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promise.
        match unsafe { (kmip_bytes { data, len }).read() } {
            Some(bytes) => add(attributes, tag, Value::ByteString(bytes)),
            None => refuse_value(attributes, tag, "the bytes are null"),
        }
    })
}

/// Adds an attribute whose value is a Date Time, in seconds since
/// 1970-01-01 UTC (*Activation Date*, *Process Start Date*...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_date_time(
    attributes: *mut kmip_attributes,
    tag: u32,
    seconds: i64,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::DateTime(seconds)))
}

/// Adds an attribute whose value is an Interval, in seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_interval(
    attributes: *mut kmip_attributes,
    tag: u32,
    seconds: u32,
) -> bool {
    guard_value(false, || add(attributes, tag, Value::Interval(seconds)))
}

/// Adds the attribute *Name*: the text and its type (*Uninterpreted Text
/// String* if `name_type` is 0).
///
/// # Safety
/// `name` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_name(
    attributes: *mut kmip_attributes,
    name: *const c_char,
    name_type: u32,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promise.
        let name = match unsafe { text(name) } {
            Ok(name) => name,
            Err(why) => return refuse_value(attributes, Tag::Name.value(), why),
        };
        let name_type = match name_type {
            0 => NameType::UninterpretedTextString.value(),
            given => given,
        };
        let fields = vec![
            Ttlv::new(Tag::NameValue, Value::TextString(name)),
            Ttlv::new(Tag::NameType, Value::Enumeration(name_type)),
        ];
        add(attributes, Tag::Name.value(), Value::Structure(fields))
    })
}

/// Adds an attribute that is any item: a structure (*Cryptographic
/// Parameters*, *Link*, a vendor's attribute...) or a value built with
/// `kmip_item_*`. The list becomes the owner of `item`, which is not to be
/// used or freed afterwards, whatever the result.
///
/// # Safety
/// `item` is null or an item the caller owns and gives away.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_item(
    attributes: *mut kmip_attributes,
    item: *mut kmip_item,
) -> bool {
    guard_value(false, || {
        if item.is_null() {
            return refuse(attributes, "an item", item::NULL);
        }
        // SAFETY: the caller owns `item` and gives it.
        let item = unsafe { Box::from_raw(item) };
        // SAFETY: null, or a list the caller owns.
        match unsafe { attributes.as_mut() } {
            Some(attributes) => {
                attributes.items.push(*item);
                true
            }
            None => false,
        }
    })
}

/// Adds an attribute that is sent as it is: the library does not check it
/// against the specification, as it does every other (its type, whether
/// the version of KMIP in use has it, whether a value of an enumeration
/// exists in that version). For what a server accepts and KMIP does not
/// say, and for testing servers; the standard way is
/// `kmip_attributes_add_item`. The list becomes the owner of `item`,
/// whatever the result.
///
/// # Safety
/// `item` is null or an item the caller owns and gives away.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_raw(
    attributes: *mut kmip_attributes,
    item: *mut kmip_item,
) -> bool {
    guard_value(false, || {
        // SAFETY: the caller's promises, passed on.
        let added = unsafe { kmip_attributes_add_item(attributes, item) };
        // SAFETY: a list the caller owns, since the item was added to it.
        if let (true, Some(attributes)) = (added, unsafe { attributes.as_mut() }) {
            attributes.as_they_are.push(attributes.items.len() - 1);
        }
        added
    })
}

/// How many attributes the list has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_count(attributes: *const kmip_attributes) -> usize {
    guard_value(0, || {
        list(attributes).map_or(0, |attributes| attributes.items.len())
    })
}

/// The attribute at `index`, or null: an item that belongs to the list,
/// read with the `kmip_item_*` functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_at(
    attributes: *const kmip_attributes,
    index: usize,
) -> *const kmip_item {
    guard_value(std::ptr::null(), || {
        list(attributes)
            .and_then(|attributes| attributes.items.get(index))
            .map_or(ptr::null(), |item| item)
    })
}

/// The first attribute with tag `tag`, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_get(
    attributes: *const kmip_attributes,
    tag: u32,
) -> *const kmip_item {
    guard_value(std::ptr::null(), || {
        list(attributes)
            .and_then(|attributes| attributes.items.iter().find(|item| item.tag.raw() == tag))
            .map_or(ptr::null(), |item| item)
    })
}

/// The text of the first attribute *Name*, for the caller to free with
/// `kmip_string_free`; null if the list has none, or one with a zero byte
/// (`kmip_item_copy_text`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_copy_name(
    attributes: *const kmip_attributes,
) -> *mut c_char {
    guard_value(std::ptr::null_mut(), || {
        let name = list(attributes)
            .and_then(|attributes| attributes.items.iter().find(|item| item.tag == Tag::Name))
            // A structure in KMIP 2.x, the text itself in 3.0.
            .and_then(|name| name.child(Tag::NameValue).or(Some(name)));
        // SAFETY: null, or an item of the list, which is alive.
        unsafe { item::kmip_item_copy_text(name.map_or(ptr::null(), |name| name)) }
    })
}

#[cfg(test)]
mod tests {
    use kmipkit::ttlv;

    use super::*;
    use crate::convert::{Context, get};
    use crate::item::{
        KMIP_ENCODING_JSON, KMIP_ENCODING_TTLV, KMIP_ENCODING_XML, kmip_item_add, kmip_item_at,
        kmip_item_at_mut, kmip_item_child, kmip_item_clone, kmip_item_count, kmip_item_describe,
        kmip_item_encode, kmip_item_find, kmip_item_find_mut, kmip_item_free, kmip_item_integer,
        kmip_item_structure, kmip_item_text,
    };
    use crate::memory::kmip_list;

    const LATIN_1: *const c_char = c"caf\xe9".as_ptr();
    const CONTEXT: Context = Context {
        version: Version::V2_1,
    };

    fn message<T>(result: Result<T, Failure>) -> String {
        match result {
            Err(Failure::Argument(message)) => message,
            Err(_) => panic!("another failure"),
            Ok(_) => panic!("nothing was refused"),
        }
    }

    /// A list that was refused something keeps what it has, and is not
    /// read for a request, whatever is added to it later.
    #[test]
    fn a_list_that_was_refused_an_attribute_is_not_sent() {
        type Add = fn(*mut kmip_attributes) -> bool;
        // SAFETY: a list of this test, C text and nulls.
        let refused: [(Add, &str); 9] = unsafe {
            [
                (
                    |l| kmip_attributes_add_integer(l, 0x12, 1),
                    "0x000012 was not added to the list: it is not a tag",
                ),
                (
                    |l| kmip_attributes_add_text(l, 0x12, c"a".as_ptr()),
                    "it is not a tag",
                ),
                (
                    |l| kmip_attributes_add_text(l, Tag::ObjectGroup.value(), LATIN_1),
                    "Object Group was not added to the list: the text is not UTF-8",
                ),
                (
                    |l| kmip_attributes_add_text(l, Tag::ObjectGroup.value(), ptr::null()),
                    "the text is null",
                ),
                (
                    |l| kmip_attributes_add_bytes(l, Tag::ObjectGroup.value(), ptr::null(), 3),
                    "Object Group was not added to the list: the bytes are null",
                ),
                (
                    |l| kmip_attributes_add_name(l, LATIN_1, 0),
                    "Name was not added to the list: the text is not UTF-8",
                ),
                (
                    |l| kmip_attributes_add_name(l, ptr::null(), 0),
                    "Name was not added to the list: the text is null",
                ),
                (
                    |l| {
                        kmip_attributes_add_item(
                            l,
                            kmip_item_text(Tag::ObjectGroup.value(), LATIN_1),
                        )
                    },
                    "an item was not added to the list: it was null",
                ),
                (
                    |l| kmip_attributes_add_raw(l, ptr::null_mut()),
                    "an item was not added to the list: it was null",
                ),
            ]
        };
        for (add, why) in refused {
            let mut list = kmip_attributes::default();
            // SAFETY: a list of this test.
            unsafe {
                assert!(kmip_attributes_add_integer(
                    &mut list,
                    Tag::CryptographicLength.value(),
                    256
                ));
                assert!(list.read(Version::V2_1).is_ok());
                assert!(!add(&mut list));
                // The first is the one said.
                assert!(!kmip_attributes_add_integer(&mut list, 0x13, 1));
                assert!(kmip_attributes_add_boolean(
                    &mut list,
                    Tag::Sensitive.value(),
                    true
                ));
                assert_eq!(kmip_attributes_count(&list), 2);
            }
            let said = message(list.read(Version::V2_1));
            assert!(said.contains(why), "{said}");
        }
    }

    /// Every way an item goes into a request refuses a structure that was
    /// refused a child, wherever it is in the item.
    #[test]
    fn a_structure_that_was_refused_a_child_is_not_sent() {
        // SAFETY: items of this test, freed or given once, and nulls.
        unsafe {
            let parameters = kmip_item_structure(Tag::CryptographicParameters.value());
            assert!(kmip_item_add(
                parameters,
                kmip_item_integer(Tag::TagLength.value(), 16)
            ));
            let shown = || {
                let text = kmip_item_describe(parameters);
                let shown = memory::text(text).unwrap().unwrap();
                memory::kmip_string_free(text);
                shown
            };
            let before = shown();
            assert!(!kmip_item_add(
                parameters,
                kmip_item_text(Tag::TagLength.value(), LATIN_1)
            ));
            assert!(!kmip_item_add(parameters, ptr::null_mut()));

            // What the program reads of it is what it has.
            let mark = Tag::RequestMessage.value();
            assert_eq!(kmip_item_count(parameters), 1);
            assert!(kmip_item_at(parameters, 1).is_null());
            assert!(kmip_item_at_mut(parameters, 1).is_null());
            assert!(kmip_item_child(parameters, mark).is_null());
            assert!(kmip_item_find(parameters, mark).is_null());
            assert!(kmip_item_find_mut(parameters, mark).is_null());
            assert_eq!(shown(), before);

            // It can still be added to, and is refused all the same.
            assert!(kmip_item_add(
                parameters,
                kmip_item_integer(Tag::TagLength.value(), 12)
            ));
            assert_eq!(kmip_item_count(parameters), 2);
            assert_eq!((*kmip_item_at(parameters, 1)).value, Value::Integer(12));

            let copy = kmip_item_clone(parameters);
            let outer = kmip_item_structure(Tag::KeyWrappingData.value());
            assert!(kmip_item_add(outer, kmip_item_clone(parameters)));
            for item in [parameters.cast_const(), copy, outer] {
                let list = kmip_list {
                    items: &raw const item,
                    count: 1,
                };
                let mut attributes = kmip_attributes::default();
                assert!(kmip_attributes_add_item(
                    &mut attributes,
                    kmip_item_clone(item)
                ));
                let mut raw = kmip_attributes::default();
                assert!(kmip_attributes_add_raw(&mut raw, kmip_item_clone(item)));
                let tag = Tag::CryptographicParameters;
                type Parameters = kmipkit::protocol::attributes::CryptographicParameters;
                let ways = [
                    message(get::attributes(&(&raw const attributes), CONTEXT)),
                    message(get::attributes(&(&raw const raw), CONTEXT)),
                    message(get::attribute(&item, CONTEXT)),
                    message(get::object(&item, CONTEXT)),
                    message(get::items(&list, CONTEXT)),
                    message(get::optional_item(&item, CONTEXT)),
                    message(get::structure::<Parameters>(&item, tag, CONTEXT)),
                    message(get::structures::<Parameters>(&list, tag, CONTEXT)),
                    message(crate::client::credential(item, Version::V2_1)),
                    message(item::required(item)),
                ];
                for said in ways {
                    let why = "an item was not added to Cryptographic Parameters: it was null";
                    assert!(said.contains(why), "{said}");
                }
                for encoding in [KMIP_ENCODING_TTLV, KMIP_ENCODING_JSON, KMIP_ENCODING_XML] {
                    let mut bytes = memory::kmip_buffer::EMPTY;
                    let status = kmip_item_encode(item, encoding, &mut bytes, ptr::null_mut());
                    assert_eq!(status, crate::status::KMIP_STATUS_INVALID_ARGUMENT);
                }
                // Nor by a way that did not ask.
                assert!(ttlv::encode(&*item).is_err());
                assert!(kmipkit::codec::json::encode(&*item).is_err());
                assert!(kmipkit::codec::xml::encode(&*item).is_err());
            }
            for item in [parameters, copy, outer] {
                kmip_item_free(item);
            }
        }
    }

    /// An item that is not a structure has no place to remember it.
    #[test]
    fn an_item_that_is_not_a_structure_stays_as_it_was() {
        // SAFETY: an item of this test, freed once.
        unsafe {
            let length = kmip_item_integer(Tag::TagLength.value(), 16);
            assert!(!kmip_item_add(
                length,
                kmip_item_integer(Tag::TagLength.value(), 12)
            ));
            assert!(!kmip_item_add(length, ptr::null_mut()));
            assert_eq!(*length, Ttlv::new(Tag::TagLength, Value::Integer(16)));
            assert!(item::required(length).is_ok());
            kmip_item_free(length);
        }
    }
}

//! `kmip_attributes`: a list of attributes, the one structure of KMIP that
//! almost every request and response carries.
//!
//! An attribute is an item whose tag says which one it is, so the list is
//! built with the tag and the value. The library checks each against the
//! specification (type, and version of the protocol in use) when the list
//! is sent, as the Rust API does when it is written.

use std::ffi::c_char;
use std::fmt::Display;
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
    /// Its *Cryptographic Usage Mask* is that of the purpose of a key
    /// (`shortcuts.rs`): one that the program says takes its place.
    of_purpose: bool,
    /// What the first `kmip_attributes_add_*` that added nothing said: the
    /// call that uses the list fails with it.
    refused: Option<String>,
}

impl kmip_attributes {
    /// What the Rust API calls the list, in `version`.
    pub(crate) fn read(&self, version: Version) -> Result<Vec<Attribute>, Failure> {
        if let Some(refused) = &self.refused {
            return Err(Failure::argument(refused.as_str()));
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
    pub(crate) fn put_first(&mut self, mut items: Vec<Ttlv>) {
        // An object has one: what the program said before stands.
        if self.has_usage() {
            items.retain(|item| item.tag != Tag::CryptographicUsageMask);
        }
        self.of_purpose |= items
            .iter()
            .any(|item| item.tag == Tag::CryptographicUsageMask);
        let count = items.len();
        self.items.splice(0..0, items);
        for position in &mut self.as_they_are {
            *position += count;
        }
    }

    fn has_usage(&self) -> bool {
        let mut items = self.items.iter();
        items.any(|item| item.tag == Tag::CryptographicUsageMask)
    }

    /// Adds an attribute. A usage takes the place of that of the purpose.
    fn push(&mut self, item: Ttlv) {
        if item.tag == Tag::CryptographicUsageMask && std::mem::take(&mut self.of_purpose) {
            let at = self.items.iter().position(|own| own.tag == item.tag);
            if let Some(at) = at {
                self.items.remove(at);
                for position in &mut self.as_they_are {
                    *position -= usize::from(*position > at);
                }
            }
        }
        self.items.push(item);
    }

    /// The list of one key of a pair, beside the `common` one: the usage of
    /// the purpose, which would win over that of `common`, gives way to it.
    pub(crate) fn read_beside(
        &self,
        common: Option<&kmip_attributes>,
        version: Version,
    ) -> Result<Option<Vec<Attribute>>, Failure> {
        let mut attributes = self.read(version)?;
        if self.of_purpose && common.is_some_and(kmip_attributes::has_usage) {
            attributes.retain(|each| each.tag() != Tag::CryptographicUsageMask);
            if attributes.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some(attributes))
    }

    /// Adds what an object has only one of, in the place of the one there is.
    pub(crate) fn say(&mut self, item: Ttlv) {
        match self.items.iter_mut().find(|own| own.tag == item.tag) {
            Some(own) => *own = item,
            None => self.items.push(item),
        }
    }

    /// The list of what the Rust API returned, in `version`.
    pub(crate) fn of(attributes: &[Attribute], version: Version) -> Result<Self, Failure> {
        let attributes = attributes.iter();
        Ok(kmip_attributes {
            items: attributes
                .map(|attribute| crate::convert::as_received(version, |v| attribute.encode(v)))
                .collect::<Result<_, _>>()?,
            as_they_are: Vec::new(),
            of_purpose: false,
            refused: None,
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
        return refuse(attributes, format!("{tag:#08X}"), "it is not a tag");
    };
    // SAFETY: null, or a list the caller owns (kmipkit.h).
    let Some(list) = (unsafe { attributes.as_mut() }) else {
        return refuse(attributes, tag, "the list is null");
    };
    list.push(Ttlv::new(tag, value));
    true
}

/// `add` for what an object has only one of: it takes the place of the one there
/// is in the list.
fn say(attributes: *mut kmip_attributes, tag: Tag, value: Value) -> bool {
    // SAFETY: null, or a list the caller owns (kmipkit.h).
    let list = unsafe { attributes.as_mut() };
    let there = list.and_then(|list| {
        list.of_purpose &= tag != Tag::CryptographicUsageMask;
        list.items.iter_mut().find(|own| own.tag == tag)
    });
    match there {
        Some(own) => {
            own.value = value;
            true
        }
        None => add(attributes, tag.value(), value),
    }
}

/// Says that a list does not have `what`, and `why`: in the logs, and in the
/// error of the call that uses the list. False, for the function to return.
fn refuse(attributes: *mut kmip_attributes, what: impl Display, why: &str) -> bool {
    let said = item::not_added(what, "a list of attributes", why);
    // SAFETY: null, or a list the caller owns (kmipkit.h).
    if let Some(attributes) = unsafe { attributes.as_mut() } {
        attributes.refused.get_or_insert(said);
    }
    false
}

/// `refuse` for the attribute `tag`, whose value cannot be read.
fn refuse_value(attributes: *mut kmip_attributes, tag: u32, why: &str) -> bool {
    match TagId::new(tag) {
        Ok(tag) => refuse(attributes, tag, why),
        Err(_) => refuse(attributes, format!("{tag:#08X}"), why),
    }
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
/// bytes or an item are null, or an item is nested too deep
/// (`kmip_item_add`). The list stays as it was, but the call that uses it
/// fails with `KMIP_STATUS_INVALID_ARGUMENT`, which says what was not added
/// and why, as the logs do.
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
/// as the constants of the header are. A *Cryptographic Usage Mask* takes the
/// place of that of the purpose of a key, as every other way to add one.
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
///
/// An object has only one: it takes the place of the one that is in the list
/// already, as after `kmip_create_request_set_aes_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_usage(
    attributes: *mut kmip_attributes,
    bits: u32,
) -> bool {
    guard_value(false, || {
        let mask = Value::Integer(bits.cast_signed());
        say(attributes, Tag::CryptographicUsageMask, mask)
    })
}

/// Adds an *Activation Date* that has passed (one hour ago), which makes the new
/// object *Active*, ready to use, in the one request that creates or registers
/// it, without an *Activate* (KMIP 2.0, 2.1 and 3.0, the state model): Rust's
/// `.active()`. Of a pair, in the common attributes.
///
/// The answer does not have the state. If a server does not take the date as one
/// that has passed, the object is there and is *Pre-Active*: *Get Attributes*
/// with `kmip_item_attribute_reference(KMIP_TAG_STATE)` says so, and
/// `kmip_activate` activates it.
/// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field):
/// nothing is made then, and the program asks again without it and sends an
/// Activate. False if `attributes` is null.
///
/// It takes the place of the *Activation Date* that is in the list already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_active(attributes: *mut kmip_attributes) -> bool {
    guard_value(false, || match Attribute::already_active() {
        Attribute::ActivationDate(date) => {
            say(attributes, Tag::ActivationDate, Value::DateTime(date))
        }
        _ => false,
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
            Ok(Some(bytes)) => add(attributes, tag, Value::ByteString(bytes)),
            _ => refuse_value(attributes, tag, "the bytes are null"),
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
            Err(why) => return refuse(attributes, TagId::from(Tag::Name), why),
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
        if let Some(why) = item::unfit(&item) {
            return refuse(attributes, item.tag, why);
        }
        // SAFETY: null, or a list the caller owns.
        let Some(list) = (unsafe { attributes.as_mut() }) else {
            return refuse(attributes, item.tag, "the list is null");
        };
        list.push(*item);
        true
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
    use crate::generated::query::kmip_query_response;
    use crate::item::{
        KMIP_ENCODING_TTLV, kmip_item_add, kmip_item_at, kmip_item_at_mut, kmip_item_child,
        kmip_item_clone, kmip_item_count, kmip_item_describe, kmip_item_encode, kmip_item_find,
        kmip_item_find_mut, kmip_item_free, kmip_item_integer, kmip_item_structure,
    };
    use crate::operations::Structure;

    const LATIN_1: *const c_char = c"caf\xe9".as_ptr();
    const CONTEXT: Context = Context {
        version: Version::V2_1,
    };

    /// What is refused leaves the list, or the structure, as it was, and what
    /// uses it says what was refused.
    #[test]
    fn what_was_refused_something_is_not_used() {
        type Add = fn(*mut kmip_attributes) -> bool;
        // SAFETY: a list of this test, C text and nulls.
        let refused: [Add; 9] = unsafe {
            [
                |l| kmip_attributes_add_integer(l, 0x12, 1),
                |l| kmip_attributes_add_text(l, 0x12, c"a".as_ptr()),
                |l| kmip_attributes_add_text(l, Tag::ObjectGroup.value(), LATIN_1),
                |l| kmip_attributes_add_text(l, Tag::ObjectGroup.value(), ptr::null()),
                |l| kmip_attributes_add_bytes(l, Tag::ObjectGroup.value(), ptr::null(), 3),
                |l| kmip_attributes_add_name(l, LATIN_1, 0),
                |l| kmip_attributes_add_name(l, ptr::null(), 0),
                |l| kmip_attributes_add_item(l, ptr::null_mut()),
                |l| kmip_attributes_add_raw(l, ptr::null_mut()),
            ]
        };
        for add in refused {
            let mut list = kmip_attributes::default();
            assert!(!add(&mut list));
            // SAFETY: a list of this test.
            unsafe {
                let length = Tag::CryptographicLength.value();
                assert!(kmip_attributes_add_integer(&mut list, length, 256));
            }
            // SAFETY: a list of this test.
            assert_eq!(unsafe { kmip_attributes_count(&list) }, 1);
            let said = format!("{:?}", list.read(Version::V2_1).unwrap_err());
            assert!(
                said.contains("was not added to a list of attributes"),
                "{said}"
            );
        }

        // SAFETY: items of this test, freed or given once, and nulls.
        unsafe {
            let parameters = kmip_item_structure(Tag::CryptographicParameters.value());
            let length = |value| kmip_item_integer(Tag::TagLength.value(), value);
            assert!(!kmip_item_add(parameters, ptr::null_mut()));
            assert!(!kmip_item_add(ptr::null_mut(), length(12)));
            assert!(kmip_item_add(parameters, length(16)));
            assert_eq!(kmip_item_count(parameters), 1);
            assert_eq!(
                kmip_item_at(parameters, 0),
                kmip_item_at_mut(parameters, 0).cast_const()
            );
            assert!(kmip_item_at(parameters, 1).is_null());
            // Again, and one more: what it has is what was added, in order.
            assert!(!kmip_item_add(parameters, ptr::null_mut()));
            assert!(kmip_item_add(parameters, length(12)));
            assert_eq!(kmip_item_count(parameters), 2);
            let second = kmip_item_at(parameters, 1).as_ref();
            assert_eq!(second.map(|item| &item.value), Some(&Value::Integer(12)));
            assert!(kmip_item_at(parameters, 2).is_null());
            assert!(kmip_item_at_mut(parameters, 2).is_null());
            assert!(kmip_item_child(parameters, 0).is_null());
            assert!(!kmip_item_find(parameters, Tag::TagLength.value()).is_null());
            assert!(get::attribute(&parameters.cast_const(), CONTEXT).is_err());
            let mut list = kmip_attributes::default();
            assert!(kmip_attributes_add_item(&mut list, parameters));
            assert!(list.read(Version::V2_1).is_err());
        }
    }

    /// An item is found by its place at once: to read a structure one by one
    /// takes as long as it is, and not as its square (minutes, for this one).
    #[test]
    fn a_long_structure_is_read_one_by_one() {
        const ITEMS: usize = 262_144;
        let one = ttlv::Ttlv::new(Tag::TagLength, Value::Integer(1));
        let mut long = ttlv::Ttlv::structure(Tag::CryptographicParameters, vec![one; ITEMS]);
        let started = std::time::Instant::now();
        // SAFETY: an item of this test.
        unsafe {
            assert_eq!(kmip_item_count(&long), ITEMS);
            for index in 0..ITEMS {
                assert!(!kmip_item_at(&long, index).is_null());
                assert!(!kmip_item_at_mut(&mut long, index).is_null());
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// What is as deep as what is read is added, and what is deeper is refused,
    /// though a message takes less; and a tree that a program made deeper all
    /// the same, adding in an item inside another, is given to every function
    /// that takes one, and freed, without filling the stack.
    #[test]
    fn an_item_is_not_nested_without_limit() {
        fn nested(levels: usize) -> *mut kmip_item {
            (0..levels).fold(ptr::null_mut(), |inner, _| {
                // SAFETY: items of this test, given once.
                unsafe {
                    let outer = kmip_item_structure(Tag::KeyWrappingData.value());
                    assert!(inner.is_null() || kmip_item_add(outer, inner));
                    outer
                }
            })
        }
        let deepest = ttlv::Limits::DEEPEST;
        let test = move || {
            // SAFETY: items of this test, freed or given once.
            unsafe {
                let whole = nested(deepest);
                assert!(ttlv::encode(&*whole).is_err());
                let sent = nested(ttlv::Limits::default().max_depth);
                assert!(ttlv::encode(&*sent).is_ok());
                kmip_item_free(sent);
                let mut list = kmip_attributes::default();
                assert!(!kmip_attributes_add_item(&mut list, kmip_item_clone(whole)));
                assert!(!kmip_attributes_add_raw(&mut list, kmip_item_clone(whole)));
                assert!(kmip_attributes_add_item(&mut list, nested(deepest - 1)));
                // Whose items, those of a vendor, are copied as they are.
                let outer = kmip_item_structure(Tag::ServerInformation.value());
                assert!(!kmip_item_add(outer, whole));
                kmip_item_free(outer);
                let outer = kmip_item_structure(Tag::ServerInformation.value());
                let block = kmip_item_structure(Tag::KeyBlock.value());
                assert!(kmip_item_add(block, nested(deepest - 1)));
                assert!(crate::structures::kmip_item_symmetric_key(block).is_null());
                assert_eq!(kmip_item_count(outer), 0);

                let mut inside = outer;
                for _ in 0..2000 {
                    assert!(kmip_item_add(inside, nested(deepest - 1)));
                    for _ in 1..deepest {
                        inside = kmip_item_at_mut(inside, 0);
                    }
                }
                let tag = Tag::KeyBlock.value();
                assert!(kmip_item_clone(outer).is_null());
                assert!(kmip_item_describe(outer, ptr::null()).is_null());
                assert!(kmip_item_find(outer, tag).is_null());
                assert!(kmip_item_find_mut(outer, tag).is_null());
                assert_eq!(crate::structures::kmip_item_link_type(outer), 0);
                assert!(crate::structures::kmip_item_copy_linked_object(outer).is_null());
                let mut version = 0;
                assert!(!crate::structures::kmip_item_get_protocol_version(
                    outer,
                    &mut version
                ));
                let mut answer = kmip_query_response::empty();
                answer.size = size_of_val(&answer);
                answer.server_information = outer;
                let mut detected = ptr::null_mut();
                let status =
                    crate::detect::kmip_profile_identify(&answer, &mut detected, ptr::null_mut());
                assert_eq!(status, crate::status::KMIP_STATUS_INVALID_ARGUMENT);
                assert!(item::required(outer).is_err());
                let mut bytes = memory::kmip_buffer::EMPTY;
                let status = kmip_item_encode(
                    outer,
                    KMIP_ENCODING_TTLV,
                    ptr::null(),
                    &mut bytes,
                    ptr::null_mut(),
                );
                assert_eq!(status, crate::status::KMIP_STATUS_INVALID_ARGUMENT);
                assert!(!kmip_attributes_add_item(&mut list, outer));
            }
        };
        // What docs/c/safety.md asks of a thread, and what a debug build adds.
        let small = std::thread::Builder::new().stack_size(1024 * 1024);
        small.spawn(test).unwrap().join().unwrap();
    }
}

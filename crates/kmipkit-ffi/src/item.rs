//! `kmip_item`: one item of a KMIP message, a value with its tag or a
//! structure of other items. Any structure of the protocol can be built and
//! read with it, which is what makes the ABI complete: a field the header
//! does not spell out as a C type is given and received as an item.

use std::ffi::c_char;
use std::fmt::Display;
use std::ptr;

use kmipkit::codec::{self, Naming, json, xml};
use kmipkit::logging;
use kmipkit::spec::{Enumeration, ItemType, Tag};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Limits, TagId, Ttlv, Value};

use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list};
use crate::status::{
    Details, Failure, guard, guard_pointer, guard_value, guard_version, guard_void, kmip_error,
    kmip_status,
};

/// An item of a message: a value with its tag, or a structure of items.
/// One the caller made (`kmip_item_structure` and the like,
/// `kmip_item_clone`, `kmip_item_decode`) is freed with `kmip_item_free`;
/// one got from another object belongs to that object.
pub type kmip_item = Ttlv;

fn new(tag: u32, value: Value) -> *mut kmip_item {
    guard_pointer(|| {
        let tag = TagId::new(tag).ok()?;
        Some(Box::into_raw(Box::new(Ttlv::new(tag, value))))
    })
}

/// The item behind a pointer of the caller, or `None` if it is null.
pub(crate) fn borrowed<'a>(item: *const kmip_item) -> Option<&'a kmip_item> {
    // SAFETY: null, or an item of this library that is alive (kmipkit.h).
    unsafe { item.as_ref() }
}

/// The item behind a pointer of the caller to do something with all of it.
/// Fails if it is nested deeper than anything this library reads or writes
/// (`kmip_item_add` in an item inside another cannot see how deep that one
/// is): what goes through an item recurses once per level. Fails too if a
/// structure in it refused something.
pub(crate) fn given<'a>(item: *const kmip_item) -> Result<Option<&'a kmip_item>, Failure> {
    let item = to_look_at(item)?;
    item.map_or(Ok(()), whole)?;
    Ok(item)
}

/// Fails with what a structure in `item` refused, if one did.
pub(crate) fn whole(item: &Ttlv) -> Result<(), Failure> {
    match item.find(TagId::REFUSED).map(|refused| &refused.value) {
        Some(Value::TextString(why)) => Err(Failure::argument(why.as_str())),
        _ => Ok(()),
    }
}

/// `given`, to look at it and not to send it: whatever it refused.
fn to_look_at<'a>(item: *const kmip_item) -> Result<Option<&'a kmip_item>, Failure> {
    let item = borrowed(item);
    if item.is_some_and(|item| !within(item, Limits::DEEPEST)) {
        return Err(codec_failure(ttlv::EncodeError::TooDeep {
            max_depth: Limits::DEEPEST,
        }));
    }
    Ok(item)
}

/// `given`, for a pointer that must not be null.
pub(crate) fn required<'a>(item: *const kmip_item) -> Result<&'a kmip_item, Failure> {
    given(item)?.ok_or_else(|| Failure::argument("the item is required"))
}

/// Whether `item` is nested in `levels` at most, itself one of them.
fn within(item: &Ttlv, levels: usize) -> bool {
    levels > 0 && (item.children().iter()).all(|child| within(child, levels - 1))
}

/// Why `child` cannot be put in a structure: `None` if it can. The limit is
/// the one of what is read, for an item that was read to be made again: what
/// is sent is refused by the encoder, over the 64 levels of a message.
pub(crate) fn unfit(child: &Ttlv) -> Option<&'static str> {
    (!within(child, Limits::DEEPEST - 1)).then_some("it would be nested deeper than 128 levels")
}

/// Why an item could not be added, when it was null.
pub(crate) const NULL: &str = "it is null, as when it could not be made: a text that is not \
                               UTF-8, a tag that is not one, a field that is missing";

/// Says in the logs what was not added, and why, and gives it: the call that
/// uses what refused it fails with that.
pub(crate) fn not_added(what: impl Display, to: impl Display, why: &str) -> String {
    let said = format!("{what} was not added to {to}: {why}");
    log::warn!(target: logging::FFI, "conn=- call=- {said}");
    said
}

/// `children` without the mark of what their structure refused, which is
/// always the last ([`refuse`]): what is asked for by its place is found at
/// once, however many there are.
fn unmarked(children: &[Ttlv]) -> &[Ttlv] {
    match children {
        [items @ .., last] if last.tag == TagId::REFUSED => items,
        items => items,
    }
}

/// An empty structure. Null if `tag` is not a tag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_structure(tag: u32) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        new(tag, Value::Structure(Vec::new()))
    })
}

/// An Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_integer(tag: u32, value: i32) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::Integer(value)))
}

/// A Long Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_long_integer(tag: u32, value: i64) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::LongInteger(value)))
}

/// A Big Integer: two's complement, big endian.
///
/// # Safety
/// `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_big_integer(
    tag: u32,
    data: *const u8,
    len: usize,
) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        match unsafe { (kmip_bytes { data, len }).read() } {
            Ok(Some(bytes)) => new(tag, Value::BigInteger(bytes)),
            _ => ptr::null_mut(),
        }
    })
}

/// An Enumeration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_enumeration(tag: u32, value: u32) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::Enumeration(value)))
}

/// A Boolean.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_boolean(tag: u32, value: bool) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::Boolean(value)))
}

/// # Safety
/// `text` is C text.
unsafe fn textual(tag: u32, text: *const c_char, value: fn(String) -> Value) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    match unsafe { memory::text(text) } {
        Ok(Some(text)) => new(tag, value(text)),
        _ => ptr::null_mut(),
    }
}

/// A Text String. Null if `text` is null or not UTF-8.
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_text(tag: u32, text: *const c_char) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { textual(tag, text, Value::TextString) }
    })
}

/// A Byte String.
///
/// # Safety
/// `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_bytes(tag: u32, data: *const u8, len: usize) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        match unsafe { (kmip_bytes { data, len }).read() } {
            Ok(Some(bytes)) => new(tag, Value::ByteString(bytes)),
            _ => ptr::null_mut(),
        }
    })
}

/// A Date Time: seconds since 1970-01-01 UTC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_date_time(tag: u32, seconds: i64) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::DateTime(seconds)))
}

/// An Interval: seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_interval(tag: u32, seconds: u32) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || new(tag, Value::Interval(seconds)))
}

/// A Date Time Extended: microseconds since 1970-01-01 UTC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_date_time_extended(
    tag: u32,
    microseconds: i64,
) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        new(tag, Value::DateTimeExtended(microseconds))
    })
}

/// An Identifier (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_identifier(tag: u32, text: *const c_char) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { textual(tag, text, Value::Identifier) }
    })
}

/// The identifier of an object inside a structure built by hand (the
/// *Unique Identifier* of an *Encryption Key Information*, for example),
/// in the type the version of the connection gives it: a Text String in
/// KMIP 2.x, an Identifier from 3.0. `version` is a `KMIP_VERSION_*`,
/// usually `kmip_client_version(client)`. Null if `text` is null or not
/// UTF-8, or `version` is not a version.
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_unique_identifier(
    tag: u32,
    text: *const c_char,
    version: u32,
) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        let value = match crate::client::version(version) {
            Ok(version) if version >= kmipkit::Version::V3_0 => Value::Identifier,
            Ok(_) => Value::TextString,
            Err(_) => return ptr::null_mut(),
        };
        // SAFETY: the caller's promise.
        unsafe { textual(tag, text, value) }
    })
}

/// An Integer that is a bit mask, given unsigned as the constants of the
/// header are (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_mask(tag: u32, bits: u32) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        new(tag, Value::Integer(bits.cast_signed()))
    })
}

/// A Reference (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_reference(tag: u32, text: *const c_char) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { textual(tag, text, Value::Reference) }
    })
}

/// A Name Reference (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_name_reference(tag: u32, text: *const c_char) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { textual(tag, text, Value::NameReference) }
    })
}

/// A text of `len` bytes, of the type `item_type` says:
/// `KMIP_ITEM_TYPE_TEXT_STRING`, `KMIP_ITEM_TYPE_IDENTIFIER`,
/// `KMIP_ITEM_TYPE_REFERENCE` or `KMIP_ITEM_TYPE_NAME_REFERENCE`. It may have
/// zero bytes, which C text cannot hold: what `kmip_item_get_text` gives of an
/// item that was read is written again as it was. Null if `text` is null or
/// not UTF-8, or `item_type` is none of those. From 1.4.0 on.
///
/// # Safety
/// `text` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_text_of(
    tag: u32,
    item_type: u32,
    text: *const c_char,
    len: usize,
) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        let value = match ItemType::from_value(item_type) {
            Some(ItemType::TextString) => Value::TextString,
            Some(ItemType::Identifier) => Value::Identifier,
            Some(ItemType::Reference) => Value::Reference,
            Some(ItemType::NameReference) => Value::NameReference,
            _ => return ptr::null_mut(),
        };
        // SAFETY: the caller's promise.
        let bytes = unsafe {
            (kmip_bytes {
                data: text.cast(),
                len,
            })
            .lent()
        };
        match bytes.map(|bytes| bytes.map(std::str::from_utf8)) {
            Ok(Some(Ok(text))) => new(tag, value(text.to_string())),
            _ => ptr::null_mut(),
        }
    })
}

/// Marks the structure of `children` with what it refused (`given` looks for
/// the mark): the first thing, if there were several.
fn refuse(children: &mut Vec<Ttlv>, why: String) {
    if unmarked(children).len() == children.len() {
        children.push(Ttlv::new(TagId::REFUSED, Value::TextString(why)));
    }
}

/// Adds `child` at the end of the structure `parent`, which becomes its
/// owner: `child` is not to be used or freed afterwards, whatever the
/// result. Returns whether it was added, so that calls can be nested and
/// checked once: `ok &= kmip_item_add(p, kmip_item_integer(...))`. It is not
/// if either is null (`kmip_item_text` returns null for a text that is not
/// UTF-8, for example), if `parent` is not a structure, or, from 1.4.0 on, if
/// `child` would then be nested deeper than 128 levels, the most an item is
/// read with. (A message is sent with 64 at most: a request with more fails
/// before anything is sent.)
/// `parent` stays as it was, but the call that uses it fails with
/// `KMIP_STATUS_INVALID_ARGUMENT`, which says what was not added and why, as
/// the logs do.
///
/// # Safety
/// `parent` is null or an item the caller owns; `child` is null or an item
/// the caller owns and gives away.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_add(parent: *mut kmip_item, child: *mut kmip_item) -> bool {
    guard_value(false, || {
        // SAFETY: the caller owns `child` and gives it.
        let child = (!child.is_null()).then(|| unsafe { Box::from_raw(child) });
        let what = child.as_ref().map(|child| child.tag);
        let what = what.map_or_else(|| "an item".to_string(), |tag| tag.to_string());
        // SAFETY: null or an item the caller owns.
        let Some(parent) = (unsafe { parent.as_mut() }) else {
            not_added(what, "a structure", "the structure is null");
            return false;
        };
        let tag = parent.tag;
        let (Value::Structure(children), Some(child)) = (&mut parent.value, child) else {
            let why = match parent.value {
                Value::Structure(_) => NULL,
                _ => "that is not a structure",
            };
            let why = not_added(what, tag, why);
            if let Value::Structure(children) = &mut parent.value {
                refuse(children, why);
            }
            return false;
        };
        if let Some(why) = unfit(&child) {
            refuse(children, not_added(what, tag, why));
            return false;
        }
        children.insert(unmarked(children).len(), *child);
        true
    })
}

/// A copy of an item, for the caller to free. Null if `item` is null, or
/// nested deeper than 128 levels.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_clone(item: *const kmip_item) -> *mut kmip_item {
    guard_pointer(|| Some(Box::into_raw(Box::new(to_look_at(item).ok()??.clone()))))
}

/// Whether two items are the same: the tag, the type and the value of each, and
/// of all that is inside, in the same order. A *Big Integer* is its bytes: `01`
/// is not `00 01`, though TTLV may write both alike. Two null are equal, and a
/// null is equal to no item; nor is one nested deeper than 128 levels. From
/// 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_equal(item: *const kmip_item, other: *const kmip_item) -> bool {
    guard_value(false, || match (to_look_at(item), to_look_at(other)) {
        (Ok(item), Ok(other)) => item == other,
        _ => false,
    })
}

/// About how many bytes `item` takes, with what is inside it.
fn taken(item: &kmip_item) -> usize {
    size_of::<kmip_item>()
        + match &item.value {
            Value::Structure(children) => children.iter().map(taken).sum(),
            Value::ByteString(bytes) | Value::BigInteger(bytes) => bytes.len(),
            Value::TextString(text)
            | Value::Identifier(text)
            | Value::Reference(text)
            | Value::NameReference(text) => text.len(),
            _ => 0,
        }
}

/// About how many bytes of memory an item takes, with everything in it: for a
/// program whose garbage collector sees only the pointer, to tell it. 0 if
/// `item` is null, or nested deeper than 128 levels. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_memory(item: *const kmip_item) -> usize {
    guard_value(0, || to_look_at(item).ok().flatten().map_or(0, taken))
}

/// Frees an item the caller owns, with everything in it. Null is accepted.
///
/// # Safety
/// `item` is null or an item the caller owns: one a `kmip_item_*` function
/// returned as `kmip_item *` and that was not added to another.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_free(item: *mut kmip_item) {
    guard_void(|| {
        if !item.is_null() {
            // SAFETY: the caller's promise. `Value` erases itself when dropped.
            drop(unsafe { Box::from_raw(item) });
        }
    })
}

/// The tag of an item, or 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_tag(item: *const kmip_item) -> u32 {
    guard_value(0, || borrowed(item).map_or(0, |item| item.tag.raw()))
}

/// The type of an item (`KMIP_ITEM_TYPE_*`), or 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_type(item: *const kmip_item) -> u32 {
    guard_value(0, || {
        borrowed(item).map_or(0, |item| item.value.item_type().value())
    })
}

/// How many items a structure has; 0 if it is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_count(item: *const kmip_item) -> usize {
    guard_value(0, || {
        borrowed(item).map_or(0, |item| unmarked(item.children()).len())
    })
}

fn or_null(item: Option<&kmip_item>) -> *const kmip_item {
    item.map_or(ptr::null(), |item| item)
}

/// The item at `index` of a structure, or null. It belongs to the
/// structure: it lives while it does and is not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_at(item: *const kmip_item, index: usize) -> *const kmip_item {
    guard_value(std::ptr::null(), || {
        or_null(borrowed(item).and_then(|item| unmarked(item.children()).get(index)))
    })
}

/// The first item with tag `tag` directly inside a structure, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_child(item: *const kmip_item, tag: u32) -> *const kmip_item {
    guard_value(std::ptr::null(), || {
        or_null(borrowed(item).and_then(|item| {
            let mut items = unmarked(item.children()).iter();
            items.find(|child| child.tag.raw() == tag)
        }))
    })
}

/// The first item with tag `tag` anywhere inside `item` (or `item`
/// itself), looking in depth and in order; null if there is none, or if
/// `item` is nested deeper than 128 levels.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_find(item: *const kmip_item, tag: u32) -> *const kmip_item {
    guard_value(std::ptr::null(), || {
        let tag = TagId::new(tag).ok();
        let item = to_look_at(item).ok().flatten();
        or_null(item.and_then(|item| item.find(tag?)))
    })
}

fn find_mut(item: &mut kmip_item, tag: u32) -> Option<&mut kmip_item> {
    if item.tag.raw() == tag {
        return Some(item);
    }
    match &mut item.value {
        Value::Structure(children) => children.iter_mut().find_map(|child| find_mut(child, tag)),
        _ => None,
    }
}

/// The item at `index` of a structure the caller owns, to change it
/// (`kmip_item_add`), or null. It belongs to the structure and is not
/// freed. It lasts until the structure itself is next changed: adding to
/// the structure may move its items, so ask for the item again after it.
///
/// # Safety
/// `item` is null or an item the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_at_mut(item: *mut kmip_item, index: usize) -> *mut kmip_item {
    guard_value(ptr::null_mut(), || {
        // SAFETY: null or an item the caller owns.
        match unsafe { item.as_mut() } {
            Some(Ttlv {
                value: Value::Structure(children),
                ..
            }) => {
                let items = unmarked(children).len();
                children[..items]
                    .get_mut(index)
                    .map_or(ptr::null_mut(), |child| child)
            }
            _ => ptr::null_mut(),
        }
    })
}

/// What `kmip_item_find` finds, in an item the caller owns, to change it
/// (`kmip_item_add`); null if there is none, or if `item` is nested deeper
/// than 128 levels. It belongs to `item` and is not freed. It lasts until a
/// structure that holds it is next changed: adding to one may move its items,
/// so find it again after that.
///
/// # Safety
/// `item` is null or an item the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_find_mut(item: *mut kmip_item, tag: u32) -> *mut kmip_item {
    guard_value(ptr::null_mut(), || {
        // SAFETY: null or an item the caller owns.
        unsafe { item.as_mut() }
            .filter(|item| within(item, Limits::DEEPEST))
            .and_then(|item| find_mut(item, tag))
            .map_or(ptr::null_mut(), |found| found)
    })
}

/// Writes `value` where `out` says and returns true, if there is one.
fn give<T>(out: *mut T, value: Option<T>) -> bool {
    match value {
        Some(value) if !out.is_null() => {
            // SAFETY: the caller gave a place to write one value (kmipkit.h).
            unsafe { out.write(value) };
            true
        }
        _ => false,
    }
}

/// The value of an Integer. False, and `out` untouched, if it is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_integer(item: *const kmip_item, out: *mut i32) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::Integer(value) => Some(value),
                _ => None,
            }),
        )
    })
}

/// The value of a Long Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_long_integer(item: *const kmip_item, out: *mut i64) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::LongInteger(value) => Some(value),
                _ => None,
            }),
        )
    })
}

/// The value of an Enumeration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_enumeration(item: *const kmip_item, out: *mut u32) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::Enumeration(value) => Some(value),
                _ => None,
            }),
        )
    })
}

/// The value of a Boolean.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_boolean(item: *const kmip_item, out: *mut bool) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::Boolean(value) => Some(value),
                _ => None,
            }),
        )
    })
}

/// The value of a Date Time (seconds) or a Date Time Extended
/// (microseconds).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_date_time(item: *const kmip_item, out: *mut i64) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::DateTime(value) | Value::DateTimeExtended(value) => Some(value),
                _ => None,
            }),
        )
    })
}

/// The value of an Interval.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_interval(item: *const kmip_item, out: *mut u32) -> bool {
    guard_value(false, || {
        give(
            out,
            borrowed(item).and_then(|item| match item.value {
                Value::Interval(value) => Some(value),
                _ => None,
            }),
        )
    })
}

fn text_of(item: &kmip_item) -> Option<&str> {
    match &item.value {
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Some(text),
        _ => None,
    }
}

/// The text of a Text String, Identifier, Reference or Name Reference, as
/// UTF-8 bytes that belong to the item and do **not** end with a zero
/// byte; `data` is null if the item has no text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_text(item: *const kmip_item) -> kmip_bytes {
    guard_value(kmip_bytes::NONE, || {
        borrowed(item)
            .and_then(text_of)
            .map_or(kmip_bytes::NONE, |text| kmip_bytes::of(text.as_bytes()))
    })
}

/// The same text as C text, for the caller to free with
/// `kmip_string_free`; null if the item has no text, or one with a zero
/// byte, which C text cannot hold (`kmip_item_get_text` gives it whole).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_copy_text(item: *const kmip_item) -> *mut c_char {
    guard_pointer(|| {
        let text = text_of(borrowed(item)?).filter(|text| !text.contains('\0'))?;
        Some(memory::owned_text(text))
    })
}

/// The bytes of a Byte String or Big Integer, which belong to the item;
/// `data` is null if it is neither.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_bytes(item: *const kmip_item) -> kmip_bytes {
    guard_value(kmip_bytes::NONE, || {
        match borrowed(item).map(|item| &item.value) {
            Some(Value::ByteString(bytes) | Value::BigInteger(bytes)) => kmip_bytes::of(bytes),
            _ => kmip_bytes::NONE,
        }
    })
}

/// The item as text for a person: names instead of numbers, one item per
/// line (a line break in a text is written `\n`, a backslash `\\`), the
/// bytes of a Byte String or a Big Integer hidden, and so is a password or
/// what else a credential holds and, from 1.6.0 on, a text or a number that KMIP
/// does not say what it is: the value of a vendor's attribute, and what is under
/// a tag that is not KMIP's. It is cut at 1 MiB, and its last line then says how
/// many items are not shown whole. For the caller to free with
/// `kmip_string_free`. Null if `item` is null, or nested deeper than 128
/// levels.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_describe(item: *const kmip_item) -> *mut c_char {
    guard_pointer(|| {
        Some(memory::owned_text(&codec::describe(
            to_look_at(item).ok()??,
        )))
    })
}

/// TTLV, the binary encoding of the specification.
pub const KMIP_ENCODING_TTLV: u32 = 0;
/// JSON, as the KMIP profiles define it.
pub const KMIP_ENCODING_JSON: u32 = 1;
/// XML, as the KMIP profiles define it.
pub const KMIP_ENCODING_XML: u32 = 2;
/// The encoding is not known, or there was no message: only read, never given
/// to a function. From 2.0.0 on.
pub const KMIP_ENCODING_UNKNOWN: u32 = 0xFFFFFFFF;

/// The encoding a number of the header (`KMIP_ENCODING_*`) names.
pub(crate) fn encoding(number: u32) -> Result<Encoding, Failure> {
    match number {
        KMIP_ENCODING_TTLV => Ok(Encoding::Ttlv),
        KMIP_ENCODING_JSON => Ok(Encoding::Json),
        KMIP_ENCODING_XML => Ok(Encoding::Xml),
        _ => Err(Failure::argument(
            "the encoding is not one of KMIP_ENCODING_*",
        )),
    }
}

/// The number of the header for an encoding.
pub(crate) fn encoding_number(encoding: Encoding) -> u32 {
    match encoding {
        Encoding::Json => KMIP_ENCODING_JSON,
        Encoding::Xml => KMIP_ENCODING_XML,
        _ => KMIP_ENCODING_TTLV,
    }
}

/// An encoding of a later Rust library that `encoding` never gives.
fn unknown_encoding() -> Failure {
    Failure::argument("the encoding is not one of KMIP_ENCODING_*")
}

fn codec_failure(error: impl Details) -> Failure {
    Failure::detailed(&error)
}

/// Writes an item in one of the three encodings: the bytes of TTLV, or the
/// UTF-8 text of JSON or XML (with no zero byte at the end). `out`, from
/// `KMIP_BUFFER_INIT`, is for the caller to free with `kmip_buffer_free`.
///
/// # Safety
/// `out` points to a `kmip_buffer` with at least `size` bytes; `error` is
/// null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_encode(
    item: *const kmip_item,
    encoding_number: u32,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(item)?;
        // Before there is anything to erase.
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        let bytes = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::encode(item).map_err(codec_failure)?,
            Encoding::Json => json::encode(item).map_err(codec_failure)?.into_bytes(),
            Encoding::Xml => xml::encode(item).map_err(codec_failure)?.into_bytes(),
            _ => return Err(unknown_encoding()),
        };
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes) }
    })
}

/// Reads an item from one of the three encodings. `out` receives an item
/// for the caller to free. TTLV may have any size, and JSON and XML up to
/// 16 MiB.
///
/// # Safety
/// `data` points to `len` bytes; `out` to a place for a pointer; `error` is
/// null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_decode(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        let bytes = unsafe { (kmip_bytes { data, len }).lent() }?
            .ok_or_else(|| Failure::argument("data is required"))?;
        let text = || std::str::from_utf8(bytes).map_err(codec_failure);
        let item = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::decode(bytes).map_err(codec_failure)?,
            Encoding::Json => json::decode(text()?).map_err(codec_failure)?,
            Encoding::Xml => xml::decode(text()?).map_err(codec_failure)?,
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a pointer.
        unsafe { out.write(Box::into_raw(Box::new(item))) };
        Ok(())
    })
}

/// How names are written and read in JSON and XML, besides the names of
/// the specification.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_naming {
    /// `sizeof(kmip_naming)`: set by `KMIP_NAMING_INIT`.
    pub size: usize,
    /// The products (`kmip_vendor_product`) whose names are understood
    /// when reading.
    pub vendors: kmip_list<*const c_char>,
    /// Whether their items are written by name instead of in hexadecimal.
    pub vendor_names: bool,
    /// Whether the enumeration values of KMIP are written in hexadecimal
    /// instead of by name.
    pub hexadecimal_enumerations: bool,
    /// Whether the tags of KMIP are written in hexadecimal instead of by
    /// name.
    pub hexadecimal_tags: bool,
    /// Whether masks are written as their numbers instead of the names of
    /// their bits.
    pub mask_numbers: bool,
    /// JSON only: whether Integer, Long Integer, Interval, Date-Time
    /// Extended and Boolean values are written as hexadecimal strings
    /// instead of JSON numbers and booleans.
    pub hexadecimal_numbers: bool,
    /// JSON only: whether Date-Time values are written in hexadecimal
    /// instead of ISO 8601 text.
    pub hexadecimal_date_times: bool,
    /// Whether structures are written with their type.
    pub structure_types: bool,
    /// XML only: whether the root element is in KMIP's namespace.
    pub xml_namespace: bool,
    /// Whether reading accepts only the forms the KMIP Profiles define,
    /// instead of also a name that differs from KMIP's only in underscores or
    /// in upper and lower case and a hexadecimal number with fewer digits than
    /// its width.
    pub strict_reading: bool,
}

impl kmip_naming {
    /// These products with the forms of `names`.
    pub(crate) fn with(self, names: &Naming) -> kmip_naming {
        kmip_naming {
            size: self.size,
            vendors: self.vendors,
            vendor_names: names.vendor_names,
            hexadecimal_enumerations: names.hexadecimal_enumerations,
            hexadecimal_tags: names.hexadecimal_tags,
            mask_numbers: names.mask_numbers,
            hexadecimal_numbers: names.hexadecimal_numbers,
            hexadecimal_date_times: names.hexadecimal_date_times,
            structure_types: names.structure_types,
            xml_namespace: names.xml_namespace,
            strict_reading: names.strict_reading,
        }
    }
}

/// # Safety
/// `naming` is null or points to a `kmip_naming` the caller initialised.
pub(crate) unsafe fn naming(naming: *const kmip_naming) -> Result<Naming, Failure> {
    if naming.is_null() {
        return Ok(Naming::default());
    }
    // SAFETY: the caller's promise; the structure starts with its size.
    let naming: kmip_naming = unsafe { memory::sized(naming) }?;
    let mut vendors = Vec::new();
    // SAFETY: a list of C text of the caller (kmipkit.h).
    for product in unsafe { naming.vendors.values() }.map_err(|failure| failure.at("vendors"))? {
        vendors.push(
            crate::client::vendor(*product).ok_or_else(|| {
                Failure::argument("vendors: the library knows no product called so")
            })?,
        );
    }
    let mut names = Naming::default();
    names.vendors = vendors;
    names.vendor_names = naming.vendor_names;
    names.hexadecimal_enumerations = naming.hexadecimal_enumerations;
    names.hexadecimal_tags = naming.hexadecimal_tags;
    names.mask_numbers = naming.mask_numbers;
    names.hexadecimal_numbers = naming.hexadecimal_numbers;
    names.hexadecimal_date_times = naming.hexadecimal_date_times;
    names.structure_types = naming.structure_types;
    names.xml_namespace = naming.xml_namespace;
    names.strict_reading = naming.strict_reading;
    Ok(names)
}

/// `kmip_item_encode` with the names said by `names` (null: those of the
/// specification only), which TTLV does not use.
///
/// # Safety
/// As `kmip_item_encode`; `names` is null or a `kmip_naming`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_encode_naming(
    item: *const kmip_item,
    encoding_number: u32,
    names: *const kmip_naming,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(item)?;
        // Before there is anything to erase.
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller's promise.
        let names = unsafe { naming(names) }?;
        let bytes = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::encode(item).map_err(codec_failure)?,
            Encoding::Json => json::encode_naming(item, &names)
                .map_err(codec_failure)?
                .into_bytes(),
            Encoding::Xml => xml::encode_naming(item, &names)
                .map_err(codec_failure)?
                .into_bytes(),
            _ => return Err(unknown_encoding()),
        };
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes) }
    })
}

/// The size in bytes, header included, of the TTLV message that starts with
/// the `len` bytes of `header`, 8 or more: for a transport of the program
/// that reads its messages from a stream. It fails if they are not the
/// start of a KMIP message, or if the message is larger than
/// `max_message_size` (0: 16 MiB, as a connection of the library). Since
/// 1.4.0.
///
/// # Safety
/// `header` points to `len` bytes; `out` to a `size_t`; `error` is null or a
/// place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_message_length(
    header: *const u8,
    len: usize,
    max_message_size: usize,
    out: *mut usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        let header = unsafe { (kmip_bytes { data: header, len }).lent() }?
            .and_then(<[u8]>::first_chunk)
            .ok_or_else(|| Failure::argument("the header of a message has 8 bytes"))?;
        let mut limits = Limits::default();
        if max_message_size != 0 {
            limits.max_message_size = max_message_size;
        }
        let length = ttlv::message_length(header, &limits).map_err(codec_failure)?;
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a number.
        unsafe { out.write(length) };
        Ok(())
    })
}

/// `kmip_item_decode` with the names said by `names` (null: those of the
/// specification only), which TTLV does not use.
///
/// # Safety
/// As `kmip_item_decode`; `names` is null or a `kmip_naming`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_decode_naming(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    names: *const kmip_naming,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let (bytes, names) = unsafe { ((kmip_bytes { data, len }).lent()?, naming(names)?) };
        let bytes = bytes.ok_or_else(|| Failure::argument("data is required"))?;
        let text = || std::str::from_utf8(bytes).map_err(codec_failure);
        let limits = Limits::default();
        let item = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::decode(bytes).map_err(codec_failure)?,
            Encoding::Json => {
                json::decode_naming(text()?, &limits, &names).map_err(codec_failure)?
            }
            Encoding::Xml => xml::decode_naming(text()?, &limits, &names).map_err(codec_failure)?,
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a pointer.
        unsafe { out.write(Box::into_raw(Box::new(item))) };
        Ok(())
    })
}

/// `kmip_item_decode_naming` within limits: the bytes are refused if they
/// are more than `max_message_size` (0: the default, 16 MiB; TTLV too,
/// which `kmip_item_decode` reads whatever its size) or if structures are
/// nested deeper than `max_depth` (0: the default, 64 levels; at most 128,
/// more is taken as 128). For bytes that come from somewhere the program
/// does not trust. `names` may be null. The items have their default limit:
/// `kmip_item_decode_within`.
///
/// # Safety
/// As `kmip_item_decode_naming`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)] // the bytes, how they are read and where the item goes
pub unsafe extern "C" fn kmip_item_decode_with(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    names: *const kmip_naming,
    max_message_size: usize,
    max_depth: usize,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises.
    unsafe {
        kmip_item_decode_within(
            encoding_number,
            data,
            len,
            names,
            max_message_size,
            max_depth,
            0,
            out,
            error,
        )
    }
}

/// `kmip_item_decode_with`, refusing also what has more items than
/// `max_message_items`, counting each structure and each field (0: the
/// default, 262,144, or one for each 64 bytes of `max_message_size` if that is
/// more). From 1.6.0 on.
///
/// # Safety
/// As `kmip_item_decode_naming`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)] // the bytes, how they are read and where the item goes
pub unsafe extern "C" fn kmip_item_decode_within(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    names: *const kmip_naming,
    max_message_size: usize,
    max_depth: usize,
    max_message_items: usize,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let (bytes, names) = unsafe { ((kmip_bytes { data, len }).lent()?, naming(names)?) };
        let bytes = bytes.ok_or_else(|| Failure::argument("data is required"))?;
        let text = || std::str::from_utf8(bytes).map_err(codec_failure);
        let mut limits = Limits::default();
        if max_message_size != 0 {
            limits.max_message_size = max_message_size;
        }
        if max_depth != 0 {
            limits.max_depth = max_depth;
        }
        limits.max_message_items = max_message_items;
        let item = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::decode_with(bytes, &limits).map_err(codec_failure)?,
            Encoding::Json => {
                json::decode_naming(text()?, &limits, &names).map_err(codec_failure)?
            }
            Encoding::Xml => xml::decode_naming(text()?, &limits, &names).map_err(codec_failure)?,
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a pointer.
        unsafe { out.write(Box::into_raw(Box::new(item))) };
        Ok(())
    })
}

/// `kmip_item_describe` with the items and values of the products in
/// `names` (its `vendors`) by their names instead of their numbers. Null `names` is `kmip_item_describe`. For the
/// caller to free with `kmip_string_free`. Null also if `names` has a product
/// the library does not know.
///
/// # Safety
/// `item` is null or an item; `names` is null or a `kmip_naming`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_describe_naming(
    item: *const kmip_item,
    names: *const kmip_naming,
) -> *mut c_char {
    guard_pointer(|| {
        // SAFETY: the caller's promise.
        let names = unsafe { naming(names) }.ok()?;
        Some(memory::owned_text(&codec::describe_naming(
            given(item).ok()??,
            &names,
        )))
    })
}

/// The bits of a mask by the names the specification gives them, joined
/// with `" | "` (`"Encrypt | Decrypt"`); a bit the standard does not define
/// is written as its number, and no bit at all as `"0"`. `tag` says which
/// mask (`KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK`...). For the caller to free
/// with `kmip_string_free`. Null if the tag does not hold a mask.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_mask_describe(tag: u32, bits: u32) -> *mut c_char {
    guard_pointer(|| {
        let tag = Tag::from_value(tag)?;
        if !kmipkit::spec::holds_mask(tag) {
            return None;
        }
        let names: Vec<String> = (0..u32::BITS)
            .map(|bit| 1u32 << bit)
            .filter(|bit| bits & bit != 0)
            .map(|bit| match kmipkit::spec::value_name(tag, bit) {
                Some(name) => name.to_string(),
                None => format!("{bit:#010X}"),
            })
            .collect();
        let text = if names.is_empty() {
            "0".to_string()
        } else {
            names.join(" | ")
        };
        Some(memory::owned_text(&text))
    })
}

/// The name of a tag in the specification (`"Unique Identifier"`), or null
/// if the standard does not define it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_name(tag: u32) -> *const c_char {
    guard_value(std::ptr::null(), || {
        Tag::from_value(tag).map_or(ptr::null(), |tag| memory::static_text(tag.name()))
    })
}

/// The name of a tag in JSON and XML (`"UniqueIdentifier"`), or null if the
/// standard does not define it. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_wire_name(tag: u32) -> *const c_char {
    guard_value(std::ptr::null(), || {
        Tag::from_value(tag).map_or(ptr::null(), |tag| memory::static_text(tag.wire_name()))
    })
}

/// How many tags the library knows: those of KMIP 2.0, 2.1 and 3.0. From
/// 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_count() -> usize {
    guard_value(0, || Tag::ENTRIES.len())
}

/// The tag at `index` (from 0 to `kmip_tag_count() - 1`), in the order of
/// their numbers, or 0 beyond. `kmip_tag_in_version` says which versions have
/// it. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_at(index: usize) -> u32 {
    guard_value(0, || Tag::ENTRIES.get(index).map_or(0, |entry| entry.value))
}

/// Whether the specification of `version` (`KMIP_VERSION_*`) defines the
/// tag. False if either is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_in_version(tag: u32, version: u32) -> bool {
    guard_value(false, || {
        match (Tag::from_value(tag), crate::client::version(version)) {
            (Some(tag), Ok(version)) => tag.is_defined_in(version),
            _ => false,
        }
    })
}

/// The number of a tag from its name, as a program reads it from a
/// configuration: the one of the specification (`"Unique Identifier"`) or the
/// one of JSON and XML (`"UniqueIdentifier"`), written as they are. 0 if the
/// standard has none called so; for those of a vendor, `kmip_vendor_tag`.
/// From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_from_name(name: *const c_char) -> u32 {
    guard_value(0, || {
        // SAFETY: null or C text (kmipkit.h).
        let Ok(Some(name)) = (unsafe { memory::text(name) }) else {
            return 0;
        };
        let tag = Tag::from_name(&name).or_else(|| Tag::from_wire_name(&name));
        tag.map_or(0, |tag| tag.value())
    })
}

/// The number of a value of the enumeration the tag `tag` holds, or of one bit
/// of the mask it holds, from its name: the one of the specification
/// (`"SHA-256"`, for `KMIP_TAG_HASHING_ALGORITHM`) or the one of JSON and XML
/// (`"SHA_256"`), written as they are. `value` receives it. False, and nothing
/// is written, if the tag holds neither or the standard has no value called so;
/// for those of a vendor, `kmip_vendor_value`. 0 is a value: that of `Success`.
/// From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_from_name(
    tag: u32,
    name: *const c_char,
    value: *mut u32,
) -> bool {
    guard_value(false, || {
        // SAFETY: null or C text (kmipkit.h).
        let (Some(tag), Ok(Some(name))) = (Tag::from_value(tag), unsafe { memory::text(name) })
        else {
            return false;
        };
        let Some(found) = kmipkit::spec::value_from_name(tag, &name) else {
            return false;
        };
        if value.is_null() {
            return false;
        }
        // SAFETY: the caller gave a place for a number.
        unsafe { value.write(found) };
        true
    })
}

/// The name in JSON and XML of a value of the enumeration the tag holds
/// (`"SymmetricKey"` for `KMIP_TAG_OBJECT_TYPE` and
/// `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`), or of one bit of the mask it holds. Null
/// as `kmip_value_name`. Those of a *PKCS#11 Function* and a *PKCS#11 Return
/// Code* are read in a message, and the library writes their number. From
/// 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_wire_name(tag: u32, value: u32) -> *const c_char {
    guard_value(std::ptr::null(), || {
        Tag::from_value(tag)
            .and_then(|tag| kmipkit::spec::value_wire_name(tag, value))
            .map_or(ptr::null(), memory::static_text)
    })
}

/// How many values the enumeration the tag holds has, or how many bits the
/// mask it holds, in KMIP 2.0, 2.1 and 3.0 together; 0 if it holds neither.
/// From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_count(tag: u32) -> usize {
    guard_value(0, || {
        Tag::from_value(tag).map_or(0, |tag| kmipkit::spec::values_of(tag).count())
    })
}

/// The value at `index` (from 0 to `kmip_value_count(tag) - 1`) of the
/// enumeration the tag holds, or the bit of the mask it holds, in the order of
/// their numbers. `value` receives it. False, and nothing is written, beyond
/// the last: 0 is a value. `kmip_value_in_version` says which versions have
/// it. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_at(tag: u32, index: usize, value: *mut u32) -> bool {
    guard_value(false, || {
        let found = Tag::from_value(tag).and_then(|tag| kmipkit::spec::values_of(tag).nth(index));
        let Some(found) = found.filter(|_| !value.is_null()) else {
            return false;
        };
        // SAFETY: the caller gave a place for a number.
        unsafe { value.write(found) };
        true
    })
}

/// Whether the specification of `version` (`KMIP_VERSION_*`) defines that value
/// of the enumeration the tag holds, or that bit of the mask it holds: what the
/// library checks of a request before it sends it. False if the standard does
/// not define the value, which says nothing of one of a vendor. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_in_version(tag: u32, value: u32, version: u32) -> bool {
    guard_value(false, || {
        match (Tag::from_value(tag), crate::client::version(version)) {
            (Some(tag), Ok(version)) => kmipkit::spec::value_in_version(tag, value, version),
            _ => false,
        }
    })
}

/// The version of the binary interface this header describes. It changes
/// only when a program compiled against an older header could misbehave
/// with this library: a function removed or with another signature, a
/// structure changed other than by a field added at the end of one that
/// starts with its `size`, a constant of the library that changed its
/// value. Adding a function, a constant or such a field keeps it. A
/// program compares it with `kmip_abi_version()` before anything else;
/// the bindings refuse a library of another ABI. The rule is
/// docs/decisions/0021-versions-and-releases.md.
pub const KMIP_ABI_VERSION: u32 = 3;

/// The version of the binary interface of the library that is running:
/// what `KMIP_ABI_VERSION` was when it was built. A program compiled
/// against a header with another number must not use it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_abi_version() -> u32 {
    guard_version(0, || KMIP_ABI_VERSION)
}

/// The version of the library (`"1.6.1"`), for information: which release
/// it is. Whether a program can use it is `kmip_abi_version()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_library_version() -> *const c_char {
    guard_version(std::ptr::null(), || {
        memory::static_text(env!("CARGO_PKG_VERSION"))
    })
}

/// The OpenSSL the library runs with, as OpenSSL names itself
/// (`"OpenSSL 3.5.4 30 Sep 2025"`): the one loaded at run time, the
/// system's or the one built into the library. Whether a vulnerability of
/// OpenSSL reaches the program is a question of this version. Since
/// kmipkit_c 1.1.0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_openssl_version() -> *const c_char {
    guard_version(std::ptr::null(), || {
        memory::static_text(kmipkit::openssl_version())
    })
}

/// Whether OpenSSL's FIPS module is in use by the library, and which: true
/// when what the library asks of OpenSSL goes to it, which is when both
/// `fips_by_default` and `provider_loaded` are true.
///
/// - `fips_by_default`: whether the default properties of OpenSSL ask for
///   `fips=yes`.
/// - `provider_loaded`: whether a provider with the name `fips` is loaded and
///   active.
/// - `provider_name` and `provider_version`: what that provider says of
///   itself (`"OpenSSL FIPS Provider"`, `"3.5.9"`), for the caller to free with
///   `kmip_string_free`; null if it is not loaded, or does not say.
///
/// A place that is null is not written. It is about the OpenSSL of the
/// library (`kmip_openssl_version`), which may be another than the program's,
/// and it says nothing of whether the program complies with FIPS 140: a
/// certificate is of one version of a module, on the platforms it was tested
/// on (docs/fips.md). It sends nothing and does not fail. From 1.5.0 on.
///
/// # Safety
/// Each place is null or can hold its value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_copy_fips_state(
    fips_by_default: *mut bool,
    provider_loaded: *mut bool,
    provider_name: *mut *mut c_char,
    provider_version: *mut *mut c_char,
) -> bool {
    guard_value(false, || {
        let state = kmipkit::fips_state();
        for (place, value) in [
            (fips_by_default, state.fips_by_default),
            (provider_loaded, state.provider_loaded),
        ] {
            if !place.is_null() {
                // SAFETY: the caller gave a place for a bool.
                unsafe { place.write(value) };
            }
        }
        for (place, text) in [
            (provider_name, state.provider_name),
            (provider_version, state.provider_version),
        ] {
            if !place.is_null() {
                let text = text.map_or(std::ptr::null_mut(), |text| memory::owned_text(&text));
                // SAFETY: the caller gave a place for a pointer.
                unsafe { place.write(text) };
            }
        }
        state.in_use
    })
}

/// The name the specification gives to a value of the enumeration the tag
/// holds (`"Symmetric Key"` for `KMIP_TAG_OBJECT_TYPE` and
/// `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`; `"Active"` for a *State*), or to one
/// bit of the mask it holds. Null if the tag holds neither or the standard
/// does not define the value. The tag says which enumeration: that of an
/// operation is `KMIP_TAG_OPERATION`, that of a *Result Reason*
/// `KMIP_TAG_RESULT_REASON`. From 1.6.0 on, a *PKCS#11 Function* and a
/// *PKCS#11 Return Code* have the names of PKCS#11 (`"C_Initialize"`, `"OK"`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_name(tag: u32, value: u32) -> *const c_char {
    guard_value(std::ptr::null(), || {
        Tag::from_value(tag)
            .and_then(|tag| kmipkit::spec::value_name(tag, value))
            .map_or(ptr::null(), memory::static_text)
    })
}

/// The key (or secret) of an object as bytes: what is inside the *Key
/// Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... as long
/// as it is not wrapped. `object` is the item of a response (`object` of
/// Get, for example), `version` the one of the client that got it
/// (`kmip_client_version`), and `out` (from `KMIP_BUFFER_INIT`) receives a
/// copy to free with `kmip_buffer_free`.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `out` left as it was, if
/// the object has no key in bytes; the message says why and the hint
/// what to read instead: a Certificate, a Certificate Request or an Opaque
/// Object holds no key (its bytes are its *Certificate Value*, *Certificate
/// Request Value* or *Opaque Data Value* item); a wrapped key is not the
/// key; a *Key Material* in a transparent format is a structure of fields;
/// a credential holds no key at all.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_object_key_bytes(
    object: *const kmip_item,
    version: u32,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::objects::ManagedObject;
    guard(error, || {
        let version = crate::client::version(version)?;
        let object = ManagedObject::decode(required(object)?, version).map_err(codec_failure)?;
        let bytes = object.key_bytes().ok_or_else(|| no_key_bytes(&object))?;
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes.to_vec()) }
    })
}

/// Why `object` has no key in bytes, and what to read instead: the failure
/// of `kmip_object_key_bytes`. Its words are those of KMIP, the same in
/// every language.
pub(crate) fn no_key_bytes(object: &kmipkit::protocol::objects::ManagedObject) -> Failure {
    use kmipkit::protocol::objects::{KeyValue, ManagedObject};
    let holds = |what: &str, value: &str| {
        Failure::argument_with_hint(
            format!("the object is {what}, which holds no key: its bytes are its {value}"),
            format!("read the {value} item inside the object."),
        )
    };
    let block = match object {
        ManagedObject::Certificate(_) => return holds("a Certificate", "Certificate Value"),
        ManagedObject::CertificateRequest(_) => {
            return holds("a Certificate Request", "Certificate Request Value");
        }
        ManagedObject::OpaqueObject(_) => return holds("an Opaque Object", "Opaque Data Value"),
        _ => match object.key_block() {
            Some(block) => block,
            None => return Failure::argument("the object is a credential, which holds no key"),
        },
    };
    match &block.key_value {
        None => Failure::argument(
            "the object's Key Block has no Key Value: the server gave the description of the \
             key, not the key",
        ),
        Some(KeyValue::Wrapped(_)) => Failure::argument_with_hint(
            "the key is wrapped (its Key Block has Key Wrapping Data): its bytes are the key \
             encrypted with another, not the key",
            "unwrap it with the key that wrapped it, or ask Get for it without a Key Wrapping \
             Specification if the server lets the key leave in the clear.",
        ),
        Some(KeyValue::Plain { .. }) => Failure::argument_with_hint(
            "the key's Key Material is a structure of fields (a transparent Key Format Type), \
             not bytes",
            "ask Get for a Key Format Type whose Key Material is bytes (Raw for a symmetric key \
             or a secret, PKCS#8 for a private key, X.509 or PKCS#1 for a public key), or read \
             the fields of the Key Material item.",
        ),
    }
}

/// One object of each kind `kmip_object_key_bytes` refuses, with what it
/// says of each: for the test of every hint (`tests/hints.txt`).
#[cfg(test)]
pub(crate) fn every_key_bytes_failure() -> Vec<Failure> {
    use kmipkit::protocol::objects::{
        Certificate, CertificateRequest, KeyBlock, KeyMaterial, KeyValue, ManagedObject,
        OpaqueObject,
    };
    use kmipkit::spec::{CertificateRequestType, CertificateType, KeyFormatType};

    let block = |key_value| KeyBlock {
        key_value: Some(key_value),
        ..KeyBlock::new(KeyFormatType::Raw, vec![1])
    };
    [
        ManagedObject::Certificate(Certificate::new(CertificateType::X509, vec![1])),
        ManagedObject::CertificateRequest(CertificateRequest {
            certificate_request_type: CertificateRequestType::Pkcs10.into(),
            certificate_request_value: vec![1],
        }),
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: 0x8000_0001,
            opaque_data_value: vec![1].into(),
        }),
        ManagedObject::SymmetricKey(block(KeyValue::Wrapped(vec![1].into()))),
        ManagedObject::SymmetricKey(block(KeyValue::Plain {
            key_material: KeyMaterial::TransparentSymmetricKey {
                key: vec![1].into(),
            },
            attributes: Vec::new(),
        })),
    ]
    .iter()
    .map(no_key_bytes)
    .collect()
}

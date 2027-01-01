//! The structures of KMIP as structures of C: one for each the library has
//! as a type (*Usage Limits*, *Key Wrapping Specification*, *Split Key*, the
//! credentials...), which becomes the item a request takes and is read from
//! the item a response has. `kmipkit_operations.h` declares them, with a
//! typed `kmip_<structure>_to_item`, `_from_item` and `_free` for each; these
//! three functions are what those call.

use std::ffi::c_void;

use kmipkit::Version;
use kmipkit::protocol::{Item, as_received};
use kmipkit::spec::Tag;
use kmipkit::ttlv::TagId;

use crate::convert::{Context, in_any_version};
use crate::generated;
use crate::item::{self, kmip_item};
use crate::memory::{self, kmip_owner};
use crate::operations::Structure;
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// A C structure that is an item on its own.
pub(crate) trait Typed: Structure<Rust: Item> {
    /// The tags its item may have; it is written with the first unless
    /// [`Typed::tag`] says another.
    const TAGS: &'static [Tag];
    /// Where its `owner` is.
    const OWNER: usize;

    /// Its field with the tag of its item, if it may have more than one: 0 is
    /// the first.
    fn tag(&mut self) -> Option<&mut u32> {
        None
    }
}

/// Something to do with one of the structures, whichever it is
/// ([`generated::dispatch_type`] finds it from its number).
pub(crate) trait TypeVisitor {
    /// What doing it gives.
    type Output;

    /// Does it for `S`.
    fn visit<S: Typed>(self) -> Self::Output;
}

fn dispatch<V: TypeVisitor>(structure_type: u32, visitor: V) -> Result<V::Output, Failure> {
    generated::dispatch_type(structure_type, visitor)
        .ok_or_else(|| Failure::argument("the type is not one of KMIP_TYPE_*"))
}

/// The place of the `owner` in a structure of the caller, once its `size`
/// says that it has one.
///
/// # Safety
/// `structure` is null or points to an `S` of the caller that starts with
/// its size.
unsafe fn owner_of<S: Typed>(structure: *mut c_void) -> Result<*mut *mut kmip_owner, Failure> {
    let least = S::OWNER + size_of::<*mut kmip_owner>();
    // SAFETY: the caller's promise.
    unsafe { memory::check_size(structure.cast::<usize>(), least) }?;
    // SAFETY: the structure has room for it.
    Ok(unsafe { structure.cast::<u8>().add(S::OWNER) }.cast())
}

struct ToItem(*const c_void);

impl TypeVisitor for ToItem {
    type Output = Result<kmip_item, Failure>;

    fn visit<S: Typed>(self) -> Self::Output {
        // SAFETY: the structure is the one of the type (kmipkit.h).
        let mut structure = unsafe { memory::sized(self.0.cast::<S>()) }?;
        let rust = structure.read(Context {
            version: Version::V2_1,
        })?;
        let tag = match structure.tag() {
            None | Some(0) => S::TAGS[0],
            Some(number) => *S::TAGS
                .iter()
                .find(|tag| TagId::from(**tag).raw() == *number)
                .ok_or_else(|| Failure::argument("is not one its item may have").at("tag"))?,
        };
        // A header and a message are written in the version they say, or not at all.
        if matches!(
            tag,
            Tag::RequestHeader | Tag::ResponseHeader | Tag::RequestMessage | Tag::ResponseMessage
        ) {
            return Ok(rust.encode(tag, Version::V2_1)?);
        }
        let encoded = in_any_version(|version| rust.encode(tag, version));
        // No request takes a batch item and checks it later: it is right here or refused.
        if tag == Tag::BatchItem {
            return encoded.map_err(Failure::from);
        }
        encoded.or_else(|error| {
            // A value of an enumeration that the version with the rest of
            // the fields does not have is a number all the same: it is
            // checked when it is sent, against the connection's version.
            in_any_version(|version| as_received(|| rust.encode(tag, version)))
                .map_err(|_| error.into())
        })
    }
}

struct FromItem {
    item: *const kmip_item,
    structure: *mut c_void,
}

impl TypeVisitor for FromItem {
    type Output = Result<(), Failure>;

    fn visit<S: Typed>(self) -> Self::Output {
        let item = item::required(self.item)?;
        // SAFETY: the structure is the one of the type (kmipkit.h).
        let place = unsafe { owner_of::<S>(self.structure) }?;
        let tag = S::TAGS.iter().find(|tag| item.tag == **tag);
        let tag = *tag.unwrap_or(&S::TAGS[0]);
        let (version, rust) = in_any_version(|version| {
            S::Rust::decode(item, tag, version).map(|rust| (version, rust))
        })
        .map_err(|why| Failure::detailed(&why))?;
        let mut owner = Box::new(kmip_owner::default());
        let mut structure = S::empty();
        structure.write(&rust, &mut owner, Context { version })?;
        if let Some(place) = structure.tag().filter(|_| tag != S::TAGS[0]) {
            *place = TagId::from(tag).raw();
        }
        // SAFETY: as above; what the fields that do not fit point to is
        // still the owner's.
        unsafe {
            memory::write_sized(self.structure.cast::<S>(), &structure)?;
            place.write(Box::into_raw(owner));
        }
        Ok(())
    }
}

struct Free(*mut c_void);

impl TypeVisitor for Free {
    type Output = ();

    fn visit<S: Typed>(self) {
        // SAFETY: the structure is the one of the type (kmipkit.h).
        let Ok(place) = (unsafe { owner_of::<S>(self.0) }) else {
            return;
        };
        // SAFETY: null, or an owner `kmip_type_from_item` wrote.
        unsafe {
            if !(*place).is_null() {
                drop(Box::from_raw(place.replace(std::ptr::null_mut())));
            }
        }
    }
}

/// The item of a structure: what the field of a request, a list of
/// attributes or another item takes. `structure` points to the structure of
/// the type `structure_type` (`KMIP_TYPE_*`), and `item` receives the item,
/// for the caller to free with `kmip_item_free`; the structure is only read,
/// and needed no more. The typed `kmip_<structure>_to_item` functions call
/// this.
///
/// Messages and headers use the version in the header.
/// Another structure is written as KMIP 2.1 writes it, or as the first of
/// 2.0 and 3.0 that has all its fields. A request accepts it in any of these
/// forms and sends it in the version of its connection. A field
/// that is required and absent is an error that names it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_type_to_item(
    structure_type: u32,
    structure: *const c_void,
    item: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if item.is_null() {
            // The functions of the header that add a structure to a list of
            // attributes give no place when the list is null.
            return Err(Failure::argument(
                "the place for the item, or the list of attributes to add it to, is required",
            ));
        }
        let made = dispatch(structure_type, ToItem(structure))??;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { item.write(Box::into_raw(Box::new(made))) };
        Ok(())
    })
}

/// Fills a structure with what an item says: a field of a response, an
/// attribute, an object. `structure` points to the structure of the type
/// `structure_type` (`KMIP_TYPE_*`), started from its `_INIT` macro; what
/// its fields point to is the structure's own, whatever becomes of the
/// item, until `kmip_type_free`. The typed `kmip_<structure>_from_item`
/// functions call this.
///
/// The item is read as any of the versions of KMIP writes it. The number of
/// an enumeration the library does not know is given as it is. An item that
/// has a field the structure has no place for, that lacks a required one or
/// that repeats one that cannot be is an error that names the field, and
/// the structure is left as it was: nothing the item says is lost without a
/// word, and the item can still be read with the `kmip_item_*` functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_type_from_item(
    structure_type: u32,
    item: *const kmip_item,
    structure: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        dispatch(structure_type, FromItem { item, structure })?
    })
}

/// Frees what `kmip_type_from_item` gave a structure, and overwrites the
/// secrets it had. The other fields are left as they were and must not be
/// used afterwards. Null, a structure never filled and one already freed
/// are accepted, as well as one the program filled itself: nothing of the
/// program is freed. The typed `kmip_<structure>_free` functions call this.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_type_free(structure_type: u32, structure: *mut c_void) {
    guard_void(|| {
        let _ = dispatch(structure_type, Free(structure));
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::Write as _;
    use std::{env, fs, ptr};

    use kmipkit::protocol::attributes::Attribute;
    use kmipkit::ttlv::Ttlv;

    use super::*;
    use crate::attributes::kmip_attributes;

    /// The list the tests of the bindings read.
    const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/types.txt");

    /// A value of one of the structures, and what came of taking it to C and
    /// back.
    pub(crate) struct Sample {
        /// `UsageLimits full`.
        name: &'static str,
        /// Its fields, one to a line.
        fields: &'static str,
        /// The item Rust writes.
        item: Ttlv,
        /// The item C writes of the structure Rust fills, and of the one it
        /// reads from that.
        from_c: [Ttlv; 2],
    }

    /// The item of these bytes, in hexadecimal.
    pub(crate) fn item(hex: &str) -> Ttlv {
        let digits = hex.as_bytes().chunks(2);
        let bytes: Vec<u8> = digits
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        kmipkit::ttlv::decode(&bytes).unwrap()
    }

    pub(crate) fn attribute(hex: &str) -> Attribute {
        Attribute::decode(&item(hex), Version::V2_1).unwrap()
    }

    pub(crate) fn sample<S: Typed>(
        name: &'static str,
        fields: &'static str,
        rust: &S::Rust,
    ) -> Sample {
        let given = fields
            .lines()
            .find_map(|line| line.strip_prefix("tag number "));
        let is_given = |tag: &&Tag| given == Some(&TagId::from(**tag).raw().to_string());
        let tag = *S::TAGS.iter().find(is_given).unwrap_or(&S::TAGS[0]);
        let write = |version| rust.encode(tag, version);
        let item = in_any_version(write).unwrap_or_else(|why| panic!("{name}: {why}"));
        let context = Context {
            version: Version::V2_1,
        };
        let mut owner = kmip_owner::default();
        let mut structure = S::empty();
        structure.write(rust, &mut owner, context).unwrap();
        if let Some(place) = structure.tag() {
            *place = TagId::from(tag).raw();
        }
        let to_item = |structure: &S| {
            let structure = ptr::from_ref(structure).cast();
            let made = ToItem(structure).visit::<S>();
            made.unwrap_or_else(|why| panic!("{name}: {why:?}"))
        };
        let written = to_item(&structure);
        let mut read = S::empty();
        // SAFETY: every structure starts with its size.
        unsafe {
            ptr::from_mut(&mut read)
                .cast::<usize>()
                .write(size_of::<S>())
        };
        let place = ptr::from_mut(&mut read).cast();
        let from = FromItem {
            item: &item,
            structure: place,
        };
        from.visit::<S>()
            .unwrap_or_else(|why| panic!("{name}: {why:?}"));
        let again = to_item(&read);
        Free(place).visit::<S>();
        // Freed twice is freed once.
        Free(place).visit::<S>();
        Sample {
            name,
            fields,
            item,
            from_c: [written, again],
        }
    }

    #[test]
    fn every_structure_is_the_same_in_c_as_in_rust() {
        let mut list = String::from(
            "# A value of every structure of KMIP that is a type in each language, and the\n\
             # item Rust writes of it. The fields are chosen by `cargo xtask ffi`; the bytes\n\
             # are written by `KMIPKIT_WRITE_TYPES=1 cargo test -p kmipkit-ffi --lib types`.\n\
             # The tests of every binding build each, compare the bytes and read it back.\n",
        );
        for sample in crate::samples::all() {
            assert_eq!(sample.from_c[0], sample.item, "{}, written", sample.name);
            assert_eq!(sample.from_c[1], sample.item, "{}, read", sample.name);
            let bytes = kmipkit::ttlv::encode(&sample.item).unwrap();
            let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
            let _ = write!(list, "\n[{}]\n{}= {hex}\n", sample.name, sample.fields);
        }
        if env::var_os("KMIPKIT_WRITE_TYPES").is_some() {
            fs::write(LIST, &list).unwrap();
        }
        assert_eq!(fs::read_to_string(LIST).unwrap_or_default(), list);
    }

    /// The list of the attributes, the same way.
    const ATTRIBUTES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/attributes.txt");

    #[test]
    fn every_attribute_has_a_line_and_is_read_from_its_item() {
        let mut list = String::from(
            "# A value of every attribute of KMIP: its name, that name in small letters, the kind\n\
             # of its value, that value and the item Rust writes of it, with a tab between them.\n\
             # Written as `types.txt` is. The tests of every binding add each to a list by its\n\
             # name, compare the bytes and read it back.\n",
        );
        for (line, attribute) in crate::samples::attributes() {
            let item = in_any_version(|version| attribute.encode(version)).unwrap();
            // A list a program filled with that item gives a request that attribute.
            let mut given = kmip_attributes::default();
            given.items.push(item.clone());
            let read = given.read(Version::V3_0).unwrap();
            assert!(!matches!(read[..], [Attribute::Other(_)]), "{line}");
            let (now, then) = (
                read[0].encode(Version::V3_0),
                attribute.encode(Version::V3_0),
            );
            assert_eq!(now.ok(), then.ok(), "{line}");
            let bytes = kmipkit::ttlv::encode(&item).unwrap();
            let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
            let _ = writeln!(list, "{line}\t{hex}");
        }
        if env::var_os("KMIPKIT_WRITE_TYPES").is_some() {
            fs::write(ATTRIBUTES, &list).unwrap();
        }
        assert_eq!(fs::read_to_string(ATTRIBUTES).unwrap_or_default(), list);
    }
}

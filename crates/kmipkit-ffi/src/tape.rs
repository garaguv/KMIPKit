//! The attributes of the keys of tapes, as the *Tape Library Client* profile of
//! KMIP writes them (`kmipkit::tape`, docs/tape.md): the barcode of a tape in an
//! *Alternative Name*, and its *Key Associated Data* (KAD), the bytes by which
//! its key is found, in an *Application Specific Information*. From 1.6.0 on.

use std::ffi::c_char;

use kmipkit::protocol::attributes::Attribute;
use kmipkit::tape::{self, TapeFormat};
use kmipkit::{Error, Version};

use crate::attributes::kmip_attributes;
use crate::client::place_for;
use crate::envelope::lent;
use crate::memory::{owned_text, text};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// `LIBRARY-LTO`: any format. The profile gives it no limits.
pub const KMIP_TAPE_FORMAT_LTO: u32 = 1;
/// `LIBRARY-LTO4`: at most 32 unauthenticated and 12 authenticated bytes.
pub const KMIP_TAPE_FORMAT_LTO4: u32 = 2;
/// `LIBRARY-LTO5`: at most 32 unauthenticated and 60 authenticated bytes.
pub const KMIP_TAPE_FORMAT_LTO5: u32 = 3;
/// `LIBRARY-LTO6`: at most 32 unauthenticated and 60 authenticated bytes.
pub const KMIP_TAPE_FORMAT_LTO6: u32 = 4;
/// `LIBRARY-LTO7`. The profile gives it no limits.
pub const KMIP_TAPE_FORMAT_LTO7: u32 = 5;

fn format_of(number: u32) -> Result<TapeFormat, Failure> {
    Ok(match number {
        KMIP_TAPE_FORMAT_LTO => TapeFormat::Lto,
        KMIP_TAPE_FORMAT_LTO4 => TapeFormat::Lto4,
        KMIP_TAPE_FORMAT_LTO5 => TapeFormat::Lto5,
        KMIP_TAPE_FORMAT_LTO6 => TapeFormat::Lto6,
        KMIP_TAPE_FORMAT_LTO7 => TapeFormat::Lto7,
        _ => return Err(Failure::argument("format is not one of KMIP_TAPE_FORMAT_*")),
    })
}

/// The two KADs of a tape.
///
/// # Safety
/// Each is null (with a length of 0) or as long as its length says.
unsafe fn kads<'a>(
    unauthenticated: *const u8,
    unauthenticated_len: usize,
    authenticated: *const u8,
    authenticated_len: usize,
) -> Result<(&'a [u8], &'a [u8]), Failure> {
    // SAFETY: the caller's promises.
    unsafe {
        Ok((
            lent(unauthenticated, unauthenticated_len, "unauthenticated_kad")?,
            lent(authenticated, authenticated_len, "authenticated_kad")?,
        ))
    }
}

/// What the tape has wrong is a mistake of the caller.
fn refused(error: Error) -> Failure {
    match error {
        Error::InvalidRequest(error) => Failure::detailed(&error),
        error => Failure::Library(error),
    }
}

/// Puts what `made` gives at the end of the caller's list.
///
/// # Safety
/// `attributes` is null or a list the caller owns.
unsafe fn add(
    attributes: *mut kmip_attributes,
    made: impl FnOnce() -> Result<Vec<Attribute>, Error>,
) -> Result<(), Failure> {
    // SAFETY: the caller's promise.
    let list = unsafe { attributes.as_mut() }
        .ok_or_else(|| Failure::argument("attributes is required"))?;
    // The two attributes are written the same in the three versions.
    let made = kmip_attributes::of(&made().map_err(refused)?, Version::V2_1)?;
    list.items.extend(made.items);
    Ok(())
}

/// The key identifier of a tape: its KAD as a text, two hexadecimal digits in
/// upper case for each byte, first those of the unauthenticated KAD and then
/// those of the authenticated one. It is the *Application Data* of the key.
/// `identifier` receives it, to free with `kmip_string_free`. The KMS is not
/// asked.
///
/// `format` is one of `KMIP_TAPE_FORMAT_*`. Give each KAD with the length it has
/// on the tape, not filled up to its maximum: other bytes are another key. One
/// of the two can be empty. A KAD longer than the format allows, and both
/// empty, fail with `KMIP_STATUS_INVALID_ARGUMENT`.
///
/// # Safety
/// Each KAD is null (with a length of 0) or as long as its length says;
/// `identifier` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tape_key_identifier(
    format: u32,
    unauthenticated_kad: *const u8,
    unauthenticated_kad_len: usize,
    authenticated_kad: *const u8,
    authenticated_kad_len: usize,
    identifier: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(identifier)?;
        // SAFETY: the caller's promises.
        let (unauthenticated, authenticated) = unsafe {
            kads(
                unauthenticated_kad,
                unauthenticated_kad_len,
                authenticated_kad,
                authenticated_kad_len,
            )
        }?;
        let made = tape::key_identifier(format_of(format)?, unauthenticated, authenticated)
            .map_err(refused)?;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { identifier.write(owned_text(&made)) };
        Ok(())
    })
}

/// Adds to `attributes`, the list of the *Create* or the *Register* of the key
/// of a tape, those that the profile asks for: the *Alternative Name* with the
/// `barcode`, and the *Application Specific Information* with the namespace of
/// `format` and the key identifier (`kmip_tape_key_identifier`, which says what
/// is refused; an empty `barcode` is too). The algorithm, the length, the usage
/// and a name are for the program to add.
///
/// If it fails, the list stays as it was: do not make the key without them.
///
/// # Safety
/// Each KAD is null (with a length of 0) or as long as its length says;
/// `barcode` C text; `attributes` a list the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tape_attributes_to_create(
    format: u32,
    unauthenticated_kad: *const u8,
    unauthenticated_kad_len: usize,
    authenticated_kad: *const u8,
    authenticated_kad_len: usize,
    barcode: *const c_char,
    attributes: *mut kmip_attributes,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let format = format_of(format)?;
        // SAFETY: the caller's promises.
        let (unauthenticated, authenticated) = unsafe {
            kads(
                unauthenticated_kad,
                unauthenticated_kad_len,
                authenticated_kad,
                authenticated_kad_len,
            )
        }?;
        // SAFETY: as above.
        let barcode = unsafe { text(barcode) }
            .map_err(|failure| failure.at("barcode"))?
            .ok_or_else(|| Failure::argument("barcode is required"))?;
        // SAFETY: the caller's promise.
        unsafe {
            add(attributes, || {
                tape::attributes_to_create(format, unauthenticated, authenticated, &barcode)
            })
        }
    })
}

/// Adds to `attributes`, the list of the *Locate* that finds the key of a tape,
/// the *Application Specific Information* with the namespace of `format` and the
/// key identifier (`kmip_tape_key_identifier`, which says what is refused).
/// There is no barcode in it: the profile forbids to look for the key by it,
/// since two keys can have the same.
///
/// If it fails, the list stays as it was: a *Locate* without it finds other keys.
///
/// # Safety
/// Each KAD is null (with a length of 0) or as long as its length says;
/// `attributes` a list the caller owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tape_attributes_to_locate(
    format: u32,
    unauthenticated_kad: *const u8,
    unauthenticated_kad_len: usize,
    authenticated_kad: *const u8,
    authenticated_kad_len: usize,
    attributes: *mut kmip_attributes,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let format = format_of(format)?;
        // SAFETY: the caller's promises.
        let (unauthenticated, authenticated) = unsafe {
            kads(
                unauthenticated_kad,
                unauthenticated_kad_len,
                authenticated_kad,
                authenticated_kad_len,
            )
        }?;
        // SAFETY: the caller's promise.
        unsafe {
            add(attributes, || {
                tape::attributes_to_locate(format, unauthenticated, authenticated)
            })
        }
    })
}

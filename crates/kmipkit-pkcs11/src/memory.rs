//! What the pointers and lengths of a caller lead to. With `lib.rs`, the only
//! place where one is followed: each is checked first, as far as it can be, and
//! what comes out are values of Rust.
//!
//! What is read or written is never taken to be aligned, nor kept.

#![allow(unsafe_code)]

use std::slice;

use cryptoki_sys::*;
use zeroize::Zeroizing;

/// The answer of a function of PKCS#11, or the number of its error.
pub type Rv<T = ()> = Result<T, CK_RV>;

/// A mechanism with its parameters.
pub struct Mechanism {
    pub kind: CK_MECHANISM_TYPE,
    pub parameter: Parameter,
}

/// The parameters of the mechanisms the module has.
pub enum Parameter {
    None,
    /// An IV, or bytes that no mechanism of the module takes.
    Bytes(Vec<u8>),
    Pss(CK_RSA_PKCS_PSS_PARAMS),
    Gcm {
        iv: Vec<u8>,
        additional: Vec<u8>,
        tag_bits: CK_ULONG,
    },
}

/// What a function that gives bytes has for its caller.
pub enum Output {
    /// They are at most so many: the caller asked, or gave too little room.
    Size(usize),
    Bytes(Zeroizing<Vec<u8>>),
}

/// One attribute of an object.
pub enum Attribute {
    Value(Vec<u8>),
    /// The object has it and it does not leave the KMS.
    Sensitive,
    Unknown,
}

/// `value` as a number of PKCS#11, which has 32 bits on Windows.
pub fn ulong(value: usize) -> CK_ULONG {
    CK_ULONG::try_from(value).unwrap_or(CK_ULONG::MAX)
}

/// The bytes at `data`, which may be null if there are none.
///
/// # Safety
///
/// If it is not null, `data` points to `length` bytes that nobody writes while
/// the slice lives.
pub unsafe fn bytes<'a>(data: *const CK_BYTE, length: CK_ULONG) -> Rv<&'a [u8]> {
    let length = usize::try_from(length).map_err(|_| CKR_ARGUMENTS_BAD)?;
    if length == 0 {
        return Ok(&[]);
    }
    if data.is_null() || isize::try_from(length).is_err() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null, no longer than a slice may be; the rest is the caller's.
    Ok(unsafe { slice::from_raw_parts(data, length) })
}

/// The value at `from`.
///
/// # Safety
///
/// If it is not null, `from` points to a `T`.
pub unsafe fn read<T: Copy>(from: *const T) -> Rv<T> {
    if from.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null; the rest is the caller's.
    Ok(unsafe { from.read_unaligned() })
}

/// Writes `value` at `to`.
///
/// # Safety
///
/// If it is not null, there is room for a `T` at `to`.
pub unsafe fn write<T: Copy>(to: *mut T, value: T) -> Rv {
    if to.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: not null; the rest is the caller's.
    unsafe { to.write_unaligned(value) };
    Ok(())
}

/// Reads a structure of parameters, if they are as long as one.
///
/// # Safety
///
/// As [`bytes`], for `length` bytes at `from`.
unsafe fn parameters<T: Copy>(from: *const CK_BYTE, length: usize) -> Rv<T> {
    if length != size_of::<T>() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // SAFETY: there are as many bytes as `T` has, and `T` is one of the
    // structures of PKCS#11, numbers and pointers, which any bytes make.
    unsafe { read(from.cast()) }
}

/// The mechanism at `from`.
///
/// # Safety
///
/// If it is not null, `from` points to a mechanism whose pointers, and those of
/// its parameters, are null or lead to as many bytes as it says.
pub unsafe fn mechanism(from: *const CK_MECHANISM) -> Rv<Mechanism> {
    // SAFETY: the caller's.
    let given = unsafe { read(from) }?;
    let kind = given.mechanism;
    // SAFETY: the caller's.
    let raw = unsafe { bytes(given.pParameter.cast(), given.ulParameterLen) }
        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?;
    let parameter = match kind {
        CKM_RSA_PKCS_PSS
        | CKM_SHA256_RSA_PKCS_PSS
        | CKM_SHA384_RSA_PKCS_PSS
        | CKM_SHA512_RSA_PKCS_PSS => {
            // SAFETY: `raw` was checked.
            Parameter::Pss(unsafe { parameters(raw.as_ptr(), raw.len()) }?)
        }
        CKM_AES_GCM => {
            // SAFETY: `raw` was checked.
            let gcm: CK_GCM_PARAMS = unsafe { parameters(raw.as_ptr(), raw.len()) }?;
            // SAFETY: the caller's.
            let copy = |data, length| unsafe { bytes(data, length) }.map(<[u8]>::to_vec);
            let wrong = |_| CKR_MECHANISM_PARAM_INVALID;
            Parameter::Gcm {
                iv: copy(gcm.pIv, gcm.ulIvLen).map_err(wrong)?,
                additional: copy(gcm.pAAD, gcm.ulAADLen).map_err(wrong)?,
                tag_bits: gcm.ulTagBits,
            }
        }
        _ if raw.is_empty() => Parameter::None,
        _ => Parameter::Bytes(raw.to_vec()),
    };
    Ok(Mechanism { kind, parameter })
}

/// The attributes at `from`: each its type and its value.
///
/// # Safety
///
/// If it is not null, `from` points to `count` attributes whose pointers are
/// null or lead to as many bytes as they say.
pub unsafe fn template(
    from: *const CK_ATTRIBUTE,
    count: CK_ULONG,
) -> Rv<Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>> {
    let count = attributes(from, count)?;
    let mut all = Vec::new();
    for index in 0..count {
        // SAFETY: one of the `count` there are.
        let one = unsafe { read(from.add(index)) }?;
        // SAFETY: the caller's.
        let value = unsafe { bytes(one.pValue.cast(), one.ulValueLen) }
            .map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
        all.push((one.type_, value.to_vec()));
    }
    Ok(all)
}

/// How many attributes there are at `from`, if there can be so many.
fn attributes(from: *const CK_ATTRIBUTE, count: CK_ULONG) -> Rv<usize> {
    let count = usize::try_from(count).map_err(|_| CKR_ARGUMENTS_BAD)?;
    let fits = count
        .checked_mul(size_of::<CK_ATTRIBUTE>())
        .is_some_and(|size| isize::try_from(size).is_ok());
    if !fits || (from.is_null() && count > 0) {
        return Err(CKR_ARGUMENTS_BAD);
    }
    Ok(count)
}

/// Writes in each attribute at `to` its value, which `value` gives, as
/// `C_GetAttributeValue` does: all are looked at, and the first error is told.
///
/// # Safety
///
/// If it is not null, `to` points to `count` attributes whose pointers are null
/// or have room for as many bytes as they say.
pub unsafe fn fill(
    to: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
    value: impl Fn(CK_ATTRIBUTE_TYPE) -> Attribute,
) -> Rv {
    let count = attributes(to, count)?;
    let mut answer = Ok(());
    for index in 0..count {
        // SAFETY: one of the `count` there are.
        let place = unsafe { to.add(index) };
        // SAFETY: the same.
        let mut one = unsafe { read(place) }?;
        let failed = match value(one.type_) {
            Attribute::Value(value) if one.pValue.is_null() => {
                one.ulValueLen = ulong(value.len());
                None
            }
            // No length, which is what a call before may have left there, is no
            // room, and not all there is.
            Attribute::Value(value)
                if one.ulValueLen != CK_UNAVAILABLE_INFORMATION
                    && ulong(value.len()) <= one.ulValueLen =>
            {
                // SAFETY: not null, and with room for more than this.
                unsafe {
                    std::ptr::copy(value.as_ptr(), one.pValue.cast::<u8>(), value.len());
                }
                one.ulValueLen = ulong(value.len());
                None
            }
            Attribute::Value(_) => Some(CKR_BUFFER_TOO_SMALL),
            Attribute::Sensitive => Some(CKR_ATTRIBUTE_SENSITIVE),
            Attribute::Unknown => Some(CKR_ATTRIBUTE_TYPE_INVALID),
        };
        if let Some(failed) = failed {
            one.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            answer = answer.and(Err(failed));
        }
        // SAFETY: where it was read from.
        unsafe { write(place, one) }?;
    }
    answer
}

/// Gives the caller bytes, in the two calls of PKCS#11: with `to` null it is
/// told how many there may be; with less room than they need, the same and
/// `CKR_BUFFER_TOO_SMALL`. `make` is given the room there is, `None` if it is
/// only asked.
///
/// # Safety
///
/// If they are not null, `length` points to a number, and `to` has room for as
/// many bytes as it says.
pub unsafe fn output(
    to: *mut CK_BYTE,
    length: *mut CK_ULONG,
    make: impl FnOnce(Option<usize>) -> Rv<Output>,
) -> Rv {
    // SAFETY: the caller's.
    let given = unsafe { read(length) }?;
    let room = (!to.is_null()).then(|| usize::try_from(given).unwrap_or(usize::MAX));
    let bytes = match make(room)? {
        Output::Bytes(bytes) => bytes,
        Output::Size(size) => {
            // SAFETY: read from there before.
            unsafe { write(length, ulong(size)) }?;
            return match room {
                None => Ok(()),
                Some(_) => Err(CKR_BUFFER_TOO_SMALL),
            };
        }
    };
    // SAFETY: read from there before.
    unsafe { write(length, ulong(bytes.len())) }?;
    match room {
        Some(room) if room >= bytes.len() => {
            // SAFETY: not null, and with room for them.
            unsafe { std::ptr::copy(bytes.as_ptr(), to, bytes.len()) };
            Ok(())
        }
        Some(_) => Err(CKR_BUFFER_TOO_SMALL),
        None => Ok(()),
    }
}

/// Writes `length` bytes at `to`, which `make` gives a few at a time.
///
/// # Safety
///
/// If it is not null, `to` has room for `length` bytes.
pub unsafe fn fill_bytes(to: *mut CK_BYTE, length: CK_ULONG, make: impl Fn(&mut [u8]) -> Rv) -> Rv {
    let length = usize::try_from(length).map_err(|_| CKR_ARGUMENTS_BAD)?;
    if (to.is_null() && length > 0) || isize::try_from(length).is_err() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let mut some = Zeroizing::new([0; 256]);
    for start in (0..length).step_by(some.len()) {
        let some = &mut some[..(length - start).min(256)];
        make(some)?;
        // SAFETY: not null, and `some` ends where the room does or before.
        unsafe { std::ptr::copy(some.as_ptr(), to.add(start), some.len()) };
    }
    Ok(())
}

/// Gives the caller a list of numbers, in the same two calls. The count is of
/// elements.
///
/// # Safety
///
/// If they are not null, `count` points to a number, and `to` has room for as
/// many elements as it says.
pub unsafe fn list(to: *mut CK_ULONG, count: *mut CK_ULONG, all: &[CK_ULONG]) -> Rv {
    // SAFETY: the caller's.
    let room = unsafe { read(count) }?;
    // SAFETY: read from there before.
    unsafe { write(count, ulong(all.len())) }?;
    if to.is_null() {
        return Ok(());
    }
    if room < ulong(all.len()) {
        return Err(CKR_BUFFER_TOO_SMALL);
    }
    for (index, one) in all.iter().enumerate() {
        // SAFETY: there is room for all.
        unsafe { write(to.add(index), *one) }?;
    }
    Ok(())
}

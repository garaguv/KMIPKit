//! What crosses the boundary: the plain C types of the header, how what C
//! gives is read, and who owns what the library gives back.
//!
//! The rule is one (kmipkit.h): what the caller gives is only read during
//! the call; what the library gives belongs to an object the caller frees.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::status::{Failure, guard_void};

/// Bytes: a pointer and how many. A null pointer means "none", which is
/// not the same as empty.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_bytes {
    /// The first byte, or null.
    pub data: *const u8,
    /// How many bytes.
    pub len: usize,
}

impl kmip_bytes {
    /// No bytes at all.
    pub const NONE: kmip_bytes = kmip_bytes {
        data: ptr::null(),
        len: 0,
    };

    /// No bytes, which is not "none": a pointer to something real. Rust's
    /// own pointer for an empty slice is an address nothing lives at, which
    /// a language whose collector looks at every pointer (Go) takes for a
    /// corrupted one.
    pub(crate) const EMPTY: kmip_bytes = kmip_bytes { data: &0, len: 0 };

    /// The bytes of `bytes`, which must outlive the use of the result.
    pub(crate) fn of(bytes: &[u8]) -> kmip_bytes {
        if bytes.is_empty() {
            return kmip_bytes::EMPTY;
        }
        kmip_bytes {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// The bytes where they are, not copied; `None` if the pointer is null.
    /// Bytes that are counted and point to none are a mistake of the caller, as
    /// in a list ([`kmip_list::values`]), and not bytes that were not given.
    ///
    /// # Safety
    /// `data` is null or points to `len` readable bytes, which outlive `'a`.
    pub(crate) unsafe fn lent<'a>(&self) -> Result<Option<&'a [u8]>, Failure> {
        if self.data.is_null() {
            return match self.len {
                0 => Ok(None),
                len => Err(Failure::argument(format!(
                    "it says it has {len} bytes and its pointer is null"
                ))),
            };
        }
        // SAFETY: the caller's promise.
        unsafe { in_a_row(self.data, self.len) }.map(Some)
    }

    /// A copy of the bytes; `None` if the pointer is null.
    ///
    /// # Safety
    /// `data` is null or points to `len` readable bytes.
    pub(crate) unsafe fn read(&self) -> Result<Option<Vec<u8>>, Failure> {
        // SAFETY: the caller's promise.
        Ok(unsafe { self.lent() }?.map(<[u8]>::to_vec))
    }

    /// A copy of bytes that may be secret (a private key, a request that
    /// carries one), erased when dropped on every path; `None` if the
    /// pointer is null. Taking the `Vec` out of it (`std::mem::take`) moves
    /// it without a copy.
    ///
    /// # Safety
    /// As [`kmip_bytes::read`].
    pub(crate) unsafe fn secret(&self) -> Result<Option<Zeroizing<Vec<u8>>>, Failure> {
        // SAFETY: the caller's promise.
        Ok(unsafe { self.read() }?.map(Zeroizing::new))
    }
}

/// Bytes the library allocated and the caller frees (`kmip_buffer_free`).
/// The caller starts it with `KMIP_BUFFER_INIT`.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_buffer {
    /// `sizeof(kmip_buffer)`: set by `KMIP_BUFFER_INIT`. The library writes
    /// only the fields that fit in it.
    pub size: usize,
    /// The first byte, or null.
    pub data: *mut u8,
    /// How many bytes.
    pub len: usize,
}

impl kmip_buffer {
    /// What the library must be able to write: up to `len`. A field added
    /// after it is not asked of a program with an older header.
    const MINIMUM: usize = std::mem::offset_of!(kmip_buffer, len) + size_of::<usize>();

    /// A buffer with nothing in it.
    pub(crate) const EMPTY: kmip_buffer = kmip_buffer {
        size: size_of::<kmip_buffer>(),
        data: ptr::null_mut(),
        len: 0,
    };

    /// No bytes are a null pointer (see [`kmip_bytes::EMPTY`]). Otherwise
    /// `bytes` is copied if it has room to spare: to give that room back may
    /// move what it holds, and leave the first copy behind without erasing it.
    pub(crate) fn new(bytes: Vec<u8>) -> kmip_buffer {
        if bytes.is_empty() {
            return kmip_buffer::EMPTY;
        }
        let bytes = if bytes.len() == bytes.capacity() {
            bytes.into_boxed_slice()
        } else {
            Box::from(Zeroizing::new(bytes).as_slice())
        };
        let bytes = Box::into_raw(bytes);
        kmip_buffer {
            size: size_of::<kmip_buffer>(),
            data: bytes.cast(),
            len: bytes.len(),
        }
    }

    /// Whether [`kmip_buffer::give`] can write to `out`: for a call that asks
    /// the server first, and could not give what it did back.
    ///
    /// # Safety
    /// As for [`kmip_buffer::give`].
    pub(crate) unsafe fn check(out: *const kmip_buffer) -> Result<(), Failure> {
        // SAFETY: the caller's promise.
        unsafe { check_size(out, kmip_buffer::MINIMUM) }.map(drop)
    }

    /// Gives `bytes` to the caller's buffer `out`, which must have room for
    /// a pointer and a length ([`check`](Self::check)); if it has not, the
    /// bytes are erased and nothing is written.
    ///
    /// # Safety
    /// `out` is null or a `kmip_buffer` of the caller with at least `size`
    /// writable bytes.
    pub(crate) unsafe fn give(out: *mut kmip_buffer, bytes: Vec<u8>) -> Result<(), Failure> {
        // SAFETY: the caller's promise.
        if let Err(failure) = unsafe { kmip_buffer::check(out) } {
            drop(Zeroizing::new(bytes));
            return Err(failure);
        }
        let buffer = kmip_buffer::new(bytes);
        // SAFETY: checked above: the caller's structure has room for it.
        unsafe { write_sized(out, &buffer) }
    }
}

/// Frees a buffer the library filled, erasing it first, and empties the
/// structure. Null, a structure never filled and one whose `size` is not
/// set are accepted.
///
/// # Safety
/// `buffer` is null or a buffer this library filled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_buffer_free(buffer: *mut kmip_buffer) {
    guard_void(|| {
        // SAFETY: null or a buffer of the caller, which starts with its size.
        let Ok(held) = (unsafe { sized_known(buffer) }) else {
            return;
        };
        // The library fills only a buffer with room for this.
        if held.size < kmip_buffer::MINIMUM {
            return;
        }
        if !held.data.is_null() {
            let bytes = ptr::slice_from_raw_parts_mut(held.data, held.len);
            // SAFETY: made by `kmip_buffer::new` and not freed yet.
            drop(Zeroizing::new(unsafe { Box::from_raw(bytes) }.into_vec()));
        }
        // SAFETY: as above; its size was just read.
        let _ = unsafe { write_sized(buffer, &kmip_buffer::EMPTY) };
    })
}

/// Frees text the library returned as `char *`, and erases it: it may be a
/// password (`kmip_item_copy_text`). Null is accepted.
///
/// # Safety
/// `text` is null or text this library returned for the caller to free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_string_free(text: *mut c_char) {
    guard_void(|| {
        if !text.is_null() {
            // SAFETY: made by `CString::into_raw` in `owned_text`.
            let text = unsafe { CString::from_raw(text) };
            drop(Zeroizing::new(text.into_bytes_with_nul()));
        }
    })
}

/// Text for the caller to free with `kmip_string_free`.
pub(crate) fn owned_text(text: &str) -> *mut c_char {
    c_string(text).into_raw()
}

/// `text` as C text. A zero byte, which C cannot hold, is U+FFFD: cut there,
/// the rest would be lost. Not for an identifier, which would then name
/// another object (`convert::put::id` refuses it).
pub(crate) fn c_string(text: &str) -> CString {
    CString::from_vec_with_nul(c_bytes(text)).expect("the only zero byte is the last")
}

/// The bytes of [`c_string`], in the exact room: to grow, or to shrink, would
/// leave a copy of a secret behind.
fn c_bytes(text: &str) -> Vec<u8> {
    let zeros = text.bytes().filter(|byte| *byte == 0).count();
    let mut bytes = Vec::with_capacity(text.len() + 2 * zeros + 1);
    for (at, part) in text.split('\0').enumerate() {
        if at > 0 {
            bytes.extend_from_slice(char::REPLACEMENT_CHARACTER.to_string().as_bytes());
        }
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// C text that lives as long as the program, for names the library knows.
pub(crate) fn static_text(text: &'static str) -> *const c_char {
    static TEXTS: OnceLock<Mutex<HashMap<&'static str, &'static CStr>>> = OnceLock::new();
    let mut texts = TEXTS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // The map holds references to text leaked once: when it grows, it moves
    // the references, never the text they point to, nor anything that owns
    // it (moving a `CString` would invalidate the pointers taken from it).
    texts
        .entry(text)
        .or_insert_with(|| leaked_text(text))
        .as_ptr()
}

/// `text` as C text that is never freed.
pub(crate) fn leaked_text(text: &str) -> &'static CStr {
    Box::leak(c_string(text).into_boxed_c_str())
}

/// Reads C text; `None` if the pointer is null.
///
/// # Safety
/// `text` is null or points to text that ends with a zero byte.
pub(crate) unsafe fn text(text: *const c_char) -> Result<Option<String>, Failure> {
    if text.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller's promise.
    let text = unsafe { CStr::from_ptr(text) };
    match text.to_str() {
        Ok(text) => Ok(Some(text.to_string())),
        Err(_) => Err(Failure::argument("the text is not UTF-8")),
    }
}

/// Reads a list of C text; a null one in it is a mistake.
///
/// # Safety
/// `list` points to that many pointers, each as in [`text`].
pub(crate) unsafe fn texts(list: &kmip_list<*const c_char>) -> Result<Vec<String>, Failure> {
    // SAFETY: the caller's promise.
    let texts = unsafe { list.values() }?.iter().map(|given| {
        // SAFETY: the caller's promise.
        unsafe { text(*given) }?.ok_or_else(|| Failure::argument("a text of the list is null"))
    });
    texts.collect()
}

/// A reason in C text, whatever its encoding: what is not UTF-8 is replaced,
/// so that the reason is not lost. `None` if the pointer is null.
///
/// # Safety
/// As [`text`].
pub(crate) unsafe fn reason(text: *const c_char) -> Option<String> {
    // SAFETY: the caller's promise.
    (!text.is_null()).then(|| {
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    })
}

/// Reads C text that must be there.
///
/// # Safety
/// As [`text`].
pub(crate) unsafe fn required_text(pointer: *const c_char) -> Result<String, Failure> {
    // SAFETY: the caller's promise.
    unsafe { text(pointer) }?.ok_or_else(|| Failure::argument("the text is required"))
}

/// Several values in a row: a pointer and how many.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_list<T> {
    /// The first value, or null.
    pub items: *const T,
    /// How many values.
    pub count: usize,
}

impl<T> Clone for kmip_list<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for kmip_list<T> {}

impl<T> kmip_list<T> {
    /// No values, and not even an empty list.
    pub const NONE: kmip_list<T> = kmip_list {
        items: ptr::null(),
        count: 0,
    };

    /// `values` where they are, which must outlive the use of the result.
    /// No values are a null pointer: Rust's own pointer for an empty slice is
    /// an address nothing lives at (see [`kmip_bytes::EMPTY`]).
    pub(crate) fn of(values: &[T]) -> kmip_list<T> {
        if values.is_empty() {
            return kmip_list::NONE;
        }
        kmip_list {
            items: values.as_ptr(),
            count: values.len(),
        }
    }

    /// Whether the pointer is null.
    pub(crate) fn is_none(&self) -> bool {
        self.items.is_null()
    }

    /// The values. A list that counts some and points to none is a mistake
    /// of the caller, not an empty list: what it meant to give would be
    /// left out without a word.
    ///
    /// # Safety
    /// `items` is null or points to `count` values.
    pub(crate) unsafe fn values(&self) -> Result<&[T], Failure> {
        // SAFETY: the caller's promise.
        unsafe { in_a_row(self.items, self.count) }
    }
}

/// `count` values of the caller, once it is known that they can be there: Rust
/// takes no slice of a null pointer, nor of more bytes than `isize` says.
///
/// # Safety
/// `items` is null or points to `count` values, which outlive `'a`.
unsafe fn in_a_row<'a, T>(items: *const T, count: usize) -> Result<&'a [T], Failure> {
    if count == 0 {
        return Ok(&[]);
    }
    if items.is_null() {
        return Err(no_items(count));
    }
    fits(count, size_of::<T>())?;
    // SAFETY: the caller's promise.
    Ok(unsafe { std::slice::from_raw_parts(items, count) })
}

/// Refuses a count of elements that no memory has.
fn fits(count: usize, stride: usize) -> Result<(), Failure> {
    match stride.checked_mul(count) {
        Some(bytes) if bytes <= isize::MAX as usize => Ok(()),
        _ => Err(Failure::argument(format!(
            "a list of {count} elements of {stride} bytes cannot be in memory"
        ))),
    }
}

/// The failure of a list of the caller with a count and a null pointer.
fn no_items(count: usize) -> Failure {
    Failure::argument(format!(
        "the list says it has {count} items and its pointer is null"
    ))
}

/// What a result of the library points into: everything it allocated to
/// fill a C structure, freed together. What may hold a secret is erased.
#[derive(Default)]
pub struct kmip_owner {
    kept: Vec<Box<dyn Any>>,
}

impl kmip_owner {
    /// Keeps `value` until the owner is freed and says where it is.
    pub(crate) fn keep<T: 'static>(&mut self, value: T) -> *const T {
        // In a Vec: to move a Box would invalidate the pointers to what it has.
        let value = vec![value];
        let pointer = value.as_ptr();
        self.kept.push(Box::new(value));
        pointer
    }

    /// Keeps a copy of `text` as C text, as [`c_string`] makes it.
    pub(crate) fn text(&mut self, text: &str) -> *const c_char {
        let bytes = Zeroizing::new(c_bytes(text));
        let pointer = bytes.as_ptr();
        self.kept.push(Box::new(bytes));
        pointer.cast()
    }

    /// Keeps a copy of `bytes`.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> kmip_bytes {
        // An empty Vec has no allocation: keep one byte so that the pointer
        // is not mistaken for "none".
        let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len().max(1)));
        copy.extend_from_slice(bytes);
        let kept = kmip_bytes {
            data: copy.as_ptr(),
            len: copy.len(),
        };
        self.kept.push(Box::new(copy));
        kept
    }

    /// Keeps `values` as a list. An empty one still has a pointer.
    pub(crate) fn list<T: 'static>(&mut self, values: Vec<T>) -> kmip_list<T> {
        let mut values = values;
        values.reserve(1);
        let list = kmip_list {
            items: values.as_ptr(),
            count: values.len(),
        };
        self.kept.push(Box::new(values));
        list
    }
}

/// Checks that a structure of the caller that starts with its size has at
/// least `minimum` bytes: those the library needs to write anything in it.
/// A size that is not set (0, as `{0}` leaves it) is the error of the
/// structures the caller fills; one too small to hold what the library must
/// give (the owner of a response) is the same error.
///
/// # Safety
/// `pointer` is null or points to a structure whose first field is its
/// size.
pub(crate) unsafe fn check_size<T>(pointer: *const T, minimum: usize) -> Result<usize, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument("the structure is required"));
    }
    // SAFETY: the first field of every such structure is a `usize`.
    let size = unsafe { pointer.cast::<usize>().read_unaligned() };
    if size < size_of::<usize>() {
        return Err(Failure::argument(
            "the size field of the structure is not set: start from its _INIT macro",
        ));
    }
    if size < minimum {
        return Err(Failure::argument(format!(
            "the structure is {size} bytes, too small for what the library writes in it \
             ({minimum}): start from its _INIT macro"
        )));
    }
    Ok(size)
}

/// Fills a structure of the caller that starts with its size: as much of
/// `value` as the caller's structure has room for, after the size, which is
/// left as the caller set it. A caller with an older (shorter) header gets
/// the fields it knows, and nothing is written past its structure; one with
/// a newer header keeps what it set in the fields this library does not
/// have (zero, from its _INIT macro).
///
/// # Safety
/// `pointer` points to a structure whose first field is its size, with at
/// least that many writable bytes.
pub(crate) unsafe fn write_sized<T>(pointer: *mut T, value: &T) -> Result<(), Failure> {
    // SAFETY: the caller's promise.
    let size = unsafe { check_size(pointer, size_of::<usize>()) }?;
    let start = size_of::<usize>();
    let end = size.min(size_of::<T>());
    // SAFETY: both have at least `end` bytes and do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            ptr::from_ref(value).cast::<u8>().add(start),
            pointer.cast::<u8>().add(start),
            end - start,
        );
    }
    Ok(())
}

/// The elements of a list of the caller whose elements start with their
/// size (`kmip_vendor`): the program's array steps by `sizeof` the element
/// as its header has it, which each element's `size` says. Every element
/// is read as [`sized`] reads one; they must all have the same size.
///
/// # Safety
/// `list.items` is null or points to `list.count` elements of the
/// program's own size, each starting with its size.
pub(crate) unsafe fn sized_values<T>(list: &kmip_list<T>) -> Result<Vec<T>, Failure> {
    if list.count == 0 {
        return Ok(Vec::new());
    }
    if list.items.is_null() {
        return Err(no_items(list.count));
    }
    // SAFETY: the first field of every element is a `usize`.
    let stride = unsafe { list.items.cast::<usize>().read_unaligned() };
    // Checked before anything is reserved or stepped over: a size that was
    // never set, or that is not a size, is refused here.
    if stride < size_of::<usize>() {
        return Err(Failure::argument(
            "the size field of the first element of the list is not set: start each from its \
             _INIT macro",
        ));
    }
    fits(list.count, stride)?;
    // Grown as elements are read: `count` is the caller's word, not yet
    // checked against what is there.
    let mut values = Vec::new();
    for index in 0..list.count {
        // SAFETY: the caller's promise: `count` elements of `stride` bytes;
        // `index * stride` was checked above not to overflow.
        let element = unsafe { list.items.cast::<u8>().add(index * stride) }.cast::<T>();
        // SAFETY: as above.
        let size = unsafe { element.cast::<usize>().read_unaligned() };
        if size != stride {
            return Err(Failure::argument(format!(
                "element {index} of the list has the size {size}, the first {stride}: \
                 start each from its _INIT macro"
            )));
        }
        // SAFETY: an element of the caller that starts with its size.
        values.push(unsafe { sized(element) }?);
    }
    Ok(values)
}

/// Reads a structure the caller declared with an older (shorter) or newer
/// (longer) header: `size`, its first field, says how much of it there is.
/// What the caller's structure does not have is zero, which in every
/// structure of the ABI means "not given". What this library does not know
/// must be zero too: a setting the program gave is never ignored (decision
/// 0023).
///
/// # Safety
/// `pointer` points to a structure whose first field is its size, with at
/// least that many readable bytes, and `T` is valid when all its bytes are
/// zero.
pub(crate) unsafe fn sized<T>(pointer: *const T) -> Result<T, Failure> {
    // SAFETY: the caller's promise.
    let value = unsafe { sized_known(pointer) }?;
    let known = size_of::<T>();
    // SAFETY: read above; not null.
    let size = unsafe { pointer.cast::<usize>().read_unaligned() };
    if size > MAX_STRUCTURE {
        return Err(Failure::argument(
            "the size field of the structure is not a size: start from its _INIT macro",
        ));
    }
    // SAFETY: the caller's promise: `size` readable bytes.
    if (known..size).any(|at| unsafe { pointer.cast::<u8>().add(at).read() } != 0) {
        return Err(Failure::argument(format!(
            "the structure sets a field this library does not know (it has {size} bytes, and \
             the library knows {known}): the program is made for a kmipkit_c newer than this \
             one, {}",
            env!("CARGO_PKG_VERSION")
        )));
    }
    Ok(value)
}

/// More than any structure of the ABI has: a size above it was never set.
const MAX_STRUCTURE: usize = 1 << 16;

/// As [`sized`], for a structure in which what this library does not know is
/// no setting it would ignore: one the library filled, or a table of
/// functions, of which it calls those it knows.
///
/// # Safety
/// As [`sized`].
pub(crate) unsafe fn sized_known<T>(pointer: *const T) -> Result<T, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument("the structure is required"));
    }
    // SAFETY: the first field of every such structure is a `usize`.
    let size = unsafe { pointer.cast::<usize>().read_unaligned() };
    if size < size_of::<usize>() {
        return Err(Failure::argument(
            "the size field of the structure is not set: start from its _INIT macro",
        ));
    }
    // The size of any version of a structure of the ABI: none ends inside a pointer.
    if !size.is_multiple_of(size_of::<usize>()) {
        return Err(Failure::argument(
            "the size field of the structure is not a size: start from its _INIT macro",
        ));
    }
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    // SAFETY: both have at least this many bytes and do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            pointer.cast::<u8>(),
            value.as_mut_ptr().cast::<u8>(),
            size.min(size_of::<T>()),
        );
        Ok(value.assume_init())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Under Miri (`cargo +nightly miri test -p kmipkit-ffi --lib kept`), also
    /// that nothing that owns a value moved after its pointer was taken.
    #[test]
    fn what_is_kept_stays_where_it_is() {
        let mut owner = kmip_owner::default();
        let numbers: Vec<_> = (0..100u32).map(|number| owner.keep(number)).collect();
        let text = owner.text("text");
        let owner = Box::new(owner);
        for (number, pointer) in numbers.into_iter().enumerate() {
            // SAFETY: the owner is alive.
            assert_eq!(unsafe { *pointer }, number as u32);
        }
        // SAFETY: as above.
        assert_eq!(unsafe { CStr::from_ptr(text) }, c"text");
        drop(owner);
    }

    #[test]
    fn a_field_this_library_does_not_know_is_refused_if_it_is_set() {
        #[repr(C)]
        struct Known {
            size: usize,
            given: usize,
        }
        // The same structure in a later header, with a field more.
        let mut later = [size_of::<[usize; 3]>(), 7, 0];
        // SAFETY: as many bytes as its size says.
        let read = |later: &[usize; 3]| unsafe { sized(later.as_ptr().cast::<Known>()) };
        assert_eq!(read(&later).unwrap().given, 7);
        later[2] = 1 << (usize::BITS - 1);
        let why = format!("{:?}", read(&later).err());
        assert!(why.contains("does not know"), "{why}");
        // SAFETY: the same.
        let known = unsafe { sized_known(later.as_ptr().cast::<Known>()) };
        assert_eq!(known.unwrap().given, 7);
        // Of an older header, what follows its size is not read.
        later[0] = size_of::<[usize; 1]>();
        assert_eq!(read(&later).unwrap().given, 0);
        later[0] = usize::MAX;
        let why = format!("{:?}", read(&later).err());
        assert!(why.contains("_INIT"), "{why}");
    }

    #[test]
    fn a_list_with_a_count_and_no_items_is_refused() {
        let nothing = kmip_list::<u32> {
            items: ptr::null(),
            count: 2,
        };
        // SAFETY (each): null, or as many as the count says.
        let why = format!("{:?}", unsafe { nothing.values() }.err());
        assert!(why.contains("its pointer is null"), "{why}");
        let why = format!("{:?}", unsafe { sized_values(&nothing) }.err());
        assert!(why.contains("its pointer is null"), "{why}");
        // No items at all, with a pointer or without, is an empty list.
        assert!(
            unsafe { kmip_list::<u32>::NONE.values() }
                .unwrap()
                .is_empty()
        );
        let empty = kmip_list {
            items: &7,
            count: 0,
        };
        assert!(unsafe { empty.values() }.unwrap().is_empty());
        // More than any memory has.
        let endless = kmip_list {
            items: &7,
            count: usize::MAX / 2,
        };
        let why = format!("{:?}", unsafe { endless.values() }.err());
        assert!(why.contains("cannot be in memory"), "{why}");
        // Bytes, the same; and none at all are not given.
        let bytes = |data, len| unsafe { kmip_bytes { data, len }.lent() };
        let why = format!("{:?}", bytes(ptr::null(), 2).err());
        assert!(why.contains("its pointer is null"), "{why}");
        let why = format!("{:?}", bytes(&7, usize::MAX).err());
        assert!(why.contains("cannot be in memory"), "{why}");
        assert_eq!(bytes(ptr::null(), 0).unwrap(), None);
        assert_eq!(bytes(&7, 0).unwrap(), Some(&[][..]));
        let two = kmip_list::of(&[7, 8]);
        assert_eq!(unsafe { two.values() }.unwrap(), [7, 8]);
        assert!(kmip_list::<u32>::of(&[]).is_none());
    }

    #[test]
    fn a_zero_byte_does_not_end_a_text() {
        let mut owner = kmip_owner::default();
        for (given, read) in [("a\0\0b\0", c"a\u{fffd}\u{fffd}b\u{fffd}"), ("", c"")] {
            // SAFETY: the owner is alive.
            assert_eq!(unsafe { CStr::from_ptr(owner.text(given)) }, read);
            assert_eq!(&*c_string(given), read);
            // No room to give back, which would move the text and leave a copy.
            let bytes = c_bytes(given);
            assert_eq!(bytes.len(), bytes.capacity());
        }
    }

    #[test]
    fn a_buffer_has_the_bytes_with_room_to_spare_or_not() {
        assert!(kmip_buffer::new(Vec::new()).data.is_null());
        for spare in [0, 100] {
            let mut bytes = Vec::with_capacity(3 + spare);
            bytes.extend_from_slice(b"abc");
            let mut buffer = kmip_buffer::new(bytes);
            // SAFETY: the buffer just made, freed once.
            unsafe {
                assert_eq!(std::slice::from_raw_parts(buffer.data, buffer.len), b"abc");
                kmip_buffer_free(&mut buffer);
            }
            assert!(buffer.data.is_null());
        }
    }
}

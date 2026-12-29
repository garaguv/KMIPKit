//! The module as a provider of OpenSSL: a program whose OpenSSL names this file
//! in its configuration loads it through `OSSL_provider_init`. It reads a PEM
//! file that has the address of a key, and signs with that key.
//!
//! The types and the numbers are those of `openssl/core.h`,
//! `openssl/core_dispatch.h` and `openssl/core_names.h`, which are the same in
//! every OpenSSL from 3.0 on. Nothing of the OpenSSL inside the module is given
//! to the one that loads it, nor the other way: only these tables, numbers and
//! bytes cross.
//!
//! This file is what OpenSSL calls and what its pointers lead to. No panic goes
//! through it. What it does is safe code: `file.rs` reads the file, and `key.rs`
//! finds the key and signs, as the functions of PKCS#11 do. Why it is as it is:
//! `docs/decisions/0064-openssl-provider.md`.

#![allow(unsafe_code)]

mod file;
mod key;

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::mem::{self, transmute};
use std::ptr;
use std::sync::Arc;

use self::key::{Key, Kind, Setting, Signing, Value};

/// `OSSL_DISPATCH`: a function and its number.
#[repr(C)]
pub struct Dispatch {
    id: c_int,
    function: Function,
}

type Function = Option<unsafe extern "C" fn()>;

/// `OSSL_ALGORITHM`: the names of an algorithm and its functions.
#[repr(C)]
struct Algorithm {
    names: *const c_char,
    properties: *const c_char,
    functions: *const Dispatch,
    description: *const c_char,
}

/// `OSSL_PARAM`: a value with a name, asked for or given.
#[repr(C)]
struct Param {
    key: *const c_char,
    kind: c_uint,
    data: *mut c_void,
    size: usize,
    returned: usize,
}

/// `OSSL_CALLBACK`.
type Callback = unsafe extern "C" fn(*const Param, *mut c_void) -> c_int;

/// A table that never changes, which OpenSSL reads from any thread.
#[repr(transparent)]
struct Shared<T>(T);
// SAFETY: what is inside is never written, and its pointers lead to constants.
unsafe impl<T> Sync for Shared<T> {}

/// A function of a table, as `OSSL_DISPATCH` holds them all.
macro_rules! entry {
    ($id:expr, $function:expr, fn($($argument:ty),* $(,)?) $(-> $result:ty)?) => {
        Dispatch {
            id: $id,
            // SAFETY: OpenSSL calls it with the type its number says.
            function: Some(unsafe {
                transmute::<unsafe extern "C" fn($($argument),*) $(-> $result)?, unsafe extern "C" fn()>($function)
            }),
        }
    };
}

const END: Dispatch = Dispatch {
    id: 0,
    function: None,
};

const fn algorithm(
    names: &'static CStr,
    properties: &'static CStr,
    functions: &'static [Dispatch],
) -> Algorithm {
    Algorithm {
        names: names.as_ptr(),
        properties: properties.as_ptr(),
        functions: functions.as_ptr(),
        description: c"a key of a KMIP server".as_ptr(),
    }
}

const NO_ALGORITHM: Algorithm = Algorithm {
    names: ptr::null(),
    properties: ptr::null(),
    functions: ptr::null(),
    description: ptr::null(),
};

// The types of `OSSL_PARAM`.
const INTEGER: c_uint = 1;
const NATURAL: c_uint = 2;
const TEXT: c_uint = 4;
const BYTES: c_uint = 5;
const TEXT_POINTER: c_uint = 6;
const BYTES_POINTER: c_uint = 7;
/// `OSSL_PARAM_UNMODIFIED`.
const UNMODIFIED: usize = usize::MAX;

/// That a value of that name and type can be asked for, or given.
const fn known(key: &'static CStr, kind: c_uint) -> Param {
    Param {
        key: key.as_ptr(),
        kind,
        data: ptr::null_mut(),
        size: 0,
        returned: UNMODIFIED,
    }
}

const LAST: Param = Param {
    key: ptr::null(),
    kind: 0,
    data: ptr::null_mut(),
    size: 0,
    returned: 0,
};

const OP_KEYMGMT: c_int = 10;
const OP_SIGNATURE: c_int = 12;
const OP_DECODER: c_int = 21;

const SELECT_PRIVATE: c_int = 1;

static PROVIDER: Shared<[Dispatch; 5]> = Shared([
    entry!(1024, teardown, fn(*mut c_void)),
    entry!(1026, provider_params, fn(*mut c_void, *mut Param) -> c_int),
    entry!(
        1027,
        query,
        fn(*mut c_void, c_int, *mut c_int) -> *const Algorithm
    ),
    entry!(1029, reasons, fn(*mut c_void) -> *const Reason),
    END,
]);

macro_rules! key_management {
    ($rsa:expr) => {
        [
            entry!(1, key_new, fn(*mut c_void) -> *mut c_void),
            entry!(8, key_load, fn(*const c_void, usize) -> *mut c_void),
            entry!(10, key_free, fn(*mut c_void)),
            entry!(11, key_params, fn(*mut c_void, *mut Param) -> c_int),
            entry!(12, key_known::<$rsa>, fn(*mut c_void) -> *const Param),
            entry!(20, key_operation::<$rsa>, fn(c_int) -> *const c_char),
            entry!(21, key_has, fn(*const c_void, c_int) -> c_int),
            entry!(
                23,
                key_match,
                fn(*const c_void, *const c_void, c_int) -> c_int
            ),
            entry!(
                42,
                key_export,
                fn(*mut c_void, c_int, Option<Callback>, *mut c_void) -> c_int
            ),
            entry!(43, key_exported::<$rsa>, fn(c_int) -> *const Param),
            entry!(44, key_dup, fn(*const c_void, c_int) -> *mut c_void),
            END,
        ]
    };
}
static RSA_KEY: Shared<[Dispatch; 12]> = Shared(key_management!(true));
static EC_KEY: Shared<[Dispatch; 12]> = Shared(key_management!(false));

static SIGNATURE: Shared<[Dispatch; 10]> = Shared([
    entry!(
        1,
        signing_new,
        fn(*mut c_void, *const c_char) -> *mut c_void
    ),
    entry!(
        8,
        signing_init,
        fn(*mut c_void, *const c_char, *mut c_void, *const Param) -> c_int
    ),
    entry!(
        9,
        signing_update,
        fn(*mut c_void, *const u8, usize) -> c_int
    ),
    entry!(
        10,
        signing_final,
        fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int
    ),
    entry!(
        11,
        signing_whole,
        fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int
    ),
    entry!(16, signing_free, fn(*mut c_void)),
    entry!(17, signing_dup, fn(*mut c_void) -> *mut c_void),
    entry!(20, signing_set, fn(*mut c_void, *const Param) -> c_int),
    entry!(
        21,
        signing_known,
        fn(*mut c_void, *mut c_void) -> *const Param
    ),
    END,
]);

macro_rules! decoder {
    ($rsa:expr) => {
        [
            entry!(1, decoder_new, fn(*mut c_void) -> *mut c_void),
            entry!(2, decoder_free, fn(*mut c_void)),
            entry!(10, decoder_selects, fn(*mut c_void, c_int) -> c_int),
            entry!(
                11,
                decoder_decode::<$rsa>,
                fn(
                    *mut c_void,
                    *mut c_void,
                    c_int,
                    Option<Callback>,
                    *mut c_void,
                    *mut c_void,
                    *mut c_void,
                ) -> c_int
            ),
            END,
        ]
    };
}
static RSA_FILE: Shared<[Dispatch; 5]> = Shared(decoder!(true));
static EC_FILE: Shared<[Dispatch; 5]> = Shared(decoder!(false));

/// The names that OpenSSL has for them, which its TLS compares.
const RSA: &CStr = c"RSA:rsaEncryption:1.2.840.113549.1.1.1";
const EC: &CStr = c"EC:id-ecPublicKey:1.2.840.10045.2.1";
const OURS: &CStr = c"provider=kmipkit";

static KEYS: Shared<[Algorithm; 3]> = Shared([
    algorithm(RSA, OURS, &RSA_KEY.0),
    algorithm(EC, OURS, &EC_KEY.0),
    NO_ALGORITHM,
]);
static SIGNATURES: Shared<[Algorithm; 3]> = Shared([
    algorithm(RSA, OURS, &SIGNATURE.0),
    algorithm(c"ECDSA", OURS, &SIGNATURE.0),
    NO_ALGORITHM,
]);
static DECODERS: Shared<[Algorithm; 3]> = Shared([
    algorithm(RSA, c"provider=kmipkit,input=pem", &RSA_FILE.0),
    algorithm(EC, c"provider=kmipkit,input=pem", &EC_FILE.0),
    NO_ALGORITHM,
]);

/// Runs what a function of a table does. A panic is a failure for OpenSSL, and
/// does not go through its code.
fn guard<T>(failed: T, does: impl FnOnce() -> T) -> T {
    crate::caught(does).unwrap_or(failed)
}

/// What OpenSSL gives of its own that is used: how to read a line, and how to
/// say an error.
type ReadLine = unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int;
type NewError = unsafe extern "C" fn(*const c_void);
type SetError = unsafe extern "C" fn(*const c_void, u32, *const c_char, *mut c_void);
/// How it gives the settings of its configuration.
type Settings = unsafe extern "C" fn(*const c_void, *mut Param) -> c_int;

/// The provider, for each time it is loaded.
struct Loaded {
    handle: *const c_void,
    read_line: ReadLine,
    new_error: NewError,
    set_error: SetError,
    /// The setting `keys` of the section of its configuration that names this
    /// file: the keys it may use ([`Key::open`]).
    keys: Option<CString>,
}

impl Loaded {
    /// Says why something failed, in the log and among the errors of OpenSSL,
    /// where the program looks.
    fn failed(&self, why: &str) {
        log::error!("the provider of OpenSSL: {why}");
        // A text with nothing to fill in, so that nothing is taken from the list
        // of arguments: a `va_list`, that Rust cannot make. It is a pointer, or
        // is passed by one, everywhere the module is built for.
        let text = CString::new(why.replace('%', "%%").replace('\0', "")).unwrap_or_default();
        let mut none = [0_u64; 8];
        // SAFETY: functions of OpenSSL with its own handle, and a text that ends.
        unsafe {
            (self.new_error)(self.handle);
            (self.set_error)(self.handle, REASON, text.as_ptr(), none.as_mut_ptr().cast());
        }
    }
}

/// `OSSL_ITEM`: the words of a number of error.
#[repr(C)]
struct Reason {
    id: c_uint,
    words: *const c_char,
}

/// The only number of the errors: the text that goes with it says which it is.
const REASON: u32 = 1;

unsafe extern "C" fn reasons(_context: *mut c_void) -> *const Reason {
    static REASONS: Shared<[Reason; 2]> = Shared([
        Reason {
            id: REASON,
            words: c"KMS key failed".as_ptr(),
        },
        Reason {
            id: 0,
            words: ptr::null(),
        },
    ]);
    REASONS.0.as_ptr()
}

/// Where OpenSSL comes in. It gives its own functions, and takes the table of
/// this provider.
///
/// # Safety
///
/// `out` and `context` are null or have room for a pointer, and `core` is a
/// table of functions that ends with number 0, as OpenSSL gives them.
#[unsafe(no_mangle)]
#[allow(non_snake_case)] // its name in OpenSSL
pub unsafe extern "C" fn OSSL_provider_init(
    handle: *const c_void,
    core: *const Dispatch,
    out: *mut *const Dispatch,
    context: *mut *mut c_void,
) -> c_int {
    if core.is_null() || out.is_null() || context.is_null() {
        return 0;
    }
    guard(0, || {
        // SAFETY: the table of OpenSSL, whose functions have the types that their
        // numbers say (a pointer, or null).
        let (settings, read_line, new_error, set_error) = unsafe {
            (
                transmute::<Function, Option<Settings>>(function(core, 2)),
                transmute::<Function, Option<ReadLine>>(function(core, 49)),
                transmute::<Function, Option<NewError>>(function(core, 5)),
                transmute::<Function, Option<SetError>>(function(core, 7)),
            )
        };
        let (Some(read_line), Some(new_error), Some(set_error)) = (read_line, new_error, set_error)
        else {
            return 0;
        };
        // Or the OpenSSL inside would read the very file that is loading this.
        if crate::process::no_configuration_of_openssl().is_err() {
            return 0;
        }
        let loaded = Loaded {
            handle,
            read_line,
            new_error,
            set_error,
            // SAFETY: a function of OpenSSL with its own handle.
            keys: settings.and_then(|settings| unsafe { setting(settings, handle, c"keys") }),
        };
        // SAFETY: not null, and OpenSSL's to write in.
        unsafe {
            *out = PROVIDER.0.as_ptr();
            *context = Box::into_raw(Box::new(loaded)).cast();
        }
        1
    })
}

/// A setting of the section of this provider in the configuration of OpenSSL.
///
/// # Safety
///
/// `settings` is the function of OpenSSL for it, and `handle` what it gave with it.
unsafe fn setting(
    settings: Settings,
    handle: *const c_void,
    name: &'static CStr,
) -> Option<CString> {
    let mut text: *const c_char = ptr::null();
    let mut asked = [
        Param {
            data: (&raw mut text).cast(),
            ..known(name, TEXT_POINTER)
        },
        LAST,
    ];
    // SAFETY: a list that ends, with the room of a pointer for a pointer. OpenSSL
    // leaves it null, or leads it to a text of its own that ends, copied here.
    unsafe {
        settings(handle, asked.as_mut_ptr());
        (!text.is_null()).then(|| CStr::from_ptr(text).to_owned())
    }
}

/// The function with that number in a table of OpenSSL.
///
/// # Safety
///
/// `table` ends with number 0.
unsafe fn function(mut table: *const Dispatch, id: c_int) -> Function {
    // SAFETY: as above.
    unsafe {
        while (*table).id != 0 {
            if (*table).id == id {
                return (*table).function;
            }
            table = table.add(1);
        }
    }
    None
}

/// Nothing ends but what was made here: the connections stay for the next time
/// it is loaded, as another `OSSL_LIB_CTX` may be using them.
unsafe extern "C" fn teardown(context: *mut c_void) {
    // SAFETY: what `OSSL_provider_init` gave, freed once.
    drop(unsafe { Box::from_raw(context.cast::<Loaded>()) });
}

unsafe extern "C" fn provider_params(_context: *mut c_void, params: *mut Param) -> c_int {
    let version = CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes())
        .unwrap_or(c"");
    guard(0, || {
        // SAFETY: the list is OpenSSL's, and the texts are constants.
        unsafe {
            fill(params, |name| match name.to_bytes() {
                b"name" => Some(Asked::Text(c"KMIPKit")),
                b"version" | b"buildinfo" => Some(Asked::Text(version)),
                b"status" => Some(Asked::Integer(1)),
                _ => None,
            })
        }
    })
}

unsafe extern "C" fn query(
    _context: *mut c_void,
    operation: c_int,
    no_cache: *mut c_int,
) -> *const Algorithm {
    if !no_cache.is_null() {
        // SAFETY: not null, and OpenSSL's to write in.
        unsafe { *no_cache = 0 };
    }
    match operation {
        OP_KEYMGMT => KEYS.0.as_ptr(),
        OP_SIGNATURE => SIGNATURES.0.as_ptr(),
        OP_DECODER => DECODERS.0.as_ptr(),
        _ => ptr::null(),
    }
}

/// A value to give, that lives as long as what it is of.
enum Asked<'a> {
    Integer(u32),
    Natural(&'a [u8]),
    Text(&'a CStr),
    Bytes(&'a [u8]),
}

impl<'a> From<&'a Value> for Asked<'a> {
    fn from(value: &'a Value) -> Self {
        match value {
            Value::Integer(number) => Asked::Integer(*number),
            Value::Natural(bytes) => Asked::Natural(bytes),
            Value::Text(text) => Asked::Text(text),
            Value::Bytes(bytes) => Asked::Bytes(bytes),
        }
    }
}

/// Fills the values OpenSSL asks for by name, with `value` of each name. One
/// without room is told how much it needs.
///
/// # Safety
///
/// `params` is null or a list that ends with a null name, as OpenSSL gives it,
/// and what `value` gives lives as long as OpenSSL uses a pointer to it.
unsafe fn fill<'a>(mut params: *mut Param, value: impl Fn(&CStr) -> Option<Asked<'a>>) -> c_int {
    let mut filled = 1;
    // SAFETY: the list is OpenSSL's.
    unsafe {
        while !params.is_null() && !(*params).key.is_null() {
            let param = &mut *params;
            if let Some(value) = value(CStr::from_ptr(param.key)) {
                filled &= c_int::from(give(param, &value));
            }
            params = params.add(1);
        }
    }
    filled
}

/// Writes a value where it is asked for, in the type it is asked in.
///
/// # Safety
///
/// `param.data` is null or has room for `param.size` bytes.
unsafe fn give(param: &mut Param, value: &Asked<'_>) -> bool {
    let number;
    let (kinds, bytes): (&[c_uint], &[u8]) = match value {
        Asked::Integer(integer) => {
            number = integer.to_be_bytes();
            (&[INTEGER, NATURAL], &number)
        }
        Asked::Natural(bytes) => (&[NATURAL], bytes),
        Asked::Text(text) => (&[TEXT, TEXT_POINTER], text.to_bytes_with_nul()),
        Asked::Bytes(bytes) => (&[BYTES, BYTES_POINTER], bytes),
    };
    if !kinds.contains(&param.kind) {
        return false;
    }
    let is_number = matches!(value, Asked::Integer(_) | Asked::Natural(_));
    // A text does not count its end, for OpenSSL.
    let length = bytes.len() - usize::from(matches!(value, Asked::Text(_)));
    param.returned = length;
    if param.data.is_null() {
        return true;
    }
    if matches!(param.kind, TEXT_POINTER | BYTES_POINTER) {
        // SAFETY: a value of these types has room for a pointer.
        unsafe { *param.data.cast::<*const u8>() = bytes.as_ptr() };
        return true;
    }
    if param.size < length {
        return false;
    }
    // SAFETY: there is room for `size` bytes, and nothing else writes in them.
    let room = unsafe { std::slice::from_raw_parts_mut(param.data.cast::<u8>(), param.size) };
    if is_number {
        // In the order of this machine, with as many zeros as there is room.
        room.fill(0);
        if cfg!(target_endian = "little") {
            for (to, from) in room.iter_mut().zip(bytes.iter().rev()) {
                *to = *from;
            }
        } else {
            room[param.size - length..].copy_from_slice(bytes);
        }
        param.returned = param.size;
    } else {
        let copied = bytes.len().min(room.len());
        room[..copied].copy_from_slice(&bytes[..copied]);
    }
    true
}

/// Gives a list of values to a function of OpenSSL, which copies them.
///
/// # Safety
///
/// `callback` is a function of OpenSSL, and `argument` its own.
unsafe fn hand<'a>(
    values: impl Iterator<Item = (&'static CStr, Asked<'a>)>,
    callback: Callback,
    argument: *mut c_void,
) -> c_int {
    // They have to stay where they are until the call ends.
    let mut held: Vec<(&'static CStr, c_uint, Vec<u8>)> = values
        .map(|(name, value)| match value {
            Asked::Integer(number) => (name, INTEGER, number.to_ne_bytes().to_vec()),
            Asked::Natural(bytes) => {
                let mut bytes = bytes.to_vec();
                if cfg!(target_endian = "little") {
                    bytes.reverse();
                }
                (name, NATURAL, bytes)
            }
            // With its end, that OpenSSL reads up to, but does not count.
            Asked::Text(text) => (name, TEXT, text.to_bytes_with_nul().to_vec()),
            Asked::Bytes(bytes) => (name, BYTES, bytes.to_vec()),
        })
        .collect();
    let mut params: Vec<Param> = held
        .iter_mut()
        .map(|(name, kind, bytes)| Param {
            data: bytes.as_mut_ptr().cast(),
            size: bytes.len() - usize::from(*kind == TEXT),
            ..known(name, *kind)
        })
        .collect();
    params.push(LAST);
    // SAFETY: a list that ends, whose values live until the call ends.
    unsafe { callback(params.as_ptr(), argument) }
}

/// Reads the values of a list that OpenSSL gives: a text, a number with its
/// sign, or the name alone of one of another type, which `set` may refuse.
///
/// # Safety
///
/// `params` is null or a list that ends with a null name, as OpenSSL gives it.
unsafe fn settings(
    mut params: *const Param,
    mut set: impl FnMut(&str, Setting<'_>) -> bool,
) -> bool {
    // SAFETY: the list is OpenSSL's, and each value has the size it says.
    unsafe {
        while !params.is_null() && !(*params).key.is_null() {
            let param = &*params;
            params = params.add(1);
            let name = CStr::from_ptr(param.key).to_string_lossy();
            let taken = match (param.kind, param.size) {
                _ if param.data.is_null() => set(&name, Setting::Other),
                (INTEGER, 4) => set(
                    &name,
                    Setting::Number(param.data.cast::<i32>().read_unaligned().into()),
                ),
                (INTEGER, 8) => set(
                    &name,
                    Setting::Number(param.data.cast::<i64>().read_unaligned()),
                ),
                (TEXT, size) => {
                    let bytes = std::slice::from_raw_parts(param.data.cast::<u8>(), size);
                    let text = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
                    set(
                        &name,
                        std::str::from_utf8(text).map_or(Setting::Other, Setting::Text),
                    )
                }
                _ => set(&name, Setting::Other),
            };
            if !taken {
                return false;
            }
        }
    }
    true
}

/// The key that a pointer of OpenSSL is, which this provider gave.
///
/// # Safety
///
/// The pointer is null, or one of `key_load` or `key_dup` that is not freed.
unsafe fn key<'a>(pointer: *const c_void) -> Option<&'a Key> {
    // SAFETY: as above.
    unsafe { pointer.cast::<Key>().as_ref() }
}

/// OpenSSL makes an empty key only to fill it, and these come from a file.
unsafe extern "C" fn key_new(_context: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}

/// Takes the key that `decoder_decode` made: the reference is where its pointer is.
unsafe extern "C" fn key_load(reference: *const c_void, size: usize) -> *mut c_void {
    if reference.is_null() || size != size_of::<*mut c_void>() {
        return ptr::null_mut();
    }
    // SAFETY: the reference of `decoder_decode`, which sees that it was taken.
    unsafe {
        mem::replace(
            &mut *reference.cast_mut().cast::<*mut c_void>(),
            ptr::null_mut(),
        )
    }
}

unsafe extern "C" fn key_free(key: *mut c_void) {
    if !key.is_null() {
        guard((), || {
            // SAFETY: a count of `Arc::into_raw`, given back once.
            drop(unsafe { Arc::from_raw(key.cast_const().cast::<Key>()) });
        });
    }
}

unsafe extern "C" fn key_dup(key: *const c_void, _selection: c_int) -> *mut c_void {
    if !key.is_null() {
        // SAFETY: a pointer of `Arc::into_raw` that is not freed.
        unsafe { Arc::increment_strong_count(key.cast::<Key>()) };
    }
    key.cast_mut()
}

unsafe extern "C" fn key_params(pointer: *mut c_void, params: *mut Param) -> c_int {
    // SAFETY: a key of this provider, that lives while OpenSSL has it, and the list of OpenSSL.
    guard(0, || unsafe {
        let Some(key) = key(pointer) else {
            return 0;
        };
        fill(params, |name| key.value(name).map(Asked::from))
    })
}

unsafe extern "C" fn key_known<const RSA: bool>(_context: *mut c_void) -> *const Param {
    static RSA_VALUES: Shared<[Param; 7]> = Shared([
        known(c"bits", INTEGER),
        known(c"security-bits", INTEGER),
        known(c"max-size", INTEGER),
        known(c"default-digest", TEXT),
        known(c"n", NATURAL),
        known(c"e", NATURAL),
        LAST,
    ]);
    static EC_VALUES: Shared<[Param; 9]> = Shared([
        known(c"bits", INTEGER),
        known(c"security-bits", INTEGER),
        known(c"max-size", INTEGER),
        known(c"default-digest", TEXT),
        known(c"group", TEXT),
        known(c"point-format", TEXT),
        known(c"pub", BYTES),
        known(c"encoded-pub-key", BYTES),
        LAST,
    ]);
    if RSA {
        RSA_VALUES.0.as_ptr()
    } else {
        EC_VALUES.0.as_ptr()
    }
}

unsafe extern "C" fn key_exported<const RSA: bool>(selection: c_int) -> *const Param {
    static RSA_VALUES: Shared<[Param; 3]> =
        Shared([known(c"n", NATURAL), known(c"e", NATURAL), LAST]);
    static EC_VALUES: Shared<[Param; 3]> =
        Shared([known(c"group", TEXT), known(c"pub", BYTES), LAST]);
    if selection & SELECT_PRIVATE != 0 {
        ptr::null()
    } else if RSA {
        RSA_VALUES.0.as_ptr()
    } else {
        EC_VALUES.0.as_ptr()
    }
}

/// The signature of an EC key has another name than the key.
unsafe extern "C" fn key_operation<const RSA: bool>(operation: c_int) -> *const c_char {
    match operation {
        OP_SIGNATURE if !RSA => c"ECDSA".as_ptr(),
        _ if RSA => c"RSA".as_ptr(),
        _ => c"EC".as_ptr(),
    }
}

/// It has everything, though not here.
unsafe extern "C" fn key_has(key: *const c_void, _selection: c_int) -> c_int {
    c_int::from(!key.is_null())
}

unsafe extern "C" fn key_match(
    one: *const c_void,
    other: *const c_void,
    _selection: c_int,
) -> c_int {
    // SAFETY: two keys of this provider, that live while OpenSSL has them.
    guard(0, || unsafe {
        match (key(one), key(other)) {
            (Some(one), Some(other)) => c_int::from(one.same(other)),
            _ => 0,
        }
    })
}

/// Gives the public key to another provider, which compares it with that of a
/// certificate. The private one is not here, so whoever wants it gets nothing:
/// that is also how OpenSSL knows that only this provider signs with the key.
unsafe extern "C" fn key_export(
    pointer: *mut c_void,
    selection: c_int,
    callback: Option<Callback>,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: a key of this provider, and a function of OpenSSL with its argument.
    guard(0, || unsafe {
        match (key(pointer), callback) {
            (Some(key), Some(callback)) if selection & SELECT_PRIVATE == 0 => hand(
                key.public().map(|(name, value)| (name, value.into())),
                callback,
                argument,
            ),
            _ => 0,
        }
    })
}

/// The context of a signature: the provider, which outlives it, the key, once it
/// is known, and how to sign.
#[derive(Clone)]
struct SigningContext {
    loaded: *const Loaded,
    key: Option<Arc<Key>>,
    signing: Signing,
}

/// # Safety
///
/// The pointer is null, or one of `signing_new` or `signing_dup` that is not
/// freed, and nobody else uses it now: OpenSSL lets one thread use a context.
unsafe fn signing<'a>(pointer: *mut c_void) -> Option<&'a mut SigningContext> {
    // SAFETY: as above.
    unsafe { pointer.cast::<SigningContext>().as_mut() }
}

/// The bytes that OpenSSL gives.
///
/// # Safety
///
/// `data` has `length` bytes, or `length` is 0.
unsafe fn bytes<'a>(data: *const u8, length: usize) -> &'a [u8] {
    if data.is_null() || length == 0 {
        return &[];
    }
    // SAFETY: as above.
    unsafe { std::slice::from_raw_parts(data, length) }
}

unsafe extern "C" fn signing_new(context: *mut c_void, _properties: *const c_char) -> *mut c_void {
    let made = SigningContext {
        loaded: context.cast(),
        key: None,
        signing: Signing::default(),
    };
    Box::into_raw(Box::new(made)).cast()
}

unsafe extern "C" fn signing_free(context: *mut c_void) {
    if !context.is_null() {
        // SAFETY: what `signing_new` or `signing_dup` gave, freed once.
        guard((), || {
            drop(unsafe { Box::from_raw(context.cast::<SigningContext>()) })
        });
    }
}

unsafe extern "C" fn signing_dup(context: *mut c_void) -> *mut c_void {
    // SAFETY: a context of this provider.
    guard(ptr::null_mut(), || match unsafe { signing(context) } {
        Some(context) => Box::into_raw(Box::new(context.clone())).cast(),
        None => ptr::null_mut(),
    })
}

unsafe extern "C" fn signing_init(
    context: *mut c_void,
    hash: *const c_char,
    key: *mut c_void,
    params: *const Param,
) -> c_int {
    // SAFETY: a context and a key of this provider, a text or null, and the list of OpenSSL.
    guard(0, || unsafe {
        let Some(context) = signing(context) else {
            return 0;
        };
        let hash = (!hash.is_null()).then(|| CStr::from_ptr(hash).to_string_lossy());
        let Some(signing) = Signing::new(hash.as_deref().filter(|name| !name.is_empty())) else {
            return 0;
        };
        context.signing = signing;
        if !key.is_null() {
            Arc::increment_strong_count(key.cast_const().cast::<Key>());
            context.key = Some(Arc::from_raw(key.cast_const().cast::<Key>()));
        }
        c_int::from(
            context.key.is_some()
                && settings(params, |name, value| context.signing.set(name, value)),
        )
    })
}

unsafe extern "C" fn signing_set(context: *mut c_void, params: *const Param) -> c_int {
    // SAFETY: a context of this provider, and the list of OpenSSL.
    guard(0, || unsafe {
        signing(context).map_or(0, |context| {
            c_int::from(settings(params, |name, value| {
                context.signing.set(name, value)
            }))
        })
    })
}

unsafe extern "C" fn signing_known(_context: *mut c_void, _provider: *mut c_void) -> *const Param {
    static KNOWN: Shared<[Param; 5]> = Shared([
        known(c"digest", TEXT),
        known(c"pad-mode", TEXT),
        known(c"saltlen", TEXT),
        known(c"mgf1-digest", TEXT),
        LAST,
    ]);
    KNOWN.0.as_ptr()
}

unsafe extern "C" fn signing_update(context: *mut c_void, data: *const u8, length: usize) -> c_int {
    // SAFETY: a context of this provider, and `length` bytes of OpenSSL.
    guard(0, || unsafe {
        signing(context).map_or(0, |context| {
            c_int::from(context.signing.add(bytes(data, length)))
        })
    })
}

unsafe extern "C" fn signing_final(
    context: *mut c_void,
    out: *mut u8,
    length: *mut usize,
    room: usize,
) -> c_int {
    // SAFETY: a context of this provider, and room for `room` bytes or null.
    guard(0, || unsafe {
        signing(context).map_or(0, |context| sign(context, None, out, length, room))
    })
}

unsafe extern "C" fn signing_whole(
    context: *mut c_void,
    out: *mut u8,
    length: *mut usize,
    room: usize,
    message: *const u8,
    size: usize,
) -> c_int {
    // SAFETY: a context of this provider, room for `room` bytes or null, and `size` bytes.
    guard(0, || unsafe {
        signing(context).map_or(0, |context| {
            sign(context, Some(bytes(message, size)), out, length, room)
        })
    })
}

/// Signs, or says how much room a signature needs if there is no `out`.
///
/// # Safety
///
/// `out` is null or has `room` bytes, and `length` is null or OpenSSL's to
/// write in.
unsafe fn sign(
    context: &SigningContext,
    message: Option<&[u8]>,
    out: *mut u8,
    length: *mut usize,
    room: usize,
) -> c_int {
    let Some(key) = context.key.as_deref().filter(|_| !length.is_null()) else {
        return 0;
    };
    if out.is_null() {
        // SAFETY: not null.
        unsafe { *length = key.size };
        return 1;
    }
    match context.signing.sign(key, message) {
        Ok(signature) if signature.len() <= room => {
            // SAFETY: there is room for them, and `length` is not null.
            unsafe {
                ptr::copy_nonoverlapping(signature.as_ptr(), out, signature.len());
                *length = signature.len();
            }
            1
        }
        Ok(_) => 0,
        Err(why) => {
            // SAFETY: the provider, which lives longer than its contexts.
            if let Some(loaded) = unsafe { context.loaded.as_ref() } {
                loaded.failed(&why);
            }
            0
        }
    }
}

/// The context of a decoder is that of the provider, which outlives it.
unsafe extern "C" fn decoder_new(context: *mut c_void) -> *mut c_void {
    context
}

unsafe extern "C" fn decoder_free(_context: *mut c_void) {}

/// The files have the address of a private key. 0 is to guess.
unsafe extern "C" fn decoder_selects(_context: *mut c_void, selection: c_int) -> c_int {
    c_int::from(selection == 0 || selection & SELECT_PRIVATE != 0)
}

/// Reads a block of PEM. One of something else is not an error, and OpenSSL
/// goes on with its other decoders.
unsafe extern "C" fn decoder_decode<const RSA: bool>(
    context: *mut c_void,
    bio: *mut c_void,
    _selection: c_int,
    callback: Option<Callback>,
    argument: *mut c_void,
    _password: *mut c_void,
    _password_argument: *mut c_void,
) -> c_int {
    let wanted = if RSA { Kind::Rsa } else { Kind::Ec };
    guard(0, || {
        // SAFETY: the context of the provider, which lives longer than its decoders.
        let (Some(loaded), Some(callback)) =
            (unsafe { context.cast::<Loaded>().as_ref() }, callback)
        else {
            return 0;
        };
        let block = file::block(|room| {
            // SAFETY: a file of OpenSSL, and room for that many bytes.
            let read =
                unsafe { (loaded.read_line)(bio, room.as_mut_ptr().cast(), room.len() as c_int) };
            usize::try_from(read).unwrap_or(0).min(room.len())
        });
        let Some(address) = block.as_deref().and_then(file::address) else {
            return 1;
        };
        let key = match address.and_then(|address| Key::open(&address, loaded.keys.as_deref())) {
            Ok(key) if key.kind == wanted => key,
            Ok(_) => return 1,
            Err(why) => {
                loaded.failed(&why);
                return 0;
            }
        };
        let mut pointer = Arc::into_raw(Arc::new(key)).cast_mut().cast::<c_void>();
        let reference = (&raw mut pointer).cast::<u8>();
        // SAFETY: a list that ends, whose values live until the call ends, and a
        // function of OpenSSL. The reference is to `pointer` itself, not a copy,
        // for `key_load` to say there that it took the key.
        unsafe {
            let mut kind: c_int = 2; // OSSL_OBJECT_PKEY
            let name = if RSA { c"RSA" } else { c"EC" };
            let params = [
                Param {
                    data: (&raw mut kind).cast(),
                    size: size_of::<c_int>(),
                    ..known(c"type", INTEGER)
                },
                Param {
                    data: name.as_ptr().cast_mut().cast(),
                    size: name.count_bytes(),
                    ..known(c"data-type", TEXT)
                },
                Param {
                    data: reference.cast(),
                    size: size_of::<*mut c_void>(),
                    ..known(c"reference", BYTES)
                },
                LAST,
            ];
            let taken = callback(params.as_ptr(), argument);
            key_free(pointer);
            taken
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A setting in a type it is not read in is refused, not passed over: the
    /// signature would be made with another salt than was asked.
    #[test]
    fn a_setting_of_another_type_is_refused() {
        let taken = |name, kind, number: &mut u32| {
            let given = Param {
                data: ptr::from_mut(number).cast(),
                size: size_of::<u32>(),
                ..known(name, kind)
            };
            let mut signing = Signing::default();
            // SAFETY: a list that ends, with a value of the size it says.
            unsafe {
                settings([given, LAST].as_ptr(), |name, value| {
                    signing.set(name, value)
                })
            }
        };
        assert!(taken(c"saltlen", INTEGER, &mut 32));
        assert!(!taken(c"saltlen", NATURAL, &mut 20));
        assert!(!taken(c"digest", BYTES, &mut 0));
        assert!(taken(c"any", NATURAL, &mut 1));
    }

    /// OpenSSL reads the name of a curve up to its end, whatever the size says.
    #[test]
    fn a_text_is_handed_with_its_end() {
        unsafe extern "C" fn read(params: *const Param, _: *mut c_void) -> c_int {
            // SAFETY: the list of one text that is given below, and its end.
            unsafe {
                let text = CStr::from_ptr((*params).data.cast());
                c_int::from(text == c"prime256v1" && (*params).size == 10)
            }
        }
        let group = [(c"group", Asked::Text(c"prime256v1"))];
        // SAFETY: `read` is as the functions of OpenSSL are, and has no argument.
        assert_eq!(unsafe { hand(group.into_iter(), read, ptr::null_mut()) }, 1);
    }

    /// What is asked for goes in the room there is, and nowhere else.
    #[test]
    fn a_value_is_written_in_its_room() {
        fn asked(kind: c_uint, room: &mut [u8], value: &Asked<'_>) -> (bool, usize) {
            let mut param = Param {
                data: room.as_mut_ptr().cast(),
                size: room.len(),
                ..known(c"any", kind)
            };
            // SAFETY: the room is that of the slice.
            let given = unsafe { give(&mut param, value) };
            (given, param.returned)
        }
        let mut room = [9; 12];
        let text = Asked::Text(c"prime256v1");
        assert_eq!(asked(TEXT, &mut room, &text), (true, 10));
        assert_eq!(&room, b"prime256v1\0\x09");
        assert_eq!(asked(TEXT, &mut room[..10], &text), (true, 10));
        assert_eq!(asked(TEXT, &mut room[..9], &text), (false, 10));
        assert!(!asked(BYTES, &mut room, &text).0);

        let mut number = [9; 8];
        assert!(asked(INTEGER, &mut number, &Asked::Integer(2048)).0);
        assert_eq!(u64::from_ne_bytes(number), 2048);
        assert!(asked(NATURAL, &mut number, &Asked::Natural(&[1, 0, 1])).0);
        assert_eq!(u64::from_ne_bytes(number), 0x1_0001);
        let small = asked(NATURAL, &mut number[..2], &Asked::Natural(&[1, 0, 1]));
        assert_eq!(small, (false, 3));

        // Without room, only how much it needs; and a pointer, where one is asked for.
        let mut param = known(c"any", BYTES);
        // SAFETY: there is no room, which the function sees.
        assert!(unsafe { give(&mut param, &Asked::Bytes(b"point")) });
        assert_eq!(param.returned, 5);
        let mut pointer: *const u8 = ptr::null();
        param = Param {
            data: (&raw mut pointer).cast(),
            size: size_of::<*const u8>(),
            ..known(c"any", BYTES_POINTER)
        };
        let bytes = b"point";
        // SAFETY: the room is that of a pointer.
        assert!(unsafe { give(&mut param, &Asked::Bytes(bytes)) });
        assert_eq!(pointer, bytes.as_ptr());
    }
}

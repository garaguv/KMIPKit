//! A PKCS#11 module whose tokens are KMIP servers: a program that speaks
//! PKCS#11 uses the keys of the KMS, and they never leave it. How to use it is
//! in `docs/pkcs11.md`, and why it is as it is in
//! `docs/decisions/0055-pkcs11-module.md`.
//!
//! Only `C_GetFunctionList` is exported: a program reaches the others through
//! the list it gives, and those of another module in the same process are not
//! taken for these. With it, `OSSL_provider_init`, for an OpenSSL that loads this
//! same file as a provider (`provider/`).
//!
//! This file has the functions of PKCS#11 and nothing else: each checks what it
//! is given (`memory.rs`) and calls `module.rs`, where there are no pointers.
//! What the PKCS#11 standard says a caller has to do is what the `unsafe` here
//! rests on: a pointer is null, or leads to as much as it says.

#![allow(unsafe_code)]

mod config;
#[path = "../../kmipkit-ffi/src/loaded.rs"]
mod loaded;
#[path = "../../kmipkit-probe/src/logs/mod.rs"]
mod logs;
mod memory;
mod module;
mod operation;
mod process;
mod provider;
#[path = "../../kmipkit-ffi/src/stack.rs"]
#[allow(dead_code)]
mod stack;
mod token;

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Once};

use cryptoki_sys::*;
use openssl::hash::MessageDigest;
use zeroize::Zeroizing;

use crate::memory::{Output, Rv, ulong};
use crate::module::{Module, Session};
use crate::operation::{Job, MECHANISMS};
use crate::process::{Inside, PKCS11};
use crate::token::Token;

/// Who makes the module, for the fields that ask.
const MAKER: &str = "KMIPKit";

/// PKCS#11 2.40, the version every program knows.
const VERSION: CK_VERSION = CK_VERSION {
    major: 2,
    minor: 40,
};

/// What every function that a program calls does: its body, with the caller's
/// stack ready and the logs the environment asks for, and no panic out of it: it
/// is nothing. The body has a frame of its own, so that nothing large is on the
/// stack before `stack::ready`.
fn caught<T>(body: impl FnOnce() -> T) -> Option<T> {
    #[inline(never)]
    fn within<T>(body: impl FnOnce() -> T) -> Option<T> {
        catch_unwind(AssertUnwindSafe(|| {
            static LOGS: Once = Once::new();
            LOGS.call_once(|| {
                // The environment of a setuid program is somebody else's, and
                // would say which file it writes.
                if !process::privileged() {
                    logs::from_environment("kmipkit_pkcs11");
                }
            });
            body()
        }))
        .ok()
    }
    stack::ready();
    loaded::stay();
    within(body)
}

/// The same for a function of PKCS#11, with its number.
fn guard(body: impl FnOnce() -> Rv) -> CK_RV {
    match caught(body) {
        Some(Ok(())) => CKR_OK,
        Some(Err(code)) => code,
        None => CKR_GENERAL_ERROR,
    }
}

/// The same for a function that needs the module initialized.
fn with(body: impl FnOnce(&Module) -> Rv) -> CK_RV {
    guard(|| body(Inside::enter().module(&PKCS11)?))
}

/// The same for a function of a session.
fn within(handle: CK_SESSION_HANDLE, body: impl FnOnce(Arc<Session>, &Token) -> Rv) -> CK_RV {
    with(|module| {
        let session = module.session(handle)?;
        let token = module.token_of(&session);
        body(session, token)
    })
}

/// A function the module does not have, whatever its arguments.
trait Missing {
    const MISSING: Self;
}

macro_rules! missing {
    ($($argument:ident)*) => {
        impl<$($argument),*> Missing for Option<unsafe extern "C" fn($($argument),*) -> CK_RV> {
            const MISSING: Self = {
                unsafe extern "C" fn missing<$($argument),*>($(_: $argument),*) -> CK_RV {
                    CKR_FUNCTION_NOT_SUPPORTED
                }
                Some(missing::<$($argument),*>)
            };
        }
    };
}
missing!(A B);
missing!(A B C);
missing!(A B C D);
missing!(A B C D E);
missing!(A B C D E F);
missing!(A B C D E F G);
missing!(A B C D E F G H);

static FUNCTIONS: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: VERSION,
    C_Initialize: Some(initialize),
    C_Finalize: Some(finalize),
    C_GetInfo: Some(get_info),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(get_slot_list),
    C_GetSlotInfo: Some(get_slot_info),
    C_GetTokenInfo: Some(get_token_info),
    C_GetMechanismList: Some(get_mechanism_list),
    C_GetMechanismInfo: Some(get_mechanism_info),
    C_InitToken: Missing::MISSING,
    C_InitPIN: Missing::MISSING,
    C_SetPIN: Missing::MISSING,
    C_OpenSession: Some(open_session),
    C_CloseSession: Some(close_session),
    C_CloseAllSessions: Some(close_all_sessions),
    C_GetSessionInfo: Some(get_session_info),
    C_GetOperationState: Missing::MISSING,
    C_SetOperationState: Missing::MISSING,
    C_Login: Some(login),
    C_Logout: Some(logout),
    C_CreateObject: Missing::MISSING,
    C_CopyObject: Missing::MISSING,
    C_DestroyObject: Missing::MISSING,
    C_GetObjectSize: Missing::MISSING,
    C_GetAttributeValue: Some(get_attribute_value),
    C_SetAttributeValue: Missing::MISSING,
    C_FindObjectsInit: Some(find_objects_init),
    C_FindObjects: Some(find_objects),
    C_FindObjectsFinal: Some(find_objects_final),
    C_EncryptInit: Some(encrypt_init),
    C_Encrypt: Some(encrypt),
    C_EncryptUpdate: Some(encrypt_update),
    C_EncryptFinal: Some(encrypt_final),
    C_DecryptInit: Some(decrypt_init),
    C_Decrypt: Some(decrypt),
    C_DecryptUpdate: Some(decrypt_update),
    C_DecryptFinal: Some(decrypt_final),
    C_DigestInit: Some(digest_init),
    C_Digest: Some(digest),
    C_DigestUpdate: Some(digest_update),
    C_DigestKey: Missing::MISSING,
    C_DigestFinal: Some(digest_final),
    C_SignInit: Some(sign_init),
    C_Sign: Some(sign),
    C_SignUpdate: Some(sign_update),
    C_SignFinal: Some(sign_final),
    C_SignRecoverInit: Missing::MISSING,
    C_SignRecover: Missing::MISSING,
    C_VerifyInit: Some(verify_init),
    C_Verify: Some(verify),
    C_VerifyUpdate: Some(verify_update),
    C_VerifyFinal: Some(verify_final),
    C_VerifyRecoverInit: Missing::MISSING,
    C_VerifyRecover: Missing::MISSING,
    C_DigestEncryptUpdate: Missing::MISSING,
    C_DecryptDigestUpdate: Missing::MISSING,
    C_SignEncryptUpdate: Missing::MISSING,
    C_DecryptVerifyUpdate: Missing::MISSING,
    C_GenerateKey: Missing::MISSING,
    C_GenerateKeyPair: Missing::MISSING,
    C_WrapKey: Missing::MISSING,
    C_UnwrapKey: Missing::MISSING,
    C_DeriveKey: Missing::MISSING,
    C_SeedRandom: Some(seed_random),
    C_GenerateRandom: Some(generate_random),
    C_GetFunctionStatus: Some(not_parallel),
    C_CancelFunction: Some(not_parallel),
    C_WaitForSlotEvent: Missing::MISSING,
};

/// Gives the functions of the module. The only one it exports.
///
/// # Safety
///
/// `list` is null or has room for a pointer.
#[unsafe(no_mangle)]
#[allow(non_snake_case)] // its name in PKCS#11
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    // SAFETY: the caller's. Nobody may write in the list, says PKCS#11.
    guard(|| unsafe { memory::write(list, (&raw const FUNCTIONS).cast_mut()) })
}

unsafe extern "C" fn initialize(arguments: *mut c_void) -> CK_RV {
    guard(|| {
        if !arguments.is_null() {
            // SAFETY: the caller's.
            let given: CK_C_INITIALIZE_ARGS = unsafe { memory::read(arguments.cast()) }?;
            let (create, destroy) = (given.CreateMutex, given.DestroyMutex);
            let (take, leave) = (given.LockMutex, given.UnlockMutex);
            let own = [
                create.is_some(),
                destroy.is_some(),
                take.is_some(),
                leave.is_some(),
            ];
            let all = own.iter().all(|given| *given);
            if !given.pReserved.is_null() || (!all && own.contains(&true)) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            // The locks are those of the system, and no others.
            if all && given.flags & CKF_OS_LOCKING_OK == 0 {
                return Err(CKR_CANT_LOCK);
            }
        }
        PKCS11.initialize()?;
        // Only for a log that shows it: it goes through the providers of an OpenSSL
        // that may be the program's.
        if log::log_enabled!(log::Level::Info) {
            let ssl = kmipkit::fips_state();
            let loaded = match (&ssl.provider_name, &ssl.provider_version) {
                (Some(name), Some(version)) => format!("{name} {version}"),
                _ if ssl.provider_loaded => "loaded".to_owned(),
                _ => "not loaded".to_owned(),
            };
            log::info!(
                "{}; FIPS module in use: {}; fips=yes by default: {}; provider fips: {loaded}",
                ssl.openssl_version,
                ssl.in_use,
                ssl.fips_by_default
            );
        }
        Ok(())
    })
}

unsafe extern "C" fn finalize(reserved: *mut c_void) -> CK_RV {
    guard(|| match reserved.is_null() {
        true => PKCS11.finalize(),
        false => Err(CKR_ARGUMENTS_BAD),
    })
}

/// `text` in a field of PKCS#11: cut at a character, and filled with spaces.
fn field<const N: usize>(text: &str) -> [CK_UTF8CHAR; N] {
    let mut field = [b' '; N];
    let text = &text[..text.floor_char_boundary(N)];
    field[..text.len()].copy_from_slice(text.as_bytes());
    field
}

/// The version of this module.
fn own_version() -> CK_VERSION {
    let part = |text: &str| text.parse().unwrap_or(0);
    CK_VERSION {
        major: part(env!("CARGO_PKG_VERSION_MAJOR")),
        minor: part(env!("CARGO_PKG_VERSION_MINOR")),
    }
}

unsafe extern "C" fn get_info(info: *mut CK_INFO) -> CK_RV {
    with(|_| {
        let answer = CK_INFO {
            cryptokiVersion: VERSION,
            manufacturerID: field(MAKER),
            flags: 0,
            libraryDescription: field("KMIPKit PKCS#11 module"),
            libraryVersion: own_version(),
        };
        // SAFETY: the caller's.
        unsafe { memory::write(info, answer) }
    })
}

unsafe extern "C" fn get_slot_list(
    _present: CK_BBOOL,
    slots: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    with(|module| {
        let all: Vec<_> = (0..module.tokens.len()).map(ulong).collect();
        // SAFETY: the caller's.
        unsafe { memory::list(slots, count, &all) }
    })
}

unsafe extern "C" fn get_slot_info(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    with(|module| {
        let answer = CK_SLOT_INFO {
            slotDescription: field(&module.token(slot)?.name),
            manufacturerID: field(MAKER),
            flags: CKF_TOKEN_PRESENT,
            hardwareVersion: own_version(),
            firmwareVersion: own_version(),
        };
        // SAFETY: the caller's.
        unsafe { memory::write(info, answer) }
    })
}

/// The serial number of a token: what tells two servers apart, and is the same
/// with every build of the module, since addresses in PKCS#11 may have it.
fn serial(address: &str) -> Rv<String> {
    // Not `openssl::sha::sha256`, which does not say when OpenSSL fails.
    let hashed = openssl::hash::hash(MessageDigest::sha256(), address.as_bytes())
        .or(Err(CKR_FUNCTION_FAILED))?;
    Ok(hashed[..8].iter().map(|one| format!("{one:02x}")).collect())
}

/// It says what the file says, and asks the server nothing: a program looks at
/// every token to choose one.
unsafe extern "C" fn get_token_info(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    with(|module| {
        let token = module.token(slot)?;
        let mut flags = CKF_TOKEN_INITIALIZED | CKF_RNG;
        if token.needs_pin {
            flags |= CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED;
        }
        let (sessions, writers) = module.count(slot);
        let unknown = CK_UNAVAILABLE_INFORMATION;
        let answer = CK_TOKEN_INFO {
            label: field(&token.name),
            manufacturerID: field(MAKER),
            model: field("KMIP"),
            serialNumber: field(&serial(&token.address)?),
            flags,
            ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
            ulSessionCount: sessions,
            ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
            ulRwSessionCount: writers,
            ulMaxPinLen: 1024,
            ulMinPinLen: 0,
            ulTotalPublicMemory: unknown,
            ulFreePublicMemory: unknown,
            ulTotalPrivateMemory: unknown,
            ulFreePrivateMemory: unknown,
            hardwareVersion: own_version(),
            firmwareVersion: own_version(),
            utcTime: field(""),
        };
        // SAFETY: the caller's.
        unsafe { memory::write(info, answer) }
    })
}

unsafe extern "C" fn get_mechanism_list(
    slot: CK_SLOT_ID,
    mechanisms: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    with(|module| {
        module.token(slot)?;
        let all: Vec<_> = MECHANISMS.iter().map(|known| known.kind).collect();
        // SAFETY: the caller's.
        unsafe { memory::list(mechanisms, count, &all) }
    })
}

unsafe extern "C" fn get_mechanism_info(
    slot: CK_SLOT_ID,
    mechanism: CK_MECHANISM_TYPE,
    info: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    with(|module| {
        module.token(slot)?;
        let mut all = MECHANISMS.iter();
        let known = all.find(|known| known.kind == mechanism);
        let known = known.ok_or(CKR_MECHANISM_INVALID)?;
        let answer = CK_MECHANISM_INFO {
            ulMinKeySize: known.least(),
            ulMaxKeySize: known.most,
            flags: known.flags,
        };
        // SAFETY: the caller's.
        unsafe { memory::write(info, answer) }
    })
}

unsafe extern "C" fn open_session(
    slot: CK_SLOT_ID,
    flags: CK_FLAGS,
    _application: *mut c_void,
    _notify: CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    with(|module| {
        module.token(slot)?;
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        if session.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let opened = module.open(slot, flags & CKF_RW_SESSION != 0)?;
        // SAFETY: the caller's.
        unsafe { memory::write(session, opened) }
    })
}

unsafe extern "C" fn close_session(session: CK_SESSION_HANDLE) -> CK_RV {
    with(|module| module.close_session(session))
}

unsafe extern "C" fn close_all_sessions(slot: CK_SLOT_ID) -> CK_RV {
    with(|module| module.close_all(slot))
}

unsafe extern "C" fn get_session_info(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    within(session, |session, token| {
        let answer = CK_SESSION_INFO {
            slotID: ulong(session.slot),
            state: match (session.writes, token.logged_in()) {
                (false, false) => CKS_RO_PUBLIC_SESSION,
                (false, true) => CKS_RO_USER_FUNCTIONS,
                (true, false) => CKS_RW_PUBLIC_SESSION,
                (true, true) => CKS_RW_USER_FUNCTIONS,
            },
            flags: match session.writes {
                true => CKF_SERIAL_SESSION | CKF_RW_SESSION,
                false => CKF_SERIAL_SESSION,
            },
            ulDeviceError: 0,
        };
        // SAFETY: the caller's.
        unsafe { memory::write(info, answer) }
    })
}

unsafe extern "C" fn login(
    session: CK_SESSION_HANDLE,
    user: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    length: CK_ULONG,
) -> CK_RV {
    with(|module| {
        module.session(session)?;
        match user {
            CKU_USER => {}
            // No key asks for the PIN each time it is used.
            CKU_CONTEXT_SPECIFIC => return Err(CKR_OPERATION_NOT_INITIALIZED),
            _ => return Err(CKR_USER_TYPE_INVALID),
        }
        // SAFETY: the caller's.
        let pin = unsafe { memory::bytes(pin, length) }?;
        let pin = std::str::from_utf8(pin).map_err(|_| CKR_PIN_INCORRECT)?;
        module.login(session, pin)
    })
}

unsafe extern "C" fn logout(session: CK_SESSION_HANDLE) -> CK_RV {
    with(|module| module.logout(session))
}

unsafe extern "C" fn get_attribute_value(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    within(session, |_, token| {
        // The handles of before a logout are of nothing.
        let object = token.object(object).filter(|_| !token.locked());
        let object = object.ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        // SAFETY: the caller's.
        unsafe { memory::fill(template, count, |kind| object.attribute(kind)) }
    })
}

unsafe extern "C" fn find_objects_init(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    within(session, |session, token| {
        // SAFETY: the caller's.
        let template = unsafe { memory::template(template, count) }?;
        session.find(token, &template)
    })
}

unsafe extern "C" fn find_objects(
    session: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    most: CK_ULONG,
    count: *mut CK_ULONG,
) -> CK_RV {
    within(session, |session, _| {
        if count.is_null() || (objects.is_null() && most > 0) {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let found = session.found(usize::try_from(most).unwrap_or(usize::MAX))?;
        let mut room = most;
        // SAFETY: the caller's, and there are no more than `most`. `room` is
        // here; with `objects` null there is nothing to write.
        unsafe {
            memory::list(objects, &raw mut room, &found)?;
            memory::write(count, ulong(found.len()))
        }
    })
}

unsafe extern "C" fn find_objects_final(session: CK_SESSION_HANDLE) -> CK_RV {
    within(session, |session, _| session.find_ends())
}

/// Begins an operation.
///
/// # Safety
///
/// As [`memory::mechanism`].
unsafe fn begin(
    job: Job,
    session: CK_SESSION_HANDLE,
    mechanism: *const CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    within(session, |session, token| {
        // SAFETY: the caller's.
        let mechanism = unsafe { memory::mechanism(mechanism) }?;
        session.begin(token, job, mechanism, key)
    })
}

/// Goes on with an operation, that of `job` or the digest, or ends it. Any error
/// ends it too, one of the arguments among them, but for the lack of room.
fn going_on(
    session: CK_SESSION_HANDLE,
    job: Option<Job>,
    work: impl FnOnce(&Session, &Token) -> Rv,
) -> CK_RV {
    within(session, |session, token| {
        let answer = work(&session, token);
        if answer.is_err_and(|why| why != CKR_BUFFER_TOO_SMALL) {
            session.cancel(job);
        }
        answer
    })
}

/// Adds data to an operation that gives nothing until it ends.
///
/// # Safety
///
/// As [`memory::bytes`].
unsafe fn add(
    job: Job,
    session: CK_SESSION_HANDLE,
    data: *const CK_BYTE,
    length: CK_ULONG,
) -> CK_RV {
    going_on(session, Some(job), |session, _| {
        // SAFETY: the caller's.
        session.update(job, unsafe { memory::bytes(data, length) }?)
    })
}

/// Adds data to an operation that could give some of the result: this module
/// gives it all at the end. A caller that asks how long it is gets room enough.
///
/// # Safety
///
/// As [`memory::bytes`] and [`memory::output`].
unsafe fn update(
    job: Job,
    session: CK_SESSION_HANDLE,
    data: *const CK_BYTE,
    length: CK_ULONG,
    to: *mut CK_BYTE,
    size: *mut CK_ULONG,
) -> CK_RV {
    going_on(session, Some(job), |session, _| {
        // SAFETY: the caller's.
        let data = unsafe { memory::bytes(data, length) }?;
        // SAFETY: the caller's.
        unsafe {
            memory::output(to, size, |room| match room {
                None => {
                    session.takes(job, data.len())?;
                    Ok(Output::Size(data.len()))
                }
                Some(_) => {
                    session.update(job, data)?;
                    Ok(Output::Bytes(Zeroizing::default()))
                }
            })
        }
    })
}

/// Ends an operation that gives bytes, with the last of its data.
///
/// # Safety
///
/// As [`memory::bytes`] and [`memory::output`].
unsafe fn end(
    job: Job,
    session: CK_SESSION_HANDLE,
    data: *const CK_BYTE,
    length: CK_ULONG,
    to: *mut CK_BYTE,
    size: *mut CK_ULONG,
) -> CK_RV {
    going_on(session, Some(job), |session, token| {
        // SAFETY: the caller's.
        let data = unsafe { memory::bytes(data, length) }?;
        // SAFETY: the caller's. The result is made before it is written, so
        // that it may go where the data was.
        unsafe { memory::output(to, size, |room| session.end(token, job, data, room)) }
    })
}

/// The four functions of an operation that gives bytes. Each is what PKCS#11
/// says of it, and what its pointers are is the caller's.
macro_rules! operation {
    ($job:expr, $init:ident, $whole:ident, $final:ident) => {
        unsafe extern "C" fn $init(
            session: CK_SESSION_HANDLE,
            mechanism: *mut CK_MECHANISM,
            key: CK_OBJECT_HANDLE,
        ) -> CK_RV {
            // SAFETY: the caller's.
            unsafe { begin($job, session, mechanism, key) }
        }

        unsafe extern "C" fn $whole(
            session: CK_SESSION_HANDLE,
            data: *mut CK_BYTE,
            length: CK_ULONG,
            to: *mut CK_BYTE,
            size: *mut CK_ULONG,
        ) -> CK_RV {
            // SAFETY: the caller's.
            unsafe { end($job, session, data, length, to, size) }
        }

        unsafe extern "C" fn $final(
            session: CK_SESSION_HANDLE,
            to: *mut CK_BYTE,
            size: *mut CK_ULONG,
        ) -> CK_RV {
            // SAFETY: the caller's.
            unsafe { end($job, session, std::ptr::null(), 0, to, size) }
        }
    };
    ($job:expr, $init:ident, $whole:ident, $final:ident, $update:ident) => {
        operation!($job, $init, $whole, $final);

        unsafe extern "C" fn $update(
            session: CK_SESSION_HANDLE,
            data: *mut CK_BYTE,
            length: CK_ULONG,
            to: *mut CK_BYTE,
            size: *mut CK_ULONG,
        ) -> CK_RV {
            // SAFETY: the caller's.
            unsafe { update($job, session, data, length, to, size) }
        }
    };
}

operation!(Job::Sign, sign_init, sign, sign_final);
operation!(
    Job::Encrypt,
    encrypt_init,
    encrypt,
    encrypt_final,
    encrypt_update
);
operation!(
    Job::Decrypt,
    decrypt_init,
    decrypt,
    decrypt_final,
    decrypt_update
);

unsafe extern "C" fn sign_update(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    length: CK_ULONG,
) -> CK_RV {
    // SAFETY: the caller's.
    unsafe { add(Job::Sign, session, data, length) }
}

unsafe extern "C" fn digest_init(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
) -> CK_RV {
    within(session, |session, _| {
        // SAFETY: the caller's.
        session.digest_begins(&unsafe { memory::mechanism(mechanism) }?)
    })
}

unsafe extern "C" fn digest(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    length: CK_ULONG,
    to: *mut CK_BYTE,
    size: *mut CK_ULONG,
) -> CK_RV {
    going_on(session, None, |session, _| {
        // SAFETY: the caller's.
        let data = unsafe { memory::bytes(data, length) }?;
        // SAFETY: the caller's.
        unsafe { memory::output(to, size, |room| session.digest_ends(data, room)) }
    })
}

unsafe extern "C" fn digest_update(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    length: CK_ULONG,
) -> CK_RV {
    going_on(session, None, |session, _| {
        // SAFETY: the caller's.
        session.digest(unsafe { memory::bytes(data, length) }?)
    })
}

unsafe extern "C" fn digest_final(
    session: CK_SESSION_HANDLE,
    to: *mut CK_BYTE,
    size: *mut CK_ULONG,
) -> CK_RV {
    // SAFETY: the caller's.
    unsafe { digest(session, std::ptr::null_mut(), 0, to, size) }
}

unsafe extern "C" fn verify_init(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    // SAFETY: the caller's.
    unsafe { begin(Job::Verify, session, mechanism, key) }
}

unsafe extern "C" fn verify(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    length: CK_ULONG,
    signature: *mut CK_BYTE,
    size: CK_ULONG,
) -> CK_RV {
    going_on(session, Some(Job::Verify), |session, _| {
        // SAFETY: the caller's.
        let (data, signature) = unsafe {
            (
                memory::bytes(data, length)?,
                memory::bytes(signature, size)?,
            )
        };
        session.verify(data, signature)
    })
}

unsafe extern "C" fn verify_update(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    length: CK_ULONG,
) -> CK_RV {
    // SAFETY: the caller's.
    unsafe { add(Job::Verify, session, data, length) }
}

unsafe extern "C" fn verify_final(
    session: CK_SESSION_HANDLE,
    signature: *mut CK_BYTE,
    size: CK_ULONG,
) -> CK_RV {
    // SAFETY: the caller's.
    unsafe { verify(session, std::ptr::null_mut(), 0, signature, size) }
}

/// The generator of the module is OpenSSL's, which seeds itself.
unsafe extern "C" fn seed_random(
    session: CK_SESSION_HANDLE,
    _seed: *mut CK_BYTE,
    _length: CK_ULONG,
) -> CK_RV {
    within(session, |_, _| Err(CKR_RANDOM_SEED_NOT_SUPPORTED))
}

/// Random bytes, made here with OpenSSL and not asked of the KMS: not every
/// server has *RNG Retrieve*, and one that has it would add a request to each IV.
unsafe extern "C" fn generate_random(
    session: CK_SESSION_HANDLE,
    to: *mut CK_BYTE,
    length: CK_ULONG,
) -> CK_RV {
    within(session, |_, _| {
        // SAFETY: the caller's.
        unsafe {
            memory::fill_bytes(to, length, |some| {
                openssl::rand::rand_bytes(some).map_err(|why| {
                    log::error!("OpenSSL gives no random bytes: {why}");
                    CKR_FUNCTION_FAILED
                })
            })
        }
    })
}

/// What PKCS#11 says these two answer, since version 2.
unsafe extern "C" fn not_parallel(_session: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_is_an_error_of_the_module() {
        assert_eq!(guard(|| panic!("on purpose")), CKR_GENERAL_ERROR);
    }

    #[test]
    fn a_serial_number_is_for_ever() {
        assert_eq!(serial("kms.example.com:5696").unwrap(), "218627ac344345ed");
    }

    #[test]
    fn a_field_is_cut_at_a_character_and_filled() {
        assert_eq!(field::<6>("abc"), *b"abc   ");
        assert_eq!(field::<4>("abcde"), *b"abcd");
        // Two bytes each.
        assert_eq!(field::<3>("\u{f1}\u{f1}"), [0xc3, 0xb1, b' ']);
    }
}

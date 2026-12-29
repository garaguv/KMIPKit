//! What the module does with arguments that are wrong, in the wrong order or in
//! another process: an error of PKCS#11, always, and never a crash. Through the
//! pointers of its function list, as a program in C has them.
//!
//! The module is one for the whole process: the tests take turns.

#![allow(unsafe_code)]

mod common;

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;

use common::{Kms, certificates, fake};
use cryptoki_sys::*;
use kmipkit::spec::CryptographicAlgorithm;

struct World {
    /// Kept loaded.
    _library: Pkcs11,
    list: CK_FUNCTION_LIST,
    kms: Kms,
}

// SAFETY: the pointers are of functions that any thread may call.
unsafe impl Sync for World {}
// SAFETY: the same.
unsafe impl Send for World {}

/// The module, not initialized, for the test that has the guard.
fn world() -> (&'static World, MutexGuard<'static, ()>) {
    static WORLD: OnceLock<World> = OnceLock::new();
    static TURN: Mutex<()> = Mutex::new(());
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let world = WORLD.get_or_init(|| {
        let kms = Kms::new("hostile");
        kms.pair("rsa", CryptographicAlgorithm::Rsa, 2048);
        kms.pair("curve", CryptographicAlgorithm::Ec, 256);
        kms.aes("aes", 256);
        // SAFETY: no other thread reads the environment yet.
        unsafe { std::env::set_var("KMIP_CONFIG", kms.config_file()) };
        // SAFETY: the module of this crate.
        unsafe {
            let library = Pkcs11::new(common::module()).unwrap();
            assert_eq!(library.C_GetFunctionList(null_mut()), CKR_ARGUMENTS_BAD);
            let mut list = null_mut();
            assert_eq!(library.C_GetFunctionList(&mut list), CKR_OK);
            World {
                list: *list,
                _library: library,
                kms,
            }
        }
    });
    // SAFETY: nobody else uses the module now.
    unsafe { world.list.C_Finalize.unwrap()(null_mut()) };
    (world, turn)
}

/// Calls a function of the list.
macro_rules! call {
    ($world:expr, $function:ident($($argument:expr),* $(,)?)) => {{
        let function = $world.list.$function.expect("every function is in the list");
        // SAFETY: what each pointer is, is what is tested: null, or what it says.
        unsafe { function($($argument),*) }
    }};
}

fn session(world: &World) -> CK_SESSION_HANDLE {
    let mut session = 0;
    let opened = call!(
        world,
        C_OpenSession(0, CKF_SERIAL_SESSION, null_mut(), None, &mut session)
    );
    assert_eq!(opened, CKR_OK);
    session
}

fn attribute<T>(kind: CK_ATTRIBUTE_TYPE, value: &T) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: (&raw const *value).cast_mut().cast(),
        ulValueLen: size_of::<T>() as CK_ULONG,
    }
}

/// The object of a class and an algorithm.
fn key(world: &World, session: CK_SESSION_HANDLE, class: CK_ULONG, kind: CK_ULONG) -> CK_ULONG {
    let mut template = [attribute(CKA_CLASS, &class), attribute(CKA_KEY_TYPE, &kind)];
    let begun = call!(world, C_FindObjectsInit(session, template.as_mut_ptr(), 2));
    assert_eq!(begun, CKR_OK);
    let (mut key, mut count) = (0, 0);
    assert_eq!(
        call!(world, C_FindObjects(session, &mut key, 1, &mut count)),
        CKR_OK
    );
    assert_eq!(count, 1);
    assert_eq!(call!(world, C_FindObjectsFinal(session)), CKR_OK);
    key
}

fn mechanism(kind: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: kind,
        pParameter: null_mut(),
        ulParameterLen: 0,
    }
}

#[test]
fn nothing_works_before_it_is_initialized() {
    let (world, _turn) = world();
    let (mut count, mut handle) = (0, 0);
    let none = CKR_CRYPTOKI_NOT_INITIALIZED;
    assert_eq!(call!(world, C_Finalize(null_mut())), none);
    assert_eq!(call!(world, C_GetInfo(null_mut())), none);
    assert_eq!(call!(world, C_GetSlotList(1, null_mut(), &mut count)), none);
    assert_eq!(
        call!(
            world,
            C_OpenSession(0, CKF_SERIAL_SESSION, null_mut(), None, &mut handle)
        ),
        none
    );
    assert_eq!(call!(world, C_CloseSession(1)), none);
    assert_eq!(
        call!(world, C_Sign(1, null_mut(), 0, null_mut(), null_mut())),
        none
    );
}

#[test]
fn it_is_initialized_as_pkcs11_says() {
    let (world, _turn) = world();
    unsafe extern "C" fn create(_: *mut *mut c_void) -> CK_RV {
        CKR_OK
    }
    unsafe extern "C" fn other(_: *mut c_void) -> CK_RV {
        CKR_OK
    }
    let start = |arguments: CK_C_INITIALIZE_ARGS| {
        let mut arguments = arguments;
        call!(world, C_Initialize((&raw mut arguments).cast()))
    };
    let mut reserved = 0_u8;
    assert_eq!(
        start(CK_C_INITIALIZE_ARGS {
            pReserved: (&raw mut reserved).cast(),
            ..Default::default()
        }),
        CKR_ARGUMENTS_BAD
    );
    let some = CK_C_INITIALIZE_ARGS {
        CreateMutex: Some(create),
        flags: CKF_OS_LOCKING_OK,
        ..Default::default()
    };
    assert_eq!(start(some), CKR_ARGUMENTS_BAD);
    let mut all = CK_C_INITIALIZE_ARGS {
        CreateMutex: Some(create),
        DestroyMutex: Some(other),
        LockMutex: Some(other),
        UnlockMutex: Some(other),
        ..Default::default()
    };
    // Its own locks and no others: not those of the program.
    assert_eq!(start(all), CKR_CANT_LOCK);
    all.flags = CKF_OS_LOCKING_OK;
    assert_eq!(start(all), CKR_OK);
    assert_eq!(start(all), CKR_CRYPTOKI_ALREADY_INITIALIZED);
    let reserved: *mut c_void = (&raw mut reserved).cast();
    assert_eq!(call!(world, C_Finalize(reserved)), CKR_ARGUMENTS_BAD);
    assert_eq!(call!(world, C_Finalize(null_mut())), CKR_OK);

    // Of many threads that start it at once, one does.
    let started: usize = thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| call!(world, C_Initialize(null_mut()))))
            .collect();
        let answers = threads.into_iter().map(|thread| thread.join().unwrap());
        answers
            .filter(|answer| match *answer {
                CKR_OK => true,
                CKR_CRYPTOKI_ALREADY_INITIALIZED => false,
                other => panic!("{other:#x}"),
            })
            .count()
    });
    assert_eq!(started, 1);
}

#[test]
fn a_wrong_configuration_is_an_error() {
    let (world, _turn) = world();
    let right = std::fs::read_to_string(world.kms.config_file()).unwrap();
    for wrong in [
        "",
        "servers:\n",
        "not: [yaml",
        "servers:\n  default:\n    host: localhost\n    unknown: 1\n",
        "servers:\n  default:\n    port: 1\n",
        "servers:\n  default:\n    host: localhost\n    pool: 0\n",
        "servers:\n  default:\n    host: localhost\n    ca: /nothing/here\n",
        "servers:\n  default:\n    host: localhost\n    crl-file: /nothing/here\n",
        "servers:\n  default:\n    host: localhost\n    groups: no-such-group\n",
        "servers:\n  default:\n    host: localhost\n    pool-wait: 0\n",
        "servers:\n  default:\n    host: localhost\n    find-timeout: 0\n",
        "servers:\n  default:\n    host: localhost\n    remember-labels: 0\n",
        "servers:\n  default:\n    host: localhost\n    timeout: soon\n",
        "servers:\n  default:\n    host: localhost\n    retry: often\n",
        "servers:\n  default:\n    host: localhost\n    setting: mask_names=red\n",
        "servers:\n  default:\n    host: localhost\n    credential-file: /no/such/file\n",
        "servers:\n  default:\n    host: localhost\n    device-password: hunter2\n",
        "servers:\n  default:\n    host: localhost\n    password-file: /nothing/here\n",
        "default: main\nservers:\n  default:\n    host: localhost\n",
    ] {
        world.kms.config(wrong);
        assert_eq!(
            call!(world, C_Initialize(null_mut())),
            CKR_GENERAL_ERROR,
            "{wrong}"
        );
    }
    std::fs::remove_file(world.kms.config_file()).unwrap();
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_GENERAL_ERROR);
    world.kms.config(&right);
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
}

/// Without a line that says which server is the first one.
#[test]
fn the_server_called_default_is_the_first() {
    let (world, _turn) = world();
    let right = std::fs::read_to_string(world.kms.config_file()).unwrap();
    let settings = world.kms.settings(world.kms.server.port);
    world.kms.config(&format!(
        "servers:\n  archive:\n{settings}  default:\n{settings}"
    ));
    let started = call!(world, C_Initialize(null_mut()));
    world.kms.config(&right);
    assert_eq!(started, CKR_OK);
    let mut info = CK_TOKEN_INFO::default();
    assert_eq!(call!(world, C_GetTokenInfo(0, &mut info)), CKR_OK);
    assert!(info.label.starts_with(b"default "));
}

/// Addresses in PKCS#11 may have the serial number: to write the usual port does
/// not change it, and another one does.
#[test]
fn a_token_is_the_same_with_its_port_written() {
    let (world, _turn) = world();
    let right = std::fs::read_to_string(world.kms.config_file()).unwrap();
    let serial = |more: &str| {
        let config = format!("servers:\n  default:\n    host: localhost\n{more}");
        world.kms.config(&config);
        let started = call!(world, C_Initialize(null_mut()));
        world.kms.config(&right);
        assert_eq!(started, CKR_OK);
        let mut info = CK_TOKEN_INFO::default();
        assert_eq!(call!(world, C_GetTokenInfo(0, &mut info)), CKR_OK);
        assert_eq!(call!(world, C_Finalize(null_mut())), CKR_OK);
        info.serialNumber
    };
    assert_eq!(serial(""), serial("    port: 5696\n"));
    // Over HTTPS the port is the same.
    assert_eq!(serial(""), serial("    transport: json-https\n"));
    assert_ne!(serial(""), serial("    port: 9998\n"));
}

#[test]
fn wrong_arguments_are_errors() {
    let (world, _turn) = world();
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
    let bad = CKR_ARGUMENTS_BAD;
    let huge = CK_ULONG::MAX;
    assert_eq!(call!(world, C_GetInfo(null_mut())), bad);
    assert_eq!(call!(world, C_GetSlotList(1, null_mut(), null_mut())), bad);
    let (mut slot, mut none) = (9, 0);
    assert_eq!(
        call!(world, C_GetSlotList(1, &mut slot, &mut none)),
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!((slot, none), (9, 1));
    assert_eq!(call!(world, C_GetSlotInfo(0, null_mut())), bad);
    for slot in [1, huge] {
        assert_eq!(
            call!(world, C_GetTokenInfo(slot, null_mut())),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(call!(world, C_CloseAllSessions(slot)), CKR_SLOT_ID_INVALID);
    }
    let mut handle = 0;
    assert_eq!(
        call!(world, C_OpenSession(0, 0, null_mut(), None, &mut handle)),
        CKR_SESSION_PARALLEL_NOT_SUPPORTED
    );
    assert_eq!(
        call!(
            world,
            C_OpenSession(0, CKF_SERIAL_SESSION, null_mut(), None, null_mut())
        ),
        bad
    );
    assert_eq!(
        call!(world, C_GetMechanismInfo(0, CKM_MD5, null_mut())),
        CKR_MECHANISM_INVALID
    );
    for session in [0, 77, huge] {
        assert_eq!(
            call!(world, C_CloseSession(session)),
            CKR_SESSION_HANDLE_INVALID
        );
        assert_eq!(
            call!(world, C_FindObjectsInit(session, null_mut(), 0)),
            CKR_SESSION_HANDLE_INVALID
        );
    }

    let session = session(world);
    assert_eq!(call!(world, C_Login(session, CKU_USER, null_mut(), 4)), bad);
    let mut pin = [0xff_u8; 4];
    assert_eq!(
        call!(world, C_Login(session, CKU_USER, pin.as_mut_ptr(), 4)),
        CKR_PIN_INCORRECT
    );
    // Templates that lie.
    for count in [1, huge / 2, huge] {
        assert_eq!(
            call!(world, C_FindObjectsInit(session, null_mut(), count)),
            bad
        );
        assert_eq!(
            call!(world, C_GetAttributeValue(session, 1, null_mut(), count)),
            CKR_OBJECT_HANDLE_INVALID
        );
    }
    for length in [1, huge] {
        let mut lies = CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: null_mut(),
            ulValueLen: length,
        };
        assert_eq!(
            call!(world, C_FindObjectsInit(session, &mut lies, 1)),
            CKR_ATTRIBUTE_VALUE_INVALID
        );
    }
    let mut count = 0;
    assert_eq!(
        call!(world, C_FindObjects(session, &mut handle, 1, &mut count)),
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(
        call!(world, C_FindObjectsFinal(session)),
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(
        call!(world, C_FindObjectsInit(session, null_mut(), 0)),
        CKR_OK
    );
    assert_eq!(
        call!(world, C_FindObjectsInit(session, null_mut(), 0)),
        CKR_OPERATION_ACTIVE
    );
    assert_eq!(
        call!(world, C_FindObjects(session, null_mut(), 3, &mut count)),
        bad
    );
    assert_eq!(
        call!(world, C_FindObjects(session, &mut handle, 1, null_mut())),
        bad
    );
    assert_eq!(call!(world, C_FindObjectsFinal(session)), CKR_OK);

    let rsa = key(world, session, CKO_PRIVATE_KEY, CKK_RSA);
    for count in [1, huge / 2, huge] {
        assert_eq!(
            call!(world, C_GetAttributeValue(session, rsa, null_mut(), count)),
            bad
        );
    }
    assert_eq!(call!(world, C_SignInit(session, null_mut(), rsa)), bad);
    let mut raw = mechanism(CKM_RSA_PKCS);
    for key in [0, 999, huge] {
        assert_eq!(
            call!(world, C_SignInit(session, &mut raw, key)),
            CKR_KEY_HANDLE_INVALID
        );
    }
    // Parameters that are not there, of another length, or that lie.
    let mut room = [0_u8; 256];
    for (kind, length) in [
        (CKM_RSA_PKCS_PSS, 0),
        (CKM_RSA_PKCS_PSS, 3),
        (CKM_RSA_PKCS_PSS, 256),
        (CKM_RSA_PKCS, 16),
        (CKM_RSA_PKCS_PSS, size_of::<CK_RSA_PKCS_PSS_PARAMS>()),
    ] {
        let mut given = CK_MECHANISM {
            mechanism: kind,
            pParameter: room.as_mut_ptr().cast(),
            ulParameterLen: length as CK_ULONG,
        };
        assert_eq!(
            call!(world, C_SignInit(session, &mut given, rsa)),
            CKR_MECHANISM_PARAM_INVALID,
            "{kind} {length}"
        );
    }
    let mut given = CK_MECHANISM {
        ulParameterLen: huge,
        ..mechanism(CKM_RSA_PKCS_PSS)
    };
    assert_eq!(
        call!(world, C_SignInit(session, &mut given, rsa)),
        CKR_MECHANISM_PARAM_INVALID
    );
    let aes = key(world, session, CKO_SECRET_KEY, CKK_AES);
    let mut gcm = CK_GCM_PARAMS {
        pIv: null_mut(),
        ulIvLen: 12,
        ulIvBits: 96,
        pAAD: null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut given = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: (&raw mut gcm).cast(),
        ulParameterLen: size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        call!(world, C_EncryptInit(session, &mut given, aes)),
        CKR_MECHANISM_PARAM_INVALID
    );
    for kind in [CKM_AES_ECB, CKM_RSA_PKCS_OAEP, CKM_SHA256, huge] {
        assert_eq!(
            call!(world, C_EncryptInit(session, &mut mechanism(kind), aes)),
            CKR_MECHANISM_INVALID
        );
    }
    // An operation that did not begin, and one that did twice.
    let mut length = 256;
    assert_eq!(
        call!(
            world,
            C_Sign(session, room.as_mut_ptr(), 3, null_mut(), &mut length)
        ),
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(call!(world, C_SignInit(session, &mut raw, rsa)), CKR_OK);
    assert_eq!(
        call!(world, C_SignInit(session, &mut raw, rsa)),
        CKR_OPERATION_ACTIVE
    );
    // Each error ends the operation, so that another may begin.
    assert_eq!(
        call!(
            world,
            C_Sign(session, null_mut(), 9, null_mut(), &mut length)
        ),
        bad
    );
    assert_eq!(call!(world, C_SignInit(session, &mut raw, rsa)), CKR_OK);
    assert_eq!(
        call!(
            world,
            C_Sign(session, room.as_mut_ptr(), 3, null_mut(), null_mut())
        ),
        bad
    );
    assert_eq!(call!(world, C_SignInit(session, &mut raw, rsa)), CKR_OK);
    assert_eq!(
        call!(world, C_SignUpdate(session, room.as_mut_ptr(), huge)),
        // With the 32 bits of Windows it is a length there can be, and too long.
        if cfg!(windows) {
            CKR_DATA_LEN_RANGE
        } else {
            bad
        }
    );
    assert_eq!(call!(world, C_SignInit(session, &mut raw, rsa)), CKR_OK);
    let mut iv = [0_u8; 16];
    let mut cbc = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: 16,
    };
    let public = key(world, session, CKO_PUBLIC_KEY, CKK_RSA);
    let data = room.as_mut_ptr();
    for _ in 0..2 {
        assert_eq!(call!(world, C_EncryptInit(session, &mut cbc, aes)), CKR_OK);
        assert_eq!(
            call!(world, C_EncryptUpdate(session, data, 3, data, null_mut())),
            bad
        );
        assert_eq!(
            call!(world, C_VerifyInit(session, &mut raw, public)),
            CKR_OK
        );
        assert_eq!(call!(world, C_Verify(session, data, 3, null_mut(), 9)), bad);
        let mut sha256 = mechanism(CKM_SHA256);
        assert_eq!(call!(world, C_DigestInit(session, &mut sha256)), CKR_OK);
        assert_eq!(call!(world, C_DigestUpdate(session, null_mut(), 9)), bad);
        assert_eq!(call!(world, C_DigestInit(session, &mut sha256)), CKR_OK);
        assert_eq!(call!(world, C_DigestFinal(session, data, null_mut())), bad);
    }
    assert_eq!(
        call!(world, C_SeedRandom(session, null_mut(), huge)),
        CKR_RANDOM_SEED_NOT_SUPPORTED
    );
    // What the module does not have.
    let missing = CKR_FUNCTION_NOT_SUPPORTED;
    assert_eq!(
        call!(world, C_CreateObject(session, null_mut(), huge, null_mut())),
        missing
    );
    assert_eq!(
        call!(
            world,
            C_GenerateKeyPair(
                session,
                null_mut(),
                null_mut(),
                huge,
                null_mut(),
                huge,
                null_mut(),
                null_mut()
            )
        ),
        missing
    );
    assert_eq!(
        call!(world, C_WaitForSlotEvent(0, null_mut(), null_mut())),
        missing
    );
    assert_eq!(
        call!(world, C_CancelFunction(session)),
        CKR_FUNCTION_NOT_PARALLEL
    );
}

#[test]
fn random_bytes_are_written_where_there_is_room_for_them() {
    let (world, _turn) = world();
    let mut room = [0u8; 310];
    let to = room.as_mut_ptr();
    assert_eq!(
        call!(world, C_GenerateRandom(1, to, 300)),
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
    let session = session(world);
    for (session, to, length, answer) in [
        (session + 1, to, 300, CKR_SESSION_HANDLE_INVALID),
        (session, null_mut(), 300, CKR_ARGUMENTS_BAD),
        // On Windows a CK_ULONG has 32 bits: 4 GB, that a caller may have.
        #[cfg(not(windows))]
        (session, to, CK_ULONG::MAX, CKR_ARGUMENTS_BAD),
        (session, null_mut(), 0, CKR_OK),
        (session, to, 0, CKR_OK),
    ] {
        let given = call!(world, C_GenerateRandom(session, to, length));
        assert_eq!(given, answer, "{length}");
    }
    assert_eq!(room, [0; 310]);
    let to = room.as_mut_ptr();
    assert_eq!(call!(world, C_GenerateRandom(session, to, 300)), CKR_OK);
    // More than it makes at a time, and nothing after the end.
    assert!(room[290..300].iter().any(|byte| *byte != 0));
    assert_eq!(room[300..], [0; 10]);
}

#[test]
fn a_buffer_that_is_too_small_is_asked_for_again() {
    let (world, _turn) = world();
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
    let session = session(world);
    let rsa = key(world, session, CKO_PRIVATE_KEY, CKK_RSA);
    let signed = || {
        let state = world.kms.server.state.lock().unwrap();
        state.received.len()
    };
    let (mut data, mut out, mut length) = ([1_u8; 9], [0_u8; 256], 0);
    let mut sha256 = mechanism(CKM_SHA256_RSA_PKCS);
    let before = signed();
    assert_eq!(call!(world, C_SignInit(session, &mut sha256, rsa)), CKR_OK);
    for (to, given, expected) in [
        (null_mut(), 0, CKR_OK),
        (out.as_mut_ptr(), 255, CKR_BUFFER_TOO_SMALL),
        (null_mut(), 7, CKR_OK),
    ] {
        length = given;
        assert_eq!(
            call!(
                world,
                C_Sign(session, data.as_mut_ptr(), 9, to, &mut length)
            ),
            expected
        );
        assert_eq!(length, 256);
    }
    // Nobody asked the KMS to know that.
    assert_eq!((signed(), out), (before, [0; 256]));
    assert_eq!(
        call!(
            world,
            C_Sign(session, data.as_mut_ptr(), 9, out.as_mut_ptr(), &mut length)
        ),
        CKR_OK
    );
    assert_ne!(out, [0; 256]);

    // What is decrypted is as long as it is once it is decrypted. The data and
    // the result may be in the same place.
    let aes = key(world, session, CKO_SECRET_KEY, CKK_AES);
    let mut iv = [0_u8; 16];
    let mut cbc = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: 16,
    };
    let mut place = [2_u8; 16];
    length = 16;
    assert_eq!(call!(world, C_EncryptInit(session, &mut cbc, aes)), CKR_OK);
    let at = place.as_mut_ptr();
    assert_eq!(
        call!(world, C_Encrypt(session, at, 10, at, &mut length)),
        CKR_OK
    );
    assert_eq!(length, 16);
    assert_eq!(call!(world, C_DecryptInit(session, &mut cbc, aes)), CKR_OK);
    for (to, given, expected, says) in [
        (null_mut(), 0, CKR_OK, 16),
        (out.as_mut_ptr(), 9, CKR_BUFFER_TOO_SMALL, 10),
        (at, 10, CKR_OK, 10),
    ] {
        length = given;
        assert_eq!(
            call!(world, C_Decrypt(session, at, 16, to, &mut length)),
            expected
        );
        assert_eq!(length, says);
    }
    assert_eq!(place[..10], [2; 10]);

    // What comes in parts goes out at the end, whole: the last buffer is for
    // all of it (docs/pkcs11.md, of pkcs11-tool).
    let (mut data, mut sealed) = ([3_u8; 1024], [0_u8; 1040]);
    let to = sealed.as_mut_ptr();
    assert_eq!(call!(world, C_EncryptInit(session, &mut cbc, aes)), CKR_OK);
    length = 1024;
    assert_eq!(
        call!(
            world,
            C_EncryptUpdate(session, data.as_mut_ptr(), 1024, to, &mut length)
        ),
        CKR_OK
    );
    assert_eq!(length, 0);
    for (room, expected) in [(1024, CKR_BUFFER_TOO_SMALL), (1040, CKR_OK)] {
        length = room;
        assert_eq!(
            call!(world, C_EncryptFinal(session, to, &mut length)),
            expected
        );
        assert_eq!(length, 1040);
    }

    // An attribute without room says so, and the others are given.
    let (mut class, mut small) = (0 as CK_ULONG, [0_u8; 3]);
    let mut wanted = [
        attribute(CKA_MODULUS, &small),
        attribute(CKA_CLASS, &class),
        attribute(CKA_PRIME_1, &small),
        CK_ATTRIBUTE {
            type_: CKA_MODULUS,
            pValue: null_mut(),
            ulValueLen: 0,
        },
    ];
    wanted[0].pValue = small.as_mut_ptr().cast();
    wanted[1].pValue = (&raw mut class).cast();
    assert_eq!(
        call!(
            world,
            C_GetAttributeValue(session, rsa, wanted.as_mut_ptr(), 4)
        ),
        CKR_BUFFER_TOO_SMALL
    );
    let lengths = wanted.map(|one| one.ulValueLen);
    let no = CK_UNAVAILABLE_INFORMATION;
    assert_eq!(lengths, [no, size_of::<CK_ULONG>() as CK_ULONG, no, 256]);
    assert_eq!((class, small), (CKO_PRIVATE_KEY, [0; 3]));
    // Given again as it is now, one has no length, which is no room.
    assert_eq!(
        call!(
            world,
            C_GetAttributeValue(session, rsa, wanted.as_mut_ptr(), 1)
        ),
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(small, [0; 3]);
}

/// One byte more than an operation takes is said at once, however it comes.
#[test]
fn too_much_data_is_an_error() {
    let (world, _turn) = world();
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
    let session = session(world);
    let aes = key(world, session, CKO_SECRET_KEY, CKK_AES);
    let public = key(world, session, CKO_PUBLIC_KEY, CKK_RSA);
    let mut much = vec![0_u8; (15 << 20) + 1];
    let (data, size) = (much.as_mut_ptr(), much.len() as CK_ULONG);
    let mut length = 0;
    let mut ask = |size| {
        call!(
            world,
            C_EncryptUpdate(session, data, size, null_mut(), &mut length)
        )
    };
    // How long the result is, of an operation that did not begin.
    assert_eq!(ask(16), CKR_OPERATION_NOT_INITIALIZED);
    let mut iv = [0_u8; 16];
    let mut cbc = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: 16,
    };
    assert_eq!(call!(world, C_EncryptInit(session, &mut cbc, aes)), CKR_OK);
    assert_eq!(ask(16), CKR_OK);
    assert_eq!(ask(size), CKR_DATA_LEN_RANGE);
    assert_eq!(ask(16), CKR_OPERATION_NOT_INITIALIZED);

    let mut sha256 = mechanism(CKM_SHA256_RSA_PKCS);
    let mut signature = [0_u8; 256];
    let signature = signature.as_mut_ptr();
    for (size, expected) in [
        (size, CKR_DATA_LEN_RANGE),
        (size - 1, CKR_SIGNATURE_INVALID),
    ] {
        assert_eq!(
            call!(world, C_VerifyInit(session, &mut sha256, public)),
            CKR_OK
        );
        assert_eq!(
            call!(world, C_Verify(session, data, size, signature, 256)),
            expected
        );
    }
}

/// The PIN is asked to the KMS, and meanwhile the session that gave it, or the
/// module, ends: nobody is logged in then.
#[test]
fn a_login_without_its_session_is_none() {
    use std::sync::atomic::Ordering;

    let (world, _turn) = world();
    let kms = &world.kms;
    let right = std::fs::read_to_string(kms.config_file()).unwrap();
    let settings = kms.settings(kms.server.port);
    kms.config(&format!(
        "servers:\n  default:\n{settings}    username: web\n"
    ));
    let started = call!(world, C_Initialize(null_mut()));
    kms.config(&right);
    assert_eq!(started, CKR_OK);
    // Gives the PIN, and does something else before the KMS answers.
    let login = |session, meanwhile: &dyn Fn()| {
        // The KMS cannot answer without it.
        let held = kms.server.state.lock().unwrap();
        let before = kms.server.connections.load(Ordering::SeqCst);
        thread::scope(|scope| {
            let login = scope.spawn(move || {
                let mut pin = *b"s3cret";
                call!(world, C_Login(session, CKU_USER, pin.as_mut_ptr(), 6))
            });
            while kms.server.connections.load(Ordering::SeqCst) == before {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            meanwhile();
            drop(held);
            login.join().unwrap()
        })
    };
    let first = session(world);
    let close = || assert_eq!(call!(world, C_CloseSession(first)), CKR_OK);
    assert_eq!(login(first, &close), CKR_SESSION_CLOSED);
    let second = session(world);
    let mut info = CK_SESSION_INFO::default();
    assert_eq!(call!(world, C_GetSessionInfo(second, &mut info)), CKR_OK);
    let state = info.state;
    assert_eq!(state, CKS_RO_PUBLIC_SESSION);

    let end = || assert_eq!(call!(world, C_Finalize(null_mut())), CKR_OK);
    assert_eq!(login(second, &end), CKR_SESSION_CLOSED);
}

#[test]
fn it_may_end_while_others_use_it() {
    let (world, _turn) = world();
    for _ in 0..5 {
        assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let session = session(world);
                    loop {
                        let begun = call!(world, C_FindObjectsInit(session, null_mut(), 0));
                        if begun != CKR_OK {
                            break;
                        }
                        call!(world, C_FindObjectsFinal(session));
                    }
                });
            }
            thread::sleep(std::time::Duration::from_millis(30));
            assert_eq!(call!(world, C_Finalize(null_mut())), CKR_OK);
        });
    }
}

#[test]
#[cfg(unix)]
fn a_child_starts_again() {
    let (world, _turn) = world();
    assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
    let ours = session(world);
    let curve = key(world, ours, CKO_PRIVATE_KEY, CKK_EC);
    let sign = |session, key| {
        let (mut data, mut out, mut length) = ([1_u8; 9], [0_u8; 64], 64);
        let mut sha256 = mechanism(CKM_ECDSA_SHA256);
        let begun = call!(world, C_SignInit(session, &mut sha256, key));
        match begun {
            CKR_OK => call!(
                world,
                C_Sign(session, data.as_mut_ptr(), 9, out.as_mut_ptr(), &mut length)
            ),
            other => other,
        }
    };
    assert_eq!(sign(ours, curve), CKR_OK);
    // A worker that is another user cannot read what its master read.
    let config = world.kms.config_file();
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::remove_file(&config).unwrap();
    // SAFETY: the child calls the module, and ends without running anything of
    // the parent's.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let good = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let none = CKR_CRYPTOKI_NOT_INITIALIZED;
            assert_eq!(sign(ours, curve), none);
            assert_eq!(call!(world, C_Finalize(null_mut())), none);
            assert_eq!(call!(world, C_Initialize(null_mut())), CKR_OK);
            assert_eq!(sign(ours, curve), CKR_SESSION_HANDLE_INVALID);
            let session = session(world);
            let curve = key(world, session, CKO_PRIVATE_KEY, CKK_EC);
            assert_eq!(sign(session, curve), CKR_OK);
            assert_eq!(call!(world, C_Finalize(null_mut())), CKR_OK);
        }));
        // SAFETY: ends the child here.
        unsafe { libc::_exit(if good.is_ok() { 0 } else { 1 }) };
    }
    assert!(child > 0);
    let mut status = -1;
    // SAFETY: waits for the child of above.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    std::fs::write(&config, text).unwrap();
    assert_eq!(status, 0);
    // And the parent goes on, on its own connections.
    assert_eq!(sign(ours, curve), CKR_OK);
}

/// Nothing but the function that programs look for, and that of OpenSSL.
#[test]
#[cfg(target_os = "linux")]
fn it_exports_two_functions() {
    let output = std::process::Command::new("nm")
        .args(["--dynamic", "--defined-only", "--format=posix"])
        .arg(common::module())
        .output();
    let Ok(output) = output else {
        eprintln!("skipped: no `nm` here");
        return;
    };
    let symbols = String::from_utf8(output.stdout).unwrap();
    let mut names: Vec<_> = symbols
        .lines()
        .filter_map(|line| line.split(' ').next())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["C_GetFunctionList", "OSSL_provider_init"]);
}

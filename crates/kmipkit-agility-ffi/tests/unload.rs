//! A program may unload the C libraries (`dlclose`, `FreeLibrary`) while a thread
//! that called them is alive: the thread ends well, whatever OpenSSL left it to
//! run then. With the OpenSSL of the system there is nothing to see, for the
//! system keeps it: it is `vendored-openssl` that this is about.

use std::env;
use std::ffi::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::sync::mpsc;
use std::thread;

use libloading::Library;

/// The library that the program of the test has to load, by its path.
const LIBRARY: &str = "KMIPKIT_TEST_UNLOAD";

type CheckTls = unsafe extern "C" fn(*const usize, *mut *mut c_void) -> c_int;
type KeyFromPem =
    unsafe extern "C" fn(*const u8, usize, *mut *mut c_void, *mut *mut c_void) -> c_int;

/// Has a function of the library use OpenSSL in this thread.
fn use_openssl(library: &Library) {
    // SAFETY: the functions of the two headers, with their types; the options say
    // that they are eight words long, and the others are null: the defaults.
    unsafe {
        if let Ok(check) = library.get::<CheckTls>(b"kmip_options_check_tls\0") {
            let options = [size_of::<[usize; 8]>(), 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(check(options.as_ptr(), null_mut()), 0);
            return;
        }
        let read = library
            .get::<KeyFromPem>(b"kmip_agility_signing_key_from_pem\0")
            .expect("one of the two libraries");
        let (pem, mut key) = (b"not a key", null_mut());
        assert_ne!(read(pem.as_ptr(), pem.len(), &mut key, null_mut()), 0);
    }
}

/// What the program of the test does: a thread of its own uses the library, and
/// ends when it is not loaded any more.
fn unload_before_the_thread_ends(path: &Path) {
    // SAFETY: a library of this repository, which does nothing when it is loaded.
    let library = unsafe { Library::new(path) }.expect("the library loads");
    let (used, was_used) = mpsc::channel();
    let (unloaded, was_unloaded) = mpsc::channel();
    let thread = thread::spawn(move || {
        use_openssl(&library);
        used.send(library).unwrap();
        was_unloaded.recv().unwrap();
    });
    was_used.recv().unwrap().close().expect("it is unloaded");
    unloaded.send(()).unwrap();
    thread.join().unwrap();
}

/// Builds both libraries and says where they are.
fn library_dir() -> PathBuf {
    let built = Command::new(env!("CARGO"))
        .args(["build", "--quiet"])
        .args(["--package", "kmipkit-ffi"])
        .args(["--package", "kmipkit-agility-ffi"])
        .args(cfg!(feature = "vendored-openssl").then_some(
            "--features=kmipkit-ffi/vendored-openssl,kmipkit-agility-ffi/vendored-openssl",
        ))
        .status()
        .expect("cargo runs");
    assert!(built.success(), "the two C libraries do not build");
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory")
        .join("debug")
}

#[test]
fn a_thread_that_used_a_library_ends_after_it_is_unloaded() {
    // In a program of its own: what goes wrong here ends the whole of it.
    if let Some(path) = env::var_os(LIBRARY) {
        return unload_before_the_thread_ends(Path::new(&path));
    }
    let directory = library_dir();
    for name in ["kmipkit_c", "kmipkit_agility_c"] {
        let library = directory.join(libloading::library_filename(name));
        let ended = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "a_thread_that_used_a_library_ends_after_it_is_unloaded",
            ])
            .env(LIBRARY, &library)
            .output()
            .unwrap();
        assert!(ended.status.success(), "{name}: {ended:?}");
    }
}

//! The modules of the process: that of PKCS#11, made by `C_Initialize` and ended
//! by `C_Finalize`, and that of the provider of OpenSSL, which nobody ends.
//!
//! There is no lock around it. A lock is copied by `fork` as it is, and one that
//! another thread had taken would never be free in the child. There is a
//! pointer to each, and a count of the calls that are inside ([`Inside`]): a call
//! that is running when another thread ends the module goes on with what is left of
//! it, which is small and has no secret ([`Module::close`]). What is left is freed
//! by the first `C_Finalize` that finds nobody inside.
//!
//! In a child of the process the count has the calls of the parent's other threads,
//! which are not there to leave: if there was one, the child frees nothing. Nor
//! does it ever free the module that its parent had not ended ([`Module::forget`]).

#![allow(unsafe_code)]

use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst};

use cryptoki_sys::{
    CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_GENERAL_ERROR,
};

use crate::config::{self, Server};
use crate::memory::Rv;
use crate::module::Module;

struct Process {
    /// The process that made it. In a child it is not initialized, as PKCS#11
    /// says: its connections are those of the parent.
    id: u32,
    module: Module,
    /// The next of [`ENDED`], once it is there.
    next: AtomicPtr<Process>,
}

/// How many calls are inside, of any module. Not in the module: a call would have to
/// read it to count itself, and it could be freed by then.
static INSIDE: AtomicUsize = AtomicUsize::new(0);

/// The modules that ended and are not freed yet: a list, by [`Process::next`].
static ENDED: AtomicPtr<Process> = AtomicPtr::new(ptr::null_mut());

/// A call that is inside: no module it sees is freed until it is dropped.
pub struct Inside(());

impl Inside {
    pub fn enter() -> Inside {
        INSIDE.fetch_add(1, SeqCst);
        Inside(())
    }

    /// The module that is in `place`, if this process made it.
    pub fn module(&self, place: &Place) -> Rv<&Module> {
        match self.at(place.0.load(SeqCst)) {
            Some(process) if process.id == std::process::id() => Ok(&process.module),
            _ => Err(CKR_CRYPTOKI_NOT_INITIALIZED),
        }
    }

    /// What `process` points to. It was loaded from a [`Place`] after entering.
    fn at(&self, process: *mut Process) -> Option<&Process> {
        // SAFETY: null, or a `Process` that `start` published whole and nobody
        // changes but through its own locks. It is not freed while `self` lives:
        // `free` reads the count after the pointer was taken out of its place, and
        // `self` was counted before the pointer was loaded from there. These four are
        // `SeqCst`, so they have one order for every thread: either `free` sees this
        // call in the count, or this call did not find the pointer. With `Acquire` and
        // `Release` each could miss the other, as each writes one and reads the other.
        unsafe { process.as_ref() }
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        INSIDE.fetch_sub(1, SeqCst);
    }
}

/// Adds a module to those that ended. Nobody else has it, but for the calls that were
/// inside.
fn keep(ended: *mut Process) {
    let mut first = ENDED.load(SeqCst);
    loop {
        // SAFETY: only who takes it out of the list frees it, and it is not there yet.
        unsafe { &*ended }.next.store(first, SeqCst);
        match ENDED.compare_exchange(first, ended, SeqCst, SeqCst) {
            Ok(_) => return,
            Err(now) => first = now,
        }
    }
}

/// Frees `ended` and the others that ended, if nobody is inside. If not, they wait for
/// the next.
fn free(ended: *mut Process) {
    keep(ended);
    // First they are taken, and then the calls are counted: one that another thread
    // adds in between may have a call inside.
    let mut next = ENDED.swap(ptr::null_mut(), SeqCst);
    let nobody = INSIDE.load(SeqCst) == 0;
    while !next.is_null() {
        let one = next;
        // SAFETY: the list was taken whole, so nobody else has it.
        next = unsafe { &*one }.next.load(SeqCst);
        if nobody {
            // SAFETY: made by `Box::into_raw`, out of its place and of the list, and
            // with no call that could have seen it (`Inside::at`).
            drop(unsafe { Box::from_raw(one) });
        } else {
            keep(one);
        }
    }
}

/// Where a module of the process is.
pub struct Place(AtomicPtr<Process>);

/// That of the functions of PKCS#11.
pub static PKCS11: Place = Place(AtomicPtr::new(ptr::null_mut()));
/// That of the provider of OpenSSL. A program may have both, and what it ends or
/// logs out of in PKCS#11 is not the key of its TLS.
pub static OPENSSL: Place = Place(AtomicPtr::new(ptr::null_mut()));

impl Place {
    /// Makes the module of this process.
    pub fn initialize(&self) -> Rv {
        no_configuration_of_openssl()?;
        self.start(config::read)
    }

    fn start(&self, read: impl FnOnce() -> Rv<Vec<Server>>) -> Rv {
        let id = std::process::id();
        let inside = Inside::enter();
        let before = self.0.load(SeqCst);
        let old = inside.at(before);
        if old.is_some_and(|old| old.id == id) {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        // A child goes on with what its parent had read: by now it may be another
        // user, with another environment, who cannot read those files.
        let servers = match old.and_then(|old| old.module.servers()) {
            Some(servers) => servers,
            None => read()?,
        };
        let made = Box::into_raw(Box::new(Process {
            id,
            module: Module::new(servers),
            next: AtomicPtr::default(),
        }));
        match self.0.compare_exchange(before, made, SeqCst, SeqCst) {
            Ok(_) => {
                // Or it would stay here after this process ends its own. Not all of
                // it can be erased (`Token::forget`).
                if let Some(old) = old {
                    old.module.forget();
                }
                Ok(())
            }
            Err(_) => {
                // SAFETY: made above, and nobody else has seen it.
                drop(unsafe { Box::from_raw(made) });
                Err(CKR_CRYPTOKI_ALREADY_INITIALIZED)
            }
        }
    }

    /// Ends the module of this process.
    pub fn finalize(&self) -> Rv {
        let inside = Inside::enter();
        let ended = self.0.load(SeqCst);
        match inside.at(ended) {
            Some(process) if process.id == std::process::id() => {
                (self.0)
                    .compare_exchange(ended, ptr::null_mut(), SeqCst, SeqCst)
                    .map_err(|_| CKR_CRYPTOKI_NOT_INITIALIZED)?;
                process.module.close();
            }
            _ => return Err(CKR_CRYPTOKI_NOT_INITIALIZED),
        }
        drop(inside);
        free(ended);
        Ok(())
    }
}

/// Whether the program has more rights than who started it (setuid): who
/// started it wrote its environment, and would choose the KMS that says who may
/// enter.
pub fn privileged() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: reads a number the kernel gave the process.
    return unsafe { libc::getauxval(libc::AT_SECURE) } != 0;
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    // SAFETY: no arguments.
    return unsafe { libc::issetugid() } != 0;
    #[cfg(not(unix))]
    false
}

/// The OpenSSL inside the module reads no configuration file. That of the
/// machine (`OPENSSL_CONF`) is for the OpenSSL of the program, and may say that
/// its keys are in this very module.
pub fn no_configuration_of_openssl() -> Rv {
    #[cfg(feature = "vendored-openssl")]
    {
        /// `OPENSSL_INIT_NO_LOAD_CONFIG` of `openssl/crypto.h`, which
        /// openssl-sys does not have.
        const NO_LOAD_CONFIG: u64 = 0x80;
        let options = NO_LOAD_CONFIG | openssl_sys::OPENSSL_INIT_NO_ATEXIT;
        // SAFETY: may be called at any time, from any thread; the first call
        // decides.
        if unsafe { openssl_sys::OPENSSL_init_ssl(options, ptr::null()) } != 1 {
            log::error!("OpenSSL does not start");
            return Err(CKR_GENERAL_ERROR);
        }
    }
    // Without it, that of the system is the program's too, and is not touched.
    #[cfg(not(feature = "vendored-openssl"))]
    let _ = CKR_GENERAL_ERROR;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};
    use std::thread;

    use super::*;

    /// The count and the list are of the whole process.
    static TURN: Mutex<()> = Mutex::new(());

    #[test]
    fn what_ended_is_freed_when_nobody_is_inside() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let place = Place(AtomicPtr::default());
        let times = if cfg!(miri) { 50 } else { 5_000 };
        let done = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while done.load(SeqCst) < 2 {
                        let inside = Inside::enter();
                        if let Ok(module) = inside.module(&place) {
                            // Reads what would be freed, twice.
                            assert!(module.tokens.is_empty());
                            thread::yield_now();
                            assert!(module.servers().is_none_or(|servers| servers.is_empty()));
                        }
                    }
                });
            }
            // Two that end what the other made.
            for _ in 0..2 {
                scope.spawn(|| {
                    for _ in 0..times {
                        let _ = place.start(|| Ok(Vec::new()));
                        let _ = place.finalize();
                    }
                    done.fetch_add(1, SeqCst);
                });
            }
        });
        let _ = place.finalize();
        place.start(|| Ok(Vec::new())).unwrap();
        // One that is inside keeps it, and the next that ends frees both.
        let inside = Inside::enter();
        let module = inside.module(&place).unwrap();
        place.finalize().unwrap();
        assert!(!ENDED.load(SeqCst).is_null());
        assert!(module.tokens.is_empty());
        drop(inside);
        place.start(|| Ok(Vec::new())).unwrap();
        place.finalize().unwrap();
        assert!(ENDED.load(SeqCst).is_null());
        assert_eq!(INSIDE.load(SeqCst), 0);
    }

    /// A thread of the parent was inside: in the child it never leaves.
    #[test]
    #[cfg(all(unix, not(miri)))]
    fn a_child_of_a_process_with_calls_inside_frees_nothing() {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let place = Place(AtomicPtr::default());
        place.start(|| Ok(Vec::new())).unwrap();
        let inside = Inside::enter();
        // SAFETY: the child ends without running anything of the parent's.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let good = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_eq!(place.finalize(), Err(CKR_CRYPTOKI_NOT_INITIALIZED));
                for _ in 0..3 {
                    place.start(|| Ok(Vec::new())).unwrap();
                    assert!(Inside::enter().module(&place).is_ok());
                    place.finalize().unwrap();
                    assert!(!ENDED.load(SeqCst).is_null());
                }
            }));
            // SAFETY: ends the child here.
            unsafe { libc::_exit(if good.is_ok() { 0 } else { 1 }) };
        }
        assert!(child > 0);
        let mut status = -1;
        // SAFETY: waits for the child of above.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);
        drop(inside);
        place.finalize().unwrap();
        assert!(ENDED.load(SeqCst).is_null());
    }
}

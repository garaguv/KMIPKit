//! The modules of the process: that of PKCS#11, made by `C_Initialize` and ended
//! by `C_Finalize`, and that of the provider of OpenSSL, which nobody ends.
//!
//! There is no lock around it. A lock is copied by `fork` as it is, and one that
//! another thread had taken would never be free in the child. There is a
//! pointer to each, and what it points to is never freed: a call that is running when
//! another thread ends the module goes on with what is left of it. What is left
//! is small, and has no secret ([`Module::close`]).

#![allow(unsafe_code)]

use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

use cryptoki_sys::{
    CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_GENERAL_ERROR,
};

use crate::config;
use crate::memory::Rv;
use crate::module::Module;

struct Process {
    /// The process that made it. In a child it is not initialized, as PKCS#11
    /// says: its connections are those of the parent.
    id: u32,
    module: Module,
}

/// Where a module of the process is.
pub struct Place(AtomicPtr<Process>);

/// That of the functions of PKCS#11.
pub static PKCS11: Place = Place(AtomicPtr::new(ptr::null_mut()));
/// That of the provider of OpenSSL. A program may have both, and what it ends or
/// logs out of in PKCS#11 is not the key of its TLS.
pub static OPENSSL: Place = Place(AtomicPtr::new(ptr::null_mut()));

fn at(place: *mut Process) -> Option<&'static Process> {
    // SAFETY: null, or a `Process` that `initialize` published whole and nobody
    // frees or changes but through its own locks.
    unsafe { place.as_ref() }
}

impl Place {
    /// The module, if this process made it.
    pub fn current(&self) -> Rv<&'static Module> {
        match at(self.0.load(Ordering::Acquire)) {
            Some(process) if process.id == std::process::id() => Ok(&process.module),
            _ => Err(CKR_CRYPTOKI_NOT_INITIALIZED),
        }
    }

    /// Makes the module of this process.
    pub fn initialize(&self) -> Rv {
        no_configuration_of_openssl()?;
        let id = std::process::id();
        let before = self.0.load(Ordering::Acquire);
        let old = at(before);
        if old.is_some_and(|old| old.id == id) {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        // A child goes on with what its parent had read: by now it may be another
        // user, with another environment, who cannot read those files.
        let servers = match old.and_then(|old| old.module.servers()) {
            Some(servers) => servers,
            None => config::read()?,
        };
        let made = Box::into_raw(Box::new(Process {
            id,
            module: Module::new(servers),
        }));
        match (self.0).compare_exchange(before, made, Ordering::AcqRel, Ordering::Acquire) {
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
        let place = self.0.load(Ordering::Acquire);
        let module = self.current()?;
        (self.0)
            .compare_exchange(place, ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| CKR_CRYPTOKI_NOT_INITIALIZED)?;
        module.close();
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

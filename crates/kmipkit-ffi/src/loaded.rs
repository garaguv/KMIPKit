//! The library stays loaded once it was used: a program may close it
//! (`dlclose`) while a thread that called it is alive, and what that thread has
//! to run when it ends (OpenSSL's, when it is inside) would no longer be there.
//!
//! On Linux the linker says it (`build.rs`). On macOS and on Windows there is no
//! such option, and the library asks for itself. On Windows what a thread runs at
//! its end is called only while the library is there; but the threads of the library
//! itself go on after what they serve was freed (the connections of a central
//! server), and their code would no longer be there.

/// Keeps the library loaded from its first call on.
pub(crate) fn stay() {
    #[cfg(any(target_os = "macos", windows))]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(system::stay);
    }
}

#[cfg(windows)]
mod system {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    // Of libloaderapi.h.
    const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
    }

    pub(super) fn stay() {
        let mut module = null_mut();
        // SAFETY: with these flags the name is an address of this library, and
        // the library stays until the process ends; a place for its handle.
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                (stay as fn()) as *const u16,
                &mut module,
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod system {
    use std::ffi::{c_char, c_int, c_void};
    use std::mem::MaybeUninit;

    // Of dlfcn.h.
    const RTLD_LAZY: c_int = 0x1;
    const RTLD_NOLOAD: c_int = 0x10;
    const RTLD_NODELETE: c_int = 0x80;

    /// `Dl_info` of dlfcn.h.
    #[repr(C)]
    struct Info {
        file: *const c_char,
        base: *mut c_void,
        symbol: *const c_char,
        address: *mut c_void,
    }

    unsafe extern "C" {
        fn dladdr(address: *const c_void, info: *mut Info) -> c_int;
        fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
    }

    pub(super) fn stay() {
        let mut info = MaybeUninit::<Info>::uninit();
        // SAFETY: an address of this library and a place for the answer, which is
        // whole if it is not 0; the name lives as long as the library, which is
        // loaded: it is only asked for again, and never given back.
        unsafe {
            if dladdr((stay as fn()) as *const c_void, info.as_mut_ptr()) != 0 {
                dlopen(
                    info.assume_init_ref().file,
                    RTLD_LAZY | RTLD_NOLOAD | RTLD_NODELETE,
                );
            }
        }
    }
}

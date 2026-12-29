//! The library stays loaded once it was used: a program may close it
//! (`dlclose`) while a thread that called it is alive, and what that thread has
//! to run when it ends (OpenSSL's, when it is inside) would no longer be there.
//!
//! On Linux the linker says it (`build.rs`). On macOS there is no such option, and
//! the library asks for itself. On Windows nothing of the library runs then:
//! OpenSSL gives a thread nothing to run at its end, and Windows calls that of Rust
//! only while the library is there.

/// Keeps the library loaded from its first call on.
pub(crate) fn stay() {
    #[cfg(target_os = "macos")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(macos::stay);
    }
}

#[cfg(target_os = "macos")]
mod macos {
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

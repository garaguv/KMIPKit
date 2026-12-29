//! Keeps the shared library loaded once it is, on Linux (`src/loaded.rs` says why,
//! and does it on macOS and Windows). And gives it the name programs that link it will look for,
//! when it is built to be installed.
//!
//! `KMIPKIT_INSTALL_NAME` is that name: on Linux the soname
//! (`libkmipkit_c.so.0`), on macOS the install name
//! (`/usr/local/lib/libkmipkit_c.0.dylib`). The `Makefile` of this crate
//! sets it for `make install`, and that of `kmipkit-agility-ffi`, whose build
//! script this is too, for `make dist`. Without it the library has no such name, and
//! a program finds it by the path it was linked with, which is what the
//! tests and the examples do with the library in `target/`.

use std::env;

fn main() {
    let system = env::var("CARGO_CFG_TARGET_OS");
    if system.as_deref() == Ok("linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
    println!("cargo:rerun-if-env-changed=KMIPKIT_INSTALL_NAME");
    let Ok(name) = env::var("KMIPKIT_INSTALL_NAME") else {
        return;
    };
    match system.as_deref() {
        Ok("macos") => println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,{name}"),
        Ok("windows") => {}
        _ => println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,{name}"),
    }
}

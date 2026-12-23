//! The module stays loaded once it is: a program may close it (`dlclose`) while
//! a thread still has something of it to run when it ends, which would then be
//! code that is no longer there.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|of| of == "linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
}

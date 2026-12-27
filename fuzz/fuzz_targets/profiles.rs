//! A server profile file, as `profiles::load_file` and `load_str` read it, and
//! the file of a vendor, as `vendors::load_file` and `load_str` do (feature `profile-files`): any text, which is read or refused with the
//! line and the key, never a panic. A program may load a file it was
//! handed, so its loader is fuzzed as what the network sends is.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = kmipkit::profiles::validate(text);
        let _ = kmipkit::vendors::load_str(text);
    }
});

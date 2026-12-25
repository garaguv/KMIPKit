//! The PEM file with the address of a key, as the PKCS#11 module reads it when
//! OpenSSL loads it as a provider: any bytes, in lines and parts of lines as
//! OpenSSL gives them. The address is read or refused, never a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)]
#[path = "../../crates/kmipkit-pkcs11/src/provider/file.rs"]
mod file;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let block = file::block(|room| {
        let line = rest.iter().position(|&byte| byte == b'\n');
        let length = line.map_or(rest.len(), |end| end + 1).min(room.len());
        room[..length].copy_from_slice(&rest[..length]);
        rest = &rest[length..];
        length
    });
    if let Some(block) = block {
        let _ = file::address(&block);
    }
    // Without the armour, which few inputs would get right.
    let text = openssl::base64::encode_block(data);
    let label = "PKCS#11 PROVIDER URI";
    let armoured = format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n");
    let _ = file::address(armoured.as_bytes());
});

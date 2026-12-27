//! Take a key out of the server safely: wrapped (encrypted) with another
//! key, so that it never travels or rests in the clear.
//!
//! The usual reason is moving a key to another system that holds the same
//! wrapping key, or keeping a backup that is useless without the server.
//!
//! ```text
//! cargo run --example wrap_export
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::{KeyInformation, KeyValue};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, EncodingOption, WrappingMethod,
};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        // The wrapping key: it may wrap and unwrap other keys, nothing else.
        let wrapping_key = client
            .create_aes_key(256)
            .name(common::unique_name("wrapping"))
            .usage(CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY)
            .attribute(Attribute::CryptographicParameters(key_wrap()))
            .send()?
            .unique_identifier;
        // The key to take out.
        let data_key = client
            .create_aes_key(256)
            .name(common::unique_name("data"))
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()?
            .unique_identifier;

        let result = example(client, &wrapping_key, &data_key);
        common::retire(client, &data_key);
        common::retire(client, &wrapping_key);
        result
    })
}

/// AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A server
/// wraps only as the *Cryptographic Parameters* of the wrapping key say (KMIP
/// 2.1, *Key Wrapping Specification*), so the key is made with them.
fn key_wrap() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::NISTKeyWrap.into()),
        ..CryptographicParameters::default()
    }
}

fn example(
    client: &mut Client,
    wrapping_key: &Identifier,
    data_key: &Identifier,
) -> Result<(), Error> {
    client.activate(wrapping_key).send()?;
    client.activate(data_key).send()?;

    // How to wrap: encrypt the key bytes with the wrapping key.
    let specification = KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: wrapping_key.clone(),
            cryptographic_parameters: Some(key_wrap()),
        }),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        // Wrap the key bytes alone, not a TTLV structure around them: what
        // any other implementation of RFC 3394 unwraps.
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    };

    let wrapped = client.get(data_key).wrapped_with(specification).send()?;
    let block = wrapped
        .object
        .key_block()
        .ok_or_else(|| common::missing("a key block"))?;
    match &block.key_value {
        Some(KeyValue::Wrapped(bytes)) => {
            // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
            println!("the key, wrapped: {} bytes", bytes.len());
        }
        _ => return Err(common::missing("the key wrapped")),
    }
    // The key block says how it was wrapped, for whoever unwraps it.
    let how = block
        .key_wrapping_data
        .as_ref()
        .ok_or_else(|| common::missing("how it was wrapped"))?;
    println!("wrapping method: {}", how.wrapping_method);

    // For comparison, the same key in the clear. A server lets a key out
    // like this only if it is extractable and not sensitive; many keys
    // should be neither.
    let plain = client.get(data_key).send()?;
    let bytes = plain
        .object
        .key_bytes()
        .ok_or_else(|| common::missing("the key in the clear"))?;
    println!("the key, in the clear: {} bytes", bytes.len());
    Ok(())
}

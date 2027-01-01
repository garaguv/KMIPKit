//! Encrypt and decrypt with a key that never leaves the server.
//!
//! The program sends the data and gets the ciphertext back; it never sees
//! the key. This is what a KMS is for: nothing that runs the program can
//! leak the key, and the server decides who may use it.
//!
//! ```text
//! cargo run --example encrypt
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        let created = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name(common::unique_name("encrypt"))
            .send()?;
        let key = created.unique_identifier;
        client.activate(&key).send()?;

        let result = example(client, &key);
        common::retire(client, &key);
        result
    })
}

fn example(client: &mut Client, key: &kmipkit::protocol::Identifier) -> Result<(), Error> {
    // How to encrypt: AES in GCM mode, which also authenticates the data.
    let gcm = || {
        CryptographicParameters::default().with(|made| {
            made.cryptographic_algorithm = Some(CryptographicAlgorithm::Aes.into());
            made.block_cipher_mode = Some(BlockCipherMode::Gcm.into());
            made.iv_length = Some(96); // in bits
            made.tag_length = Some(16); // in bytes: GCM needs both
        })
    };
    let plaintext = b"the invoice of March";
    // Data that is authenticated but not encrypted: decrypting with other
    // additional data fails.
    let context = b"customer 42";

    let encrypted = client
        .encrypt(key, &plaintext[..])
        .parameters(gcm().random_iv(true)) // the server makes the IV
        .additional_data(&context[..])
        .send()?;
    // Three things come back, and all three are needed to decrypt: store
    // them together. None of them is secret.
    let ciphertext = encrypted
        .data
        .ok_or_else(|| common::missing("the ciphertext"))?;
    let iv = encrypted
        .iv_counter_nonce
        .ok_or_else(|| common::missing("an IV"))?;
    let tag = encrypted
        .authenticated_encryption_tag
        .ok_or_else(|| common::missing("a tag"))?;
    println!(
        "{} bytes encrypted to {} (IV {} bytes, tag {} bytes)",
        plaintext.len(),
        ciphertext.len(),
        iv.len(),
        tag.len()
    );

    let decrypted = client
        .decrypt(key, ciphertext.to_vec())
        .parameters(gcm())
        .iv(iv.clone())
        .tag(tag.clone())
        .additional_data(&context[..])
        .send()?;
    // The plaintext is a `Secret`: erased from memory when dropped, and
    // never printed by `{:?}`.
    let data = decrypted
        .data
        .ok_or_else(|| common::missing("the plaintext"))?;
    if data[..] != plaintext[..] {
        return Err(common::missing("the same plaintext"));
    }
    println!("decrypted: {}", String::from_utf8_lossy(&data));

    // With another context the server refuses: the data was tampered with.
    let tampered = client
        .decrypt(key, ciphertext.to_vec())
        .parameters(gcm())
        .iv(iv)
        .tag(tag)
        .additional_data(&b"customer 43"[..])
        .send();
    println!("with another context: {}", outcome(&tampered));
    match tampered {
        Ok(_) => Err(common::missing("a refusal")),
        Err(_) => Ok(()),
    }
}

fn outcome<T>(result: &Result<T, Error>) -> String {
    match result {
        Ok(_) => "accepted".into(),
        Err(error) => format!("refused ({error})"),
    }
}

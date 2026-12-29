//! Change the key under encrypted data without the plaintext reaching the
//! program: one batch that decrypts with the old key and encrypts with the
//! new one, on the server.
//!
//! The *Decrypt* is marked *Ephemeral*: the server keeps its output instead
//! of returning it, and the *Encrypt* after it in the batch names that
//! output instead of bytes. What comes back is only the new ciphertext.
//! This is how data moves to a new key, or a new algorithm, without the
//! plaintext ever travelling.
//!
//! ```text
//! cargo run --example reencrypt
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::Data;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        let old = new_key(client, "reencrypt-old")?;
        let new = match new_key(client, "reencrypt-new") {
            Ok(new) => new,
            Err(error) => {
                common::retire(client, &old);
                return Err(error);
            }
        };
        let result = example(client, &old, &new);
        common::retire(client, &old);
        common::retire(client, &new);
        result
    })
}

/// An active AES key that encrypts and decrypts.
fn new_key(client: &mut Client, name: &str) -> Result<Identifier, Error> {
    let key = client
        .create_aes_key(256)
        .name(common::unique_name(name))
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?
        .unique_identifier;
    client.activate(&key).send()?;
    Ok(key)
}

fn example(client: &mut Client, old: &Identifier, new: &Identifier) -> Result<(), Error> {
    // 1. Data encrypted some time ago with the old key: what a program has
    //    stored.
    let plaintext = b"the payroll of December";
    let gcm = CryptographicParameters::new()
        .block_cipher_mode(BlockCipherMode::Gcm)
        .iv_length(96) // in bits
        .tag_length(16) // in bytes: GCM needs both
        .random_iv(true); // the server makes the IV
    let stored = client
        .encrypt(old, &plaintext[..])
        .parameters(gcm.clone())
        .send()?;
    let ciphertext = stored
        .data
        .ok_or_else(|| common::missing("the ciphertext"))?;

    // 2. One message: decrypt with the old key, and encrypt with the new one
    //    what that decrypt produced. `Data::OutputOf` names the output of
    //    the last Decrypt of the batch instead of bytes. The IV and the tag
    //    the server chose (AES-GCM has both) go back with the ciphertext.
    let decrypt = client
        .decrypt(old, ciphertext.to_vec())
        .parameters(gcm.clone())
        .with(|request| {
            request.iv_counter_nonce = stored.iv_counter_nonce.clone();
            request.authenticated_encryption_tag = stored.authenticated_encryption_tag.clone();
        })
        .into_request();
    let encrypt = client
        .encrypt(new, Data::OutputOf(kmipkit::spec::Data::Decrypt.into()))
        .parameters(gcm.clone())
        .into_request();
    let mut batch = client.batch();
    let decrypted = batch.add(&decrypt)?;
    let encrypted = batch.add(&encrypt)?;
    // The plaintext stays on the server: the answer to the decrypt has no
    // data.
    batch.ephemeral(&decrypted)?;
    let results = batch.send()?;

    let came_back = results.get(&decrypted)?.data;
    println!("the plaintext came back: {}", came_back.is_some());
    // Store what decrypting it needs: the ciphertext, its IV and its tag.
    let rewrapped = results.get(&encrypted)?;
    let new_ciphertext = rewrapped
        .data
        .ok_or_else(|| common::missing("the new ciphertext"))?;
    println!(
        "encrypted again with the new key: {} bytes",
        new_ciphertext.len()
    );

    // 3. The new ciphertext opens with the new key; the old key can now be
    //    retired.
    let opened = client
        .decrypt(new, new_ciphertext.to_vec())
        .parameters(gcm)
        .with(|request| {
            request.iv_counter_nonce = rewrapped.iv_counter_nonce;
            request.authenticated_encryption_tag = rewrapped.authenticated_encryption_tag;
        })
        .send()?;
    let opened = opened
        .data
        .ok_or_else(|| common::missing("the plaintext"))?;
    if opened[..] != plaintext[..] {
        return Err(common::missing("the same plaintext"));
    }
    println!("the new key opens it: {}", String::from_utf8_lossy(&opened));
    Ok(())
}

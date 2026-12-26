//! Envelope encryption: seal data here with a key of its own, used once,
//! that a key of the KMS protects. The KMS sees 32 bytes per message, never
//! the data, and its key never leaves it.
//!
//! The context (`table=users;column=iban`) is not stored: data opens only
//! with the context it was sealed with. Many values then share a data key,
//! for fewer calls to the KMS. Then the KMS key is rotated: a
//! folder of sealed files moves to a new KMS key with `rewrap_files`, which
//! goes on where it was if it is run again. docs/envelope.md says when to use this, and how.
//!
//! ```text
//! cargo run --example envelope
//! ```

mod common;

use std::fs;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use kmipkit::client::Event;
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::Identifier;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, Error, ErrorKind};

fn main() -> ExitCode {
    common::run(|client| {
        let key = kms_key(client, "envelope")?;
        let result =
            example(client, &key.to_string()).and_then(|()| many_values(client, &key.to_string()));
        let result = result.and_then(|()| {
            let new = kms_key(client, "envelope-new")?;
            let rotated = rotate_files(client, &key.to_string(), &new.to_string());
            common::retire(client, &new);
            rotated
        });
        common::retire(client, &key);
        result
    })
}

/// An Active AES key that may Encrypt and Decrypt: a KMS key.
fn kms_key(client: &mut Client, what: &str) -> Result<Identifier, Error> {
    let created = client
        .create_aes_key(256)
        .name(common::unique_name(what))
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?;
    client.activate(&created.unique_identifier).send()?;
    Ok(created.unique_identifier)
}

/// A program that seals many values: they share a data key for up to 1000
/// values, 16 MiB or 5 minutes, and the keys it opened are kept as long. What
/// that costs in safety is in docs/envelope.md.
fn many_values(client: &mut Client, key: &str) -> Result<(), Error> {
    let minutes = Duration::from_secs(300);
    let envelope = Envelope::new(key)
        .reuse_data_key(1000, minutes)
        .reuse_data_key_bytes(16 * 1024 * 1024)
        .cache_data_keys(100, minutes);
    let calls = Arc::new(AtomicU32::new(0));
    let counted = calls.clone();
    client.set_trace(move |event| {
        if let Event::Call { .. } = event {
            counted.fetch_add(1, Ordering::Relaxed);
        }
    });
    for row in 0..100 {
        // Each value still has its own context, and a key derived for it.
        let context = format!("users.iban.{row}");
        let sealed = envelope.seal(client, b"ES91 2100 0418", context.as_bytes())?;
        envelope.open(client, &sealed, context.as_bytes())?;
    }
    println!(
        "100 values sealed and opened with {} calls to the KMS",
        calls.load(Ordering::Relaxed)
    );
    // When the KMS key is revoked, do not wait the 5 minutes.
    envelope.clear_data_keys();
    Ok(())
}

/// After a rotation of the KMS key: sealed files move from the `old` key to
/// the `new` one, in place. Only the data keys are encrypted again.
fn rotate_files(client: &mut Client, old: &str, new: &str) -> Result<(), Error> {
    let folder = std::env::temp_dir().join(common::unique_name("envelope-files"));
    fs::create_dir_all(&folder).expect("a temporary folder");
    let mut files = Vec::new();
    for name in ["a.sealed", "b.sealed"] {
        let file = folder.join(name);
        let sealed = Envelope::new(old).seal(client, b"a backup", b"backups")?;
        fs::write(&file, sealed).expect("a sealed file");
        files.push(file);
    }

    // The new key seals; the old one is still accepted, to open what it sealed.
    let envelope = Envelope::new(new).accept(old);
    let report = envelope.rewrap_files(client, &files);
    println!(
        "rewrap_files: {} rewrapped, {} failed",
        report.rewrapped,
        report.failed.len()
    );
    // A second run (as after a stop) finds by their header that they are done.
    let again = envelope.rewrap_files(client, &files);
    println!(
        "again: {} rewrapped, {} already done",
        again.rewrapped, again.already
    );
    let _ = fs::remove_dir_all(&folder);
    Ok(())
}

fn example(client: &mut Client, key: &str) -> Result<(), Error> {
    let envelope = Envelope::new(key);
    let iban = b"ES91 2100 0418 4502 0005 1332";
    let context = b"table=users;column=iban";

    // One Encrypt of the KMS: it encrypts the data key, not the data.
    let sealed = envelope.seal(client, iban, context)?;
    // What the sealed data says of itself, without the KMS.
    let info = envelope::info(&sealed)?;
    let named = if info.key == key {
        "created here"
    } else {
        &info.key
    };
    println!(
        "{} bytes sealed to {}, under the KMS key {named}",
        iban.len(),
        sealed.len()
    );

    // One Decrypt of the KMS. The data is a `Secret`, erased when dropped.
    let opened = envelope.open(client, &sealed, context)?;
    println!("opened: {}", String::from_utf8_lossy(&opened));

    // The suite 2: the nonces are made inside the cryptographic module. Any
    // envelope reads both suites. docs/envelope.md says when to use it.
    let second = Envelope::new(key).suite(2).seal(client, iban, context)?;
    let opened = envelope.open(client, &second, context)?;
    println!("with suite 2: {} bytes open too", opened.len());

    // With another context it does not open.
    let moved = envelope.open(client, &sealed, b"table=users;column=name");
    match moved {
        Err(error) if error.kind() == ErrorKind::Integrity => {
            println!("with another context: {}", error.kind());
            Ok(())
        }
        _ => panic!("sealed data opened with another context"),
    }
}

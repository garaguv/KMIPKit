//! Accept only policies signed by whoever administers them: a store given a
//! public key refuses a version that is not signed with its private key, or
//! that was changed after it was signed, or that is older than the one in
//! force, and keeps the previous one.
//!
//! The keys are made here, in memory; a real program reads the public key
//! from a file, and only whoever signs the policies has the private one.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_signed
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;

use kmipkit::Error;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit_agility::{ChangeKind, Mode, SigningKey, Source, Store, TrustedKey};
use openssl::pkey::PKey;

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    let folder = std::env::temp_dir().join(common::unique_name("signed"));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;

    // 1. An Ed25519 key pair: the private key signs, the public key is what
    //    the program trusts. ML-DSA, ECDSA and RSA keys work the same way.
    let pair = PKey::generate_ed25519()?;
    let signing = SigningKey::from_pem(&pair.private_key_to_pem_pkcs8()?)?;
    let trusted = TrustedKey::from_pem(&pair.public_key_to_pem()?)?;

    // 2. The policy, signed: its last line is the signature.
    common::replace(folder, "payments.yaml", &signing.sign(PAYMENTS)?)?;
    let store = Store::builder(Source::folder(folder))
        .signed_by(trusted)
        .build();
    let guard = store.guard(Mode::Enforce)?;
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &name)?;
    println!("made {} as the signed recipe says", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);

    // 3. Someone changes the file without the private key, to let 128-bit
    //    AES keys in: refused, and the signed version stays.
    let signed = std::fs::read_to_string(folder.join("payments.yaml"))?;
    common::replace(
        folder,
        "payments.yaml",
        &signed.replace("at_least: 256", "at_least: 128"),
    )?;
    let changes = store.refresh();
    let [change] = &changes[..] else {
        return Err(format!("the store said {changes:?} of the change").into());
    };
    if change.kind != ChangeKind::Invalid {
        return Err("an unsigned change was put in force".into());
    }
    println!("the store says: {}", change.message);
    match client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 128, KeyPurpose::Encrypt)?
        .name(common::unique_name("aes-128"))
        .send()
    {
        Err(Error::Refused(_)) => println!("AES-128 is still refused"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("an unsigned change was put in force".into());
        }
    }

    // 4. A new version, with a higher serial, signed with the private key:
    //    put in force. A signed version is replaced only by a later one.
    let next = PAYMENTS
        .replace("serial: 1", "serial: 2")
        .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    common::replace(folder, "payments.yaml", &signing.sign(&next)?)?;
    for change in store.refresh() {
        println!(
            "the store says of the new signed version: {:?}",
            change.kind
        );
    }

    // 5. The first version again, as whoever took the folder over would put
    //    it back: its signature is good, its serial is not higher. Refused.
    common::replace(folder, "payments.yaml", &signing.sign(PAYMENTS)?)?;
    for change in store.refresh() {
        println!(
            "the store says of the older signed version: {}",
            change.message
        );
    }
    Ok(())
}

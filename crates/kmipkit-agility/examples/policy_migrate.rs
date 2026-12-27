//! The policy changes, and the program follows it: a key of 128 bits is
//! replaced by one of 256, what it encrypted is encrypted again, and a
//! document gets two signatures, of two algorithms. It destroys at the end
//! only the keys it made.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_migrate
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, HashingAlgorithm, MaskGenerator,
    PaddingMethod,
};
use kmipkit::{Client, Error};
use kmipkit_agility::{
    Created, Encrypted, Guard, KeyError, Mode, Policy, ReencryptOptions, SignWith, VerifyOptions,
};

/// The policy, with the length of its data keys.
fn policy(length: u32) -> Result<Policy, kmipkit_agility::PolicyError> {
    Policy::from_yaml(&format!(
        "format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {length}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  archive-ed25519:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
"
    ))
}

fn main() -> ExitCode {
    let (before, after) = match (policy(128), policy(256)) {
        (Ok(before), Ok(after)) => (before, after),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(before, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let mut mine = Vec::new();
        let result = data(&guard, client, after, &mut mine)
            .and_then(|()| signatures(&guard, client, &mut mine));
        for key in &mine {
            common::retire(client, key);
        }
        result
    })
}

/// An *Active* key by recipe, noted in `mine`.
fn make(
    guard: &Guard,
    client: &mut Client,
    (recipe, name): (&str, &str),
    mine: &mut Vec<Identifier>,
) -> Result<Created, Error> {
    let made = guard.create_key(client, recipe, name)?;
    mine.push(made.unique_identifier.clone());
    mine.extend(made.public_key.clone());
    client.activate(&made.unique_identifier).send()?;
    if let Some(public) = &made.public_key {
        client.activate(public).send()?;
    }
    Ok(made)
}

fn data(
    guard: &Guard,
    client: &mut Client,
    after: Policy,
    mine: &mut Vec<Identifier>,
) -> Result<(), Error> {
    let name = common::unique_name("archive");
    let old = make(guard, client, ("archive-dek", &name), mine)?;
    let letter = b"letter 1: dear all";
    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(96),  // in bits
        tag_length: Some(16), // in bytes: GCM needs both
        ..CryptographicParameters::default()
    };
    // To encrypt, the server makes the IV, and returns it.
    let random_iv = CryptographicParameters {
        random_iv: Some(true),
        ..gcm.clone()
    };
    let answer = client
        .encrypt(&old.unique_identifier, &letter[..])
        .parameters(random_iv.clone())
        .additional_data(&b"shelf 7"[..])
        .send()?;
    // What the program keeps: all that Decrypt needs.
    let kept = Encrypted::try_from(answer)?
        .additional_data(&b"shelf 7"[..])
        .parameters(gcm.clone());

    // The policy asks for 256 bits from now on.
    guard.set_policy(after);
    if let Some(migrated) = guard.migrate(client, "archive-dek", &name)? {
        mine.push(migrated.created.unique_identifier.clone());
        let state = migrated.state.map_or("not known", Enumeration::name);
        println!("migrated: the new key is {state}");
        // The new key was made all the same: with a problem that the name
        // did not move, migrate again goes on with it.
        for problem in &migrated.problems {
            println!("problem: {:?}: {problem}", problem.kind);
        }
        let in_use = guard.key(client, &name)?;
        println!(
            "the name leads to the new key: {}",
            in_use == migrated.created.unique_identifier
        );
    }
    let again = guard.migrate(client, "archive-dek", &name)?;
    println!("there is nothing more to migrate: {}", again.is_none());

    // First without the plaintext leaving the server; if it cannot, this
    // program accepts that it comes and goes back.
    let options = ReencryptOptions::default().parameters(random_iv);
    let moved = match guard.reencrypt(client, "archive-dek", &name, &kept, &options) {
        Err(KeyError::PlaintextNeeded(_)) => {
            println!("the server needs the plaintext to come to the program");
            let options = options.through_the_client(true);
            guard.reencrypt(client, "archive-dek", &name, &kept, &options)?
        }
        other => other?,
    };
    if let Some(moved) = moved {
        // Here a program stores `moved` whole, and only then drops `kept`.
        let mut decrypt = client
            .decrypt(&moved.unique_identifier, moved.data)
            .parameters(gcm)
            .additional_data(&b"shelf 7"[..]);
        if let (Some(iv), Some(tag)) = (moved.iv_counter_nonce, moved.authenticated_encryption_tag)
        {
            decrypt = decrypt.iv(iv).tag(tag);
        }
        let read = decrypt.send()?.data.unwrap_or_default();
        println!(
            "the letter is read with the new key: {}",
            read[..] == letter[..] && moved.unique_identifier != old.unique_identifier
        );
    }
    Ok(())
}

fn signatures(guard: &Guard, client: &mut Client, mine: &mut Vec<Identifier>) -> Result<(), Error> {
    let (rsa, ed25519) = (common::unique_name("rsa"), common::unique_name("ed25519"));
    make(guard, client, ("archive-rsa", &rsa), mine)?;
    make(guard, client, ("archive-ed25519", &ed25519), mine)?;
    // An RSA key has to be told how it signs; Ed25519 has one way.
    let pss = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
        padding_method: Some(PaddingMethod::Pss.into()),
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        salt_length: Some(32), // that of the digest
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::default()
    };
    let keys = [
        SignWith::new("archive-rsa", rsa).parameters(pss),
        SignWith::new("archive-ed25519", ed25519),
    ];
    let contract = b"contract 1";
    let mut signed = guard.sign_dual(client, &keys, contract)?;
    let both = VerifyOptions::default();
    let checks = guard.verify_dual(client, contract, &signed, both)?;
    println!("the two signatures: {}, {}", checks[0], checks[1]);

    // One that is not right is enough to refuse both, by default.
    signed[0].signature[0] ^= 1;
    let refused = guard.verify_dual(client, contract, &signed, both);
    println!(
        "with one altered, refused: {}",
        matches!(refused, Err(KeyError::NotVerified { .. }))
    );
    let one = both.one_is_enough(true);
    let checks = guard.verify_dual(client, contract, &signed, one)?;
    println!("if one is enough: {}, {}", checks[0], checks[1]);
    Ok(())
}

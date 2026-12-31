//! Post-quantum keys that never leave the server: sign and verify with
//! ML-DSA, and agree on an AES key with ML-KEM.
//!
//! ```text
//! cargo run --example post_quantum
//! ```
//!
//! It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
//! *Encapsulate* and *Decapsulate*, and the library then refuses the first
//! request without sending it. From 1.2.0 on.

mod common;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::client::WithAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{CreateKeyPairRequest, DerivationParameters};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod,
    HashingAlgorithm, KemAlgorithm, ObjectType, ValidityIndicator,
};
use kmipkit::{Client, Error, Secret};

/// How the AES key comes from the secret: HKDF (RFC 5869), as is usual with ML-KEM. For a
/// server without it, another that derives from a *Secret Data*, such as *HMAC*: both sides
/// use the same one.
const DERIVATION: DerivationMethod = DerivationMethod::Hkdf;

fn main() -> ExitCode {
    common::run(|client| {
        // What was made, to remove it at the end whatever happens.
        let mut made = Vec::new();
        let result = signatures(client, &mut made).and_then(|()| key_agreement(client, &mut made));
        for id in made.iter().rev() {
            common::retire(client, id);
        }
        result
    })
}

/// ML-DSA (FIPS 204): the private key signs, the public key verifies.
fn signatures(client: &mut Client, made: &mut Vec<Identifier>) -> Result<(), Error> {
    let (private, public) = active_pair(
        client,
        CryptographicAlgorithm::MlDsa65,
        CryptographicUsageMask::SIGN,
        CryptographicUsageMask::VERIFY,
        made,
    )?;

    let document = b"pay 100 to Ana";
    let signature = client
        .sign(&private, &document[..])
        .send()?
        .signature_data
        .ok_or_else(|| common::missing("the signature"))?;
    println!("ML-DSA-65: a signature of {} bytes", signature.len());

    for (what, data) in [
        ("the document", &document[..]),
        ("an altered document", &b"pay 900 to Ana"[..]),
    ] {
        let verified = client
            .signature_verify(&public, data, signature.clone())
            .send()?;
        let valid = verified.validity_indicator == Some(ValidityIndicator::Valid.into());
        println!("{what}: valid = {valid}");
    }
    Ok(())
}

/// ML-KEM (FIPS 203): the sender, with the public key, and the receiver,
/// with the private key, end with the same secret, and an AES key from it.
/// Here one program is both.
fn key_agreement(client: &mut Client, made: &mut Vec<Identifier>) -> Result<(), Error> {
    let (private, public) = active_pair(
        client,
        CryptographicAlgorithm::MlKem768,
        CryptographicUsageMask::KEY_AGREEMENT,
        CryptographicUsageMask::KEY_AGREEMENT,
        made,
    )?;

    // The secret is a Secret Data object that other keys are derived from.
    let kem = CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem);
    let attributes = vec![
        Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY),
        Attribute::ActivationDate(now()),
    ];

    let sent = client
        .encapsulate(&public)
        .parameters(kem.clone())
        .with(|request| request.attributes = Some(attributes.clone()))
        .send()?;
    made.push(sent.unique_identifier.clone());
    println!("ML-KEM-768: {} bytes to send", sent.data.len());

    // Only `sent.data` travels from one to the other.
    let received = client
        .decapsulate(&private, sent.data)
        .parameters(kem)
        .with(|request| request.attributes = Some(attributes))
        .send()?;
    made.push(received.unique_identifier.clone());

    let sender_key = aes_key(client, &sent.unique_identifier, made)?;
    let receiver_key = aes_key(client, &received.unique_identifier, made)?;

    // AES-GCM decrypts only with the key it was encrypted with. That is also
    // the check that both have the same secret: ML-KEM gives no error, but
    // another secret, when what was sent arrives changed.
    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(96),   // in bits
        tag_length: Some(16),  // in bytes: GCM needs both
        random_iv: Some(true), // the server makes the IV
        ..CryptographicParameters::default()
    };
    let encrypted = client
        .encrypt(&sender_key, &b"hello, receiver"[..])
        .parameters(gcm.clone())
        .send()?;
    let ciphertext = encrypted
        .data
        .ok_or_else(|| common::missing("the ciphertext"))?;
    let decrypted = client
        .decrypt(&receiver_key, ciphertext)
        .parameters(gcm)
        .with(|request| {
            request.iv_counter_nonce = encrypted.iv_counter_nonce;
            request.authenticated_encryption_tag = encrypted.authenticated_encryption_tag;
        })
        .send()?;
    let text = decrypted
        .data
        .ok_or_else(|| common::missing("the plaintext"))?;
    println!("the receiver reads: {}", String::from_utf8_lossy(&text));
    Ok(())
}

/// A new key pair, Active: its private key and its public key. The algorithm
/// says the parameter set, which fixes the sizes: there is no *Cryptographic
/// Length* to give, so the request is written with its fields, and not with
/// `client.create_key_pair(algorithm, length, purpose)`.
fn active_pair(
    client: &mut Client,
    algorithm: CryptographicAlgorithm,
    private_usage: CryptographicUsageMask,
    public_usage: CryptographicUsageMask,
    made: &mut Vec<Identifier>,
) -> Result<(Identifier, Identifier), Error> {
    let pair = client.send(&CreateKeyPairRequest {
        common_attributes: Some(vec![Attribute::CryptographicAlgorithm(algorithm.into())]),
        private_key_attributes: Some(vec![Attribute::CryptographicUsageMask(private_usage)]),
        public_key_attributes: Some(vec![Attribute::CryptographicUsageMask(public_usage)]),
        ..CreateKeyPairRequest::default()
    })?;
    let private = pair.private_key_unique_identifier;
    let public = pair.public_key_unique_identifier;
    made.extend([private.clone(), public.clone()]);
    client.activate(&private).send()?;
    client.activate(&public).send()?;
    Ok((private, public))
}

/// An AES-256 key derived from a shared secret with [`DERIVATION`] and SHA-256. The
/// same secret and the same *Derivation Data* give the same key on both sides.
fn aes_key(
    client: &mut Client,
    secret: &Identifier,
    made: &mut Vec<Identifier>,
) -> Result<Identifier, Error> {
    let parameters = DerivationParameters {
        cryptographic_parameters: Some(
            CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256),
        ),
        derivation_data: vec![Secret::new(b"kmipkit example, messages".to_vec())],
        ..DerivationParameters::default()
    };
    let derived = client
        .derive_key(ObjectType::SymmetricKey, secret, DERIVATION, parameters)
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .activation_date(now())
        .send()?;
    made.push(derived.unique_identifier.clone());
    Ok(derived.unique_identifier)
}

/// Now, in seconds since the Unix epoch.
fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a clock after 1970").as_secs() as i64
}

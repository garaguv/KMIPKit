//! Sign with a private key that never leaves the server, and verify the
//! signature.
//!
//! ```text
//! cargo run --example sign
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod, ValidityIndicator,
};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        // A key pair is two objects: the private key signs, the public key
        // verifies. Each gets its own usage mask.
        let pair = client
            .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
            .unwrap()
            .send()?;
        let (private, public) = (
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        );
        let result = example(client, &private, &public);
        common::retire(client, &private);
        common::retire(client, &public);
        result
    })
}

fn example(client: &mut Client, private: &Identifier, public: &Identifier) -> Result<(), Error> {
    client.activate(private).send()?;
    client.activate(public).send()?;

    // RSASSA-PSS with SHA-256. Saying it in every request, instead of
    // relying on what the server does by default, gives the same signature
    // scheme on every server.
    let pss = || {
        CryptographicParameters::default().with(|made| {
            made.cryptographic_algorithm = Some(CryptographicAlgorithm::Rsa.into());
            made.padding_method = Some(PaddingMethod::Pss.into());
            made.hashing_algorithm = Some(HashingAlgorithm::Sha256.into());
            made.salt_length = Some(32); // that of the digest
            made.mask_generator = Some(MaskGenerator::Mgf1.into());
            made.mask_generator_hashing_algorithm = Some(HashingAlgorithm::Sha256.into());
        })
    };
    let document = b"pay 100 to Ana";

    let signed = client
        .sign(private, &document[..])
        .parameters(pss())
        .send()?;
    let signature = signed
        .signature_data
        .ok_or_else(|| common::missing("the signature"))?;
    println!("signature of {} bytes", signature.len());

    // Anyone with the public key can verify: here the server does. (The
    // public key can also be fetched with `get` and used locally.)
    let valid = |client: &mut Client, data: &[u8]| -> Result<bool, Error> {
        let verified = client
            .signature_verify(public, data, signature.clone())
            .parameters(pss())
            .send()?;
        Ok(verified.validity_indicator == Some(ValidityIndicator::Valid.into()))
    };
    println!("the document: valid = {}", valid(client, document)?);
    println!(
        "another document: valid = {}",
        valid(client, b"pay 900 to Ana")?
    );
    Ok(())
}

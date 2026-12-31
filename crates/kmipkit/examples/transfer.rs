//! Move the keys of one KMIP server to another, without any of them being in
//! clear in this program: first a rehearsal, which changes nothing, and then the
//! transfer, with its report and the table of old and new identifiers.
//!
//! The source is the server of every example (`KMIP_HOST`...); the target is
//! named the same way, with `KMIP_TARGET_HOST`, `KMIP_TARGET_PORT`,
//! `KMIP_TARGET_CA`, `KMIP_TARGET_CERT` and `KMIP_TARGET_KEY` (those that are not
//! set are as in the source).
//!
//! ```text
//! KMIP_TARGET_HOST=new-kms.example.com cargo run --example transfer
//! ```

mod common;

use std::path::Path;
use std::process::ExitCode;

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::{KeyInformation, ManagedObject};
use kmipkit::protocol::operations::{ImportRequest, KeyPurpose, KeyWrappingSpecification};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, EncodingOption,
    HashingAlgorithm, KeyWrapType, MaskGenerator, ObjectType, PaddingMethod, State, WrappingMethod,
};
use kmipkit::transfer::{TransferOptions, transfer};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|source| {
        let mut target = target()?;
        // A key to move; yours are there already.
        let key = source
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name(common::unique_name("transfer"))
            .send()?
            .unique_identifier;
        let (in_source, in_target) = wrapping_key_in_both(source, &mut target)?;

        let result = example(
            source,
            &mut target,
            &key.to_string(),
            &in_source,
            &in_target,
        );

        common::retire(source, &key);
        common::retire(source, &in_source.into());
        common::retire(&mut target, &in_target.into());
        result
    })
}

fn example(
    source: &mut Client,
    target: &mut Client,
    key: &str,
    in_source: &str,
    in_target: &str,
) -> Result<(), Error> {
    // `TransferOptions::everything()`, every object the client can see. The example
    // leaves the others alone.
    let options = TransferOptions::only([key]).wrapping_key(in_source, in_target);
    // In a new folder: the temporary one is shared, and a file of that name
    // could be there already.
    let folder = std::env::temp_dir().join(common::unique_name("transfer"));
    std::fs::create_dir(&folder).expect("a new temporary folder");
    let journal = folder.join("old-kms.journal");

    let rehearsal = transfer(
        source,
        target,
        "old-kms",
        &journal,
        &options.clone().dry_run(true),
    )?;
    print!("{}", rehearsal.to_text());

    let report = transfer(source, target, "old-kms", &journal, &options)?;
    print!("\n{}", report.to_text());
    print!("\n{}", report.to_csv());
    // report.to_json() has all of it, for a program.

    for object in &report.objects {
        // Only what this run made: with no way, it was there already.
        if object.way.is_some()
            && let Some(id) = &object.target_id
        {
            common::retire(target, &id.as_str().into());
        }
    }
    let _ = std::fs::remove_dir_all(&folder);
    Ok(())
}

/// Puts the same AES key in both servers without it being in clear here: the
/// target makes an RSA key pair, the source wraps the AES key with its public key,
/// and the target unwraps it. It takes a source that wraps with RSA-OAEP and a
/// target with *Import*; docs/transfer.md has the other ways.
fn wrapping_key_in_both(
    source: &mut Client,
    target: &mut Client,
) -> Result<(String, String), Error> {
    let oaep = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
        padding_method: Some(PaddingMethod::Oaep.into()),
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..Default::default()
    };
    // What `transfer` wraps with: the servers check that the key says it.
    let key_wrap = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding.into()),
        ..Default::default()
    };

    let pair = target
        .create_key_pair(CryptographicAlgorithm::Rsa, 3072, KeyPurpose::Wrap)?
        .usage(
            CryptographicUsageMask::UNWRAP_KEY,
            CryptographicUsageMask::WRAP_KEY,
        )
        .attribute(Attribute::CryptographicParameters(oaep.clone()))
        .send()?;
    let (private, public) = (
        pair.private_key_unique_identifier,
        pair.public_key_unique_identifier,
    );
    target.activate(&private).send()?;
    let public_key = target.get(&public).send()?.object;

    let once = source
        .register(public_key)
        .attribute(Attribute::CryptographicAlgorithm(
            CryptographicAlgorithm::Rsa.into(),
        ))
        .attribute(Attribute::CryptographicLength(3072))
        .usage(CryptographicUsageMask::WRAP_KEY)
        .attribute(Attribute::CryptographicParameters(oaep.clone()))
        .send()?
        .unique_identifier;
    source.activate(&once).send()?;
    let usage = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    let in_source = source
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .usage(usage)
        .attribute(Attribute::CryptographicParameters(key_wrap.clone()))
        .send()?
        .unique_identifier;
    source.activate(&in_source).send()?;

    let mut wrapped = source
        .get(&in_source)
        .wrapped_with(KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: once.clone(),
                cryptographic_parameters: Some(oaep.clone()),
            }),
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        })
        .send()?
        .object;
    // The target knows the pair by another identifier.
    if let ManagedObject::SymmetricKey(block) = &mut wrapped
        && let Some(how) = &mut block.key_wrapping_data
    {
        how.encryption_key_information = Some(KeyInformation {
            unique_identifier: private.clone(),
            cryptographic_parameters: Some(oaep),
        });
    }
    let in_target = target
        .send(&ImportRequest {
            unique_identifier: in_source.clone(),
            object_type: ObjectType::SymmetricKey.into(),
            replace_existing: None,
            key_wrap_type: Some(KeyWrapType::NotWrapped.into()),
            attributes: vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                Attribute::CryptographicLength(256),
                Attribute::CryptographicUsageMask(usage),
                Attribute::CryptographicParameters(key_wrap),
                Attribute::State(State::Active.into()),
            ],
            object: wrapped,
        })?
        .unique_identifier;

    common::retire(source, &once);
    common::retire(target, &private);
    common::retire(target, &public);
    Ok((in_source.to_string(), in_target.to_string()))
}

/// Connects to the target.
fn target() -> Result<Client, Error> {
    let of = |name: &str| {
        common::variable(&format!("KMIP_TARGET_{name}"))
            .or_else(|| common::variable(&format!("KMIP_{name}")))
    };
    let mut tls = TlsConfig::new();
    if let Some(ca) = of("CA") {
        tls = tls.ca_file(Path::new(&ca));
    }
    if let (Some(certificate), Some(key)) = (of("CERT"), of("KEY")) {
        tls = tls.identity_files(certificate, key);
    }
    let mut builder = Client::builder(of("HOST").unwrap_or_else(|| "localhost".into())).tls(tls);
    if let Some(port) = of("PORT") {
        builder = builder.port(port.parse().expect("KMIP_TARGET_PORT is a number"));
    }
    builder.connect()
}

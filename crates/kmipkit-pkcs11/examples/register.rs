//! Registers a private key and its certificate in a KMIP server as the PKCS#11
//! module needs them (docs/pkcs11.md): the private key, its public key and the
//! certificate, each linked to the others.
//!
//! ```text
//! KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//!     cargo run -p kmipkit-pkcs11 --example register -- web key.pem certificate.pem
//! ```
//!
//! The first argument is the name of the private key, what `CKA_LABEL` is. Names
//! are unique in a KMIP server, so the public key is `web-public` and the
//! certificate `web-certificate`. It prints the identifier of the private key,
//! the `CKA_ID` of the three. Without a certificate it registers the two keys. The environment is that of the examples of the
//! library (crates/kmipkit/examples/README.md).

#[path = "../../kmipkit/examples/common/mod.rs"]
#[allow(missing_docs)]
mod common;

use std::error::Error;

use kmipkit::Client;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Link;
use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType, LinkType,
};
use openssl::pkey::PKey;
use openssl::x509::X509;

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (name, key, certificate) = match &arguments[..] {
        [name, key] => (name, key, None),
        [name, key, certificate] => (name, key, Some(certificate)),
        _ => return Err("register NAME KEY.PEM [CERTIFICATE.PEM]".into()),
    };
    let key = std::fs::read(key)?;
    let certificate = certificate.map(std::fs::read).transpose()?;
    let mut client = common::builder().connect()?;
    let id = register(&mut client, name, &key, certificate.as_deref())?;
    println!("{id}");
    Ok(())
}

/// Registers the three and gives the identifier of the private key.
pub fn register(
    client: &mut Client,
    name: &str,
    key: &[u8],
    certificate: Option<&[u8]>,
) -> Result<Identifier, Box<dyn Error>> {
    let key = PKey::private_key_from_pem(key)?;
    let algorithm = match key.rsa() {
        Ok(_) => CryptographicAlgorithm::Rsa,
        Err(_) => CryptographicAlgorithm::Ec,
    };
    let block = |format, der: Vec<u8>| {
        KeyBlock::new(format, der)
            .cryptographic_algorithm(algorithm)
            .cryptographic_length(key.bits() as i32)
    };
    let private = block(KeyFormatType::Pkcs8, key.private_key_to_pkcs8()?);
    let public = block(KeyFormatType::X509, key.public_key_to_der()?);
    let version = client.version();
    let link = |kind, to: &Identifier| Link::new(kind, to.clone()).to_attribute(version);

    let private = client
        .register(ManagedObject::PrivateKey(private))
        .name(name)
        .usage(CryptographicUsageMask::SIGN)
        .send()?
        .unique_identifier;
    let public = client
        .register(ManagedObject::PublicKey(public))
        .name(format!("{name}-public"))
        .usage(CryptographicUsageMask::VERIFY)
        .attribute(link(LinkType::PrivateKeyLink, &private)?)
        .send()?
        .unique_identifier;
    // The private key could not name what was not there yet.
    client
        .add_attribute(&private, link(LinkType::PublicKeyLink, &public)?)
        .send()?;
    if let Some(certificate) = certificate {
        let der = X509::from_pem(certificate)?.to_der()?;
        client
            .register(ManagedObject::Certificate(Certificate::new(
                CertificateType::X509,
                der,
            )))
            .name(format!("{name}-certificate"))
            .attribute(link(LinkType::PublicKeyLink, &public)?)
            .send()?;
    }
    client.activate(&private).send()?;
    client.activate(&public).send()?;
    Ok(private)
}

//! Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps
//! it with the public key AWS gives, and the program writes the file that
//! `aws kms import-key-material` takes. For Azure and Google it is the same
//! call with another `Cloud` (docs/byok.md has the commands of each).
//!
//! ```text
//! WRAPPING_KEY=WrappingPublicKey.bin cargo run --example byok
//! ```

mod common;

use std::path::PathBuf;
use std::process::ExitCode;

use kmipkit::byok::{self, Cloud};
use kmipkit::protocol::Identifier;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    let Some(wrapping_key) = std::env::var_os("WRAPPING_KEY").map(PathBuf::from) else {
        eprintln!("WRAPPING_KEY is not set: the file with the public key the cloud gave");
        return ExitCode::FAILURE;
    };
    common::run(|client| {
        // The key to take to the cloud; yours is there already. The KMS lets it
        // out wrapped, and never in clear.
        let key = client
            .create_aes_key(256)
            .name(common::unique_name("byok"))
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()?
            .unique_identifier;
        let result = example(client, &key, &wrapping_key);
        common::retire(client, &key);
        result
    })
}

fn example(client: &mut Client, key: &Identifier, wrapping_key: &PathBuf) -> Result<(), Error> {
    let public = std::fs::read(wrapping_key).expect("the file of WRAPPING_KEY can be read");

    let wrapped = byok::wrap(client, key, Cloud::Aws, &public)?;

    let file = wrapping_key.with_file_name("EncryptedKeyMaterial.bin");
    std::fs::write(&file, &wrapped).expect("the file can be written");
    println!("wrote {} bytes for AWS KMS", wrapped.len());
    Ok(())
}

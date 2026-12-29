//! The key of a tape, as the *Tape Library Client* profile of KMIP asks: made
//! with the barcode of the cartridge and with the bytes (the KAD) by which the
//! tape names it, and found again with what the tape says (docs/tape.md).
//!
//! ```text
//! cargo run --example tape
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicUsageMask, ObjectType};
use kmipkit::tape::{self, TapeFormat};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        // The program chooses it, writes it on the tape and never repeats it:
        // at most 32 bytes of unauthenticated KAD and 60 of authenticated in LTO-6.
        // This one is new for each process only: enough here, where its key is destroyed.
        let kad = common::unique_name("tape");
        let attributes =
            tape::attributes_to_create(TapeFormat::Lto6, kad.as_bytes(), &[], "XXA012L6")?;
        let key = client
            .create_aes_key(256)
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .with(|create| create.attributes.extend(attributes))
            .send()?
            .unique_identifier;
        let result = find(client, kad.as_bytes());
        common::retire(client, &key);
        result
    })
}

/// The tape is back in the drive: which is its key?
fn find(client: &mut Client, kad: &[u8]) -> Result<(), Error> {
    println!(
        "key identifier: {}",
        tape::key_identifier(TapeFormat::Lto6, kad, &[])?
    );
    // By the KAD, never by the barcode: two keys can have the same.
    let attributes = tape::attributes_to_locate(TapeFormat::Lto6, kad, &[])?;
    let found = client
        .locate()
        .object_type(ObjectType::SymmetricKey)
        .with(|locate| locate.attributes.extend(attributes))
        .send()?;
    let [key] = &found.unique_identifiers[..] else {
        return Err(common::missing("one key for this tape"));
    };
    let got = client.get(key).send()?;
    let bytes = got.object.key_bytes().map_or(0, <[u8]>::len);
    println!("found the key of the tape: {} bits", bytes * 8);
    Ok(())
}

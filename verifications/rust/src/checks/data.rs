//! What a program does with the envelope besides sealing: the columns of a
//! database, the index to find them by (docs/field-encryption.md,
//! docs/blind-index.md), and a secret of its configuration read from the server
//! (docs/config-secrets.md).

use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::Envelope;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::{Identifier, attributes::Attribute, attributes::Name};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, ObjectType, RevocationReasonCode,
    SecretDataType,
};

use super::envelope::{NEEDS, kms_key, refused, step};
use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::kit;

/// The program of the guide, whose function `secret` is the one to copy.
#[allow(dead_code)]
#[path = "../../../../crates/kmipkit/examples/config_secret.rs"]
mod config_secret;

pub fn run(s: &mut Session) {
    columns(s);
    blind_index(s);
    secrets(s);
}

const COLUMN: &[u8] = b"users.iban";
const IBAN: &[u8] = b"ES9121000418450200051332";

/// Rust has no adapter of a database: the column is the context, as
/// docs/rust/envelope.md says.
fn columns(s: &mut Session) {
    // [data-field-encryption/a-value-opens-in-its-column-and-in-no]
    // A value that is encrypted for a column is decrypted for it, and is refused if it is moved to
    // another one.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    s.check_if(
        Area::Fields,
        "Columns: a value opens in its column and in no other",
        "a text in users.iban",
        "Create; Activate; Encrypt; Decrypt (twice)",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let sealed = step(s, "Seal", |c| envelope.seal(c, IBAN, COLUMN))?;
            let opened = step(s, "Open", |c| envelope.open(c, &sealed, COLUMN))?;
            ensure(opened[..] == *IBAN, || {
                "the value read is not the one written".into()
            })?;
            let other = envelope.open(s.client()?, &sealed, b"users.phone");
            refused(s, "Open in another column", other)
        },
    );
    // [data-field-encryption/values-moved-to-another-kms-key]
    // Values of the old key and of the new one are decrypted after the column moves to another key
    // of the KMS.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    s.check_if(
        Area::Fields,
        "Columns: values moved to another KMS key",
        "a value of the old key, and one of the new",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        NEEDS,
        |s| {
            let (old, new) = (kms_key(s)?, kms_key(s)?);
            let before = Envelope::new(old.as_str());
            let sealed = step(s, "Seal", |c| before.seal(c, IBAN, COLUMN))?;
            // While they are moved, the program reads both and writes the new.
            let during = Envelope::new(new.as_str()).accept(old);
            let opened = step(s, "Open with either key", |c| {
                during.open(c, &sealed, COLUMN)
            })?;
            ensure(opened[..] == *IBAN, || {
                "the value read is not the one written".into()
            })?;
            let moved = step(s, "Rewrap", |c| before.rewrap(c, &sealed, &new))?;
            let after = Envelope::new(new);
            let opened = step(s, "Open with the new key", |c| {
                after.open(c, &moved, COLUMN)
            })?;
            ensure(opened[..] == *IBAN, || {
                "the value moved is not the one written".into()
            })
        },
    );
}

fn blind_index(s: &mut Session) {
    // The common case blind_index_with_a_new_key.
    // [data-blind-index/a-new-key-opened-twice]
    // The same value has the same fingerprint when the key of the index is opened again, and
    // another value has another.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    s.check_if(
        Area::BlindIndex,
        "Blind index: a new key, opened twice",
        "the bytes 61 00 ff, and 61",
        "Create; Activate; Encrypt; Decrypt (twice)",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let sealed = step(s, "Make the key of the index", |c| {
                BlindIndex::new_key_for_any_column(&envelope, c)
            })?;
            let one = open_index(s, &envelope, &sealed)?;
            let again = open_index(s, &envelope, &sealed)?;
            let value = fingerprint(&one, &[0x61, 0, 0xff])?;
            ensure(value.len() == 64, || {
                format!("a fingerprint of {} characters, not 64", value.len())
            })?;
            ensure(fingerprint(&again, &[0x61, 0, 0xff])? == value, || {
                "the same value has two fingerprints".into()
            })?;
            ensure(fingerprint(&one, &[0x61])? != value, || {
                "two values have the same fingerprint".into()
            })
        },
    );
    // [data-blind-index/its-key-moved-to-another-kms-key]
    // The fingerprints do not change when the key of the index is protected by another key of the
    // KMS.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    s.check_if(
        Area::BlindIndex,
        "Blind index: its key moved to another KMS key",
        "the fingerprints do not change",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt (twice)",
        NEEDS,
        |s| {
            let (old, new) = (Envelope::new(kms_key(s)?), kms_key(s)?);
            let sealed = step(s, "Make the key of the index", |c| BlindIndex::new_key_for_any_column(&old, c))?;
            let before = open_index(s, &old, &sealed)?;
            let moved = step(s, "Rewrap", |c| old.rewrap(c, &sealed, &new))?;
            let after = open_index(s, &Envelope::new(new), &moved)?;
            ensure(fingerprint(&before, IBAN)? == fingerprint(&after, IBAN)?, || {
                "the fingerprint is another with the key moved".into()
            })
        },
    );
}

fn open_index(s: &mut Session, envelope: &Envelope, sealed: &[u8]) -> Checked<BlindIndex> {
    step(s, "Open the key of the index", |c| {
        BlindIndex::open(envelope, c, sealed, COLUMN)
    })
}

fn fingerprint(index: &BlindIndex, value: &[u8]) -> Checked<String> {
    let made = index.fingerprint(value);
    made.map_err(|error| Session::fail("Make a fingerprint", error))
}

/// The first two read them with the client, as the function of the example
/// does (docs/config-secrets.md); the third with that function.
fn secrets(s: &mut Session) {
    // [data-secrets/one-by-its-name]
    // A setting that names a secret by its Name has the value of the KMS.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Secrets,
        "Secrets: one by its Name",
        "a password",
        "Register (Secret Data, Name); Locate (Name); Get",
        &["Register", "Locate", "Get"],
        |s| {
            let (_, name) = secret(s)?;
            let found = s.go("Locate", |c| {
                c.locate().with(|request| {
                    request.attributes = vec![Attribute::Name(Name::new(&name))];
                })
            })?;
            let [id] = &found.unique_identifiers[..] else {
                return Err(Fail::wrong(format!(
                    "Locate found {} objects of a name that one has",
                    found.unique_identifiers.len()
                )));
            };
            is_the_password(s, id)
        },
    );
    // [data-secrets/one-by-its-identifier]
    // A setting that names a secret by its identifier has the value of the KMS.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Secrets,
        "Secrets: one by its identifier",
        "a password",
        "Register (Secret Data, Name); Get",
        &["Register", "Get"],
        |s| {
            let (id, _) = secret(s)?;
            is_the_password(s, &id)
        },
    );
    // [data-secrets/a-revoked-one-is-refused]
    // A secret that was revoked is not given, and the error says why.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //   </RequestPayload>
    s.check_if(
        Area::Secrets,
        "Secrets: a revoked one is refused",
        "a password",
        "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
        &["Register", "Activate", "Revoke", "Locate", "Get Attributes"],
        |s| {
            let (id, name) = secret(s)?;
            kit::activate(s, &id)?;
            kit::revoke(s, &id, RevocationReasonCode::CessationOfOperation)?;
            let read = config_secret::secret(s.client()?, &format!("name={name}"));
            let Err(why) = read else {
                return Err(Fail::wrong("a revoked secret was given"));
            };
            ensure(why.to_string().contains("it was revoked"), || {
                format!("refused, but for another reason: {why}")
            })
        },
    );
}

const PASSWORD: &[u8] = "contraseña de la base de datos".as_bytes();

/// A password in the server, and its name.
fn secret(s: &mut Session) -> Checked<(Identifier, String)> {
    let object = ManagedObject::SecretData(SecretData {
        secret_data_type: SecretDataType::Password.into(),
        key_block: KeyBlock {
            cryptographic_algorithm: None,
            cryptographic_length: None,
            ..KeyBlock::raw(PASSWORD, CryptographicAlgorithm::Aes, 0)
        },
    });
    let usage = CryptographicUsageMask::DERIVE_KEY;
    let name = s.name();
    let registered = s.go("Register", |c| {
        c.register(object)
            .with(|request| request.attributes = vec![Attribute::CryptographicUsageMask(usage)])
            .name(&name)
    })?;
    s.track(&registered.unique_identifier);
    Ok((registered.unique_identifier, name))
}

fn is_the_password(s: &mut Session, id: &Identifier) -> Checked {
    let read = kit::bytes_of(s, id, ObjectType::SecretData)?;
    ensure(read == PASSWORD, || {
        "the secret read is not the one registered".into()
    })
}

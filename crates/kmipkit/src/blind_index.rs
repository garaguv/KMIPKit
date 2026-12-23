//! Finding a row by the exact value of an encrypted column: a *blind
//! index*, a second column with a keyed fingerprint of the value.
//!
//! What [`Envelope::seal`] gives is different each time, so a database
//! cannot look for it. [`BlindIndex::fingerprint`] gives the same text for
//! the same value (HMAC-SHA-256, in hexadecimal), which a program stores
//! beside the sealed value and compares in its queries.
//!
//! The key of the fingerprints is made by [`BlindIndex::new_key`] and kept
//! by the program sealed by its [`Envelope`]: one *Decrypt* of the KMS when
//! the program starts, and none for each value. It encrypts nothing.
//!
//! **Equal values are seen as equal** by whoever reads the table, and how
//! often each appears. A column of few possible values must not have one.
//! [`docs/blind-index.md`] says what else it reveals, and when not to use it.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::blind_index::BlindIndex;
//! use kmipkit::envelope::Envelope;
//!
//! let envelope = Envelope::new("the-kms-key-id");
//! // Once, and kept with the settings of the program:
//! let sealed_key = BlindIndex::new_key(&envelope, client)?;
//! // Each time the program starts, for each column:
//! let ibans = BlindIndex::open(&envelope, client, &sealed_key, b"customers.iban")?;
//! // INSERT ... (iban, iban_fingerprint), and WHERE iban_fingerprint = ?
//! let fingerprint = ibans.fingerprint(b"ES9121000418450200051332")?;
//! assert_eq!(fingerprint.len(), 64);
//! # Ok(()) }
//! ```
//!
//! [`docs/blind-index.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/blind-index.md

use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;

use crate::envelope::Envelope;
use crate::{Client, Error, Secret};

/// The context the key of an index is sealed with: a sealed value of a
/// column is not taken for a key, nor a key for a value.
const KEY_CONTEXT: &[u8] = b"kmipkit blind index key 1";
const KEY: usize = 32;

fn crypto(error: &ErrorStack) -> Error {
    Error::Envelope(format!("OpenSSL failed: {error}"))
}

/// The fingerprints of one column. Many threads may use it at once.
pub struct BlindIndex {
    /// OpenSSL erases it when it is dropped.
    key: PKey<Private>,
    /// The size of the context, 8 bytes, and the context: what every
    /// fingerprint starts with.
    context: Vec<u8>,
}

impl BlindIndex {
    /// A new random key for the fingerprints, sealed by `envelope`: one
    /// *Encrypt* of the KMS. The program keeps it, and every program that
    /// uses the column needs the same: **if it is lost, every fingerprint
    /// must be computed again**. It is moved to another KMS key with
    /// [`Envelope::rewrap`], and the fingerprints do not change.
    pub fn new_key(envelope: &Envelope, client: &mut Client) -> Result<Vec<u8>, Error> {
        let mut key = Secret::new(vec![0; KEY]);
        openssl::rand::rand_bytes(key.value_mut()).map_err(|error| crypto(&error))?;
        envelope.seal(client, &key, KEY_CONTEXT)
    }

    /// The index of one column, with the key that [`BlindIndex::new_key`]
    /// gave: one *Decrypt* of the KMS. `context` names the column, as
    /// `b"customers.iban"`: equal values of columns with different contexts
    /// have different fingerprints. The key stays in memory until this is
    /// dropped.
    pub fn open(
        envelope: &Envelope,
        client: &mut Client,
        sealed_key: &[u8],
        context: &[u8],
    ) -> Result<BlindIndex, Error> {
        let key = envelope.open(client, sealed_key, KEY_CONTEXT)?;
        if key.len() != KEY {
            return Err(Error::Integrity(format!(
                "this is not the key of a blind index: it has {} bytes, not {KEY}",
                key.len()
            )));
        }
        let mut prefix = (context.len() as u64).to_be_bytes().to_vec();
        prefix.extend_from_slice(context);
        Ok(BlindIndex {
            key: PKey::hmac(&key).map_err(|error| crypto(&error))?,
            context: prefix,
        })
    }

    /// The fingerprint of `value`: 64 hexadecimal digits, in lower case,
    /// always the same for the same bytes. The KMS is not asked. Upper case,
    /// accents and spaces are other bytes: the program writes a value in one
    /// way before this, when it stores it and when it looks for it.
    pub fn fingerprint(&self, value: &[u8]) -> Result<String, Error> {
        let sign = || -> Result<Vec<u8>, ErrorStack> {
            let mut signer = Signer::new(MessageDigest::sha256(), &self.key)?;
            signer.update(&self.context)?;
            signer.update(value)?;
            signer.sign_to_vec()
        };
        let mac = sign().map_err(|error| crypto(&error))?;
        Ok(mac.iter().map(|byte| format!("{byte:02x}")).collect())
    }
}

impl std::fmt::Debug for BlindIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindIndex")
            .field("context", &String::from_utf8_lossy(&self.context[8..]))
            .finish_non_exhaustive()
    }
}

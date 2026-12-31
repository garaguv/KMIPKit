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
//! the program starts, and none for each value. It encrypts nothing. The
//! requests said here are those of an envelope that keeps no data key: one that
//! reuses them ([`Envelope::reuse_data_key`]) or has a cache
//! ([`Envelope::cache_data_keys`]) may make fewer.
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
//! let sealed_key = BlindIndex::new_key(&envelope, client, b"customers.iban")?;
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

use crate::client::unsent;
use crate::envelope::Envelope;
use crate::{Client, Error, Secret};

/// The context the key of any column is sealed with, the only one there was
/// before 1.6.0: a sealed value of a column is not taken for a key, nor a key
/// for a value.
const ANY_COLUMN: &[u8] = b"kmipkit blind index key 1";
/// What the context that the key of one column is sealed with starts with; the
/// context of the column follows.
const ONE_COLUMN: &[u8] = b"kmipkit blind index key 2 ";
const KEY: usize = 32;

fn crypto(error: &ErrorStack) -> Error {
    Error::Envelope(format!("OpenSSL failed: {error}").into())
}

fn random() -> Result<Secret<Vec<u8>>, Error> {
    let mut key = Secret::new(vec![0; KEY]);
    openssl::rand::rand_bytes(key.value_mut()).map_err(|error| crypto(&error))?;
    Ok(key)
}

/// The context that the key of the column of `context` is sealed with.
fn of_column(context: &[u8]) -> Vec<u8> {
    [ONE_COLUMN, context].concat()
}

/// Refuses a context that names nothing: a key would be of no column again.
fn named(context: &[u8]) -> Result<(), Error> {
    match context.is_empty() {
        false => Ok(()),
        true => Err(Error::Envelope(
            "a sealed key of one column needs the context of that column, and it is empty".into(),
        )),
    }
}

/// The key in `sealed_key`, and whether it is of the column of `context` alone.
fn opened(
    envelope: &Envelope,
    client: &mut Client,
    sealed_key: &[u8],
    context: &[u8],
) -> Result<(Secret<Vec<u8>>, bool), Error> {
    let contexts = [&of_column(context)[..], ANY_COLUMN];
    let (key, which) = envelope.open_one_of(client, sealed_key, &contexts)?;
    if key.len() != KEY {
        return Err(Error::Integrity(format!(
            "this is not the key of a blind index: it has {} bytes, not {KEY}",
            key.len()
        )));
    }
    Ok((key, which == 0))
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
    /// A new random key for the fingerprints of the column that `context`
    /// names, as [`BlindIndex::open`] is given it: sealed by `envelope`, with
    /// one *Encrypt* of the KMS. It opens for that column alone. The program
    /// keeps it, and every program that uses the column needs the same: **if it
    /// is lost, every fingerprint must be computed again**. It is moved to
    /// another KMS key with [`Envelope::rewrap`], and the fingerprints do not
    /// change. From 1.6.0 on.
    pub fn new_key(
        envelope: &Envelope,
        client: &mut Client,
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        client.whole_call(|client| {
            named(context)?;
            envelope.seal(client, &random()?, &of_column(context))
        })
    }

    /// A new random key that opens for any column, as those of 1.5: for one
    /// that several columns share, or that a program older than 1.6.0 reads. For
    /// any other, [`BlindIndex::new_key`]. From 2.0.0 on.
    pub fn new_key_for_any_column(
        envelope: &Envelope,
        client: &mut Client,
    ) -> Result<Vec<u8>, Error> {
        client.whole_call(|client| envelope.seal(client, &random()?, ANY_COLUMN))
    }

    /// The key `sealed_key`, of [`BlindIndex::new_key_for_any_column`] or already of the column
    /// that `context` names, sealed again for that column alone: one *Decrypt*
    /// and one *Encrypt* of the KMS. **The fingerprints do not change.** One key
    /// that several columns share gives one for each. From 1.6.0 on.
    pub fn bind_key(
        envelope: &Envelope,
        client: &mut Client,
        sealed_key: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        named(context)?;
        client.whole_call(|client| {
            let (key, _) = opened(envelope, client, sealed_key, context)?;
            envelope.seal(client, &key, &of_column(context))
        })
    }

    /// The index of one column, with the key that [`BlindIndex::new_key`]
    /// or [`BlindIndex::new_key_for_any_column`] gave: one *Decrypt* of the KMS. `context` names
    /// the column, as `b"customers.iban"`: equal values of columns with different
    /// contexts have different fingerprints, and the key of another column does
    /// not open. The key stays in memory until this is dropped.
    ///
    /// A key that is of no column opens for any, and a line of the logs says so,
    /// at `info`: to take only those of the column, [`BlindIndex::open_bound`].
    pub fn open(
        envelope: &Envelope,
        client: &mut Client,
        sealed_key: &[u8],
        context: &[u8],
    ) -> Result<BlindIndex, Error> {
        client.whole_call(|client| {
            let (key, bound) = opened(envelope, client, sealed_key, context)?;
            if !bound {
                crate::logging::log_line!(
                    info,
                    crate::logging::CLIENT,
                    "the sealed key of a blind index is of no column, and opens for any: \
                 docs/blind-index.md says how it is bound to its own"
                );
            }
            BlindIndex::of(&key, context)
        })
    }

    /// [`BlindIndex::open`] of a key that is of the column `context` names, and
    /// no other: one of no column, as every key before 1.6.0, is an
    /// [`Error::Integrity`] until [`BlindIndex::bind_key`] binds it. From 1.6.0
    /// on.
    pub fn open_bound(
        envelope: &Envelope,
        client: &mut Client,
        sealed_key: &[u8],
        context: &[u8],
    ) -> Result<BlindIndex, Error> {
        client.whole_call(|client| {
            named(context)?;
            match opened(envelope, client, sealed_key, context)? {
            (key, true) => BlindIndex::of(&key, context),
            (_, false) => Err(Error::Integrity(
                "the sealed key of the blind index is of no column, as those made before 1.6.0: \
                 it is to be bound to its column first"
                    .into(),
            )),
        }
        })
    }

    fn of(key: &[u8], context: &[u8]) -> Result<BlindIndex, Error> {
        let mut prefix = (context.len() as u64).to_be_bytes().to_vec();
        prefix.extend_from_slice(context);
        Ok(BlindIndex {
            key: PKey::hmac(key).map_err(|error| crypto(&error))?,
            context: prefix,
        })
    }

    /// The fingerprint of `value`: 64 hexadecimal digits, in lower case,
    /// always the same for the same bytes. The KMS is not asked. Upper case,
    /// accents and spaces are other bytes: the program writes a value in one
    /// way before this, when it stores it and when it looks for it.
    pub fn fingerprint(&self, value: &[u8]) -> Result<String, Error> {
        unsent(|| {
            let sign = || -> Result<Vec<u8>, ErrorStack> {
                let mut signer = Signer::new(MessageDigest::sha256(), &self.key)?;
                signer.update(&self.context)?;
                signer.update(value)?;
                signer.sign_to_vec()
            };
            let mac = sign().map_err(|error| crypto(&error))?;
            Ok(mac.iter().map(|byte| format!("{byte:02x}")).collect())
        })
    }
}

impl std::fmt::Debug for BlindIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindIndex")
            .field("context", &String::from_utf8_lossy(&self.context[8..]))
            .finish_non_exhaustive()
    }
}

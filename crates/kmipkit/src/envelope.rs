//! Envelope encryption: data sealed here with a key of its own, used once,
//! that a key of the KMS protects.
//!
//! [`Envelope::seal`] makes a random *data key*, encrypts the data with it
//! here (AES-256-GCM, in segments), and asks the KMS to encrypt the data key
//! with the KMS key (*Encrypt*, AES-GCM). What it returns holds both: the
//! data encrypted, and the data key that only the KMS can open.
//! [`Envelope::open`] asks the KMS to decrypt the data key (*Decrypt*) and
//! decrypts the data here. The KMS sees 32 bytes per message, never the
//! data, and the KMS key never leaves it.
//!
//! The *context* is bytes of the caller's (`b"table=users;column=iban"`)
//! that are not stored: data opens only with the context it was sealed
//! with, so sealed data copied to another row or column does not open
//! there.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::envelope::Envelope;
//!
//! let envelope = Envelope::new("the-kms-key-id");
//! let sealed = envelope.seal(client, b"ES91 2100 0418 4502 0005 1332", b"users.iban")?;
//! let opened = envelope.open(client, &sealed, b"users.iban")?;
//! assert_eq!(&opened[..], b"ES91 2100 0418 4502 0005 1332");
//! # Ok(()) }
//! ```
//!
//! The format, its cryptography and its test vectors are in
//! [`docs/envelope/format.md`]; when to use it, and its settings, in
//! [`docs/envelope.md`]. It is synchronous only.
//!
//! [`docs/envelope/format.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/envelope/format.md
//! [`docs/envelope.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/envelope.md

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::md::Md;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;
use openssl::symm::{self, Cipher};

use crate::client::unsent;
#[cfg(unix)]
use crate::files::folder_of;
use crate::files::{Folder, open_regular};
use crate::protocol::Identifier;
use crate::protocol::attributes::CryptographicParameters;
use crate::spec::{BlockCipherMode, CryptographicAlgorithm, ResultReason};
use crate::{Client, Error, Secret, module};

/// The size of a segment unless told otherwise: 64 KiB.
pub const SEGMENT_SIZE: u32 = 64 * 1024;
/// The smallest segment size [`Envelope::segment_size`] takes.
pub const MIN_SEGMENT_SIZE: u32 = 16;
/// The largest segment size [`Envelope::segment_size`] takes: 16 MiB.
pub const MAX_SEGMENT_SIZE: u32 = 16 * 1024 * 1024;
/// How many bytes one reused data key seals unless told otherwise: 1 GiB
/// ([`Envelope::reuse_data_key_bytes`]).
pub const REUSE_BYTES: u64 = 1 << 30;
/// The most messages one data key seals, whatever
/// [`Envelope::reuse_data_key`] is told: 2^32. Why, with the numbers, is in
/// `docs/decisions/0054-limits-of-a-reused-data-key.md`.
pub const MAX_REUSE_MESSAGES: u64 = 1 << 32;
/// The most bytes several messages share a data key for, whatever
/// [`Envelope::reuse_data_key_bytes`] is told: 2^40 (1 TiB).
pub const MAX_REUSE_BYTES: u64 = 1 << 40;

const MAGIC: &[u8; 4] = b"KKEV";
const VERSION: u8 = 1;
/// AES-256-GCM with nonces derived here, and keys derived by HKDF-SHA-256.
const SUITE_1: u8 = 1;
/// AES-256-GCM with nonces made by OpenSSL and written with each segment, and
/// keys derived by KBKDF (SP 800-108):
/// `docs/decisions/0071-envelope-suite-2.md`.
const SUITE_2: u8 = 2;
/// The data key encrypted by the KMS with *Encrypt*, AES-GCM.
const METHOD_KMIP_GCM: u8 = 1;
/// Magic, version, suite, flags and segment size: what the KMS binds the
/// data key to, the same for every message of a reused data key.
const BOUND: usize = 12;
/// The fixed part: [`BOUND`], the salt and the key commitment.
const FIXED: usize = BOUND + 32 + 32;
/// What the keys of a message are derived for: [`BOUND`] and the salt.
const HEAD: usize = BOUND + 32;
const TAG: usize = 16;
const KEY: usize = 32;
const NONCE_PREFIX: usize = 7;
const MAX_IDENTIFIER: usize = 1024;
const MAX_IV: usize = 64;
const MAX_WRAPPED: usize = 1024;

/// The message of every failure to authenticate: it does not say which of
/// the three it is.
const CHANGED: &str = "the sealed data does not open: it was changed, or the context or the key is not the one it \
     was sealed with";

fn changed() -> Error {
    Error::Integrity(CHANGED.into())
}

fn not_sealed(why: &str) -> Error {
    Error::Integrity(format!("this is not sealed data KMIPKit can open: {why}"))
}

fn io_error(what: &str, error: &io::Error) -> Error {
    Error::Envelope(format!("{what}: {error}").into())
}

/// The one failure of a file that comes after it was replaced.
#[cfg(unix)]
fn not_durable(target: &Path, folder: &Path, error: &io::Error) -> Error {
    let what = format!(
        "`{}` was replaced and is whole, but whether that outlasts a power cut is not known: \
         `{}` cannot be written to the disk",
        target.display(),
        folder.display()
    );
    io_error(&what, error)
}

/// An OpenSSL built, or configured, without what suite 2 needs.
fn no_suite_2(error: &ErrorStack) -> Error {
    Error::Envelope(format!("the OpenSSL in use cannot do the envelope's suite 2: {error}").into())
}

fn crypto(error: &ErrorStack) -> Error {
    Error::Envelope(format!("OpenSSL failed: {error}").into())
}

/// Seals and opens data with a key of the KMS, the *KMS key* (an AES key,
/// Active, that may Encrypt and Decrypt).
///
/// One envelope is used by many threads at once (`&self`), each with its
/// own client: a [`Pool`](crate::client::Pool) gives them, and a
/// [`PooledClient`](crate::client::PooledClient) is a client (`&mut
/// *pooled`). Every call to the KMS goes through that client, with its
/// settings, its request hook and its logs. Nothing of the data, the
/// context or the keys is logged.
pub struct Envelope {
    key: Identifier,
    accepted: Vec<Identifier>,
    any_key: bool,
    suite: u32,
    segment: u32,
    reuse: Option<(u64, Duration)>,
    reuse_bytes: u64,
    cache: Option<(usize, Duration)>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The process whose data keys these are: one forked from it starts with
    /// none.
    process: u32,
    /// How many times they were erased on demand: a data key asked for
    /// before is not kept after.
    cleared: u64,
    reused: Option<Reused>,
    opened: Vec<Opened>,
}

impl State {
    /// Erases every data key.
    fn clear(&mut self) {
        self.cleared += 1;
        self.reused = None;
        self.opened.clear();
    }
}

/// A data key kept to seal more messages with.
struct Reused {
    key: Secret<Vec<u8>>,
    part: Vec<u8>,
    /// Whether a message whose size is not known is being sealed with it: no
    /// other may be until it ends, and its size counts.
    taken: bool,
    /// When the KMS was asked to encrypt it.
    made: Instant,
    used: u64,
    bytes: u64,
}

/// A data key the KMS opened, kept to open more data with.
struct Opened {
    /// The bound fixed part and the key part, as the data had them.
    of: Vec<u8>,
    key: Secret<Vec<u8>>,
    /// When the KMS was asked to decrypt it.
    at: Instant,
}

/// What [`info`] reads of sealed data without the KMS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Info {
    /// The *Unique Identifier* of the KMS key the data key was encrypted
    /// with, as the data says: not authenticated until it is opened.
    pub key: String,
    /// The size of the segments of the data.
    pub segment_size: u32,
    /// The size of the header: the fixed part and the key part.
    pub header_size: u64,
    /// The size of the sealed data, header included.
    pub sealed_size: u64,
    /// The size of the data once opened.
    pub plaintext_size: u64,
}

/// What [`Envelope::rewrap_files`] did.
#[derive(Debug, Default)]
#[must_use = "it says which files failed"]
#[non_exhaustive]
pub struct RewrapReport {
    /// The files rewrapped by this run.
    pub rewrapped: usize,
    /// The files already under the envelope's key, as their header says.
    pub already: usize,
    /// The files that failed, each with its error. They were left as they
    /// were, unless the error says that the file was replaced.
    pub failed: Vec<(PathBuf, Error)>,
}

/// The header of sealed data, as read.
struct Header {
    fixed: [u8; FIXED],
    segment: u32,
    /// The key part as it is written.
    part: Vec<u8>,
    key: String,
    iv: Vec<u8>,
    tag: Vec<u8>,
    wrapped: Vec<u8>,
}

impl Envelope {
    /// An envelope that seals with the KMS key `key` (its *Unique
    /// Identifier*) and opens only what that key sealed.
    pub fn new(key: impl Into<Identifier>) -> Envelope {
        Envelope {
            key: key.into(),
            accepted: Vec::new(),
            any_key: false,
            suite: SUITE_1.into(),
            segment: SEGMENT_SIZE,
            reuse: None,
            reuse_bytes: REUSE_BYTES,
            cache: None,
            state: Mutex::new(State::default()),
        }
    }

    /// Also opens (and rewraps) data sealed with the KMS key `key`: an
    /// older key, after a rotation. The identifier written in sealed data
    /// is not trusted: an envelope opens only with the keys it was told.
    #[must_use]
    pub fn accept(mut self, key: impl Into<Identifier>) -> Envelope {
        self.accepted.push(key.into());
        self
    }

    /// Opens data sealed with any KMS key the client may use. Off by
    /// default: whoever can write sealed data then chooses the key it is
    /// opened with, among those the client can use.
    #[must_use]
    pub fn accept_any_key(mut self) -> Envelope {
        self.any_key = true;
        self
    }

    /// The suite of what it seals: 1, the default, which every version since
    /// 1.1.0 opens, or 2, which needs 1.5.0 to open. In 2 the nonces of
    /// AES-GCM are made inside OpenSSL's provider, as NIST SP 800-38D asks of
    /// a cryptographic module, and the keys are derived with SP 800-108: it is
    /// for a program that must use approved services, and takes 12 bytes more
    /// for each segment. Any other number fails at the first seal. Opening
    /// reads the suite from the data, and rewrapping keeps the one it has.
    #[must_use]
    pub fn suite(mut self, suite: u32) -> Envelope {
        self.suite = suite;
        // The KMS bound the data key kept to the suite before.
        self.forget(true, false);
        self
    }

    /// The size of the segments of what it seals, from
    /// [`MIN_SEGMENT_SIZE`] to [`MAX_SEGMENT_SIZE`]; [`SEGMENT_SIZE`] (64
    /// KiB) by default. Opening reads the size from the data.
    #[must_use]
    pub fn segment_size(mut self, size: u32) -> Envelope {
        self.segment = size;
        // The KMS wrapped the data key kept with the size before: it would
        // seal data that never opens.
        self.forget(true, false);
        self
    }

    /// Erases the data key kept to seal with, and those kept to open with.
    fn forget(&mut self, reused: bool, opened: bool) {
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner());
        if reused {
            state.reused = None;
        }
        if opened {
            state.opened.clear();
        }
    }

    /// Seals up to `messages` messages with one data key, for at most
    /// `time` and up to [`Envelope::reuse_data_key_bytes`], then asks the KMS
    /// for a new one. Off by default: one data key, and one call to the KMS,
    /// per message. Each message still has a key of its own, derived with a
    /// fresh salt; what is lost is that one data key, if it leaks, opens all
    /// of them, and that the KMS no longer sees, nor can refuse, each
    /// message: **a KMS key revoked still seals until `time` passes**, or
    /// [`Envelope::clear_data_keys`]. More than [`MAX_REUSE_MESSAGES`] counts
    /// as that many. Zero for either turns it off.
    #[must_use]
    pub fn reuse_data_key(mut self, messages: u64, time: Duration) -> Envelope {
        self.reuse =
            (messages > 0 && !time.is_zero()).then_some((messages.min(MAX_REUSE_MESSAGES), time));
        self.forget(true, false);
        self
    }

    /// How many bytes of data a data key reused by
    /// [`Envelope::reuse_data_key`] seals: [`REUSE_BYTES`] (1 GiB) by
    /// default. A message that would pass it gets a new data key. The size of
    /// a stream is known only at its end, and counts then. More than
    /// [`MAX_REUSE_BYTES`] counts as that many. Zero turns the reuse off.
    #[must_use]
    pub fn reuse_data_key_bytes(mut self, bytes: u64) -> Envelope {
        self.reuse_bytes = bytes.min(MAX_REUSE_BYTES);
        self.forget(true, false);
        self
    }

    /// Keeps up to `entries` data keys the KMS opened, each for at most
    /// `time`, to open more data sealed with them without asking the KMS.
    /// Off by default. What is lost: the KMS does not see, nor can refuse,
    /// those opens. **A KMS key revoked, or a permission withdrawn, still
    /// opens until `time` passes**, or [`Envelope::clear_data_keys`]. They
    /// are of the envelope, whatever client asked for them: clients with
    /// different rights need an envelope each. Zero for either turns it off.
    #[must_use]
    pub fn cache_data_keys(mut self, entries: usize, time: Duration) -> Envelope {
        self.cache = (entries > 0 && !time.is_zero()).then_some((entries, time));
        self.forget(false, true);
        self
    }

    /// Erases the data keys kept to seal and to open with, those of calls
    /// in course too: the next message of each kind asks the KMS. For when
    /// the KMS key was revoked or a permission withdrawn, and the time given
    /// to [`Envelope::reuse_data_key`] and [`Envelope::cache_data_keys`] is
    /// too long to wait. Any thread may call it at any moment.
    pub fn clear_data_keys(&self) {
        self.state().clear();
    }

    /// The *Unique Identifier* of the KMS key it seals with.
    pub fn key(&self) -> &Identifier {
        &self.key
    }

    /// Seals `data`, bound to `context`: one *Encrypt* of the KMS (none if
    /// a data key is reused).
    pub fn seal(&self, client: &mut Client, data: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sealed = Vec::with_capacity(data.len() + data.len() / 1024 + 1024);
        self.seal_known(client, data, &mut sealed, context, Some(data.len() as u64))?;
        Ok(sealed)
    }

    /// Opens `sealed`, which must have been sealed with `context`: one
    /// *Decrypt* of the KMS (none if the data key is in the cache).
    pub fn open(
        &self,
        client: &mut Client,
        sealed: &[u8],
        context: &[u8],
    ) -> Result<Secret<Vec<u8>>, Error> {
        let mut opened = Secret::new(Vec::new());
        // The size it will have, so that the buffer is not grown and left
        // behind unerased; data whose header cannot be read fails below.
        if let Ok(info) = info(sealed) {
            opened
                .value_mut()
                .reserve_exact(usize::try_from(info.plaintext_size).unwrap_or(0));
        }
        let mut writer = SecretWriter(&mut opened);
        self.open_stream(client, sealed, &mut writer, context)?;
        Ok(opened)
    }

    /// [`Envelope::open`] of data sealed with one of `contexts`, and which: one
    /// *Decrypt* too, however many there are.
    pub(crate) fn open_one_of(
        &self,
        client: &mut Client,
        mut sealed: &[u8],
        contexts: &[&[u8]],
    ) -> Result<(Secret<Vec<u8>>, usize), Error> {
        let header = Header::read(&mut sealed)?;
        let keys = self.opened_keys(client, &header)?;
        for (which, context) in contexts.iter().enumerate() {
            let mut opened = Secret::new(Vec::with_capacity(sealed.len()));
            let mut writer = SecretWriter(&mut opened);
            match open_with(&keys, &header, &mut &*sealed, &mut writer, context) {
                Ok(()) => return Ok((opened, which)),
                Err(Error::Integrity(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Err(changed())
    }

    /// Seals what `reader` gives until its end, to `writer`, a segment at
    /// a time.
    pub fn seal_stream(
        &self,
        client: &mut Client,
        reader: impl Read,
        writer: impl Write,
        context: &[u8],
    ) -> Result<(), Error> {
        self.seal_known(client, reader, writer, context, None)
    }

    /// [`Envelope::seal_stream`] of data known to have `size` bytes, which
    /// count for the data key before it is used; those of data whose size is
    /// not known count once read, and nothing shares its data key until then.
    fn seal_known(
        &self,
        client: &mut Client,
        reader: impl Read,
        mut writer: impl Write,
        context: &[u8],
        size: Option<u64>,
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            if !(MIN_SEGMENT_SIZE..=MAX_SEGMENT_SIZE).contains(&self.segment) {
                return Err(Error::Envelope(format!(
                "a segment size of {} is not between {MIN_SEGMENT_SIZE} and {MAX_SEGMENT_SIZE}",
                self.segment
            ).into()));
            }
            let suite = match u8::try_from(self.suite) {
                Ok(suite @ (SUITE_1 | SUITE_2)) => suite,
                _ => {
                    return Err(Error::Envelope(
                        format!("the suite {} is not known: it is 1 or 2", self.suite).into(),
                    ));
                }
            };
            let bound = bound(suite, self.segment);
            let (data_key, part) = self.data_key(client, &bound, size)?;
            let mut salt = [0; 32];
            openssl::rand::rand_bytes(&mut salt).map_err(|error| crypto(&error))?;
            let mut reader = Counted(reader, 0);
            let sealed = seal_with(
                &data_key,
                &part,
                &bound,
                &salt,
                &mut reader,
                &mut writer,
                context,
            );
            if size.is_none()
                && let Some(reused) = self.state().reused.as_mut()
                && reused.part == part
            {
                reused.bytes = reused.bytes.saturating_add(reader.1);
                reused.taken = false;
            }
            sealed
        })
    }

    /// Opens what `reader` gives, to `writer`, a segment at a time.
    ///
    /// **Bytes are written before the end is verified.** Each segment is
    /// authenticated before it is written, but data cut short, or with a
    /// segment taken away, is found only at the end: if this fails, the
    /// caller must discard everything written. [`Envelope::open_file`]
    /// does it for files.
    pub fn open_stream(
        &self,
        client: &mut Client,
        mut reader: impl Read,
        mut writer: impl Write,
        context: &[u8],
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            let header = Header::read(&mut reader)?;
            let keys = self.opened_keys(client, &header)?;
            open_with(&keys, &header, &mut reader, &mut writer, context)
        })
    }

    /// Seals the file `source` into the file `target`. `target` is written
    /// whole or not at all: to a new file beside it, renamed only at the
    /// end. If all that fails is to write that rename to the disk (Unix),
    /// the error says that `target` was replaced.
    pub fn seal_file(
        &self,
        client: &mut Client,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        context: &[u8],
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            let mut input = open_input(source.as_ref())?;
            // A pipe says it has no bytes: it is sealed as a stream.
            let size = input.metadata().map_or(0, |metadata| metadata.len());
            let mut output = Partial::beside(target.as_ref())?;
            if size > 0 && self.reuse.is_some() {
                let known = (&input).take(size);
                self.seal_known(client, known, &mut output.file, context, Some(size))?;
                // One that grew meanwhile has more than what counted for the data
                // key: it is sealed again, as a stream.
                let more = input
                    .read(&mut [0])
                    .map_err(|error| io_error("the data to seal cannot be read", &error))?;
                if more == 0 {
                    return output.finish();
                }
                input
                    .rewind()
                    .map_err(|error| io_error("the data to seal cannot be read", &error))?;
                output
                    .file
                    .set_len(0)
                    .and_then(|()| output.file.rewind())
                    .map_err(|error| io_error("the sealed data cannot be written", &error))?;
                (self.seal_known(client, input, &mut output.file, context, None))?;
                return output.finish();
            }
            self.seal_known(client, input, &mut output.file, context, None)?;
            output.finish()
        })
    }

    /// Opens the file `source` into the file `target`. The plaintext is
    /// written to a new file beside `target` that only its owner may read
    /// (on Unix), renamed to `target` only once the last segment is
    /// verified: a failure leaves `target` as it was and removes what was
    /// written, but for the one after the rename, whose error says that
    /// `target` was replaced ([`Envelope::seal_file`]). `source` is a regular
    /// file: a pipe or a device is an error, and [`Envelope::open_stream`]
    /// opens what it gives.
    pub fn open_file(
        &self,
        client: &mut Client,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        context: &[u8],
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            let input = open_sealed(source.as_ref())?;
            let mut output = Partial::beside(target.as_ref())?;
            self.open_stream(client, input, &mut output.file, context)?;
            output.finish()
        })
    }

    /// The same data encrypted for the KMS key `new_key`: the data key is
    /// decrypted with the key it was sealed with (one this envelope
    /// accepts) and encrypted with `new_key`. Only the key part changes:
    /// the data is copied, not decrypted, and the context is not needed.
    pub fn rewrap(
        &self,
        client: &mut Client,
        sealed: &[u8],
        new_key: impl Into<Identifier>,
    ) -> Result<Vec<u8>, Error> {
        let mut reader = sealed;
        let mut rewrapped = Vec::with_capacity(sealed.len() + MAX_IDENTIFIER);
        self.rewrap_stream(client, &mut reader, &mut rewrapped, &new_key.into())?;
        Ok(rewrapped)
    }

    /// [`Envelope::rewrap`] of the file `source` into the file `target`
    /// (which may be `source`), written whole or not at all. A `target` that
    /// exists keeps its permissions, its owner and its group (on Unix); one
    /// whose owner, or a group with permissions on it, the system does not
    /// let this program set is left as it was, and the call fails. An error
    /// after the rename says so, as in [`Envelope::seal_file`].
    ///
    /// `source` is a regular file, or a link to one. A `target` that is a link
    /// is an error, unless it leads to `source`: then the file both lead to is
    /// the one rewrapped. On Unix that name is looked at again just before the
    /// rename: if another file has taken its place, that one is left as it is
    /// and the call fails. The system cannot look and rename in one step, so a
    /// file put there between the two is replaced: programs that write the same
    /// file take turns.
    pub fn rewrap_file(
        &self,
        client: &mut Client,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        new_key: impl Into<Identifier>,
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            let (source, target) = (source.as_ref(), target.as_ref());
            name_of(target)?;
            // In place, the path is followed here and never again: the file that is
            // read is the one of that name in that folder, and so is the one that is
            // replaced, whatever the path leads to by then.
            let place = fs::canonicalize(target)
                .ok()
                .filter(|place| fs::canonicalize(source).is_ok_and(|its| its == *place));
            let target = place.as_deref().unwrap_or(target);
            let (input, mut output) = if place.is_some() {
                let opened = || -> Result<_, Error> {
                    let folder = folder(target)?;
                    let input =
                        (folder.open(name_of(target)?)).map_err(|error| unread(target, &error))?;
                    Ok((input, Partial::within(folder, target)?))
                };
                opened()?
            } else {
                let input = open_sealed(source)?;
                if target.is_symlink() {
                    return Err(Error::Envelope(
                        format!(
                            "`{}` is a link: give the file it leads to",
                            target.display()
                        )
                        .into(),
                    ));
                }
                let output = Partial::beside(target)?;
                (input, output)
            };
            self.rewrap_stream(client, &input, &mut output.file, &new_key.into())?;
            #[cfg(unix)]
            if place.is_some() {
                output.keep_owner_and_mode(&output.of_target(&input)?)?;
                // Open until it is replaced: no other file is then taken for it.
                return output.finish_over(Some(&input));
            } else if let Ok(old) = fs::symlink_metadata(target)
                && old.is_file()
            {
                output.keep_owner_and_mode(&old)?;
            }
            // Windows may not replace a file that is open.
            drop(input);
            output.finish()
        })
    }

    /// Moves sealed files to this envelope's key, in place: what a rotation
    /// of the KMS key needs (docs/envelope.md, "Rotating the KMS key"). The
    /// header of each file is read, every time: a file that names this
    /// envelope's key is left alone, and any other is rewrapped with
    /// [`Envelope::rewrap_file`], so its key must be one the envelope
    /// accepts ([`Envelope::accept`]).
    ///
    /// A run that was stopped goes on where it was when it is run again. A
    /// file that fails is put in the report with its error and the others go
    /// on. A path given twice is done, and counted, once.
    pub fn rewrap_files<P: AsRef<Path>>(
        &self,
        client: &mut Client,
        files: impl IntoIterator<Item = P>,
    ) -> RewrapReport {
        let mut report = RewrapReport::default();
        let mut done = HashSet::new();
        for file in files {
            let path = file.as_ref();
            if !done.insert(path.to_path_buf()) {
                continue;
            }
            let moved = info_file(path).and_then(|info| {
                if self.key.is(&info.key) {
                    return Ok(false);
                }
                self.rewrap_file(client, path, path, &self.key)?;
                Ok(true)
            });
            match moved {
                Ok(false) => report.already += 1,
                Ok(true) => report.rewrapped += 1,
                Err(error) => report.failed.push((path.to_path_buf(), error)),
            }
        }
        report
    }

    fn rewrap_stream(
        &self,
        client: &mut Client,
        mut reader: impl Read,
        mut writer: impl Write,
        new_key: &Identifier,
    ) -> Result<(), Error> {
        client.whole_call(|client| {
            let header = Header::read(&mut reader)?;
            let data_key = self.unwrap(client, &header)?;
            Keys::derive(&data_key, &header.fixed)?.check(&header.fixed)?;
            let part = wrap(client, new_key, &data_key, &header.fixed[..BOUND])?;
            let failed = |error: io::Error| io_error("the data cannot be copied", &error);
            writer.write_all(&header.fixed).map_err(failed)?;
            writer.write_all(&part).map_err(failed)?;
            io::copy(&mut reader, &mut writer).map_err(failed)?;
            writer.flush().map_err(failed)
        })
    }

    /// The data keys kept, once erased those past a limit and, in a process
    /// forked from the one that got them, all.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let process = std::process::id();
        if state.process != process {
            state.clear();
            state.process = process;
        }
        state.reused.take_if(|reused| self.is_spent(reused));
        state.opened.retain(|opened| {
            self.cache
                .is_some_and(|(_, time)| opened.at.elapsed() < time)
        });
        state
    }

    /// Whether `reused` may seal nothing more.
    fn is_spent(&self, reused: &Reused) -> bool {
        self.reuse.is_none_or(|(messages, time)| {
            reused.used >= messages
                || reused.bytes >= self.reuse_bytes
                || reused.made.elapsed() >= time
        })
    }

    /// The data key to seal `size` bytes with, if they are known, and its key
    /// part: a new one, or the one kept, if it may be reused.
    fn data_key(
        &self,
        client: &mut Client,
        bound: &[u8; BOUND],
        size: Option<u64>,
    ) -> Result<(Secret<Vec<u8>>, Vec<u8>), Error> {
        let (taken, size) = (size.is_none(), size.unwrap_or(0));
        let mut state = self.state();
        if let Some(reused) = state.reused.as_mut()
            && !reused.taken
            && size <= self.reuse_bytes - reused.bytes
        {
            reused.used += 1;
            reused.bytes += size;
            reused.taken = taken;
            return Ok((reused.key.clone(), reused.part.clone()));
        }
        state.reused = None;
        let cleared = state.cleared;
        drop(state);
        let made = Instant::now();
        let mut key = Secret::new(vec![0; KEY]);
        openssl::rand::rand_bytes(key.value_mut()).map_err(|error| crypto(&error))?;
        // What it refuses by itself, it does before its one request.
        let part = wrap(client, &self.key, &key, bound)?;
        let reused = Reused {
            key: key.clone(),
            part: part.clone(),
            taken,
            made,
            used: 1,
            bytes: size,
        };
        if !self.is_spent(&reused) {
            let mut state = self.state();
            if state.cleared == cleared {
                state.reused = Some(reused);
            }
        }
        Ok((key, part))
    }

    /// How many opened data keys are kept, if one asked for at `at` still may
    /// be: an answer can take longer than they are kept for.
    fn keeps_opened(&self, at: Instant) -> Option<usize> {
        let (entries, time) = self.cache?;
        (at.elapsed() < time).then_some(entries)
    }

    /// The keys of sealed data whose header is `header`: its data key from
    /// the cache or the KMS, checked against the commitment.
    fn opened_keys(&self, client: &mut Client, header: &Header) -> Result<Keys, Error> {
        // The cache is of keys this envelope accepted when they were opened;
        // it may accept fewer now.
        self.accepted(&header.key)?;
        let mut of = header.fixed[..BOUND].to_vec();
        of.extend_from_slice(&header.part);
        let state = self.state();
        let cleared = state.cleared;
        let cached = state
            .opened
            .iter()
            .find(|opened| opened.of == of)
            .map(|opened| opened.key.clone());
        drop(state);
        let at = Instant::now();
        let from_kms = cached.is_none();
        let data_key = match cached {
            Some(key) => key,
            None => self.unwrap(client, header)?,
        };
        let keys = Keys::derive(&data_key, &header.fixed)?;
        keys.check(&header.fixed)?;
        if let (true, Some(entries)) = (from_kms, self.keeps_opened(at)) {
            let mut state = self.state();
            // Another thread may have opened the same meanwhile.
            if state.cleared == cleared && state.opened.iter().all(|opened| opened.of != of) {
                if state.opened.len() >= entries {
                    state.opened.remove(0);
                }
                state.opened.push(Opened {
                    of,
                    key: data_key,
                    at,
                });
            }
        }
        Ok(keys)
    }

    /// The KMS key that sealed data names `key`, as the program named it.
    fn accepted(&self, key: &str) -> Result<Identifier, Error> {
        let mut told = std::iter::once(&self.key).chain(&self.accepted);
        if let Some(told) = told.find(|told| told.is(key)) {
            return Ok(told.clone());
        }
        if self.any_key {
            return Ok(self.key.alike(key.into()));
        }
        Err(Error::Envelope(
            format!(
                "the data was sealed with the KMS key {key:?}, which this envelope does not accept"
            )
            .into(),
        ))
    }

    /// The data key of `header`, decrypted by the KMS.
    fn unwrap(&self, client: &mut Client, header: &Header) -> Result<Secret<Vec<u8>>, Error> {
        let key = self.accepted(&header.key)?;
        let opened = client
            .decrypt(key, header.wrapped.clone())
            .parameters(gcm(&header.iv))
            .iv(header.iv.clone())
            .tag(header.tag.clone())
            .additional_data(header.fixed[..BOUND].to_vec())
            .send();
        let opened = match opened {
            Ok(opened) => opened,
            // The KMS found the key part changed: said as any other change.
            Err(Error::Server {
                reason: Some(reason),
                ..
            }) if reason == ResultReason::CryptographicFailure => return Err(changed()),
            Err(error) => return Err(error),
        };
        match opened.data {
            Some(key) if key.len() == KEY => Ok(key),
            _ => Err(changed()),
        }
    }
}

impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("key", &self.key)
            .field("accepted", &self.accepted)
            .field("any_key", &self.any_key)
            .field("suite", &self.suite)
            .field("segment_size", &self.segment)
            .field("reuse", &self.reuse)
            .field("reuse_bytes", &self.reuse_bytes)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

/// What sealed data says of itself, read without the KMS: the KMS key it
/// names and its sizes. Nothing of it is authenticated until it is opened.
pub fn info(sealed: &[u8]) -> Result<Info, Error> {
    unsent(|| {
        let mut reader = sealed;
        let header = Header::read(&mut reader)?;
        let header_size = (sealed.len() - reader.len()) as u64;
        described(header, header_size, sealed.len() as u64)
    })
}

/// [`info`] of a regular file: a pipe or a device is an error.
pub fn info_file(path: impl AsRef<Path>) -> Result<Info, Error> {
    unsent(|| {
        let mut file = open_sealed(path.as_ref())?;
        let size = file
            .metadata()
            .map_err(|error| io_error("the sealed file cannot be read", &error))?
            .len();
        let mut counted = Counted(&mut file, 0);
        let header = Header::read(&mut counted)?;
        let header_size = counted.1;
        described(header, header_size, size)
    })
}

fn described(header: Header, header_size: u64, sealed_size: u64) -> Result<Info, Error> {
    // A file that was cut while it was read is shorter than its header.
    let payload = sealed_size
        .checked_sub(header_size)
        .ok_or_else(|| not_sealed("it ends too early"))?;
    let overhead = overhead(header.fixed[5]) as u64;
    let full = u64::from(header.segment) + overhead;
    let segments = payload.div_ceil(full);
    let last = payload - (segments.saturating_sub(1)) * full;
    // Suite 2 has one way to cut the data: no empty segment after others.
    let empty_last = header.fixed[5] == SUITE_2 && segments > 1 && last == overhead;
    if segments == 0 || last < overhead || empty_last {
        return Err(not_sealed("it ends too early"));
    }
    if segments > 1 << 32 {
        return Err(not_sealed("it has more segments than the format allows"));
    }
    Ok(Info {
        key: header.key,
        segment_size: header.segment,
        header_size,
        sealed_size,
        plaintext_size: payload - segments * overhead,
    })
}

/// The KMS key's parameters: AES, GCM, and the lengths that KMIP 2.1 §4.16 has
/// every request with GCM say (2.0 and 3.0, only that of the tag).
pub(crate) fn gcm(iv: &[u8]) -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(iv.len() as i32 * 8),
        tag_length: Some(TAG as i32),
        ..CryptographicParameters::default()
    }
}

/// The key part of `data_key` encrypted by the KMS with `kms_key`, for data
/// whose header starts with `bound`.
fn wrap(
    client: &mut Client,
    named: &Identifier,
    data_key: &[u8],
    bound: &[u8],
) -> Result<Vec<u8>, Error> {
    named.outside_a_batch().map_err(Error::InvalidRequest)?;
    let (Identifier::Id(kms_key) | Identifier::Reference(kms_key)) = named else {
        return Err(Error::Envelope(format!(
            "the sealed data keeps the identifier of its KMS key, and the name `{named}` may pass to another key: give the identifier"
        ).into()));
    };
    if kms_key.is_empty() || kms_key.len() > MAX_IDENTIFIER {
        return Err(Error::Envelope(
            format!("the identifier of the KMS key must have 1 to {MAX_IDENTIFIER} bytes").into(),
        ));
    }
    if kms_key.contains('\0') {
        return Err(Error::Envelope(
            "the identifier of the KMS key cannot have a zero byte".into(),
        ));
    }
    // INTEROP 2026-12-17, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0:
    // both refuse Encrypt with additional data and no IV ("missing IV",
    // docs/interop), so the IV is chosen here; KMIP 2.1 *IV/Counter/Nonce*
    // allows it, and Cosmian KMS takes it too.
    let mut iv = vec![0; 12];
    openssl::rand::rand_bytes(&mut iv).map_err(|error| crypto(&error))?;
    let sealed = client
        .encrypt(named, data_key)
        .parameters(gcm(&iv))
        .iv(iv.clone())
        .additional_data(bound.to_vec())
        .send()?;
    let unusable = |what: &str| {
        Error::UnexpectedResponse(format!("the KMS's Encrypt of the data key has {what}"))
    };
    let wrapped = sealed.data.ok_or_else(|| unusable("no data"))?.to_vec();
    let tag = sealed
        .authenticated_encryption_tag
        .ok_or_else(|| unusable("no authentication tag: is the KMS key an AES key?"))?;
    let iv = sealed.iv_counter_nonce.unwrap_or(iv);
    if wrapped.is_empty()
        || wrapped.len() > MAX_WRAPPED
        || iv.is_empty()
        || iv.len() > MAX_IV
        || tag.len() != TAG
    {
        return Err(unusable("a length out of bounds"));
    }
    let mut part = vec![METHOD_KMIP_GCM];
    part.extend_from_slice(&(kms_key.len() as u16).to_be_bytes());
    part.extend_from_slice(kms_key.as_bytes());
    part.push(iv.len() as u8);
    part.extend_from_slice(&iv);
    part.push(tag.len() as u8);
    part.extend_from_slice(&tag);
    part.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
    part.extend_from_slice(&wrapped);
    Ok(part)
}

/// Seals what `reader` gives with `data_key`, whose key part is `part`.
fn seal_with(
    data_key: &[u8],
    part: &[u8],
    bound: &[u8; BOUND],
    salt: &[u8; 32],
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    context: &[u8],
) -> Result<(), Error> {
    let mut fixed = [0; FIXED];
    fixed[..BOUND].copy_from_slice(bound);
    fixed[BOUND..HEAD].copy_from_slice(salt);
    let keys = Keys::derive(data_key, &fixed)?;
    fixed[HEAD..].copy_from_slice(&keys.commitment);
    let write = |writer: &mut dyn Write, bytes: &[u8]| {
        writer
            .write_all(bytes)
            .map_err(|error| io_error("the sealed data cannot be written", &error))
    };
    write(writer, &fixed)?;
    write(writer, part)?;
    let additional = additional_data(&fixed, context)?;
    let size = segment_of(&fixed) as usize;
    let read = |reader: &mut dyn Read, buffer: &mut Vec<u8>| {
        read_up_to(reader, buffer, size)
            .map_err(|error| io_error("the data to seal cannot be read", &error))
    };
    let mut current = Secret::new(Vec::with_capacity(size));
    let mut next = Secret::new(Vec::with_capacity(size));
    read(reader, current.value_mut())?;
    let mut counter: u32 = 0;
    loop {
        // A short segment is the last: what a reader gives after it said it
        // had no more (a file still being written) would not open.
        let last = current.len() < size || {
            read(reader, next.value_mut())?;
            next.is_empty()
        };
        let sealed = keys.seal(counter, last, &additional, &current)?;
        write(writer, &sealed)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| Error::Envelope("the data is too large to seal".into()))?;
    }
    writer
        .flush()
        .map_err(|error| io_error("the sealed data cannot be written", &error))
}

/// Opens the segments `reader` gives with `keys`, to `writer`.
fn open_with(
    keys: &Keys,
    header: &Header,
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    context: &[u8],
) -> Result<(), Error> {
    let additional = additional_data(&header.fixed, context)?;
    let size = header.segment as usize + overhead(header.fixed[5]);
    let read = |reader: &mut dyn Read, buffer: &mut Vec<u8>| {
        read_up_to(reader, buffer, size)
            .map_err(|error| io_error("the sealed data cannot be read", &error))
    };
    let (mut current, mut next) = (Vec::with_capacity(size), Vec::with_capacity(size));
    read(reader, &mut current)?;
    let mut counter: u32 = 0;
    loop {
        read(reader, &mut next)?;
        let last = next.is_empty();
        let opened = keys.open(counter, last, &additional, &current)?;
        // Data that ends at the edge of a segment has no empty one after it.
        if header.fixed[5] == SUITE_2 && last && counter > 0 && opened.is_empty() {
            return Err(changed());
        }
        writer
            .write_all(&opened)
            .map_err(|error| io_error("the opened data cannot be written", &error))?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        counter = counter.checked_add(1).ok_or_else(changed)?;
    }
    writer
        .flush()
        .map_err(|error| io_error("the opened data cannot be written", &error))
}

/// Magic, version, suite, flags (none) and segment size.
fn bound(suite: u8, segment: u32) -> [u8; BOUND] {
    let mut bound = [0; BOUND];
    bound[..4].copy_from_slice(MAGIC);
    bound[4] = VERSION;
    bound[5] = suite;
    bound[8..].copy_from_slice(&segment.to_be_bytes());
    bound
}

/// The segment size that a fixed part says.
fn segment_of(fixed: &[u8; FIXED]) -> u32 {
    u32::from_be_bytes(fixed[8..BOUND].try_into().unwrap_or_default())
}

/// What a segment takes beside its data: the tag and, in suite 2, the nonce.
fn overhead(suite: u8) -> usize {
    match suite {
        SUITE_2 => module::NONCE + TAG,
        _ => TAG,
    }
}

/// The additional data of every segment: the fixed part and the SHA-256 of
/// the context. Suite 2 adds the number of the segment and its end mark.
fn additional_data(fixed: &[u8; FIXED], context: &[u8]) -> Result<Vec<u8>, Error> {
    // Not `openssl::sha::sha256`, which does not say when OpenSSL fails.
    let digest = hash(MessageDigest::sha256(), context).map_err(|error| crypto(&error))?;
    Ok([&fixed[..], &digest].concat())
}

impl Header {
    fn read(reader: &mut dyn Read) -> Result<Header, Error> {
        let mut fixed = [0; FIXED];
        take(reader, &mut fixed)?;
        if &fixed[..4] != MAGIC {
            return Err(not_sealed("it does not start like sealed data"));
        }
        if fixed[4] != VERSION {
            return Err(not_sealed(&format!(
                "its version, {}, is not known",
                fixed[4]
            )));
        }
        if !matches!(fixed[5], SUITE_1 | SUITE_2) {
            return Err(not_sealed(&format!(
                "its suite, {}, is not known",
                fixed[5]
            )));
        }
        if fixed[6..8] != [0, 0] {
            return Err(not_sealed("it has flags that are not known"));
        }
        let segment = segment_of(&fixed);
        if !(MIN_SEGMENT_SIZE..=MAX_SEGMENT_SIZE).contains(&segment) {
            return Err(not_sealed("its segment size is out of bounds"));
        }
        let mut part = Vec::new();
        let mut field = |reader: &mut dyn Read, length: usize| -> Result<Vec<u8>, Error> {
            let mut bytes = vec![0; length];
            take(reader, &mut bytes)?;
            part.extend_from_slice(&bytes);
            Ok(bytes)
        };
        let method = field(reader, 1)?[0];
        if method != METHOD_KMIP_GCM {
            return Err(not_sealed(&format!(
                "its wrapping method, {method}, is not known"
            )));
        }
        let length = |bytes: Vec<u8>, max: usize| {
            let length = bytes
                .iter()
                .fold(0, |sum, byte| sum * 256 + usize::from(*byte));
            match length {
                1.. if length <= max => Ok(length),
                _ => Err(not_sealed("a length of its key part is out of bounds")),
            }
        };
        let id_length = length(field(reader, 2)?, MAX_IDENTIFIER)?;
        let key = String::from_utf8(field(reader, id_length)?)
            .map_err(|_| not_sealed("the identifier of its key is not UTF-8"))?;
        // C text cannot hold one: the key named would be another there.
        if key.contains('\0') {
            return Err(not_sealed("the identifier of its key has a zero byte"));
        }
        let iv_length = length(field(reader, 1)?, MAX_IV)?;
        let iv = field(reader, iv_length)?;
        // All of it and not less: a KMS may accept a tag cut short, which is
        // easier to guess.
        if field(reader, 1)?[0] as usize != TAG {
            return Err(not_sealed("the tag of its key part is not of 16 bytes"));
        }
        let tag = field(reader, TAG)?;
        let wrapped_length = length(field(reader, 2)?, MAX_WRAPPED)?;
        let wrapped = field(reader, wrapped_length)?;
        Ok(Header {
            fixed,
            segment,
            part,
            key,
            iv,
            tag,
            wrapped,
        })
    }
}

/// Fills `buffer` from `reader`, or fails: the header ends too early.
fn take(reader: &mut dyn Read, buffer: &mut [u8]) -> Result<(), Error> {
    reader
        .read_exact(buffer)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => not_sealed("it ends too early"),
            _ => io_error("the sealed data cannot be read", &error),
        })
}

/// Reads into `buffer` (emptied first) until it has `size` bytes or the
/// reader ends.
fn read_up_to(reader: &mut dyn Read, buffer: &mut Vec<u8>, size: usize) -> io::Result<()> {
    buffer.clear();
    reader.take(size as u64).read_to_end(buffer).map(drop)
}

/// The keys derived from a data key for one message.
struct Keys {
    payload: Secret<Vec<u8>>,
    /// The start of every nonce of suite 1. Suite 2 has none.
    prefix: Option<[u8; NONCE_PREFIX]>,
    commitment: [u8; 32],
}

impl Keys {
    /// The keys of the message whose fixed part starts as `fixed` does, up to
    /// the salt.
    fn derive(data_key: &[u8], fixed: &[u8; FIXED]) -> Result<Keys, Error> {
        if fixed[5] == SUITE_2 {
            let derive = |label: &str| {
                module::kbkdf(data_key, label.as_bytes(), &fixed[..HEAD])
                    .map_err(|error| no_suite_2(&error))
            };
            let commitment = derive("KMIPKit envelope key commitment")?;
            return Ok(Keys {
                payload: derive("KMIPKit envelope payload key")?,
                prefix: None,
                commitment: commitment[..].try_into().unwrap_or_default(),
            });
        }
        let (salt, segment) = (&fixed[BOUND..HEAD], segment_of(fixed));
        let payload = hkdf(data_key, salt, segment, "payload key", KEY)?;
        let commitment = hkdf(data_key, salt, segment, "key commitment", 32)?;
        let prefix = hkdf(data_key, salt, segment, "nonce prefix", NONCE_PREFIX)?;
        Ok(Keys {
            payload,
            prefix: Some(prefix[..].try_into().unwrap_or_default()),
            commitment: commitment[..].try_into().unwrap_or_default(),
        })
    }

    /// Compares the commitment, in constant time, before anything is
    /// decrypted.
    fn check(&self, fixed: &[u8; FIXED]) -> Result<(), Error> {
        match openssl::memcmp::eq(&self.commitment, &fixed[HEAD..]) {
            true => Ok(()),
            false => Err(changed()),
        }
    }

    fn seal(
        &self,
        counter: u32,
        last: bool,
        additional: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let Some(prefix) = &self.prefix else {
            let additional = numbered(additional, counter, last);
            return module::seal(&self.payload, &additional, data)
                .map_err(|error| no_suite_2(&error));
        };
        let mut tag = [0; TAG];
        let mut sealed = symm::encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.payload,
            Some(&nonce(prefix, counter, last)),
            additional,
            data,
            &mut tag,
        )
        .map_err(|error| crypto(&error))?;
        sealed.extend_from_slice(&tag);
        Ok(sealed)
    }

    fn open(
        &self,
        counter: u32,
        last: bool,
        additional: &[u8],
        sealed: &[u8],
    ) -> Result<Secret<Vec<u8>>, Error> {
        let open = |nonce: &[u8], additional: &[u8], sealed: &[u8], failed: fn(&_) -> Error| {
            let split = sealed.len().checked_sub(TAG).ok_or_else(changed)?;
            let (data, tag) = sealed.split_at(split);
            let (mut context, mut opened) = decrypted(&self.payload, nonce, additional, data, tag)
                .map_err(|error| failed(&error))?;
            // Only this says whether the data is what was sealed: what was
            // decrypted is erased if it is not.
            context.cipher_final(&mut []).map_err(|_| changed())?;
            opened.value_mut().truncate(split);
            Ok(opened)
        };
        match &self.prefix {
            Some(prefix) => open(&nonce(prefix, counter, last), additional, sealed, crypto),
            None => {
                let (nonce, sealed) = sealed.split_at_checked(module::NONCE).ok_or_else(changed)?;
                let additional = numbered(additional, counter, last);
                open(nonce, &additional, sealed, no_suite_2)
            }
        }
    }
}

/// `data` decrypted with AES-256-GCM, with some bytes more after it: not to be
/// used until the context, given with it, says that `tag` is right.
fn decrypted(
    key: &[u8],
    nonce: &[u8],
    additional: &[u8],
    data: &[u8],
    tag: &[u8],
) -> Result<(CipherCtx, Secret<Vec<u8>>), ErrorStack> {
    let mut context = CipherCtx::new()?;
    context.decrypt_init(
        Some(openssl::cipher::Cipher::aes_256_gcm()),
        Some(key),
        Some(nonce),
    )?;
    context.set_tag(tag)?;
    context.cipher_update(additional, None)?;
    // `cipher_update` wants room for one block more than it writes.
    let mut opened = Secret::new(vec![0; data.len() + TAG]);
    context.cipher_update(data, Some(opened.value_mut()))?;
    Ok((context, opened))
}

/// The nonce of a segment of suite 1.
fn nonce(prefix: &[u8; NONCE_PREFIX], counter: u32, last: bool) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..NONCE_PREFIX].copy_from_slice(prefix);
    nonce[NONCE_PREFIX..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

/// The additional data of a segment of suite 2: `additional`, the number of
/// the segment and its end mark.
fn numbered(additional: &[u8], counter: u32, last: bool) -> Vec<u8> {
    [additional, &counter.to_be_bytes(), &[u8::from(last)]].concat()
}

/// HKDF-SHA-256 of `key` with `salt`, for `label`; the information binds
/// the format, its version, the suite and the segment size.
fn hkdf(
    key: &[u8],
    salt: &[u8],
    segment: u32,
    label: &str,
    length: usize,
) -> Result<Secret<Vec<u8>>, Error> {
    let info =
        format!("KMIPKit envelope|version {VERSION}|suite {SUITE_1}|segment {segment}|{label}");
    let derive = || -> Result<Secret<Vec<u8>>, ErrorStack> {
        let mut context = PkeyCtx::new_id(Id::HKDF)?;
        context.derive_init()?;
        context.set_hkdf_md(Md::sha256())?;
        context.set_hkdf_key(key)?;
        context.set_hkdf_salt(salt)?;
        context.add_hkdf_info(info.as_bytes())?;
        let mut out = Secret::new(vec![0; length]);
        context.derive(Some(out.value_mut()))?;
        Ok(out)
    };
    derive().map_err(|error| crypto(&error))
}

/// Writes into a secret without growing it past what was reserved.
struct SecretWriter<'a>(&'a mut Secret<Vec<u8>>);

impl Write for SecretWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let buffer = self.0.value_mut();
        if buffer.len() + bytes.len() > buffer.capacity() {
            // Grows into a new buffer, erasing the old one.
            let mut grown =
                Vec::with_capacity((buffer.len() + bytes.len()).max(buffer.capacity() * 2));
            grown.extend_from_slice(buffer);
            *self.0 = Secret::new(grown);
        }
        self.0.value_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A reader that counts what it gave.
struct Counted<R>(R, u64);

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buffer)?;
        self.1 += read as u64;
        Ok(read)
    }
}

fn unread(path: &Path, error: &io::Error) -> Error {
    io_error(&format!("`{}` cannot be read", path.display()), error)
}

fn unwritten(path: &Path, error: &io::Error) -> Error {
    io_error(&format!("`{}` cannot be written", path.display()), error)
}

/// What is sealed: a pipe too.
fn open_input(path: &Path) -> Result<File, Error> {
    File::open(path).map_err(|error| unread(path, &error))
}

/// A file of sealed data.
fn open_sealed(path: &Path) -> Result<File, Error> {
    open_regular(OpenOptions::new().read(true), path, true).map_err(|error| unread(path, &error))
}

fn folder(target: &Path) -> Result<Folder, Error> {
    Folder::of(target).map_err(|error| unwritten(target, &error))
}

fn name_of(target: &Path) -> Result<&OsStr, Error> {
    // A name that something follows, `/` or `/.`, is that of a folder.
    let ends = |name: &&OsStr| {
        let whole = target.as_os_str().as_encoded_bytes();
        whole.ends_with(name.as_encoded_bytes())
    };
    (target.file_name().filter(ends))
        .ok_or_else(|| Error::Envelope(format!("`{}` is not a file", target.display()).into()))
}

/// A file written beside its target and renamed to it at the end; removed
/// if it is dropped before.
struct Partial {
    file: File,
    /// Where both are.
    folder: Folder,
    name: OsString,
    target: PathBuf,
    done: bool,
}

impl Partial {
    fn beside(target: &Path) -> Result<Partial, Error> {
        name_of(target)?;
        Partial::within(folder(target)?, target)
    }

    /// As [`Partial::beside`], with the folder of `target`.
    fn within(folder: Folder, target: &Path) -> Result<Partial, Error> {
        let mut random = [0; 8];
        openssl::rand::rand_bytes(&mut random).map_err(|error| crypto(&error))?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut name = OsString::from(".");
        name.push(name_of(target)?);
        name.push(format!(".kmipkit-{suffix}.tmp"));
        let file = (folder.create(&name))
            .map_err(|error| unwritten(&target.with_file_name(&name), &error))?;
        Ok(Partial {
            file,
            folder,
            name,
            target: target.to_path_buf(),
            done: false,
        })
    }

    /// What `input`, the target when it was opened, is; an error if the target
    /// is another file now, which would be lost.
    #[cfg(unix)]
    fn of_target(&self, input: &File) -> Result<fs::Metadata, Error> {
        use std::os::unix::fs::MetadataExt;
        let failed = |error: io::Error| unread(&self.target, &error);
        let now = (self.folder.open(name_of(&self.target)?))
            .and_then(|now| now.metadata())
            .map_err(failed)?;
        let old = input.metadata().map_err(failed)?;
        match (old.dev(), old.ino()) == (now.dev(), now.ino()) {
            true => Ok(old),
            false => Err(Error::Envelope(
                format!(
                    "`{}` was left as it is: another file took its place while it was rewrapped",
                    self.target.display()
                )
                .into(),
            )),
        }
    }

    /// Gives the new file the owner, the group and the mode of `old`, the
    /// file it replaces. It fails if it cannot: with that mode and another
    /// owner or group, whoever used the file could not open it any more.
    #[cfg(unix)]
    fn keep_owner_and_mode(&self, old: &fs::Metadata) -> Result<(), Error> {
        use std::os::unix::fs::{MetadataExt, fchown};
        let failed = |error: io::Error| unwritten(&self.path(), &error);
        let new = self.file.metadata().map_err(failed)?;
        let target = self.target.display();
        // Before the mode, some bits of which a change of owner clears; the
        // group before the owner, who may set one it is in.
        if new.gid() != old.gid()
            && let Err(error) = fchown(&self.file, None, Some(old.gid()))
            // A group that may do nothing with the file loses nothing.
            && old.mode() & 0o070 != 0
        {
            let what = format!(
                "`{target}` was left as it was: this program may not give its new file the \
                 group it has ({}); run it as root or as a member of that group",
                old.gid()
            );
            return Err(io_error(&what, &error));
        }
        if new.uid() != old.uid() {
            fchown(&self.file, Some(old.uid()), None).map_err(|error| {
                let what = format!(
                    "`{target}` was left as it was: this program may not give its new file \
                     the owner it has (user {}); run it as root or as that user",
                    old.uid()
                );
                io_error(&what, &error)
            })?;
        }
        self.file.set_permissions(old.permissions()).map_err(failed)
    }

    /// The path of the new file, to name it in an error.
    fn path(&self) -> PathBuf {
        self.target.with_file_name(&self.name)
    }

    fn finish(self) -> Result<(), Error> {
        self.finish_over(None)
    }

    /// [`Partial::finish`], over `input` and no other file, where a system can
    /// tell ([`Partial::of_target`]).
    fn finish_over(mut self, input: Option<&File>) -> Result<(), Error> {
        (self.file.sync_all()).map_err(|error| unwritten(&self.path(), &error))?;
        #[cfg(unix)]
        if let Some(input) = input {
            self.of_target(input)?;
        }
        #[cfg(not(unix))]
        let _ = input;
        (self.folder.rename(&self.name, name_of(&self.target)?))
            .map_err(|error| unwritten(&self.target, &error))?;
        self.done = true;
        // The rename is durable once the folder is written, where a system can.
        #[cfg(unix)]
        (self.folder.sync())
            .map_err(|error| not_durable(&self.target, folder_of(&self.target), &error))?;
        Ok(())
    }
}

/// Renames `from` to `to`, over the file that is there. Windows refuses it while
/// another program has one of the two open (who reads it, a backup, an antivirus):
/// there it is tried for a second. For `kmipkit-agility` too; not part of the API.
#[doc(hidden)]
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    for _ in 0..100 {
        match fs::rename(from, to) {
            // ERROR_ACCESS_DENIED and ERROR_SHARING_VIOLATION.
            Err(error) if cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32)) => {
                thread::sleep(Duration::from_millis(10));
            }
            done => return done,
        }
    }
    fs::rename(from, to)
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.done {
            drop(self.folder.remove(&self.name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that did not let others delete the file, as most do not.
    #[cfg(windows)]
    #[test]
    fn a_file_another_program_reads_is_replaced_when_it_ends() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let folder = std::env::temp_dir().join(format!("kmipkit-replace-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (new, target) = (folder.join("new"), folder.join("target"));
        fs::write(&new, "new").unwrap();
        fs::write(&target, "old").unwrap();
        let open = || {
            let mut options = OpenOptions::new();
            options.read(true).share_mode(FILE_SHARE_READ);
            options.open(&target).unwrap()
        };
        let reader = open();
        assert!(replace_file(&new, &target).is_err());
        drop(reader);
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");

        let reader = open();
        let ends = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            drop(reader);
        });
        replace_file(&new, &target).unwrap();
        ends.join().unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Two programs that rewrap one file at once: the second looks again when its
    /// new file is on the disk.
    #[cfg(unix)]
    #[test]
    fn a_file_that_another_program_replaced_is_not_replaced() {
        let target = std::env::temp_dir().join(format!("kmipkit-again-{}", std::process::id()));
        fs::write(&target, b"old").unwrap();
        let input = File::open(&target).unwrap();
        let (first, second) = (Partial::beside(&target), Partial::beside(&target));
        let (first, second) = (first.unwrap(), second.unwrap());
        (&first.file).write_all(b"first").unwrap();
        // Both have looked once.
        first.of_target(&input).unwrap();
        second.of_target(&input).unwrap();
        first.finish_over(Some(&input)).unwrap();
        let why = second.finish_over(Some(&input)).unwrap_err().to_string();
        assert!(why.contains("another file took its place"), "{why}");
        assert_eq!(fs::read(&target).unwrap(), b"first");
        fs::remove_file(&target).unwrap();
    }

    #[test]
    fn a_name_that_ends_as_a_folder_is_not_a_file() {
        for name in ["report/", "report/.", "report//", "a/..", "", "/"] {
            assert!(name_of(Path::new(name)).is_err(), "{name}");
        }
        for name in ["report", "a/report", "a/a", "x.", "./x"] {
            assert!(name_of(Path::new(name)).is_ok(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_whose_owner_or_group_cannot_be_kept_is_not_replaced() {
        use std::os::unix::fs::MetadataExt;
        let target = std::env::temp_dir().join(format!("kmipkit-owner-{}", std::process::id()));
        fs::write(&target, b"sealed").unwrap();
        let mine = fs::metadata(&target).unwrap();
        // A file of root's: only root may give it back to root.
        let roots = fs::metadata("/").unwrap();
        if mine.uid() != 0 && roots.uid() == 0 {
            let new = Partial::beside(&target).unwrap();
            let why = new.keep_owner_and_mode(&roots).unwrap_err().to_string();
            assert!(why.contains("left as it was"), "{why}");
            assert!(why.contains("run it as root"), "{why}");
        }
        let new = Partial::beside(&target).unwrap();
        new.keep_owner_and_mode(&mine).unwrap();
        assert_eq!(new.file.metadata().unwrap().mode(), mine.mode());
        drop(new);
        fs::remove_file(&target).unwrap();
    }

    /// The test vectors of docs/envelope/vectors, as `vectors.txt` lists
    /// them: `valid <file> <segment> <data key> <salt> <context> <plaintext>`
    /// (hexadecimal, `-` for none) and `invalid <file> <why>`.
    fn vectors() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/envelope/vectors")
    }

    fn hex(text: &str) -> Vec<u8> {
        if text == "-" {
            return Vec::new();
        }
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The key part of every valid vector: the KMS key `vector-kms-key`, and
    /// an IV, a tag and a wrapped data key that only stand in for the KMS's.
    fn vector_part() -> Vec<u8> {
        let mut part = vec![METHOD_KMIP_GCM, 0, 14];
        part.extend_from_slice(b"vector-kms-key");
        part.push(12);
        part.extend((0..12).map(|byte: u8| byte));
        part.push(16);
        part.extend((0x10..0x20).map(|byte: u8| byte));
        part.extend_from_slice(&[0, 32]);
        part.extend((0x20..0x40).map(|byte: u8| byte));
        part
    }

    #[test]
    fn the_vectors_open_and_seal_again_to_the_same_bytes() {
        let directory = vectors();
        let list = fs::read_to_string(directory.join("vectors.txt")).unwrap();
        let mut checked = 0;
        for line in list
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let fields: Vec<&str> = line.split(' ').collect();
            let sealed = fs::read(directory.join(fields[1])).unwrap();
            if fields[0] == "invalid" {
                let error = info(&sealed).unwrap_err();
                assert_eq!(error.kind(), crate::ErrorKind::Integrity, "{line}");
                checked += 1;
                continue;
            }
            let segment: u32 = fields[2].parse().unwrap();
            let (key, salt, context, plaintext) = (
                hex(fields[3]),
                hex(fields[4]),
                hex(fields[5]),
                hex(fields[6]),
            );
            let mut again = Vec::new();
            let salt: [u8; 32] = salt.try_into().unwrap();
            seal_with(
                &key,
                &vector_part(),
                &bound(SUITE_1, segment),
                &salt,
                &mut &plaintext[..],
                &mut again,
                &context,
            )
            .unwrap();
            assert_eq!(again, sealed, "{line}");
            let mut reader = &sealed[..];
            let header = Header::read(&mut reader).unwrap();
            let keys = Keys::derive(&key, &header.fixed).unwrap();
            keys.check(&header.fixed).unwrap();
            let mut opened = Vec::new();
            open_with(&keys, &header, &mut reader, &mut opened, &context).unwrap();
            assert_eq!(opened, plaintext, "{line}");
            let mut wrong = &sealed[FIXED + vector_part().len()..];
            let error =
                open_with(&keys, &header, &mut wrong, &mut Vec::new(), b"another").unwrap_err();
            assert_eq!(error.to_string(), format!("KMIPKit: {CHANGED}"));
            let described = info(&sealed).unwrap();
            assert_eq!(described.key, "vector-kms-key");
            assert_eq!(described.plaintext_size, plaintext.len() as u64, "{line}");
            checked += 1;
        }
        assert!(checked >= 10);
    }

    /// Writes the vectors anew: `cargo test -p kmipkit --lib write_vectors
    /// -- --ignored`. Their salts and data keys are fixed, so the files are
    /// the same each time.
    #[test]
    #[ignore = "writes docs/envelope/vectors"]
    fn write_vectors() {
        let directory = vectors();
        let key: Vec<u8> = (0x40..0x60).collect();
        let salt: Vec<u8> = (0x60..0x80).collect();
        let hexed = |bytes: &[u8]| match bytes.is_empty() {
            true => "-".to_string(),
            false => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        };
        let text: Vec<u8> = b"KMIPKit envelope test vector, segment after segment.".to_vec();
        let mut list = String::from(
            "# The test vectors of docs/envelope/format.md, written by the test\n\
             # write_vectors of crates/kmipkit/src/envelope.rs.\n\
             # valid <file> <segment size> <data key> <salt> <context> <plaintext>\n\
             #   (hexadecimal; - is empty). Its KMS key is vector-kms-key.\n\
             # invalid <file> <what is wrong>: info refuses it (kind Integrity).\n",
        );
        let valid: [(&str, u32, &[u8], &[u8]); 8] = [
            ("empty", 16, b"", b""),
            ("one-byte", 16, b"", &text[..1]),
            (
                "segment-minus-one",
                16,
                b"table=users;column=iban",
                &text[..15],
            ),
            ("segment", 16, b"table=users;column=iban", &text[..16]),
            (
                "segment-plus-one",
                16,
                b"table=users;column=iban",
                &text[..17],
            ),
            ("several-segments", 16, b"invoice 42", &text),
            ("exact-segments", 16, b"invoice 42", &text[..48]),
            ("default-segment", SEGMENT_SIZE, b"invoice 42", &text),
        ];
        let mut first = Vec::new();
        for (name, segment, context, plaintext) in valid {
            let mut sealed = Vec::new();
            let salt32: [u8; 32] = salt.clone().try_into().unwrap();
            seal_with(
                &key,
                &vector_part(),
                &bound(SUITE_1, segment),
                &salt32,
                &mut &plaintext[..],
                &mut sealed,
                context,
            )
            .unwrap();
            fs::write(directory.join(format!("{name}.sealed")), &sealed).unwrap();
            list += &format!(
                "valid {name}.sealed {segment} {} {} {} {}\n",
                hexed(&key),
                hexed(&salt),
                hexed(context),
                hexed(plaintext)
            );
            if first.is_empty() {
                first = sealed;
            }
        }
        let mut broken = |name: &str, why: &str, change: &dyn Fn(&mut Vec<u8>)| {
            let mut sealed = first.clone();
            change(&mut sealed);
            fs::write(directory.join(format!("{name}.sealed")), &sealed).unwrap();
            list += &format!("invalid {name}.sealed {why}\n");
        };
        broken("bad-magic", "magic", &|sealed| sealed[0] = b'X');
        broken("unknown-version", "version", &|sealed| sealed[4] = 2);
        broken("unknown-suite", "suite", &|sealed| sealed[5] = 3);
        broken("unknown-flags", "flags", &|sealed| sealed[7] = 1);
        broken("segment-too-small", "segment-size", &|sealed| {
            sealed[11] = 15
        });
        broken("unknown-method", "method", &|sealed| sealed[FIXED] = 2);
        broken("empty-identifier", "identifier-length", &|sealed| {
            sealed[FIXED + 1..FIXED + 3].copy_from_slice(&[0, 0]);
        });
        broken("zero-in-identifier", "identifier-zero", &|sealed| {
            sealed[FIXED + 1 + 2 + 6] = 0;
        });
        // The same tag without its last byte, and its length saying so.
        broken("short-tag", "tag-length", &|sealed| {
            let part = Header::read(&mut &sealed[..]).unwrap();
            let length = FIXED + 1 + 2 + part.key.len() + 1 + part.iv.len();
            sealed[length] = 15;
            sealed.remove(length + TAG);
        });
        broken("truncated-header", "truncated", &|sealed| {
            sealed.truncate(FIXED + 10)
        });
        broken("no-payload", "no-payload", &|sealed| {
            sealed.truncate(FIXED + vector_part().len());
        });
        fs::write(directory.join("vectors.txt"), list).unwrap();
        fs::create_dir_all(directory.join("suite-2")).unwrap();
        for (name, bytes) in suite_2_vectors() {
            fs::write(directory.join("suite-2").join(name), bytes).unwrap();
        }
    }

    /// HMAC-SHA-256.
    fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let key = openssl::pkey::PKey::hmac(key).unwrap();
        let mut hmac =
            openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &key).unwrap();
        hmac.sign_oneshot_to_vec(&parts.concat()).unwrap()
    }

    /// A message of suite 2 as docs/envelope/format.md says it, and not as
    /// the code above writes it: with nonces that are given, and with any
    /// numbers and end marks. Its header, and its segments.
    fn by_hand(
        salt: u8,
        segment: u32,
        context: &[u8],
        cut: &[(u32, u8, &[u8])],
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        committed(0, salt, segment, context, cut)
    }

    /// The same, with `flip` in the commitment: the tags are right with it.
    fn committed(
        flip: u8,
        salt: u8,
        segment: u32,
        context: &[u8],
        cut: &[(u32, u8, &[u8])],
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let data_key: Vec<u8> = (0x40..0x60).collect();
        let kms_key: Vec<u8> = (0x80..0xa0).collect();
        let gcm = |key: &[u8], nonce: &[u8], additional: &[u8], data: &[u8]| {
            let mut tag = vec![0; 16];
            let cipher = Cipher::aes_256_gcm();
            let sealed =
                symm::encrypt_aead(cipher, key, Some(nonce), additional, data, &mut tag).unwrap();
            (sealed, tag)
        };
        let mut head = b"KKEV\x01\x02\0\0".to_vec();
        head.extend(segment.to_be_bytes());
        head.extend(salt..salt + 32);
        let derive = |label: &[u8]| {
            hmac(
                &data_key,
                &[&[0, 0, 0, 1], label, &[0], &head, &[0, 0, 1, 0]],
            )
        };
        let payload_key = derive(b"KMIPKit envelope payload key");
        let mut fixed = [&head[..], &derive(b"KMIPKit envelope key commitment")].concat();
        fixed[44] ^= flip;
        let iv: Vec<u8> = (0..12).collect();
        let (wrapped, tag) = gcm(&kms_key, &iv, &fixed[..12], &data_key);
        let header = [
            &fixed[..],
            &[1, 0, 14],
            b"vector-kms-key",
            &[12],
            &iv,
            &[16],
            &tag,
            &[0, 32],
            &wrapped,
        ]
        .concat();
        let segments = cut.iter().enumerate().map(|(at, (number, end, data))| {
            let nonce = [salt ^ 0xc0 ^ at as u8; 12];
            let additional = [
                &fixed[..],
                &openssl::sha::sha256(context),
                &number.to_be_bytes(),
                &[*end],
            ]
            .concat();
            let (sealed, tag) = gcm(&payload_key, &nonce, &additional, data);
            [&nonce[..], &sealed, &tag].concat()
        });
        let segments = segments.collect();
        (header, segments)
    }

    /// The files of docs/envelope/vectors/suite-2.
    fn suite_2_vectors() -> Vec<(String, Vec<u8>)> {
        let text = b"KMIPKit envelope test vector, segment after segment.";
        let context = b"invoice 42";
        let hexed = |bytes: &[u8]| match bytes.is_empty() {
            true => "-".to_string(),
            false => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        };
        let mut list = String::from(
            "# The test vectors of the suite 2 of docs/envelope/format.md, written by the test\n\
             # write_vectors of crates/kmipkit/src/envelope.rs. In hexadecimal; - is empty.\n\
             # kms-key <identifier> <AES-256 key>: the key that opens the data keys.\n\
             # valid <file> <segment size> <data key> <salt> <context> <plaintext>\n\
             # changed <file> <context> <what>: opening it fails (kind Integrity).\n\
             # invalid <file> <context> <what>: info refuses it too (kind Integrity).\n",
        );
        let bytes = |from: u8| (from..from + 32).collect::<Vec<u8>>();
        list += &format!("kms-key vector-kms-key {}\n", hexed(&bytes(0x80)));
        let mut files = Vec::new();
        for (name, segment, size) in [
            ("empty", 16, 0),
            ("one-byte", 16, 1),
            ("segment-minus-one", 16, 15),
            ("segment", 16, 16),
            ("segment-plus-one", 16, 17),
            ("two-segments-minus-one", 16, 31),
            ("two-segments", 16, 32),
            ("two-segments-plus-one", 16, 33),
            ("several-segments", 16, 52),
            ("other-segment", 50, 52),
            ("default-segment", SEGMENT_SIZE, 52),
        ] {
            let data = &text[..size];
            let mut cut: Vec<(u32, u8, &[u8])> = data
                .chunks(segment as usize)
                .enumerate()
                .map(|(number, chunk)| (number as u32, 0, chunk))
                .collect();
            if cut.is_empty() {
                cut.push((0, 0, b""));
            }
            cut.last_mut().unwrap().1 = 1;
            let (header, segments) = by_hand(0x60, segment, context, &cut);
            files.push((
                format!("{name}.sealed"),
                [header, segments.concat()].concat(),
            ));
            list += &format!(
                "valid {name}.sealed {segment} {} {} {} {}\n",
                hexed(&bytes(0x40)),
                hexed(&bytes(0x60)),
                hexed(context),
                hexed(data)
            );
        }
        let whole: [(u32, u8, &[u8]); 4] = [
            (0, 0, &text[..16]),
            (1, 0, &text[16..32]),
            (2, 0, &text[32..48]),
            (3, 1, &text[48..]),
        ];
        let (header, segments) = by_hand(0x60, 16, context, &whole);
        let mut changed = |name: &str, what: &str, header: &[u8], segments: &[Vec<u8>]| {
            let sealed = [header, &segments.concat()].concat();
            files.push((format!("{name}.sealed"), sealed));
            list += &format!("changed {name}.sealed {} {what}\n", hexed(context));
        };
        let mut change = |name: &str, what: &str, how: &dyn Fn(&mut Vec<Vec<u8>>)| {
            let mut segments = segments.clone();
            how(&mut segments);
            changed(name, what, &header, &segments);
        };
        change("segments-moved", "order", &|of| of.swap(0, 1));
        change("segment-repeated", "one-twice", &|of| {
            of.insert(1, of[1].clone());
        });
        change("segment-lost", "one-less", &|of| drop(of.remove(1)));
        change("cut-at-a-segment", "cut", &|of| drop(of.pop()));
        change("cut-inside-a-segment", "cut", &|of| of[3].truncate(31));
        change("nonce-changed", "nonce", &|of| of[0][0] ^= 1);
        change("nonces-exchanged", "nonce", &|of| {
            let (first, second) = (of[0][..12].to_vec(), of[1][..12].to_vec());
            of[0][..12].copy_from_slice(&second);
            of[1][..12].copy_from_slice(&first);
        });
        change("data-changed", "ciphertext", &|of| of[2][12] ^= 1);
        change("tag-changed", "tag", &|of| of[1][43] ^= 1);
        // Another message with the same data key and the same context.
        let (_, others) = by_hand(0x20, 16, context, &whole);
        change("segment-of-another", "other-envelope", &|of| {
            of[1].clone_from(&others[1]);
        });
        // Of whole segments: a short one would be refused for its length.
        let pair: [(u32, u8, &[u8]); 2] = [(0, 0, &text[..16]), (1, 1, &text[16..32])];
        let pair = by_hand(0x60, 16, context, &pair).1;
        let repeated = [&pair[..], &pair[1..]].concat();
        changed("last-repeated", "one-twice", &header, &repeated);
        // The end marks, which are not written: segments sealed with another.
        let (mut early, mut late) = (whole, whole);
        early[1].1 = 1;
        late[3].1 = 0;
        let early = by_hand(0x60, 16, context, &early).1;
        changed("end-mark-early", "end-mark", &header, &early);
        let late = by_hand(0x60, 16, context, &late).1;
        changed("end-mark-missing", "end-mark", &header, &late);
        for (name, at) in [("suite-1", 5), ("salt-changed", 12)] {
            let mut header = header.clone();
            header[at] ^= if at == 5 { 3 } else { 1 };
            changed(name, "header", &header, &segments);
        }
        // Its tags are right: only the commitment says it.
        let (header, segments) = committed(1, 0x60, 16, context, &whole);
        changed("commitment-changed", "header", &header, &segments);
        let mut invalid = |name: &str, what: &str, sealed: Vec<u8>| {
            files.push((format!("{name}.sealed"), sealed));
            list += &format!("invalid {name}.sealed {} {what}\n", hexed(context));
        };
        // The right tags, and a way to cut that no sealer uses.
        let empty: [(u32, u8, &[u8]); 2] = [(0, 0, &text[..16]), (1, 1, b"")];
        let (header, segments) = by_hand(0x60, 16, context, &empty);
        invalid(
            "empty-last",
            "empty-segment",
            [header.clone(), segments.concat()].concat(),
        );
        // What suite 1 writes for no data: less than a segment of suite 2.
        invalid("short-payload", "payload", [&header[..], &[0; 16]].concat());
        invalid("no-payload", "no-payload", header);
        files.push(("vectors.txt".into(), list.into_bytes()));
        files
    }

    /// The files are those of the format written by hand, and the code opens
    /// what is right and nothing else. With the data key as given: the tests
    /// of every language open them through a KMS.
    #[test]
    fn the_vectors_of_suite_2_open_or_are_refused() {
        let directory = vectors().join("suite-2");
        let files = suite_2_vectors();
        for (name, bytes) in &files {
            assert_eq!(&fs::read(directory.join(name)).unwrap(), bytes, "{name}");
        }
        let list = String::from_utf8(files.last().unwrap().1.clone()).unwrap();
        let open = |sealed: &[u8], context: &[u8]| {
            let mut reader = sealed;
            let header = Header::read(&mut reader)?;
            let data_key: Vec<u8> = (0x40..0x60).collect();
            let keys = Keys::derive(&data_key, &header.fixed)?;
            keys.check(&header.fixed)?;
            let mut opened = Vec::new();
            open_with(&keys, &header, &mut reader, &mut opened, context)?;
            Ok::<_, Error>(opened)
        };
        let mut counts = [0; 3];
        for line in list.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split(' ').collect();
            let sealed = || fs::read(directory.join(fields[1])).unwrap();
            match fields[0] {
                "kms-key" => {}
                "valid" => {
                    let (context, plaintext) = (hex(fields[5]), hex(fields[6]));
                    assert_eq!(open(&sealed(), &context).unwrap(), plaintext, "{line}");
                    assert!(open(&sealed(), b"another").is_err(), "{line}");
                    let info = info(&sealed()).unwrap();
                    assert_eq!(info.plaintext_size, plaintext.len() as u64, "{line}");
                    counts[0] += 1;
                }
                "changed" => {
                    let error = open(&sealed(), &hex(fields[2])).unwrap_err();
                    assert_eq!(error.to_string(), changed().to_string(), "{line}");
                    counts[1] += 1;
                }
                _ => {
                    let error = info(&sealed()).unwrap_err();
                    assert_eq!(error.kind(), crate::ErrorKind::Integrity, "{line}");
                    let error = open(&sealed(), &hex(fields[2])).unwrap_err();
                    assert_eq!(error.kind(), crate::ErrorKind::Integrity, "{line}");
                    counts[2] += 1;
                }
            }
        }
        assert_eq!(counts, [11, 16, 3]);
    }

    /// What the next test runs in another process, whose OpenSSL has no
    /// algorithm at all.
    #[test]
    #[ignore = "a part of an_openssl_that_fails_is_not_changed_data"]
    fn without_algorithms() {
        assert!(hash(MessageDigest::sha256(), b"").is_err());
        let fixed = [0; FIXED];
        let failed = |error: Error, why: &str| {
            assert_eq!(error.kind(), crate::ErrorKind::Configuration, "{error}");
            assert!(error.to_string().contains(why), "{error}");
        };
        failed(additional_data(&fixed, b"").unwrap_err(), "OpenSSL failed");
        for (prefix, why) in [
            (Some([0; NONCE_PREFIX]), "OpenSSL failed"),
            (None, "suite 2"),
        ] {
            let keys = Keys {
                payload: Secret::new(vec![0; KEY]),
                prefix,
                commitment: [0; 32],
            };
            failed(keys.seal(0, true, b"", b"data").unwrap_err(), why);
            failed(
                keys.open(0, true, b"", &[0; 40]).map(drop).unwrap_err(),
                why,
            );
        }
    }

    #[test]
    fn an_openssl_that_fails_is_not_changed_data() {
        let name = format!("kmipkit-no-algorithms-{}.cnf", std::process::id());
        let configuration = std::env::temp_dir().join(name);
        let text = "openssl_conf = init\n[init]\nproviders = all\n[all]\nbase = base\n\
                    [base]\nactivate = 1\n";
        fs::write(&configuration, text).unwrap();
        let ran = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "envelope::tests::without_algorithms",
                "--ignored",
            ])
            .env("OPENSSL_CONF", &configuration)
            .output();
        fs::remove_file(&configuration).unwrap();
        let printed = String::from_utf8(ran.unwrap().stdout).unwrap();
        assert!(printed.contains("1 passed"), "{printed}");
    }

    /// A data key kept to seal with that was used `used` times for `bytes`.
    fn kept(used: u64, bytes: u64) -> Reused {
        Reused {
            key: Secret::new(vec![7; KEY]),
            part: vec![1],
            taken: false,
            made: Instant::now(),
            used,
            bytes,
        }
    }

    #[test]
    fn no_setting_raises_the_ceilings_of_a_reused_data_key() {
        let hour = Duration::from_secs(3600);
        let envelope = Envelope::new("k")
            .reuse_data_key(u64::MAX, hour)
            .reuse_data_key_bytes(u64::MAX);
        assert!(!envelope.is_spent(&kept((1 << 32) - 1, (1 << 40) - 1)));
        assert!(envelope.is_spent(&kept(1 << 32, 0)));
        assert!(envelope.is_spent(&kept(1, 1 << 40)));
        // 1 GiB by default, and what is spent is erased at the next seal
        // or open.
        let envelope = Envelope::new("k").reuse_data_key(10, hour);
        assert!(!envelope.is_spent(&kept(1, REUSE_BYTES - 1)));
        envelope.state().reused = Some(kept(1, REUSE_BYTES));
        assert!(envelope.state().reused.is_none());
    }

    #[test]
    fn an_opened_data_key_that_came_late_is_not_kept() {
        let minute = Duration::from_secs(60);
        let envelope = Envelope::new("k").cache_data_keys(3, minute);
        let now = Instant::now();
        assert_eq!(envelope.keeps_opened(now), Some(3));
        let brief = Envelope::new("k").cache_data_keys(3, Duration::from_nanos(1));
        std::thread::sleep(Duration::from_millis(1));
        assert_eq!(brief.keeps_opened(now), None);
        assert_eq!(Envelope::new("k").keeps_opened(now), None);
    }

    /// What it reads is erased with the buffer: one that grew would leave a
    /// copy behind.
    #[test]
    fn a_segment_is_read_without_the_buffer_growing() {
        for size in [16, 100, 64 * 1024, 100_000] {
            let mut buffer = Vec::with_capacity(size);
            let (at, capacity) = (buffer.as_ptr(), buffer.capacity());
            let data = vec![7; 2 * size];
            read_up_to(&mut data.as_slice(), &mut buffer, size).unwrap();
            assert_eq!(buffer.len(), size);
            assert_eq!((buffer.as_ptr(), buffer.capacity()), (at, capacity));
        }
    }

    #[test]
    fn a_forked_process_and_a_clear_leave_no_data_key() {
        let hour = Duration::from_secs(3600);
        let envelope = Envelope::new("k")
            .reuse_data_key(10, hour)
            .cache_data_keys(10, hour);
        let fill = || {
            let mut state = envelope.state();
            state.reused = Some(kept(1, 1));
            state.opened.push(Opened {
                of: vec![1],
                key: Secret::new(vec![7; KEY]),
                at: Instant::now(),
            });
        };
        let is_empty = || {
            let state = envelope.state();
            state.reused.is_none() && state.opened.is_empty()
        };
        fill();
        assert!(!is_empty());
        envelope.clear_data_keys();
        assert!(is_empty());
        // What a child of `fork` sees: the state of another process.
        fill();
        envelope.state().process ^= 1;
        assert!(is_empty());
    }

    #[test]
    fn the_bound_part_is_magic_version_suite_flags_and_segment() {
        assert_eq!(
            bound(SUITE_1, 65536),
            [b'K', b'K', b'E', b'V', 1, 1, 0, 0, 0, 1, 0, 0]
        );
        assert_eq!(bound(SUITE_2, 65536)[5], 2);
    }

    #[test]
    fn every_segment_of_suite_1_has_its_own_nonce() {
        let prefix = [7; NONCE_PREFIX];
        assert_ne!(nonce(&prefix, 0, false), nonce(&prefix, 0, true));
        assert_ne!(nonce(&prefix, 0, false), nonce(&prefix, 1, false));
        assert_eq!(&nonce(&prefix, 258, true)[7..], [0, 0, 1, 2, 1]);
    }

    /// `data` sealed in `suite`, in segments of 16 bytes, with the salt and
    /// data key of the vectors.
    fn sealed_in(suite: u8, data: &[u8]) -> Vec<u8> {
        let mut sealed = Vec::new();
        let (part, bound) = (vector_part(), bound(suite, 16));
        let mut data = data;
        let (key, salt) = ([1; KEY], [2; 32]);
        seal_with(&key, &part, &bound, &salt, &mut data, &mut sealed, b"c").unwrap();
        sealed
    }

    fn opened(sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reader = sealed;
        let header = Header::read(&mut reader)?;
        let keys = Keys::derive(&[1; KEY], &header.fixed)?;
        keys.check(&header.fixed)?;
        let mut opened = Vec::new();
        open_with(&keys, &header, &mut reader, &mut opened, b"c")?;
        Ok(opened)
    }

    /// The nonce written is the one OpenSSL used: it opens with it, with
    /// OpenSSL told it, and with no other.
    #[test]
    fn suite_2_writes_the_nonce_openssl_used_and_never_the_same() {
        let start = FIXED + vector_part().len();
        let (one, two) = (sealed_in(SUITE_2, b"data"), sealed_in(SUITE_2, b"data"));
        assert_eq!(one[..start], two[..start]);
        let nonce = start..start + module::NONCE;
        assert_ne!(one[nonce.clone()], two[nonce.clone()]);
        assert_eq!(opened(&one).unwrap(), b"data");
        assert_eq!(opened(&two).unwrap(), b"data");
        let mut exchanged = one.clone();
        exchanged[nonce.clone()].copy_from_slice(&two[nonce]);
        assert_eq!(
            opened(&exchanged).unwrap_err().to_string(),
            changed().to_string()
        );
        // Suite 1 is the same each time.
        assert_eq!(sealed_in(SUITE_1, b"data"), sealed_in(SUITE_1, b"data"));
    }

    /// Gives one byte at a time: a short read is not the end.
    struct Slow<'a>(&'a [u8]);

    impl Read for Slow<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let one = buffer.len().min(1);
            self.0.read(&mut buffer[..one])
        }
    }

    /// The table of docs/envelope/format.md, "How the data is cut".
    #[test]
    fn the_data_is_cut_in_one_way_and_info_knows_its_size() {
        let start = FIXED + vector_part().len();
        for (segment, size, payload) in [
            (16, 0, 28),
            (16, 1, 29),
            (16, 15, 43),
            (16, 16, 44),
            (16, 17, 73),
            (16, 31, 87),
            (16, 32, 88),
            (16, 33, 117),
            (100, 0, 28),
            (100, 99, 127),
            (100, 100, 128),
            (100, 101, 157),
            (100, 200, 256),
        ] {
            let data: Vec<u8> = (0..size).map(|byte| byte as u8).collect();
            let mut sealed = Vec::new();
            seal_with(
                &[1; KEY],
                &vector_part(),
                &bound(SUITE_2, segment),
                &[2; 32],
                &mut Slow(&data),
                &mut sealed,
                b"c",
            )
            .unwrap();
            assert_eq!(sealed.len() - start, payload, "{segment} {size}");
            assert_eq!(info(&sealed).unwrap().plaintext_size, size, "{segment}");
            assert_eq!(opened(&sealed).unwrap(), data);
            let mut slow = Slow(&sealed);
            let header = Header::read(&mut slow).unwrap();
            let keys = Keys::derive(&[1; KEY], &header.fixed).unwrap();
            let mut out = Vec::new();
            open_with(&keys, &header, &mut slow, &mut out, b"c").unwrap();
            assert_eq!(out, data);
        }
    }

    /// The tags are right for the commitment written, which is not the one of
    /// the data key.
    #[test]
    fn a_wrong_commitment_is_refused_whatever_the_tags_say() {
        for suite in [SUITE_1, SUITE_2] {
            let mut sealed = sealed_in(suite, b"");
            sealed[HEAD] ^= 1;
            let fixed: [u8; FIXED] = sealed[..FIXED].try_into().unwrap();
            let keys = Keys::derive(&[1; KEY], &fixed).unwrap();
            let additional = additional_data(&fixed, b"c").unwrap();
            sealed.truncate(FIXED + vector_part().len());
            sealed.extend(keys.seal(0, true, &additional, b"data").unwrap());
            assert_eq!(
                opened(&sealed).unwrap_err().to_string(),
                changed().to_string()
            );
        }
    }

    /// One written by hand, whose tags are right: no sealer cuts so.
    #[test]
    fn suite_2_refuses_an_empty_segment_after_others() {
        let mut sealed = sealed_in(SUITE_2, b"");
        let start = FIXED + vector_part().len();
        let fixed: [u8; FIXED] = sealed[..FIXED].try_into().unwrap();
        let keys = Keys::derive(&[1; KEY], &fixed).unwrap();
        let additional = additional_data(&fixed, b"c").unwrap();
        sealed.truncate(start);
        sealed.extend(keys.seal(0, false, &additional, &[5; 16]).unwrap());
        sealed.extend(keys.seal(1, true, &additional, b"").unwrap());
        assert!(info(&sealed).is_err());
        assert_eq!(
            opened(&sealed).unwrap_err().to_string(),
            changed().to_string()
        );
    }

    #[test]
    fn info_refuses_more_segments_than_the_format_has() {
        for (suite, overhead) in [(SUITE_1, 16), (SUITE_2, 28)] {
            let sealed = sealed_in(suite, b"data");
            let start = (FIXED + vector_part().len()) as u64;
            let most = start + (1 << 32) * (16 + overhead);
            let read = |size| described(Header::read(&mut &sealed[..]).unwrap(), start, size);
            assert_eq!(read(most).unwrap().plaintext_size, 1 << 36);
            assert!(read(most + overhead + 1).is_err());
        }
    }

    #[test]
    fn a_suite_is_not_read_as_the_other() {
        for (from, to) in [(SUITE_1, SUITE_2), (SUITE_2, SUITE_1)] {
            let mut sealed = sealed_in(from, &[5; 40]);
            assert_eq!(opened(&sealed).unwrap(), [5; 40]);
            sealed[5] = to;
            assert_eq!(
                opened(&sealed).unwrap_err().to_string(),
                changed().to_string()
            );
        }
    }
}

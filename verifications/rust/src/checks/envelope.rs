//! Envelope encryption (`kmipkit::envelope`, docs/envelope.md) against the
//! server: data sealed here with a data key that a KMS key protects with
//! *Encrypt* and *Decrypt* in AES-GCM, opened again, refused when changed,
//! and moved to another KMS key, one message or a folder of files at once.
//! The library does the work: a check that does not pass says what a program
//! that seals data cannot do on this server.

use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kmipkit::client::Verdict;
use kmipkit::envelope::{self, Envelope};
use kmipkit::spec::Operation;
use kmipkit::{Error, ErrorKind};

use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::kit::{self, cipher_usage};
use crate::local::{self, Folder};
use crate::options;

const AREA: Area = Area::Envelope;

/// What the server has to have for any of it.
pub(super) const NEEDS: &[&str] = &["Encrypt", "Decrypt"];

/// The data the checks seal.
const PLAINTEXT: &[u8] = b"kmipkit envelope";
/// The context the data is sealed with.
const CONTEXT: &[u8] = b"table=users;column=iban";

pub fn run(s: &mut Session) {
    // [data-envelope/seal-and-open]
    // What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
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
        AREA,
        "Envelope: seal and open",
        "an Active AES-256 key",
        "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let sealed = seal(s, &envelope)?;
            let opened = step(s, "Open", |c| envelope.open(c, &sealed, CONTEXT))?;
            ensure(opened[..] == *PLAINTEXT, || {
                "the data opened is not the data sealed".into()
            })
        },
    );
    // [data-envelope/a-changed-byte-or-another-context]
    // Sealed data are refused if one byte changes, or if they are opened for something else than
    // they were sealed for.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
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
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    s.check_if(
        AREA,
        "Envelope: a changed byte or another context is refused",
        "an Active AES-256 key",
        "Create; Activate; Encrypt; Decrypt (twice)",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let mut sealed = seal(s, &envelope)?;
            let other = envelope.open(s.client()?, &sealed, b"another context");
            refused(s, "Open with another context", other)?;
            *sealed.last_mut().expect("sealed data is never empty") ^= 1;
            let changed = envelope.open(s.client()?, &sealed, CONTEXT);
            refused(s, "Open of a changed byte", changed)
        },
    );
    // [data-envelope/rewrap-to-another-key]
    // The data key goes to another key of the KMS, and the data are opened with it without being
    // encrypted again.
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
        AREA,
        "Envelope: rewrap to another key",
        "two Active AES-256 keys",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        NEEDS,
        |s| {
            let first = Envelope::new(kms_key(s)?);
            let second = kms_key(s)?;
            let sealed = seal(s, &first)?;
            let rewrapped = step(s, "Rewrap", |c| first.rewrap(c, &sealed, &second))?;
            let opened = step(s, "Open with the second key", |c| {
                Envelope::new(second.as_str()).open(c, &rewrapped, CONTEXT)
            })?;
            ensure(opened[..] == *PLAINTEXT, || {
                "the data opened after the rewrap is not the data sealed".into()
            })
        },
    );
    // [data-envelope/rewrap-of-files-resumable]
    // Files that are moved to another key of the KMS, and a run that was stopped goes on where it
    // was.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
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
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    s.check_if(
        AREA,
        "Envelope: rewrap of files, resumable",
        "three files sealed with one Active AES-256 key, moved to another",
        "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt",
        NEEDS,
        |s| {
            let folder = Folder::new(s)?;
            rewrap_files(s, &folder)
        },
    );
    // [data-envelope/the-two-suites]
    // Both formats of sealed data are opened, and each has the size that is documented.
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
        AREA,
        "Envelope: the two suites",
        "an Active AES-256 key",
        "Create; Activate; Encrypt and Decrypt (for each suite)",
        NEEDS,
        |s| {
            let key = kms_key(s)?;
            for (suite, takes) in [(1, 16), (2, 28)] {
                let sealed = seal(s, &Envelope::new(key.as_str()).suite(suite))?;
                let info = kept(s, "Read the header", envelope::info(&sealed))?;
                // The tag of its only segment and, in the suite 2, the nonce.
                let more = info.sealed_size - info.header_size - info.plaintext_size;
                ensure(more == takes, || {
                    format!("the suite {suite} takes {more} bytes in a segment, not {takes}")
                })?;
                // Who opens does not say which: the data does.
                let opened = step(s, "Open", |c| {
                    Envelope::new(key.as_str()).open(c, &sealed, CONTEXT)
                })?;
                ensure(opened[..] == *PLAINTEXT, || {
                    format!("what was sealed with the suite {suite} is not what was opened")
                })?;
            }
            Ok(())
        },
    );
    data_keys(s);
    streams(s);
    files(s);
}

/// A data key for more than one message.
fn data_keys(s: &mut Session) {
    // [data-envelope/a-data-key-used-again]
    // Five messages with one data key ask the KMS to encrypt once, and the five are opened.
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
        AREA,
        "Envelope: a data key used again",
        "5 messages with one data key",
        "Create; Activate; Encrypt (one data key); Decrypt (5 times)",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?).reuse_data_key(5, Duration::from_secs(60));
            let mut sealed = Vec::new();
            let encrypts = encrypts(s, |s| {
                for _ in 0..5 {
                    sealed.push(seal(s, &envelope)?);
                }
                Ok(())
            })?;
            ensure(encrypts == 1, || {
                format!("5 messages asked the server to encrypt {encrypts} data keys, not 1")
            })?;
            for sealed in &sealed {
                let opened = step(s, "Open", |c| envelope.open(c, sealed, CONTEXT))?;
                ensure(opened[..] == *PLAINTEXT, || {
                    "a message is not what was sealed".into()
                })?;
            }
            Ok(())
        },
    );
}

/// Runs `body`, and says how many *Encrypt* it sent.
fn encrypts(s: &mut Session, body: impl FnOnce(&mut Session) -> Checked) -> Checked<usize> {
    let count = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&count);
    s.client()?.set_request_hook(move |message| {
        let encrypts = message.batch_items.iter();
        let encrypts = encrypts.filter(|item| item.operation == Operation::Encrypt);
        counting.fetch_add(encrypts.count(), Ordering::SeqCst);
        Verdict::Send
    });
    let done = body(s);
    // The connection has the hook: no other check has to inherit it.
    s.reconnect();
    done.map(|()| count.load(Ordering::SeqCst))
}

/// Streams that give or take what they want: the common cases
/// envelope_streams_in_pieces, _written_in_parts, _writer_that_fails,
/// _reader_that_fails and _cleared_from_a_stream.
fn streams(s: &mut Session) {
    // [data-envelope/streams-read-in-pieces]
    // A stream of any size, read in pieces of any length, is opened as it was, and is refused in
    // another context.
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
    //         value="4B4B45560101000000000010"/>
    //   </RequestPayload>
    s.check_if(
        AREA,
        "Envelope: streams read in pieces",
        "the 11 sizes of the common test",
        "Create; Activate; Encrypt; Decrypt (for each size)",
        NEEDS,
        |s| {
            let key = kms_key(s)?;
            for row in local::common_data("envelope_streams_in_pieces") {
                let [segment, size, most] =
                    [0, 1, 2].map(|field| row[field].parse::<usize>().expect("a number"));
                let mut context = local::unhex(row[3]);
                let envelope = Envelope::new(key.as_str()).segment_size(segment as u32);
                let (plain, mut sealed, mut opened) = (data(size), Vec::new(), Vec::new());
                let source = &mut Pieces { left: &plain, most };
                step(s, "Seal", |c| {
                    envelope.seal_stream(c, source, &mut sealed, &context)
                })?;
                let source = &mut Pieces {
                    left: &sealed,
                    most,
                };
                step(s, "Open", |c| {
                    envelope.open_stream(c, source, &mut opened, &context)
                })?;
                ensure(opened == plain, || {
                    format!("{row:?}: what was opened is not what was sealed")
                })?;
                let info = kept(s, "Read the header", envelope::info(&sealed))?;
                ensure(
                    (info.segment_size as usize, info.plaintext_size as usize) == (segment, size),
                    || format!("{row:?}: the header says others"),
                )?;
                context.push(0);
                let other = envelope.open(s.client()?, &sealed, &context);
                refused(s, "Open with a byte more of context", other)?;
            }
            Ok(())
        },
    );
    // [data-envelope/a-writer-that-takes-a-part-each-time]
    // A destination that takes a part of what it is given each time has it all at the end.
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
        AREA,
        "Envelope: a writer that takes a part each time",
        "100000 bytes, 1000 at most each time",
        "Create; Activate; Encrypt; Decrypt",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let plain = data(100_000);
            let (mut sealed, mut opened) = (Parts::default(), Parts::default());
            step(s, "Seal", |c| {
                envelope.seal_stream(c, &mut &plain[..], &mut sealed, b"")
            })?;
            step(s, "Open", |c| {
                envelope.open_stream(c, &mut &sealed.0[..], &mut opened, b"")
            })?;
            ensure(opened.0 == plain, || {
                "what was opened is not what was sealed".into()
            })
        },
    );
    // [data-envelope/a-writer-that-fails]
    // When the destination fails, the program has its error, and not one of the library.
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
        AREA,
        "Envelope: a writer that fails",
        "after 1000 bytes of 100000",
        "Create; Activate; Encrypt",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let target = &mut Fails(1000, "the disk is full");
            let sealed = envelope.seal_stream(s.client()?, &mut &data(100_000)[..], target, b"");
            says(s, sealed, "the disk is full")
        },
    );
    // [data-envelope/a-reader-that-fails]
    // When the source fails, the program has its error, and not one of the library.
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
        AREA,
        "Envelope: a reader that fails",
        "after 1000 bytes",
        "Create; Activate; Encrypt",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let source = &mut Fails(1000, "the line was cut");
            let sealed = envelope.seal_stream(s.client()?, source, &mut Vec::new(), b"");
            says(s, sealed, "the line was cut")
        },
    );
    // [data-envelope/data-keys-forgotten-in-the-middle]
    // A stream that began goes on though the program tells the envelope to forget its data keys.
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
        AREA,
        "Envelope: data keys forgotten in the middle of a stream",
        "a writer that forgets them each time",
        "Create; Activate; Encrypt; Decrypt",
        NEEDS,
        |s| {
            let time = Duration::from_secs(60);
            let envelope = Envelope::new(kms_key(s)?).reuse_data_key(10, time);
            let plain = data(1000);
            let mut target = Clears(&envelope, Vec::new());
            step(s, "Seal", |c| {
                envelope.seal_stream(c, &mut &plain[..], &mut target, b"")
            })?;
            let opened = step(s, "Open", |c| envelope.open(c, &target.1, b""))?;
            ensure(opened[..] == plain, || {
                "what was opened is not what was sealed".into()
            })
        },
    );
}

/// The common cases envelope_of_a_large_file and envelope_same_file_twice.
fn files(s: &mut Session) {
    // [data-envelope/a-large-file]
    // A file of --file-size bytes is sealed and opened in pieces, the same. In another context it
    // is refused, and nothing is left of it.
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
        AREA,
        "Envelope: a large file",
        "of --file-size bytes",
        "Create; Activate; Encrypt; Decrypt (twice)",
        NEEDS,
        |s| {
            let envelope = Envelope::new(kms_key(s)?);
            let folder = Folder::new(s)?;
            let [plain, sealed, opened, none] =
                ["plain", "sealed", "opened", "none"].map(|name| folder.file(name));
            let size = options::number("file-size", 5 * 1024 * 1024 + 1);
            local::io(write_data(&plain, size))?;
            step(s, "Seal", |c| {
                envelope.seal_file(c, &plain, &sealed, b"a file")
            })?;
            step(s, "Open", |c| {
                envelope.open_file(c, &sealed, &opened, b"a file")
            })?;
            ensure(local::io(same(&plain, &opened))?, || {
                "the file that was opened is not the one that was sealed".into()
            })?;
            let other = envelope.open_file(s.client()?, &sealed, &none, b"another");
            refused(s, "Open with another context", other)?;
            ensure(!none.exists(), || {
                "a file that does not open was left".into()
            })
        },
    );
    // [data-envelope/the-same-file-twice-in-a-rewrap]
    // A file that is named twice is moved once, and one that is no sealed data is told as a failure
    // each time.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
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
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    s.check_if(
        AREA,
        "Envelope: the same file twice in a rewrap",
        "with a file that is no sealed data, twice",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)",
        NEEDS,
        |s| {
            let (old, new) = (kms_key(s)?, kms_key(s)?);
            let folder = Folder::new(s)?;
            let [sealed, broken] = ["sealed", "broken"].map(|name| folder.file(name));
            let data = seal(s, &Envelope::new(old.as_str()))?;
            local::io(fs::write(&sealed, data))?;
            local::io(fs::write(&broken, "no sealed data"))?;
            let moving = Envelope::new(new).accept(old);
            let report = step(s, "Rewrap the files", |c| {
                Ok(moving.rewrap_files(c, [&sealed, &broken, &sealed, &broken]))
            })?;
            let counts = (report.rewrapped, report.already, report.failed.len());
            ensure(counts == (1, 0, 1), || {
                format!("rewrapped, already and failed are {counts:?}, not (1, 0, 1)")
            })
        },
    );
}

/// The bytes 0, 1, 2... 255, 0...
fn data(size: usize) -> Vec<u8> {
    (0..=255).cycle().take(size).collect()
}

/// The same, in a file: up to 1 GiB, so not in memory.
fn write_data(path: &PathBuf, size: u64) -> io::Result<()> {
    let mut file = io::BufWriter::new(fs::File::create(path)?);
    let piece = data(1 << 16);
    let mut left = size;
    while left > 0 {
        let some = left.min(piece.len() as u64);
        file.write_all(&piece[..some as usize])?;
        left -= some;
    }
    file.flush()
}

fn same(one: &PathBuf, other: &PathBuf) -> io::Result<bool> {
    let mut files = [fs::File::open(one)?, fs::File::open(other)?];
    if files[0].metadata()?.len() != files[1].metadata()?.len() {
        return Ok(false);
    }
    let mut left = files[0].metadata()?.len();
    let mut pieces = [vec![0; 1 << 16], vec![0; 1 << 16]];
    while left > 0 {
        let some = left.min(1 << 16) as usize;
        for (file, piece) in files.iter_mut().zip(&mut pieces) {
            file.read_exact(&mut piece[..some])?;
        }
        if pieces[0][..some] != pieces[1][..some] {
            return Ok(false);
        }
        left -= some as u64;
    }
    Ok(true)
}

/// Gives at most `most` bytes in each read.
struct Pieces<'a> {
    left: &'a [u8],
    most: usize,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let most = self.most.min(buffer.len());
        self.left.read(&mut buffer[..most])
    }
}

/// Takes at most 1000 bytes of what it is given.
#[derive(Default)]
struct Parts(Vec<u8>);

impl Write for Parts {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let taken = buffer.len().min(1000);
        self.0.extend_from_slice(&buffer[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Takes, or gives, so many bytes and then fails.
struct Fails(usize, &'static str);

impl Fails {
    fn next(&mut self, wanted: usize) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other(self.1));
        }
        let taken = wanted.min(self.0);
        self.0 -= taken;
        Ok(taken)
    }
}

impl Write for Fails {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.next(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Fails {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.next(buffer.len())
    }
}

/// Forgets the data keys of the envelope that writes to it.
struct Clears<'a>(&'a Envelope, Vec<u8>);

impl Write for Clears<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.clear_data_keys();
        self.1.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A failure that has to have these words, in it or in its cause.
fn says<T>(s: &mut Session, result: Result<T, Error>, words: &str) -> Checked {
    let Err(error) = s.keep(result) else {
        return Err(Fail::wrong(format!("it did not fail with \"{words}\"")));
    };
    let mut said = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(error) = cause {
        said += &format!(": {error}");
        cause = error.source();
    }
    ensure(said.contains(words), || {
        format!("the error does not say \"{words}\": {said}")
    })
}

/// Seals three files with one key, rewraps them to another, and runs the
/// rewrap again.
fn rewrap_files(s: &mut Session, folder: &Folder) -> Checked {
    let old = kms_key(s)?;
    let new = kms_key(s)?;
    let first = Envelope::new(old.as_str());
    let mut files = Vec::new();
    for index in 0..3 {
        let file = folder.file(&format!("{index}.sealed"));
        let sealed = seal(s, &first)?;
        local::io(fs::write(&file, sealed))?;
        files.push(file);
    }
    let moving = Envelope::new(new.as_str()).accept(old);
    let report = step(
        s,
        "Rewrap the files",
        |c| Ok(moving.rewrap_files(c, &files)),
    )?;
    if let Some((file, error)) = report.failed.first() {
        return Err(Fail::wrong(format!(
            "{} of the files failed, {}: {error}",
            report.failed.len(),
            file.display()
        )));
    }
    ensure(report.rewrapped == files.len(), || {
        format!("{} files rewrapped of {}", report.rewrapped, files.len())
    })?;
    let again = step(s, "Rewrap the files again", |c| {
        Ok(moving.rewrap_files(c, &files))
    })?;
    ensure(again.rewrapped == 0 && again.failed.is_empty(), || {
        format!(
            "the second run rewrapped {} files and failed {}",
            again.rewrapped,
            again.failed.len()
        )
    })?;
    let sealed = local::io(fs::read(&files[0]))?;
    let opened = step(s, "Open with the new key", |c| {
        Envelope::new(new.as_str()).open(c, &sealed, CONTEXT)
    })?;
    ensure(opened[..] == *PLAINTEXT, || {
        "a file opened after the rewrap is not the data sealed".into()
    })
}

/// An Active AES-256 key that may Encrypt and Decrypt, destroyed when the
/// check ends.
pub(super) fn kms_key(s: &mut Session) -> Checked<String> {
    Ok(kit::active_aes(s, 256, cipher_usage())?.to_string())
}

fn seal(s: &mut Session, envelope: &Envelope) -> Checked<Vec<u8>> {
    step(s, "Seal", |c| envelope.seal(c, PLAINTEXT, CONTEXT))
}

/// A step of the library on the session's client.
pub(super) fn step<T>(
    s: &mut Session,
    name: &str,
    body: impl FnOnce(&mut kmipkit::Client) -> Result<T, Error>,
) -> Checked<T> {
    let result = body(s.client()?);
    kept(s, name, result)
}

fn kept<T>(s: &mut Session, name: &str, result: Result<T, Error>) -> Checked<T> {
    s.keep(result).map_err(|error| Session::fail(name, error))
}

/// What must be refused as not authentic, and not for another reason.
pub(super) fn refused<T>(s: &mut Session, name: &str, result: Result<T, Error>) -> Checked {
    match s.keep(result) {
        Ok(_) => Err(Fail::wrong(format!("{name} was not refused"))),
        Err(error) if error.kind() == ErrorKind::Integrity => Ok(()),
        Err(error) => Err(Session::fail(name, error)),
    }
}

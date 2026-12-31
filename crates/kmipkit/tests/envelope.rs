//! Envelope encryption (`kmipkit::envelope`) against the fake server, whose
//! Encrypt and Decrypt authenticate their additional data.

mod certificates;
mod fake;
mod servers;

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use certificates::Certificates;
use fake::Shared;
use kmipkit::client::Verdict;
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::{CryptographicUsageMask, Operation, RevocationReasonCode, Tag};
use kmipkit::ttlv::Value;
use kmipkit::{Client, Error, ErrorKind, Version};

const CONTEXT: &[u8] = b"table=users;column=iban";

/// A client of an authenticating fake server, and the server.
fn connected() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().authenticates = true;
    (Client::over(shared.clone(), Version::V2_1), shared)
}

/// An Active AES-256 key that may Encrypt and Decrypt.
fn kms_key(client: &mut Client) -> String {
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .unwrap();
    client.activate(&created.unique_identifier).send().unwrap();
    created.unique_identifier.to_string()
}

fn count(shared: &Shared, operation: Operation) -> usize {
    let server = shared.0.lock().unwrap();
    server
        .received
        .iter()
        .flat_map(|message| &message.batch_items)
        .filter(|item| item.operation == operation)
        .count()
}

fn is_changed(error: &Error) -> bool {
    error.kind() == ErrorKind::Integrity
}

/// KMIP 2.1 §4.16 has the *Tag Length* and the *IV Length* go with GCM.
#[test]
fn the_server_is_told_the_lengths_of_gcm() {
    let (mut client, shared) = connected();
    let envelope = Envelope::new(kms_key(&mut client));
    let sealed = envelope.seal(&mut client, b"value", CONTEXT).unwrap();
    envelope.open(&mut client, &sealed, CONTEXT).unwrap();
    let server = shared.0.lock().unwrap();
    let mut lengths = Vec::new();
    for item in server.received.iter().flat_map(|sent| &sent.batch_items) {
        if let Operation::Encrypt | Operation::Decrypt = item.operation.known().unwrap() {
            let mut fields = item.payload.iter();
            let parameters = fields.find(|field| field.tag == Tag::CryptographicParameters);
            let parameters = parameters.unwrap();
            let length = |tag| parameters.child(tag).map(|length| length.value.clone());
            lengths.push((length(Tag::TagLength), length(Tag::IvLength)));
        }
    }
    let said = (Some(Value::Integer(16)), Some(Value::Integer(96)));
    assert_eq!(lengths, [said.clone(), said]);
}

#[test]
fn every_size_opens_to_what_was_sealed() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let envelope = Envelope::new(&key).segment_size(16);
    for size in [0, 1, 15, 16, 17, 32, 33, 100, 1000] {
        let data: Vec<u8> = (0..size).map(|byte| byte as u8).collect();
        let sealed = envelope.seal(&mut client, &data, CONTEXT).unwrap();
        let opened = envelope.open(&mut client, &sealed, CONTEXT).unwrap();
        assert_eq!(&opened[..], &data[..], "size {size}");
        let info = envelope::info(&sealed).unwrap();
        assert_eq!(info.plaintext_size, size as u64);
        assert_eq!(info.key, key);
        assert_eq!(info.sealed_size, sealed.len() as u64);
    }
    // The default segment, 64 KiB, around its edges.
    let envelope = Envelope::new(&key);
    for size in [65535, 65536, 65537, 3 * 65536 + 5] {
        let data = vec![7; size];
        let sealed = envelope.seal(&mut client, &data, b"").unwrap();
        assert_eq!(
            &envelope.open(&mut client, &sealed, b"").unwrap()[..],
            &data[..]
        );
    }
}

#[test]
fn every_changed_bit_is_refused() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let envelope = Envelope::new(&key).segment_size(16);
    let sealed = envelope
        .seal(&mut client, b"twenty bytes of it!!", CONTEXT)
        .unwrap();
    for bit in 0..sealed.len() * 8 {
        let mut changed = sealed.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        let error = envelope.open(&mut client, &changed, CONTEXT).unwrap_err();
        // A bit of the key's identifier names a key the envelope does not
        // accept; every other change is one of integrity.
        assert!(
            is_changed(&error) || error.kind() == ErrorKind::Configuration,
            "bit {bit}: {error}"
        );
    }
}

#[test]
fn another_context_another_key_or_cut_data_does_not_open() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let other = kms_key(&mut client);
    let envelope = Envelope::new(&key).segment_size(16);
    let data = b"forty-eight bytes, three segments of sixteen...!";
    let sealed = envelope.seal(&mut client, data, CONTEXT).unwrap();
    let header = sealed.len() - 3 * (16 + 16);
    let segments: Vec<&[u8]> = sealed[header..].chunks(32).collect();
    let with = |parts: &[&[u8]]| [&sealed[..header], &parts.concat()].concat();

    let mut refused = |sealed: &[u8], context: &[u8]| {
        let error = envelope.open(&mut client, sealed, context).unwrap_err();
        assert!(is_changed(&error), "{error}");
        assert_eq!(
            error.to_string(),
            "KMIPKit: the sealed data does not open: it was changed, or the context or the key \
             is not the one it was sealed with"
        );
    };
    refused(&sealed, b"table=users;column=name");
    refused(&sealed, b"");
    refused(&with(&[segments[0], segments[1]]), CONTEXT); // cut at a segment
    refused(&with(&[segments[0], segments[2]]), CONTEXT); // one lost
    refused(&with(&[segments[1], segments[0], segments[2]]), CONTEXT); // reordered
    refused(
        &with(&[segments[0], segments[1], segments[1], segments[2]]),
        CONTEXT,
    ); // one added
    refused(&[&sealed[..], b"x"].concat(), CONTEXT); // a byte after the end
    refused(&sealed[..sealed.len() - 1], CONTEXT); // a byte less
    refused(&sealed[..header], CONTEXT); // no segment at all

    // Data sealed with another key does not open unless that key is
    // accepted, whatever the data says.
    let elsewhere = Envelope::new(&other)
        .seal(&mut client, data, CONTEXT)
        .unwrap();
    let error = envelope.open(&mut client, &elsewhere, CONTEXT).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("does not accept"), "{error}");
    let accepting = Envelope::new(&key).accept(&other);
    assert_eq!(
        &accepting.open(&mut client, &elsewhere, CONTEXT).unwrap()[..],
        data
    );
    let any = Envelope::new(&key).accept_any_key();
    assert_eq!(
        &any.open(&mut client, &elsewhere, CONTEXT).unwrap()[..],
        data
    );
}

#[test]
fn a_key_part_of_other_data_does_not_open() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let envelope = Envelope::new(&key).segment_size(16);
    let first = envelope.seal(&mut client, b"first", CONTEXT).unwrap();
    let second = envelope.seal(&mut client, b"second", CONTEXT).unwrap();
    // The fixed part of the first with the key part and the data of the
    // second: the commitment does not match.
    let mixed = [&first[..76], &second[76..]].concat();
    assert!(is_changed(
        &envelope.open(&mut client, &mixed, CONTEXT).unwrap_err()
    ));
}

#[test]
fn rewrapping_changes_only_the_key_part() {
    let (mut client, shared) = connected();
    let old = kms_key(&mut client);
    let new = kms_key(&mut client);
    let sealed = Envelope::new(&old)
        .seal(&mut client, b"kept", CONTEXT)
        .unwrap();
    let envelope = Envelope::new(&new).accept(&old);
    let decrypts = count(&shared, Operation::Decrypt);
    let rewrapped = envelope.rewrap(&mut client, &sealed, &new).unwrap();
    assert_eq!(count(&shared, Operation::Decrypt), decrypts + 1);
    assert_eq!(envelope::info(&rewrapped).unwrap().key, new);
    assert_eq!(rewrapped[..76], sealed[..76]);
    assert_eq!(
        rewrapped[rewrapped.len() - 20..],
        sealed[sealed.len() - 20..]
    );
    assert_eq!(
        &Envelope::new(&new)
            .open(&mut client, &rewrapped, CONTEXT)
            .unwrap()[..],
        b"kept"
    );
    // Not with an envelope that does not accept the old key.
    let strict = Envelope::new(&new);
    assert_eq!(
        strict
            .rewrap(&mut client, &sealed, &new)
            .unwrap_err()
            .kind(),
        ErrorKind::Configuration
    );
}

#[test]
fn files_are_written_whole_or_not_at_all() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let other = kms_key(&mut client);
    let envelope = Envelope::new(&key).accept(&other).segment_size(16);
    let directory = std::env::temp_dir().join(format!("kmipkit-envelope-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let (plain, sealed, opened) = (
        directory.join("plain"),
        directory.join("sealed"),
        directory.join("opened"),
    );
    let data: Vec<u8> = (0..1000).map(|byte| byte as u8).collect();
    fs::write(&plain, &data).unwrap();
    envelope
        .seal_file(&mut client, &plain, &sealed, CONTEXT)
        .unwrap();
    envelope
        .open_file(&mut client, &sealed, &opened, CONTEXT)
        .unwrap();
    assert_eq!(fs::read(&opened).unwrap(), data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&opened).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "only its owner may read it");
    }
    assert_eq!(envelope::info_file(&sealed).unwrap().plaintext_size, 1000);

    // A file changed near its end: the target keeps what it had, and
    // nothing else is left in the directory.
    let mut changed = fs::read(&sealed).unwrap();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let broken = directory.join("broken");
    fs::write(&broken, &changed).unwrap();
    fs::write(&opened, b"before").unwrap();
    let error = envelope
        .open_file(&mut client, &broken, &opened, CONTEXT)
        .unwrap_err();
    assert!(is_changed(&error));
    assert_eq!(fs::read(&opened).unwrap(), b"before");
    let error = envelope
        .open_file(&mut client, &sealed, &opened, b"other")
        .unwrap_err();
    assert!(is_changed(&error));
    let error = envelope
        .open_file(&mut client, directory.join("missing"), &opened, CONTEXT)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    let mut names: Vec<String> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["broken", "opened", "plain", "sealed"]);

    // Rewrapped in place: the same data, under the other key.
    envelope
        .rewrap_file(&mut client, &sealed, &sealed, &other)
        .unwrap();
    assert_eq!(envelope::info_file(&sealed).unwrap().key, other);
    envelope
        .open_file(&mut client, &sealed, &opened, CONTEXT)
        .unwrap();
    assert_eq!(fs::read(&opened).unwrap(), data);
    fs::remove_dir_all(&directory).unwrap();
}

/// A reader that says it has no more, and then has: a file being written.
struct Growing(Vec<Option<&'static [u8]>>);

impl std::io::Read for Growing {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.0.pop() {
            Some(Some(bytes)) => {
                buffer[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
            _ => Ok(0),
        }
    }
}

#[test]
fn what_comes_after_the_end_is_not_sealed_as_a_segment() {
    let (mut client, _) = connected();
    let envelope = Envelope::new(kms_key(&mut client)).segment_size(64);
    // Read from the end: ten bytes, the end, five bytes more.
    let reader = Growing(vec![Some(b"later"), None, Some(b"ten bytes!")]);
    let mut sealed = Vec::new();
    envelope
        .seal_stream(&mut client, reader, &mut sealed, CONTEXT)
        .unwrap();
    assert_eq!(
        &envelope.open(&mut client, &sealed, CONTEXT).unwrap()[..],
        b"ten bytes!"
    );
}

#[test]
fn a_data_key_is_reused_within_its_limits_only() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let envelope = Envelope::new(&key).reuse_data_key(3, Duration::from_secs(60));
    let sealed: Vec<Vec<u8>> = (0..7)
        .map(|_| envelope.seal(&mut client, b"row", CONTEXT).unwrap())
        .collect();
    assert_eq!(count(&shared, Operation::Encrypt), 3); // 3 + 3 + 1
    // Each message has its own salt, so its own payload key.
    assert_ne!(sealed[0][12..44], sealed[1][12..44]);
    for one in &sealed {
        assert_eq!(
            &envelope.open(&mut client, one, CONTEXT).unwrap()[..],
            b"row"
        );
    }
    let brief = Envelope::new(&key).reuse_data_key(100, Duration::from_millis(1));
    let before = count(&shared, Operation::Encrypt);
    brief.seal(&mut client, b"a", b"").unwrap();
    thread::sleep(Duration::from_millis(5));
    brief.seal(&mut client, b"b", b"").unwrap();
    assert_eq!(count(&shared, Operation::Encrypt), before + 2);
    // A data key kept is not used with another segment size: the KMS
    // wrapped it with the size before, and the data would never open.
    let resized = Envelope::new(&key).reuse_data_key(100, Duration::from_secs(60));
    resized.seal(&mut client, b"a", b"").unwrap();
    let resized = resized.segment_size(1024);
    let sealed = resized.seal(&mut client, b"b", b"").unwrap();
    assert_eq!(&resized.open(&mut client, &sealed, b"").unwrap()[..], b"b");
    // Nor in the other suite.
    let resized = resized.suite(2);
    let sealed = resized.seal(&mut client, b"c", b"").unwrap();
    assert_eq!(&resized.open(&mut client, &sealed, b"").unwrap()[..], b"c");
    // Off by default: one Encrypt per message.
    let plain = Envelope::new(&key);
    let before = count(&shared, Operation::Encrypt);
    plain.seal(&mut client, b"a", b"").unwrap();
    plain.seal(&mut client, b"b", b"").unwrap();
    assert_eq!(count(&shared, Operation::Encrypt), before + 2);
}

#[test]
fn opened_data_keys_are_kept_within_their_limits_only() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let sealer = Envelope::new(&key);
    let first = sealer.seal(&mut client, b"1", CONTEXT).unwrap();
    let second = sealer.seal(&mut client, b"2", CONTEXT).unwrap();
    let third = sealer.seal(&mut client, b"3", CONTEXT).unwrap();
    let envelope = Envelope::new(&key).cache_data_keys(2, Duration::from_secs(60));
    let decrypts = || count(&shared, Operation::Decrypt);
    let before = decrypts();
    for _ in 0..3 {
        envelope.open(&mut client, &first, CONTEXT).unwrap();
        envelope.open(&mut client, &second, CONTEXT).unwrap();
    }
    assert_eq!(decrypts(), before + 2);
    // A third evicts the oldest.
    envelope.open(&mut client, &third, CONTEXT).unwrap();
    envelope.open(&mut client, &first, CONTEXT).unwrap();
    assert_eq!(decrypts(), before + 4);
    // A cached key still checks the context.
    assert!(is_changed(
        &envelope.open(&mut client, &third, b"other").unwrap_err()
    ));
    // Kept for a time only.
    let brief = Envelope::new(&key).cache_data_keys(10, Duration::from_millis(1));
    let before = decrypts();
    brief.open(&mut client, &first, CONTEXT).unwrap();
    thread::sleep(Duration::from_millis(5));
    brief.open(&mut client, &first, CONTEXT).unwrap();
    assert_eq!(decrypts(), before + 2);
}

#[test]
fn common_envelope_stream_fails_with_another_call() {
    struct Fails;
    impl std::io::Write for Fails {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            let of_another = kmipkit::ttlv::decode(b"no").unwrap_err();
            Err(std::io::Error::other(of_another))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (mut client, _shared) = connected();
    for keeps in [false, true] {
        let mut envelope = Envelope::new(kms_key(&mut client));
        if keeps {
            envelope = envelope.reuse_data_key(100, Duration::from_secs(3600));
            envelope.seal(&mut client, b"first", b"").unwrap();
        }
        let failure = envelope.seal_stream(&mut client, &[1; 10][..], Fails, b"");
        assert_eq!(failure.unwrap_err().nothing_was_sent(), keeps);
    }
}

#[test]
fn a_data_key_is_reused_up_to_its_bytes_only() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let hour = Duration::from_secs(3600);
    let envelope = Envelope::new(&key)
        .reuse_data_key(1000, hour)
        .reuse_data_key_bytes(100);
    let encrypts = || count(&shared, Operation::Encrypt);
    let mut seal = |size: usize| {
        let before = encrypts();
        envelope.seal(&mut client, &vec![1; size], b"").unwrap();
        encrypts() - before
    };
    assert_eq!([seal(60), seal(40), seal(1)], [1, 0, 1]);
    // One that does not fit gets a new one; one over the limit, its own.
    assert_eq!([seal(98), seal(2), seal(500), seal(1)], [0, 1, 1, 1]);
    // The size of a stream is known at its end: it counts for the next.
    let mut stream = |size: usize| {
        let before = encrypts();
        envelope
            .seal_stream(&mut client, &vec![1; size][..], Vec::new(), b"")
            .unwrap();
        encrypts() - before
    };
    assert_eq!([stream(98), stream(50), stream(1)], [0, 0, 1]);
    // Zero turns the reuse off.
    let off = Envelope::new(&key)
        .reuse_data_key(1000, hour)
        .reuse_data_key_bytes(0);
    let before = encrypts();
    off.seal(&mut client, b"", b"").unwrap();
    off.seal(&mut client, b"", b"").unwrap();
    assert_eq!(encrypts(), before + 2);
}

/// `data` after what `first` does, once, when it is read.
struct After<'a, F: FnOnce()>(Option<F>, &'a [u8]);

impl<F: FnOnce()> std::io::Read for After<'_, F> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if let Some(first) = self.0.take() {
            first();
        }
        self.1.read(buffer)
    }
}

/// The key part: the same bytes when two share a data key.
fn key_part(sealed: &[u8]) -> &[u8] {
    &sealed[76..envelope::info(sealed).unwrap().header_size as usize]
}

/// Streams sealed at once cannot pass the limit of a data key together: they
/// do not share one.
#[test]
fn nothing_shares_the_data_key_of_a_stream_until_it_ends() {
    let (mut client, shared) = connected();
    let envelope = Envelope::new(kms_key(&mut client))
        .reuse_data_key(100, Duration::from_secs(3600))
        .reuse_data_key_bytes(150);
    // The data key that the three find.
    envelope.seal(&mut client, b"1", b"").unwrap();
    let all_have_a_key = std::sync::Barrier::new(3);
    let streams: Vec<Vec<u8>> = thread::scope(|scope| {
        let start = || {
            scope.spawn(|| {
                let mut client = Client::over(shared.clone(), Version::V2_1);
                let first = || {
                    all_have_a_key.wait();
                };
                let mut sealed = Vec::new();
                let data = After(Some(first), &[1; 100]);
                envelope
                    .seal_stream(&mut client, data, &mut sealed, b"")
                    .unwrap();
                sealed
            })
        };
        [start(), start(), start()].map(|one| one.join().unwrap())
    })
    .into();
    let parts: std::collections::HashSet<_> = streams.iter().map(|one| key_part(one)).collect();
    assert_eq!(parts.len(), 3);

    // Nor does a value; when the stream ends without error or with one, its
    // bytes count and the key is shared again.
    let envelope = Envelope::new(kms_key(&mut client))
        .reuse_data_key(100, Duration::from_secs(3600))
        .reuse_data_key_bytes(150);
    let mut stream = Vec::new();
    let mut within = Vec::new();
    let mut other = Client::over(shared.clone(), Version::V2_1);
    let value = || within = envelope.seal(&mut other, b"value", b"").unwrap();
    envelope
        .seal_stream(&mut client, After(Some(value), &[1; 100]), &mut stream, b"")
        .unwrap();
    assert_ne!(key_part(&stream), key_part(&within));
    // Room for the header and not for the data.
    let mut full = [0; 200];
    envelope
        .seal_stream(&mut client, &[1; 100][..], &mut full[..], b"")
        .unwrap_err();
    let next = envelope.seal(&mut client, &[1; 45], b"").unwrap();
    assert_eq!(key_part(&next), key_part(&within));
}

/// What a file grew while it was sealed counts too: it is sealed again as a
/// stream, whole.
#[test]
fn a_file_that_grows_is_sealed_whole_and_counts() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let folder = std::env::temp_dir().join(format!("kmipkit-grows-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let (source, target) = (folder.join("log"), folder.join("sealed"));
    fs::write(&source, [1; 30]).unwrap();
    let grows = source.clone();
    client.set_request_hook(move |_| {
        let mut file = fs::OpenOptions::new().append(true).open(&grows).unwrap();
        std::io::Write::write_all(&mut file, &[2; 90]).unwrap();
        Verdict::Send
    });
    let envelope = Envelope::new(&key)
        .reuse_data_key(100, Duration::from_secs(3600))
        .reuse_data_key_bytes(150);
    envelope
        .seal_file(&mut client, &source, &target, b"")
        .unwrap();
    let mut client = Client::over(shared, Version::V2_1);
    let sealed = fs::read(&target).unwrap();
    let opened = envelope.open(&mut client, &sealed, b"").unwrap();
    assert_eq!(opened[..], [&[1; 30][..], &[2; 90]].concat());
    // 30 and 120 bytes: nothing more fits.
    let next = envelope.seal(&mut client, b"1", b"").unwrap();
    assert_ne!(key_part(&next), key_part(&sealed));
    fs::remove_dir_all(&folder).unwrap();
}

/// The same, when the second *Encrypt* is refused: the first was sent.
/// What the program says in an error of its own is only a text: the data key was
/// wrapped before.
#[test]
fn a_writer_does_not_say_whether_something_was_sent() {
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("write failed; nothing was sent"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (mut client, _) = connected();
    let envelope = Envelope::new(kms_key(&mut client));
    let error = envelope.seal_stream(&mut client, &b"data"[..], Full, CONTEXT);
    let error = error.unwrap_err();
    assert!(matches!(error, Error::Envelope(_)), "{error}");
    assert!(!error.nothing_was_sent(), "{error}");
}

/// `report/` is a folder, and not the file `report`.
#[test]
fn a_target_that_ends_as_a_folder_does_not_replace_a_file() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let envelope = Envelope::new(&key);
    let directory = std::env::temp_dir().join(format!("kmipkit-slash-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let (source, report) = (directory.join("source"), directory.join("report"));
    fs::write(&source, "data").unwrap();
    let sealed = envelope.seal(&mut client, b"data", CONTEXT).unwrap();
    fs::write(&report, &sealed).unwrap();
    for end in ["/", "/."] {
        let target = format!("{}{end}", report.display());
        for refused in [
            envelope.seal_file(&mut client, &source, &target, CONTEXT),
            envelope.open_file(&mut client, &report, &target, CONTEXT),
            envelope.rewrap_file(&mut client, &report, &target, &key),
        ] {
            let why = refused.unwrap_err();
            assert!(why.to_string().contains("is not a file"), "{why}");
        }
    }
    assert_eq!(fs::read(&report).unwrap(), sealed);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_file_that_grows_and_is_refused_does_not_say_that_nothing_was_sent() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let folder = std::env::temp_dir().join(format!("kmipkit-refused-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let (source, target) = (folder.join("log"), folder.join("sealed"));
    fs::write(&source, [1; 30]).unwrap();
    let grows = source.clone();
    let first = std::sync::atomic::AtomicBool::new(true);
    client.set_request_hook(move |_| {
        if !first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Verdict::Refuse("not now".into());
        }
        fs::write(&grows, [2; 90]).unwrap();
        Verdict::Send
    });
    // Too few bytes for both: the second time takes another data key.
    let envelope = Envelope::new(&key)
        .reuse_data_key(100, Duration::from_secs(3600))
        .reuse_data_key_bytes(30);
    let error = envelope
        .seal_file(&mut client, &source, &target, b"")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert!(!error.nothing_was_sent(), "{error}");
    assert!(!target.exists());
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn values_that_share_a_data_key_stay_apart_and_open_anywhere() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let new = kms_key(&mut client);
    let hour = Duration::from_secs(3600);
    let busy = Envelope::new(&key)
        .accept(&new)
        .reuse_data_key(100, hour)
        .cache_data_keys(100, hour);
    let iban = busy.seal(&mut client, b"value", b"users.iban").unwrap();
    let name = busy.seal(&mut client, b"value", b"users.name").unwrap();
    assert_eq!(count(&shared, Operation::Encrypt), 1);
    // The cached data key is right for both; the context still decides.
    for (sealed, context) in [(&iban, b"users.iban"), (&name, b"users.name")] {
        assert_eq!(
            &busy.open(&mut client, sealed, context).unwrap()[..],
            b"value"
        );
    }
    assert_eq!(count(&shared, Operation::Decrypt), 1);
    for (sealed, context) in [(&iban, b"users.name"), (&name, b"users.iban")] {
        assert!(is_changed(
            &busy.open(&mut client, sealed, context).unwrap_err()
        ));
    }
    // The payload of one does not open with the header of the other.
    let header = iban.len() - b"value".len() - 16;
    let mixed = [&iban[..header], &name[header..]].concat();
    assert!(is_changed(
        &busy.open(&mut client, &mixed, b"users.name").unwrap_err()
    ));
    // Each opens without the cache, and rewrapped to another key.
    let plain = Envelope::new(&key);
    plain.open(&mut client, &iban, b"users.iban").unwrap();
    for (sealed, context) in [(&iban, b"users.iban"), (&name, b"users.name")] {
        let moved = busy.rewrap(&mut client, sealed, &new).unwrap();
        let opened = Envelope::new(&new).open(&mut client, &moved, context);
        assert_eq!(&opened.unwrap()[..], b"value");
    }
}

#[test]
fn a_key_gone_from_the_kms_works_until_the_data_keys_are_cleared() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let hour = Duration::from_secs(3600);
    let envelope = Envelope::new(&key)
        .reuse_data_key(100, hour)
        .cache_data_keys(100, hour);
    let sealed = envelope.seal(&mut client, b"value", CONTEXT).unwrap();
    envelope.open(&mut client, &sealed, CONTEXT).unwrap();
    let ended = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(key.as_str(), ended).send().unwrap();
    client.destroy(key.as_str()).send().unwrap();
    // The window docs/envelope.md warns of.
    envelope.seal(&mut client, b"value", CONTEXT).unwrap();
    envelope.open(&mut client, &sealed, CONTEXT).unwrap();
    envelope.clear_data_keys();
    for error in [
        envelope.seal(&mut client, b"value", CONTEXT).unwrap_err(),
        envelope.open(&mut client, &sealed, CONTEXT).unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::Server, "{error}");
    }
}

#[test]
fn a_data_key_asked_for_before_a_clear_is_not_kept_after_it() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let hour = Duration::from_secs(3600);
    let envelope = Arc::new(
        Envelope::new(&key)
            .reuse_data_key(100, hour)
            .cache_data_keys(100, hour),
    );
    // Cleared while each request is on its way.
    let clearing = envelope.clone();
    client.set_request_hook(move |_| {
        clearing.clear_data_keys();
        kmipkit::client::Verdict::Send
    });
    let sealed = envelope.seal(&mut client, b"value", CONTEXT).unwrap();
    envelope.open(&mut client, &sealed, CONTEXT).unwrap();
    client.clear_request_hook();
    envelope.seal(&mut client, b"value", CONTEXT).unwrap();
    envelope.open(&mut client, &sealed, CONTEXT).unwrap();
    assert_eq!(count(&shared, Operation::Encrypt), 2);
    assert_eq!(count(&shared, Operation::Decrypt), 2);
}

#[test]
fn every_envelope_opens_both_suites_and_writes_the_one_it_is_told() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    let hour = Duration::from_secs(3600);
    let one = Envelope::new(&key).segment_size(16);
    let two = Envelope::new(&key)
        .segment_size(16)
        .suite(2)
        .reuse_data_key(10, hour)
        .cache_data_keys(10, hour);
    for size in [0, 1, 16, 17, 100] {
        let data: Vec<u8> = (0..size).map(|byte| byte as u8).collect();
        let first = one.seal(&mut client, &data, CONTEXT).unwrap();
        let second = two.seal(&mut client, &data, CONTEXT).unwrap();
        assert_eq!((first[5], second[5]), (1, 2));
        let segments = usize::max(1, data.len().div_ceil(16));
        assert_eq!(second.len(), first.len() + 12 * segments);
        for envelope in [&one, &two] {
            for sealed in [&first, &second] {
                let opened = envelope.open(&mut client, sealed, CONTEXT).unwrap();
                assert_eq!(opened[..], data);
                let error = envelope.open(&mut client, sealed, b"other").unwrap_err();
                assert!(is_changed(&error));
            }
        }
        // The same data key and the same data: nothing is the same.
        let again = two.seal(&mut client, &data, CONTEXT).unwrap();
        let header = envelope::info(&second).unwrap().header_size as usize;
        assert_eq!(again[76..header], second[76..header]);
        assert_ne!(again[header..header + 12], second[header..header + 12]);
    }
    assert!(count(&shared, Operation::Encrypt) <= 6);
}

/// What sealed data has after its header.
fn payload(sealed: &[u8]) -> &[u8] {
    &sealed[envelope::info(sealed).unwrap().header_size as usize..]
}

/// The suite of the data and the suite of the setting, the four times.
#[test]
fn rewrapping_keeps_the_suite_of_the_data() {
    let (mut client, _) = connected();
    let (old, new) = (kms_key(&mut client), kms_key(&mut client));
    let file = std::env::temp_dir().join(format!("kmipkit-rewrap-suite-{}", std::process::id()));
    for of_data in [1, 2] {
        for of_setting in [1, 2] {
            let sealed = Envelope::new(&old)
                .suite(of_data)
                .seal(&mut client, b"value", CONTEXT)
                .unwrap();
            let envelope = Envelope::new(&new).accept(&old).suite(of_setting);
            let moved = envelope.rewrap(&mut client, &sealed, &new).unwrap();
            fs::write(&file, &sealed).unwrap();
            assert_eq!(envelope::info_file(&file).unwrap().plaintext_size, 5);
            let report = envelope.rewrap_files(&mut client, [&file]);
            assert_eq!((report.rewrapped, report.failed.len()), (1, 0));
            for moved in [moved, fs::read(&file).unwrap()] {
                // The fixed part and the payload are the ones it had.
                assert_eq!(moved[..76], sealed[..76]);
                assert_eq!(payload(&moved), payload(&sealed));
                assert_eq!(envelope::info(&moved).unwrap().key, new);
                let only_new = Envelope::new(&new);
                let opened = only_new.open(&mut client, &moved, CONTEXT).unwrap();
                assert_eq!(&opened[..], b"value");
            }
        }
    }
    fs::remove_file(&file).unwrap();
}

#[test]
fn a_suite_that_is_not_known_is_refused_before_the_kms() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    for suite in [0, 3, 257, 258, u32::MAX] {
        let error = Envelope::new(&key)
            .suite(suite)
            .seal(&mut client, b"", b"")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.to_string().contains("it is 1 or 2"), "{error}");
    }
    assert_eq!(count(&shared, Operation::Encrypt), 0);
}

#[test]
fn a_segment_size_out_of_bounds_is_refused() {
    let (mut client, shared) = connected();
    let key = kms_key(&mut client);
    for size in [0, 15, 16 * 1024 * 1024 + 1] {
        let error = Envelope::new(&key)
            .segment_size(size)
            .seal(&mut client, b"", b"")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
    }
    assert_eq!(count(&shared, Operation::Encrypt), 0);
}

#[test]
fn a_key_with_a_zero_byte_seals_nothing() {
    // `info` and `open` refuse such a header: nobody could read the data.
    let (mut client, shared) = connected();
    let error = Envelope::new("a\0b")
        .seal(&mut client, b"data", b"")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert_eq!(count(&shared, Operation::Encrypt), 0);
}

#[test]
fn threads_share_an_envelope_and_a_pool() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    server.state.lock().unwrap().authenticates = true;
    let pool = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool(4)
        .unwrap();
    let key = kms_key(&mut pool.acquire().unwrap());
    let envelope = Arc::new(
        Envelope::new(&key)
            .reuse_data_key(5, Duration::from_secs(60))
            .cache_data_keys(5, Duration::from_secs(60)),
    );
    let pool = Arc::new(pool);
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            let (pool, envelope) = (pool.clone(), envelope.clone());
            thread::spawn(move || {
                for message in 0..10 {
                    let data = format!("thread {thread} message {message}");
                    let mut client = pool.acquire().unwrap();
                    let sealed = envelope
                        .seal(&mut client, data.as_bytes(), CONTEXT)
                        .unwrap();
                    let opened = envelope.open(&mut client, &sealed, CONTEXT).unwrap();
                    assert_eq!(&opened[..], data.as_bytes());
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    // 80 messages, 5 to a data key at most: 16 of each call at least, and
    // the threads that ask for a new one at once.
    let server = server.state.lock().unwrap();
    for operation in [Operation::Encrypt, Operation::Decrypt] {
        let calls = server
            .received
            .iter()
            .flat_map(|message| &message.batch_items)
            .filter(|item| item.operation == operation)
            .count();
        assert!((16..80).contains(&calls), "{operation:?}: {calls}");
    }
}

#[test]
fn a_folder_moves_to_the_new_key_and_a_stopped_run_goes_on() {
    let (mut client, shared) = connected();
    let old = kms_key(&mut client);
    let new = kms_key(&mut client);
    let directory = std::env::temp_dir().join(format!("kmipkit-rewrap-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let sealer = Envelope::new(&old);
    let files: Vec<_> = (0..4).map(|n| directory.join(format!("file{n}"))).collect();
    for (n, file) in files.iter().enumerate() {
        let sealed = sealer.seal(&mut client, &[n as u8; 100], CONTEXT).unwrap();
        fs::write(file, sealed).unwrap();
    }
    let broken = directory.join("broken");
    fs::write(&broken, b"not sealed data").unwrap();
    let envelope = Envelope::new(&new).accept(&old);

    // A run stopped after the first file.
    let report = envelope.rewrap_files(&mut client, &files[..1]);
    assert_eq!((report.rewrapped, report.already), (1, 0));

    // The next run skips it without the KMS, and a broken file does not
    // stop the others.
    let decrypts = count(&shared, Operation::Decrypt);
    let mut all = files.clone();
    all.insert(2, broken.clone());
    let report = envelope.rewrap_files(&mut client, &all);
    assert_eq!((report.rewrapped, report.already), (3, 1));
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, broken);
    assert_eq!(report.failed[0].1.kind(), ErrorKind::Integrity);
    assert_eq!(count(&shared, Operation::Decrypt), decrypts + 3);
    for (n, file) in files.iter().enumerate() {
        assert_eq!(envelope::info_file(file).unwrap().key, new);
        let opened = envelope
            .open(&mut client, &fs::read(file).unwrap(), CONTEXT)
            .unwrap();
        assert_eq!(&opened[..], &[n as u8; 100]);
    }

    // A path given twice is done, and reported, once.
    let report = envelope.rewrap_files(&mut client, [&broken, &files[0], &broken, &files[0]]);
    assert_eq!((report.rewrapped, report.already), (0, 1));
    assert_eq!(report.failed.len(), 1);

    // A file put back from a backup, under the old key again, is found.
    let restored = sealer.seal(&mut client, &[2; 100], CONTEXT).unwrap();
    fs::write(&files[2], restored).unwrap();
    let report = envelope.rewrap_files(&mut client, &files);
    assert_eq!((report.rewrapped, report.already), (1, 3));

    // A second rotation, of the same files, moves them all again.
    let third = kms_key(&mut client);
    let report = Envelope::new(&third)
        .accept(&new)
        .rewrap_files(&mut client, &files);
    assert_eq!((report.rewrapped, report.already), (4, 0));
    assert!(report.failed.is_empty());
    for file in &files {
        assert_eq!(envelope::info_file(file).unwrap().key, third);
    }
    fs::remove_dir_all(&directory).unwrap();
}

#[cfg(unix)]
#[test]
fn a_rewrap_in_place_keeps_the_mode_and_follows_a_link() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (mut client, shared) = connected();
    let old = kms_key(&mut client);
    let new = kms_key(&mut client);
    let directory = std::env::temp_dir().join(format!("kmipkit-link-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let (real, link) = (directory.join("real"), directory.join("link"));
    let sealed = Envelope::new(&old)
        .seal(&mut client, b"data", CONTEXT)
        .unwrap();
    fs::write(&real, sealed).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
    symlink("real", &link).unwrap();

    let envelope = Envelope::new(&new).accept(&old);
    let report = envelope.rewrap_files(&mut client, [&link]);
    assert_eq!((report.rewrapped, report.failed.len()), (1, 0));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(envelope::info_file(&real).unwrap().key, new);
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&real), 0o640);

    // A new file is its owner's alone.
    let copy = directory.join("copy");
    envelope
        .rewrap_file(&mut client, &real, &copy, &new)
        .unwrap();
    assert_eq!(mode(&copy), 0o600);

    // A target that is a link to another file, or to nothing, is neither
    // followed nor replaced, and the KMS is not asked; one to the source is
    // the source.
    let other = directory.join("other");
    fs::write(&other, "of somebody").unwrap();
    let requests = count(&shared, Operation::Decrypt);
    for (name, to) in [("elsewhere", "other"), ("nowhere", "missing")] {
        let link = directory.join(name);
        symlink(to, &link).unwrap();
        let refused = envelope
            .rewrap_file(&mut client, &real, &link, &new)
            .unwrap_err();
        assert!(refused.to_string().contains("is a link"), "{refused}");
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    }
    assert_eq!(count(&shared, Operation::Decrypt), requests);
    assert_eq!(fs::read(&other).unwrap(), b"of somebody");
    envelope
        .rewrap_file(&mut client, &real, &link, &new)
        .unwrap();
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(mode(&real), 0o640);
    fs::remove_dir_all(&directory).unwrap();
}

/// A connection that does something before its first *Decrypt*: what happens
/// to a file while the KMS is asked.
#[cfg(unix)]
struct Meanwhile<F: FnOnce() + Send>(Shared, Option<F>);

#[cfg(unix)]
impl<F: FnOnce() + Send> kmipkit::transport::Transport for Meanwhile<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
        if let Some(act) = self.1.take() {
            act();
        }
        self.0.exchange(request)
    }
}

#[cfg(unix)]
#[test]
fn a_rewrap_in_place_replaces_only_the_file_it_read() {
    use std::os::unix::fs::symlink;
    let (mut client, shared) = connected();
    let old = kms_key(&mut client);
    let new = kms_key(&mut client);
    let directory = std::env::temp_dir().join(format!("kmipkit-place-{}", std::process::id()));
    let (folder, other) = (directory.join("folder"), directory.join("other"));
    fs::create_dir_all(&folder).unwrap();
    fs::create_dir_all(&other).unwrap();
    let sealed = Envelope::new(&old)
        .seal(&mut client, b"data", CONTEXT)
        .unwrap();
    let file = folder.join("file");
    fs::write(other.join("file"), "of somebody").unwrap();
    let envelope = Envelope::new(&new).accept(&old);
    let names = |folder: &std::path::Path| fs::read_dir(folder).unwrap().count();

    // Another file takes its place while the KMS is asked: it stays.
    fs::write(&file, &sealed).unwrap();
    let next = folder.join("next");
    fs::write(&next, "the next one").unwrap();
    let meanwhile = {
        let (next, file) = (next.clone(), file.clone());
        move || fs::rename(next, file).unwrap()
    };
    let transport = Meanwhile(shared.clone(), Some(meanwhile));
    let mut slow = Client::over(transport, Version::V2_1);
    let refused = envelope
        .rewrap_file(&mut slow, &file, &file, &new)
        .unwrap_err();
    assert!(refused.to_string().contains("took its place"), "{refused}");
    assert_eq!(fs::read(&file).unwrap(), b"the next one");
    assert_eq!(names(&folder), 1);

    // Its path leads to another folder meanwhile: the file that was read is
    // the one replaced, where it is.
    fs::write(&file, &sealed).unwrap();
    let moved = directory.join("moved");
    let meanwhile = {
        let (folder, moved) = (folder.clone(), moved.clone());
        move || {
            fs::rename(&folder, moved).unwrap();
            symlink("other", folder).unwrap();
        }
    };
    let transport = Meanwhile(shared.clone(), Some(meanwhile));
    let mut slow = Client::over(transport, Version::V2_1);
    envelope.rewrap_file(&mut slow, &file, &file, &new).unwrap();
    assert_eq!(fs::read(other.join("file")).unwrap(), b"of somebody");
    assert_eq!(
        envelope::info_file(moved.join("file")).unwrap().key,
        new,
        "it was not rewrapped where it is"
    );
    assert_eq!((names(&other), names(&moved)), (1, 1));
    fs::remove_dir_all(&directory).unwrap();
}

/// A pipe nobody writes in would be waited for without end.
#[cfg(unix)]
#[test]
fn a_pipe_is_not_waited_for() {
    let (mut client, _) = connected();
    let old = kms_key(&mut client);
    let new = kms_key(&mut client);
    let directory = std::env::temp_dir().join(format!("kmipkit-pipe-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let (pipe, file) = (directory.join("pipe"), directory.join("file"));
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    let sealed = Envelope::new(&old)
        .seal(&mut client, b"data", CONTEXT)
        .unwrap();
    fs::write(&file, sealed).unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let envelope = Envelope::new(&new).accept(&old);
        let opened = directory.join("opened");
        for refused in [
            envelope::info_file(&pipe).map(drop),
            envelope.open_file(&mut client, &pipe, &opened, CONTEXT),
            envelope.rewrap_file(&mut client, &pipe, &pipe, &new),
            envelope.rewrap_file(&mut client, &pipe, &opened, &new),
        ] {
            let why = refused.unwrap_err();
            assert!(matches!(why, Error::Envelope(_)), "{why}");
            assert!(why.to_string().contains("not a regular file"), "{why}");
        }
        assert!(!opened.exists());
        // It fails, and the file after it moves.
        let report = envelope.rewrap_files(&mut client, [&pipe, &file]);
        assert_eq!((report.rewrapped, report.failed.len()), (1, 1));
        fs::remove_dir_all(&directory).unwrap();
        done.send(()).unwrap();
    });
    ended
        .recv_timeout(Duration::from_secs(30))
        .expect("it ends without waiting for the pipe");
}

/// Whoever wrote the data chose the key it names.
#[test]
fn the_info_of_sealed_data_is_one_line() {
    let (mut client, _) = connected();
    let key = kms_key(&mut client);
    let sealed = Envelope::new(&key).seal(&mut client, b"", b"").unwrap();
    let at = (sealed.windows(key.len()))
        .position(|bytes| bytes == key.as_bytes())
        .unwrap();
    let mut changed = sealed.clone();
    changed[at] = b'\n';
    let info = envelope::info(&changed).unwrap();
    assert!(info.key.starts_with('\n'));
    let text = format!("{info:?}");
    assert!(!text.contains('\n') && text.contains("\\n"), "{text}");
}

/// The vectors of suite 2, whose KMS key a server has: every language does
/// this same test.
#[test]
fn the_vectors_of_suite_2_open_through_a_kms() {
    let certificates = Certificates::new();
    let server = servers::serve_envelope_vectors(&certificates);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/envelope/vectors/suite-2");
    let hex = |text: &str| -> Vec<u8> {
        let text = text.trim_start_matches('-');
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    };
    let envelope = Envelope::new("vector-kms-key");
    let mut counts = (0, 0);
    for line in fs::read_to_string(vectors.join("vectors.txt"))
        .unwrap()
        .lines()
    {
        let words: Vec<&str> = line.split(' ').collect();
        if matches!(words[0], "#" | "kms-key") {
            continue;
        }
        let sealed = fs::read(vectors.join(words[1])).unwrap();
        if words[0] == "valid" {
            let opened = envelope.open(&mut client, &sealed, &hex(words[5])).unwrap();
            assert_eq!(opened[..], hex(words[6]), "{line}");
            counts.0 += 1;
        } else {
            let error = envelope
                .open(&mut client, &sealed, &hex(words[2]))
                .unwrap_err();
            assert!(is_changed(&error), "{line}: {error}");
            counts.1 += 1;
        }
    }
    assert_eq!(counts, (11, 19));
}

/// A server of KMIP 3.0 that names its objects by references, and takes
/// nothing else back. The data keeps the text: how the key is named is of the
/// envelope that opens.
#[test]
fn a_kms_key_named_by_a_reference_seals_and_opens() {
    let shared = Shared::new(&[Version::V3_0]);
    let mut client = Client::over(shared.clone(), Version::V3_0);
    let mut server = shared.0.lock().unwrap();
    (server.authenticates, server.refers) = (true, true);
    drop(server);
    let [old, new] = [(); 2].map(|()| Identifier::Reference(kms_key(&mut client)));
    let first = Envelope::new(&old);
    assert_eq!(*first.key(), old);
    let sealed = first.seal(&mut client, b"data", CONTEXT).unwrap();
    assert_eq!(envelope::info(&sealed).unwrap().key, old.to_string());

    let moved = first.rewrap(&mut client, &sealed, &new).unwrap();
    for envelope in [
        Envelope::new(&new).accept(&old),
        Envelope::new(&new).accept_any_key(),
    ] {
        for data in [&sealed, &moved] {
            let opened = envelope.open(&mut client, data, CONTEXT).unwrap();
            assert_eq!(*opened, b"data");
        }
    }

    // What the data could not say afterwards.
    let name = Envelope::new(Identifier::Name("k".into()));
    let error = name.seal(&mut client, b"data", CONTEXT).unwrap_err();
    assert!(matches!(error, Error::Envelope(_)), "{error}");
    assert!(error.nothing_was_sent(), "{error}");
    let place = Envelope::new(Identifier::placeholder());
    let error = place.seal(&mut client, b"data", CONTEXT).unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error}");
}

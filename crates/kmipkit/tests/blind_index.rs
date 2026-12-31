//! The blind index (`kmipkit::blind_index`) against the fake server, whose
//! Encrypt and Decrypt authenticate their additional data.

mod certificates;
mod fake;
mod servers;

use fake::Shared;
use kmipkit::blind_index::BlindIndex;
use kmipkit::client::Verdict;
use kmipkit::envelope::Envelope;
use kmipkit::spec::{CryptographicUsageMask, Operation};
use kmipkit::{Client, Error, ErrorKind, Version};

/// What the key of an index is sealed with (docs/blind-index.md).
const KEY_CONTEXT: &[u8] = b"kmipkit blind index key 1";

/// A client of an authenticating fake server, the server, and an Active key
/// that may Encrypt and Decrypt.
fn connected() -> (Client, Shared, String) {
    let shared = Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().authenticates = true;
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let key = kms_key(&mut client);
    (client, shared, key)
}

fn kms_key(client: &mut Client) -> String {
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .unwrap();
    client.activate(&created.unique_identifier).send().unwrap();
    created.unique_identifier.to_string()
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

/// The fields of each `data` line of the case `name` of the common tests.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    include_str!("../../../tests/common/cases.txt")
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect()
}

#[test]
fn common_blind_index_vectors() {
    let (mut client, _, key) = connected();
    let envelope = Envelope::new(key);
    let mut sealed_key = Vec::new();
    let mut read = 0;
    for line in include_str!("../../../docs/blind-index/vectors.txt").lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["key", key] => {
                sealed_key = envelope.seal(&mut client, &hex(key), KEY_CONTEXT).unwrap();
            }
            ["text" | "bytes", context, value, fingerprint] => {
                let index =
                    BlindIndex::open(&envelope, &mut client, &sealed_key, &hex(context)).unwrap();
                assert_eq!(
                    index.fingerprint(&hex(value)).unwrap(),
                    fingerprint,
                    "{line}"
                );
                read += 1;
            }
            _ => assert!(line.starts_with('#'), "{line}"),
        }
    }
    assert_eq!(read, 15);
}

#[test]
fn common_made_by_an_older_version() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve_envelope_vectors(&certificates);
    let builder = Client::builder("localhost").port(server.port);
    let builder = builder.tls(certificates.config()).version(Version::V2_1);
    let mut client = builder.connect().unwrap();
    let envelope = Envelope::new("vector-kms-key");
    for row in rows("made_by_an_older_version") {
        if row[0] == "value" {
            let opened = envelope.open(&mut client, &hex(row[3]), &hex(row[1]));
            assert_eq!(opened.unwrap()[..], hex(row[2]), "{row:?}");
            continue;
        }
        let (column, value, key) = (hex(row[1]), hex(row[2]), hex(row[3]));
        let index = BlindIndex::open(&envelope, &mut client, &key, &column).unwrap();
        assert_eq!(index.fingerprint(&value).unwrap(), row[4], "{row:?}");
        match BlindIndex::open_bound(&envelope, &mut client, &key, &column) {
            Ok(index) => {
                assert_eq!(row[0], "column");
                assert_eq!(index.fingerprint(&value).unwrap(), row[4], "{row:?}");
            }
            Err(error) => {
                assert_eq!(row[0], "any");
                assert_eq!(error.kind(), ErrorKind::Integrity, "{error}");
            }
        }
    }
}

#[test]
fn common_blind_index_key_of_a_column() {
    const IBAN: &[u8] = b"customers.iban";
    const EMAIL: &[u8] = b"customers.email";
    let (mut client, shared, key) = connected();
    let envelope = Envelope::new(key);
    let refused = |result: Result<BlindIndex, Error>| {
        let error = result.expect_err("it opened");
        assert_eq!(error.kind(), ErrorKind::Integrity, "{error}");
    };
    let mut opens = |sealed: &[u8], context: &[u8]| {
        let before = shared.0.lock().unwrap().received.len();
        let any = BlindIndex::open(&envelope, &mut client, sealed, context);
        // One Decrypt, whatever the key is of.
        assert_eq!(shared.0.lock().unwrap().received.len(), before + 1);
        let bound = BlindIndex::open_bound(&envelope, &mut client, sealed, context);
        (any, bound)
    };
    let of = |index: Result<BlindIndex, Error>| index.unwrap().fingerprint(b"a").unwrap();

    let mut maker = Client::over(shared.clone(), Version::V2_1);
    let iban = BlindIndex::new_key(&envelope, &mut maker, IBAN).unwrap();
    let (any, bound) = opens(&iban, IBAN);
    assert_eq!(of(any), of(bound));
    let (any, bound) = opens(&iban, EMAIL);
    refused(any);
    refused(bound);

    let shared_key = BlindIndex::new_key_for_any_column(&envelope, &mut maker).unwrap();
    let (any, bound) = opens(&shared_key, IBAN);
    any.unwrap();
    refused(bound);
    let (any, bound) = opens(&shared_key, EMAIL);
    let before = of(any);
    refused(bound);

    let email = BlindIndex::bind_key(&envelope, &mut maker, &shared_key, EMAIL).unwrap();
    let (any, bound) = opens(&email, EMAIL);
    assert_eq!(of(any), before);
    assert_eq!(of(bound), before);
    let (any, bound) = opens(&email, IBAN);
    refused(any);
    refused(bound);
    // Bound again to the same column it is the same key, and to no other.
    let again = BlindIndex::bind_key(&envelope, &mut maker, &email, EMAIL).unwrap();
    assert_eq!(of(opens(&again, EMAIL).1), before);
    let error = BlindIndex::bind_key(&envelope, &mut maker, &email, IBAN).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Integrity, "{error}");

    // Without a name it would be of no column again.
    for error in [
        BlindIndex::new_key(&envelope, &mut maker, b"").unwrap_err(),
        BlindIndex::bind_key(&envelope, &mut maker, &shared_key, b"").unwrap_err(),
        BlindIndex::open_bound(&envelope, &mut maker, &iban, b"").unwrap_err(),
    ] {
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
    }

    let lines = rows("blind_index_key_of_a_column");
    assert_eq!(lines.len(), 3);
    for row in lines {
        let sealed = envelope.seal(&mut maker, &[7; 32], &hex(row[0])).unwrap();
        let (any, bound) = opens(&sealed, IBAN);
        match row[1] {
            "-" => refused(any),
            _ => assert_eq!(of(any), row[2]),
        }
        match row[1] {
            "bound" => assert_eq!(of(bound), row[2]),
            _ => refused(bound),
        }
    }
}

#[test]
fn a_new_key_is_random_and_a_rewrapped_one_is_the_same() {
    let (mut client, shared, old) = connected();
    let envelope = Envelope::new(&old);
    let sealed_key = BlindIndex::new_key_for_any_column(&envelope, &mut client).unwrap();
    let another = BlindIndex::new_key_for_any_column(&envelope, &mut client).unwrap();
    let index = BlindIndex::open(&envelope, &mut client, &sealed_key, b"t.c").unwrap();
    let other = BlindIndex::open(&envelope, &mut client, &another, b"t.c").unwrap();
    let before = shared.0.lock().unwrap().received.len();
    let fingerprint = index.fingerprint(b"a value").unwrap();
    assert_ne!(fingerprint, other.fingerprint(b"a value").unwrap());
    // The KMS is not asked for a fingerprint.
    assert_eq!(shared.0.lock().unwrap().received.len(), before);

    let new = kms_key(&mut client);
    let moved = envelope.rewrap(&mut client, &sealed_key, &new).unwrap();
    let index = BlindIndex::open(&Envelope::new(new), &mut client, &moved, b"t.c").unwrap();
    assert_eq!(index.fingerprint(b"a value").unwrap(), fingerprint);
}

#[test]
fn what_is_not_a_key_of_an_index_does_not_open() {
    let (mut client, _, key) = connected();
    let envelope = Envelope::new(key);
    // A value of 32 bytes sealed for a column, and a key of another size.
    for (data, context) in [
        (vec![7; 32], &b"customers.iban"[..]),
        (vec![7; 16], KEY_CONTEXT),
    ] {
        let sealed = envelope.seal(&mut client, &data, context).unwrap();
        let error = BlindIndex::open(&envelope, &mut client, &sealed, b"t.c").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Integrity, "{error}");
    }
    // The key does not show.
    let sealed_key = envelope.seal(&mut client, &[7; 32], KEY_CONTEXT).unwrap();
    let index = BlindIndex::open(&envelope, &mut client, &sealed_key, b"t.c").unwrap();
    assert_eq!(format!("{index:?}"), "BlindIndex { context: \"t.c\", .. }");
}

/// The key was opened, with a *Decrypt*, before what fails.
#[test]
fn a_key_that_cannot_be_sealed_again_does_not_say_that_nothing_was_sent() {
    let (mut client, _, key) = connected();
    let envelope = Envelope::new(&key);
    let sealed = BlindIndex::new_key_for_any_column(&envelope, &mut client).unwrap();
    let no_segment = Envelope::new(&key).segment_size(1);
    let error = BlindIndex::bind_key(&no_segment, &mut client, &sealed, b"iban").unwrap_err();
    assert!(!error.nothing_was_sent(), "{error}");
    assert!(!error.to_string().contains("nothing was sent"), "{error}");

    client.set_request_hook(|message| match message.batch_items[0].operation.known() {
        Some(Operation::Encrypt) => Verdict::Refuse("not now".into()),
        _ => Verdict::Send,
    });
    let error = BlindIndex::bind_key(&envelope, &mut client, &sealed, b"iban").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert!(!error.nothing_was_sent(), "{error}");

    // Opened with a data key that is kept, the refused request was the first.
    client.clear_request_hook();
    let keeps = Envelope::new(&key).cache_data_keys(1, std::time::Duration::from_secs(60));
    BlindIndex::open(&keeps, &mut client, &sealed, b"iban").unwrap();
    client.set_request_hook(|_| Verdict::Refuse("not now".into()));
    let error = BlindIndex::bind_key(&keeps, &mut client, &sealed, b"iban").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert!(error.nothing_was_sent(), "{error}");
}

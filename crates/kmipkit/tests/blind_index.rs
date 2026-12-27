//! The blind index (`kmipkit::blind_index`) against the fake server, whose
//! Encrypt and Decrypt authenticate their additional data.

mod certificates;
mod fake;
mod servers;

use fake::Shared;
use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::Envelope;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, ErrorKind, Version};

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
fn a_new_key_is_random_and_a_rewrapped_one_is_the_same() {
    let (mut client, shared, old) = connected();
    let envelope = Envelope::new(&old);
    let sealed_key = BlindIndex::new_key(&envelope, &mut client).unwrap();
    let another = BlindIndex::new_key(&envelope, &mut client).unwrap();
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

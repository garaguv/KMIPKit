//! Runs every OASIS XML test vector (`tests/vectors/oasis`) through the codecs.
//!
//! For each request and response message in each file:
//!
//! 1. the XML decoder reads it;
//! 2. writing the result back as XML gives the same elements, types and values
//!    (comparing values in a normalized form: hexadecimal case, order of mask
//!    bits, the number of a function or a return code of PKCS#11 for its name);
//! 3. the tree survives a round trip through TTLV, XML and JSON unchanged.
//!
//! Placeholders for server-generated values (`$NOW`, `$KEY_MATERIAL`, ...)
//! are replaced with fixed values first. Messages that use names the
//! specification does not define must fail with one of the errors listed in
//! [`KNOWN_DEVIATIONS`]. See `docs/testing.md`.

mod common;

use kmipkit::codec::{json, xml};
use kmipkit::spec::{Enumeration, Pkcs11Function, Pkcs11ReturnCode};
use kmipkit::ttlv::{self, Ttlv};

/// Names used by the vectors that the specification does not define:
/// `(error, explanation)`. A message may fail to decode only with one of these
/// errors, and each must still occur, so the list cannot go stale.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[
    (
        "unknown value \"NotAuthorized\"",
        "Result Reason 0x39 is spelled \"Not Authorised\" in 2.0, 2.1 and 3.0, so its name \
         is NotAuthorised (TC-DLOGIN-*-20, TC-DLOGIN-*-21)",
    ),
    (
        "unknown mask bit \"ContentCommitment\"",
        "Cryptographic Usage Mask 0x40 was Content Commitment in KMIP 1.x and is reserved \
         since 2.0 (TC-CERTATTR-1-*, TC-PKCS12-*)",
    ),
];

/// What the encoder writes for a function or a return code of PKCS#11 that a
/// vector has by its name: its number. KMIP does not list those names.
fn pkcs11_number(tag: &str, name: &str) -> Option<String> {
    let value = match tag {
        "PKCS_11Function" => Pkcs11Function::from_wire_name(name)?.value(),
        "PKCS_11ReturnCode" => Pkcs11ReturnCode::from_wire_name(name)?.value(),
        _ => return None,
    };
    Some(format!("0x{value:08X}"))
}

/// Checks that `ours` (written by the encoder) says the same as `theirs` (the
/// vector).
fn compare(theirs: roxmltree::Node<'_, '_>, ours: roxmltree::Node<'_, '_>, path: &str) {
    let path = format!("{path}/{}", theirs.tag_name().name());
    assert_eq!(theirs.tag_name().name(), ours.tag_name().name(), "{path}");
    let item_type = theirs.attribute("type").unwrap_or("Structure");
    let our_type = ours.attribute("type").unwrap_or("Structure");
    assert_eq!(item_type, our_type, "{path}");
    let (a, b) = (theirs.attribute("value"), ours.attribute("value"));
    match item_type {
        "Structure" => assert_eq!((a, b), (None, None), "{path}"),
        "ByteString" | "BigInteger" => {
            assert!(
                a.unwrap().eq_ignore_ascii_case(b.unwrap()),
                "{path}: {a:?} {b:?}"
            );
        }
        "Integer" => {
            let mut a_bits: Vec<_> = a.unwrap().split_whitespace().collect();
            let mut b_bits: Vec<_> = b.unwrap().split_whitespace().collect();
            a_bits.sort_unstable();
            b_bits.sort_unstable();
            assert_eq!(a_bits, b_bits, "{path}");
        }
        "Enumeration" => {
            let number = pkcs11_number(theirs.tag_name().name(), a.unwrap());
            assert_eq!(number.as_deref().or(a), b, "{path}");
        }
        // Covered by the date-time unit tests; the vectors use several zones.
        "DateTime" | "DateTimeExtended" => {}
        _ => assert_eq!(a, b, "{path}"),
    }
    let theirs: Vec<_> = theirs.children().filter(|n| n.is_element()).collect();
    let ours: Vec<_> = ours.children().filter(|n| n.is_element()).collect();
    assert_eq!(theirs.len(), ours.len(), "{path}: number of children");
    for (t, o) in theirs.into_iter().zip(ours) {
        compare(t, o, &path);
    }
}

fn round_trips(item: &Ttlv, name: &str) {
    let bytes = ttlv::encode(item).unwrap_or_else(|e| panic!("{name}: {e}"));
    let back = ttlv::decode(&bytes).unwrap();
    assert_eq!(&back, item, "{name}: TTLV round trip");
    let back = xml::decode(&xml::encode(item).unwrap()).unwrap();
    assert_eq!(&back, item, "{name}: XML round trip");
    let back = json::decode(&json::encode(item).unwrap()).unwrap();
    assert_eq!(&back, item, "{name}: JSON round trip");
}

#[test]
fn oasis_vectors() {
    let mut messages = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    let files = common::for_each_message(|name, message| {
        messages += 1;
        let item = match xml::decode(message) {
            Ok(item) => item,
            Err(e) => {
                let error = e.to_string();
                match KNOWN_DEVIATIONS.iter().position(|(d, _)| error.contains(d)) {
                    Some(i) => deviations_seen[i] += 1,
                    None => failures.push(format!("{name}: {error}")),
                }
                return;
            }
        };
        let ours = xml::encode(&item).unwrap();
        let theirs = roxmltree::Document::parse(message).unwrap();
        let ours = roxmltree::Document::parse(&ours).unwrap();
        compare(theirs.root_element(), ours.root_element(), name);
        round_trips(&item, name);
    });

    assert!(
        failures.is_empty(),
        "{} messages failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for ((error, _), seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {error}");
    }
    let skipped: usize = deviations_seen.iter().sum();
    assert!(
        messages - skipped > 4000,
        "only {messages} messages, {skipped} skipped"
    );
    println!("{files} files, {messages} messages, {skipped} known deviations");
}

//! Tests of the TTLV encoder and decoder against the rules of KMIP §10.1.
//!
//! Expected bytes are built from the generated tag and item-type tables, never
//! from hand-written tag numbers.

use super::*;
use crate::spec::{EXTENSION_TAGS, Enumeration, ItemType, Tag, UNUSED_TAGS};

/// The 8-byte header for an item, built from the specification tables.
fn header(tag: impl Into<TagId>, item_type: ItemType, length: u32) -> Vec<u8> {
    let mut h = tag.into().raw().to_be_bytes()[1..].to_vec();
    h.push(u8::try_from(item_type.value()).unwrap());
    h.extend_from_slice(&length.to_be_bytes());
    h
}

fn bytes(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Encodes, checks the exact bytes, and checks that decoding gives the item back.
fn assert_wire(item: &Ttlv, expected: &[u8]) {
    let encoded = encode(item).unwrap();
    assert_eq!(encoded, expected, "encoding of {item:?}");
    // A buffer that grows leaves copies that nothing erases.
    assert_eq!(encoded.capacity(), encoded.len(), "allocated once");
    assert_eq!(&decode(expected).unwrap(), item, "decoding of {item:?}");
}

const TAG: Tag = Tag::ActivationDate;

// --- Item types: value encoding, length and padding (Tables "Item Types" and
// --- "Allowed Item Length Values") ---------------------------------------------

#[test]
fn integer_is_four_bytes_plus_four_of_padding() {
    let item = Ttlv::new(TAG, Value::Integer(-2));
    let h = header(TAG, ItemType::Integer, 4);
    assert_wire(&item, &bytes(&[&h, &(-2i32).to_be_bytes(), &[0; 4]]));
}

#[test]
fn long_integer_date_time_and_extended_are_eight_bytes() {
    for (value, item_type) in [
        (Value::LongInteger(-5), ItemType::LongInteger),
        (Value::DateTime(1_700_000_000), ItemType::DateTime),
        (
            Value::DateTimeExtended(1_700_000_000_123_456),
            ItemType::DateTimeExtended,
        ),
    ] {
        let raw = match value {
            Value::LongInteger(v) | Value::DateTime(v) | Value::DateTimeExtended(v) => v,
            _ => unreachable!(),
        };
        let item = Ttlv::new(TAG, value);
        assert_wire(
            &item,
            &bytes(&[&header(TAG, item_type, 8), &raw.to_be_bytes()]),
        );
    }
}

#[test]
fn enumeration_and_interval_are_unsigned_four_bytes_padded() {
    let item = Ttlv::new(TAG, Value::Enumeration(0x8000_0001));
    let h = header(TAG, ItemType::Enumeration, 4);
    assert_wire(&item, &bytes(&[&h, &0x8000_0001u32.to_be_bytes(), &[0; 4]]));

    let item = Ttlv::new(TAG, Value::Interval(u32::MAX));
    let h = header(TAG, ItemType::Interval, 4);
    assert_wire(&item, &bytes(&[&h, &u32::MAX.to_be_bytes(), &[0; 4]]));
}

#[test]
fn boolean_is_eight_bytes_zero_or_one() {
    let h = header(TAG, ItemType::Boolean, 8);
    assert_wire(
        &Ttlv::new(TAG, Value::Boolean(true)),
        &bytes(&[&h, &1u64.to_be_bytes()]),
    );
    assert_wire(
        &Ttlv::new(TAG, Value::Boolean(false)),
        &bytes(&[&h, &[0; 8]]),
    );
}

#[test]
fn strings_are_padded_but_length_excludes_padding() {
    let h = header(TAG, ItemType::TextString, 5);
    assert_wire(
        &Ttlv::new(TAG, Value::TextString("Hello".into())),
        &bytes(&[&h, b"Hello", &[0; 3]]),
    );
    // A multiple of eight needs no padding; an empty string has none.
    let h = header(TAG, ItemType::ByteString, 8);
    assert_wire(
        &Ttlv::new(TAG, Value::ByteString(vec![7; 8])),
        &bytes(&[&h, &[7; 8]]),
    );
    let h = header(TAG, ItemType::TextString, 0);
    assert_wire(&Ttlv::new(TAG, Value::TextString(String::new())), &h);
}

#[test]
fn kmip_3_string_types_use_text_encoding() {
    for (value, item_type) in [
        (Value::Identifier("id-1".into()), ItemType::Identifier),
        (Value::Reference("ref".into()), ItemType::Reference),
        (Value::NameReference("name".into()), ItemType::NameReference),
    ] {
        let text = match &value {
            Value::Identifier(s) | Value::Reference(s) | Value::NameReference(s) => s.clone(),
            _ => unreachable!(),
        };
        let len = u32::try_from(text.len()).unwrap();
        let item = Ttlv::new(TAG, value);
        let pad = vec![0; 8 - text.len()];
        assert_wire(
            &item,
            &bytes(&[&header(TAG, item_type, len), text.as_bytes(), &pad]),
        );
    }
}

#[test]
fn big_integer_is_sign_extended_and_extension_counts_in_length() {
    // Positive: extended with 0x00.
    let h = header(TAG, ItemType::BigInteger, 8);
    let item = Ttlv::new(TAG, Value::BigInteger(vec![0x01, 0x02]));
    assert_eq!(encode(&item).unwrap(), bytes(&[&h, &[0; 6], &[0x01, 0x02]]));
    // Negative: extended with 0xFF.
    let item = Ttlv::new(TAG, Value::BigInteger(vec![0x80, 0x00]));
    assert_eq!(
        encode(&item).unwrap(),
        bytes(&[&h, &[0xFF; 6], &[0x80, 0x00]])
    );
    // No bytes: zero, as the text encodings write it.
    let item = Ttlv::new(TAG, Value::BigInteger(Vec::new()));
    assert_eq!(encode(&item).unwrap(), bytes(&[&h, &[0; 8]]));
    // The decoder keeps the received bytes, extension included.
    let decoded = decode(&bytes(&[&h, &[0xFF; 6], &[0x80, 0x00]])).unwrap();
    assert_eq!(
        decoded.value,
        Value::BigInteger(bytes(&[&[0xFF; 6], &[0x80, 0x00]]))
    );
}

#[test]
fn structure_length_counts_children_with_their_padding() {
    let item = Ttlv::structure(
        Tag::ProtocolVersion,
        vec![
            Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(3)),
            Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(0)),
        ],
    );
    let expected = bytes(&[
        &header(Tag::ProtocolVersion, ItemType::Structure, 32),
        &header(Tag::ProtocolVersionMajor, ItemType::Integer, 4),
        &3i32.to_be_bytes(),
        &[0; 4],
        &header(Tag::ProtocolVersionMinor, ItemType::Integer, 4),
        &0i32.to_be_bytes(),
        &[0; 4],
    ]);
    assert_wire(&item, &expected);
}

#[test]
fn every_item_type_round_trips_in_a_nested_tree() {
    let item = Ttlv::structure(
        Tag::RequestMessage,
        vec![
            Ttlv::structure(
                Tag::RequestHeader,
                vec![
                    Ttlv::new(TAG, Value::Integer(i32::MIN)),
                    Ttlv::new(TAG, Value::LongInteger(i64::MAX)),
                    Ttlv::new(TAG, Value::BigInteger(vec![0x7F; 9])),
                    Ttlv::new(TAG, Value::Enumeration(1)),
                    Ttlv::new(TAG, Value::Boolean(true)),
                ],
            ),
            Ttlv::new(TAG, Value::TextString("ünïcødé".into())),
            Ttlv::new(TAG, Value::ByteString(vec![1, 2, 3])),
            Ttlv::new(TAG, Value::DateTime(-1)),
            Ttlv::new(TAG, Value::Interval(86_400)),
            Ttlv::new(TAG, Value::DateTimeExtended(0)),
            Ttlv::new(TAG, Value::Identifier("a".into())),
            Ttlv::new(TAG, Value::Reference("b".into())),
            Ttlv::new(TAG, Value::NameReference("c".into())),
            Ttlv::structure(Tag::BatchItem, vec![]),
        ],
    );
    let encoded = encode(&item).unwrap();
    assert_eq!(encoded.len() % 8, 0);
    let decoded = decode(&encoded).unwrap();
    // Big Integers come back with their sign extension.
    let mut expected = item.clone();
    if let Value::Structure(children) = &mut expected.value
        && let Value::Structure(header) = &mut children[0].value
    {
        header[2].value = Value::BigInteger(bytes(&[&[0; 7], &[0x7F; 9]]));
    }
    assert_eq!(decoded, expected);
}

#[test]
fn every_item_type_is_handled() {
    // If the specification adds an item type, Value and the codec must follow.
    let covered: Vec<ItemType> = [
        Value::Structure(vec![]),
        Value::Integer(0),
        Value::LongInteger(0),
        Value::BigInteger(vec![]),
        Value::Enumeration(0),
        Value::Boolean(false),
        Value::TextString(String::new()),
        Value::ByteString(vec![]),
        Value::DateTime(0),
        Value::Interval(0),
        Value::DateTimeExtended(0),
        Value::Identifier(String::new()),
        Value::Reference(String::new()),
        Value::NameReference(String::new()),
    ]
    .iter()
    .map(Value::item_type)
    .collect();
    let all: Vec<ItemType> = ItemType::ENTRIES.iter().map(|e| e.item).collect();
    assert_eq!(covered, all);
}

// --- Tags ------------------------------------------------------------------------

#[test]
fn tags_outside_unused_ranges_are_accepted_even_if_unknown() {
    let extension = TagId::new(*EXTENSION_TAGS.start()).unwrap();
    assert!(extension.is_extension());
    assert_eq!(extension.known(), None);

    // The first value after the last tag the specification defines, still in
    // the KMIP range: a tag from a future version.
    let last_defined = Tag::ENTRIES.last().unwrap().value;
    let future = TagId::new(last_defined + 1).unwrap();
    assert_eq!(future.known(), None);
    let item = Ttlv::new(future, Value::Integer(1));
    assert_eq!(decode(&encode(&item).unwrap()).unwrap(), item);
}

#[test]
fn tags_in_unused_ranges_are_rejected() {
    for range in &UNUSED_TAGS {
        assert!(TagId::new(*range.start()).is_err());
        assert!(TagId::new(*range.end()).is_err());
    }
    assert!(TagId::new(u32::MAX).is_err());
}

#[test]
fn tag_ids_print_their_specification_name() {
    let tag = TagId::from(Tag::UniqueIdentifier);
    assert_eq!(format!("{tag:?}"), "UniqueIdentifier");
    assert_eq!(tag.to_string(), "Unique Identifier");
    assert_eq!(tag, Tag::UniqueIdentifier);
}

#[test]
fn child_lookup() {
    let item = Ttlv::structure(
        Tag::Attributes,
        vec![
            Ttlv::new(Tag::Name, Value::TextString("a".into())),
            Ttlv::new(Tag::ObjectType, Value::Enumeration(2)),
            Ttlv::new(Tag::Name, Value::TextString("b".into())),
        ],
    );
    assert_eq!(
        item.child(Tag::ObjectType).unwrap().value,
        Value::Enumeration(2)
    );
    assert_eq!(item.children_with(Tag::Name).count(), 2);
    assert!(item.child(Tag::State).is_none());
    assert!(Ttlv::new(TAG, Value::Integer(1)).children().is_empty());
    // At any depth, the first as they are written.
    let nested = Ttlv::structure(
        Tag::ResponsePayload,
        vec![
            item.clone(),
            Ttlv::new(Tag::Name, Value::TextString("c".into())),
        ],
    );
    assert!(nested.child(Tag::ObjectType).is_none());
    assert_eq!(nested.find(Tag::ObjectType), item.child(Tag::ObjectType));
    assert_eq!(nested.find(Tag::Name), item.child(Tag::Name));
    assert_eq!(nested.find(Tag::ResponsePayload), Some(&nested));
    assert!(nested.find(Tag::State).is_none());
}

// --- Malformed input -------------------------------------------------------------

fn decode_kind(input: &[u8]) -> DecodeErrorKind {
    decode(input).unwrap_err().kind
}

fn integer_item() -> Vec<u8> {
    encode(&Ttlv::new(TAG, Value::Integer(1))).unwrap()
}

#[test]
fn rejects_truncated_input() {
    let item = integer_item();
    assert_eq!(decode_kind(&item[..5]), DecodeErrorKind::Truncated);
    assert_eq!(decode_kind(&item[..10]), DecodeErrorKind::Truncated);
    // The padding is required too.
    assert_eq!(decode_kind(&item[..12]), DecodeErrorKind::Truncated);
}

#[test]
fn rejects_trailing_bytes() {
    let mut item = integer_item();
    item.extend_from_slice(&[0; 8]);
    let err = decode(&item).unwrap_err();
    assert_eq!(err.kind, DecodeErrorKind::TrailingBytes);
    assert_eq!(err.offset, 16);
}

#[test]
fn rejects_invalid_tags_and_item_types() {
    let unused = *UNUSED_TAGS[1].start();
    let mut item = integer_item();
    item[..3].copy_from_slice(&unused.to_be_bytes()[1..]);
    assert_eq!(decode_kind(&item), DecodeErrorKind::InvalidTag(unused));

    let past_last_type = u8::try_from(ItemType::ENTRIES.last().unwrap().value + 1).unwrap();
    let mut item = integer_item();
    item[3] = past_last_type;
    assert_eq!(
        decode_kind(&item),
        DecodeErrorKind::UnknownItemType(past_last_type)
    );
}

#[test]
fn rejects_lengths_not_allowed_for_the_type() {
    let wrong_integer = bytes(&[&header(TAG, ItemType::Integer, 8), &[0; 8]]);
    assert!(matches!(
        decode_kind(&wrong_integer),
        DecodeErrorKind::InvalidLength {
            item_type: ItemType::Integer,
            length: 8
        }
    ));
    let unaligned_big = bytes(&[&header(TAG, ItemType::BigInteger, 4), &[0; 8]]);
    assert!(matches!(
        decode_kind(&unaligned_big),
        DecodeErrorKind::InvalidLength { .. }
    ));
    // Found by the fuzzer: it was read, and could not be written in JSON.
    let empty_big = header(TAG, ItemType::BigInteger, 0);
    assert!(matches!(
        decode_kind(&empty_big),
        DecodeErrorKind::InvalidLength {
            item_type: ItemType::BigInteger,
            length: 0
        }
    ));
    let unaligned_structure = bytes(&[&header(TAG, ItemType::Structure, 4), &[0; 8]]);
    assert!(matches!(
        decode_kind(&unaligned_structure),
        DecodeErrorKind::InvalidLength { .. }
    ));
}

#[test]
fn rejects_booleans_other_than_zero_and_one() {
    let item = bytes(&[&header(TAG, ItemType::Boolean, 8), &2u64.to_be_bytes()]);
    assert_eq!(decode_kind(&item), DecodeErrorKind::InvalidBoolean(2));
}

#[test]
fn rejects_invalid_utf8() {
    let item = bytes(&[
        &header(TAG, ItemType::TextString, 2),
        &[0xC3, 0x28],
        &[0; 6],
    ]);
    assert_eq!(decode_kind(&item), DecodeErrorKind::InvalidUtf8);
}

#[test]
fn rejects_a_child_that_overruns_its_structure() {
    // The structure says 24 bytes: its first child (16 bytes) fits, the second
    // starts inside the structure and ends outside it.
    let child = integer_item();
    let input = bytes(&[
        &header(Tag::Attributes, ItemType::Structure, 24),
        &child,
        &child,
    ]);
    assert_eq!(decode_kind(&input), DecodeErrorKind::StructureOverrun);
}

#[test]
fn enforces_limits() {
    let mut item = Ttlv::new(TAG, Value::Integer(1));
    for _ in 0..10 {
        item = Ttlv::structure(Tag::Attributes, vec![item]);
    }
    let encoded = encode(&item).unwrap();
    let shallow = Limits {
        max_depth: 5,
        ..Limits::default()
    };
    assert_eq!(
        decode_with(&encoded, &shallow).unwrap_err().kind,
        DecodeErrorKind::TooDeep
    );

    let small = Limits {
        max_message_size: encoded.len() - 1,
        ..Limits::default()
    };
    assert_eq!(
        decode_with(&encoded, &small).unwrap_err().kind,
        DecodeErrorKind::TooLarge
    );

    let mut deep = Ttlv::new(TAG, Value::Integer(1));
    for _ in 0..Limits::default().max_depth {
        deep = Ttlv::structure(Tag::Attributes, vec![deep]);
    }
    assert!(matches!(encode(&deep), Err(EncodeError::TooDeep { .. })));
}

/// The tag that `kmipkit_c` marks an item with is of no message.
#[test]
fn the_tag_of_no_message_is_never_written() {
    let marked = Ttlv::structure(
        Tag::Attributes,
        vec![Ttlv::new(TagId::REFUSED, Value::Integer(1))],
    );
    assert_eq!(encode(&marked), Err(EncodeError::InvalidTag));
    for text in [
        crate::codec::json::encode(&marked),
        crate::codec::xml::encode(&marked),
    ] {
        let error = text.unwrap_err();
        assert_eq!(error.message, "an item has no tag that KMIP allows");
    }
}

#[test]
fn a_limit_of_0_is_its_default() {
    let limits = Limits {
        max_message_size: 0,
        max_depth: 0,
        max_message_items: 0,
    };
    assert_eq!(limits.size(), Limits::default().max_message_size);
    let mut item = Ttlv::structure(Tag::Attributes, vec![]);
    for _ in 1..Limits::default().max_depth {
        item = Ttlv::structure(Tag::Attributes, vec![item]);
    }
    let deepest = encode(&item).unwrap();
    assert_eq!(decode_with(&deepest, &limits).unwrap(), item);
    let deeper = bytes(&[
        &header(Tag::Attributes, ItemType::Structure, deepest.len() as u32),
        &deepest,
    ]);
    assert_eq!(
        decode_with(&deeper, &limits).unwrap_err().kind,
        DecodeErrorKind::TooDeep
    );
    let header = deepest.first_chunk().unwrap();
    assert_eq!(message_length(header, &limits), Ok(deepest.len()));
}

/// `count` items in structures of one item each, as deep as the limits allow:
/// what costs most memory for each byte.
fn chains(count: usize) -> Vec<u8> {
    let structure = |inside: usize| {
        let length = u32::try_from(inside * HEADER_LEN).unwrap();
        header(Tag::Attributes, ItemType::Structure, length)
    };
    let deepest = Limits::default().max_depth - 1;
    let mut out = structure(count - 1);
    for start in (1..count).step_by(deepest) {
        let chain = (count - start).min(deepest);
        out.extend((0..chain).rev().flat_map(structure));
    }
    out
}

#[test]
fn a_message_has_as_many_items_as_the_limits_allow() {
    let encoded = chains(100);
    let within = |items| Limits {
        max_message_items: items,
        ..Limits::default()
    };
    assert!(decode_with(&encoded, &within(100)).is_ok());
    let error = decode_with(&encoded, &within(99)).unwrap_err();
    assert_eq!(error.kind, DecodeErrorKind::TooManyItems);
    assert_eq!(error.offset, 99 * HEADER_LEN);

    // The default, which a larger message size raises.
    let most = Limits::default().items();
    assert_eq!(most, 262_144);
    let more = chains(most + 1);
    let error = decode_with(&more, &Limits::default()).unwrap_err();
    assert_eq!(error.kind, DecodeErrorKind::TooManyItems);
    let larger = Limits {
        max_message_size: 64 << 20,
        ..Limits::default()
    };
    assert_eq!(larger.items(), 1 << 20);
    assert!(decode_with(&more, &larger).is_ok());
    // What is in memory already has none.
    assert!(decode(&more).is_ok());
}

#[test]
fn the_costliest_message_the_default_allows_takes_little_memory() {
    fn cost(item: &Ttlv) -> usize {
        let Value::Structure(children) = &item.value else {
            return 0;
        };
        children.capacity() * size_of::<Ttlv>() + children.iter().map(cost).sum::<usize>()
    }
    let tree = decode_with(&chains(Limits::default().items()), &Limits::default()).unwrap();
    let cost = cost(&tree);
    assert!(cost < 48 << 20, "{cost} bytes");
}

#[test]
fn what_is_in_memory_is_read_whatever_its_size() {
    let more = Limits::default().max_message_size + 1;
    let item = Ttlv::new(Tag::Data, Value::ByteString(vec![7; more]));
    let encoded = encode(&item).unwrap();
    assert!(decode(&encoded).unwrap() == item);
    for limits in [
        Limits::default(),
        Limits {
            max_message_size: 0,
            ..Limits::default()
        },
    ] {
        let error = decode_with(&encoded, &limits).unwrap_err();
        assert_eq!(error.kind, DecodeErrorKind::TooLarge);
    }
}

#[test]
fn message_length_reads_the_header() {
    let message = encode(&Ttlv::structure(
        Tag::RequestMessage,
        vec![Ttlv::new(TAG, Value::Integer(1))],
    ))
    .unwrap();
    let header: [u8; HEADER_LEN] = message[..HEADER_LEN].try_into().unwrap();
    assert_eq!(
        message_length(&header, &Limits::default()).unwrap(),
        message.len()
    );

    let not_structure: [u8; HEADER_LEN] = integer_item()[..HEADER_LEN].try_into().unwrap();
    assert_eq!(
        message_length(&not_structure, &Limits::default())
            .unwrap_err()
            .kind,
        DecodeErrorKind::NotAStructure
    );
    let tiny = Limits {
        max_message_size: 8,
        ..Limits::default()
    };
    assert_eq!(
        message_length(&header, &tiny).unwrap_err().kind,
        DecodeErrorKind::TooLarge
    );
}

// --- Robustness ------------------------------------------------------------------

/// Small deterministic pseudo-random generator (xorshift64), so the test needs
/// no dependency and always checks the same inputs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn malformed_input_never_panics() {
    let valid = encode(&Ttlv::structure(
        Tag::RequestMessage,
        vec![
            Ttlv::new(Tag::Name, Value::TextString("payments".into())),
            Ttlv::structure(
                Tag::Attributes,
                vec![Ttlv::new(TAG, Value::BigInteger(vec![1, 2, 3]))],
            ),
        ],
    ))
    .unwrap();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        // Corrupt a few bytes of a valid message, and sometimes cut it short.
        let mut input = valid.clone();
        for _ in 0..(rng.next() % 4 + 1) {
            let at = usize::try_from(rng.next() % input.len() as u64).unwrap();
            input[at] = rng.next().to_le_bytes()[0];
        }
        if rng.next().is_multiple_of(4) {
            input.truncate(usize::try_from(rng.next() % input.len() as u64).unwrap());
        }
        if let Ok(item) = decode(&input) {
            // Whatever decodes must re-encode to a decodable message.
            assert_eq!(decode(&encode(&item).unwrap()).unwrap(), item);
        }
    }
}

use super::*;
use crate::codec::{Naming, xml};
use crate::spec::Enumeration;
use crate::ttlv::Limits;

/// Invariants every generated vendor must satisfy.
pub(crate) fn check_vendor(vendor: &'static Vendor) {
    assert!(!vendor.product.is_empty());
    for entry in vendor.tags {
        let tag = entry.id();
        assert!(tag.is_extension(), "{}: not an extension tag", entry.name);
        assert_eq!(tag.known(), None);
        assert_eq!(vendor.tag(tag), Some(entry));
        if !entry.wire_name.is_empty() {
            assert_eq!(vendor.tag_named(entry.wire_name), Some(entry));
            assert_eq!(Tag::from_wire_name(entry.wire_name), None);
        }
    }
    for entry in vendor.values {
        if entry.tags.is_empty() {
            // Of an enumeration of its own, which has the name of its tag.
            let tag = vendor.tags.iter().find(|tag| tag.name == entry.enumeration);
            let tag = tag.unwrap_or_else(|| panic!("{}: no tag", entry.name));
            assert_eq!(tag.item_type, ItemType::Enumeration);
            assert_eq!(vendor.value_of(tag.id(), entry.value), Some(entry));
        }
        for tag in entry.tags {
            assert_eq!(vendor.value(*tag, entry.value), Some(entry));
            if !entry.wire_name.is_empty() {
                assert_eq!(vendor.value_named(*tag, entry.wire_name), Some(entry));
            }
            assert_eq!(vendor.value_named(*tag, ""), None);
        }
    }
}

const fn life(since: ProductVersion, since_is: Since, until: Option<ProductVersion>) -> Life {
    Life {
        since,
        since_is,
        until,
    }
}

#[test]
fn a_version_has_an_item_unless_the_tables_know_otherwise() {
    let v = ProductVersion::new;
    let introduced = life(v(5, 0, 0), Since::Introduced, Some(v(5, 9, 0)));
    assert!(!introduced.includes(v(4, 99, 0)));
    assert!(introduced.includes(v(5, 0, 0)));
    assert!(introduced.includes(v(5, 9, 0)));
    assert!(!introduced.includes(v(5, 9, 1)));

    // Seen in 5.0.0, the oldest version checked: nothing says 4.x lacks it.
    let verified = life(v(5, 0, 0), Since::Verified, None);
    assert!(verified.includes(v(4, 0, 0)));
    assert!(verified.includes(v(99, 0, 0)));
    assert_eq!(v(5, 30, 0).to_string(), "5.30.0");
}

// A vendor made for these tests: its tag has the number of Cosmian's, for
// another thing, as two vendors may.
static TAGS: [TagEntry; 1] = [TagEntry {
    value: *crate::spec::EXTENSION_TAGS.start() + 1,
    name: "Tenant",
    wire_name: "Tenant",
    item_type: ItemType::TextString,
    life: life(ProductVersion::new(2, 0, 0), Since::Introduced, None),
}];
static VALUES: [ValueEntry; 2] = [
    ValueEntry {
        enumeration: "Recommended Curve",
        tags: &[Tag::RecommendedCurve],
        value: 0x8000_0001,
        name: "Example Curve",
        wire_name: "ExampleCurve",
        life: life(
            ProductVersion::new(1, 0, 0),
            Since::Introduced,
            Some(ProductVersion::new(1, 5, 0)),
        ),
    },
    ValueEntry {
        enumeration: "Cryptographic Usage Mask",
        tags: &[Tag::CryptographicUsageMask],
        value: 0x0100_0000,
        name: "Tokenize",
        wire_name: "Tokenize",
        life: life(ProductVersion::new(2, 0, 0), Since::Introduced, None),
    },
];
pub(crate) static EXAMPLE: Vendor = Vendor {
    product: "Example KMS",
    tags: &TAGS,
    values: &VALUES,
};

#[test]
#[allow(clippy::useless_conversion)] // it is what is tested: a program of 1.5 may write it
fn the_same_number_means_what_each_vendor_says() {
    check_vendor(&EXAMPLE);
    let tag = cosmian::Tag::CertificateAttributes.id();
    assert_eq!(EXAMPLE.tag(tag).map(|entry| entry.name), Some("Tenant"));
    assert_eq!(
        cosmian::VENDOR.tag(tag).map(|entry| entry.name),
        Some("Certificate Attributes")
    );
    assert_eq!(
        EXAMPLE
            .value(Tag::RecommendedCurve.into(), 0x8000_0001)
            .map(|e| e.name),
        Some("Example Curve")
    );
    assert_eq!(
        cosmian::RecommendedCurve::from_value(0x8000_0001),
        Some(cosmian::RecommendedCurve::CurveEd25519)
    );
    // A value belongs to the enumeration of the tag it travels in.
    assert_eq!(EXAMPLE.value(Tag::BlockCipherMode, 0x8000_0001), None);
}

#[test]
fn a_product_names_what_its_version_does_not_have() {
    let message = |curve: u32| {
        Ttlv::structure(
            Tag::RequestPayload,
            vec![
                Ttlv::new(TAGS[0].id(), Value::TextString("a".into())),
                Ttlv::new(Tag::RecommendedCurve, Value::Enumeration(curve)),
            ],
        )
    };
    let at = |major, minor| Product::at(&EXAMPLE, ProductVersion::new(major, minor, 0));
    assert_eq!(at(1, 0).missing_in(&message(1)), Some("Tenant"));
    assert_eq!(
        at(2, 0).missing_in(&message(0x8000_0001)),
        Some("Example Curve")
    );
    assert_eq!(at(2, 0).missing_in(&message(1)), None);
    // A number the vendor's tables do not have is not judged.
    assert_eq!(at(2, 0).missing_in(&message(0x8000_0099)), None);
    // Without a version, nothing is.
    assert_eq!(
        Product::from(&EXAMPLE).missing_in(&message(0x8000_0001)),
        None
    );
}

#[test]
fn vendor_items_are_read_by_the_vendor_that_is_named() {
    use cosmian::Extensions;

    let subject = Ttlv::new(
        Tag::CertificateSubjectCn,
        Value::TextString("kmipkit".into()),
    );
    let fields = [
        Ttlv::new(Tag::UniqueIdentifier, Value::TextString("1".into())),
        cosmian::Tag::CertificateAttributes.structure(vec![subject.clone()]),
    ];
    assert_eq!(fields.extension_items().len(), 1);
    assert_eq!(
        fields.cosmian_certificate_attributes().unwrap(),
        Some(&[subject][..])
    );
    assert_eq!(fields[..1].cosmian_certificate_attributes().unwrap(), None);

    // The other vendor uses that number for a text.
    let theirs = [Ttlv::new(TAGS[0].id(), Value::TextString("a".into()))];
    assert!(matches!(
        theirs.cosmian_certificate_attributes(),
        Err(protocol::Error::WrongType { .. })
    ));
    assert_eq!(
        read::text(&theirs[..], TAGS[0].id()).unwrap().as_deref(),
        Some("a")
    );
}

#[test]
fn vendor_values_go_where_the_standard_ones_do() {
    use crate::protocol::Enumerated;
    use crate::protocol::attributes::WithAttributes;
    use crate::spec;

    let curve = cosmian::RecommendedCurve::CurveEd448;
    let sent: Enumerated<spec::RecommendedCurve> = curve.into();
    assert_eq!(sent, Enumerated::Unknown(0x8000_0002));
    assert_eq!(cosmian::RecommendedCurve::read(sent), Some(curve));
    assert_eq!(
        cosmian::RecommendedCurve::read(spec::RecommendedCurve::P256),
        None
    );
    assert_eq!(curve.entry().wire_name, "CURVEED448");

    // As an attribute; and an enumeration for which KMIP defines no values
    // is a number.
    let algorithm = cosmian::CryptographicAlgorithm::Covercrypt;
    let attributes = Vec::new()
        .cryptographic_algorithm(algorithm)
        .opaque_data_type(cosmian::OpaqueDataType::Vendor);
    assert_eq!(
        attributes,
        [
            Attribute::CryptographicAlgorithm(Enumerated::Unknown(algorithm.value())),
            Attribute::OpaqueDataType(0x8012_3456)
        ]
    );
    assert!(generated::ALL.contains(&&cosmian::VENDOR));
}

/// A bit of a vendor in a mask: written and read by name, and judged like
/// its values.
#[test]
fn a_mask_has_the_bits_of_a_vendor() {
    use crate::spec::{CryptographicUsageMask, Mask};

    let bits = CryptographicUsageMask::ENCRYPT.bits() | VALUES[1].value;
    let mask = |bits: u32| Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits as i32));
    let mut names = Naming {
        vendors: vec![&EXAMPLE],
        vendor_names: true,
        ..Naming::default()
    };
    let limits = Limits::default();
    let text = xml::encode_naming(&mask(bits), &names).unwrap();
    assert!(text.contains("\"Encrypt Tokenize\""), "{text}");
    assert_eq!(
        xml::decode_naming(&text, &limits, &names).unwrap(),
        mask(bits)
    );
    names.vendor_names = false;
    let text = xml::encode_naming(&mask(bits), &names).unwrap();
    assert!(text.contains("\"Encrypt 0x01000000\""), "{text}");

    let at = |major| Product::at(&EXAMPLE, ProductVersion::new(major, 0, 0));
    assert_eq!(at(1).missing_in(&mask(bits)), Some("Tokenize"));
    assert_eq!(at(2).missing_in(&mask(bits)), None);
    assert_eq!(at(1).missing_in(&mask(4)), None);
}

/// A name of seven characters that starts with `x` is not a tag in
/// hexadecimal unless the others are digits of one.
#[test]
fn a_name_that_starts_with_x_is_read() {
    static TAGS: [TagEntry; 1] = [TagEntry {
        value: *crate::spec::EXTENSION_TAGS.start() + 1,
        name: "X509 Key",
        wire_name: "X509Key",
        item_type: ItemType::TextString,
        life: life(ProductVersion::new(1, 0, 0), Since::Introduced, None),
    }];
    static VENDOR: Vendor = Vendor {
        product: "X KMS",
        tags: &TAGS,
        values: &[],
    };
    let names = Naming {
        vendors: vec![&VENDOR],
        ..Naming::default()
    };
    let text = r#"<X509Key type="TextString" value="k"/>"#;
    let read = xml::decode_naming(text, &Limits::default(), &names).unwrap();
    assert_eq!(read.tag, TAGS[0].id());
}

/// What the tables are generated from is read at run time too, as the same.
#[cfg(feature = "profile-files")]
#[test]
fn the_file_of_a_vendor_the_library_has_is_that_vendor() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendors");
    let mut read = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path().join("vendor.yaml");
        if path.is_file() {
            let vendor = super::load_file(&path).unwrap();
            assert!(ALL.iter().any(|known| std::ptr::eq(*known, vendor)));
            read += 1;
        }
    }
    assert_eq!(read, ALL.len());
}

/// Each file of the folder is wrong in what its last lines say, one by one, and in
/// nothing else: the line and the column, the key and how the text begins.
#[cfg(feature = "profile-files")]
#[test]
fn a_wrong_file_is_told_all_that_is_wrong() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vendors/wrong");
    let mut files = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let first = super::check(&text).unwrap_err();
        let told: Vec<String> = (std::iter::once(&first).chain(&first.others))
            .map(|one| format!("{}:{} {}: {}", one.line, one.column, one.key, one.message))
            .collect();
        let expected: Vec<&str> = (text.lines())
            .filter_map(|line| line.strip_prefix("#! "))
            .collect();
        let same = (told.iter().zip(&expected)).all(|(told, start)| told.starts_with(start));
        assert!(
            same && told.len() == expected.len(),
            "{}:\n{}",
            path.display(),
            told.join("\n")
        );
        files += 1;
    }
    assert!(files >= 28, "{files}");
}

/// A file of KMIPKit 1.5.0, which has no `format`, is loaded as it was: its keys, what
/// it asked and what it did not.
#[cfg(feature = "profile-files")]
#[test]
fn a_file_of_1_5_0_is_loaded() {
    let old = r#"
product: "Old \"KMS\""
source: a manual
since: "2.1.0"
since_is: verified
tags:
  source: page 12
  rows:
    - { value: "54A001", name: 1st Rack, wire_name: Rack, type: Integer, note: seen }
    - { value: "54A002", name: Room, type: Structure, since: "2.2.0", since_is: introduced }
    - { value: "54A003", name: State, wire_name: "", type: Enumeration, until: "" }
attributes:
  vendor_identification: old
  source: page 14
  rows:
    - { attribute_name: tier, name: Tier, type: Integer, client: sets, note: "gold [or] silver" }
"#;
    // The files that were in the repository then, as they were.
    let folder =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vendors/of-1-5");
    let cosmian = super::load_file(folder.join("cosmian.yaml")).unwrap();
    assert!(std::ptr::eq(cosmian, &super::cosmian::VENDOR));
    let acme = super::load_file(folder.join("acme.yaml")).unwrap();
    assert_eq!((acme.tags.len(), acme.values.len()), (1, 4));

    let vendor = super::load_str(old).unwrap();
    assert_eq!(vendor.product, "Old \"KMS\"");
    assert_eq!(vendor.tag_named("Rack").unwrap().name, "1st Rack");
    let at = |major, minor| Product::at(vendor, ProductVersion::new(major, minor, 0));
    let room = Ttlv::structure(vendor.tags[1].id(), Vec::new());
    assert_eq!(at(2, 1).missing_in(&room), Some("Room"));
    assert_eq!(at(2, 2).missing_in(&room), None);

    // What 1.5.0 required is still required of it, and how to go on is said.
    let refused = super::load_str(&old.replace("  source: page 12\n", "")).unwrap_err();
    assert!(refused.to_string().contains("(`source`)"), "{refused}");
    let last = refused.others.last().unwrap();
    assert!(
        last.key == "format" && last.message.contains("format: 1"),
        "{refused}"
    );
    // It is not for the repository as it is.
    assert!(
        super::check(old)
            .unwrap_err()
            .to_string()
            .contains("`website` now")
    );
}

/// The values of a tag of the vendor's own, whose enumeration has its name.
#[cfg(feature = "profile-files")]
#[test]
fn a_vendor_has_enumerations_of_its_own() {
    let text = r#"
format: 1
product: Colour KMS
tags:
  rows:
    - { value: "54A001", name: Rack Color, wire_name: RackColor, type: Enumeration }
    - { value: "54A002", name: Door Color, wire_name: DoorColor, type: Enumeration }
    - { value: "54A003", name: tags, wire_name: DarkBlue, type: Enumeration }
enumerations:
  tags:
    rows:
      - { value: "80000001", name: Dark Blue, wire_name: DarkBlue }
  Rack Color:
    rows:
      - { value: "80000001", name: Dark Red, wire_name: DarkRed, since: "2.0.0" }
"#;
    let vendor = super::load_str(text).unwrap();
    check_vendor(vendor);
    let (rack, door) = (vendor.tags[0].id(), vendor.tags[1].id());
    assert_eq!(vendor.value_of(rack, 0x8000_0001).unwrap().name, "Dark Red");
    assert_eq!(vendor.value_of(door, 0x8000_0001), None);
    let names = Naming {
        vendors: vec![vendor],
        vendor_names: true,
        ..Naming::default()
    };
    let item = Ttlv::new(rack, Value::Enumeration(0x8000_0001));
    let text = xml::encode_naming(&item, &names).unwrap();
    assert!(text.contains(r#"value="DarkRed""#), "{text}");
    let read = xml::decode_naming(&text, &Limits::default(), &names).unwrap();
    assert_eq!(read, item);
    let old = Product::at(vendor, ProductVersion::new(1, 9, 0));
    assert_eq!(old.missing_in(&item), Some("Dark Red"));
}

//! Unit tests of the XML and JSON codecs. Tag literals are allowed here: they
//! are test data in the wire format.

mod values {
    use crate::codec::*;
    use crate::ttlv::{Limits, Ttlv};

    const NONE: Naming = Naming {
        vendors: Vec::new(),
        vendor_names: false,
        hexadecimal_enumerations: false,
        hexadecimal_tags: false,
        mask_numbers: false,
        hexadecimal_numbers: false,
        hexadecimal_date_times: false,
        structure_types: false,
        xml_namespace: false,
        strict_reading: false,
    };
    use crate::spec::{ItemType, Tag};
    use crate::ttlv::{TagId, Value};

    #[test]
    fn tags_parse_from_names_and_hex() {
        assert_eq!(
            parse_tag("ActivationDate", &NONE),
            Ok(Tag::ActivationDate.into())
        );
        assert_eq!(parse_tag("0x420001", &NONE), Ok(Tag::ActivationDate.into()));
        assert_eq!(parse_tag("0x540001", &NONE).map(TagId::raw), Ok(0x54_0001));
        assert!(parse_tag("0x000001", &NONE).is_err(), "unused range");
        assert!(parse_tag("0x4200011", &NONE).is_err(), "seven digits");
        assert!(parse_tag("NoSuchTag", &NONE).is_err());
    }

    #[test]
    fn writes_enumerations_in_hexadecimal_on_request() {
        let hexadecimal = Naming {
            hexadecimal_enumerations: true,
            ..Naming::default()
        };
        let algorithm = TagId::from(Tag::HashingAlgorithm);
        let sha256 = Value::Enumeration(6);
        let placeholder = TagId::from(Tag::UniqueIdentifier);
        for syntax in [Syntax::Json, Syntax::Xml] {
            // By name unless asked: the default is the form of KMIP's own
            // examples.
            assert_eq!(
                value_text(algorithm, &sha256, syntax, &NONE, None),
                "SHA_256"
            );
            let text = value_text(algorithm, &sha256, syntax, &hexadecimal, None);
            assert_eq!(text, "0x00000006");
            // Both forms read the same, with or without the option.
            for naming in [&NONE, &hexadecimal] {
                let read =
                    |text| value_from_text(algorithm, ItemType::Enumeration, text, syntax, naming);
                assert_eq!(read("0x00000006"), Ok(sha256.clone()));
                assert_eq!(read("SHA_256"), Ok(sha256.clone()));
            }
            // The enumeration a Unique Identifier can be, too.
            let first = Value::Enumeration(1);
            assert_eq!(
                value_text(placeholder, &first, syntax, &NONE, None),
                "IDPlaceholder"
            );
            assert_eq!(
                value_text(placeholder, &first, syntax, &hexadecimal, None),
                "0x00000001"
            );
        }
        // Nothing else changes: a mask is not an enumeration.
        let mask = TagId::from(Tag::CryptographicUsageMask);
        assert_eq!(
            value_text(mask, &Value::Integer(0x0C), Syntax::Xml, &hexadecimal, None),
            value_text(mask, &Value::Integer(0x0C), Syntax::Xml, &NONE, None)
        );
    }

    #[test]
    fn enumeration_names_are_read_with_or_without_underscores_and_in_any_case() {
        let tag = TagId::from(Tag::HashingAlgorithm);
        let read = |text| value_from_text(tag, ItemType::Enumeration, text, Syntax::Json, &NONE);
        let sha256 = read("SHA_256").unwrap();
        assert_eq!(
            value_text(tag, &sha256, Syntax::Json, &NONE, None),
            "SHA_256"
        );
        // As Cosmian KMS writes it.
        assert_eq!(read("SHA256"), Ok(sha256.clone()));
        assert_eq!(read("S_H_A256"), Ok(sha256.clone()));
        assert_eq!(read("sha256"), Ok(sha256));
        // What a vendor gives a name to is its own first.
        let reason = TagId::from(Tag::RevocationReasonCode);
        let reason_named = |text, naming: &Naming| {
            value_from_text(reason, ItemType::Enumeration, text, Syntax::Json, naming)
        };
        let cosmian = Naming {
            vendors: vec![&crate::vendors::cosmian::VENDOR],
            ..Naming::default()
        };
        assert_eq!(
            reason_named("AACompromise", &cosmian),
            Ok(Value::Enumeration(10))
        );
        assert_eq!(
            reason_named("AaCompromise", &NONE),
            Ok(Value::Enumeration(10))
        );
        let its = Value::Enumeration(0x8000_0003);
        assert_eq!(reason_named("AaCompromise", &cosmian), Ok(its));
        assert!(read("SHA-256").is_err());
    }

    /// As Cosmian KMS writes those of the subject and the issuer of a certificate.
    #[test]
    fn tag_names_are_read_with_or_without_underscores_and_in_any_case() {
        let strict = Naming {
            strict_reading: true,
            ..Naming::default()
        };
        let limits = Limits::default();
        let cn = Ttlv::new(Tag::CertificateSubjectCn, Value::TextString("a".into()));
        let right = r#"{"tag":"CertificateSubjectCN","type":"TextString","value":"a"}"#;
        assert_eq!(json::encode(&cn).unwrap(), right);
        assert_eq!(json::decode_naming(right, &limits, &strict).unwrap(), cn);
        let number = tag_hex(Tag::CertificateSubjectCn.into());
        for text in [
            right.replace("CN", "Cn"),
            right.replace("CN", "_cn"),
            format!(
                r#"{{"tag":"{number}","name":"CertificateSubjectCn","type":"TextString","value":"a"}}"#
            ),
        ] {
            assert_eq!(json::decode(&text).unwrap(), cn, "{text}");
            assert!(
                json::decode_naming(&text, &limits, &strict).is_err(),
                "{text}"
            );
        }
        for text in [
            r#"<CertificateSubjectCn type="TextString" value="a"/>"#,
            r#"<TTLV name="CertificateSubjectCn" type="TextString" value="a"/>"#,
        ] {
            assert_eq!(xml::decode(text).unwrap(), cn, "{text}");
            assert!(
                xml::decode_naming(text, &limits, &strict).is_err(),
                "{text}"
            );
        }
        // The name of another tag, and one that a vendor gives to its own.
        let beside = |tag, name| check_name(TagId::new(tag).unwrap(), "0x", name, &NONE);
        assert!(beside(0x42_0001, "CertificateSubjectCn").is_err());
        assert_eq!(beside(0x54_0001, "CertificateSubjectCn"), Ok(()));
        assert!(parse_tag("CertificateSubject", &NONE).is_err());
        assert!(parse_tag("Certificate-Subject-CN", &NONE).is_err());
    }

    #[test]
    fn masks_use_names_and_keep_unknown_bits() {
        let tag = TagId::from(Tag::CryptographicUsageMask);
        let value = value_from_text(
            tag,
            ItemType::Integer,
            "Encrypt Decrypt",
            Syntax::Xml,
            &NONE,
        )
        .unwrap();
        assert_eq!(value, Value::Integer(0x0C));
        assert_eq!(
            value_text(tag, &value, Syntax::Xml, &NONE, None),
            "Encrypt Decrypt"
        );
        assert_eq!(
            value_text(tag, &value, Syntax::Json, &NONE, None),
            "Encrypt|Decrypt"
        );

        let odd = Value::Integer(0x8000_0004u32 as i32);
        let text = value_text(tag, &odd, Syntax::Json, &NONE, None);
        assert_eq!(text, "Encrypt|0x80000000");
        assert_eq!(
            value_from_text(tag, ItemType::Integer, &text, Syntax::Json, &NONE),
            Ok(odd)
        );

        assert_eq!(
            value_text(tag, &Value::Integer(0), Syntax::Xml, &NONE, None),
            "0"
        );
        // No name at all is not a mask without bits.
        for empty in ["", "  ", "||"] {
            let read = value_from_text(tag, ItemType::Integer, empty, Syntax::Json, &NONE);
            assert!(read.is_err(), "{empty:?}");
        }
    }

    #[test]
    fn masks_are_written_by_name_unless_told() {
        let tag = TagId::from(Tag::CryptographicUsageMask);
        let value = Value::Integer(0x0C);
        let none = NONE;
        let numbers = Naming {
            mask_numbers: true,
            ..Naming::default()
        };
        for (syntax, names) in [
            (Syntax::Json, "Encrypt|Decrypt"),
            (Syntax::Xml, "Encrypt Decrypt"),
        ] {
            assert_eq!(value_text(tag, &value, syntax, &none, None), names);
            assert_eq!(value_text(tag, &value, syntax, &numbers, None), "12");
            // Reading accepts both forms, whatever the naming says.
            for naming in [&none, &numbers] {
                for text in [names, "12", "0x0000000C"] {
                    assert_eq!(
                        value_from_text(tag, ItemType::Integer, text, syntax, naming),
                        Ok(value.clone()),
                        "{text}"
                    );
                }
            }
        }
        // An Integer that is not a mask is a number either way.
        let length = TagId::from(Tag::CryptographicLength);
        let plain = Value::Integer(256);
        assert_eq!(value_text(length, &plain, Syntax::Json, &none, None), "256");
    }

    #[test]
    fn strict_reading_reads_only_the_forms_of_the_profiles() {
        let none = NONE;
        let strict = Naming {
            strict_reading: true,
            ..Naming::default()
        };
        let algorithm = TagId::from(Tag::HashingAlgorithm);
        let length = TagId::from(Tag::CryptographicLength);
        let mask = TagId::from(Tag::CryptographicUsageMask);
        let generator = TagId::from(Tag::MaskGenerator);
        let read = |tag, ty, text, naming| value_from_text(tag, ty, text, Syntax::Json, naming);
        // What the Profiles define: read both ways.
        for naming in [&none, &strict] {
            assert_eq!(
                read(algorithm, ItemType::Enumeration, "SHA_256", naming),
                Ok(Value::Enumeration(6))
            );
            // As its test cases write it, and as its table does.
            for name in ["MGF1", "MFG1"] {
                assert_eq!(
                    read(generator, ItemType::Enumeration, name, naming),
                    Ok(Value::Enumeration(1))
                );
            }
            assert_eq!(
                read(length, ItemType::Integer, "0x00000100", naming),
                Ok(Value::Integer(256))
            );
            assert_eq!(
                read(mask, ItemType::Integer, "Encrypt|Decrypt", naming),
                Ok(Value::Integer(0x0C))
            );
        }
        // What they do not: read leniently only.
        assert_eq!(
            read(algorithm, ItemType::Enumeration, "SHA256", &none),
            Ok(Value::Enumeration(6))
        );
        assert!(read(algorithm, ItemType::Enumeration, "SHA256", &strict).is_err());
        assert_eq!(
            read(length, ItemType::Integer, "0x100", &none),
            Ok(Value::Integer(256))
        );
        assert!(read(length, ItemType::Integer, "0x100", &strict).is_err());
    }

    #[test]
    fn pkcs11_names_are_read_and_never_written() {
        let strict = Naming {
            strict_reading: true,
            ..Naming::default()
        };
        let function = TagId::from(Tag::Pkcs11Function);
        let return_code = TagId::from(Tag::Pkcs11ReturnCode);
        for (tag, name, value) in [
            (function, "C_Initialize", 1),
            (function, "C_MessageVerifyFinal", 92),
            (return_code, "OK", 0),
            (return_code, "SESSION_HANDLE_INVALID", 0xB3),
        ] {
            let number = format!("0x{value:08X}");
            for syntax in [Syntax::Json, Syntax::Xml] {
                for naming in [&NONE, &strict] {
                    let read =
                        |text| value_from_text(tag, ItemType::Enumeration, text, syntax, naming);
                    assert_eq!(read(name), Ok(Value::Enumeration(value)));
                    assert_eq!(read(&number), Ok(Value::Enumeration(value)));
                    assert!(read("CKR_OK").is_err());
                }
                let written = value_text(tag, &Value::Enumeration(value), syntax, &NONE, None);
                assert_eq!(written, number);
            }
        }
        // A vendor's come first: what is written with them is read back.
        static OWN: Vendor = Vendor {
            values: &[crate::vendors::ValueEntry {
                enumeration: "PKCS#11 Return Code",
                tags: &[Tag::Pkcs11ReturnCode],
                value: 0x8000_0001,
                name: "OK",
                wire_name: "OK",
                ..crate::vendors::cosmian::VENDOR.values[0]
            }],
            ..crate::vendors::cosmian::VENDOR
        };
        let own = Naming {
            vendors: vec![&OWN],
            vendor_names: true,
            ..Naming::default()
        };
        let value = Value::Enumeration(0x8000_0001);
        let written = value_text(return_code, &value, Syntax::Xml, &own, None);
        assert_eq!(written, "OK");
        let of_vendor = Syntax::Xml;
        let read = value_from_text(return_code, ItemType::Enumeration, "OK", of_vendor, &own);
        assert_eq!(read, Ok(value));
        // A program that asks for the name has it.
        let name = crate::spec::value_name(Tag::Pkcs11Function, 1);
        assert_eq!(name, Some("C_Initialize"));
    }

    #[test]
    fn enumerations_fall_back_to_hex() {
        let tag = TagId::from(Tag::ObjectType);
        assert_eq!(enumeration_text(tag, 2, &NONE, None), "SymmetricKey");
        assert_eq!(
            enumeration_text(tag, 0x8000_0001, &NONE, None),
            "0x80000001"
        );
        let vendor = TagId::new(0x54_0001).unwrap();
        assert_eq!(enumeration_text(vendor, 2, &NONE, None), "0x00000002");
        assert!(
            value_from_text(
                vendor,
                ItemType::Enumeration,
                "SymmetricKey",
                Syntax::Xml,
                &NONE
            )
            .is_err()
        );
        assert_eq!(
            value_from_text(
                vendor,
                ItemType::Enumeration,
                "0x00000002",
                Syntax::Xml,
                &NONE
            ),
            Ok(Value::Enumeration(2))
        );
    }

    #[test]
    fn big_integers_are_sign_extended() {
        assert_eq!(sign_extended(&[0x01]), [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            sign_extended(&[0x80]),
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x80]
        );
        assert_eq!(sign_extended(&[]), [0; 8]);
        assert_eq!(sign_extended(&[1; 8]), [1; 8]);
    }

    #[test]
    fn invalid_text_is_rejected() {
        let tag = TagId::from(Tag::CryptographicLength);
        for (ty, text) in [
            (ItemType::Integer, "12x"),
            (ItemType::Integer, "0x123456789"),
            (ItemType::LongInteger, "1.5"),
            (ItemType::BigInteger, "abc"),
            (ItemType::Boolean, "yes"),
            (ItemType::ByteString, "0x00"),
            (ItemType::DateTime, "2001-01-01T00:00:00"),
            (ItemType::Interval, "-1"),
            (ItemType::Structure, ""),
        ] {
            assert!(
                value_from_text(tag, ty, text, Syntax::Xml, &NONE).is_err(),
                "{ty:?} {text:?}"
            );
        }
    }
}

mod xml {
    use crate::codec::xml::*;
    use crate::spec::Tag;
    use crate::ttlv::{Limits, TagId, Ttlv, Value};

    fn sample() -> Ttlv {
        Ttlv::structure(
            Tag::RequestMessage,
            vec![
                Ttlv::structure(
                    Tag::ProtocolVersion,
                    vec![
                        Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
                        Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(1)),
                    ],
                ),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x0C)),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(0x3A50_5520)),
                Ttlv::new(Tag::Modulus, Value::BigInteger(vec![0xFF; 8])),
                Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![0xDE, 0xAD])),
                Ttlv::new(Tag::Name, Value::TextString("a<b & \"c\"\n".into())),
                Ttlv::new(TagId::new(0x54_0001).unwrap(), Value::Enumeration(7)),
                Ttlv::structure(TagId::new(0x54_0002).unwrap(), vec![]),
            ],
        )
    }

    #[test]
    fn encodes_readably() {
        let expected = "\
<RequestMessage>
  <ProtocolVersion>
    <ProtocolVersionMajor type=\"Integer\" value=\"2\"/>
    <ProtocolVersionMinor type=\"Integer\" value=\"1\"/>
  </ProtocolVersion>
  <CryptographicUsageMask type=\"Integer\" value=\"Encrypt Decrypt\"/>
  <ActivationDate type=\"DateTime\" value=\"2001-01-01T10:00:00+00:00\"/>
  <Modulus type=\"BigInteger\" value=\"FFFFFFFFFFFFFFFF\"/>
  <KeyMaterial type=\"ByteString\" value=\"DEAD\"/>
  <Name type=\"TextString\" value=\"a&lt;b &amp; &quot;c&quot;&#xA;\"/>
  <TTLV tag=\"0x540001\" type=\"Enumeration\" value=\"0x00000007\"/>
  <TTLV tag=\"0x540002\"/>
</RequestMessage>
";
        assert_eq!(encode(&sample()).unwrap(), expected);
    }

    #[test]
    fn round_trips() {
        let item = sample();
        assert_eq!(decode(&encode(&item).unwrap()), Ok(item));
    }

    #[test]
    fn writes_the_namespace_the_types_and_hexadecimal_tags_on_request() {
        let item = Ttlv::structure(
            Tag::RequestMessage,
            vec![
                Ttlv::structure(Tag::BatchItem, vec![]),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x0C)),
            ],
        );
        let every = crate::codec::Naming {
            hexadecimal_tags: true,
            mask_numbers: true,
            structure_types: true,
            xml_namespace: true,
            ..Default::default()
        };
        let expected = "\
<TTLV xmlns=\"urn:oasis:tc:kmip:xmlns\" tag=\"0x420078\" type=\"Structure\">
  <TTLV tag=\"0x42000F\" type=\"Structure\"/>
  <TTLV tag=\"0x42002C\" type=\"Integer\" value=\"12\"/>
</TTLV>
";
        let text = encode_naming(&item, &every).unwrap();
        assert_eq!(text, expected);
        assert_eq!(decode(&text), Ok(item.clone()));
        let namespace = crate::codec::Naming {
            xml_namespace: true,
            ..Default::default()
        };
        let text = encode_naming(&item, &namespace).unwrap();
        assert!(text.starts_with("<RequestMessage xmlns=\"urn:oasis:tc:kmip:xmlns\">"));
        assert!(text.contains("value=\"Encrypt Decrypt\""));
        assert_eq!(decode(&text), Ok(item));
    }

    #[test]
    fn accepts_every_tag_form_and_the_namespace() {
        let text = r#"<RequestMessage xmlns="urn:oasis:tc:kmip:xmlns">
            <!-- a comment -->
            <x420001 type="DateTime" value="0x000000003A505520"/>
            <TTLV tag="0x420001" name="ActivationDate" type="DateTime" value="2001-01-01T20:00:00+10:00"/>
            <TTLV name="ActivationDate" type="DateTime" value="2001-01-01T10:00:00.999Z"/>
            <X540001 type="Integer" value="-1"/>
        </RequestMessage>"#;
        let item = decode(text).unwrap();
        let date = Ttlv::new(Tag::ActivationDate, Value::DateTime(0x3A50_5520));
        assert_eq!(item.children()[..3], [date.clone(), date.clone(), date]);
        assert_eq!(
            item.children()[3],
            Ttlv::new(TagId::new(0x54_0001).unwrap(), Value::Integer(-1))
        );
    }

    #[test]
    fn rejects_invalid_documents() {
        for (text, path) in [
            ("<NoSuchTag/>", "NoSuchTag"),
            ("<x000001/>", "x000001"),
            ("<Name type=\"TextString\"/>", "Name"),
            ("<Name type=\"Text\" value=\"\"/>", "Name"),
            ("<Name type=\"TextString\" value=\"\" extra=\"1\"/>", "Name"),
            ("<Name value=\"x\"/>", "Name"),
            ("<Name>text</Name>", "Name"),
            (
                "<Name type=\"TextString\" value=\"\"><Name/></Name>",
                "Name",
            ),
            ("<a:Name xmlns:a=\"urn:other\"/>", "Name"),
            ("<TTLV tag=\"0x420001\" name=\"Name\"/>", "TTLV"),
            (
                "<Name><ObjectType type=\"Enumeration\" value=\"Nope\"/></Name>",
                "Name/ObjectType",
            ),
        ] {
            let err = decode(text).unwrap_err();
            assert_eq!(err.path, path, "{text}: {err}");
        }
        assert!(decode("<Name").is_err());
        assert!(decode("<!DOCTYPE x [<!ENTITY e \"e\">]><Name/>").is_err());
    }

    #[test]
    fn enforces_limits() {
        let limits = Limits {
            max_message_size: 1024,
            max_depth: 2,
            ..Limits::default()
        };
        assert!(decode_with("<RequestMessage><BatchItem/></RequestMessage>", &limits).is_ok());
        let deep = "<RequestMessage><BatchItem><RequestPayload/></BatchItem></RequestMessage>";
        assert_eq!(
            decode_with(deep, &limits).unwrap_err().path,
            "RequestMessage/BatchItem/RequestPayload"
        );
        let big = format!("<Name type=\"TextString\" value=\"{}\"/>", "a".repeat(1024));
        assert!(decode_with(&big, &limits).is_err());
        // 0 is the default of each.
        let none = Limits {
            max_message_size: 0,
            max_depth: 0,
            max_message_items: 0,
        };
        assert!(decode_with(&big, &none).is_ok());

        let mut item = Ttlv::structure(Tag::RequestMessage, vec![]);
        for _ in 0..Limits::default().max_depth {
            item = Ttlv::structure(Tag::RequestMessage, vec![item]);
        }
        assert!(encode(&item).is_err());
    }

    #[test]
    fn rejects_unwritable_characters() {
        let item = Ttlv::new(Tag::Name, Value::TextString("\u{1}".into()));
        assert!(encode(&item).is_err());
    }
}

mod json {
    use crate::codec::Naming;
    use crate::codec::json::*;
    use crate::spec::Tag;
    use crate::ttlv::{Limits, TagId, Ttlv, Value};

    fn sample() -> Ttlv {
        Ttlv::structure(
            Tag::RequestMessage,
            vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x0C)),
                Ttlv::new(Tag::UsageLimitsTotal, Value::LongInteger(1 << 60)),
                Ttlv::new(Tag::UsageLimitsCount, Value::LongInteger(-5)),
                Ttlv::new(
                    Tag::Modulus,
                    Value::BigInteger(vec![0, 0, 0, 0, 0, 0, 0, 1]),
                ),
                Ttlv::new(Tag::Sensitive, Value::Boolean(true)),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(0x3A50_5520)),
                Ttlv::new(Tag::Name, Value::TextString("\"quoted\"\n".into())),
                Ttlv::new(TagId::new(0x54_0001).unwrap(), Value::Enumeration(7)),
                Ttlv::structure(TagId::new(0x54_0002).unwrap(), vec![]),
            ],
        )
    }

    #[test]
    fn encodes_compactly() {
        let expected = concat!(
            r#"{"tag":"RequestMessage","value":["#,
            r#"{"tag":"ProtocolVersionMajor","type":"Integer","value":2},"#,
            r#"{"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"},"#,
            r#"{"tag":"UsageLimitsTotal","type":"LongInteger","value":"0x1000000000000000"},"#,
            r#"{"tag":"UsageLimitsCount","type":"LongInteger","value":-5},"#,
            r#"{"tag":"Modulus","type":"BigInteger","value":"0x0000000000000001"},"#,
            r#"{"tag":"Sensitive","type":"Boolean","value":true},"#,
            r#"{"tag":"ActivationDate","type":"DateTime","value":"2001-01-01T10:00:00+00:00"},"#,
            r#"{"tag":"Name","type":"TextString","value":"\"quoted\"\n"},"#,
            r#"{"tag":"0x540001","type":"Enumeration","value":"0x00000007"},"#,
            r#"{"tag":"0x540002","value":[]}"#,
            "]}"
        );
        assert_eq!(encode(&sample()).unwrap(), expected);
    }

    #[test]
    fn round_trips() {
        let item = sample();
        assert_eq!(decode(&encode(&item).unwrap()), Ok(item));
    }

    #[test]
    fn every_form_of_the_profiles_is_written_on_request() {
        let item = Ttlv::structure(
            Tag::RequestMessage,
            vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x0C)),
                Ttlv::new(Tag::UsageLimitsCount, Value::LongInteger(5)),
                Ttlv::new(Tag::Sensitive, Value::Boolean(true)),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(0x3A50_5520)),
                Ttlv::new(Tag::ObjectType, Value::Enumeration(2)),
            ],
        );
        let every = Naming {
            hexadecimal_tags: true,
            mask_numbers: true,
            hexadecimal_numbers: true,
            hexadecimal_date_times: true,
            hexadecimal_enumerations: true,
            structure_types: true,
            ..Naming::default()
        };
        let expected = concat!(
            r#"{"tag":"0x420078","type":"Structure","value":["#,
            r#"{"tag":"0x42006A","type":"Integer","value":"0x00000002"},"#,
            r#"{"tag":"0x42002C","type":"Integer","value":"0x0000000C"},"#,
            r#"{"tag":"0x420096","type":"LongInteger","value":"0x0000000000000005"},"#,
            r#"{"tag":"0x420120","type":"Boolean","value":"0x0000000000000001"},"#,
            r#"{"tag":"0x420001","type":"DateTime","value":"0x000000003A505520"},"#,
            r#"{"tag":"0x420057","type":"Enumeration","value":"0x00000002"}"#,
            "]}"
        );
        let text = encode_naming(&item, &every).unwrap();
        assert_eq!(text, expected);
        // Any reader reads it, whatever its naming.
        assert_eq!(decode(&text), Ok(item.clone()));
        // Masks alone: the number, as a JSON number.
        let numbers = Naming {
            mask_numbers: true,
            ..Naming::default()
        };
        let text = encode_naming(&item, &numbers).unwrap();
        assert!(text.contains(r#""CryptographicUsageMask","type":"Integer","value":12}"#));
        assert_eq!(decode(&text), Ok(item));
    }

    #[test]
    fn accepts_alternative_forms() {
        let text = r#"{"tag":"0x420078","name":"RequestMessage","value":[
            {"tag":"ProtocolVersionMajor","type":"Integer","value":"0x00000002"},
            {"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt | 0x00000008"},
            {"tag":"ObjectType","type":"Enumeration","value":2},
            {"tag":"Sensitive","type":"Boolean","value":"0x0000000000000001"},
            {"tag":"ActivationDate","type":"DateTime","value":"0x000000003A505520"},
            {"tag":"BatchItem","value":null},
            {"tag":"BatchItem"}
        ]}"#;
        let item = decode(text).unwrap();
        assert_eq!(
            item.children(),
            [
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x0C)),
                Ttlv::new(Tag::ObjectType, Value::Enumeration(2)),
                Ttlv::new(Tag::Sensitive, Value::Boolean(true)),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(0x3A50_5520)),
                Ttlv::structure(Tag::BatchItem, vec![]),
                Ttlv::structure(Tag::BatchItem, vec![]),
            ]
        );
    }

    #[test]
    fn rejects_invalid_documents() {
        for (text, path) in [
            (r#"[]"#, ""),
            (r#"{"type":"Integer","value":1}"#, ""),
            (r#"{"tag":"NoSuchTag"}"#, ""),
            (r#"{"tag":"Name","type":"TextString"}"#, "Name"),
            (r#"{"tag":"Name","type":"TextString","value":1}"#, "Name"),
            (
                r#"{"tag":"Name","type":"TextString","value":"","extra":1}"#,
                "Name",
            ),
            (r#"{"tag":"0x420001","name":"Name"}"#, "ActivationDate"),
            (
                r#"{"tag":"ProtocolVersionMajor","type":"Integer","value":1.5}"#,
                "ProtocolVersionMajor",
            ),
            (
                r#"{"tag":"ProtocolVersionMajor","type":"Integer","value":4294967296}"#,
                "ProtocolVersionMajor",
            ),
            (r#"{"tag":"BatchItem","value":{}}"#, "BatchItem"),
            (
                r#"{"tag":"BatchItem","value":[{"tag":"Sensitive","type":"Boolean","value":1}]}"#,
                "BatchItem/Sensitive",
            ),
        ] {
            let err = decode(text).unwrap_err();
            assert_eq!(err.path, path, "{text}: {err}");
        }
        assert!(decode("{").is_err());
    }

    #[test]
    fn enforces_limits() {
        let limits = Limits {
            max_message_size: 1024,
            max_depth: 1,
            ..Limits::default()
        };
        assert!(decode_with(r#"{"tag":"BatchItem"}"#, &limits).is_ok());
        assert!(
            decode_with(
                r#"{"tag":"BatchItem","value":[{"tag":"BatchItem"}]}"#,
                &limits
            )
            .is_err()
        );
        let big = format!(
            r#"{{"tag":"Name","type":"TextString","value":"{}"}}"#,
            "a".repeat(1024)
        );
        assert!(decode_with(&big, &limits).is_err());
        // 0 is the default of each.
        let none = Limits {
            max_message_size: 0,
            max_depth: 0,
            max_message_items: 0,
        };
        assert!(decode_with(&big, &none).is_ok());
    }
}

/// What every encoding must do alike: read its own output at every depth
/// the limits allow, check the name given beside a tag, and never quote a
/// value that can be a key in an error.
mod shared {
    use crate::Version;
    use crate::codec::{Naming, json, xml};
    use crate::protocol::message::{RequestBatchItem, RequestMessage};
    use crate::spec::{Operation, Tag};
    use crate::ttlv::{self, Limits, TagId, Ttlv, Value};
    use crate::vendors::cosmian;

    /// `depth` structures, the innermost one empty.
    fn empty_chain(depth: usize) -> Ttlv {
        let mut item = Ttlv::structure(Tag::ProtocolVersion, vec![]);
        for _ in 1..depth {
            item = Ttlv::structure(Tag::ProtocolVersion, vec![item]);
        }
        item
    }

    /// `depth` items: structures down to an Integer.
    fn chain(depth: usize) -> Ttlv {
        let mut item = Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1));
        for _ in 1..depth {
            item = Ttlv::structure(Tag::ProtocolVersion, vec![item]);
        }
        item
    }

    #[test]
    fn no_limits_let_a_message_nest_deeper_than_the_stack_allows() {
        let unlimited = Limits {
            max_depth: usize::MAX,
            ..Limits::default()
        };
        let deepest = Limits::DEEPEST;
        // `depth` empty structures, as each encoding writes them.
        let json_text = |depth: usize| {
            let open = r#"{"tag":"ProtocolVersion","value":["#.repeat(depth);
            format!("{open}{}", "]}".repeat(depth))
        };
        let xml_text = |depth: usize| {
            let open = "<ProtocolVersion>".repeat(depth);
            format!("{open}{}", "</ProtocolVersion>".repeat(depth))
        };
        let empty = ttlv::encode(&empty_chain(1)).unwrap();
        // Each header says that what follows it is its contents.
        let ttlv_bytes = |depth: usize| {
            let mut bytes = Vec::with_capacity(depth * empty.len());
            for level in 1..=depth {
                let inside = u32::try_from((depth - level) * empty.len()).unwrap();
                bytes.extend_from_slice(&empty[..4]);
                bytes.extend_from_slice(&inside.to_be_bytes());
            }
            bytes
        };
        // As deep as any limits allow: read.
        let tree = empty_chain(deepest);
        assert_eq!(
            json::decode_with(&json_text(deepest), &unlimited).unwrap(),
            tree
        );
        assert_eq!(
            xml::decode_with(&xml_text(deepest), &unlimited).unwrap(),
            tree
        );
        assert_eq!(
            ttlv::decode_with(&ttlv_bytes(deepest), &unlimited).unwrap(),
            tree
        );
        // Deeper, by one level or by far more than any stack holds:
        // refused, whatever `max_depth` says.
        for depth in [deepest + 1, 100_000] {
            let json = json::decode_with(&json_text(depth), &unlimited).unwrap_err();
            assert!(json.message.contains("deeper than 128"), "{json}");
            let xml = xml::decode_with(&xml_text(depth), &unlimited).unwrap_err();
            assert!(xml.message.contains("deeper than 128"), "{xml}");
            let ttlv = ttlv::decode_with(&ttlv_bytes(depth), &unlimited).unwrap_err();
            assert_eq!(ttlv.kind, ttlv::DecodeErrorKind::TooDeep);
        }
    }

    #[test]
    fn the_items_of_a_message_are_as_many_in_every_encoding() {
        let version = |number| {
            let number = Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(number));
            Ttlv::structure(Tag::ProtocolVersion, vec![number])
        };
        let tree = Ttlv::structure(Tag::RequestHeader, (0..20).map(version).collect());
        let (json, xml) = (json::encode(&tree).unwrap(), xml::encode(&tree).unwrap());
        let bytes = ttlv::encode(&tree).unwrap();
        let mut limits = Limits {
            max_message_items: 41,
            ..Limits::default()
        };
        assert_eq!(ttlv::decode_with(&bytes, &limits).unwrap(), tree);
        assert_eq!(json::decode_with(&json, &limits).unwrap(), tree);
        assert_eq!(xml::decode_with(&xml, &limits).unwrap(), tree);
        // What starts the document is no item.
        for start in [
            "<?xml version=\"1.0\"?>",
            "\u{feff}<?xml version=\"1.0\"?>\n",
        ] {
            let declared = format!("{start}{xml}");
            assert_eq!(xml::decode_with(&declared, &limits).unwrap(), tree);
        }
        limits.max_message_items = 40;
        let error = ttlv::decode_with(&bytes, &limits).unwrap_err();
        assert_eq!(error.kind, ttlv::DecodeErrorKind::TooManyItems);
        for error in [
            json::decode_with(&json, &limits).unwrap_err(),
            xml::decode_with(&xml, &limits).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), "document has more than 40 items");
        }
        // Without a limit of the program's own, the default.
        let many = |one: &str| one.repeat(Limits::default().items());
        let json = many(r#"{"tag":"ProtocolVersion"},"#);
        let json = format!(r#"{{"tag":"ProtocolVersion","value":[{json}]}}"#);
        assert!(json::decode(&json).is_err_and(|e| e.message.contains("262144 items")));
        for one in ["<ProtocolVersion/>", "<!---->", "<?a?>"] {
            let xml = format!("<ProtocolVersion>{}</ProtocolVersion>", many(one));
            assert!(xml::decode(&xml).is_err_and(|e| e.message.contains("262144 items")));
        }
    }

    #[test]
    fn json_reads_its_own_output_at_the_deepest_level_the_limits_allow() {
        let deepest = Limits::default().max_depth;
        for tree in [empty_chain(deepest), chain(deepest)] {
            let text = json::encode(&tree).unwrap();
            assert_eq!(json::decode(&text).unwrap(), tree);
            let back = ttlv::decode(&ttlv::encode(&tree).unwrap()).unwrap();
            assert_eq!(back, tree);
            assert_eq!(xml::decode(&xml::encode(&tree).unwrap()).unwrap(), tree);
        }
        // One level more is refused, as TTLV refuses it.
        let deeper = Ttlv::structure(Tag::ProtocolVersion, vec![empty_chain(deepest)]);
        let inner = json::encode(&empty_chain(deepest)).unwrap();
        let text = format!(r#"{{"tag":"ProtocolVersion","value":[{inner}]}}"#);
        let error = json::decode(&text).unwrap_err();
        assert!(error.message.contains("deeper than 64"), "{error}");
        // A limit above 64, which the parser's own (128) used to cap.
        let limits = Limits {
            max_depth: 100,
            ..Limits::default()
        };
        let tree = json::decode_with(&text, &limits).unwrap();
        assert_eq!(tree, deeper);
        let mut text = text;
        for _ in deepest + 1..100 {
            text = format!(r#"{{"tag":"ProtocolVersion","value":[{text}]}}"#);
        }
        assert!(json::decode_with(&text, &limits).is_ok());
        let text = format!(r#"{{"tag":"ProtocolVersion","value":[{text}]}}"#);
        assert!(json::decode_with(&text, &limits).is_err());
    }

    /// A request of each version, as deep as the limits allow, with all that
    /// may be in a document beside its elements.
    #[test]
    fn the_deepest_message_of_each_version_is_read_whatever_is_around_its_elements() {
        let limits = Limits::default();
        let naming = Naming {
            xml_namespace: true,
            ..Naming::default()
        };
        for &version in Version::ALL {
            // The message and its item are two levels, and the payload a third.
            let payload = vec![empty_chain(limits.max_depth - 3)];
            let item = RequestBatchItem::new(Operation::Query, payload);
            let message = RequestMessage::new(version, vec![item]).encode().unwrap();
            let text = xml::encode_naming(&message, &naming).unwrap();
            assert!(text.contains("xmlns="), "{text}");
            let around = "<!-- <a><a b='> --><?p <a>?>\n";
            let text = format!(
                "{around}{}{around}",
                text.replace('>', &format!(">{around}"))
            );
            // Not after the declaration, if there is one: it has to be first.
            assert!(!text.contains("<?xml"), "{text}");
            assert_eq!(xml::decode_with(&text, &limits).unwrap(), message);
            let deeper = format!("<ProtocolVersion>{text}</ProtocolVersion>");
            let error = xml::decode_with(&deeper, &limits).unwrap_err();
            assert!(error.message.contains("deeper than 64"), "{error}");
        }
        // A CDATA is text, which no element of KMIP has: that is why it is
        // refused, and not for the elements it seems to have.
        let cdata = format!("<Name><![CDATA[{}]]></Name>", "<a>".repeat(200));
        let error = xml::decode(&cdata).unwrap_err();
        assert!(error.message.contains("unexpected text"), "{error}");
        let many: String = (0..5).map(|n| format!(" a{n}=''")).collect();
        let error = xml::decode(&format!("<Name{many}/>")).unwrap_err();
        assert!(error.message.contains("more than 4 attributes"), "{error}");
    }

    #[test]
    fn json_nesting_is_checked_before_parsing_and_strings_do_not_count() {
        // Far deeper than any stack: refused on the text, without parsing.
        let deep = "[".repeat(1_000_000);
        let error = json::decode(&deep).unwrap_err();
        assert!(error.message.contains("deeper than 64"), "{error}");
        // Brackets inside a string, and escaped quotes, are text.
        let text = format!(
            r#"{{"tag":"Name","type":"TextString","value":"\"{}"}}"#,
            "[{".repeat(500)
        );
        assert!(json::decode(&text).is_ok());
        // One value, and only one.
        assert!(json::decode("").is_err());
        assert!(json::decode(r#"{"tag":"BatchItem"} {"tag":"BatchItem"}"#).is_err());
        assert!(json::decode(r#"{"tag":"BatchItem"} x"#).is_err());
        assert!(json::decode(" {\"tag\":\"BatchItem\"}\n").is_ok());
    }

    /// JSON gives no order to the members of an object, and an error says where
    /// it is, and hides a secret, in any.
    #[test]
    fn json_members_are_read_in_any_order() {
        let first = r#"{"tag":"KeyBlock","value":[{"tag":"KeyMaterial","type":"Integer","value":"hunter2"}]}"#;
        let last = r#"{"value":[{"value":"hunter2","type":"Integer","tag":"KeyMaterial"}],"tag":"KeyBlock"}"#;
        let short = json::decode(first).unwrap_err();
        assert_eq!(short.path, "KeyBlock/KeyMaterial");
        assert!(!short.message.contains("hunter2"), "{short}");
        assert_eq!(json::decode(last).unwrap_err(), short);
        let whole = |text: &str| json::decode(&text.replace("hunter2", "0x00000001")).unwrap();
        assert_eq!(whole(last), whole(first));
        // An array where no structure is, and one with something else in it.
        for (text, path) in [
            (r#"{"value":[],"tag":"Name","type":"TextString"}"#, "Name"),
            (
                r#"{"value":[{"tag":"Name"},1,{}],"tag":"BatchItem"}"#,
                "BatchItem",
            ),
            (r#"{"value":[{"value":[]}],"tag":"BatchItem"}"#, "BatchItem"),
        ] {
            assert_eq!(json::decode(text).unwrap_err().path, path, "{text}");
        }
        // A second tag would say of the value what it is.
        let twice = r#"{"tag":"BatchItem","value":[{"tag":"NameValue","type":"Integer","value":"hunter2"}],"tag":"CredentialValue"}"#;
        let error = json::decode(twice).unwrap_err();
        assert_eq!(error.message, "unexpected member \"tag\"");
        // A text that is no JSON is said to be so, whatever else is wrong.
        let error = json::decode(r#"{"tag":"NoSuchTag","value":[1,}"#).unwrap_err();
        assert!(error.message.starts_with("invalid JSON"), "{error}");
    }

    #[test]
    fn a_name_beside_a_tag_must_be_that_tags() {
        let wrong = [
            // KMIP knows the tag: only its own name.
            (
                r#"{"tag":"0x42006A","name":"NoSuchTagAnywhere","type":"Integer","value":1}"#,
                r#"<TTLV tag="0x42006A" name="NoSuchTagAnywhere" type="Integer" value="1"/>"#,
            ),
            (
                r#"{"tag":"0x42006A","name":"ProtocolVersionMinor","type":"Integer","value":1}"#,
                r#"<TTLV tag="0x42006A" name="ProtocolVersionMinor" type="Integer" value="1"/>"#,
            ),
            (
                r#"{"tag":"ProtocolVersionMajor","name":"Other","type":"Integer","value":1}"#,
                r#"<TTLV name="Other" tag="ProtocolVersionMajor" type="Integer" value="1"/>"#,
            ),
            // A tag nobody names, with a name KMIP gives to another.
            (
                r#"{"tag":"0x54FFFF","name":"ActivationDate","type":"Integer","value":1}"#,
                r#"<TTLV tag="0x54FFFF" name="ActivationDate" type="Integer" value="1"/>"#,
            ),
        ];
        for (json_text, xml_text) in wrong {
            assert!(json::decode(json_text).is_err(), "{json_text}");
            assert!(xml::decode(xml_text).is_err(), "{xml_text}");
        }
        // The Profiles' own example: a vendor's tag with a name of its own.
        let extension = Ttlv::new(TagId::new(0x54_FFFF).unwrap(), Value::Integer(1));
        let text =
            r#"{"tag":"0x54FFFF","name":"SomeExtension","type":"Integer","value":"0x00000001"}"#;
        assert_eq!(json::decode(text).unwrap(), extension);
        let text = r#"<TTLV tag="0x54FFFF" name="SomeExtension" type="Integer" value="1"/>"#;
        assert_eq!(xml::decode(text).unwrap(), extension);
        let text = r#"{"tag":"0x42006A","name":"ProtocolVersionMajor","type":"Integer","value":1}"#;
        assert!(json::decode(text).is_ok());

        // A vendor in use names its tags: another name is refused, its own
        // is read.
        let names = Naming {
            vendors: vec![&cosmian::VENDOR],
            ..Naming::default()
        };
        let tag = cosmian::Tag::CertificateAttributes
            .structure(Vec::new())
            .tag;
        let hex = format!("0x{:06X}", tag.raw());
        let limits = Limits::default();
        let own = format!(r#"{{"tag":"{hex}","name":"CertificateAttributes","value":[]}}"#);
        assert_eq!(json::decode_naming(&own, &limits, &names).unwrap().tag, tag);
        let other = format!(r#"{{"tag":"{hex}","name":"SomethingElse","value":[]}}"#);
        assert!(json::decode_naming(&other, &limits, &names).is_err());
        let other = format!(r#"<TTLV tag="{hex}" name="SomethingElse"/>"#);
        assert!(xml::decode_naming(&other, &limits, &names).is_err());
        // Without the vendor, the tag is nobody's here: any name is read.
        assert!(json::decode(&own).is_ok());
    }

    /// `serde_json` gives a number as an object with a member of its own when
    /// a crate of the program turns `arbitrary_precision` on, as
    /// `--features serde_json/arbitrary_precision` does here. The same object
    /// in the text of a server is no number, with the feature and without it.
    #[test]
    fn an_object_is_never_read_as_a_number() {
        let read = |value: &str| {
            json::decode(&format!(
                r#"{{"tag":"ProtocolVersionMajor","type":"Integer","value":{value}}}"#
            ))
        };
        assert_eq!(read("2").unwrap().value, Value::Integer(2));
        for key in [
            "$serde_json::private::Number",
            r"\u0024serde_json::private::Number",
        ] {
            for value in [r#""2""#, r#""\u0032""#, "2", r#"{"tag":"BatchItem"}"#] {
                let text = format!(r#"{{"{key}":{value}}}"#);
                let error = read(&text).unwrap_err();
                assert_eq!(
                    error.message, "invalid Integer value: a JSON object",
                    "{text}"
                );
                assert!(json::decode(&text).is_err(), "{text}");
            }
        }
    }

    #[test]
    fn errors_never_quote_a_key() {
        // A 32-byte key whose last digit is wrong.
        let key = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFZ";
        let documents = [
            json::decode(&format!(
                r#"{{"tag":"KeyMaterial","type":"ByteString","value":"{key}"}}"#
            )),
            json::decode(&format!(
                r#"{{"tag":"KeyMaterial","type":"BigInteger","value":"0x{key}"}}"#
            )),
            json::decode(&format!(
                r#"{{"tag":"KeyMaterial","type":"Integer","value":"{key}"}}"#
            )),
            json::decode(&format!(
                r#"{{"tag":"KeyMaterial","type":"ByteString","value":["{key}"]}}"#
            )),
            xml::decode(&format!(
                r#"<KeyMaterial type="ByteString" value="{key}"/>"#
            )),
            xml::decode(&format!(
                r#"<KeyMaterial type="BigInteger" value="{key}"/>"#
            )),
            xml::decode(&format!(
                r#"<KeyMaterial type="Enumeration" value="{key}"/>"#
            )),
            xml::decode(&format!("<KeyBlock>{key}</KeyBlock>")),
        ];
        for result in documents {
            let error = result.unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains(&key[..24]), "{shown}");
        }
        let error = json::decode(&format!(
            r#"{{"tag":"KeyMaterial","type":"ByteString","value":"{key}"}}"#
        ))
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "KeyMaterial: invalid ByteString value of 64 characters (not shown): \
             character 64 is not a hexadecimal digit"
        );
        let error = xml::decode(r#"<KeyMaterial type="ByteString" value="ABC"/>"#).unwrap_err();
        assert!(
            error.message.ends_with("it has an odd number of digits"),
            "{error}"
        );
        // A short value that is not a key is still shown.
        let error =
            json::decode(r#"{"tag":"ProtocolVersionMajor","type":"Integer","value":"twelve"}"#)
                .unwrap_err();
        assert!(error.message.contains("\"twelve\""), "{error}");
    }

    #[test]
    fn the_shape_of_an_xml_is_looked_at_before_it_is_parsed() {
        let began = std::time::Instant::now();
        let numbered = |piece: &dyn Fn(usize) -> String| (0..40_000).map(piece).collect::<String>();
        let refused = |text: &str| xml::decode(text).unwrap_err().message;
        assert!(refused(&numbered(&|_| "<a>".into())).contains("deeper than 64"));
        let deep = numbered(&|n| format!("<a xmlns:b{n}='c{n}'>"));
        assert!(refused(&deep).contains("more than 32 declarations of namespaces"));
        let wide = format!("<a {}/>", numbered(&|n| format!("xmlns:b{n}='c{n}' ")));
        assert!(refused(&wide).contains("more than 32 declarations of namespaces"));
        let wide = format!("<a {}/>", numbered(&|n| format!("b{n}='c{n}' ")));
        assert!(refused(&wide).contains("more than 4 attributes"));
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }
}

#[test]
fn byte_strings_go_to_hexadecimal_and_back() {
    let every_byte: Vec<u8> = (0..=255).collect();
    let text = super::hex_bytes(&every_byte);
    assert_eq!(text.len(), 512);
    assert!(text.starts_with("000102") && text.ends_with("FDFEFF"));
    assert_eq!(super::parse_hex_bytes(&text), Some(every_byte.clone()));
    assert_eq!(
        super::parse_hex_bytes(&text.to_lowercase()),
        Some(every_byte)
    );
    assert_eq!(super::parse_hex_bytes(""), Some(Vec::new()));
    for wrong in ["0", "0G", "+1", " 1", "1\u{e9}"] {
        assert_eq!(super::parse_hex_bytes(wrong), None, "{wrong:?}");
    }
}

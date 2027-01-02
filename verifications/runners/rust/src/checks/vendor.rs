//! What a product adds to KMIP, the one that `--vendor` names: here what no
//! other check is near to, and the cases in files, which need no code
//! (docs/vendor-cases.md). The rows of its algorithms are where those of KMIP
//! are, in `algorithms`, `objects` and `operations`.

use std::path::{Path, PathBuf};

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, VendorAttribute, WithAttributes};
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, Enumeration, Tag};
use kmipkit::ttlv::Value;
use kmipkit::vendors::cosmian;
use kmipkit_oasis_player::{Case, case_files};

use super::oasis;
use crate::catalogue::SUITES;
use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::{kit, options};

/// Where the cases of the products that KMIPKit has tables for are.
const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vendors");

pub fn run(s: &mut Session) {
    of_cosmian(s);
    cases(s);
}

fn of_cosmian(s: &mut Session) {
    const AREA: Area = Area::VendorCosmian;
    // [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
    // The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
    // Locate finds the key by its value.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
    // in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="tag"/>
    //         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
    //       </Attribute>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        AREA,
        "Vendor Attribute: tag",
        "set, read and located by",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its name; Locate, by its value, which must find the key and nothing else",
        |s| {
            let (id, tag) = tagged(s)?;
            let read = tag_of(s, &id)?;
            ensure(read.as_ref().is_some_and(|read| read.contains(&tag)), || {
                format!("Get Attributes returned {read:?}, without the tag {tag}")
            })?;
            let found = with_the_tag(s, &tag)?;
            ensure(found == [id], || {
                format!("Locate by the tag found {} objects, and not the key alone", found.len())
            })
        },
    );
    // [vendor-cosmian/vendor-attribute-tag/deleted]
    // The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
    // nothing by it.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13 in
    // 2.0 and 2.1, 6.1.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference>
    //       <VendorIdentification type="TextString" value="cosmian"/>
    //       <AttributeName type="TextString" value="tag"/>
    //     </AttributeReference>
    //   </RequestPayload>
    s.check(
        AREA,
        "Vendor Attribute: tag",
        "deleted",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its name; Get Attributes, by its name, and Locate, by its value, which must find nothing",
        |s| {
            let (id, tag) = tagged(s)?;
            s.go("Delete Attribute", |c| {
                c.delete_attribute(&id, cosmian::Attribute::Tag)
            })?;
            let read = tag_of(s, &id)?;
            ensure(!read.as_ref().is_some_and(|read| read.contains(&tag)), || {
                format!("Get Attributes returned {read:?} after Delete Attribute")
            })?;
            let found = with_the_tag(s, &tag)?;
            ensure(found.is_empty(), || {
                "Locate by the tag finds the key after Delete Attribute".into()
            })
        },
    );
    // [vendor-cosmian/opaque-data-type-vendor]
    // An object with the type of opaque data of Cosmian KMS is given back the same.
    // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="OpaqueObject"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <OpaqueObject>
    //       <OpaqueDataType type="Enumeration" value="0x80123456"/>
    //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
    s.check(
        AREA,
        "Opaque Data Type: Vendor",
        "100 bytes",
        "Register (Opaque Object, Opaque Data Type 0x80123456); Get",
        |s| {
            let value = kit::bytes(21, 100);
            let object = OpaqueObject::new(cosmian::OpaqueDataType::Vendor.value(), value.clone());
            let object = ManagedObject::OpaqueObject(object);
            let id = kit::register(s, object.clone(), Vec::new())?;
            let got = kit::get(s, &id)?;
            ensure(got == object, || {
                format!("Get returned {}", kit::describe(&got))
            })
        },
    );
    for (algorithm, bits, curve) in [
        (
            CryptographicAlgorithm::Ed25519,
            256,
            cosmian::RecommendedCurve::CurveEd25519,
        ),
        (
            CryptographicAlgorithm::Ed448,
            456,
            cosmian::RecommendedCurve::CurveEd448,
        ),
    ] {
        // [vendor-cosmian/curve]
        // The public key says the curve of the pair, with the value that Cosmian KMS adds to those
        // of KMIP.
        // It makes 2 checks: Ed25519 | Ed448.
        // KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
        // Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
        // It sends, in KMIP 2.1, for Ed25519:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
        //   </RequestPayload>
        s.check(
            AREA,
            "Recommended Curve: Curve Ed25519 and Curve Ed448",
            algorithm.name(),
            "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
            |s| {
                let (_private, public) = kit::key_pair(
                    s,
                    algorithm,
                    Some(bits),
                    None,
                    CryptographicUsageMask::SIGN,
                    CryptographicUsageMask::VERIFY,
                )?;
                let found = kit::attributes(s, &public, &[Tag::CryptographicDomainParameters])?;
                let its_curve = found.iter().find_map(|attribute| match attribute {
                    Attribute::CryptographicDomainParameters(of) => of.recommended_curve,
                    _ => None,
                });
                let its_curve = its_curve
                    .ok_or_else(|| Fail::wrong("the public key has no Recommended Curve"))?;
                ensure(
                    cosmian::RecommendedCurve::read(its_curve) == Some(curve),
                    || format!("the Recommended Curve is {its_curve}"),
                )
            },
        );
    }
}

/// A new key with a tag that no other object has, and the tag.
fn tagged(s: &mut Session) -> Checked<(Identifier, String)> {
    let tag = s.name();
    let id = kit::create_aes(s, 256, kit::cipher_usage())?;
    // Its value is a JSON array of texts.
    let attribute = VendorAttribute::new(cosmian::Attribute::Tag, format!("[\"{tag}\"]"));
    s.go("Add Attribute", |c| c.add_attribute(&id, attribute))?;
    Ok((id, tag))
}

fn tag_of(s: &mut Session, id: &Identifier) -> Checked<Option<String>> {
    let answer = s.go("Get Attributes", |c| {
        c.get_attributes(id).attribute(cosmian::Attribute::Tag)
    })?;
    match VendorAttribute::find(&answer.attributes, cosmian::Attribute::Tag) {
        None => Ok(None),
        Some(Value::TextString(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Fail::wrong("the Attribute Value is not a Text String")),
    }
}

fn with_the_tag(s: &mut Session, tag: &str) -> Checked<Vec<Identifier>> {
    let found = s.go("Locate", |c| {
        c.locate()
            .vendor_attribute(cosmian::Attribute::Tag, format!("[\"{tag}\"]"))
    })?;
    Ok(found.unique_identifiers)
}

fn cases(s: &mut Session) {
    const AREA: Area = Area::VendorCases;
    let vendor = SUITES.iter().find(|suite| suite.key == "vendor");
    let mut products = vendor.expect("it has the suite").parts.iter();
    let product = products.find(|(part, _)| options::vendor_is(part));
    let (row, sent) = ("Those of the product", "the requests of the cases");
    if let Some(plan) = s.plan.clone() {
        let files = plan
            .vendor_cases(s.config)
            .into_iter()
            .map(Path::to_path_buf)
            .collect();
        oasis::play_all(s, AREA, row, files);
        if let Some(folder) = options::option("vendor-cases") {
            play(s, "Those of --vendor-cases", Path::new(&folder));
        }
        return;
    }
    match product {
        Some((product, _)) => play(s, row, &Path::new(CASES).join(product).join("cases")),
        None => s.not_run(AREA, row, "every case", sent, "needs --vendor"),
    }
    let row = "Those of --vendor-cases";
    match options::option("vendor-cases") {
        Some(folder) => play(s, row, Path::new(&folder)),
        None => s.not_run(AREA, row, "every case", sent, "needs --vendor-cases"),
    }
}

fn play(s: &mut Session, row: &str, folder: &Path) {
    if options::asks(Area::VendorCases, row) {
        let files = case_files(folder).unwrap_or_default();
        oasis::play_all(s, Area::VendorCases, row, files);
    }
}

/// Reads every case of a folder, so that what is wrong in one is said before
/// anything is sent.
pub fn can_be_read(folder: &str) -> Result<(), String> {
    let wrong = |what: String| format!("--vendor-cases {folder}: {what}");
    let files: Vec<PathBuf> =
        case_files(Path::new(folder)).map_err(|error| wrong(error.to_string()))?;
    if files.is_empty() {
        return Err(wrong("there is no case (*.xml) in it".into()));
    }
    for file in files {
        let read = Case::load(&file).and_then(|case| match case.version() {
            Some(_) => Ok(()),
            None => Err("it has no request with a Protocol Version".into()),
        });
        read.map_err(|error| wrong(format!("{}: {error}", file.display())))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cases_of_the_repository_can_be_read() {
        let folders = std::fs::read_dir(CASES).expect("the folder");
        for folder in folders.map(|folder| folder.expect("a folder").path()) {
            let folder = folder.join("cases");
            if folder.is_dir() {
                assert_eq!(can_be_read(&folder.to_string_lossy()), Ok(()));
            }
        }
        // Not a folder of cases, and not a folder.
        assert!(can_be_read(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).is_err());
        assert!(can_be_read("/nowhere").is_err());
    }
}

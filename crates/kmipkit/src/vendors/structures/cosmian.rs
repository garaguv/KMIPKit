//! The structures of Cosmian KMS that are more than a tag: written by hand,
//! next to the module its tables generate (`vendors/cosmian/`), and part of
//! it (`kmipkit::vendors::cosmian`).

use crate::spec::Tag as Standard;
use crate::ttlv::{Ttlv, Value};

use super::Tag;

/// Cosmian KMS's *Certificate Attributes* (its tag `0x540001`): the subject
/// and the issuer of the certificate *Certify* makes, as that server reads
/// them. Every field is a Text String of KMIP's *Certificate Attributes*
/// (KMIP 2.1 §4.6), named here as there: `subject_cn` is *Certificate
/// Subject CN*. A field left empty is sent empty, as the server wants all
/// of them.
///
/// ```
/// use kmipkit::vendors::cosmian::CertificateAttributes;
///
/// let mut subject = CertificateAttributes::subject("backup-signer");
/// subject.subject_o = "Example".into();
/// subject.subject_c = "ES".into();
/// let item = subject.to_ttlv();
/// assert_eq!(item.children().len(), 24);
/// ```
///
/// It goes in the request as an attribute of the vendor:
///
/// ```no_run
/// # fn example(client: &mut kmipkit::Client, public_key: &str) -> Result<(), kmipkit::Error> {
/// use kmipkit::vendors::cosmian::CertificateAttributes;
///
/// let subject = CertificateAttributes::subject("backup-signer");
/// let certificate = client.certify(public_key).attribute(subject).send()?;
/// # let _ = certificate;
/// # Ok(())
/// # }
/// ```
///
/// The standard way, one attribute per field
/// (`.attribute(Attribute::CertificateSubjectCn(...))`), is what KMIP says
/// and what other servers read; Cosmian KMS 5.30.0 refuses it
/// ([`docs/interop.md`](https://github.com/garaguv/KMIPKit/blob/main/docs/interop.md#cosmian-kms-5300)).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateAttributes {
    /// *Certificate Subject CN*: the common name.
    pub subject_cn: String,
    /// *Certificate Subject O*: the organization.
    pub subject_o: String,
    /// *Certificate Subject OU*: the organizational unit.
    pub subject_ou: String,
    /// *Certificate Subject Email*.
    pub subject_email: String,
    /// *Certificate Subject C*: the country.
    pub subject_c: String,
    /// *Certificate Subject ST*: the state or province.
    pub subject_st: String,
    /// *Certificate Subject L*: the locality.
    pub subject_l: String,
    /// *Certificate Subject UID*: the user identifier.
    pub subject_uid: String,
    /// *Certificate Subject Serial Number*.
    pub subject_serial_number: String,
    /// *Certificate Subject Title*.
    pub subject_title: String,
    /// *Certificate Subject DC*: the domain component.
    pub subject_dc: String,
    /// *Certificate Subject DN Qualifier*.
    pub subject_dn_qualifier: String,
    /// *Certificate Issuer CN*.
    pub issuer_cn: String,
    /// *Certificate Issuer O*.
    pub issuer_o: String,
    /// *Certificate Issuer OU*.
    pub issuer_ou: String,
    /// *Certificate Issuer Email*.
    pub issuer_email: String,
    /// *Certificate Issuer C*.
    pub issuer_c: String,
    /// *Certificate Issuer ST*.
    pub issuer_st: String,
    /// *Certificate Issuer L*.
    pub issuer_l: String,
    /// *Certificate Issuer UID*.
    pub issuer_uid: String,
    /// *Certificate Issuer Serial Number*.
    pub issuer_serial_number: String,
    /// *Certificate Issuer Title*.
    pub issuer_title: String,
    /// *Certificate Issuer DC*.
    pub issuer_dc: String,
    /// *Certificate Issuer DN Qualifier*.
    pub issuer_dn_qualifier: String,
}

impl CertificateAttributes {
    /// A subject with only its common name; every other field empty.
    pub fn subject(common_name: impl Into<String>) -> CertificateAttributes {
        CertificateAttributes {
            subject_cn: common_name.into(),
            ..CertificateAttributes::default()
        }
    }

    /// The fields with the tag of each, in the order the server's structure
    /// has them.
    pub fn fields(&self) -> [(Standard, &str); 24] {
        [
            (Standard::CertificateSubjectCn, &self.subject_cn),
            (Standard::CertificateSubjectO, &self.subject_o),
            (Standard::CertificateSubjectOu, &self.subject_ou),
            (Standard::CertificateSubjectEmail, &self.subject_email),
            (Standard::CertificateSubjectC, &self.subject_c),
            (Standard::CertificateSubjectSt, &self.subject_st),
            (Standard::CertificateSubjectL, &self.subject_l),
            (Standard::CertificateSubjectUid, &self.subject_uid),
            (
                Standard::CertificateSubjectSerialNumber,
                &self.subject_serial_number,
            ),
            (Standard::CertificateSubjectTitle, &self.subject_title),
            (Standard::CertificateSubjectDc, &self.subject_dc),
            (
                Standard::CertificateSubjectDnQualifier,
                &self.subject_dn_qualifier,
            ),
            (Standard::CertificateIssuerCn, &self.issuer_cn),
            (Standard::CertificateIssuerO, &self.issuer_o),
            (Standard::CertificateIssuerOu, &self.issuer_ou),
            (Standard::CertificateIssuerEmail, &self.issuer_email),
            (Standard::CertificateIssuerC, &self.issuer_c),
            (Standard::CertificateIssuerSt, &self.issuer_st),
            (Standard::CertificateIssuerL, &self.issuer_l),
            (Standard::CertificateIssuerUid, &self.issuer_uid),
            (
                Standard::CertificateIssuerSerialNumber,
                &self.issuer_serial_number,
            ),
            (Standard::CertificateIssuerTitle, &self.issuer_title),
            (Standard::CertificateIssuerDc, &self.issuer_dc),
            (
                Standard::CertificateIssuerDnQualifier,
                &self.issuer_dn_qualifier,
            ),
        ]
    }

    /// The structure, with every field, the empty ones too: what
    /// `.extension_attribute(...)` of a *Certify* request takes.
    pub fn to_ttlv(&self) -> Ttlv {
        // INTEROP
        // Date:     2026-12-08
        // Server:   Cosmian KMS 5.30.0
        // Change:   the subject and issuer of Certify as the server's own
        //           structure (tag 0x540001), every field present, for a
        //           program to send instead of the standard attributes.
        //           Nothing sends it unless the program does; the standard
        //           attributes stay what the typed API writes.
        // Reason:   Certify with Certificate Subject CN and the other
        //           attributes of KMIP is refused: "Invalid Request:
        //           Certify from Subject: the subject name is not found in
        //           the attributes". With this structure it succeeds.
        // Standard: KMIP 2.1 §4.6 Certificate Attributes (one attribute per
        //           field) and §6.1.6 Certify.
        // Tested:   crates/kmipkit/tests/interop.rs, the certificate tests;
        //           examples/certificate.rs with KMIP_VENDOR=cosmian;
        //           docs/interop.md.
        let fields = self
            .fields()
            .iter()
            .map(|(tag, value)| Ttlv::new(*tag, Value::TextString((*value).to_string())))
            .collect();
        Tag::CertificateAttributes.structure(fields)
    }
}

/// The structure as an attribute of the vendor ([`Attribute::Other`]):
/// what `.attribute(subject)` of a *Certify* call sends.
///
/// [`Attribute::Other`]: crate::protocol::attributes::Attribute::Other
impl From<CertificateAttributes> for crate::protocol::attributes::Attribute {
    fn from(attributes: CertificateAttributes) -> crate::protocol::attributes::Attribute {
        crate::protocol::attributes::Attribute::Other(attributes.to_ttlv())
    }
}

impl From<CertificateAttributes> for Ttlv {
    fn from(attributes: CertificateAttributes) -> Ttlv {
        attributes.to_ttlv()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_is_sent_in_order() {
        let subject = CertificateAttributes {
            subject_cn: "a".into(),
            issuer_dn_qualifier: "z".into(),
            ..CertificateAttributes::default()
        };
        let item = subject.to_ttlv();
        assert_eq!(item.tag, Tag::CertificateAttributes.id());
        let children = item.children();
        assert_eq!(children.len(), 24);
        assert_eq!(children[0].tag, Standard::CertificateSubjectCn);
        assert_eq!(children[0].value, Value::TextString("a".into()));
        assert_eq!(children[1].value, Value::TextString(String::new()));
        assert_eq!(children[23].tag, Standard::CertificateIssuerDnQualifier);
        assert_eq!(children[23].value, Value::TextString("z".into()));
        assert_eq!(
            CertificateAttributes::subject("a").subject_cn,
            subject.subject_cn
        );
    }
}

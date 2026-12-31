//! `extension_names`: how a vendor's own items are written. KMIP gives
//! them no name, so no request of KMIP alone shows whether a server reads
//! them by name or in hexadecimal; only a request with an item of the
//! vendor does, and only for a vendor whose items the probe knows how to
//! use (`--vendor`).
//!
//! INTEROP (2026-12-10, Cosmian KMS 5.30.0): Cosmian KMS reads the subject
//! of a certificate from its own structure *Certificate Attributes* (tag
//! 0x540001), and over JSON reads that structure only when its tag is
//! written by name: written in hexadecimal it is ignored, and the request
//! is refused because it has no subject (D5 of
//! docs/interop/cosmian-kms-5.31.0.md). The request that is
//! read makes a certificate, so nothing that creates nothing tells the two
//! apart: the case makes a key pair and certifies its public key once per
//! form, and reads the subject of each certificate (another version might
//! make one without it). Those objects are the probe's own and are
//! destroyed by its cleanup. Standard: the KMIP Profiles give no name to an
//! extension, and a server must read its tag in hexadecimal (KMIP Profiles
//! 2.1 §5.4.1.3 and §5.5.1.3).

use kmipkit::Version;
use kmipkit::client::ExtensionNames;
use kmipkit::profiles::Setting;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    ActivateRequest, CertifyRequest, CreateKeyPairRequest, GetRequest,
};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, CryptographicUsageMask, ObjectType, ResultReason, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::vendors::{Vendor, cosmian};
use openssl::nid::Nid;

use crate::knobs::{Choice, Knob};
use crate::ledger::Ledger;
use crate::method::{Outcome, numbers_text};
use crate::objects::{self, Made, Place, Proved, claim, is_reference, literal, may_make};
use crate::session::{Session, answer_of};
use crate::wire::Channel;

/// Whether the probe has a request that measures `vendor`'s items.
pub(crate) fn knows(vendor: &Vendor) -> bool {
    std::ptr::eq(vendor, &cosmian::VENDOR)
}

/// Measures `extension_names` with `vendor`'s items: in TTLV at `place`
/// first (the control), then in each of `cells` with each value.
pub(crate) fn probe(
    session: &mut Session,
    place: Place,
    cells: &[(Channel, Version, Choice)],
    ledger: &mut Ledger,
    vendor: &'static Vendor,
) -> (Outcome, Vec<usize>, Vec<String>) {
    if !knows(vendor) {
        return (
            Outcome::NotProbed(format!(
                "the probe has no request that measures the items of {}",
                vendor.product
            )),
            Vec::new(),
            Vec::new(),
        );
    }
    let interrupted = || Outcome::NotProbed("the run was interrupted".into());
    let mut lines = Vec::new();
    let mut evidence = Vec::new();
    if session.interrupted() {
        return (interrupted(), evidence, lines);
    }
    let public = match key_pair(session, place, ledger) {
        _ if session.interrupted() => return (interrupted(), evidence, lines),
        Ok(public) => public,
        Err(why) => {
            return (
                Outcome::NotProbed(format!("no key pair to certify: {why}")),
                evidence,
                vec![why],
            );
        }
    };
    // TTLV has no forms: where it fails the server does not do what the case
    // asks, and no form can be told from another. Without TTLV, only a form
    // that works somewhere shows that it does.
    if !place.channel.is_text() {
        let (ok, what, numbers) = certify(session, place, place, ledger, &public);
        lines.push(format!(
            "{} {} (control): {what}",
            place.channel.label(),
            place.version
        ));
        evidence.extend(numbers);
        if !ok && !session.interrupted() {
            let why = format!("a certificate made in TTLV did not have the subject either: {what}");
            return (Outcome::NotProbed(why), evidence, lines);
        }
    }
    let mut found = Vec::new();
    // Whether the key pair is the probe's at the port of HTTPS too, if it was
    // made at the other.
    let mut shared = false;
    for (channel, version, choice) in cells {
        if !Knob::ExtensionNames.applies(*channel) {
            continue;
        }
        let here = Place {
            channel: *channel,
            version: *version,
            choice: *choice,
        };
        // Where what is made here is destroyed.
        let home = if place.same_server(here) { place } else { here };
        if !place.same_server(here) && !shared {
            let made = ledger
                .objects
                .iter()
                .find(|made| made.identifier() == public);
            let proved = made.map(|made| objects::prove(session, here, made));
            if !matches!(proved, Some(Proved::Ours(_))) {
                let why = format!(
                    "the key pair made over {} is not known to be there over {}, so nothing was \
                     certified with it",
                    place.channel.label(),
                    channel.label()
                );
                return (Outcome::NotProbed(why), evidence, lines);
            }
            shared = true;
        }
        let mut works = [false; 2];
        for (value, works) in Knob::ExtensionNames.values().into_iter().zip(&mut works) {
            if session.interrupted() {
                return (interrupted(), evidence, lines);
            }
            let at = Place {
                choice: choice.with(Knob::ExtensionNames, value),
                ..here
            };
            let (ok, what, numbers) = certify(session, at, home, ledger, &public);
            evidence.extend(numbers);
            lines.push(format!(
                "{} {} with {}: {} ({})",
                channel.label(),
                version,
                value.value(),
                if ok { "works" } else { "refused" },
                what
            ));
            *works = ok;
        }
        found.push((format!("{} {}", channel.label(), version), works));
    }
    evidence.sort_unstable();
    evidence.dedup();
    let outcome = if session.interrupted() {
        interrupted()
    } else {
        decide(&found, !place.channel.is_text())
    };
    (outcome, evidence, lines)
}

/// The outcome from what worked at each place: the items in hexadecimal, the
/// standard form, and by name. `control` is whether they worked in TTLV.
fn decide(found: &[(String, [bool; 2])], control: bool) -> Outcome {
    let places = |wanted: fn(&[bool; 2]) -> bool| -> Vec<&str> {
        let places = found.iter().filter(|(_, works)| wanted(works));
        places.map(|(place, _)| place.as_str()).collect()
    };
    let by_name = Setting::ExtensionNames(ExtensionNames::ByName).value();
    let needed = places(|works| *works == [false, true]);
    let refused = places(|works| *works == [true, false]);
    let neither = places(|works| *works == [false, false]);
    if found.is_empty() {
        Outcome::NotProbed("no channel in JSON or XML answered".into())
    } else if neither.len() == found.len() && !control {
        Outcome::NotProbed(
            "the items worked in neither form, and there is no channel in TTLV to compare with"
                .into(),
        )
    } else if !neither.is_empty() {
        Outcome::NoValueWorks
    } else if needed.is_empty() {
        Outcome::StandardWorks
    } else if refused.is_empty() {
        Outcome::Needs(by_name)
    } else {
        Outcome::Conflict(format!(
            "{} needs {by_name}, and {} refuses it",
            needed.join(", "),
            refused.join(", ")
        ))
    }
}

/// An RSA key pair of 2048 bits, both keys activated, with two names of
/// the ledger: the public key.
fn key_pair(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
) -> Result<Identifier, String> {
    may_make(session)?;
    let private_name = ledger.reserve(place)?;
    let public_name = match ledger.reserve(place) {
        Ok(name) => name,
        Err(why) => {
            ledger.unused(&private_name);
            return Err(why);
        }
    };
    let request = CreateKeyPairRequest::default().with(|made| {
        made.common_attributes = Some(vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
            Attribute::CryptographicLength(2048),
        ]);
        made.private_key_attributes = Some(vec![
            Attribute::Name(Name::new(private_name.clone())),
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
            ),
        ]);
        made.public_key_attributes = Some(vec![
            Attribute::Name(Name::new(public_name.clone())),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY),
        ]);
    });
    let what = format!("Create Key Pair (RSA 2048, named {private_name} and {public_name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let pair = match result {
        Ok(pair) => pair,
        Err(error) => {
            ledger.not_made(&error, &private_name);
            ledger.not_made(&error, &public_name);
            return Err(format!(
                "Create Key Pair (#{number}): {}",
                answer_of(&error).describe()
            ));
        }
    };
    let private = literal(&pair.private_key_unique_identifier);
    let public = literal(&pair.public_key_unique_identifier);
    // Both before anything is done to either: each is an object to destroy.
    let claimed = [
        (
            &private,
            private_name,
            "the private key of an RSA key pair",
            ObjectType::PrivateKey,
        ),
        (
            &public,
            public_name,
            "the public key of an RSA key pair",
            ObjectType::PublicKey,
        ),
    ]
    .map(|(id, name, what, kind)| {
        let made = Made {
            id: id.to_string(),
            reference: is_reference(id),
            name,
            what: what.into(),
            kind: Some(kind),
            place: Some(place),
        };
        claim(session, place, ledger, made, "Create Key Pair")
    });
    claimed.into_iter().collect::<Result<(), String>>()?;
    for id in [&private, &public] {
        if session.interrupted() {
            return Err("the run was interrupted".into());
        }
        let request =
            ActivateRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
        let what = format!("Activate ({id}, the probe's own)");
        let (number, result) = session.send(
            place.channel,
            place.version,
            &what,
            &place.choice.forms(place.channel),
            &request,
            place.choice.settings(),
            false,
        );
        if let Err(error) = result {
            let answer = answer_of(&error);
            // A key just made that is not Pre-Active was made Active.
            if !answer.reason_is(ResultReason::WrongKeyLifecycleState) {
                return Err(format!("Activate (#{number}): {}", answer.describe()));
            }
        }
    }
    Ok(public)
}

/// Certifies `public` at `place`, the certificate to be destroyed at `home`
/// (the same server), the subject in Cosmian's structure with
/// a common name of the ledger, and reads the certificate: whether its
/// subject has that name, what happened, and the numbers of the requests.
fn certify(
    session: &mut Session,
    place: Place,
    home: Place,
    ledger: &mut Ledger,
    public: &Identifier,
) -> (bool, String, Vec<usize>) {
    let name = match may_make(session).and_then(|()| ledger.reserve(home)) {
        Ok(name) => name,
        Err(why) => return (false, why, Vec::new()),
    };
    let request = CertifyRequest::default().with(|made| {
        made.unique_identifier = Some(public.clone());
        made.attributes = Some(vec![
            Attribute::CertificateType(CertificateType::X509.into()),
            Attribute::Name(Name::new(name.clone())),
            subject(&name),
        ]);
    });
    let what = format!("Certify ({public}; the subject in Certificate Attributes, CN {name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let certificate = match result {
        Ok(response) => literal(&response.unique_identifier),
        Err(error) => {
            ledger.not_made(&error, &name);
            return (
                false,
                format!("#{number}: {}", answer_of(&error).describe()),
                vec![number],
            );
        }
    };
    let made = Made {
        id: certificate.to_string(),
        reference: is_reference(&certificate),
        name: name.clone(),
        what: "a certificate".into(),
        kind: Some(ObjectType::Certificate),
        place: Some(home),
    };
    if let Err(why) = claim(session, place, ledger, made, "Certify") {
        return (false, why, vec![number]);
    }
    if session.interrupted() {
        return (false, "the run was interrupted".into(), vec![number]);
    }
    // A certificate is public: reading it is not reading key material.
    let request =
        GetRequest::default().with(|made| made.unique_identifier = Some(certificate.clone()));
    let what = format!("Get ({certificate}, the probe's own certificate)");
    let (read, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let numbers = vec![number, read];
    let object = match result {
        Ok(response) => response.object,
        Err(error) => {
            return (
                false,
                format!("#{read}: {}", answer_of(&error).describe()),
                numbers,
            );
        }
    };
    let ManagedObject::Certificate(certificate) = &object else {
        return (false, format!("#{read}: not a certificate"), numbers);
    };
    let common_names = subject_of(&certificate.certificate_value, Nid::COMMONNAME);
    let has = common_names.contains(&name);
    let what = if has {
        format!("the subject has CN {name} ({})", numbers_text(&numbers))
    } else {
        format!(
            "the subject does not have CN {name}: {} ({})",
            if common_names.is_empty() {
                "it has no CN".to_string()
            } else {
                format!("it has CN {}", common_names.join(", "))
            },
            numbers_text(&numbers)
        )
    };
    (has, what, numbers)
}

/// The values of `entry` (the common name, the organization) in the subject
/// of the certificate `der`.
fn subject_of(der: &[u8], entry: Nid) -> Vec<String> {
    openssl::x509::X509::from_der(der)
        .map(|parsed| {
            parsed
                .subject_name()
                .entries_by_nid(entry)
                .map(|entry| String::from_utf8_lossy(entry.data().as_slice()).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The organization of the subject of every certificate of the probe.
const ORGANIZATION: &str = "KMIPKit probe";

/// Whether the certificate `der` has the subject the probe asks for with the
/// name `name`, and no other.
pub(crate) fn is_own_certificate(der: &[u8], name: &str) -> bool {
    subject_of(der, Nid::COMMONNAME) == [name]
        && subject_of(der, Nid::ORGANIZATIONNAME) == [ORGANIZATION]
}

/// The subject inside the structure Cosmian KMS reads: *Certificate
/// Attributes*, with every field it has, those not used empty (as
/// `kmipkit-verify` sends it).
fn subject(common_name: &str) -> Attribute {
    let text = |tag: Tag, value: &str| Ttlv::new(tag, Value::TextString(value.into()));
    let mut fields = vec![
        text(Tag::CertificateSubjectCn, common_name),
        text(Tag::CertificateSubjectO, ORGANIZATION),
    ];
    for tag in [
        Tag::CertificateSubjectOu,
        Tag::CertificateSubjectEmail,
        Tag::CertificateSubjectC,
        Tag::CertificateSubjectSt,
        Tag::CertificateSubjectL,
        Tag::CertificateSubjectUid,
        Tag::CertificateSubjectSerialNumber,
        Tag::CertificateSubjectTitle,
        Tag::CertificateSubjectDc,
        Tag::CertificateSubjectDnQualifier,
        Tag::CertificateIssuerCn,
        Tag::CertificateIssuerO,
        Tag::CertificateIssuerOu,
        Tag::CertificateIssuerEmail,
        Tag::CertificateIssuerC,
        Tag::CertificateIssuerSt,
        Tag::CertificateIssuerL,
        Tag::CertificateIssuerUid,
        Tag::CertificateIssuerSerialNumber,
        Tag::CertificateIssuerTitle,
        Tag::CertificateIssuerDc,
        Tag::CertificateIssuerDnQualifier,
    ] {
        fields.push(text(tag, ""));
    }
    Attribute::Other(cosmian::Tag::CertificateAttributes.structure(fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_forms_of_the_items_show() {
        let at = |works: &[[bool; 2]]| -> Vec<(String, [bool; 2])> {
            let places = works.iter().enumerate();
            places
                .map(|(n, works)| (format!("place {n}"), *works))
                .collect()
        };
        let (both, name, hexadecimal, neither) =
            ([true, true], [false, true], [true, false], [false, false]);
        assert_eq!(
            decide(&at(&[both, hexadecimal]), true),
            Outcome::StandardWorks
        );
        assert_eq!(decide(&at(&[both, name]), true), Outcome::Needs("by_name"));
        let conflict = decide(&at(&[name, both, hexadecimal]), true);
        assert_eq!(
            conflict,
            Outcome::Conflict("place 0 needs by_name, and place 2 refuses it".into())
        );
        assert_eq!(decide(&at(&[both, neither]), true), Outcome::NoValueWorks);
        // Without TTLV, nothing shows that the server has the items.
        assert_eq!(decide(&at(&[name, neither]), false), Outcome::NoValueWorks);
        for found in [at(&[neither]), Vec::new()] {
            let outcome = decide(&found, false);
            assert!(matches!(outcome, Outcome::NotProbed(_)), "{outcome:?}");
        }
    }

    /// Only the subject the probe asks for: not that of another name, nor
    /// one with more than it.
    #[test]
    fn what_is_not_a_certificate_is_nobodys() {
        assert!(!is_own_certificate(b"", "kmipkit-probe-ab12-1"));
    }
}

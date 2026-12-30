//! The fake server as a certificate authority ([`FakeServer::issues`]):
//! *Certify* and *Re-certify* as KMIP says them (2.1 §6.1.6 and §6.1.45),
//! with real X.509 certificates that an authority of its own signs. The
//! subject is that of the request: a PKCS#10 request (*Subject Alternative
//! Name* included) or the attributes *Certificate Subject CN*, *O* and *C*.
//! [`FakeServer::issued_days`] is how long they last.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::objects::{Certificate, KeyBlock, KeyMaterial, ManagedObject};
use kmipkit::protocol::operations::{
    CertifyRequest, CertifyResponse, Payload, ReCertifyRequest, ReCertifyResponse,
};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, KeyFormatType, LinkType,
    RecommendedCurve, ResultReason, State, Tag,
};
use kmipkit::ttlv::Ttlv;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl::rsa::Rsa;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509Name, X509NameRef, X509Req, X509ReqBuilder};

use super::{Failure, FakeServer, invalid, today};

const DAY: i64 = 86_400;

/// The identifier and the name of what [`FakeServer::stock_authority`] puts.
const AUTHORITY: &str = "authority";

/// A new key pair, of P-256.
pub fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// The public key that was registered, in X.509 or as a structure.
fn read(material: &KeyMaterial) -> Option<PKey<Public>> {
    match material {
        KeyMaterial::Bytes(der) => PKey::public_key_from_der(der).ok(),
        KeyMaterial::TransparentEcPublicKey {
            recommended_curve,
            q_string,
        } => {
            let curve = EcGroup::from_curve_name(match recommended_curve.known()? {
                RecommendedCurve::P256 => Nid::X9_62_PRIME256V1,
                RecommendedCurve::P384 => Nid::SECP384R1,
                RecommendedCurve::P521 => Nid::SECP521R1,
                _ => return None,
            });
            let (curve, mut context) = (curve.ok()?, BigNumContext::new().ok()?);
            let point = EcPoint::from_bytes(&curve, q_string, &mut context).ok()?;
            PKey::from_ec_key(EcKey::from_public_key(&curve, &point).ok()?).ok()
        }
        KeyMaterial::TransparentRsaPublicKey {
            modulus,
            public_exponent,
        } => {
            let number = |bytes: &[u8]| BigNum::from_slice(bytes).ok();
            let key = Rsa::from_public_components(number(modulus)?, number(public_exponent)?);
            PKey::from_rsa(key.ok()?).ok()
        }
        _ => None,
    }
}

fn public(key: &PKey<Private>) -> PKey<Public> {
    PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
}

/// The subject `CN=<cn>, O=Example`.
pub fn subject(cn: &str) -> X509Name {
    named(&[(Nid::COMMONNAME, cn), (Nid::ORGANIZATIONNAME, "Example")])
}

fn named(entries: &[(Nid, &str)]) -> X509Name {
    let mut name = X509Name::builder().unwrap();
    for (nid, value) in entries {
        name.append_entry_by_nid(*nid, value).unwrap();
    }
    name.build()
}

/// A PKCS#10 request for `cn` and the host names `hosts`, signed with `key`.
pub fn request(cn: &str, hosts: &[&str], key: &PKeyRef<Private>) -> Vec<u8> {
    let mut request = X509ReqBuilder::new().unwrap();
    request.set_subject_name(&subject(cn)).unwrap();
    request.set_pubkey(key).unwrap();
    if !hosts.is_empty() {
        let mut names = SubjectAlternativeName::new();
        for host in hosts {
            names.dns(host);
        }
        let names = names.build(&request.x509v3_context(None)).unwrap();
        let mut extensions = openssl::stack::Stack::new().unwrap();
        extensions.push(names).unwrap();
        request.add_extensions(&extensions).unwrap();
    }
    request.sign(key, MessageDigest::sha256()).unwrap();
    request.build().to_der().unwrap()
}

/// A certificate of `subject` and the host names `hosts` for `key`, that
/// begins a day ago and ends at `end` (seconds since 1970).
pub fn certificate(
    subject: &X509NameRef,
    hosts: &[&str],
    key: &PKeyRef<Public>,
    end: i64,
) -> Vec<u8> {
    signed(subject, hosts, key, end, &Authority::unknown())
}

/// Who signs a certificate.
pub struct Authority {
    name: X509Name,
    key: PKey<Private>,
}

impl Authority {
    /// One nobody has the certificate of.
    fn unknown() -> Authority {
        Authority {
            name: named(&[(Nid::COMMONNAME, "Fake authority")]),
            key: key(),
        }
    }
}

/// [`certificate`], of `authority`.
fn signed(
    subject: &X509NameRef,
    hosts: &[&str],
    key: &PKeyRef<Public>,
    end: i64,
    authority: &Authority,
) -> Vec<u8> {
    let mut made = X509::builder().unwrap();
    made.set_version(2).unwrap();
    let serial = BigNum::from_u32(0x1234).unwrap();
    made.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    made.set_subject_name(subject).unwrap();
    made.set_issuer_name(&authority.name).unwrap();
    made.set_pubkey(key).unwrap();
    let begin = Asn1Time::from_unix(today() - DAY).unwrap();
    made.set_not_before(&begin).unwrap();
    made.set_not_after(&Asn1Time::from_unix(end).unwrap())
        .unwrap();
    if !hosts.is_empty() {
        let mut names = SubjectAlternativeName::new();
        for host in hosts {
            names.dns(host);
        }
        let names = names.build(&made.x509v3_context(None, None)).unwrap();
        made.append_extension(names).unwrap();
    }
    made.sign(&authority.key, MessageDigest::sha256()).unwrap();
    made.build().to_der().unwrap()
}

/// The host names of a certificate request.
fn hosts(request: &X509Req) -> Vec<String> {
    // The crate reads the names of a certificate only: one is made with the
    // extensions of the request.
    let Ok(extensions) = request.extensions() else {
        return Vec::new();
    };
    let mut made = X509::builder().unwrap();
    for extension in extensions {
        made.append_extension(extension).unwrap();
    }
    hosts_of(&made.build())
}

fn hosts_of(certificate: &X509) -> Vec<String> {
    let names = certificate.subject_alt_names();
    let names = names.iter().flatten().filter_map(|name| name.dnsname());
    names.map(str::to_string).collect()
}

fn object(der: Vec<u8>) -> ManagedObject {
    ManagedObject::Certificate(Certificate {
        certificate_type: CertificateType::X509.into(),
        certificate_value: der,
    })
}

fn refused(why: &str) -> Failure {
    (ResultReason::InvalidField, why.to_string())
}

impl FakeServer {
    /// Puts in the server what the tests of every language look at: the key
    /// pair `web-key` and its certificate `web`, of `CN=web.example.com,
    /// O=Example`, which ends in 10 days; `shop`, with the host names
    /// `shop.example.com` and `www.shop.example.com`, which ends in 200; and
    /// `broken`, whose value is not a certificate. All *Active*.
    pub fn stock_certificates(&mut self, version: Version) {
        let block = || KeyBlock::raw(vec![9; 32], CryptographicAlgorithm::Ec, 256);
        let name = |name: &str| vec![Attribute::Name(Name::new(name))];
        let private = self.store(ManagedObject::PrivateKey(block()), name("web-key"));
        let public_key = self.store(ManagedObject::PublicKey(block()), name("web-key-public"));
        self.link(&private, LinkType::PublicKeyLink, &public_key, version);
        self.link(&public_key, LinkType::PrivateKeyLink, &private, version);
        let end = today() + 10 * DAY;
        let key = self.key_of(&public_key);
        let mut attributes = name("web");
        attributes.push(Attribute::ActivationDate(end - 365 * DAY));
        attributes.push(Attribute::DeactivationDate(end));
        let web = certificate(&subject("web.example.com"), &[], &key, end);
        let web = self.store(object(web), attributes);
        self.link(&web, LinkType::PublicKeyLink, &public_key, version);
        self.link(&public_key, LinkType::CertificateLink, &web, version);
        let shop = certificate(
            &subject("shop.example.com"),
            &["shop.example.com", "www.shop.example.com"],
            &public(&self::key()),
            today() + 200 * DAY,
        );
        let shop = self.store(object(shop), name("shop"));
        let broken = self.store(object(b"not a certificate".to_vec()), name("broken"));
        for id in [private, public_key, web, shop, broken] {
            self.objects.get_mut(&id).expect("just made").state = State::Active;
        }
    }

    /// Puts in the server the certificate `authority`, *Active*, of an authority
    /// that signs what *Certify* asks for with a *Certificate Link* to it.
    pub fn stock_authority(&mut self) {
        let authority = Authority {
            name: subject("KMIPKit test authority"),
            key: key(),
        };
        let (own, end) = (public(&authority.key), today() + 365 * DAY);
        let der = signed(&authority.name, &[], &own, end, &authority);
        let id = self.store(object(der), vec![Attribute::Name(Name::new(AUTHORITY))]);
        self.objects.get_mut(&id).expect("just made").state = State::Active;
        self.renumber(&id, AUTHORITY);
        self.authority = Some(authority);
    }

    /// Who signs a certificate asked for with `attributes`.
    fn parent(&self, attributes: &[Attribute]) -> Result<Authority, Failure> {
        let parent = attributes.iter().find_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == LinkType::CertificateLink => {
                Some(link.linked_object.to_string())
            }
            Attribute::CertificateLink(id) => Some(id.to_string()),
            _ => None,
        });
        match (parent, &self.authority) {
            (None, _) => Ok(Authority::unknown()),
            (Some(id), Some(own)) if id == AUTHORITY => Ok(Authority {
                name: named_as(&own.name),
                key: own.key.clone(),
            }),
            (Some(id), _) => Err(super::not_found(&id)),
        }
    }

    /// The real key of the public key `id`: its own, or one made here where
    /// those of Create Key Pair are not of any algorithm.
    fn key_of(&mut self, id: &str) -> PKey<Public> {
        let block = self.objects.get(id).and_then(|its| its.object.key_block());
        if let Some(own) = block.and_then(KeyBlock::key_material).and_then(read) {
            return own;
        }
        self.certified_keys
            .entry(id.to_string())
            .or_insert_with(|| public(&key()))
            .clone()
    }

    /// The public key `id` as *Get* gives it: the one that is certified.
    pub(super) fn certified(&mut self, id: &str) -> ManagedObject {
        let der = self.key_of(id).public_key_to_der().unwrap();
        ManagedObject::PublicKey(KeyBlock::new(KeyFormatType::X509, der))
    }

    /// The certificate `request` asks for, and its other attributes.
    fn issued(
        &mut self,
        request: Option<Vec<u8>>,
        kind: Option<kmipkit::protocol::Enumerated<CertificateRequestType>>,
        attributes: Vec<Attribute>,
        old: Option<X509>,
        key: Option<PKey<Public>>,
    ) -> Result<(Vec<u8>, Vec<Attribute>), Failure> {
        let end = today() + i64::from(self.issued_days) * DAY;
        let authority = self.parent(&attributes)?;
        let is_subject = |attribute: &Attribute| {
            matches!(
                attribute,
                Attribute::CertificateSubjectCn(_)
                    | Attribute::CertificateSubjectO(_)
                    | Attribute::CertificateSubjectC(_)
            )
        };
        let (subjects, others): (Vec<_>, Vec<_>) = attributes.into_iter().partition(is_subject);
        let (name, names, key) = if let Some(request) = request {
            if kind.and_then(|kind| kind.known()) != Some(CertificateRequestType::Pkcs10) {
                return Err(refused(
                    "a request needs its type, and PKCS#10 is the only one",
                ));
            }
            let request = X509Req::from_der(&request).map_err(|_| {
                (
                    ResultReason::InvalidCsr,
                    "not a PKCS#10 request".to_string(),
                )
            })?;
            let name = named_as(request.subject_name());
            (name, hosts(&request), request.public_key().unwrap())
        } else if let Some(old) = old {
            let name = named_as(old.subject_name());
            (name, hosts_of(&old), old.public_key().unwrap())
        } else {
            let entries: Vec<(Nid, &str)> = subjects
                .iter()
                .filter_map(|attribute| match attribute {
                    Attribute::CertificateSubjectCn(value) => Some((Nid::COMMONNAME, &value[..])),
                    Attribute::CertificateSubjectO(value) => {
                        Some((Nid::ORGANIZATIONNAME, &value[..]))
                    }
                    Attribute::CertificateSubjectC(value) => Some((Nid::COUNTRYNAME, &value[..])),
                    _ => None,
                })
                .collect();
            if entries.is_empty() {
                return Err(refused("the subject is missing"));
            }
            (named(&entries), Vec::new(), key.expect("a public key"))
        };
        let hosts: Vec<&str> = names.iter().map(String::as_str).collect();
        let der = signed(&name, &hosts, &key, end, &authority);
        Ok((der, others))
    }

    pub(super) fn issue(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = CertifyRequest::decode(fields, version).map_err(invalid)?;
        let key = match request.unique_identifier {
            None if request.certificate_request_value.is_some() => None,
            id => {
                let id = self.target(id)?;
                if !matches!(self.object(&id)?.object, ManagedObject::PublicKey(_)) {
                    let why = format!("{id} is not a public key");
                    return Err((ResultReason::InvalidObjectType, why));
                }
                Some(id)
            }
        };
        let public = key.as_ref().map(|id| self.key_of(id));
        let (der, attributes) = self.issued(
            request.certificate_request_value,
            request.certificate_request_type,
            request.attributes.unwrap_or_default(),
            None,
            public,
        )?;
        self.free(&attributes, "")?;
        let id = self.store(object(der), attributes);
        if !self.names_certificates {
            let stored = self.object_mut(&id)?;
            stored.attributes.retain(|own| own.tag() != Tag::Name);
        }
        if let Some(key) = key {
            self.link(&key, LinkType::CertificateLink, &id, version);
            self.link(&id, LinkType::PublicKeyLink, &key, version);
        }
        let refused = std::mem::take(&mut self.refuses_once_rekeyed);
        self.refuses.extend(refused);
        let response = CertifyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn reissue(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = ReCertifyRequest::decode(fields, version).map_err(invalid)?;
        let old = self.target(request.unique_identifier)?;
        let stored = self.object(&old)?;
        let ManagedObject::Certificate(certificate) = &stored.object else {
            let why = format!("{old} is not a certificate");
            return Err((ResultReason::InvalidObjectType, why));
        };
        let x509 = X509::from_der(&certificate.certificate_value)
            .map_err(|_| refused("its value cannot be read"))?;
        let public_key = stored
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Link(link) if link.link_type == LinkType::PublicKeyLink => {
                    Some(link.linked_object.to_string())
                }
                Attribute::PublicKeyLink(id) => Some(id.to_string()),
                _ => None,
            });
        let (der, _) = self.issued(
            request.certificate_request_value,
            request.certificate_request_type,
            request.attributes.unwrap_or_default(),
            Some(x509),
            None,
        )?;
        let id = self.replace(&old, object(der), request.offset, version)?;
        if let Some(key) = public_key {
            self.link(&id, LinkType::PublicKeyLink, &key, version);
            let its = &mut self.object_mut(&key)?.attributes;
            its.retain(|attribute| match attribute {
                Attribute::Link(link) => link.link_type != LinkType::CertificateLink,
                Attribute::CertificateLink(_) => false,
                _ => true,
            });
            self.link(&key, LinkType::CertificateLink, &id, version);
        }
        let response = ReCertifyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }
}

/// A copy of `name`.
fn named_as(name: &X509NameRef) -> X509Name {
    X509Name::from_der(&name.to_der().unwrap()).unwrap()
}

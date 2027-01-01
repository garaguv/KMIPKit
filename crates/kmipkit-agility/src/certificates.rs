//! The certificates of a server (decision 0059): which expire soon, and their
//! renewal. The server is read as the inventory of keys reads it, and the
//! name moves as a migration moves it. Nothing here revokes or destroys a
//! certificate, and once there is a new one no later failure hides it.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, ManagedObject};
use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, CertifyRequest, GetAttributesResponse, GetRequest,
    ReCertifyRequest,
};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, Enumeration, LinkType,
    ObjectType, State, Tag,
};
use kmipkit::{Client, Error};
use openssl::asn1::{Asn1Object, Asn1Time, Asn1TimeRef};
use openssl::bn::{BigNum, BigNumRef};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509NameEntryRef, X509NameRef, X509Req};

use crate::inventory::{Within, keep, locate};
use crate::migration::{Half, Ready, add_name, is_aside, link, links, names_of};
use crate::names::one_line;
use crate::rotation::{
    AnyClient, Failed, date, linked, names_in, now, on_one_line, private_key, public_key,
    search_all, state, today, unread, which,
};
use crate::{InventoryOptions, KeyError, LOG_TARGET, RotationProblem, RotationProblemKind};

/// What is added to the name of a certificate to name the one a
/// [`renew_certificate`] asks *Certify* for, until it has the name itself. It
/// is also how a renewal that stopped is found.
pub const RENEWING_SUFFIX: &str = "-renewing";

/// How far, in seconds, the clock of an authority may be ahead of this one: a
/// certificate just issued begins now for it.
const CLOCKS_APART: i64 = 300;

/// The most names of a certificate a renewal moves: each takes several
/// requests.
const MOST_NAMES: usize = 64;

/// The certificates of a server, as [`certificates`] read them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateInventory {
    /// Every certificate found, in the server's order.
    pub certificates: Vec<InventoryCertificate>,
    /// Whether these are all the server has, as
    /// [`Inventory::complete`](crate::Inventory::complete).
    pub complete: bool,
}

impl CertificateInventory {
    /// As JSON (from 1.6.0 on): what the C library gives its callers. Its
    /// format is in `kmipkit_agility.h`: a key may be added, not changed.
    pub fn to_json(&self) -> String {
        crate::steps::certificates_json(self).to_string()
    }
}

/// A certificate of a server: its attributes, and what its X.509 value says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryCertificate {
    /// Its identifier.
    pub unique_identifier: Identifier,
    /// Its names; one that was renewed has none.
    pub names: Vec<String>,
    /// Its state; `None` if the server does not say, or if it could not be
    /// read, which [`error`](InventoryCertificate::error) tells.
    pub state: Option<State>,
    /// Its subject: `CN=web.example.com, O=Example`.
    pub subject: Option<String>,
    /// Its *Subject Alternative Names*: `DNS:web.example.com`, `IP:10.0.0.1`,
    /// `email:`, `URI:`, `dirName:`; `other name` for one of another type.
    pub alternative_names: Vec<String>,
    /// The subject of who signed it.
    pub issuer: Option<String>,
    /// Its serial number, in hexadecimal.
    pub serial_number: Option<String>,
    /// The algorithm it was signed with, by its name in OpenSSL:
    /// `sha256WithRSAEncryption`, `ecdsa-with-SHA256`; the numbers of its OID
    /// if it has none there (from 1.3.0 on).
    pub signature_algorithm: Option<String>,
    /// The algorithm of its public key: `RSA`, `EC`, `ML-DSA-65`, by its name
    /// in KMIP; if it has none there, as the one of the signature (from 1.3.0
    /// on).
    pub key_algorithm: Option<String>,
    /// The bits of its public key, if it is an RSA, a DSA or an EC one: the
    /// name of the others says their size (from 1.3.0 on).
    pub key_length: Option<u32>,
    /// From when it is valid, in seconds since 1970.
    pub not_before: Option<i64>,
    /// Until when it is valid, in seconds since 1970. It is the date in the
    /// certificate, not the *Deactivation Date* of the object.
    pub not_after: Option<i64>,
    /// Its public key in the server, if it has a link to one.
    pub public_key: Option<Identifier>,
    /// The certificate that replaces it, by its link.
    pub replaced_by: Option<Identifier>,
    /// Whether somebody has to look at it: it ends within the time asked, or
    /// has ended. `None`: not known, its date could not be read, or it ends
    /// and the one that replaces it could not be read. `false` for
    /// one that is not in use: *Deactivated*, *Compromised*, destroyed or
    /// [replaced](InventoryCertificate::replaced_by) by one that is. If that
    /// one is out of use, or [`certificates`] does not find it, it is as if
    /// nothing replaced this.
    pub expiring: Option<bool>,
    /// Why its attributes, its *State* or its value could not be read, or that
    /// those of the one that replaces it could not.
    pub error: Option<String>,
}

/// How a [`renew_certificate`] is done.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub struct RenewOptions {
    /// The seconds until the new certificate is *Active* in the server
    /// (*Offset*). `None` (the default): at once. It is about the object:
    /// the dates in the certificate are the authority's. The name moves at
    /// once all the same.
    pub offset: Option<u32>,
    /// The public key of a new pair in the server, for a certificate of
    /// another key (*Certify*). `None`: the same key (*Re-certify*).
    pub public_key: Option<Identifier>,
    /// A PKCS#10 certificate request, DER or PEM, for a server that asks for
    /// one or for a certificate with other names. If its key is that of the
    /// certificate it is a *Re-certify*, otherwise a *Certify*.
    pub certificate_request: Option<Vec<u8>>,
    /// The attributes of the request. If there are none, a *Certify* of a
    /// [`public_key`](RenewOptions::public_key) has the subject of the old
    /// certificate, as KMIP writes it. Give them if the server wants it
    /// another way. No *Name*: those of the old certificate move. No
    /// *Activation Date* with an [`offset`](RenewOptions::offset), nor in a
    /// *Re-certify* if the old certificate has a *Deactivation Date*.
    pub attributes: Vec<Attribute>,
}

impl RenewOptions {
    /// Sets [`offset`](RenewOptions::offset), in seconds.
    pub fn offset(mut self, seconds: u32) -> RenewOptions {
        self.offset = Some(seconds);
        self
    }

    /// Sets [`public_key`](RenewOptions::public_key).
    pub fn public_key(mut self, id: impl Into<Identifier>) -> RenewOptions {
        self.public_key = Some(id.into());
        self
    }

    /// Sets [`certificate_request`](RenewOptions::certificate_request).
    pub fn certificate_request(mut self, request: impl Into<Vec<u8>>) -> RenewOptions {
        self.certificate_request = Some(request.into());
        self
    }

    /// Adds one of the [`attributes`](RenewOptions::attributes).
    pub fn attribute(mut self, attribute: impl Into<Attribute>) -> RenewOptions {
        self.attributes.push(attribute.into());
        self
    }
}

/// What a [`renew_certificate`] did: the server has the new certificate,
/// whatever [`problems`](Renewed::problems) says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Renewed {
    /// The new certificate, read afterwards. Its
    /// [`expiring`](InventoryCertificate::expiring) is whether it has expired.
    pub created: InventoryCertificate,
    /// The one it replaces, read afterwards. The server keeps it, to be used
    /// until the new one is installed.
    pub replaced: InventoryCertificate,
    /// What is not as it should be although there is a new certificate. Empty
    /// if nothing is.
    pub problems: Vec<RotationProblem>,
}

/// Reads the certificates the client can see and says which end within
/// `within`, or have ended. It changes nothing: it sends *Locate*, in pages,
/// and a *Get Attributes* and a *Get* for each one. The dates are read from the
/// certificate itself, since no attribute of KMIP has them.
///
/// It fails only if they cannot be listed: a *Locate* fails, or they do not end
/// in the [time limit](InventoryOptions::time_limit). A certificate that cannot
/// be read is listed with the [error](InventoryCertificate::error), and
/// [`expiring`](InventoryCertificate::expiring) is `None`: a program that
/// warns has to warn of those too.
///
/// It needs no policy. If the client has the hook of a
/// [`Guard`](crate::Guard), its requests pass it as any other.
pub fn certificates(
    client: &mut Client,
    within: Duration,
    options: InventoryOptions,
) -> Result<CertificateInventory, Error> {
    let client = &mut AnyClient::of(client);
    now(certificates_of(client, within, options)).map_err(|why| client.later(why))
}

/// [`certificates`], with the asynchronous client.
#[cfg(feature = "tokio")]
pub async fn certificates_async(
    client: &mut kmipkit::aio::Client,
    within: Duration,
    options: InventoryOptions,
) -> Result<CertificateInventory, Error> {
    let client = &mut AnyClient::of_async(client);
    let found = certificates_of(client, within, options).await;
    found.map_err(|why| client.later(why))
}

/// Renews the certificate `certificate`: the server issues another with the
/// same subject, and its names move to it. For the same key pair, *Re-certify*;
/// with a [`public_key`](RenewOptions::public_key) or a
/// [`certificate_request`](RenewOptions::certificate_request) of another key,
/// *Certify*.
///
/// The new certificate is read and compared with the old one, both are linked
/// to each other (*Replacement Object Link*, *Replaced Object Link*), and the
/// new one is left *Active*. With *Certify* the names move last, and only if
/// all the rest is right. **With *Re-certify* the server moves them, and writes
/// the links, before anybody can look at the new certificate** (KMIP 2.1
/// §6.1.45): if it is not what it had to be, it has the names already, and the
/// problem says it.
/// **The old certificate is neither revoked nor destroyed**: a program goes on
/// with it until it has the new one.
///
/// If the old one has a *Deactivation Date* and no
/// [`offset`](RenewOptions::offset) was given, an *Offset* of 0 is sent:
/// without one, KMIP copies that date (2.1 §6.1.45) and the server would stop
/// the new certificate on the day of the old one.
///
/// Fails before anything changes if the certificate cannot be read; if it is
/// *Compromised* and the key is the same; if it was already replaced by one of
/// another key than the options say, or by one that is out of use; or if it has
/// *Subject Alternative Names* and the options have neither a request nor
/// attributes for a new key: KMIP has no attribute for them. It fails with the server's error if it does not
/// renew: many do not have *Re-certify*. Once there is a new certificate it
/// does not fail: what goes wrong is in [`Renewed::problems`]. **Look at
/// them** before installing it.
///
/// Call it again if it was interrupted or has problems, with the same
/// options: it goes on with the certificate made before, found by its link,
/// by that of the public key or by its name ([`RENEWING_SUFFIX`]).
pub fn renew_certificate(
    client: &mut Client,
    certificate: impl Into<Identifier>,
    options: &RenewOptions,
) -> Result<Renewed, KeyError> {
    let client = &mut AnyClient::of(client);
    let ended = now(renewed(client, &certificate.into(), options));
    client.ended(ended)
}

/// [`renew_certificate`], with the asynchronous client. A future dropped
/// before it ends leaves the renewal where it was: call it again.
#[cfg(feature = "tokio")]
pub async fn renew_certificate_async(
    client: &mut kmipkit::aio::Client,
    certificate: impl Into<Identifier>,
    options: &RenewOptions,
) -> Result<Renewed, KeyError> {
    let client = &mut AnyClient::of_async(client);
    let ended = renewed(client, &certificate.into(), options).await;
    client.ended(ended)
}

/// What is asked of each certificate.
const WANTED: [Tag; 9] = [
    Tag::ObjectType,
    Tag::State,
    Tag::Name,
    Tag::ActivationDate,
    Tag::DeactivationDate,
    Tag::Link,
    Tag::PublicKeyLink,
    Tag::ReplacementObjectLink,
    Tag::ReplacedObjectLink,
];

/// An empty entry of `id`.
fn unknown(id: &Identifier) -> InventoryCertificate {
    InventoryCertificate {
        unique_identifier: id.clone(),
        names: Vec::new(),
        state: None,
        subject: None,
        alternative_names: Vec::new(),
        issuer: None,
        serial_number: None,
        signature_algorithm: None,
        key_algorithm: None,
        key_length: None,
        not_before: None,
        not_after: None,
        public_key: None,
        replaced_by: None,
        expiring: None,
        error: None,
    }
}

/// A certificate as it was read.
struct Read {
    entry: InventoryCertificate,
    attributes: GetAttributesResponse,
    x509: Option<X509>,
    /// Why its value gave no `x509`: it is read once, and the attributes
    /// again.
    unreadable: Option<String>,
}

impl Read {
    /// `None` if it is not a certificate: the server did not look at the type
    /// it was asked for. An error only if its attributes cannot be read.
    async fn of(
        client: &mut AnyClient<'_>,
        id: &Identifier,
        within: Duration,
    ) -> Result<Option<Read>, Failed> {
        let attributes = client
            .attributes(id, WANTED.into_iter().map(Into::into))
            .await?;
        if is_another(&attributes) {
            return Ok(None);
        }
        let mut read = Read {
            entry: unknown(id),
            attributes,
            x509: None,
            unreadable: None,
        };
        read.told();
        let request = GetRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
        let value = match client.send(&request).await {
            Ok(got) => match got.object {
                ManagedObject::Certificate(certificate) => {
                    if certificate.certificate_type == CertificateType::X509 {
                        Ok(certificate.certificate_value)
                    } else {
                        let kind = certificate.certificate_type;
                        Err(format!("it is a {kind} certificate, not X.509"))
                    }
                }
                other => Err(format!(
                    "the server gave a {} for it",
                    other.object_type().name()
                )),
            },
            Err(error) if error.lost() => return Err(error),
            Err(error) => Err(error.to_string()),
        };
        let parsed = value.and_then(|der| {
            let x509 =
                X509::from_der(&der).and_then(|x509| read.entry.describe(&x509).map(|()| x509));
            x509.map_err(|why| {
                format!("its value is not an X.509 certificate that can be read: {why}")
            })
        });
        match parsed {
            Ok(x509) => read.x509 = Some(x509),
            Err(why) => {
                read.unreadable = Some(why);
                read.told();
            }
        }
        read.entry
            .judge(within, Some(read.entry.replaced_by.is_some()));
        Ok(Some(read))
    }

    /// Writes in the entry what the attributes say.
    fn told(&mut self) {
        let read = &self.attributes;
        self.entry.names = names_in(&read.attributes);
        self.entry.state = state(&read.attributes);
        // Of what was read last: the State that could not be read may be
        // read now, and the value that could not is still not.
        let state = unread(read, &[Tag::State]).map(|_| "its State cannot be read".to_string());
        self.entry.error = match (state, &self.unreadable) {
            (Some(state), Some(value)) => Some(format!("{state}; {value}")),
            (state, value) => state.or_else(|| value.clone()),
        };
        let id = &self.entry.unique_identifier;
        let replaced_by = links(read, LinkType::ReplacementObjectLink).pop();
        self.entry.replaced_by = replaced_by.map(|to| linked(to, id));
        self.entry.public_key = public_key(id, &read.attributes);
    }

    /// Reads its attributes again.
    async fn again(&mut self, client: &mut AnyClient<'_>) -> Result<(), Failed> {
        let id = &self.entry.unique_identifier;
        let wanted = WANTED.into_iter().map(Into::into);
        self.attributes = client.attributes(id, wanted).await?;
        self.told();
        let replaced = self.entry.replaced_by.is_some();
        self.entry.judge(Duration::ZERO, Some(replaced));
        Ok(())
    }
}

/// Whether the server says that it is not a certificate.
fn is_another(read: &GetAttributesResponse) -> bool {
    read.attributes.iter().any(|attribute| {
        matches!(attribute, Attribute::ObjectType(found) if *found != ObjectType::Certificate)
    })
}

/// Whether an object in `state` may be used: one that is not known is not a no.
fn in_use(state: Option<State>) -> bool {
    matches!(state, None | Some(State::Active | State::PreActive))
}

impl InventoryCertificate {
    /// Writes what `x509` says.
    fn describe(&mut self, x509: &X509) -> Result<(), ErrorStack> {
        // First what may fail: an entry says all the certificate says, or
        // nothing of it and why.
        let (not_before, not_after) = (seconds(x509.not_before())?, seconds(x509.not_after())?);
        let serial_number = x509.serial_number().to_bn()?.to_hex_str()?.to_string();
        let der = x509.to_der()?;
        self.not_before = Some(not_before);
        self.not_after = Some(not_after);
        self.subject = Some(in_words(x509.subject_name()));
        self.issuer = Some(in_words(x509.issuer_name()));
        self.serial_number = Some(serial_number);
        self.alternative_names = alternative_names(x509);
        self.signature_algorithm = Some(x509.signature_algorithm().object().to_string());
        self.key_algorithm = key_algorithm(&der);
        let sized = matches!(self.key_algorithm.as_deref(), Some("RSA" | "DSA" | "EC"));
        // A key of a curve OpenSSL does not have is an error of its own.
        let key = sized.then(|| x509.public_key().ok()).flatten();
        self.key_length = key.map(|key| key.bits());
        Ok(())
    }

    /// `replaced`: whether one in use replaces it; `None` if it is not known.
    fn judge(&mut self, within: Duration, replaced: Option<bool>) {
        self.expiring = if !in_use(self.state) || replaced == Some(true) {
            Some(false)
        } else {
            let within = i64::try_from(within.as_secs()).unwrap_or(i64::MAX);
            self.not_after
                .map(|end| end <= today().saturating_add(within))
                .filter(|ends| !ends || replaced.is_some())
        };
    }
}

/// `time` in seconds since 1970.
fn seconds(time: &Asn1TimeRef) -> Result<i64, ErrorStack> {
    let since = Asn1Time::from_unix(0)?.diff(time)?;
    Ok(i64::from(since.days) * 86_400 + i64::from(since.secs))
}

/// The entries of a name: what each is, `CN` or the numbers of its OID if it
/// has no name, and its text.
fn entries(name: &X509NameRef) -> Vec<(String, String)> {
    name.entries()
        .map(|entry| {
            let text = entry.data().to_string();
            let text = text.unwrap_or_else(|_| format!("{:02x?}", entry.data().as_slice()));
            let what = entry.object();
            let short = Some(what.nid()).filter(|nid| *nid != Nid::UNDEF);
            let short = short.and_then(|nid| nid.short_name().ok());
            (short.map_or_else(|| what.to_string(), str::to_string), text)
        })
        .collect()
}

fn in_words(name: &X509NameRef) -> String {
    let entries: Vec<String> = entries(name)
        .into_iter()
        .map(|(what, text)| format!("{what}={text}"))
        .collect();
    entries.join(", ")
}

/// The alternative name of a type that has no text here.
const OTHER_NAME: &str = "other name";

fn alternative_names(x509: &X509) -> Vec<String> {
    let names = x509.subject_alt_names();
    let text = |name: &openssl::x509::GeneralNameRef| {
        let address = |bytes: &[u8]| match *bytes {
            [a, b, c, d] => std::net::Ipv4Addr::new(a, b, c, d).to_string(),
            _ => match <[u8; 16]>::try_from(bytes) {
                Ok(bytes) => std::net::Ipv6Addr::from(bytes).to_string(),
                Err(_) => format!("{bytes:02x?}"),
            },
        };
        let plain = |kind: &str, text: Option<&str>| text.map(|text| format!("{kind}:{text}"));
        plain("DNS", name.dnsname())
            .or_else(|| plain("email", name.email()))
            .or_else(|| plain("URI", name.uri()))
            .or_else(|| {
                name.ipaddress()
                    .map(|bytes| format!("IP:{}", address(bytes)))
            })
            .or_else(|| {
                name.directory_name()
                    .map(|name| format!("dirName:{}", in_words(name)))
            })
            .unwrap_or_else(|| OTHER_NAME.to_string())
    };
    names.iter().flatten().map(text).collect()
}

/// The alternative names of `x509` to compare them: one without a text comes
/// with its DER, `None` if it is not found.
fn names_to_compare(x509: &X509) -> Vec<(String, Option<Vec<u8>>)> {
    let der = x509.to_der().unwrap_or_default();
    let raw = raw_alternative_names(&der).unwrap_or_default();
    let with_der = |(index, text): (usize, String)| {
        let der = if text == OTHER_NAME {
            raw.get(index).map(|name| name.to_vec())
        } else {
            Some(Vec::new())
        };
        (text, der)
    };
    let names = alternative_names(x509).into_iter().enumerate();
    names.map(with_der).collect()
}

/// The DER of each *GeneralName* of the certificate `der` (RFC 5280, 4.1 and
/// 4.2.1.6): the openssl crate gives nothing of those of other types.
fn raw_alternative_names(der: &[u8]) -> Option<Vec<&[u8]>> {
    const EXTENSIONS: u8 = 0xa3;
    const SUBJECT_ALT_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x11];
    let certificate = elements(der)?.first()?.value;
    let signed = elements(certificate)?.first()?.value;
    let signed = elements(signed)?;
    let extensions = signed.iter().find(|one| one.tag == EXTENSIONS)?.value;
    for extension in elements(elements(extensions)?.first()?.value)? {
        let fields = elements(extension.value)?;
        if fields.first()?.whole == SUBJECT_ALT_NAME {
            let names = elements(fields.last()?.value)?.first()?.value;
            return Some(elements(names)?.iter().map(|name| name.whole).collect());
        }
    }
    None
}

/// The *SubjectPublicKeyInfo* of the certificate `der` (RFC 5280, 4.1).
fn key_info(der: &[u8]) -> Option<Element<'_>> {
    const VERSION: u8 = 0xa0;
    let certificate = elements(der)?.first()?.value;
    let signed = elements(elements(certificate)?.first()?.value)?;
    // After the serial number, the signature, the issuer, the dates and the
    // subject.
    let before = 5 + usize::from(signed.first()?.tag == VERSION);
    signed.into_iter().nth(before)
}

/// The algorithm of the public key of the certificate `der`: the openssl crate
/// says it only of a few.
fn key_algorithm(der: &[u8]) -> Option<String> {
    let key = elements(key_info(der)?.value)?;
    let oid = elements(key.first()?.value)?.first()?.value;
    let oid = Asn1Object::from_str(&dotted(oid)?).ok()?;
    Some(match oid.nid() {
        Nid::RSAENCRYPTION | Nid::RSASSAPSS => CryptographicAlgorithm::Rsa.name().to_string(),
        Nid::DSA => CryptographicAlgorithm::Dsa.name().to_string(),
        Nid::X9_62_ID_ECPUBLICKEY => CryptographicAlgorithm::Ec.name().to_string(),
        _ => {
            let name = oid.to_string();
            let mut in_kmip = CryptographicAlgorithm::ENTRIES
                .iter()
                .map(|entry| entry.name);
            // OpenSSL writes ED25519, and KMIP Ed25519.
            let found = in_kmip.find(|known| known.eq_ignore_ascii_case(&name));
            found.map_or(name, str::to_string)
        }
    })
}

/// The numbers of the OID whose DER has the value `oid`.
fn dotted(oid: &[u8]) -> Option<String> {
    let mut numbers = Vec::new();
    let mut number: u64 = 0;
    for byte in oid {
        number = number.checked_mul(128)? + u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if numbers.is_empty() {
                // The first two are in one.
                let first = (number / 40).min(2);
                numbers.push(first.to_string());
                number -= first * 40;
            }
            numbers.push(number.to_string());
            number = 0;
        }
    }
    Some(numbers.join("."))
}

/// An element of DER, with a tag of one byte.
struct Element<'a> {
    tag: u8,
    value: &'a [u8],
    whole: &'a [u8],
}

/// The elements `der` is made of; `None` if it is not.
fn elements(mut der: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut all = Vec::new();
    while let [tag, first, rest @ ..] = der {
        let (length, rest) = if *first < 0x80 {
            (usize::from(*first), rest)
        } else {
            let (length, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let add = |all: usize, byte: &u8| {
                let more = all.checked_mul(256)?;
                more.checked_add(usize::from(*byte))
            };
            (length.iter().try_fold(0, add)?, rest)
        };
        let (value, after) = rest.split_at_checked(length)?;
        all.push(Element {
            tag: *tag,
            value,
            whole: &der[..der.len() - after.len()],
        });
        der = after;
    }
    der.is_empty().then_some(all)
}

/// The subject of `x509` as KMIP's attributes (2.1 §4.6), or what it has that
/// they do not.
fn subject(x509: &X509) -> Result<Vec<Attribute>, String> {
    let attribute = |(entry, (what, text)): (&X509NameEntryRef, (String, String))| {
        Ok(match entry.object().nid() {
            Nid::COMMONNAME => Attribute::CertificateSubjectCn(text),
            Nid::ORGANIZATIONNAME => Attribute::CertificateSubjectO(text),
            Nid::ORGANIZATIONALUNITNAME => Attribute::CertificateSubjectOu(text),
            Nid::PKCS9_EMAILADDRESS => Attribute::CertificateSubjectEmail(text),
            Nid::COUNTRYNAME => Attribute::CertificateSubjectC(text),
            Nid::STATEORPROVINCENAME => Attribute::CertificateSubjectSt(text),
            Nid::LOCALITYNAME => Attribute::CertificateSubjectL(text),
            Nid::USERID => Attribute::CertificateSubjectUid(text),
            Nid::SERIALNUMBER => Attribute::CertificateSubjectSerialNumber(text),
            Nid::TITLE => Attribute::CertificateSubjectTitle(text),
            Nid::DOMAINCOMPONENT => Attribute::CertificateSubjectDc(text),
            Nid::DNQUALIFIER => Attribute::CertificateSubjectDnQualifier(text),
            _ => return Err(what),
        })
    };
    let name = x509.subject_name();
    name.entries().zip(entries(name)).map(attribute).collect()
}

pub(crate) async fn certificates_of(
    client: &mut AnyClient<'_>,
    within: Duration,
    options: InventoryOptions,
) -> Result<CertificateInventory, Failed> {
    client.within = Some(Within::of(options));
    let (found, complete) = locate(client, &[ObjectType::Certificate], options).await?;
    let mut certificates = Vec::new();
    let mut kept = 0;
    // As the inventory of keys: nothing more is asked for once that is no use.
    let mut lost: Option<String> = None;
    for (_, id) in found {
        let read = match &lost {
            Some(why) => Err(why.clone()),
            None => Read::of(client, &id, within).await.map_err(|error| {
                let text = error.to_string();
                if error.lost() {
                    lost = Some(text.clone());
                }
                text
            }),
        };
        let one = match read {
            Ok(None) => continue,
            Ok(Some(read)) => read.entry,
            Err(why) => InventoryCertificate {
                error: Some(why),
                ..unknown(&id)
            },
        };
        let lists = one.names.iter().chain(&one.alternative_names);
        let said = [&one.subject, &one.issuer, &one.serial_number, &one.error];
        keep(&mut kept, lists.chain(said.into_iter().flatten()))?;
        certificates.push(one);
    }
    // One whose replacement is out of use warns again.
    let known: Known = certificates
        .iter()
        .map(|one| {
            let next = one.replaced_by.as_ref().map(Identifier::to_string);
            let used = in_use(one.state);
            // One that could not be read is not known to take its place.
            let used = (!used || one.error.is_none()).then_some(used);
            (one.unique_identifier.to_string(), (used, next))
        })
        .collect();
    for one in &mut certificates {
        if one.replaced_by.is_some() {
            let replaced = is_replaced(&known, &one.unique_identifier.to_string());
            one.judge(within, replaced);
            if one.expiring.is_none() && one.error.is_none() {
                one.error = Some(
                    "it ends, and the certificate that replaces it could not be read".to_string(),
                );
            }
        }
    }
    Ok(CertificateInventory {
        certificates,
        complete,
    })
}

/// Whether each certificate is in use, if it is known, and what replaces it.
type Known = HashMap<String, (Option<bool>, Option<String>)>;

/// Whether what replaces `id`, or what replaces that one, is in use; `None` if
/// one of them may be. One destroyed is not among the `known`.
fn is_replaced(known: &Known, id: &str) -> Option<bool> {
    let after = |id: &str| known.get(id).and_then(|(_, next)| next.as_deref());
    let mut next = after(id);
    let mut found = Some(false);
    // No further than there are certificates: the links may go round.
    for _ in 0..known.len() {
        let Some(one) = next.filter(|one| *one != id) else {
            break;
        };
        match known.get(one) {
            Some((Some(true), _)) => return Some(true),
            Some((None, _)) => found = None,
            _ => {}
        }
        next = after(one);
    }
    found
}

fn is_activation(attribute: &Attribute) -> bool {
    attribute.tag() == Tag::ActivationDate
}

fn refuse(why: String) -> KeyError {
    KeyError::Client(Error::Refused(why))
}

/// The same object: KMIP 3.0 writes a link as a *Reference*.
fn same(one: &Identifier, other: &Identifier) -> bool {
    one.to_string() == other.to_string()
}

/// What the new certificate has to be of.
enum Of {
    /// This key.
    Key(PKey<Public>),
    /// This public key of the server.
    Object(Identifier),
}

pub(crate) async fn renewed(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    options: &RenewOptions,
) -> Result<Renewed, KeyError> {
    if options.public_key.is_some() && options.certificate_request.is_some() {
        return Err(refuse(
            "a certificate is renewed for a public key of the server or with a certificate request, not both".to_string(),
        ));
    }
    if options.attributes.iter().any(|own| own.tag() == Tag::Name) {
        return Err(refuse(
            "a Name was given for the new certificate: those of the old one move to it".to_string(),
        ));
    }
    if options.offset.is_some() && options.attributes.iter().any(is_activation) {
        return Err(refuse(
            "an offset and an Activation Date were given for the new certificate: both say when it is Active, give one".to_string(),
        ));
    }
    let request = options.certificate_request.as_ref().map(|bytes| {
        let request = X509Req::from_der(bytes).or_else(|_| X509Req::from_pem(bytes))?;
        Ok((request.to_der()?, request.public_key()?))
    });
    let request = request.transpose().map_err(|why: ErrorStack| {
        refuse(format!(
            "the certificate request is not a PKCS#10 one: {why}"
        ))
    })?;

    let old = Read::of(client, id, Duration::ZERO).await?;
    let old = old.ok_or_else(|| KeyError::NotKnown(format!("{id} is not a certificate")))?;
    if old.entry.names.len() > MOST_NAMES {
        return Err(refuse(format!(
            "{id} has {} names, and at most {MOST_NAMES} are moved: take away those it does not need",
            old.entry.names.len()
        )));
    }
    let Some(x509) = &old.x509 else {
        return Err(KeyError::NotKnown(format!(
            "{id} is not renewed without knowing what the new one has to be: {}",
            old.entry.error.as_deref().unwrap_or("it could not be read")
        )));
    };
    let key = x509
        .public_key()
        .map_err(|why| KeyError::NotKnown(format!("the key of {id} could not be read: {why}")))?;
    let another = |public: &&Identifier| {
        old.entry
            .public_key
            .as_ref()
            .is_none_or(|own| !same(own, public))
    };
    let of = match (options.public_key.as_ref().filter(another), &request) {
        (Some(public), _) => Some(Of::Object(public.clone())),
        (None, Some((_, its))) if !its.public_eq(&key) => Some(Of::Key(its.clone())),
        _ => None,
    };
    if unread(&old.attributes, &[Tag::State]).is_some() {
        return Err(KeyError::NotKnown(format!(
            "{id} is not renewed: its State cannot be read, and it may be Compromised"
        )));
    }
    let compromised = matches!(
        old.entry.state,
        Some(State::Compromised | State::DestroyedCompromised)
    );
    if of.is_none() && compromised {
        return Err(refuse(format!(
            "{id} is Compromised: renew it with another key"
        )));
    }

    let made = match (&old.entry.replaced_by, &of) {
        (Some(new), _) => Some(new.clone()),
        (None, Some(of)) => made_before(client, &old, of).await?,
        (None, None) => None,
    };
    // Also if there is one already: it may have been Compromised since.
    let public = match &of {
        Some(Of::Object(public)) => Some(public),
        Some(Of::Key(_)) => None,
        None => old.entry.public_key.as_ref(),
    };
    if let Some(public) = public {
        not_compromised(client, id, public).await?;
    }
    let new = match made {
        Some(new) => new,
        None => {
            issue(
                client,
                &old,
                x509,
                of.is_some(),
                request.map(|(der, _)| der),
                options,
            )
            .await?
        }
    };
    let of = of.unwrap_or(Of::Key(key));
    if old.entry.replaced_by.is_some() {
        let out_of_use = |how: String| {
            refuse(format!(
                "{id} was replaced by {new}, which {how}. If {new} took its place, renew {new}. If it never did, take the Replacement Object Link of {id} away, and the names that {new} took from it back to it, and call it again"
            ))
        };
        match Read::of(client, &new, Duration::ZERO).await {
            Err(why) if !why.lost() => {
                return Err(out_of_use(format!("could not be read ({why})")));
            }
            Err(why) => return Err(why.into()),
            Ok(Some(read)) => {
                if let Some(state) = read.entry.state.filter(|state| !in_use(Some(*state))) {
                    return Err(out_of_use(format!("is {}", state.name())));
                }
                // Of another key: it is not the renewal that is asked for.
                if let Some(why) = not_of(client, &read, &of).await? {
                    return Err(refuse(format!(
                        "{id} was already replaced by {new}, and {why}"
                    )));
                }
            }
            Ok(None) => return Err(out_of_use("is not a certificate".to_string())),
        }
    }
    Ok(finish(client, old, &new, &of, options).await)
}

/// Fails if the public key `public`, or its private key, is *Compromised*:
/// *Revoke* changes the *State* of one object, not that of the certificate of
/// the pair. What the server does not say is logged.
async fn not_compromised(
    client: &mut AnyClient<'_>,
    certificate: &Identifier,
    public: &Identifier,
) -> Result<(), KeyError> {
    let mut next = Some(public.clone());
    while let Some(key) = next.take() {
        let wanted = [Tag::State, Tag::Link, Tag::PrivateKeyLink].map(Into::into);
        let unknown = match client.attributes(&key, wanted).await {
            Err(why) if why.lost() => return Err(why.into()),
            Err(why) => why.to_string(),
            Ok(read) => {
                if same(&key, public) {
                    let private = private_key(public, &read.attributes);
                    next = private.filter(|private| !same(private, public));
                }
                match state(&read.attributes) {
                    Some(State::Compromised | State::DestroyedCompromised) => {
                        return Err(refuse(format!(
                            "{certificate} is not renewed for the public key {public}: {key} is Compromised. Renew it with another key"
                        )));
                    }
                    Some(_) => continue,
                    None => "the server does not say its State".to_string(),
                }
            }
        };
        let line = one_line(&format!(
            "whether the key {key} of the certificate {certificate}, which is renewed, is Compromised is not known: {unknown}"
        ));
        log::warn!(target: LOG_TARGET, "{line}");
    }
    Ok(())
}

/// The certificate an earlier renewal made and did not link to the old one.
async fn made_before(
    client: &mut AnyClient<'_>,
    old: &Read,
    of: &Of,
) -> Result<Option<Identifier>, KeyError> {
    let id = &old.entry.unique_identifier;
    if let Of::Object(public) = of {
        let wanted = [Tag::ObjectType, Tag::Link, Tag::CertificateLink].map(Into::into);
        let read = client.attributes(public, wanted).await?;
        let is_public = read.attributes.iter().any(|attribute| {
            matches!(attribute, Attribute::ObjectType(found) if *found == ObjectType::PublicKey)
        });
        if !is_public {
            return Err(KeyError::NotKnown(format!(
                "the server does not say that {public} is a public key"
            )));
        }
        // One revoked since is not gone on with, as when it is found by name.
        let mut made = Vec::new();
        for one in links(&read, LinkType::CertificateLink) {
            let its = linked(one.clone(), public);
            let wanted = [Tag::ObjectType, Tag::State].map(Into::into);
            match client.attributes(&its, wanted).await {
                Err(why) if why.lost() => return Err(why.into()),
                Err(why) => {
                    return Err(refuse(format!(
                        "the public key {public} has a Certificate Link to {one}, which could not be read ({why}): if it was destroyed, take that link away, or renew {id} for another pair"
                    )));
                }
                Ok(read) if is_another(&read) || !in_use(state(&read.attributes)) => {}
                Ok(_) => made.push(one),
            }
        }
        if let Some(one) = made.pop() {
            if !made.is_empty() {
                let message = format!(
                    "the public key {public} has several certificates already ({}, {one}): which one renews {id} is not known",
                    made.join(", ")
                );
                made.push(one);
                let ids = made.into_iter().map(|one| linked(one, public)).collect();
                return Err(KeyError::several(message, ids));
            }
            return Ok(Some(linked(one, public)));
        }
    }
    let Some(waiting) = waiting(old) else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for state in [State::Active, State::PreActive] {
        let also = [Tag::ObjectType.into()];
        let kind = Some(ObjectType::Certificate);
        let named = search_all(client, &waiting, state, kind, &also).await?;
        // The server did not look at the type, and it was asked for two.
        if named.len() > 1 && named.iter().any(|(_, read)| is_another(read)) {
            return Err(KeyError::NotKnown(format!(
                "the server was asked for the certificates named {waiting:?} and gave other objects ({}, {}): whether one of them renews {id} is not known",
                named[0].0, named[1].0
            )));
        }
        found.extend(named);
    }
    found.retain(|(_, read)| !is_another(read));
    match &found[..] {
        [] => Ok(None),
        [(one, _)] => Ok(Some(one.clone())),
        several => Err(KeyError::several(
            format!(
                "several objects are named {waiting:?} ({}, {}): which one renews {id} is not known",
                several[0].0, several[1].0
            ),
            several.iter().map(|(id, _)| id.clone()).collect(),
        )),
    }
}

/// The name of the new certificate until it has that of `old`; `None` if
/// that has none. Of several, the same one each time: KMIP gives them in no
/// order. What it was left with where a name cannot be deleted is not one.
fn waiting(old: &Read) -> Option<String> {
    let id = &old.entry.unique_identifier;
    let own = old.entry.names.iter().filter(|name| !is_aside(name, id));
    let name = own.min()?;
    Some(format!("{name}{RENEWING_SUFFIX}"))
}

/// Asks the server for the certificate.
async fn issue(
    client: &mut AnyClient<'_>,
    old: &Read,
    x509: &X509,
    another_key: bool,
    request: Option<Vec<u8>>,
    options: &RenewOptions,
) -> Result<Identifier, KeyError> {
    let id = &old.entry.unique_identifier;
    let kind = request
        .is_some()
        .then(|| CertificateRequestType::Pkcs10.into());
    let mut attributes = options.attributes.clone();
    if !another_key {
        // KMIP copies the date if there is no Offset.
        let ends = date(&old.attributes, Tag::DeactivationDate).is_some()
            || unread(&old.attributes, &[Tag::DeactivationDate]).is_some();
        if ends && attributes.iter().any(is_activation) {
            return Err(refuse(format!(
                "an Activation Date was given for the new certificate, and {id} has a Deactivation Date, which only an offset moves: give the offset instead"
            )));
        }
        let request = ReCertifyRequest::default().with(|made| {
            made.unique_identifier = Some(id.clone());
            made.certificate_request_type = kind;
            made.certificate_request_value = request;
            made.offset = options.offset.or(ends.then_some(0));
            made.attributes = (!attributes.is_empty()).then_some(attributes);
        });
        return Ok(client.send(&request).await?.unique_identifier);
    }
    if request.is_none() {
        if attributes.is_empty() {
            let cannot = if old.entry.alternative_names.is_empty() {
                subject(x509).map(|subject| attributes = subject).err()
            } else {
                Some("Subject Alternative Names".to_string())
            };
            if let Some(what) = cannot {
                return Err(refuse(format!(
                    "{id} has {what}, and KMIP has no attribute to ask for it in a certificate of another key: give a certificate request, or the attributes the server takes"
                )));
            }
        }
        if !attributes
            .iter()
            .any(|own| own.tag() == Tag::CertificateType)
        {
            attributes.push(Attribute::CertificateType(CertificateType::X509.into()));
        }
    }
    if let Some(seconds) = options.offset.filter(|seconds| *seconds > 0) {
        attributes.push(Attribute::ActivationDate(today() + i64::from(seconds)));
    }
    if let Some(waiting) = waiting(old) {
        attributes.push(Attribute::Name(Name::new(waiting)));
    }
    let request = CertifyRequest::default().with(|made| {
        made.unique_identifier = options.public_key.clone();
        made.certificate_request_type = kind;
        made.certificate_request_value = request;
        made.attributes = (!attributes.is_empty()).then_some(attributes);
    });
    Ok(client.send(&request).await?.unique_identifier)
}

/// Whether the key of the certificate `x509` is the public key `block`; `None`
/// if they cannot be compared.
fn is_key_of(x509: &X509, block: &KeyBlock) -> Option<bool> {
    let der = x509.to_der().ok()?;
    let info = key_info(&der)?;
    // After the algorithm, the key in a BIT STRING, whose first byte says how
    // many bits are not used.
    let plain = elements(info.value)?.get(1)?.value.get(1..)?;
    let bytes = match block.key_material()? {
        KeyMaterial::Bytes(bytes) => &bytes[..],
        KeyMaterial::TransparentEcPublicKey { q_string, .. } => &q_string[..],
        KeyMaterial::TransparentRsaPublicKey {
            modulus,
            public_exponent,
            ..
        } => {
            let rsa = x509.public_key().ok()?.rsa().ok()?;
            let is = |own: &BigNumRef, its: &[u8]| {
                BigNum::from_slice(its).is_ok_and(|its| its.ucmp(own) == Ordering::Equal)
            };
            return Some(is(rsa.n(), modulus) && is(rsa.e(), public_exponent));
        }
        _ => return None,
    };
    if bytes == info.whole || bytes == plain {
        return Some(true);
    }
    // The same key may be written in more than one way.
    let its = PKey::public_key_from_der(bytes)
        .or_else(|_| Rsa::public_key_from_der_pkcs1(bytes).and_then(PKey::from_rsa))
        .ok()?;
    Some(x509.public_key().ok()?.public_eq(&its))
}

/// The public key `id`, in the format the server has it.
async fn key_block(client: &mut AnyClient<'_>, id: &Identifier) -> Result<KeyBlock, Failed> {
    // No Key Format Type: the clients of `Steps` do not know a Get with one.
    let request = GetRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
    match client.send(&request).await?.object {
        ManagedObject::PublicKey(block) => Ok(block),
        other => {
            let kind = other.object_type().name();
            Err(Error::UnexpectedResponse(format!("{id} is a {kind}")).into())
        }
    }
}

/// Why `new` is not of the key it has to be, if it is not.
///
/// The key inside the certificate is what counts, not its own link. If the
/// public key cannot be compared with it, a link of the public key will do.
///
/// An error is the public key that could not be read: that says nothing of
/// whose the certificate is.
async fn not_of(client: &mut AnyClient<'_>, new: &Read, of: &Of) -> Result<Option<String>, Failed> {
    let id = &new.entry.unique_identifier;
    Ok(match of {
        Of::Key(key) => {
            let Some(x509) = &new.x509 else {
                return Ok(None);
            };
            (!x509.public_key().is_ok_and(|its| its.public_eq(key)))
                .then(|| format!("{id} is not of the key it had to be"))
        }
        Of::Object(public) => {
            let its = new.entry.public_key.as_ref();
            if let Some(its) = its.filter(|its| !same(its, public)) {
                return Ok(Some(format!(
                    "{id} is of the public key {its}, not of {public}"
                )));
            }
            let Some(x509) = &new.x509 else {
                return Ok(None);
            };
            let block = key_block(client, public).await;
            if let Err(why) = &block
                && why.lost()
            {
                return block.map(|_| None);
            }
            let is = block.as_ref().map(|block| is_key_of(x509, block));
            if let Ok(Some(is)) = is {
                return Ok((!is)
                    .then(|| format!("the key of {id} is not that of the public key {public}")));
            }
            // The server has to write both links: that of the public key.
            let wanted = [Tag::Link, Tag::CertificateLink].map(Into::into);
            let read = client.attributes(public, wanted).await?;
            if links(&read, LinkType::CertificateLink).contains(&id.to_string()) {
                return Ok(None);
            }
            if its.is_none() {
                return Ok(Some(format!(
                    "no link says that {id} is of the public key {public}"
                )));
            }
            let why = match block {
                Err(why) => why.to_string(),
                Ok(block) => format!("its format is {}", block.key_format_type),
            };
            return Err(Error::UnexpectedResponse(format!(
                "the public key {public} cannot be compared with the one in {id} ({why}), and has no Certificate Link to it"
            ))
            .into());
        }
    })
}

/// Compares the new certificate with the old one, activates it, and sees that
/// the links and the names are those of a renewal.
async fn finish(
    client: &mut AnyClient<'_>,
    mut old: Read,
    id: &Identifier,
    of: &Of,
    options: &RenewOptions,
) -> Renewed {
    use RotationProblemKind::{Dates, NotAsReplaced, ReplacedNotActive, Unread};
    let mut problems = Vec::new();
    let was_active = old.entry.state == Some(State::Active);
    let mut new = match Read::of(client, id, Duration::ZERO).await {
        Ok(Some(new)) => new,
        other => {
            let why = match other {
                Err(why) => why.to_string(),
                Ok(_) => "the server says it is not a certificate".to_string(),
            };
            problems.push(RotationProblem {
                kind: Unread,
                message: format!("the new certificate {id} could not be read: {why}"),
            });
            on_one_line(&mut problems);
            return Renewed {
                created: InventoryCertificate {
                    error: Some(why),
                    ..unknown(id)
                },
                replaced: old.entry,
                problems,
            };
        }
    };
    if let Err((kind, mut message)) =
        settle(client, &old, &mut new, of, options, &mut problems).await
    {
        let mut names = new.entry.names.iter();
        let taken = names.any(|name| !name.ends_with(RENEWING_SUFFIX));
        if matches!(kind, NotAsReplaced | Dates) && taken && !same(&old.entry.unique_identifier, id)
        {
            message.push_str(&format!(
                "; {id} already has the names of the certificate ({:?}): Re-certify moves them in the server",
                new.entry.names
            ));
        }
        problems.push(RotationProblem { kind, message });
    }
    // To say how they were left, whatever happened.
    for read in [&mut new, &mut old] {
        if let Err(why) = read.again(client).await {
            let id = &read.entry.unique_identifier;
            problems.push(RotationProblem {
                kind: Unread,
                message: format!("{id} could not be read afterwards: {why}"),
            });
        }
    }
    if unread(&old.attributes, &[Tag::State]).is_some() {
        problems.push(RotationProblem {
            kind: Unread,
            message: format!(
                "the State of the old certificate {} cannot be read afterwards: the server may have left it out of use",
                old.entry.unique_identifier
            ),
        });
    }
    if let Some(state) = old
        .entry
        .state
        .filter(|state| was_active && *state != State::Active)
    {
        let key = |read: &Read| read.x509.as_ref().and_then(|x509| x509.public_key().ok());
        let same_key = key(&old)
            .zip(key(&new))
            .is_none_or(|(old, new)| old.public_eq(&new));
        let advice = match state {
            State::Compromised | State::DestroyedCompromised if same_key => {
                "do not install the new one if it is of the same key: renew it with another"
            }
            _ => "install the new one now",
        };
        problems.push(RotationProblem {
            kind: ReplacedNotActive,
            message: format!(
                "the server left the old certificate {} {}: {advice}",
                old.entry.unique_identifier,
                state.name()
            ),
        });
    }
    on_one_line(&mut problems);
    Renewed {
        created: new.entry,
        replaced: old.entry,
        problems,
    }
}

/// Leaves the new certificate in the place of the old one; an error where it
/// stops. What does not stop it goes in `problems`.
async fn settle(
    client: &mut AnyClient<'_>,
    old: &Read,
    new: &mut Read,
    of: &Of,
    options: &RenewOptions,
    problems: &mut Vec<RotationProblem>,
) -> Result<(), (RotationProblemKind, String)> {
    use RotationProblemKind::{Dates, NameNotMoved, NotActive, NotAsReplaced, NotLinked, Unread};
    let (old_id, id) = (
        &old.entry.unique_identifier,
        &new.entry.unique_identifier.clone(),
    );
    if same(old_id, id) {
        let why = format!("the server answered with {id}, which is the one to replace");
        return Err((NotAsReplaced, why));
    }
    let (Some(x509), Some(before)) = (&new.x509, &old.x509) else {
        let why = new.entry.error.clone().unwrap_or_default();
        return Err((Unread, format!("the new certificate {id}: {why}")));
    };
    match not_of(client, new, of).await {
        Ok(None) => {}
        Ok(Some(why)) => return Err((NotAsReplaced, why)),
        Err(why) => {
            let why = format!("whose key {id} is of could not be read: {why}");
            return Err((Unread, why));
        }
    }
    // Of the same pair; or of a request, whose key is no object of the server.
    let same_key = x509.public_key().is_ok_and(|key| {
        let own = before.public_key();
        own.is_ok_and(|own| own.public_eq(&key))
    });
    let sorted = |x509: &X509| {
        let mut all = entries(x509.subject_name());
        all.sort();
        all
    };
    if sorted(x509) != sorted(before) {
        let [is, was] = [new, old].map(|read| read.entry.subject.clone().unwrap_or_default());
        return Err((
            NotAsReplaced,
            format!(
                "the subject of the new certificate {id} is {is:?}, and that of {old_id} {was:?}"
            ),
        ));
    }
    let has: HashSet<_> = names_to_compare(x509).into_iter().collect();
    let missing: Vec<String> = names_to_compare(before)
        .into_iter()
        .filter(|name| name.1.is_none() || !has.contains(name))
        .map(|(text, _)| text)
        .collect();
    if !missing.is_empty() {
        let why = format!("the new certificate {id} is not for {missing:?}, as {old_id} is");
        return Err((NotAsReplaced, why));
    }
    let waits = options.offset.unwrap_or(0);
    let asked = options.attributes.iter().find_map(|own| match own {
        Attribute::ActivationDate(date) => Some(*date),
        _ => None,
    });
    let asked = asked.filter(|date| *date > today());
    // When it is to be Active.
    let starts = asked.unwrap_or_else(|| today() + i64::from(waits));
    let begins = new.entry.not_before;
    if let Some(begin) = begins.filter(|it| *it > starts.saturating_add(CLOCKS_APART)) {
        let why = format!(
            "the new certificate {id} is not valid until {begin} (seconds since 1970): call it again then"
        );
        return Err((Dates, why));
    }
    if unread(&new.attributes, &[Tag::DeactivationDate]).is_some() {
        problems.push(RotationProblem {
            kind: Unread,
            message: format!(
                "the Deactivation Date of the new certificate {id} cannot be read: the server may stop it before it ends"
            ),
        });
    }
    let stays = waits > 0 || asked.is_some() || old.entry.state == Some(State::PreActive);
    // The first of the two dates that end it.
    let stops = date(&new.attributes, Tag::DeactivationDate);
    let ends = new.entry.not_after.into_iter().chain(stops).min();
    if let Some(end) = ends {
        let whose =
            "(seconds since 1970), by its own date or by the Deactivation Date of the object";
        if end <= today() {
            let why = format!("the new certificate {id} ended at {end} {whose}");
            return Err((Dates, why));
        }
        if let Some(begin) = begins.filter(|begin| end <= *begin) {
            let why = format!(
                "the new certificate {id} ends at {end} {whose}, and it is not valid until {begin}"
            );
            return Err((Dates, why));
        }
        // One that is left to wait is of use from then on.
        let active = date(&new.attributes, Tag::ActivationDate);
        let active = active.unwrap_or(starts);
        if stays && end <= active {
            let why = format!(
                "the new certificate {id} ends at {end} {whose}, and it is not Active until {active}"
            );
            return Err((Dates, why));
        }
        // Only told: with a new key it may be what is wanted.
        if Some(end) <= old.entry.not_after {
            problems.push(RotationProblem {
                kind: Dates,
                message: format!(
                    "the new certificate {id} does not last longer than {old_id}: it ends at {end} {whose}"
                ),
            });
        }
    }

    if new.entry.state == Some(State::PreActive) && !stays {
        let request =
            ActivateRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
        let mut looked = 0;
        loop {
            let done = client.send(&request).await.map(drop);
            let again = (done.as_ref()).is_err_and(|why| why.looks_again(&mut looked));
            if !again {
                done.map_err(|why| {
                    let why = format!("the new certificate {id} could not be activated: {why}");
                    (NotActive, why)
                })?;
                reread(client, new).await?;
                break;
            }
            // Another connection may be to another server, whose `id` is another object.
            let it_was = which(&new.attributes);
            reread(client, new).await?;
            if which(&new.attributes) != it_was {
                let why = format!(
                    "the new certificate {id} was not activated: the connection was lost, and on the next one {id} is another object: its Initial Date or its names are others"
                );
                return Err((NotActive, why));
            }
            // Another program did it meanwhile.
            if new.entry.state != Some(State::PreActive) {
                break;
            }
        }
    }
    match new.entry.state {
        Some(State::Active) => {}
        Some(State::PreActive) if stays => {}
        None if unread(&new.attributes, &[Tag::State]).is_some() => {
            let why = format!("the State of the new certificate {id} cannot be read");
            return Err((Unread, why));
        }
        state => {
            let found = state.map_or("not said", State::name);
            let why = format!("the state of the new certificate {id} is {found}");
            return Err((NotActive, why));
        }
    }

    // The link of the old one last: it is what says that it was replaced.
    let version = client.version();
    for (from, to, kind) in [
        (&*new, old_id, LinkType::ReplacedObjectLink),
        (old, id, LinkType::ReplacementObjectLink),
    ] {
        let from_id = &from.entry.unique_identifier;
        let to_other = |why: String| (NotLinked, why);
        // The old one was read before a Re-certify, which links it.
        let wanted = [
            Tag::Link,
            Tag::ReplacementObjectLink,
            Tag::ReplacedObjectLink,
        ];
        let read = client.attributes(from_id, wanted.map(Into::into)).await;
        let read = read.map_err(|why| (Unread, format!("{from_id} could not be read: {why}")))?;
        let has = links(&read, kind);
        if has.iter().any(|linked| *linked == to.to_string()) {
            continue;
        }
        if !has.is_empty() {
            let kind = kind.name();
            return Err(to_other(format!(
                "the {kind} of {from_id} is {has:?}, not {to}"
            )));
        }
        let request = AddAttributeRequest::new(link(kind, to, version))
            .with(|made| made.unique_identifier = Some(from_id.clone()));
        client.send(&request).await.map_err(|why| {
            let kind = kind.name();
            to_other(format!(
                "the {kind} of {from_id} could not be written: {why}"
            ))
        })?;
    }
    let public = match of {
        Of::Object(public) => Some(public),
        Of::Key(_) => old.entry.public_key.as_ref().filter(|_| same_key),
    };
    if let Some(public) = public {
        let wanted = [Tag::Link, Tag::CertificateLink].map(Into::into);
        let (kind, message) = match client.attributes(public, wanted).await {
            Ok(read) if links(&read, LinkType::CertificateLink).contains(&id.to_string()) => {
                (None, String::new())
            }
            Ok(_) => (
                Some(NotLinked),
                format!("the public key {public} has no Certificate Link to {id}"),
            ),
            Err(why) => (
                Some(Unread),
                format!("the public key {public} could not be read: {why}"),
            ),
        };
        problems.extend(kind.map(|kind| RotationProblem { kind, message }));
    }

    // Those the old one had, and those a renewal that stopped had taken.
    for read in [old, &*new] {
        if unread(&read.attributes, &[Tag::Name]).is_some() {
            let whose = &read.entry.unique_identifier;
            let why =
                format!("the names of {whose} cannot be read: they may not have moved to {id}");
            return Err((Unread, why));
        }
    }
    if new.entry.names.len() > MOST_NAMES {
        let why = format!(
            "the new certificate {id} has {} names, and at most {MOST_NAMES} are moved: none was",
            new.entry.names.len()
        );
        return Err((NameNotMoved, why));
    }
    let mut names = old.entry.names.clone();
    // What it was left with where a name cannot be deleted is not one of its.
    names.retain(|name| !is_aside(name, old_id));
    let has = new.entry.names.iter();
    for name in has.filter_map(|name| name.strip_suffix(RENEWING_SUFFIX)) {
        if !is_aside(name, old_id) && !names.iter().any(|own| own == name) {
            names.push(name.to_string());
        }
    }
    let unknown = |why: Failed| (Unread, format!("the names could not be read: {why}"));
    for name in names {
        let mut its = names_of(client, id).await.map_err(unknown)?;
        let mut others = names_of(client, old_id).await.map_err(unknown)?;
        let old_has = others.contains(&name);
        others.retain(|other| *other != name);
        let waiting = format!("{name}{RENEWING_SUFFIX}");
        // Before it is taken from the old one: a call that goes on from there
        // knows it by this.
        if !its.contains(&name) && !its.contains(&waiting) {
            add_name(client, id, &waiting).await.map_err(|why| {
                let why = format!("the name {waiting:?} could not be given to {id}, and {name:?} was not taken from {old_id}: {why}");
                (NameNotMoved, why)
            })?;
            its.push(waiting.clone());
        }
        let half = Half {
            kind: ObjectType::Certificate,
            old: old_id.clone(),
            new: id.clone(),
            name,
            waiting,
        };
        let ready = Ready {
            old_has,
            others,
            names: its,
            old_state: None,
            new_state: None,
            new: Vec::new(),
        };
        let moved = half.move_name(client, &ready).await;
        moved.map_err(|why| (NameNotMoved, why))?;
    }
    Ok(())
}

async fn reread(
    client: &mut AnyClient<'_>,
    read: &mut Read,
) -> Result<(), (RotationProblemKind, String)> {
    let again = read.again(client).await;
    again.map_err(|why| {
        let id = &read.entry.unique_identifier;
        let why = format!("the new certificate {id} could not be read: {why}");
        (RotationProblemKind::Unread, why)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oid_is_written_in_numbers() {
        // id-ml-dsa-65, and one whose first number is 2 and second above 39.
        let ml_dsa = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
        assert_eq!(dotted(&ml_dsa).unwrap(), "2.16.840.1.101.3.4.3.18");
        assert_eq!(dotted(&[0x88, 0x37]).unwrap(), "2.999");
        assert_eq!(dotted(&[0x2b, 0x65, 0x70]).unwrap(), "1.3.101.112");
        assert_eq!(dotted(&[0xff; 20]), None);
    }

    /// The attributes of a certificate are read again when a renewal ends:
    /// its error is of what was read last, and of the value, read once.
    #[test]
    fn the_error_of_a_certificate_follows_what_is_read_again() {
        use kmipkit::Version;
        use kmipkit::protocol::operations::{Payload, Response};
        use kmipkit::spec::Enumeration;
        use kmipkit::ttlv::{Ttlv, Value};
        let attributes = |state: Value| {
            let mut fields = vec![
                Ttlv::new(Tag::UniqueIdentifier, Value::TextString("c".to_string())),
                Ttlv::structure(Tag::Attributes, vec![Ttlv::new(Tag::State, state)]),
            ];
            let unread = Attribute::take_unreadable(&mut fields, Version::V2_1);
            let mut read = GetAttributesResponse::decode(&fields, Version::V2_1).unwrap();
            read.set_unread_attributes(unread);
            read
        };
        let active = || attributes(Value::Enumeration(Enumeration::value(State::Active)));
        let garbled = || attributes(Value::TextString("Active".to_string()));
        let mut read = Read {
            entry: unknown(&Identifier::Id("c".to_string())),
            attributes: garbled(),
            x509: None,
            unreadable: None,
        };
        read.told();
        assert_eq!(
            read.entry.error.as_deref(),
            Some("its State cannot be read")
        );
        // Read now, it is no longer said.
        read.attributes = active();
        read.told();
        assert_eq!(
            (read.entry.state, &read.entry.error),
            (Some(State::Active), &None)
        );
        // A value that could not be read is said whatever the State does.
        read.unreadable = Some("its value".to_string());
        read.told();
        assert_eq!(read.entry.error.as_deref(), Some("its value"));
        read.attributes = garbled();
        read.told();
        let both = "its State cannot be read; its value";
        assert_eq!(read.entry.error.as_deref(), Some(both));
    }
}

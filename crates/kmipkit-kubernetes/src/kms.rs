//! What is asked of the KMS: the calls of `kmipkit`, one connection for each
//! look, closed after it. Nothing here knows of Kubernetes but the
//! declarations of [`crate::api`], and nothing outlives the call.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Weak;
use std::time::{Duration, Instant};

use kmipkit::client::{Connection, UnreadableAttributes, Verdict};
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, Name, RevocationReason,
};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{self, KeyBlock, ManagedObject};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, Mask, ObjectType, QueryFunction,
    RecommendedCurve, ResultReason, RevocationReasonCode, SecretDataType, State, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::{DEFAULT_EXCHANGE_TIMEOUT, DEFAULT_TIMEOUT, TlsConfig, TlsVersion};
use kmipkit::ttlv::Limits;
use kmipkit::vendors::{self, Product};
use kmipkit::{Client, Error, Secret, Version, profiles};

use crate::api::{Kept, KmipConnectionSpec, KmipObjectSpec, SecretData, Transport};
use crate::bounds::Bounds;

/// The most characters of a sentence of ours, which may have the words of a
/// server, and of an identifier: what the resources take of one.
const LONGEST: usize = 1024;

/// `text`, cut if it is longer than what is kept of a sentence.
pub(crate) fn short(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(LONGEST) {
        text.truncate(end);
    }
    text
}

/// Why something is not as it was declared: a condition of a resource, or
/// the error of a volume.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// One word, for programs: the `reason` of the condition.
    pub reason: String,
    /// A sentence for people, of 1024 characters at most. Never a secret.
    pub message: String,
}

impl Failure {
    /// A failure with its word and its sentence, which is cut if it is long:
    /// what a server says has no bound of ours.
    pub fn new(reason: &str, message: impl Into<String>) -> Failure {
        Failure {
            reason: reason.into(),
            message: short(message.into()),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.message)
    }
}

/// An error of the library or of the server: `KmipTls`, `KmipServer`... after
/// its kind. Its text never quotes a secret (docs/secrets.md): of a refusal it
/// has the operation, the *Result Reason* and what the library advises, and not
/// the words of the server, which may repeat what it was given.
/// `AuthenticationFailed`, if the server does not take who the client is.
/// `KmipTimeout`, if the look has no time left.
impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        if let Error::Refused(why) = error.cause() {
            return Failure::new("KmipTimeout", why);
        }
        if refused_with(&error, ResultReason::AuthenticationNotSuccessful) {
            return Failure::new(
                "AuthenticationFailed",
                "the server refused who the client is: look at the certificate, and at the user name, \
                 the password or the device, of the Secret of the connection",
            );
        }
        let kind = format!("Kmip{:?}", error.kind());
        let message = match (error.cause(), error.detail()) {
            (Error::Server { .. }, _) => {
                let hint = error.hint().map(|hint| format!(". {hint}"));
                format!("{}{}", without_words(error), hint.unwrap_or_default())
            }
            (_, Some(detail)) => format!("{error} ({detail})"),
            (_, None) => error.to_string(),
        };
        Failure::new(&kind, message)
    }
}

/// `error` without what the server says in its own words.
fn without_words(error: Error) -> Error {
    match error {
        Error::LaterRequest(error) => Error::LaterRequest(Box::new(without_words(*error))),
        Error::Server {
            status,
            reason,
            sent,
            ..
        } => Error::Server {
            status,
            reason,
            message: None,
            sent,
        },
        other => other,
    }
}

/// Whether the server refused a request, and for this reason.
fn refused_with(error: &Error, why: ResultReason) -> bool {
    matches!(error.cause(), Error::Server { reason: Some(reason), .. } if *reason == why)
}

/// The reason of a Secret that is not there.
pub(crate) const SECRET_NOT_FOUND: &str = "SecretNotFound";

/// Who the client is: what the Secret of a connection has.
pub struct Credentials {
    identity: Option<(Vec<u8>, Secret<Vec<u8>>)>,
    ca: Option<Vec<u8>>,
    crl: Option<Vec<u8>>,
    user: Option<(String, Option<Secret<String>>)>,
    device: Option<Credential>,
}

impl Credentials {
    /// Takes `tls.crt`, `tls.key`, `ca.crt`, `ca.crl`, `username`, `password` and the
    /// fields of the device out of the contents of a Secret, and erases the rest.
    pub fn new(data: BTreeMap<String, Vec<u8>>) -> Result<Credentials, Failure> {
        let mut data: BTreeMap<String, Secret<Vec<u8>>> = data
            .into_iter()
            .map(|(key, value)| (key, value.into()))
            .collect();
        let text = |key: &str, value: &Secret<Vec<u8>>| {
            std::str::from_utf8(value).map(str::to_string).map_err(|_| {
                Failure::new(
                    "InvalidSecret",
                    format!("{key} of the Secret of the connection is not text"),
                )
            })
        };
        let mut any = false;
        let fields = [
            "device-serial-number",
            "device-identifier",
            "network-identifier",
            "machine-identifier",
            "media-identifier",
        ];
        let mut device = [const { None }; 5];
        for (field, key) in device.iter_mut().zip(fields) {
            *field = data.get(key).map(|value| text(key, value)).transpose()?;
            any |= field.is_some();
        }
        let password = data.get("device-password");
        if password.is_some() && !any {
            return Err(Failure::new(
                "InvalidSecret",
                "the Secret of the connection has device-password and not device-serial-number or another field of the device",
            ));
        }
        let [serial, identifier, network, machine, media] = device;
        let device = any.then_some(Credential::Device {
            device_serial_number: serial,
            password: password
                .map(|value| text("device-password", value).map(Secret::new))
                .transpose()?,
            device_identifier: identifier,
            network_identifier: network,
            machine_identifier: machine,
            media_identifier: media,
        });
        let identity = match (data.remove("tls.crt"), data.remove("tls.key")) {
            (Some(certificate), Some(key)) => Some((certificate.to_vec(), key)),
            (None, None) if data.contains_key("username") || any => None,
            _ => {
                return Err(Failure::new(
                    "InvalidSecret",
                    "the Secret of the connection needs tls.crt and tls.key, the certificate and the key of the client",
                ));
            }
        };
        if data.contains_key("password") && !data.contains_key("username") {
            return Err(Failure::new(
                "InvalidSecret",
                "the Secret of the connection has password and not username, whose it is",
            ));
        }
        let user = match data.get("username") {
            Some(username) => Some((
                text("username", username)?,
                data.get("password")
                    .map(|value| text("password", value).map(Secret::new))
                    .transpose()?,
            )),
            None => None,
        };
        Ok(Credentials {
            identity,
            ca: data.get("ca.crt").map(|ca| ca.to_vec()),
            crl: data.get("ca.crl").map(|crl| crl.to_vec()),
            user,
            device,
        })
    }
}

/// `PRODUCT VERSION`, or `PRODUCT` alone.
fn product_version(text: &str) -> (&str, &str) {
    match text.rsplit_once(' ') {
        Some((product, version)) if version.starts_with(|c: char| c.is_ascii_digit()) => {
            (product, version)
        }
        _ => (text, ""),
    }
}

/// The product `text` names, for its extensions.
fn product(text: &str) -> Result<Product, Failure> {
    let (name, version) = product_version(text);
    let known = || {
        vendors::ALL
            .iter()
            .map(|vendor| vendor.product)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let vendor = vendors::ALL
        .iter()
        .find(|vendor| vendor.product.eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            invalid(format!(
                "vendors: {name:?} is not a product KMIPKit has the names of: {}",
                known()
            ))
        })?;
    if version.is_empty() {
        return Ok((*vendor).into());
    }
    let numbers: Vec<u16> = version
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    match (numbers.as_slice(), version.split('.').count()) {
        (&[major, minor, patch], 3) => Ok(Product::at(
            vendor,
            vendors::ProductVersion::new(major, minor, patch),
        )),
        _ => Err(invalid(format!(
            "vendors: {version:?} is not a version such as 5.30.0"
        ))),
    }
}

/// A declaration that means nothing.
fn invalid(message: impl Into<String>) -> Failure {
    Failure::new("InvalidSpec", message)
}

fn tls_version(name: &str, text: Option<&str>) -> Result<Option<TlsVersion>, Failure> {
    match text {
        None => Ok(None),
        Some("1.2") => Ok(Some(TlsVersion::Tls12)),
        Some("1.3") => Ok(Some(TlsVersion::Tls13)),
        Some(other) => Err(invalid(format!("{name} {other:?}: 1.2 or 1.3"))),
    }
}

/// Runs `work` with a client connected as `spec` says, and closes it. It asks
/// nothing more of the KMS once the time of `bounds` has passed, or nobody
/// `waits` for the answer.
pub fn with<T>(
    spec: &KmipConnectionSpec,
    who: Credentials,
    bounds: &Bounds,
    waits: Weak<()>,
    work: impl FnOnce(&mut Client) -> Result<T, Failure>,
) -> Result<T, Failure> {
    work(&mut connect(spec, who, bounds, waits)?)
}

fn connect(
    spec: &KmipConnectionSpec,
    who: Credentials,
    bounds: &Bounds,
    waits: Weak<()>,
) -> Result<Client, Failure> {
    let ca = spec
        .ca
        .as_ref()
        .map(|ca| ca.clone().into_bytes())
        .or(who.ca)
        .ok_or_else(|| {
            invalid("no authority to trust: give ca, or ca.crt in the Secret of the connection")
        })?;
    let mut tls = TlsConfig::new().ca_pem(ca);
    if let Some((certificate, key)) = who.identity {
        // The copy is the library's from here on, which erases it.
        tls = tls.identity_pem(certificate, key.to_vec());
    }
    if let Some(name) = &spec.server_name {
        tls = tls.server_name(name);
    }
    if let Some(version) = tls_version("minimumTlsVersion", spec.minimum_tls_version.as_deref())? {
        tls = tls.minimum_version(version);
    }
    if let Some(version) = tls_version("maximumTlsVersion", spec.maximum_tls_version.as_deref())? {
        tls = tls.maximum_version(version);
    }
    if let Some(list) = &spec.cipher_list {
        tls = tls.cipher_list(list);
    }
    if let Some(suites) = &spec.cipher_suites {
        tls = tls.cipher_suites(suites);
    }
    if let Some(groups) = &spec.groups {
        tls = tls.groups(groups);
    }
    if let Some(algorithms) = &spec.signature_algorithms {
        tls = tls.signature_algorithms(algorithms);
    }
    if let Some(lists) = spec.crl.clone().map(String::into_bytes).or(who.crl) {
        tls = tls.crl_pem(lists);
    }
    if spec.require_subject_alt_name {
        tls = tls.require_subject_alt_name();
    }
    if spec.disable_tls_session_reuse {
        tls = tls.disable_session_reuse();
    }
    let time = bounds.time;
    let end = Instant::now() + time;
    // The hook sees every request, those of a call that makes several too.
    let mut builder = Client::builder(&spec.host)
        .tls(tls)
        .limits(limits(bounds.bytes))
        .request_hook(move |_| {
            if waits.strong_count() == 0 {
                Verdict::Refuse("nobody waits for the answer any more".into())
            } else if Instant::now() >= end {
                Verdict::Refuse(format!(
                    "the KMS did not do all that was asked of it in {} seconds",
                    time.as_secs()
                ))
            } else {
                Verdict::Send
            }
        });
    builder = match spec.transport {
        Transport::TtlvTls => builder,
        Transport::TtlvHttps => builder.https(),
        Transport::JsonHttps => builder.https().encoding(Encoding::Json),
        Transport::XmlHttps => builder.https().encoding(Encoding::Xml),
    };
    if let Some(port) = spec.port {
        builder = builder.port(port);
    }
    if let Some(path) = &spec.https_path {
        if spec.transport == Transport::TtlvTls {
            return Err(invalid(
                "httpsPath: the transport is not ttlv-https, json-https or xml-https",
            ));
        }
        builder = builder.https_path(path);
    }
    // None is longer than all the look may take.
    let within = |of: Option<u32>, default: Duration| {
        let asked = of.map_or(default, |seconds| Duration::from_secs(seconds.into()));
        Some(asked.min(time))
    };
    builder = builder
        .timeout(within(spec.timeout_seconds, DEFAULT_TIMEOUT))
        .exchange_timeout(within(
            spec.exchange_timeout_seconds,
            DEFAULT_EXCHANGE_TIMEOUT,
        ));
    if let Some(limit) = spec.connect_timeout_seconds {
        builder = builder.connect_timeout(within(Some(limit), DEFAULT_TIMEOUT));
    }
    if spec.connection == Kept::PerRequest {
        builder = builder.connection(Connection::PerRequest);
    }
    if let Some(text) = &spec.kmip_version {
        let version = Version::ALL
            .into_iter()
            .find(|version| version.to_string() == *text)
            .ok_or_else(|| invalid(format!("kmipVersion {text:?}: 2.0, 2.1 or 3.0")))?;
        builder = builder.version(version);
    }
    if let Some(named) = &spec.profile {
        let (product, version) = product_version(named);
        let profile = profiles::find(product, version)
            .map_err(|error| invalid(format!("profile {named:?}: {error}")))?;
        builder = builder.profile(profile);
    }
    for text in &spec.vendors {
        builder = builder.vendor(product(text)?);
    }
    if let Some((username, password)) = who.user {
        builder = builder.credential(Credential::UsernameAndPassword { username, password });
    }
    if let Some(device) = who.device {
        builder = builder.credential(device);
    }
    Ok(builder.connect()?)
}

/// Asks a *Query* of the server, and gives the KMIP version and what there is to
/// say of the answer. A connection that opened does not say that the server takes
/// the credential, nor does *Discover Versions*, which some answer to anybody.
pub fn check(client: &mut Client) -> Result<(Version, &'static str), Failure> {
    let answer = client.query([QueryFunction::QueryOperations]).send();
    Ok((client.version(), note(answer.map(drop))?))
}

/// What to say of the answer to a *Query*. A server that does not have it, or
/// denies it to this client, has taken who the client is.
fn note(answer: Result<(), Error>) -> Result<&'static str, Failure> {
    match answer {
        Ok(()) => Ok(""),
        Err(error) if refused_with(&error, ResultReason::PermissionDenied) => {
            Ok("; it does not let this client ask it what it does (Query: Permission Denied)")
        }
        Err(error) if refused_with(&error, ResultReason::OperationNotSupported) => {
            Ok("; it cannot be asked what it does (Query: Operation Not Supported)")
        }
        Err(error) => Err(error.into()),
    }
}

/// What the server says of an object. What it does not say is `None`.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    /// Its *Unique Identifier*, of the kind the server gives it.
    pub id: Identifier,
    /// Its *State*.
    pub state: Option<Enumerated<State>>,
    kind: Option<Enumerated<ObjectType>>,
    names: Vec<String>,
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    length: Option<i32>,
    curve: Option<Enumerated<RecommendedCurve>>,
    usage: Option<CryptographicUsageMask>,
}

/// Fails if what the server names an object by is not its identifier, or is too long.
fn check_identifier(id: &Identifier) -> Result<(), Failure> {
    if !matches!(id, Identifier::Id(_) | Identifier::Reference(_)) {
        return Err(Failure::new(
            "KmipInvalidResponse",
            format!("the KMS answers with {id:?}, which is not the identifier of an object"),
        ));
    }
    // It goes to the status and to the logs, which are of everybody.
    let length = id.to_string().chars().count();
    if length > LONGEST {
        return Err(Failure::new(
            "KmipInvalidResponse",
            format!(
                "the KMS gives an object an identifier of {length} characters, and {LONGEST} is the most"
            ),
        ));
    }
    Ok(())
}

/// The attributes of an object; `None` if the server no longer has it, or
/// only its record.
fn read(client: &mut Client, id: &Identifier) -> Result<Option<Found>, Failure> {
    check_identifier(id)?;
    // One that cannot be read is as one the server does not say, but for those
    // that say whether it is the object, and whether it may be used.
    let mut call = client
        .get_attributes(id)
        .unreadable_attributes(UnreadableAttributes::Keep);
    for tag in [
        Tag::ObjectType,
        Tag::State,
        Tag::Name,
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::CryptographicDomainParameters,
        Tag::CryptographicUsageMask,
    ] {
        call = call.attribute(tag);
    }
    let answer = match call.send() {
        Err(Error::Server {
            reason:
                Some(Enumerated::Known(
                    ResultReason::ItemNotFound
                    | ResultReason::ObjectNotFound
                    | ResultReason::ObjectDestroyed,
                )),
            ..
        }) => {
            return Ok(None);
        }
        answer => answer?,
    };
    let needed = [Tag::ObjectType, Tag::State, Tag::Name];
    let unread =
        (answer.unread_attributes.iter()).find(|item| needed.iter().any(|tag| item.tag == *tag));
    if let Some(item) = unread {
        return Err(Failure::new(
            "KmipInvalidResponse",
            format!(
                "the KMS does not say the {} of {id} as KMIP defines it",
                item.tag
            ),
        ));
    }
    let mut found = Found {
        id: id.clone(),
        state: None,
        kind: None,
        names: Vec::new(),
        algorithm: None,
        length: None,
        curve: None,
        usage: None,
    };
    for attribute in answer.attributes {
        match attribute {
            Attribute::ObjectType(kind) => found.kind = Some(kind),
            Attribute::State(state) => found.state = Some(state),
            Attribute::Name(name) => found.names.push(name.value),
            Attribute::CryptographicAlgorithm(algorithm) => found.algorithm = Some(algorithm),
            Attribute::CryptographicLength(length) => found.length = Some(length),
            Attribute::CryptographicDomainParameters(of) => found.curve = of.recommended_curve,
            Attribute::CryptographicUsageMask(usage) => found.usage = Some(usage),
            _ => {}
        }
    }
    let destroyed = [State::Destroyed, State::DestroyedCompromised];
    let gone = found
        .state
        .is_some_and(|state| destroyed.iter().any(|of| state == *of));
    Ok((!gone).then_some(found))
}

/// What one answer may have, in a look whose objects may have so many `bytes`.
fn limits(bytes: usize) -> Limits {
    let mut limits = Limits::default();
    // JSON and XML write each byte with two digits.
    limits.max_message_size = 2 * bytes + 64 * 1024;
    // An item of 8 bytes takes some 180 of memory once it is read.
    limits.max_message_items = 32_768;
    limits
}

/// The most identifiers a *Locate* of a name may bring, page after page: a
/// server that always gives others would never end.
const MOST: usize = 100_000;

/// The most bytes that all of them may have.
const MOST_BYTES: usize = 4 * 1024 * 1024;

/// What the server says has that name, and that type if it is given, however
/// many it gives at a time.
fn locate(
    client: &mut Client,
    name: &str,
    kind: Option<ObjectType>,
) -> Result<Vec<Identifier>, Failure> {
    let located = every_page(|received| {
        let mut call = client.locate().name(name);
        if let Some(kind) = kind {
            call = call.attribute(Attribute::ObjectType(kind.into()));
        }
        if received > 0 {
            call = call.offset_items(i32::try_from(received).unwrap_or(i32::MAX));
        }
        let page = call.send()?;
        Ok((page.unique_identifiers, page.located_items))
    });
    located.map_err(|why| {
        Failure::new(
            &why.reason,
            format!("the search for {name:?}: {}", why.message),
        )
    })
}

/// The identifiers of every page. `page` is given how many came in the pages
/// before, and gives the next one and, if the server says it, how many there are
/// in all. Not all of them is an error, and so is not to know it: a second object
/// would be made in place of the one that is missing, or one taken for the only
/// one with its name.
fn every_page(
    mut page: impl FnMut(usize) -> Result<(Vec<Identifier>, Option<i32>), Failure>,
) -> Result<Vec<Identifier>, Failure> {
    // By their text.
    let mut all = BTreeMap::new();
    let mut bytes = 0;
    let mut received = 0;
    // The most the server has said there are.
    let mut total = None;
    // Whether the page before brought nothing new.
    let mut again = false;
    loop {
        let (ids, located) = page(received)?;
        let before = all.len();
        let is_empty = ids.is_empty();
        received += ids.len();
        for id in ids {
            let text = id.to_string();
            let length = text.len();
            if all.insert(text, id).is_none() {
                bytes += length;
            }
        }
        if all.len() > MOST || bytes > MOST_BYTES {
            let message = format!(
                "the KMS gives more than {MOST} objects, or identifiers of more than {MOST_BYTES} bytes in all"
            );
            return Err(Failure::new("TooMany", message));
        }
        // A server need not say how many there are, and below 0 says nothing.
        total = total.max(located.and_then(|of| usize::try_from(of).ok()));
        if total.is_some_and(|total| all.len() >= total) {
            return Ok(all.into_values().collect());
        }
        // The last page is the one that brings nothing new: an empty one, or the
        // first one again, of a server that does not look at Offset Items: then
        // only the number of them says whether there are more. A server that gives
        // each object twice has such a page too, and others after it.
        if all.len() > before {
            again = false;
        } else if total.is_none() && !is_empty && !again {
            again = true;
        } else {
            let why = match total {
                Some(total) if !is_empty || received < total => {
                    format!("the KMS says it has {total} objects, and gives {before}")
                }
                None if !is_empty => format!(
                    "the KMS may have more objects than the {before} it gives: asked for the next ones, \
                     it gave the same again"
                ),
                _ => return Ok(all.into_values().collect()),
            };
            return Err(Failure::new("Incomplete", why));
        }
    }
}

/// The objects that have that very name, and that type if it is given,
/// whatever the server makes of a *Locate*.
fn find(client: &mut Client, name: &str, kind: Option<ObjectType>) -> Result<Vec<Found>, Failure> {
    let mut all = Vec::new();
    for id in locate(client, name, kind)? {
        let one = read(client, &id)?.filter(|found| {
            found.names.iter().any(|of| of == name)
                && kind.is_none_or(|kind| found.kind.is_none_or(|of| of == kind))
        });
        // Its names are not needed any more, and the server may give many.
        all.extend(one.map(|found| Found {
            names: Vec::new(),
            ..found
        }));
    }
    Ok(all)
}

fn ids(found: &[Found]) -> String {
    found
        .iter()
        .map(|one| one.id.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether the object was revoked: KMIP has no way back from it.
fn revoked(found: &Found) -> bool {
    [State::Deactivated, State::Compromised]
        .iter()
        .any(|of| found.state.is_some_and(|state| state == *of))
}

fn state(found: &Found) -> String {
    found.state.map_or_else(
        || "in a state the server does not say".into(),
        |state| state.to_string(),
    )
}

/// One object as it was declared.
struct Wanted {
    kind: ObjectType,
    name: String,
    algorithm: Option<CryptographicAlgorithm>,
    length: Option<i32>,
    curve: Option<RecommendedCurve>,
    usage: CryptographicUsageMask,
}

fn named<T: Enumeration>(name: &str) -> Result<T, Failure> {
    T::from_name(name).ok_or_else(|| invalid(format!("{name:?} is not a {}", T::SPEC_NAME)))
}

fn mask(names: &[String]) -> Result<CryptographicUsageMask, Failure> {
    names
        .iter()
        .try_fold(CryptographicUsageMask::empty(), |mask, name| {
            CryptographicUsageMask::FLAGS
                .iter()
                .find(|flag| flag.name == name)
                .map(|flag| CryptographicUsageMask::from_bits(mask.bits() | flag.value))
                .ok_or_else(|| {
                    invalid(format!(
                        "{name:?} is not of the {}",
                        CryptographicUsageMask::SPEC_NAME
                    ))
                })
        })
}

/// The objects `spec` declares: one, or the private and the public key.
fn wanted(spec: &KmipObjectSpec) -> Result<Vec<Wanted>, Failure> {
    let name = spec.name.clone();
    match (&spec.symmetric_key, &spec.key_pair, &spec.secret_data) {
        (Some(key), None, None) => Ok(vec![Wanted {
            kind: ObjectType::SymmetricKey,
            name,
            algorithm: Some(named(&key.algorithm)?),
            length: Some(key.length),
            curve: None,
            usage: mask(&key.usage)?,
        }]),
        (None, Some(pair), None) => {
            let half = |kind, name, usage: &[String]| {
                Ok::<_, Failure>(Wanted {
                    kind,
                    name,
                    algorithm: Some(named(&pair.algorithm)?),
                    length: pair.length,
                    curve: pair.curve.as_deref().map(named).transpose()?,
                    usage: mask(usage)?,
                })
            };
            Ok(vec![
                half(ObjectType::PrivateKey, name, &pair.private_key_usage)?,
                half(
                    ObjectType::PublicKey,
                    pair.public_key_name.clone(),
                    &pair.public_key_usage,
                )?,
            ])
        }
        (None, None, Some(_)) => Ok(vec![Wanted {
            kind: ObjectType::SecretData,
            name,
            algorithm: None,
            length: None,
            curve: None,
            usage: CryptographicUsageMask::empty(),
        }]),
        _ => Err(invalid("give one of symmetricKey, keyPair and secretData")),
    }
}

impl Wanted {
    /// What the server says of the object that is not as declared. What it
    /// does not say is not a difference.
    fn differences(&self, found: &Found) -> Vec<String> {
        let mut all = Vec::new();
        let mut compare = |what: &str, wanted: Option<String>, has: Option<String>| {
            if let (Some(wanted), Some(has)) = (wanted, has)
                && wanted != has
            {
                all.push(format!("its {what} is {has}, not {wanted}"));
            }
        };
        let text = |name: &dyn fmt::Display| name.to_string();
        compare(
            "algorithm",
            self.algorithm.map(|of| text(&Enumerated::Known(of))),
            found.algorithm.map(|of| text(&of)),
        );
        compare(
            "length",
            self.length.map(|of| text(&of)),
            found.length.map(|of| text(&of)),
        );
        compare(
            "curve",
            self.curve.map(|of| text(&Enumerated::Known(of))),
            found.curve.map(|of| text(&of)),
        );
        if let Some(has) = found.usage {
            for flag in self
                .usage
                .flags()
                .filter(|flag| has.bits() & flag.value == 0)
            {
                all.push(format!("it may not {}", flag.name));
            }
        }
        all
    }

    /// What the object may do that was not declared.
    fn extra(&self, found: &Found) -> Vec<&'static str> {
        let more = found.usage.map_or(0, |has| has.bits() & !self.usage.bits());
        // Secret data declares no usage: whatever the server gives it is right.
        if self.usage.is_empty() {
            return Vec::new();
        }
        CryptographicUsageMask::from_bits(more)
            .flags()
            .map(|flag| flag.name)
            .collect()
    }
}

/// The objects of a declaration as they are on the server.
#[derive(Debug, PartialEq)]
pub struct Ensured {
    /// One, or the private and the public key.
    pub objects: Vec<Found>,
    /// Whether they were made now.
    pub created: bool,
    /// What they may do that was not declared, as KMIP names it.
    pub extra_usage: Vec<String>,
    /// Whether it is secret data that was there and could not be compared with
    /// its declaration, because the Secret with its value is not.
    pub uncompared: bool,
}

/// Finds the objects `spec` declares, makes them if they were never seen,
/// and activates them if it says so. `known` are the identifiers seen last
/// time; `value` gives the value of secret data, asked for only to register
/// it, or to compare it with the one that is there when it is first seen: who
/// else writes in that KMS may have given the name to another.
///
/// An object that was there and is not is a failure and is not made again: a
/// new key of the same name would hide that the old one is lost, and a server
/// that shows nothing (another client certificate, a restored database) would
/// be filled with new keys.
pub fn ensure(
    client: &mut Client,
    spec: &KmipObjectSpec,
    known: &[String],
    value: impl FnOnce() -> Result<Secret<Vec<u8>>, Failure>,
) -> Result<Ensured, Failure> {
    let wanted = wanted(spec)?;
    let mut objects = Vec::new();
    let mut missing = Vec::new();
    for one in &wanted {
        let mut found = find(client, &one.name, Some(one.kind))?;
        match found.len() {
            0 => missing.push(format!("no {} named {:?}", one.kind.name(), one.name)),
            1 => objects.append(&mut found),
            _ => {
                return Err(Failure::new(
                    "Ambiguous",
                    format!(
                        "{} objects of the KMS are named {:?}: {}",
                        found.len(),
                        one.name,
                        ids(&found)
                    ),
                ));
            }
        }
    }
    let created = missing.len() == wanted.len() && known.is_empty();
    let mut uncompared = false;
    if created {
        for id in create(client, spec, &wanted, value)? {
            objects.push(read(client, &id)?.ok_or_else(|| {
                Failure::new(
                    "Missing",
                    format!("the KMS made {id} and says it has no such object"),
                )
            })?);
        }
    } else if !missing.is_empty() {
        let seen = if known.is_empty() {
            String::new()
        } else {
            format!(" (it was {})", known.join(", "))
        };
        // Declared again, the half of a pair that is left would be found, and
        // the other missed, for ever.
        let first = if objects.is_empty() {
            String::new()
        } else {
            format!(
                "{} is still there: destroy it in the KMS, or take its name from it. Then ",
                ids(&objects)
            )
        };
        return Err(Failure::new(
            "Missing",
            format!(
                "the KMS has {}{seen}. It is not made again: what it protected would still be lost. \
                 To have a new one: {first}delete this resource and declare it again",
                missing.join(" and ")
            ),
        ));
    } else if let (true, Some(secret), [found]) =
        (known.is_empty(), &spec.secret_data, &objects[..])
        && !revoked(found)
    {
        uncompared = !compare(client, found, secret, value)?;
    }
    let mut extra_usage: Vec<String> = Vec::new();
    for (one, found) in wanted.iter().zip(&mut objects) {
        let differences = one.differences(found);
        if !differences.is_empty() {
            return Err(Failure::new(
                "Mismatch",
                format!(
                    "{} is not what is declared: {}",
                    found.id,
                    differences.join("; ")
                ),
            ));
        }
        if revoked(found) {
            return Err(Failure::new(
                "Revoked",
                format!("{} is {}, and KMIP has no way back", found.id, state(found)),
            ));
        }
        if spec.activate && found.state.is_some_and(|state| state == State::PreActive) {
            client.activate(&found.id).send()?;
            if let Some(now) = read(client, &found.id.clone())? {
                *found = now;
            }
        }
        extra_usage.extend(one.extra(found).into_iter().map(str::to_string));
    }
    Ok(Ensured {
        objects,
        created,
        extra_usage,
        uncompared,
    })
}

/// Fails if the secret data `found` is not of the type and the value that
/// `secret` declares. Gives false if the Secret with the value is not there.
fn compare(
    client: &mut Client,
    found: &Found,
    secret: &SecretData,
    value: impl FnOnce() -> Result<Secret<Vec<u8>>, Failure>,
) -> Result<bool, Failure> {
    let value = match value() {
        // It may go once it is registered.
        Err(why) if why.reason == SECRET_NOT_FOUND => return Ok(false),
        value => value?,
    };
    let kind: SecretDataType = named(&secret.kind)?;
    let got = client.get(&found.id).send()?;
    let what = match &got.object {
        ManagedObject::SecretData(data) if data.secret_data_type == kind => {
            let has = bytes(&got.object, &found.id)?;
            if has.len() == value.len() && openssl::memcmp::eq(has, &value) {
                return Ok(true);
            }
            "value"
        }
        // Nor is it if it is an object of another type.
        _ => "type",
    };
    Err(Failure::new(
        "Mismatch",
        format!(
            "{} was in the KMS already, and its {what} is not the one declared: declare another name, \
             or take the name from it",
            found.id
        ),
    ))
}

/// Makes the objects of `spec`.
fn create(
    client: &mut Client,
    spec: &KmipObjectSpec,
    wanted: &[Wanted],
    value: impl FnOnce() -> Result<Secret<Vec<u8>>, Failure>,
) -> Result<Vec<Identifier>, Failure> {
    match (wanted, &spec.secret_data) {
        ([one], Some(secret)) => {
            let kind: SecretDataType = named(&secret.kind)?;
            let object = ManagedObject::SecretData(objects::SecretData::new(
                kind,
                KeyBlock::opaque(value()?),
            ));
            Ok(vec![
                client
                    .register(object)
                    .name(&one.name)
                    .send()?
                    .unique_identifier,
            ])
        }
        ([one], None) => {
            let (Some(algorithm), Some(length)) = (one.algorithm, one.length) else {
                return Err(invalid("a symmetric key has an algorithm and a length"));
            };
            let made = client
                .create_symmetric_key(algorithm, length)
                .name(&one.name)
                .attribute(Attribute::CryptographicUsageMask(one.usage))
                .send()?;
            Ok(vec![made.unique_identifier])
        }
        ([private, public], _) => {
            let mut common = Vec::new();
            common.extend(
                private
                    .algorithm
                    .map(|of| Attribute::CryptographicAlgorithm(of.into())),
            );
            common.extend(private.length.map(Attribute::CryptographicLength));
            common.extend(private.curve.map(|curve| {
                Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(
                    curve,
                ))
            }));
            let own = |one: &Wanted| {
                vec![
                    Attribute::Name(Name::new(&one.name)),
                    Attribute::CryptographicUsageMask(one.usage),
                ]
            };
            let made = client.send(&kmipkit::protocol::operations::CreateKeyPairRequest {
                common_attributes: Some(common),
                private_key_attributes: Some(own(private)),
                public_key_attributes: Some(own(public)),
                ..Default::default()
            })?;
            Ok(vec![
                made.private_key_unique_identifier,
                made.public_key_unique_identifier,
            ])
        }
        _ => Err(invalid("nothing is declared")),
    }
}

/// Why an object was not destroyed, with the field to try if it may be the
/// version of KMIP.
fn not_retired(error: Error, version: Version) -> Failure {
    // INTEROP
    // Date:     2026-12-24
    // Server:   Utimaco ESKM 8.54.9
    // Change:   the condition names the field to try. The version is not
    //           changed nor the request sent again: whoever declares the
    //           connection decides.
    // Reason:   over KMIP 3.0 it denies Deactivate to every user, and over 2.1
    //           the same user may Revoke and Destroy (E10 of its page).
    // Standard: KMIP 3.0, 6.1.14, has Permission Denied among the errors of
    //           Deactivate; who may do it is for the server to say.
    // Tested:   a_destroy_refused_over_kmip_3_0; docs/interop.md.
    let denied = refused_with(&error, ResultReason::PermissionDenied);
    let mut failure = Failure::from(error);
    if denied && version == Version::V3_0 {
        failure.message += ". The connection speaks KMIP 3.0, and some servers let nobody do \
             this over it (Utimaco ESKM 8.54.9): try kmipVersion: \"2.1\" in the KmipConnection";
    }
    failure
}

/// Revokes and destroys the objects `spec` declares, if they are those the
/// operator had seen, or what a rotation of them left under their name.
/// Gives the identifiers destroyed; the rest is not touched. One the operator
/// had seen that is still there and lost its name is a failure: to say nothing
/// would be to say that it was destroyed.
pub fn destroy(
    client: &mut Client,
    spec: &KmipObjectSpec,
    known: &[Identifier],
) -> Result<Vec<String>, Failure> {
    let mut destroyed = Vec::new();
    if known.is_empty() {
        return Ok(destroyed);
    }
    for (index, one) in wanted(spec)?.into_iter().enumerate() {
        let before = destroyed.len();
        let found = find(client, &one.name, Some(one.kind))?;
        let only = found.len() == 1;
        for object in found {
            let id = object.id.to_string();
            if known.iter().any(|known| known.to_string() == id)
                || (only && one.differences(&object).is_empty())
            {
                let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
                let version = client.version();
                let retired = client.retire(&object.id, reason).send();
                retired.map_err(|error| not_retired(error, version))?;
                destroyed.push(id);
            }
        }
        if destroyed.len() == before
            && let Some(id) = known.get(index)
            && read(client, id)?.is_some()
        {
            return Err(Failure::new(
                "Renamed",
                format!(
                    "the KMS still has {id}, and the name {:?} does not lead to it any more. Destroy it \
                     in the KMS, or give it its name back",
                    one.name
                ),
            ));
        }
    }
    Ok(destroyed)
}

/// The bytes of an object, and which one it is.
#[derive(Debug)]
pub struct Material {
    /// Its *Unique Identifier*.
    pub id: String,
    /// Its bytes, erased when dropped.
    pub bytes: Secret<Vec<u8>>,
    /// Its *State*, if it was revoked: one named by its identifier is given
    /// all the same.
    pub revoked: Option<String>,
}

/// The bytes of `object`, if the server gives them as such.
fn bytes<'a>(object: &'a ManagedObject, id: &Identifier) -> Result<&'a [u8], Failure> {
    match object {
        ManagedObject::Certificate(certificate) => Ok(&certificate.certificate_value),
        ManagedObject::OpaqueObject(opaque) => Ok(&opaque.opaque_data_value),
        object => object.key_bytes().ok_or_else(|| {
            Failure::new(
                "NoBytes",
                format!("the KMS gave {id} wrapped, or in a format that is not bytes"),
            )
        }),
    }
}

/// The bytes of the object a name leads to, or of the one with an
/// identifier. By name, it must be one, and not revoked; an identifier is
/// given as the server gives it. `left` is how many bytes the look may still
/// bring, and has those of this object less after.
pub fn fetch(
    client: &mut Client,
    name: Option<&str>,
    id: Option<&str>,
    left: &mut usize,
) -> Result<Material, Failure> {
    let mut of_revoked = None;
    let id = match (name, id) {
        (None, Some(id)) => {
            // A server may give an object and not say its state.
            let id = Identifier::from(id);
            let found = read(client, &id).ok().flatten();
            of_revoked = found.filter(revoked).map(|found| state(&found));
            id
        }
        (Some(name), None) => {
            let mut found = find(client, name, None)?;
            match (found.pop(), found.is_empty()) {
                (None, _) => {
                    return Err(Failure::new(
                        "NotFound",
                        format!("the KMS has no object named {name:?}"),
                    ));
                }
                (Some(last), false) => {
                    found.push(last);
                    return Err(Failure::new(
                        "Ambiguous",
                        format!(
                            "{} objects of the KMS are named {name:?}: {}",
                            found.len(),
                            ids(&found)
                        ),
                    ));
                }
                (Some(one), true) if revoked(&one) => {
                    return Err(Failure::new(
                        "Revoked",
                        format!(
                            "{} ({name:?}) is {}: name its uniqueIdentifier to have it all the same",
                            one.id,
                            state(&one)
                        ),
                    ));
                }
                (Some(one), true) => one.id,
            }
        }
        _ => return Err(invalid("give name or uniqueIdentifier")),
    };
    let got = client.get(&id).send()?;
    let bytes = bytes(&got.object, &id)?;
    *left = left.checked_sub(bytes.len()).ok_or_else(|| {
        Failure::new(
            "TooLarge",
            format!(
                "with the {} bytes of {id} there are more than KMIPKIT_LOOK_BYTES allows",
                bytes.len()
            ),
        )
    })?;
    Ok(Material {
        bytes: bytes.into(),
        id: id.to_string(),
        revoked: of_revoked,
    })
}

#[cfg(test)]
mod tests {
    use kmipkit::spec::ResultStatus;
    use kmipkit::ttlv::{self, Ttlv};

    use super::*;

    /// What is made of the pages of `size` of a server that says it has `located`,
    /// and that looks at *Offset Items* or not; or the reason it failed.
    fn paged(
        ids: &[&str],
        size: usize,
        located: Option<i32>,
        looks: bool,
    ) -> Result<Vec<String>, String> {
        let page = |received| {
            let skipped = if looks { received } else { 0 };
            let page = ids.iter().skip(skipped).take(size);
            Ok((page.map(|id| Identifier::from(*id)).collect(), located))
        };
        match every_page(page) {
            Ok(all) => Ok(all.iter().map(ToString::to_string).collect()),
            Err(failure) => Err(failure.reason),
        }
    }

    #[test]
    fn every_page_is_all_or_an_error() {
        let ids = ["a", "b", "c", "d"];
        let all = Ok(ids.map(String::from).to_vec());
        // Below 0 is as nothing said.
        for located in [Some(4), None, Some(-1)] {
            assert_eq!(paged(&ids, 2, located, true), all, "{located:?}");
        }
        // One that does not look at Offset Items may give them all at once, and
        // has to say how many there are.
        assert_eq!(paged(&ids, 9, Some(4), false), all);
        let incomplete = Err("Incomplete".to_string());
        assert_eq!(paged(&ids, 9, None, false), incomplete);
        assert_eq!(paged(&ids, 2, Some(4), false), incomplete);
        assert_eq!(paged(&ids, 2, Some(5), true), incomplete);
        // Said only with the first page.
        let first = |received| Ok((vec!["a".into()], (received == 0).then_some(2)));
        assert_eq!(every_page(first).unwrap_err().reason, "Incomplete");
        // Each one twice, and counted so.
        let twice = ["a", "a", "b", "b"];
        let both = Ok(vec!["a".to_string(), "b".to_string()]);
        assert_eq!(paged(&twice, 9, Some(4), true), both);
        // And not: the second page has nothing new, and is not the last.
        assert_eq!(paged(&twice, 1, None, true), both);
    }

    #[test]
    fn what_the_answer_to_a_query_says() {
        let refused = |reason: ResultReason| {
            note(Err(Error::Server {
                status: ResultStatus::OperationFailed.into(),
                reason: Some(reason.into()),
                message: Some("not with hunter2".into()),
                sent: None,
            }))
        };
        assert_eq!(note(Ok(())), Ok(""));
        let without = refused(ResultReason::OperationNotSupported).unwrap();
        assert!(without.contains("Not Supported"), "{without}");
        let failure = refused(ResultReason::AuthenticationNotSuccessful).unwrap_err();
        assert_eq!(failure.reason, "AuthenticationFailed");
        assert!(!failure.message.contains("hunter2"), "{failure}");
        let failure = refused(ResultReason::GeneralFailure).unwrap_err();
        assert_eq!(failure.reason, "KmipServer");
        assert_eq!(
            failure.message,
            "KMIP server: request refused (General Failure)"
        );
        // Also after another request, and with what may be done.
        let failure = Failure::from(Error::LaterRequest(Box::new(Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(ResultReason::PermissionDenied.into()),
            message: Some("not with hunter2".into()),
            sent: None,
        })));
        assert!(!failure.message.contains("hunter2"), "{failure}");
        assert!(failure.message.contains("(Permission Denied)"), "{failure}");
        assert!(failure.message.contains("its TLS certificate"), "{failure}");
    }

    /// As text, one of another kind could be the identifier of another object.
    #[test]
    fn an_identifier_is_of_an_object() {
        assert_eq!(check_identifier(&Identifier::Id("1".into())), Ok(()));
        assert_eq!(check_identifier(&Identifier::Reference("1".into())), Ok(()));
        for id in [Identifier::Index(1), Identifier::Name("1".into())] {
            assert_eq!(
                check_identifier(&id).unwrap_err().reason,
                "KmipInvalidResponse"
            );
        }
    }

    #[test]
    fn too_many_are_an_error_also_in_the_last_page() {
        let ids = (0..=MOST).map(|number| number.to_string().into()).collect();
        let located = i32::try_from(MOST + 1).unwrap();
        let failed = every_page(|_| Ok((Vec::clone(&ids), Some(located))));
        assert_eq!(failed.unwrap_err().reason, "TooMany");
    }

    /// Always one more, each as long as an answer can be.
    #[test]
    fn identifiers_have_a_most_in_bytes_too() {
        let mut pages = 0;
        let failed = every_page(|received| {
            pages += 1;
            let id = format!("{received}{}", "i".repeat(999_999));
            Ok((vec![id.into()], None))
        });
        assert_eq!(failed.unwrap_err().reason, "TooMany");
        assert_eq!(pages, MOST_BYTES / 1_000_000 + 1);
    }

    /// They are few bytes, and much memory once they are read.
    #[test]
    fn an_answer_has_so_many_items_and_no_more() {
        let read = |fields: usize| {
            let fields = vec![Ttlv::structure(Tag::Attributes, Vec::new()); fields];
            let answer = Ttlv::structure(Tag::ResponseMessage, fields);
            ttlv::decode_with(&ttlv::encode(&answer).unwrap(), &limits(1024 * 1024))
        };
        assert!(read(32_767).is_ok());
        let refused = read(32_768).unwrap_err();
        assert_eq!(refused.kind, ttlv::DecodeErrorKind::TooManyItems);
    }

    #[test]
    fn a_sentence_is_cut_between_characters() {
        let said = Failure::new("Any", "\u{f1}".repeat(2 * LONGEST)).message;
        assert_eq!(said, "\u{f1}".repeat(LONGEST));
        assert_eq!(short("as it is".into()), "as it is");
    }
}

//! The whole options of a connection: the core's `kmip_options`, plain C
//! data read here into a `ClientBuilder`. Its `credentials` are objects of
//! the other library, which this one cannot read: they come apart, in TTLV.
//!
//! The two libraries share no code of their C side, so its fields are said
//! again: a test keeps them those of `crates/kmipkit-ffi/src/client.rs`, where
//! each is explained, as in `kmipkit.h`.

use std::ffi::{c_char, c_void};
use std::time::Duration;

use kmipkit::client::{
    ClientBuilder, Connection, EnumerationNames, ExtensionNames, HeaderFields, IdentifierCheck,
    JsonDateTimes, JsonNumbers, MaskNames, Negotiation, Retry, Settings, StructureTypes, TagNames,
    TextReading, TimeStamp, UnreadableAttributes, XmlNamespace,
};
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::ttlv::Limits;
use kmipkit::vendors::{self, Product, ProductVersion};
use kmipkit::{Client, Secret, Version};
use zeroize::Zeroizing;

use crate::steps::{kmip_bytes, version_of};
use crate::store::{optional, profile_of};
use crate::{Failure, array_at, bytes_at, sized};

/// The core's `kmip_trace_function`: only whether it is given is looked at.
pub type kmip_trace_function = Option<unsafe extern "C" fn()>;

/// The core's `kmip_request_hook`: the same.
pub type kmip_request_hook = Option<unsafe extern "C" fn()>;

/// The core's `kmip_item`, an object of the other library.
pub enum kmip_item {}

/// The core's `kmip_list` of elements that are read.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_list<T> {
    pub items: *const T,
    pub count: usize,
}

/// The core's `kmip_retry`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_retry {
    pub size: usize,
    pub attempts: u32,
    pub delay_ms: u64,
    pub backoff: u32,
    pub max_delay_ms: u64,
    pub also: kmip_list<u32>,
}

/// The core's `kmip_vendor`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_vendor {
    pub size: usize,
    pub product: *const c_char,
    pub versioned: bool,
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// The core's `kmip_header_fields`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_header_fields {
    pub size: usize,
    pub maximum_response_size: i32,
    pub attestation_capable: *const bool,
    pub attestation_types: kmip_list<u32>,
    pub server_correlation_value: *const c_char,
    pub time_stamp: u32,
    pub time_stamp_at: i64,
}

/// The core's `kmip_options`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_options {
    pub size: usize,
    pub host: *const c_char,
    pub port: u16,
    pub ca_file: *const c_char,
    pub ca_pem: kmip_bytes,
    pub certificate_file: *const c_char,
    pub key_file: *const c_char,
    pub certificate_pem: kmip_bytes,
    pub key_pem: kmip_bytes,
    pub pkcs12: kmip_bytes,
    pub pkcs12_password: *const c_char,
    pub server_name: *const c_char,
    pub insecure_skip_verification: bool,
    pub cipher_list: *const c_char,
    pub cipher_suites: *const c_char,
    pub minimum_tls_version: u32,
    pub https: bool,
    pub https_path: *const c_char,
    pub encoding: u32,
    pub versions: kmip_list<u32>,
    pub timeout_ms: i64,
    pub connect_timeout_ms: i64,
    pub max_message_size: usize,
    pub max_depth: usize,
    pub pool_wait_ms: i64,
    pub username: *const c_char,
    pub password: *const c_char,
    pub vendors: kmip_list<kmip_vendor>,
    pub extension_names: u32,
    pub enumeration_names: u32,
    pub unreadable_attributes: u32,
    pub retry: *const kmip_retry,
    pub connection: u32,
    pub trace: kmip_trace_function,
    pub trace_user: *mut c_void,
    pub key_passphrase: *const c_char,
    pub tag_names: u32,
    pub mask_names: u32,
    pub json_numbers: u32,
    pub json_date_times: u32,
    pub structure_types: u32,
    pub xml_namespace: u32,
    pub text_reading: u32,
    pub negotiation: u32,
    pub profile_product: *const c_char,
    pub profile_version: *const c_char,
    pub keep_unread_answer: i64,
    pub connect_retry: *const kmip_retry,
    pub exchange_timeout_ms: i64,
    pub identifier_check: u32,
    pub maximum_tls_version: u32,
    pub request_hook: kmip_request_hook,
    pub request_hook_user: *mut c_void,
    pub groups: *const c_char,
    pub credentials: kmip_list<*const kmip_item>,
    pub header_fields: *const kmip_header_fields,
    pub signature_algorithms: *const c_char,
    pub crl_file: *const c_char,
    pub version: u32,
    pub ca_files: kmip_list<*const c_char>,
    pub crl_pem: kmip_bytes,
    pub max_message_items: usize,
    pub disable_tls_session_reuse: bool,
    pub require_subject_alt_name: bool,
    pub crl_files: kmip_list<*const c_char>,
}

/// The text at `pointer` of the field `field`, or `None` if it is null.
///
/// # Safety
/// `pointer` is null or a C text.
unsafe fn text(pointer: *const c_char, field: &str) -> Result<Option<String>, Failure> {
    // SAFETY: the caller's promise.
    let text = unsafe { optional(pointer, &format!("options.{field}")) }?;
    Ok(text.map(str::to_string))
}

/// The bytes of the field `field`, or `None` if they are null.
///
/// # Safety
/// `bytes` is null or points to as many bytes as it says.
pub(crate) unsafe fn bytes(bytes: kmip_bytes, field: &str) -> Result<Option<Vec<u8>>, Failure> {
    if bytes.data.is_null() && bytes.len == 0 {
        return Ok(None);
    }
    // SAFETY: the caller's promise.
    unsafe { bytes_at(bytes.data, bytes.len, &format!("options.{field}")) }
        .map(|bytes| Some(bytes.to_vec()))
}

/// The elements of the list `field` of the caller. One that counts some and
/// points to none is a mistake, as in the core.
///
/// # Safety
/// `list` points to as many elements as it says, or is null.
unsafe fn values<'a, T>(list: &'a kmip_list<T>, field: &str) -> Result<&'a [T], Failure> {
    // SAFETY: the caller's promise.
    unsafe { array_at(list.items, list.count, &format!("options.{field}")) }
}

/// How long to wait: 0 is the default, negative no limit.
pub(crate) fn wait(milliseconds: i64) -> Option<Option<Duration>> {
    match milliseconds {
        0 => None,
        ..0 => Some(None),
        1.. => Some(Some(Duration::from_millis(milliseconds.unsigned_abs()))),
    }
}

/// The limits of a message, if one is given; 0 is the default of each.
pub(crate) fn limits(max_message_size: usize, max_depth: usize) -> Option<Limits> {
    let mut limits = Limits::default();
    if max_message_size != 0 {
        limits.max_message_size = max_message_size;
    }
    if max_depth != 0 {
        limits.max_depth = max_depth;
    }
    (max_message_size != 0 || max_depth != 0).then_some(limits)
}

fn not_one_of(field: &str, constants: &str) -> Failure {
    Failure::argument(format!("options.{field} is not one of {constants}_*"))
}

/// One of a pair of constants, 1 and 2; 0 is not given.
pub(crate) fn choice<T>(
    number: u32,
    field: &str,
    [first, second]: [T; 2],
) -> Result<Option<T>, Failure> {
    match number {
        0 => Ok(None),
        1 => Ok(Some(first)),
        2 => Ok(Some(second)),
        _ => Err(not_one_of(field, &format!("KMIP_{}", field.to_uppercase()))),
    }
}

/// What the options say of TLS.
///
/// # Safety
/// The texts and the bytes of `options` keep the rules of `kmipkit.h`.
unsafe fn tls_of(options: &kmip_options) -> Result<TlsConfig, Failure> {
    // SAFETY: the header's contract, passed on.
    let text = |pointer, field| unsafe { text(pointer, field) };
    // SAFETY: the same.
    let bytes = |given, field| unsafe { bytes(given, field) };
    let mut tls = TlsConfig::new();
    if let Some(path) = text(options.ca_file, "ca_file")? {
        tls = tls.ca_file(path);
    }
    // SAFETY: a list of the caller.
    for path in unsafe { values(&options.ca_files, "ca_files") }? {
        let path = text(*path, "ca_files")?;
        tls = tls.ca_file(path.ok_or_else(|| Failure::argument("options.ca_files is null"))?);
    }
    if let Some(pem) = bytes(options.ca_pem, "ca_pem")? {
        tls = tls.ca_pem(pem);
    }
    tls = match (
        text(options.certificate_file, "certificate_file")?,
        text(options.key_file, "key_file")?,
    ) {
        (Some(certificate), Some(key)) => tls.identity_files(certificate, key),
        (None, None) => tls,
        _ => {
            return Err(Failure::argument(
                "options.certificate_file and key_file go together",
            ));
        }
    };
    let key = bytes(options.key_pem, "key_pem")?.map(Zeroizing::new);
    tls = match (bytes(options.certificate_pem, "certificate_pem")?, key) {
        (Some(certificate), Some(mut key)) => {
            tls.identity_pem(certificate, std::mem::take(&mut *key))
        }
        (None, None) => tls,
        _ => {
            return Err(Failure::argument(
                "options.certificate_pem and key_pem go together",
            ));
        }
    };
    if let Some(mut archive) = bytes(options.pkcs12, "pkcs12")?.map(Zeroizing::new) {
        let password = text(options.pkcs12_password, "pkcs12_password")?.unwrap_or_default();
        tls = tls.identity_pkcs12(std::mem::take(&mut *archive), password);
    }
    if let Some(passphrase) = text(options.key_passphrase, "key_passphrase")? {
        tls = tls.key_passphrase(passphrase);
    }
    if let Some(name) = text(options.server_name, "server_name")? {
        tls = tls.server_name(name);
    }
    if options.insecure_skip_verification {
        tls = tls.insecure_skip_verification();
    }
    if options.require_subject_alt_name {
        tls = tls.require_subject_alt_name();
    }
    if let Some(list) = text(options.cipher_list, "cipher_list")? {
        tls = tls.cipher_list(list);
    }
    if let Some(suites) = text(options.cipher_suites, "cipher_suites")? {
        tls = tls.cipher_suites(suites);
    }
    if let Some(groups) = text(options.groups, "groups")? {
        tls = tls.groups(groups);
    }
    if let Some(algorithms) = text(options.signature_algorithms, "signature_algorithms")? {
        tls = tls.signature_algorithms(algorithms);
    }
    if let Some(path) = text(options.crl_file, "crl_file")? {
        tls = tls.crl_file(path);
    }
    // SAFETY: a list of the caller.
    for path in unsafe { values(&options.crl_files, "crl_files") }? {
        let path = text(*path, "crl_files")?;
        tls = tls.crl_file(path.ok_or_else(|| Failure::argument("options.crl_files is null"))?);
    }
    if let Some(pem) = bytes(options.crl_pem, "crl_pem")? {
        tls = tls.crl_pem(pem);
    }
    if options.disable_tls_session_reuse {
        tls = tls.disable_session_reuse();
    }
    let version = |number, field| match number {
        0 => Ok(None),
        12 => Ok(Some(TlsVersion::Tls12)),
        13 => Ok(Some(TlsVersion::Tls13)),
        _ => Err(not_one_of(field, "KMIP_TLS")),
    };
    if let Some(minimum) = version(options.minimum_tls_version, "minimum_tls_version")? {
        tls = tls.minimum_version(minimum);
    }
    if let Some(maximum) = version(options.maximum_tls_version, "maximum_tls_version")? {
        tls = tls.maximum_version(maximum);
    }
    Ok(tls)
}

/// How the client writes and reads what servers write in more than one way.
fn settings_of(options: &kmip_options) -> Result<Settings, Failure> {
    let o = options;
    let mut settings = Settings::new();
    settings.tag_names = choice(
        o.tag_names,
        "tag_names",
        [TagNames::ByName, TagNames::Hexadecimal],
    )?;
    settings.enumeration_names = choice(
        o.enumeration_names,
        "enumeration_names",
        [EnumerationNames::ByName, EnumerationNames::Hexadecimal],
    )?;
    settings.mask_names = choice(
        o.mask_names,
        "mask_names",
        [MaskNames::ByName, MaskNames::Number],
    )?;
    settings.extension_names = choice(
        o.extension_names,
        "extension_names",
        [ExtensionNames::ByName, ExtensionNames::Hexadecimal],
    )?;
    settings.json_numbers = choice(
        o.json_numbers,
        "json_numbers",
        [JsonNumbers::Number, JsonNumbers::Hexadecimal],
    )?;
    settings.json_date_times = choice(
        o.json_date_times,
        "json_date_times",
        [JsonDateTimes::Text, JsonDateTimes::Hexadecimal],
    )?;
    settings.structure_types = choice(
        o.structure_types,
        "structure_types",
        [StructureTypes::Omitted, StructureTypes::Written],
    )?;
    settings.xml_namespace = choice(
        o.xml_namespace,
        "xml_namespace",
        [XmlNamespace::Omitted, XmlNamespace::Written],
    )?;
    settings.text_reading = choice(
        o.text_reading,
        "text_reading",
        [TextReading::Lenient, TextReading::Strict],
    )?;
    settings.unreadable_attributes = choice(
        o.unreadable_attributes,
        "unreadable_attributes",
        [UnreadableAttributes::Fail, UnreadableAttributes::Keep],
    )?;
    settings.keep_unread_answer = match o.keep_unread_answer {
        0 => None,
        ..0 => Some(0),
        1.. => Some(usize::try_from(o.keep_unread_answer).unwrap_or(usize::MAX)),
    };
    settings.identifier_check = choice(
        o.identifier_check,
        "identifier_check",
        [IdentifierCheck::Match, IdentifierCheck::Off],
    )?;
    Ok(settings)
}

/// # Safety
/// `given` is null or a `kmip_retry` that keeps the rules of `kmipkit.h`.
unsafe fn retry_of(given: *const kmip_retry, field: &str) -> Result<Option<Retry>, Failure> {
    // SAFETY: null or a `kmip_retry` of the caller, which starts with its size.
    let Some(given) = (unsafe { sized(given, &format!("options.{field}")) })? else {
        return Ok(None);
    };
    let mut retry = Retry::times(given.attempts).delay(Duration::from_millis(given.delay_ms));
    if given.backoff != 0 {
        retry = retry.backoff(given.backoff);
    }
    if given.max_delay_ms != 0 {
        retry = retry.max_delay(Duration::from_millis(given.max_delay_ms));
    }
    // SAFETY: a list of the caller.
    for operation in unsafe { values(&given.also, &format!("{field}.also")) }? {
        let operation = Operation::from_value(*operation)
            .ok_or_else(|| not_one_of(&format!("{field}.also"), "KMIP_OPERATION"))?;
        retry = retry.also([operation]);
    }
    if given.attempts == 0 && retry != Retry::never() {
        return Err(Failure::argument(format!(
            "options.{field}: it says how to try again, and attempts is 0: say how many"
        )));
    }
    Ok(Some(retry))
}

/// The products of `vendors`, whose elements start with their size, that of
/// the caller's header.
///
/// # Safety
/// `vendors` has as many elements as it says.
unsafe fn products_of(vendors: &kmip_list<kmip_vendor>) -> Result<Vec<Product>, Failure> {
    let mut products = Vec::new();
    if vendors.count == 0 {
        return Ok(products);
    }
    if vendors.items.is_null() {
        return Err(Failure::argument("options.vendors is null"));
    }
    // SAFETY: a list of the caller, of structures that start with their size.
    let step = unsafe { vendors.items.cast::<usize>().read() };
    // Before anything is stepped over.
    if step < size_of::<usize>() || vendors.count > isize::MAX as usize / step {
        return Err(Failure::argument(
            "options.vendors: its count, or the size of its first element, is not one: start each \
             from its _INIT macro",
        ));
    }
    for index in 0..vendors.count {
        // SAFETY: the same: each is `step` bytes after the one before.
        let vendor = unsafe {
            let at = vendors.items.cast::<u8>().add(index * step).cast();
            sized::<kmip_vendor>(at, "options.vendors")
        }?
        .ok_or_else(|| Failure::argument("options.vendors is null"))?;
        if vendor.size != step {
            return Err(Failure::argument(
                "options.vendors has elements of more than one size: start each from its _INIT macro",
            ));
        }
        // SAFETY: null or C text.
        let name = unsafe { text(vendor.product, "vendors.product") }?
            .ok_or_else(|| Failure::argument("options.vendors.product is null"))?;
        let known = vendors::find(&name).ok_or_else(|| {
            Failure::argument(format!("the library knows no product called `{name}`"))
        })?;
        products.push(if vendor.versioned {
            Product::at(
                known,
                ProductVersion::new(vendor.major, vendor.minor, vendor.patch),
            )
        } else {
            Product::from(known)
        });
    }
    Ok(products)
}

/// Those of an *Authentication* structure in TTLV; none if it is null. The
/// version is not agreed yet: one of `versions`, or of all, will do.
///
/// # Safety
/// `given` is null or points to as many bytes as it says.
unsafe fn credentials_of(
    given: kmip_bytes,
    versions: &[Version],
) -> Result<Vec<Credential>, Failure> {
    let wrong = |why: String| Failure::argument(format!("connection.credentials: {why}"));
    // SAFETY: the caller's promise.
    let bytes = match unsafe { bytes_at(given.data, given.len, "connection.credentials") }? {
        [] => return Ok(Vec::new()),
        bytes => bytes,
    };
    let item = kmipkit::ttlv::decode(bytes).map_err(|why| wrong(why.to_string()))?;
    if item.tag != Tag::Authentication {
        return Err(wrong("it is not an Authentication structure".to_string()));
    }
    let versions = if versions.is_empty() {
        &Version::ALL[..]
    } else {
        versions
    };
    let read = |item| {
        let mut why = String::new();
        for version in versions {
            match Credential::decode(item, *version) {
                Ok(credential) => return Ok(credential),
                Err(error) => why = error.to_string(),
            }
        }
        Err(wrong(why))
    };
    item.children().iter().map(read).collect()
}

/// The connection that `options` describe, which are copied. Its TLS apart:
/// a builder given it again reads its files again.
///
/// # Safety
/// `options` is not null and keeps the rules of `kmipkit.h`; `credentials`
/// has as many bytes as it says.
pub(crate) unsafe fn builder(
    options: *const kmip_options,
    credentials: kmip_bytes,
) -> Result<(ClientBuilder, TlsConfig), Failure> {
    // SAFETY: the caller's promise.
    let options = unsafe { sized(options, "options") }?
        .ok_or_else(|| Failure::argument("options is null"))?;
    if options.trace.is_some() || options.request_hook.is_some() {
        return Err(Failure::argument(
            "options.trace and request_hook are not for the options of a store, where nobody calls \
             them: give a client that has them, in connection.connect",
        ));
    }
    if options.credentials.count != 0 {
        return Err(Failure::argument(
            "options.credentials are items of the other library: give them in TTLV, in \
             connection.credentials",
        ));
    }
    // SAFETY: the header's contract, passed on.
    let text = |pointer, field| unsafe { text(pointer, field) };
    let host =
        text(options.host, "host")?.ok_or_else(|| Failure::argument("options.host is required"))?;
    // SAFETY: the same.
    let tls = unsafe { tls_of(&options) }?;
    let mut builder = Client::builder(host);
    if options.port != 0 {
        builder = builder.port(options.port);
    }
    builder = match text(options.https_path, "https_path")? {
        Some(path) => builder.https_path(path),
        None if options.https => builder.https(),
        None => builder,
    };
    builder = builder.encoding(match options.encoding {
        0 => Encoding::Ttlv,
        1 => Encoding::Json,
        2 => Encoding::Xml,
        _ => return Err(not_one_of("encoding", "KMIP_ENCODING")),
    });
    let versions = if options.version == 0 {
        // SAFETY: a list of the caller.
        let versions = unsafe { values(&options.versions, "versions") }?.iter();
        let versions = versions.map(|number| version_of(*number));
        versions.collect::<Result<Vec<Version>, Failure>>()?
    } else {
        vec![version_of(options.version)?]
    };
    if options.version != 0 {
        builder = builder.version(versions[0]);
    } else if !versions.is_empty() {
        builder = builder.versions(versions.clone());
    }
    if let Some(timeout) = wait(options.timeout_ms) {
        builder = builder.timeout(timeout);
    }
    if let Some(timeout) = wait(options.connect_timeout_ms) {
        builder = builder.connect_timeout(timeout);
    }
    if let Some(timeout) = wait(options.exchange_timeout_ms) {
        builder = builder.exchange_timeout(timeout);
    }
    let mut within = limits(options.max_message_size, options.max_depth);
    if options.max_message_items != 0 {
        within.get_or_insert_default().max_message_items = options.max_message_items;
    }
    if let Some(limits) = within {
        builder = builder.limits(limits);
    }
    let password = text(options.password, "password")?.map(Secret::new);
    builder = match text(options.username, "username")? {
        Some(username) => {
            builder.credential(Credential::UsernameAndPassword { username, password })
        }
        None if password.is_none() => builder,
        None => return Err(Failure::argument("options.password needs username")),
    };
    // SAFETY: the caller's promise.
    for credential in unsafe { credentials_of(credentials, &versions) }? {
        builder = builder.credential(credential);
    }
    // SAFETY: the header's contract, passed on.
    for product in unsafe { products_of(&options.vendors) }? {
        builder = builder.vendor(product);
    }
    let product = text(options.profile_product, "profile_product")?;
    let version = text(options.profile_version, "profile_version")?;
    if let Some(profile) = profile_of(product.as_deref(), version.as_deref())? {
        builder = builder.profile(profile);
    }
    builder = builder.settings(settings_of(&options)?);
    if let Some(negotiation) = choice(
        options.negotiation,
        "negotiation",
        [Negotiation::UnreadableIsRefusal, Negotiation::OnlyRefusals],
    )? {
        builder = builder.negotiation(negotiation);
    }
    // SAFETY: the header's contract, passed on, here and below.
    if let Some(retry) = unsafe { retry_of(options.retry, "retry") }? {
        builder = builder.retry(retry);
    }
    // SAFETY: the same.
    if let Some(retry) = unsafe { retry_of(options.connect_retry, "connect_retry") }? {
        builder = builder.connect_retry(retry);
    }
    if let Some(connection) = choice(
        options.connection,
        "connection",
        [Connection::Persistent, Connection::PerRequest],
    )? {
        builder = builder.connection(connection);
    }
    // SAFETY: the same.
    let fields = unsafe { header_fields_of(options.header_fields) }?;
    Ok((builder.header_fields(fields), tls))
}

/// The fields of the header of every request; none if null.
///
/// # Safety
/// `given` is null or keeps the rules of `kmipkit.h`.
unsafe fn header_fields_of(given: *const kmip_header_fields) -> Result<HeaderFields, Failure> {
    let mut fields = HeaderFields::new();
    // SAFETY: the caller's promise.
    let Some(given) = (unsafe { sized(given, "options.header_fields") })? else {
        return Ok(fields);
    };
    if given.maximum_response_size != 0 {
        fields = fields.maximum_response_size(given.maximum_response_size);
    }
    // SAFETY: null or a value of the caller.
    fields.attestation_capable = unsafe { given.attestation_capable.as_ref() }.copied();
    // SAFETY: a list of the caller.
    for number in unsafe { values(&given.attestation_types, "header_fields.attestation_types") }? {
        fields = fields.attestation_type(Enumerated::from_value(*number));
    }
    // SAFETY: null or a C text of the caller.
    fields.server_correlation_value = unsafe {
        text(
            given.server_correlation_value,
            "header_fields.server_correlation_value",
        )
    }?;
    fields.time_stamp = match given.time_stamp {
        0 => None,
        1 => Some(TimeStamp::Omitted),
        2 => Some(TimeStamp::Now),
        3 => Some(TimeStamp::At(given.time_stamp_at)),
        _ => return Err(not_one_of("header_fields.time_stamp", "KMIP_TIME_STAMP")),
    };
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use kmipkit::spec::{AttestationType, CredentialType};
    use kmipkit::ttlv::{self, Ttlv, Value};

    use super::*;

    /// The fields of `pub struct name` in `source`, and their types.
    fn fields<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        // By lines: on Windows git may have written them with "\r\n".
        let start = format!("pub struct {name} {{");
        let after = source.lines().skip_while(|line| *line != start).skip(1);
        after
            .take_while(|line| *line != "}")
            .map(str::trim)
            .filter(|line| line.starts_with("pub "))
            .collect()
    }

    /// The structures said again here are those of the core.
    #[test]
    fn the_options_are_those_of_the_core() {
        let core = include_str!("../../kmipkit-ffi/src/client.rs");
        let ours = include_str!("options.rs");
        for name in [
            "kmip_options",
            "kmip_retry",
            "kmip_vendor",
            "kmip_header_fields",
        ] {
            assert_eq!(fields(ours, name), fields(core, name), "{name}");
            assert!(!fields(ours, name).is_empty());
        }
        let core = include_str!("../../kmipkit-ffi/src/relay.rs");
        let ours = include_str!("store.rs");
        assert_eq!(fields(ours, "kmip_relay"), fields(core, "kmip_relay"));
        assert_eq!(fields(ours, "kmip_relay").len(), 10);
    }

    /// The fields of the header are read, whole, and an unknown time is said.
    #[test]
    fn the_fields_of_the_header_are_read() {
        let (capable, types) = (false, [AttestationType::TpmQuote.value()]);
        let mut given = kmip_header_fields {
            size: size_of::<kmip_header_fields>(),
            maximum_response_size: 4096,
            attestation_capable: &capable,
            attestation_types: kmip_list {
                items: types.as_ptr(),
                count: types.len(),
            },
            server_correlation_value: c"answer-1".as_ptr(),
            time_stamp: 3,
            time_stamp_at: 7,
        };
        // SAFETY: what they point to lives until the end of the test.
        let read = |given: &kmip_header_fields| unsafe { header_fields_of(given) };
        let wanted = HeaderFields::new()
            .maximum_response_size(4096)
            .attestation_capable(false)
            .attestation_type(AttestationType::TpmQuote)
            .server_correlation_value("answer-1")
            .time_stamp(TimeStamp::At(7));
        assert_eq!(read(&given).ok(), Some(wanted));
        given.time_stamp = 4;
        assert!(read(&given).is_err());
        // SAFETY: null is none.
        let none = unsafe { header_fields_of(std::ptr::null()) };
        assert_eq!(none.ok(), Some(HeaderFields::new()));
    }

    /// The fields that nothing of a store shows: the others are looked at from
    /// outside, by `agility_settings_of_a_connection` in every language.
    #[test]
    fn what_a_store_does_not_show_is_read_too() {
        let also = [Operation::Create.value(), 99];
        let retry = |backoff, count| kmip_retry {
            size: size_of::<kmip_retry>(),
            attempts: 3,
            delay_ms: 5,
            backoff,
            max_delay_ms: 700,
            also: kmip_list {
                items: also.as_ptr(),
                count,
            },
        };
        let (whole, wrong) = (retry(9, 1), retry(9, 2));
        let read = |change: &dyn Fn(&mut kmip_options)| {
            // SAFETY: all zero is KMIP_OPTIONS_INIT without its size.
            let mut options: kmip_options = unsafe { std::mem::zeroed() };
            options.size = size_of::<kmip_options>();
            options.host = c"kms.example.com".as_ptr();
            change(&mut options);
            let none = kmip_bytes {
                data: std::ptr::null(),
                len: 0,
            };
            // SAFETY: what they point to lives until the end of the test.
            let read = unsafe { builder(&options, none) };
            read.map(|(builder, _)| format!("{builder:?}"))
                .unwrap_or_else(|_| "refused".into())
        };
        let plain = read(&|_| {});
        type Change<'a> = &'a dyn Fn(&mut kmip_options);
        let changes: [(Change<'_>, &str); 9] = [
            (&|o| o.mask_names = 1, "mask_names: Some(ByName)"),
            (&|o| o.mask_names = 2, "mask_names: Some(Number)"),
            (&|o| o.extension_names = 1, "extension_names: Some(ByName)"),
            (
                &|o| o.extension_names = 2,
                "extension_names: Some(Hexadecimal)",
            ),
            (
                &|o| o.keep_unread_answer = -1,
                "keep_unread_answer: Some(0)",
            ),
            (
                &|o| o.keep_unread_answer = 64,
                "keep_unread_answer: Some(64)",
            ),
            (&|o| o.connection = 1, "connection: Persistent"),
            (
                &|o| o.negotiation = 1,
                "negotiation: Some(UnreadableIsRefusal)",
            ),
            (&|o| o.retry = &raw const whole, "backoff: 9"),
        ];
        for (change, says) in changes {
            let read = read(change);
            assert!(read.contains(says), "{says}: {read}");
            assert!(read != plain || says == "connection: Persistent", "{says}");
        }
        assert!(read(&|o| o.retry = &raw const whole).contains("Create"));
        let refused: [Change<'_>; 6] = [
            &|o| o.mask_names = 3,
            &|o| o.negotiation = 3,
            &|o| o.connection = 3,
            &|o| o.encoding = 3,
            &|o| o.minimum_tls_version = 11,
            &|o| o.retry = &raw const wrong,
        ];
        for change in refused {
            assert_eq!(read(change), "refused");
        }
    }

    /// The credentials given apart are the builder's, after the user name.
    #[test]
    fn credentials_come_in_ttlv() {
        let device = |tag| {
            Ttlv::structure(
                tag,
                vec![Ttlv::structure(
                    Tag::Credential,
                    vec![
                        Ttlv::new(
                            Tag::CredentialType,
                            Value::Enumeration(CredentialType::Device.value()),
                        ),
                        Ttlv::structure(
                            Tag::CredentialValue,
                            vec![Ttlv::new(
                                Tag::DeviceSerialNumber,
                                Value::TextString("SN-0042".into()),
                            )],
                        ),
                    ],
                )],
            )
        };
        let read = |item: &Ttlv| {
            let encoded = ttlv::encode(item).unwrap();
            // SAFETY: all zero is KMIP_OPTIONS_INIT without its size.
            let mut options: kmip_options = unsafe { std::mem::zeroed() };
            options.size = size_of::<kmip_options>();
            options.host = c"kms.example.com".as_ptr();
            options.username = c"alice".as_ptr();
            let given = kmip_bytes {
                data: encoded.as_ptr(),
                len: encoded.len(),
            };
            // SAFETY: both are alive, and texts end in NUL.
            unsafe { builder(&options, given) }.map(|(builder, _)| format!("{builder:?}"))
        };
        let shown = read(&device(Tag::Authentication)).unwrap_or_else(|_| panic!("refused"));
        let (user, serial) = (shown.find("alice"), shown.find("SN-0042"));
        assert!(user.is_some() && user < serial, "{shown}");
        assert!(read(&device(Tag::Attributes)).is_err());
        let text = Ttlv::new(Tag::Username, Value::TextString("alice".into()));
        assert!(read(&Ttlv::structure(Tag::Authentication, vec![text])).is_err());
    }
}

//! The certificates of the server.

use kmipkit::Client;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::{CertifyRequest, RegisterRequest, ValidateRequest};
use kmipkit::spec::{
    CertificateRequestType, CertificateType, CryptographicUsageMask, Enumeration, ValidityIndicator,
};
use kmipkit_agility::{
    Guard, InventoryCertificate, KeyError, RenewOptions, certificates, renew_certificate,
};
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::x509::{X509, X509NameRef, X509Req};
use serde_json::{Value, json};

use super::material::algorithm_of;
use super::objects::{ATTRIBUTE, activated, agrees, given, made, shell_word, unless_given};
use super::{DRY_RUN, TIME_LIMIT, describe, hex, listing, number};
use crate::args::{Args, Command, Flag, Run, command, flag, many};
use crate::{Done, FINDINGS, Failure, items, one_line};

const WITHIN: Flag = flag(
    "within",
    "DAYS",
    "How soon a certificate has to end to be told. Default: 30.",
);
const PUBLIC_KEY: Flag = flag(
    "public-key",
    "ID",
    "The public key of a new pair of the server, for a certificate of another key.",
);
const REQUEST: Flag = flag(
    "request",
    "FILE",
    "A PKCS#10 certificate request, DER or PEM, for the server to certify.",
);
const OFFSET: Flag = flag(
    "offset",
    "SECONDS",
    "How long until the new certificate is Active in the server. Default: at once.",
);
const NAME: Flag = flag("name", "NAME", "The certificate's Name in the server.");
const ACTIVATE: Flag = flag("activate", "", "Make it Active once it is there.");
const CERTIFICATE: Flag = many(
    "certificate",
    "FILE",
    "A certificate of the chain that is not in the server, PEM or DER; all those of a PEM file.",
);
const AT: Flag = flag(
    "at",
    "DATE",
    "When it has to be valid: 2027-01-31, or 2027-01-31T12:00:00Z. Default: now.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "certificate expiring",
        "",
        &[WITHIN, TIME_LIMIT],
        "The certificates of the server that end soon, by the date in each one. For a monitor: exit status 3 if one does, 1 if one cannot be read.",
        "kmipkit certificate expiring --within 30",
        Run::Client(expiring),
    ),
    command(
        "certificate renew",
        "ID",
        &[PUBLIC_KEY, REQUEST, OFFSET, DRY_RUN],
        "Has the server issue the certificate again, for the same key pair (Re-certify) or for that of --public-key or --request, and gives it the names of the old one, which is kept.",
        "kmipkit certificate renew 5b2e90",
        Run::Client(renew),
    ),
    command(
        "certificate import",
        "FILE|-",
        &[NAME, ATTRIBUTE, ACTIVATE, DRY_RUN],
        "Registers the certificate of a file, PEM or DER.",
        "kmipkit certificate import web.pem --name web --activate",
        Run::Client(import),
    ),
    command(
        "certificate show",
        "ID|-",
        &[],
        "What a certificate of the server says: whose it is, who signed it, for which names and until when.",
        "kmipkit certificate show 5b2e90",
        Run::Client(show),
    ),
    command(
        "certificate issue",
        "[ID]",
        &[REQUEST, NAME, ATTRIBUTE, ACTIVATE, DRY_RUN],
        "Has the server's authority issue a new certificate (Certify): for a public key or a certificate request that the server has, or for a request in a file.",
        "kmipkit certificate issue --request web.csr --name web",
        Run::Client(issue),
    ),
    command(
        "certificate validate",
        "[ID...]",
        &[CERTIFICATE, AT],
        "Asks the server whether a chain of certificates is valid, by its own rules and the authorities it trusts. The exit status is 3 if it does not say that it is.",
        "kmipkit certificate validate 5b2e90 41c0de",
        Run::Client(validate),
    ),
];

fn certificate_json(one: &InventoryCertificate) -> Value {
    json!({"id": one.unique_identifier.to_string(), "names": one.names,
        "state": one.state.map(Enumeration::name), "subject": one.subject,
        "alternative_names": one.alternative_names, "issuer": one.issuer,
        "serial_number": one.serial_number, "signature_algorithm": one.signature_algorithm,
        "key_algorithm": one.key_algorithm, "key_length": one.key_length, "not_before": one.not_before,
        "not_after": one.not_after,
        "public_key": one.public_key.as_ref().map(Identifier::to_string),
        "replaced_by": one.replaced_by.as_ref().map(Identifier::to_string),
        "expiring": one.expiring, "error": one.error})
}

/// `1f0c2a  web  CN=web.example.com  until Jan 31 12:00:00 2027 GMT`.
fn certificate_line(one: &InventoryCertificate) -> String {
    let until = one.not_after.map_or("not known".into(), |at| {
        openssl::asn1::Asn1Time::from_unix(at)
            .map_or_else(|_| at.to_string(), |date| date.to_string())
    });
    one_line(&format!(
        "{}  {}  {}  until {until}",
        one.unique_identifier,
        if one.names.is_empty() {
            "-".into()
        } else {
            one.names.join(",")
        },
        one.subject.as_deref().unwrap_or("-"),
    ))
}

fn expiring(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let days: u32 = number(args, "within", "a number of days")?.unwrap_or(30);
    let within = std::time::Duration::from_secs(u64::from(days) * 86_400);
    let found = certificates(client, within, listing(args)?)?;
    let (mut soon, mut unknown, mut text) = (0, 0, String::new());
    for one in &found.certificates {
        match one.expiring {
            Some(true) => {
                soon += 1;
                text.push_str(&format!("ends soon: {}\n", certificate_line(one)));
            }
            Some(false) => {}
            None => {
                unknown += 1;
                let why = one.error.as_deref().unwrap_or("the server does not say");
                let line = format!("not known: {}: {why}", certificate_line(one));
                text.push_str(&(one_line(&line) + "\n"));
            }
        }
    }
    text.push_str(&format!(
        "certificates: {}; that end within {days} days or have ended: {soon}; not known: {unknown}\n",
        found.certificates.len()
    ));
    if !found.complete {
        text.push_str("the server has certificates that are not listed\n");
    }
    let listed: Vec<Value> = found.certificates.iter().map(certificate_json).collect();
    Ok(Done {
        json: json!({"certificates": listed, "complete": found.complete, "within_days": days,
            "expiring": soon, "unknown": unknown}),
        text,
        // What is not known is not a yes: a monitor has to say it.
        code: if soon > 0 {
            FINDINGS
        } else if unknown > 0 || !found.complete {
            crate::FAILED
        } else {
            crate::OK
        },
    })
}

fn renew(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let mut options = RenewOptions::default();
    options.offset = number(args, "offset", "a number of seconds")?;
    options.public_key = args.value("public-key").map(Identifier::from);
    options.certificate_request = args
        .value("request")
        .map(|path| {
            std::fs::read(path).map_err(|error| Failure::Other(format!("{path}: {error}"), None))
        })
        .transpose()?;
    let renewed = renew_certificate(client, id, &options).map_err(|error| match error {
        KeyError::Client(error) => Failure::Kmip(error),
        other => Failure::Other(one_line(&other.to_string()), None),
    })?;
    let mut text = format!(
        "{id} is replaced by {}\n",
        certificate_line(&renewed.created)
    );
    let problems: Vec<String> = renewed.problems.iter().map(ToString::to_string).collect();
    for problem in &problems {
        text.push_str(&format!("  problem: {}\n", one_line(problem)));
    }
    Ok(Done {
        json: json!({"replaced": id, "id": renewed.created.unique_identifier.to_string(),
            "certificate": certificate_json(&renewed.created), "problems": problems}),
        text,
        // A script that installs it next has to stop.
        code: if problems.is_empty() {
            crate::OK
        } else {
            FINDINGS
        },
    })
}

/// The certificates of a file: one in DER, or all those of a PEM.
fn read_certificates(path: &str) -> Result<Vec<X509>, Failure> {
    let bytes = items::bytes(path)?;
    let pem = X509::stack_from_pem(&bytes).unwrap_or_default();
    if !pem.is_empty() {
        return Ok(pem);
    }
    X509::from_der(&bytes)
        .map(|one| vec![one])
        .map_err(|_| Failure::Other(format!("{path}: it has no certificate in PEM or DER"), None))
}

/// What OpenSSL says of a certificate that it could not read.
fn unreadable(what: &str) -> impl Fn(ErrorStack) -> Failure + '_ {
    move |error| {
        Failure::Other(
            format!("{what}: the certificate cannot be read: {error}"),
            None,
        )
    }
}

fn x509(der: Vec<u8>) -> Certificate {
    Certificate::new(CertificateType::X509, der)
}

fn import(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let path = args.operand()?;
    let all = read_certificates(path)?;
    let [one] = all.as_slice() else {
        return Err(Failure::Usage(format!(
            "{path}: it has {} certificates, and one is registered at a time: give each in a file of its own",
            all.len()
        )));
    };
    let mut attributes = given(args, client)?;
    let der = one.to_der().map_err(unreadable(path))?;
    let size = i32::try_from(der.len()).unwrap_or(i32::MAX);
    let algorithm = one.public_key().ok().and_then(|key| algorithm_of(&key));
    let usage = match algorithm {
        Some(algorithm) if agrees(algorithm) => CryptographicUsageMask::KEY_AGREEMENT,
        _ => CryptographicUsageMask::VERIFY,
    };
    // What Register requires of a certificate, where --attribute does not say it.
    match RegisterRequest::certificate(&der, usage) {
        Ok(its) => {
            for attribute in its.attributes {
                unless_given(&mut attributes, attribute);
            }
        }
        // It could be read: it is its key that is not known.
        Err(_) => {
            unless_given(&mut attributes, Attribute::CertificateLength(size));
            eprintln!(
                "kmipkit: {path}: the algorithm of its key is not known here: it goes without it and without a usage, unless --attribute says them"
            );
        }
    }
    let call = client.register(ManagedObject::Certificate(x509(der)));
    let call = call.with(|request| request.attributes = attributes);
    let id = call.send()?.unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(
        &id,
        activated,
        json!({"subject": in_words(one.subject_name())}),
    ))
}

/// `CN=web.example.com, O=Example`.
pub fn in_words(name: &X509NameRef) -> String {
    let entries = name.entries().map(|entry| {
        let text = entry.data().to_string();
        let text = text.unwrap_or_else(|_| hex(entry.data().as_slice()));
        let short = entry.object().nid().short_name().ok();
        let what = short.filter(|name| *name != "UNDEF");
        let what = what.map_or_else(|| entry.object().to_string(), str::to_string);
        format!("{what}={text}")
    });
    entries.collect::<Vec<_>>().join(", ")
}

/// A date in seconds since 1970.
fn seconds(time: &Asn1TimeRef) -> Result<i64, ErrorStack> {
    let since = Asn1Time::from_unix(0)?.diff(time)?;
    Ok(i64::from(since.days) * 86_400 + i64::from(since.secs))
}

/// The alternative names of the types that a server or a person has.
fn alternative_names(one: &X509) -> Vec<String> {
    let names = one.subject_alt_names();
    let text = |name: &openssl::x509::GeneralNameRef| {
        let of = |kind: &str, text: Option<&str>| text.map(|text| format!("{kind}:{text}"));
        let address = name.ipaddress().and_then(|bytes| {
            let four = <[u8; 4]>::try_from(bytes).map(std::net::IpAddr::from);
            let any = four.or_else(|_| <[u8; 16]>::try_from(bytes).map(std::net::IpAddr::from));
            any.ok().map(|address| format!("IP:{address}"))
        });
        of("DNS", name.dnsname())
            .or_else(|| of("email", name.email()))
            .or_else(|| of("URI", name.uri()))
            .or(address)
            .unwrap_or_else(|| "other name".into())
    };
    names.iter().flatten().map(text).collect()
}

fn show(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let object = client.get(id).send()?.object;
    let ManagedObject::Certificate(its) = &object else {
        return Err(Failure::Other(
            format!(
                "{id} is a {}, not a certificate",
                object.object_type().name()
            ),
            Some(format!(
                "kmipkit key show {}",
                shell_word(id).unwrap_or("ID")
            )),
        ));
    };
    let wrong = unreadable(id);
    let one = X509::from_der(&its.certificate_value).map_err(&wrong)?;
    let serial = one.serial_number().to_bn().and_then(|n| n.to_hex_str());
    let serial = serial.map_err(&wrong)?.to_ascii_lowercase();
    let sha256 = one.digest(MessageDigest::sha256()).map_err(&wrong)?;
    let pem = String::from_utf8(one.to_pem().map_err(&wrong)?).unwrap_or_default();
    let key = one.public_key().ok();
    // The names and the state are the server's, not of the certificate.
    let of_server = describe(client, &id.into())?;
    let json = json!({"id": id, "names": of_server["names"], "state": of_server["state"],
        "subject": in_words(one.subject_name()), "alternative_names": alternative_names(&one),
        "issuer": in_words(one.issuer_name()), "serial_number": serial,
        "signature_algorithm": one.signature_algorithm().object().to_string(),
        "key_algorithm": key.as_deref().and_then(algorithm_of).map(Enumeration::name),
        "key_length": key.as_deref().map(|key| key.bits()),
        "not_before": seconds(one.not_before()).map_err(&wrong)?,
        "not_after": seconds(one.not_after()).map_err(&wrong)?,
        "sha256": hex(&sha256), "pem": pem});
    let mut text = String::new();
    let its_key = |name| items::in_a_line(&json[name]);
    for (what, value) in [
        ("Subject", items::in_a_line(&json["subject"])),
        (
            "Alternative names",
            items::in_a_line(&json["alternative_names"]),
        ),
        ("Issuer", items::in_a_line(&json["issuer"])),
        ("Serial number", items::in_a_line(&json["serial_number"])),
        (
            "Key",
            format!("{} {}", its_key("key_algorithm"), its_key("key_length")),
        ),
        ("Signature", items::in_a_line(&json["signature_algorithm"])),
        ("From", one.not_before().to_string()),
        ("Until", one.not_after().to_string()),
        ("SHA-256", items::in_a_line(&json["sha256"])),
        ("Name", items::in_a_line(&json["names"])),
        ("State", items::in_a_line(&json["state"])),
    ] {
        let value = if value.is_empty() { "-" } else { &value };
        text.push_str(&format!("{id}  {what}: {value}\n"));
    }
    Ok(Done::ok(json, text))
}

fn issue(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let request = args.value("request");
    let id = match (args.operands.as_slice(), request) {
        ([id], None) => Some(Identifier::from(id.as_str())),
        ([], Some(_)) => None,
        _ => {
            return Err(Failure::Usage(
                "certificate issue takes the ID of a public key or of a certificate request of the server, or --request FILE".into(),
            ));
        }
    };
    let request = request
        .map(|path| {
            let bytes = items::bytes(path)?;
            X509Req::from_der(&bytes)
                .or_else(|_| X509Req::from_pem(&bytes))
                .and_then(|request| request.to_der())
                .map_err(|error| {
                    Failure::Other(format!("{path}: it is no PKCS#10 request: {error}"), None)
                })
        })
        .transpose()?;
    let mut attributes = given(args, client)?;
    if request.is_none() {
        // KMIP asks for it when there is no request (3.0 6.1.6).
        let kind = Attribute::CertificateType(CertificateType::X509.into());
        unless_given(&mut attributes, kind);
    }
    let made_one = client.send(&CertifyRequest::default().with(|made| {
        made.unique_identifier = id;
        made.certificate_request_type = request
            .is_some()
            .then(|| CertificateRequestType::Pkcs10.into());
        made.certificate_request_value = request;
        made.attributes = (!attributes.is_empty()).then_some(attributes);
    }))?;
    let id = made_one.unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(&id, activated, json!({})))
}

fn validate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let files: Vec<&str> = args.every("certificate").collect();
    if args.operands.is_empty() && files.is_empty() {
        return Err(Failure::Usage(
            "certificate validate takes the ID of a certificate, or --certificate FILE".into(),
        ));
    }
    let mut certificates = Vec::new();
    for path in &files {
        for one in read_certificates(path)? {
            certificates.push(x509(one.to_der().map_err(unreadable(path))?));
        }
    }
    let at = args.value("at");
    let at = at.map(|text| items::date("--at", text)).transpose()?;
    let answer = client.send(&ValidateRequest::default().with(|made| {
        made.certificates = certificates;
        made.unique_identifiers = args.operands.iter().map(|id| id.as_str().into()).collect();
        made.validity_date = at;
    }))?;
    let says = answer.validity_indicator;
    let valid = says == ValidityIndicator::Valid;
    let all: Vec<&str> = (args.operands.iter().map(String::as_str))
        .chain(files.iter().copied())
        .collect();
    Ok(Done {
        json: json!({"certificates": args.operands, "files": files, "at": at,
            "validity": says.to_string(), "valid": valid}),
        text: format!("{}: {says}\n", all.join(", ")),
        code: if valid { crate::OK } else { FINDINGS },
    })
}

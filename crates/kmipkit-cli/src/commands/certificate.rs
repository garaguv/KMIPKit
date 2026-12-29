//! The certificates of the server.

use kmipkit::Client;
use kmipkit::protocol::Identifier;
use kmipkit::spec::Enumeration;
use kmipkit_agility::{
    Guard, InventoryCertificate, InventoryOptions, KeyError, RenewOptions, certificates,
    renew_certificate,
};
use serde_json::{Value, json};

use super::{DRY_RUN, number};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::{Done, FINDINGS, Failure};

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

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "certificate expiring",
        "",
        &[WITHIN],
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
    // A line for each: a name cannot begin another.
    format!(
        "{}  {}  {}  until {until}",
        one.unique_identifier,
        if one.names.is_empty() {
            "-".into()
        } else {
            one.names.join(",")
        },
        one.subject.as_deref().unwrap_or("-"),
    )
    .replace('\n', "\\n")
}

fn expiring(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let days: u32 = number(args, "within", "a number of days")?.unwrap_or(30);
    let within = std::time::Duration::from_secs(u64::from(days) * 86_400);
    let found = certificates(client, within, InventoryOptions::default())?;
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
                text.push_str(&(line.replace('\n', "\\n") + "\n"));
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
        other => Failure::Other(other.to_string(), None),
    })?;
    let mut text = format!(
        "{id} is replaced by {}\n",
        certificate_line(&renewed.created)
    );
    let problems: Vec<String> = renewed.problems.iter().map(ToString::to_string).collect();
    for problem in &problems {
        text.push_str(&format!("  problem: {problem}\n"));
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

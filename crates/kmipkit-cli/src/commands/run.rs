//! A program run with secrets of the server in its environment.

use std::ffi::{OsStr, OsString};

use kmipkit::client::UnreadableAttributes;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{Enumeration, ObjectType, ResultReason, State, Tag};
use kmipkit::{Client, Secret};

use super::all_located;
use crate::args::{Args, Command, Run, command};
use crate::connection::Settings;
use crate::{Done, Failure, one_line};

/// Its commands.
pub const COMMANDS: &[Command] = &[command(
    "run",
    "[--] PROGRAM [ARGUMENT...]",
    &[],
    "Runs a program with the secrets its environment names: a variable whose value is kmip@name=NAME, or kmip@ID, gets the value of that object. Its exit status is the program's.",
    "DB_PASSWORD=kmip@name=database-password kmipkit run -- ./server --port 80",
    Run::Settings(run_program),
)];

/// What a variable of `kmipkit run` begins with when it names a secret.
const SECRET: &str = "kmip@";

/// Becomes the program of the command line, with the values of the secrets
/// its environment names in their place (docs/decisions/0057).
fn run_program(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let [program, arguments @ ..] = args.operands.as_slice() else {
        return Err(Failure::Usage(
            "run needs a program: kmipkit run -- PROGRAM [ARGUMENT...]".into(),
        ));
    };
    let mut command = std::process::Command::new(program);
    command.args(arguments);
    let named: Vec<(OsString, String)> = std::env::vars_os()
        .filter_map(|(variable, value)| {
            let reference = value.to_str()?.strip_prefix(SECRET)?.to_string();
            Some((variable, reference))
        })
        .collect();
    if let Some((variable, _)) = named.iter().find(|(name, _)| is_setting(name)) {
        return Err(Failure::Usage(format!(
            "{} says how to reach the KMS, so it cannot come from it",
            variable.display()
        )));
    }
    if !named.is_empty() {
        let (mut client, _) = settings.connect(args)?;
        for (variable, reference) in named {
            let at = |why: String, hint| {
                let variable = variable.display();
                let why = one_line(&why);
                Failure::Other(format!("{variable}: {SECRET}{reference}: {why}"), hint)
            };
            let value = secret(&mut client, &reference).map_err(|failure| match failure {
                Failure::Kmip(error) => {
                    at(error.to_string(), error.hint().map(|hint| hint.to_string()))
                }
                Failure::Usage(why) => at(why, None),
                Failure::Other(why, hint) => at(why, hint),
            })?;
            if value.contains('\0') {
                return Err(at("a variable cannot have a zero byte".into(), None));
            }
            command.env(&variable, value.as_str());
        }
    }
    let failed = |error: std::io::Error| Failure::Other(format!("{program}: {error}"), None);
    // In place of this program, so that signals and the exit status are its own.
    #[cfg(unix)]
    return Err(failed(std::os::unix::process::CommandExt::exec(
        &mut command,
    )));
    #[cfg(not(unix))]
    std::process::exit(command.status().map_err(failed)?.code().unwrap_or(1));
}

/// Whether a variable is of the connection. Windows does not look at the case
/// of their names.
fn is_setting(variable: &OsStr) -> bool {
    let name = variable.to_string_lossy();
    match cfg!(windows) {
        true => name.to_ascii_uppercase().starts_with("KMIP_"),
        false => name.starts_with("KMIP_"),
    }
}

/// The text of the one object `reference` leads to: `name=NAME`, or its
/// Unique Identifier.
fn secret(client: &mut Client, reference: &str) -> Result<Secret<String>, Failure> {
    let refused = |why: String| Failure::Other(why, None);
    let name = reference.strip_prefix("name=");
    if name.unwrap_or(reference).is_empty() {
        return Err(refused("it names no object: name=NAME or an ID".into()));
    }
    let mut candidates = match name {
        Some(name) => {
            let hint = "kmip@ID names one without a search";
            let ids = all_located(client, hint, |call| call.name(name))?;
            ids.into_iter().map(Identifier::from).collect()
        }
        None => vec![Identifier::from(reference)],
    };
    candidates.sort_by_key(ToString::to_string);
    candidates.dedup();
    let mut needed = vec![Tag::ObjectType, Tag::State];
    // Of one given by its identifier the Name is not looked at: it may be one
    // that cannot be read.
    needed.extend(name.map(|_| Tag::Name));
    let mut found = Vec::new();
    for id in candidates {
        let mut asked = client
            .get_attributes(&id)
            .unreadable_attributes(UnreadableAttributes::Keep);
        for tag in &needed {
            asked = asked.attribute(*tag);
        }
        let answer = match asked.send() {
            Err(kmipkit::Error::Server {
                reason:
                    Some(Enumerated::Known(
                        ResultReason::ItemNotFound
                        | ResultReason::ObjectNotFound
                        | ResultReason::ObjectDestroyed,
                    )),
                ..
            }) => continue,
            answer => answer?,
        };
        if (answer.unread_attributes.iter())
            .any(|unread| needed.iter().any(|tag| unread.tag == *tag))
        {
            return Err(refused(format!(
                "the KMS does not write the Object Type, the State or the Name of {id} as KMIP says"
            )));
        }
        let attributes = answer.attributes;
        let state = attributes.iter().find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        });
        let is = |of: State| state.is_some_and(|state| state == of);
        // A server may find more than was asked for.
        let has_name = name.is_none_or(|name| {
            attributes
                .iter()
                .any(|attribute| matches!(attribute, Attribute::Name(of) if of.value == name))
        });
        if has_name && !is(State::Destroyed) && !is(State::DestroyedCompromised) {
            let revoked = is(State::Deactivated) || is(State::Compromised);
            let kind = attributes.iter().find_map(|attribute| match attribute {
                Attribute::ObjectType(kind) => Some(*kind),
                _ => None,
            });
            found.push((id, state.filter(|_| revoked), kind));
        }
    }
    let wrong_type = |id: &Identifier, kind: &str| {
        refused(format!(
            "{id} is a {kind}: a variable takes a Secret Data, an Opaque Object or a certificate"
        ))
    };
    let id = match found.as_slice() {
        [] => {
            return Err(refused(
                "the KMS has no such object, or shows none to this client".into(),
            ));
        }
        [(id, Some(state), _)] => {
            return Err(refused(format!(
                "{id} is {state}: it is not to be used any more"
            )));
        }
        // A key is not even asked for.
        [(id, None, Some(kind))]
            if ![
                ObjectType::SecretData,
                ObjectType::OpaqueObject,
                ObjectType::Certificate,
            ]
            .iter()
            .any(|takes| kind == takes) =>
        {
            return Err(wrong_type(id, &kind.to_string()));
        }
        [(id, None, _)] => id,
        several => {
            let ids: Vec<String> = several.iter().map(|(id, ..)| id.to_string()).collect();
            return Err(refused(format!(
                "{} objects of the KMS have that name: {}",
                ids.len(),
                ids.join(", ")
            )));
        }
    };
    let object = client.get(id).send()?.object;
    let pem;
    let bytes: &[u8] = match &object {
        ManagedObject::SecretData(_) => object
            .key_bytes()
            .ok_or_else(|| refused(format!("{id}: the server gave no value in the clear")))?,
        ManagedObject::OpaqueObject(opaque) => &opaque.opaque_data_value,
        ManagedObject::Certificate(certificate) => {
            pem = openssl::x509::X509::from_der(&certificate.certificate_value)
                .and_then(|certificate| certificate.to_pem())
                .map_err(|_| refused(format!("{id} is a certificate that is not X.509")))?;
            &pem
        }
        other => return Err(wrong_type(id, other.object_type().name())),
    };
    match std::str::from_utf8(bytes) {
        Ok("") => Err(refused(format!("{id} is empty"))),
        Ok(text) => Ok(Secret::new(text.to_string())),
        Err(_) => Err(refused(format!("{id} is not text in UTF-8"))),
    }
}

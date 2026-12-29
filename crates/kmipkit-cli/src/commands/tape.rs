//! The keys of tapes, as the *Tape Library Client* profile of KMIP asks (docs/tape.md).

use kmipkit::client::WithAttributes;
use kmipkit::codec::Naming;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, ObjectType, Tag};
use kmipkit::tape::{self, TapeFormat};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, Error, Version, protocol};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::objects::{ATTRIBUTE, activated, given, made, unless_given};
use super::{DRY_RUN, NAME, hexadecimal};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::server::every_page;
use crate::{Done, FINDINGS, Failure, OK, items};

const FORMAT: Flag = flag(
    "format",
    "NAME",
    "The format of the tape: lto4, lto5, lto6, lto7, or lto for any. A key is found only with the one it was made with. Required.",
);
const UNAUTHENTICATED: Flag = flag(
    "unauthenticated-kad",
    "HEX",
    "The unauthenticated KAD, with the length it has on the tape. This one, the other or both.",
);
const AUTHENTICATED: Flag = flag(
    "authenticated-kad",
    "HEX",
    "The authenticated KAD, with the length it has on the tape.",
);
const BARCODE: Flag = flag(
    "barcode",
    "TEXT",
    "The barcode of the cartridge, for the Alternative Name of the key. A new key has to have it.",
);
const ACTIVATE: Flag = flag("activate", "", "Activate the key once made.");

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "tape attributes",
        "",
        &[FORMAT, UNAUTHENTICATED, AUTHENTICATED, BARCODE],
        "The attributes that say which tape a key is of, in the JSON of KMIP, for --attribute @FILE of another command. Without a server.",
        "kmipkit tape attributes --format lto6 --unauthenticated-kad 000fa0ff --barcode XXA012L6",
        Run::Offline(attributes),
    ),
    command(
        "tape create-key",
        "",
        &[
            FORMAT,
            UNAUTHENTICATED,
            AUTHENTICATED,
            BARCODE,
            NAME,
            ATTRIBUTE,
            ACTIVATE,
            DRY_RUN,
        ],
        "Makes the key of a tape, AES 256, with its KAD and its barcode. If the server has a key with that KAD, it makes none.",
        "kmipkit tape create-key --format lto6 --unauthenticated-kad 000fa0ff --barcode XXA012L6 --activate",
        Run::Client(create_key),
    ),
    command(
        "tape find",
        "",
        &[FORMAT, UNAUTHENTICATED, AUTHENTICATED],
        "The identifier of the key of a tape, by the KAD that was read from it. Exit status 3 if there is none, or more than one. Never by the barcode, which two keys can have.",
        "kmipkit tape find --format lto6 --unauthenticated-kad 000fa0ff",
        Run::Client(find),
    ),
];

/// What a key has of its tape.
struct Tape {
    namespace: String,
    key_identifier: String,
    /// What the key is made with: the barcode, if it is given, and the KAD.
    attributes: Vec<Attribute>,
}

impl Tape {
    fn read(args: &Args) -> Result<Tape, Failure> {
        let format = match args.needed("format")?.to_ascii_lowercase().as_str() {
            "lto" => TapeFormat::Lto,
            "lto4" => TapeFormat::Lto4,
            "lto5" => TapeFormat::Lto5,
            "lto6" => TapeFormat::Lto6,
            "lto7" => TapeFormat::Lto7,
            other => {
                return Err(Failure::Usage(format!(
                    "--format {other}: lto4, lto5, lto6, lto7, or lto for any"
                )));
            }
        };
        let unauthenticated = hexadecimal(args, UNAUTHENTICATED.name)?.unwrap_or_default();
        let authenticated = hexadecimal(args, AUTHENTICATED.name)?.unwrap_or_default();
        let attributes = match args.value("barcode") {
            Some(barcode) => {
                tape::attributes_to_create(format, &unauthenticated, &authenticated, barcode)
            }
            None => tape::attributes_to_locate(format, &unauthenticated, &authenticated),
        }
        // What the library refuses here is an option of the command line.
        .map_err(|error| match error {
            Error::InvalidRequest(protocol::Error::Invalid { reason, .. }) => {
                Failure::Usage(reason)
            }
            error => error.into(),
        })?;
        let identity = attributes.iter().find_map(|attribute| match attribute {
            Attribute::ApplicationSpecificInformation(its) => {
                Some((its.namespace.clone(), its.data.clone()?))
            }
            _ => None,
        });
        let (namespace, key_identifier) = identity.expect("the library always gives it");
        Ok(Tape {
            namespace,
            key_identifier,
            attributes,
        })
    }

    /// The keys with its KAD, and nothing else asked of them: the profile forbids
    /// to look for one by the barcode (KMIP Profiles 2.1, 5.12.3).
    fn keys(&self, client: &mut Client) -> Result<Vec<String>, Failure> {
        let is_kad = |its: &&Attribute| its.tag() == Tag::ApplicationSpecificInformation;
        let kad = self.attributes.iter().find(is_kad);
        let (ids, _) = every_page(100, |received| {
            let mut call = client.locate().object_type(ObjectType::SymmetricKey);
            if received > 0 {
                call = call.offset_items(i32::try_from(received).unwrap_or(i32::MAX));
            }
            let page = call
                .with(|request| request.attributes.extend(kad.cloned()))
                .send()?;
            let ids = page.unique_identifiers.iter().map(ToString::to_string);
            Ok::<_, Failure>((ids.collect(), page.located_items))
        })?;
        Ok(ids)
    }

    fn json(&self) -> Value {
        json!({"namespace": self.namespace, "key_identifier": self.key_identifier})
    }
}

fn attributes(args: &Args) -> Result<Done, Failure> {
    let tape = Tape::read(args)?;
    // They are the same in every version.
    let encoded: Result<Vec<Ttlv>, _> = tape
        .attributes
        .iter()
        .map(|attribute| attribute.encode(Version::V2_1))
        .collect();
    let encoded = encoded.map_err(|error| Failure::Other(error.to_string(), None))?;
    let item = Ttlv::structure(Tag::Attributes, encoded);
    let text = items::write(&item, Encoding::Json, &Naming::default())?;
    let mut json = tape.json();
    json["barcode"] = json!(args.value("barcode"));
    Ok(Done::ok(json, String::from_utf8_lossy(&text)))
}

fn create_key(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    args.needed("barcode")?;
    let tape = Tape::read(args)?;
    let mut all = given(args, client)?;
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    for attribute in [
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
        Attribute::CryptographicLength(256),
        Attribute::CryptographicUsageMask(usage),
    ] {
        unless_given(&mut all, attribute);
    }
    all.extend(tape.attributes.iter().cloned());
    // The identifier is unique in its namespace (KMIP Profiles 2.1, 5.12.2).
    let there = tape.keys(client)?;
    if !there.is_empty() {
        return Err(Failure::Other(
            format!(
                "the server has a key with the identifier {} in {}: {}",
                tape.key_identifier,
                tape.namespace,
                there.join(", ")
            ),
            Some("a tape that is written again has a new KAD, and a new key".into()),
        ));
    }
    let call = client.create(ObjectType::SymmetricKey);
    let id = call
        .with(|request| request.attributes = all)
        .send()?
        .unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(&id, activated, tape.json()))
}

fn find(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let tape = Tape::read(args)?;
    let ids = tape.keys(client)?;
    if ids.len() != 1 {
        let many = match ids.len() {
            0 => "no key has",
            _ => "more than one key has, and nothing says which is of the tape,",
        };
        eprintln!(
            "kmipkit: {many} the identifier {} in {}",
            tape.key_identifier, tape.namespace
        );
    }
    let mut json = tape.json();
    json["ids"] = json!(ids);
    Ok(Done {
        json,
        text: ids
            .iter()
            .map(|id| id.replace('\n', "\\n") + "\n")
            .collect(),
        code: if ids.len() == 1 { OK } else { FINDINGS },
    })
}

//! What a server keeps besides keys and certificates: secrets, opaque objects,
//! the parts of a split key; and any object whole, with its attributes, in a
//! file and back.

use kmipkit::client::{CallOptions, UnreadableAttributes};
use kmipkit::codec::Naming;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, OpaqueObject, SecretData};
use kmipkit::protocol::operations::{ExportRequest, ImportRequest, Payload};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyWrapType, ObjectType,
    Operation, SecretDataType, SplitKeyMethod, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::{Client, Version};
use kmipkit_agility::Guard;
use serde_json::json;

use super::material::{WRAP_MODE, WRAPPED_WITH, specification, wrapped_bytes, wrapping};
use super::objects::{ATTRIBUTE, activated, given, made, not_twice, unless_given};
use super::{DRY_RUN, OWNER_ONLY, YES, fill, named, owner_file, positive, usage};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag};
use crate::connection::Settings;
use crate::{Done, FINDINGS, Failure, OK, items, one_line};

const NAME: Flag = flag("name", "NAME", "Its Name in the server.");
const ACTIVATE: Flag = flag("activate", "", "Make it Active once it is there.");
const SECRET_TYPE: Flag = flag(
    "type",
    "NAME",
    "The Secret Data Type: password (default) or seed.",
);
const OPAQUE_TYPE: Flag = flag(
    "type",
    "NUMBER",
    "The Opaque Data Type, which KMIP leaves to each program: from 0x80000000 on. Default: 0x80123456. 0x80000001 is that of the policies of KMIPKit.",
);
const JOINED_TYPE: Flag = flag(
    "type",
    "NAME",
    "What the parts are of: symmetric-key (default), private-key or secret-data.",
);
const SECRET_LENGTH: Flag = flag("length", "BITS", "Its length. Default: 256.");
const PARTS: Flag = flag("parts", "N", "In how many parts. Required.");
const THRESHOLD: Flag = flag(
    "threshold",
    "N",
    "How many of them are enough to have the key again. Required.",
);
const METHOD: Flag = flag(
    "method",
    "NAME",
    "The Split Key Method. Default: xor if all the parts are needed, polynomial-sharing-gf-2-8 if not. The one of a prime field needs its size, which only kmipkit send gives.",
);
const ALGORITHM: Flag = flag(
    "algorithm",
    "NAME",
    "Of a new key: AES (default)... Of one that is joined, for a server that asks for it.",
);
const LENGTH: Flag = flag(
    "length",
    "BITS",
    "Of a new key: 256 by default. Of one that is joined, for a server that asks for it.",
);
const USAGE: Flag = flag(
    "usage",
    "LIST",
    "What the key may do, separated by commas: encrypt, decrypt, sign, verify, wrap, unwrap. Default: encrypt,decrypt.",
);
const BACKUP: Flag = flag("out", "FILE", "The new file. Required.");
const AS: Flag = flag(
    "as",
    "json|xml|ttlv",
    "The encoding of the file. Default: ttlv.",
);
const REPLACE: Flag = flag(
    "replace",
    "",
    "If the server has an object with that identifier, replace it: what it had is lost. Asks first.",
);
const NOW_WRAPPED_WITH: Flag = flag(
    "wrapped-with",
    "ID",
    "The key that wraps it, by its identifier in this server, when it is not the one it had where the file was made.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "secret create",
        "",
        &[NAME, SECRET_LENGTH, ATTRIBUTE, ACTIVATE, DRY_RUN],
        "The server makes a secret by itself, of random bytes (Secret Data): a seed, or the password of a program. Nobody sees it until it is exported.",
        "kmipkit secret create --name session-seed --length 512",
        Run::Client(create_secret),
    ),
    command(
        "secret import",
        "FILE|-",
        &[NAME, SECRET_TYPE, ATTRIBUTE, ACTIVATE, DRY_RUN],
        "Keeps in the server a password or another secret of a file (Secret Data), byte for byte: a line end at the end is of the secret too.",
        "kmipkit secret import db-password.txt --name db-password --activate",
        Run::Client(import_secret),
    ),
    command(
        "opaque import",
        "FILE|-",
        &[NAME, OPAQUE_TYPE, ATTRIBUTE, ACTIVATE, DRY_RUN],
        "Keeps in the server any other file (Opaque Object), which it does not look into.",
        "kmipkit opaque import license.dat --name license",
        Run::Client(import_opaque),
    ),
    command(
        "split-key create",
        "[ID]",
        &[
            PARTS, THRESHOLD, METHOD, ALGORITHM, LENGTH, USAGE, ATTRIBUTE, DRY_RUN,
        ],
        "The server splits the key ID, or a new one, in parts, each an object of its own: with --threshold of them the key is had again, and with fewer nothing is known of it. The key that was split stays.",
        "kmipkit split-key create 1f0c2a --parts 5 --threshold 3",
        Run::Client(split),
    ),
    command(
        "split-key join",
        "ID...",
        &[
            JOINED_TYPE,
            NAME,
            ALGORITHM,
            LENGTH,
            USAGE,
            ATTRIBUTE,
            ACTIVATE,
            DRY_RUN,
        ],
        "The server makes a key of its parts, which stay. Name as many as its threshold, or more.",
        "kmipkit split-key join 3a11 3a12 3a15 --name payments",
        Run::Client(join),
    ),
    command(
        "object backup",
        "ID",
        &[BACKUP, AS, WRAPPED_WITH, WRAP_MODE],
        "Writes an object whole, with all its attributes, to a new file only its owner can read (Export), for kmipkit object restore. Without --wrapped-with, a secret is in clear in it.",
        "kmipkit object backup 1f0c2a --wrapped-with 9c04d1 --out payments.backup",
        Run::Client(backup),
    ),
    command(
        "object restore",
        "FILE|-",
        &[REPLACE, NOW_WRAPPED_WITH, YES, DRY_RUN],
        "Puts back in a server the object of a file of kmipkit object backup, with its identifier and its attributes (Import). The exit status is 3 if some attribute was left out.",
        "kmipkit object restore payments.backup",
        Run::Client(restore),
    ),
];

// --- Secrets and opaque objects --------------------------------------------

/// A mask is asked for by KMIP of all that is cryptographic (3.0 6.1.50), and
/// what may be done with a secret is to derive a key from it.
const SECRET_USAGE: Attribute =
    Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY);

fn create_secret(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let mut attributes = given(args, client)?;
    let length = positive(args, "length")?.unwrap_or(256);
    not_twice(args, "length", &attributes, Tag::CryptographicLength)?;
    unless_given(&mut attributes, Attribute::CryptographicLength(length));
    unless_given(&mut attributes, SECRET_USAGE);
    let call = client.create(ObjectType::SecretData);
    let call = call.with(|request| request.attributes = attributes);
    let id = call.send()?.unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(&id, activated, json!({})))
}

fn import_secret(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let kind: SecretDataType = named("type", args.value("type").unwrap_or("password"))?;
    let mut attributes = given(args, client)?;
    unless_given(&mut attributes, SECRET_USAGE);
    let secret = items::bytes(args.operand()?)?;
    let object = ManagedObject::SecretData(SecretData::new(kind, KeyBlock::opaque(secret)));
    register(args, client, object, attributes)
}

/// The type of an opaque object of which nothing is said: not that of the
/// policies (`POLICY_DATA_TYPE`), for which it would be taken.
// INTEROP
// Date:     2026-12-29
// Server:   Cosmian KMS 5.30.0
// Change:   this number, and not another of those from 0x80000000 on.
// Reason:   the server names two numbers alone, this and that of the policies
//           (crate/kmip/src/kmip_2_1/kmip_types.rs at tag 5.30.0).
// Standard: KMIP 3.0 leaves them all to who uses them, so any is right.
const DEFAULT_OPAQUE: u32 = 0x8012_3456;

fn import_opaque(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let kind = match args.value("type") {
        None => DEFAULT_OPAQUE,
        Some(text) => match text.strip_prefix("0x") {
            Some(digits) => u32::from_str_radix(digits, 16),
            None => text.parse(),
        }
        .ok()
        .filter(|kind| *kind >= 0x8000_0000)
        .ok_or_else(|| {
            Failure::Usage(format!(
                "--type {text}: a number from 0x80000000 on, which is what KMIP leaves to programs"
            ))
        })?,
    };
    let attributes = given(args, client)?;
    let object = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: kind,
        opaque_data_value: items::bytes(args.operand()?)?,
    });
    register(args, client, object, attributes)
}

/// *Register*, for what is not a key.
fn register(
    args: &Args,
    client: &mut Client,
    object: ManagedObject,
    attributes: Vec<Attribute>,
) -> Result<Done, Failure> {
    let call = client.register(object);
    let call = call.with(|request| request.attributes = attributes);
    let id = call.send()?.unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(&id, activated, json!({})))
}

// --- Split keys ------------------------------------------------------------

/// `--algorithm`, `--length` and `--usage`, those that are said.
fn key_said(args: &Args, all: &mut Vec<Attribute>) -> Result<(), Failure> {
    for (flag, tag) in [
        ("algorithm", Tag::CryptographicAlgorithm),
        ("length", Tag::CryptographicLength),
        ("usage", Tag::CryptographicUsageMask),
    ] {
        not_twice(args, flag, all, tag)?;
    }
    if let Some(text) = args.value("algorithm") {
        let algorithm = named::<CryptographicAlgorithm>("algorithm", text)?;
        all.push(Attribute::CryptographicAlgorithm(algorithm.into()));
    }
    if let Some(length) = positive(args, "length")? {
        all.push(Attribute::CryptographicLength(length));
    }
    if args.value("usage").is_some() {
        all.push(Attribute::CryptographicUsageMask(usage(args, "")?.0));
    }
    Ok(())
}

fn split(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = match args.operands.as_slice() {
        [] => None,
        [id] => Some(id.as_str()),
        _ => return Err(args.wrong_operands()),
    };
    let missing = |flag: &str| Failure::Usage(format!("split-key create needs --{flag}"));
    let parts = positive(args, "parts")?.ok_or_else(|| missing("parts"))?;
    let threshold = positive(args, "threshold")?.ok_or_else(|| missing("threshold"))?;
    if threshold > parts || threshold < 2 {
        return Err(Failure::Usage(format!(
            "--threshold {threshold}: at least 2, and no more than --parts"
        )));
    }
    let method = match args.value("method") {
        Some(text) => named("method", text)?,
        None if threshold == parts => SplitKeyMethod::Xor,
        None => SplitKeyMethod::PolynomialSharingGf2_8,
    };
    if method == SplitKeyMethod::Xor && threshold != parts {
        return Err(Failure::Usage(
            "--method xor needs all the parts: --threshold has to be --parts".into(),
        ));
    }
    if method == SplitKeyMethod::PolynomialSharingPrimeField {
        return Err(Failure::Usage(format!(
            "--method {}: it needs a Prime Field Size, which kmipkit send gives",
            method.name()
        )));
    }
    let mut attributes = given(args, client)?;
    key_said(args, &mut attributes)?;
    // KMIP asks for them, and those of the key prevail (3.0 6.1.12).
    if let Some(id) = id {
        let of = [
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
        ];
        let mut call = client.get_attributes(id);
        for tag in of {
            call = call.attribute(tag);
        }
        for its in call.send()?.attributes {
            if of.iter().any(|tag| its.tag() == *tag) {
                unless_given(&mut attributes, its);
            }
        }
    } else {
        let aes = CryptographicAlgorithm::Aes;
        let mask = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
        for its in [
            Attribute::CryptographicAlgorithm(aes.into()),
            Attribute::CryptographicLength(256),
            Attribute::CryptographicUsageMask(mask),
        ] {
            unless_given(&mut attributes, its);
        }
    }
    let mut call = client.create_split_key(parts, threshold, method);
    if let Some(id) = id {
        call = call.of(id);
    }
    let answer = call
        .with(|request| request.attributes = attributes)
        .send()?;
    let ids = answer.unique_identifiers.iter().map(ToString::to_string);
    let ids: Vec<String> = ids.collect();
    let text: String = ids.iter().map(|id| one_line(id) + "\n").collect();
    Ok(Done::ok(
        json!({"split": id, "parts": ids, "threshold": threshold, "method": method.name()}),
        text,
    ))
}

fn join(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    if args.operands.len() < 2 {
        return Err(Failure::Usage(
            "split-key join takes the parts of a key, two at least (kmipkit split-key join --help)"
                .into(),
        ));
    }
    let kind = named::<ObjectType>("type", args.value("type").unwrap_or("symmetric-key"))?;
    let of = [
        ObjectType::SymmetricKey,
        ObjectType::PrivateKey,
        ObjectType::SecretData,
    ];
    if !of.contains(&kind) {
        return Err(Failure::Usage(
            "--type is symmetric-key, private-key or secret-data".into(),
        ));
    }
    let mut attributes = given(args, client)?;
    key_said(args, &mut attributes)?;
    let parts = args.operands.iter().map(String::as_str);
    let call = client.join_split_key(kind, parts);
    let some = (!attributes.is_empty()).then_some(attributes);
    let call = call.with(|request| request.attributes = some);
    let id = call.send()?.unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(&id, activated, json!({"joined": args.operands})))
}

// --- An object whole -------------------------------------------------------

/// The names of attributes, for a list of those that are missing.
fn names_of(all: &[Attribute], version: Version, names: &Naming) -> Vec<String> {
    all.iter()
        .map(|its| {
            items::shown(its, version, names)
                .map_or_else(|_| its.tag().to_string(), |shown| shown.0)
        })
        .collect()
}

/// The file is a *Request Message* with the *Import* that puts the object back:
/// KMIP says in it its version, and `message show` and `send` read it too.
fn backup(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let out = args.needed("out")?;
    let encoding = match args.value("as") {
        None | Some("ttlv") => Encoding::Ttlv,
        Some("json") => Encoding::Json,
        Some("xml") => Encoding::Xml,
        Some(other) => {
            return Err(Failure::Usage(format!("--as {other}: json, xml or ttlv")));
        }
    };
    let names = Settings::read(args)?.names()?;
    let with = wrapping(client, args)?;
    let request = ExportRequest {
        unique_identifier: Some(id.into()),
        key_wrapping_specification: with.clone().map(specification),
        ..Default::default()
    };
    // One that cannot be read is told, and does not lose the others.
    let keep = CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep);
    let answer = client.send_with(&request, &keep)?;
    if let Some(with) = &with {
        wrapped_bytes(&answer.object, with)?;
    }
    let is_wrapped = (answer.object.key_block()).is_some_and(|b| b.key_wrapping_data.is_some());
    // One that this command did not ask to wrap is kept as the server had it.
    let key_wrap_type = is_wrapped.then(|| match args.value("wrapped-with") {
        Some(_) => KeyWrapType::NotWrapped.into(),
        None => Enumerated::Known(KeyWrapType::AsRegistered),
    });
    let version = client.version();
    let unread: Vec<Attribute> = answer
        .unread_attributes
        .iter()
        .cloned()
        .map(Attribute::Other)
        .collect();
    let left_out = names_of(&unread, version, &names);
    let kind = answer.object_type;
    let import = ImportRequest {
        unique_identifier: answer.unique_identifier,
        object_type: kind,
        replace_existing: None,
        key_wrap_type,
        attributes: answer.attributes,
        object: answer.object,
    };
    let failed = |error: kmipkit::protocol::Error| Failure::Other(error.to_string(), None);
    let item = RequestBatchItem::new(Operation::Import, import.encode(version).map_err(failed)?);
    let message = RequestMessage::new(version, vec![item]);
    let bytes = items::write(&message.encode().map_err(failed)?, encoding, &names)?;
    fill(owner_file(out)?, out, &bytes)?;
    let mut text = format!(
        "{id}: {kind} written to {out}{OWNER_ONLY}{}\n",
        match (args.value("wrapped-with"), is_wrapped) {
            (Some(with), _) => format!(", wrapped with {with}"),
            (None, true) => ", wrapped as the server keeps it".into(),
            (None, false) => String::new(),
        }
    );
    for name in &left_out {
        text.push_str(&format!(
            "  not in the file, as it is not what KMIP defines: {}\n",
            one_line(name)
        ));
    }
    Ok(Done {
        json: json!({"id": id, "type": kind.to_string(), "file": out, "wrapped": is_wrapped,
            "attributes": import.attributes.len(), "left_out": left_out}),
        text,
        code: if left_out.is_empty() { OK } else { FINDINGS },
    })
}

/// The *Import* of a file of `backup`, and the version it is written in.
fn read_backup(path: &str, names: &Naming) -> Result<(ImportRequest, Version), Failure> {
    let wrong = |why: String| {
        Failure::Other(
            format!("{path}: {why}"),
            Some("kmipkit object backup writes the file that this command reads".into()),
        )
    };
    let (item, _) = items::item(&items::bytes(path)?, names).map_err(wrong)?;
    let message = RequestMessage::decode(&item).map_err(|error| wrong(error.to_string()))?;
    let version = message.header.version;
    match message.batch_items.as_slice() {
        [item] if item.operation == Operation::Import => {
            let read = ImportRequest::decode(&item.payload, version);
            Ok((read.map_err(|error| wrong(error.to_string()))?, version))
        }
        _ => Err(wrong("it is not the backup of an object".into())),
    }
}

fn restore(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let path = args.operand()?;
    let names = Settings::read(args)?.names()?;
    let (mut import, written) = read_backup(path, &names)?;
    if let Some(with) = args.value("wrapped-with") {
        let its = match &mut import.object {
            ManagedObject::SymmetricKey(block)
            | ManagedObject::PrivateKey(block)
            | ManagedObject::PublicKey(block) => block.key_wrapping_data.as_mut(),
            ManagedObject::SecretData(secret) => secret.key_block.key_wrapping_data.as_mut(),
            ManagedObject::SplitKey(split) => split.key_block.key_wrapping_data.as_mut(),
            ManagedObject::PgpKey(key) => key.key_block.key_wrapping_data.as_mut(),
            _ => None,
        };
        let its = its.and_then(|how| how.encryption_key_information.as_mut());
        let its = its.ok_or_else(|| {
            Failure::Usage(format!(
                "--wrapped-with: the object of {path} is not wrapped"
            ))
        })?;
        its.unique_identifier = Identifier::from(with);
    }
    // What the version of this server does not have cannot be sent, nor asked
    // for in another way.
    let version = client.version();
    let (sent, lost): (Vec<_>, Vec<_>) = std::mem::take(&mut import.attributes)
        .into_iter()
        .partition(|its| its.encode(version).is_ok());
    import.attributes = sent;
    let left_out = names_of(&lost, written, &names);
    let kind = import.object_type;
    // It is for who runs this to say, and not for the file.
    import.replace_existing = args.on("replace").then_some(true);
    if args.on("replace") {
        confirm(
            args,
            &format!(
                "This puts the {kind} {} of {path} in the place of the one the server has with that identifier, if it has one, which is lost",
                one_line(&import.unique_identifier.to_string())
            ),
        )?;
    }
    let id = client.send(&import)?.unique_identifier;
    let mut text = one_line(&format!("{id}: {kind} restored from {path}")) + "\n";
    for name in &left_out {
        text.push_str(&format!(
            "  left out, as KMIP {version} does not have it: {}\n",
            one_line(name)
        ));
    }
    Ok(Done {
        json: json!({"id": id.to_string(), "type": kind.to_string(),
            "was": import.unique_identifier.to_string(), "left_out": left_out}),
        text,
        code: if left_out.is_empty() { OK } else { FINDINGS },
    })
}

//! The objects themselves, made, written to a file and read from one.

use kmipkit::byok::{self, Cloud};
use kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, CryptographicParameters, Name,
};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{CreateKeyPairRequest, DerivationParameters, DeriveKeyRequest};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, Enumeration,
    HashingAlgorithm, KeyFormatType, ObjectType, RecommendedCurve, State, Tag,
};
use kmipkit::{Client, Secret};
use kmipkit_agility::{Guard, PUBLIC_SUFFIX};
use serde_json::{Value, json};

use super::material::{
    Format, KEY_FORMAT, PASSPHRASE_FILE, WRAP_MODE, WRAPPED_WITH, clear_bytes, fixed_length,
    format, in_format, pem, read_key, specification, wrapped_bytes, wrapping, wrapping_data,
};
use super::{
    ALGORITHM, DRY_RUN, GROUP, NAME, OUT, OWNER_ONLY, SHOW, describe, fill, hex, hexadecimal, kept,
    named, one_input, owner_file, positive, usage,
};
use crate::args::{Args, Command, Flag, Run, command, flag, many};
use crate::connection::Settings;
use crate::{Done, Failure, items, one_line};

const LENGTH: Flag = flag(
    "length",
    "BITS",
    "The key's length. Default: 256 for AES and EC, 3072 for RSA; that of the file for one that is imported. DSA, DH and GOST need it, and ML-DSA and its like have none.",
);
const USAGE: Flag = flag(
    "usage",
    "LIST",
    "What the key may do, separated by commas: encrypt, decrypt, sign, verify, wrap, unwrap. Default: encrypt,decrypt; sign for a pair, whose public key gets the other half; key agreement for X25519, ML-KEM and their like. The rest, with --attribute.",
);
const ACTIVATE: Flag = flag("activate", "", "Activate the key once made.");
const RECIPE: Flag = flag(
    "recipe",
    "NAME",
    "The recipe of --policy to make the key by.",
);
/// `--attribute`.
pub const ATTRIBUTE: Flag = many(
    "attribute",
    "NAME=VALUE",
    "An attribute of what is made, of both keys if it is a pair: NAME=VALUE, VENDOR:NAME=VALUE, or @FILE with the item in JSON, XML or TTLV.",
);
const METHOD: Flag = flag(
    "method",
    "NAME",
    "The Derivation Method: hkdf, pbkdf2, hmac, hash, nist800-108-c, encrypt... Required.",
);
const MODE: Flag = flag(
    "mode",
    "NAME",
    "Of --method encrypt: the Block Cipher Mode, cbc, ecb... Default: what the key says.",
);
const IV: Flag = flag(
    "iv",
    "HEX",
    "Of --method encrypt: the IV of a mode that has one. For KMIP it is empty if it is not given.",
);
const DATA: Flag = flag(
    "data",
    "FILE|-",
    "The Derivation Data: what tells this key from others of the same origin (the info of HKDF, the label and context of NIST 800-108).",
);
const SALT: Flag = flag("salt", "FILE|-", "The salt, as bytes. pbkdf2 needs it.");
const ITERATIONS: Flag = flag(
    "iterations",
    "N",
    "How many rounds, for pbkdf2, which needs it.",
);
const HASH: Flag = flag(
    "hash",
    "NAME",
    "The Hashing Algorithm: sha-256, sha-384... Default: what the server does if it is not told, SHA-256 for hkdf.",
);
const DERIVED_TYPE: Flag = flag(
    "type",
    "NAME",
    "What is made: symmetric-key (default) or secret-data.",
);
const CLOUD: Flag = flag("cloud", "NAME", "aws, azure or google. Required.");
const WRAPPING_KEY: Flag = flag(
    "wrapping-key",
    "FILE",
    "The public key the cloud gave to wrap with, PEM or DER. Required.",
);
const KEK_ID: Flag = flag(
    "kek-id",
    "URL",
    "Azure's identifier of that key, its `kid`, with the version. Required for azure.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "key create",
        "",
        &[
            NAME, ALGORITHM, LENGTH, USAGE, GROUP, ATTRIBUTE, ACTIVATE, RECIPE, DRY_RUN,
        ],
        "Makes a key on the server: AES 256 by default; RSA, EC, Ed25519, X25519, ML-DSA-65, ML-KEM-768 and any other algorithm of pairs make a key pair. With --policy and --recipe, the key the policy's recipe says.",
        "kmipkit key create --name payments --activate",
        Run::Client(create),
    ),
    command(
        "key export",
        "ID",
        &[OUT, SHOW, KEY_FORMAT, WRAPPED_WITH, WRAP_MODE],
        "Writes the key, or any other object, to a new file only its owner can read; to the terminal only with --show. As bytes, or in PEM, or wrapped by another key of the server.",
        "kmipkit key export 1f0c2a --out payments.key",
        Run::Client(export),
    ),
    command(
        "key byok",
        "ID",
        &[CLOUD, WRAPPING_KEY, KEK_ID, OUT],
        "Takes a key to a cloud: the server wraps it with the public key the cloud gave, and the file is the one the cloud's command line imports. The key is never in clear here (docs/byok.md).",
        "kmipkit key byok 1f0c2a --cloud aws --wrapping-key WrappingPublicKey.bin --out EncryptedKeyMaterial.bin",
        Run::Client(byok),
    ),
    command(
        "key import",
        "FILE|-",
        &[
            KEY_FORMAT,
            ALGORITHM,
            LENGTH,
            NAME,
            USAGE,
            ATTRIBUTE,
            ACTIVATE,
            PASSPHRASE_FILE,
            WRAPPED_WITH,
            WRAP_MODE,
            DRY_RUN,
        ],
        "Registers the key of a file: a symmetric one from its raw bytes (AES by default); a private or a public one with --key-format pem or der; or one that another key of the server has wrapped.",
        "kmipkit key import signer.pem --key-format pem --name signer",
        Run::Client(import),
    ),
    command(
        "key derive",
        "ID...",
        &[
            METHOD,
            DATA,
            SALT,
            ITERATIONS,
            HASH,
            MODE,
            IV,
            DERIVED_TYPE,
            ALGORITHM,
            LENGTH,
            NAME,
            USAGE,
            ATTRIBUTE,
            ACTIVATE,
            DRY_RUN,
        ],
        "The server derives a new key, AES 256 by default, from one it has whose usage has Derive Key (or from several, if the method takes them). The same origin, method and data always give the same key.",
        "kmipkit key derive 1f0c2a --method hkdf --data info.txt --name payments-2027",
        Run::Client(derive),
    ),
];

/// The algorithms that agree on a secret, or carry one, and do not sign.
pub fn agrees(algorithm: CryptographicAlgorithm) -> bool {
    use CryptographicAlgorithm as A;
    matches!(
        algorithm,
        A::Dh
            | A::Ecmqv
            | A::X25519
            | A::X448
            | A::McEliece
            | A::McEliece6960119
            | A::McEliece8192128
            | A::X25519mlkem768
            | A::Secp256r1mlkem768
    ) || algorithm.name().starts_with("ML-KEM-")
}

/// The algorithms that make a key pair.
pub fn is_pair(algorithm: CryptographicAlgorithm) -> bool {
    use CryptographicAlgorithm as A;
    matches!(
        algorithm,
        A::Rsa
            | A::Ec
            | A::Ecdsa
            | A::Ecdh
            | A::Dsa
            | A::Ed25519
            | A::Ed448
            | A::Sm2
            | A::GostR34_10_2012
            | A::Xmss
            | A::Sphincs256
    ) || agrees(algorithm)
        || algorithm.name().contains("-DSA-")
}

/// The length to ask for when none is said: `None` if the algorithm has only
/// one, which its name says (KMIP 3.0 6.1.11).
fn default_length(algorithm: CryptographicAlgorithm) -> Result<Option<i32>, Failure> {
    use CryptographicAlgorithm as A;
    match algorithm {
        A::Rsa => Ok(Some(3072)),
        A::Dsa | A::Dh | A::GostR34_10_2012 => Err(Failure::Usage(format!(
            "--algorithm {} needs --length",
            algorithm.name()
        ))),
        A::Ec | A::Ecdsa | A::Ecdh | A::Ecmqv | A::Sm2 => Ok(Some(256)),
        algorithm if is_pair(algorithm) => Ok(fixed_length(algorithm)),
        _ => Ok(Some(256)),
    }
}

/// `--length`, or that of the algorithm.
fn length(args: &Args, algorithm: CryptographicAlgorithm) -> Result<Option<i32>, Failure> {
    match args.value("length") {
        Some(_) => positive(args, "length"),
        None => default_length(algorithm),
    }
}

/// `--algorithm`, or AES.
fn algorithm(args: &Args) -> Result<CryptographicAlgorithm, Failure> {
    named("algorithm", args.value("algorithm").unwrap_or("AES"))
}

/// The masks of `--usage` for a key of this algorithm; of a pair, that of the
/// private key and that of the public one.
fn masks(
    args: &Args,
    algorithm: CryptographicAlgorithm,
) -> Result<(CryptographicUsageMask, CryptographicUsageMask), Failure> {
    if agrees(algorithm) && args.value("usage").is_none() {
        let both = CryptographicUsageMask::KEY_AGREEMENT;
        return Ok((both, both));
    }
    let default = match is_pair(algorithm) {
        true => "sign",
        false => "encrypt,decrypt",
    };
    usage(args, default)
}

/// The attributes of `--attribute`, with `--name`, if the command has it.
pub fn given(args: &Args, client: &Client) -> Result<Vec<Attribute>, Failure> {
    let names = Settings::read(args)?.names()?;
    let mut all = items::attributes(args, "attribute", client.version(), &names)?;
    if let Some(name) = args.value("name") {
        all.insert(0, Attribute::Name(Name::new(name)));
    }
    Ok(all)
}

/// Adds an attribute that a command gives by itself, unless `--attribute` says
/// another.
pub fn unless_given(all: &mut Vec<Attribute>, attribute: Attribute) {
    if !all.iter().any(|own| own.tag() == attribute.tag()) {
        all.push(attribute);
    }
}

/// Refuses what is said both with `--{flag}` and with `--attribute`: it is not
/// known which.
pub fn not_twice(args: &Args, flag: &str, all: &[Attribute], tag: Tag) -> Result<(), Failure> {
    if args.value(flag).is_some() && all.iter().any(|own| own.tag() == tag) {
        return Err(Failure::Usage(format!(
            "the {flag} is said twice: with --{flag}, or with --attribute"
        )));
    }
    Ok(())
}

/// Takes the attribute `tag` out of them, if it is there.
fn take(all: &mut Vec<Attribute>, tag: Tag) -> Option<Attribute> {
    let at = all.iter().position(|own| own.tag() == tag)?;
    Some(all.remove(at))
}

/// The algorithm of a new key, taken out of `all` if `--attribute` says it.
fn algorithm_in(args: &Args, all: &mut Vec<Attribute>) -> Result<CryptographicAlgorithm, Failure> {
    not_twice(args, "algorithm", all, Tag::CryptographicAlgorithm)?;
    match take(all, Tag::CryptographicAlgorithm) {
        Some(Attribute::CryptographicAlgorithm(its)) => its.known().ok_or_else(|| {
            Failure::Usage(format!(
                "{its}: KMIP has no such algorithm; kmipkit send asks for a key of it"
            ))
        }),
        _ => algorithm(args),
    }
}

/// The same of the length: `None` if the algorithm has only one.
fn length_in(
    args: &Args,
    all: &mut Vec<Attribute>,
    algorithm: CryptographicAlgorithm,
) -> Result<Option<i32>, Failure> {
    not_twice(args, "length", all, Tag::CryptographicLength)?;
    match take(all, Tag::CryptographicLength) {
        Some(Attribute::CryptographicLength(length)) => Ok(Some(length)),
        _ => length(args, algorithm),
    }
}

/// The mask of a new object, unless `--attribute` says another; both ways at
/// once is not known which.
fn add_usage(
    args: &Args,
    all: &mut Vec<Attribute>,
    mask: CryptographicUsageMask,
) -> Result<(), Failure> {
    not_twice(args, "usage", all, Tag::CryptographicUsageMask)?;
    unless_given(all, Attribute::CryptographicUsageMask(mask));
    Ok(())
}

/// The state of each of the objects that a command made; `None` if the server does
/// not say it.
pub struct States(Vec<Option<Enumerated<State>>>);

impl States {
    /// Whether all are *Active*, if it is known.
    fn active(&self) -> Option<bool> {
        let active = |state: &Option<Enumerated<State>>| state.map(|state| state == State::Active);
        let each: Vec<Option<bool>> = self.0.iter().map(active).collect();
        if each.contains(&Some(false)) {
            return Some(false);
        }
        (!each.contains(&None)).then_some(true)
    }

    /// ` (Active)`, or nothing if it is not known.
    fn said(&self, index: usize) -> String {
        self.0[index].map_or_else(String::new, |state| format!(" ({state})"))
    }
}

fn state(client: &mut Client, id: &Identifier) -> Option<Enumerated<State>> {
    let call = client.get_attributes(id).attribute(Tag::State);
    let its = call.send().ok()?.attributes;
    its.into_iter().find_map(|attribute| match attribute {
        Attribute::State(state) => Some(state),
        _ => None,
    })
}

/// With `--activate`, makes what was just made *Active*. The state they have then:
/// one with an *Activation Date* that has passed is *Active* already, and so is any
/// in some servers.
pub fn activated(args: &Args, client: &mut Client, ids: &[Identifier]) -> Result<States, Failure> {
    let mut states = Vec::new();
    for id in ids {
        if !args.on("activate") {
            states.push(state(client, id));
            continue;
        }
        if let Err(error) = client.activate(id).send()
            && state(client, id).is_none_or(|state| state != State::Active)
        {
            let id = id.to_string();
            let word = shell_word(&id).unwrap_or("ID");
            return Err(Failure::Other(
                one_line(&format!("{id} was created and is not active: {error}")),
                Some(format!(
                    "kmipkit key activate {word}, or kmipkit key destroy {word}"
                )),
            ));
        }
        states.push(Some(State::Active.into()));
    }
    Ok(States(states))
}

/// What a command that made one object says: `more` is of its `--json`.
pub fn made(id: &Identifier, activated: States, more: Value) -> Done {
    let activated = activated.active();
    let state = if activated == Some(true) {
        "  (Active)"
    } else {
        ""
    };
    let mut json = json!({"id": id.to_string(), "activated": activated});
    if let (Value::Object(json), Value::Object(more)) = (&mut json, more) {
        json.extend(more);
    }
    Done::ok(json, one_line(&format!("{id}{state}")) + "\n")
}

/// The curve of NIST a length is of. A server that is given only the length
/// chooses: Cosmian KMS 5.30.0 makes 256 bits a Curve25519 pair, which does not
/// sign.
fn curve(algorithm: CryptographicAlgorithm, length: Option<i32>) -> Option<RecommendedCurve> {
    use CryptographicAlgorithm as A;
    match (algorithm, length?) {
        (A::Ec | A::Ecdsa | A::Ecdh, 256) => Some(RecommendedCurve::P256),
        (A::Ec | A::Ecdsa | A::Ecdh, 384) => Some(RecommendedCurve::P384),
        (A::Ec | A::Ecdsa | A::Ecdh, 521) => Some(RecommendedCurve::P521),
        _ => None,
    }
}

/// An identifier that a shell takes as it is, for a command to be pasted: the
/// server chooses it.
pub fn shell_word(id: &str) -> Option<&str> {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte);
    (!id.starts_with('-') && id.bytes().all(is_plain)).then_some(id)
}

fn create(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let (ids, pair) = if let Some(recipe) = args.value("recipe") {
        let its_own = ["attribute", "algorithm", "length", "usage", "group"];
        if let Some(name) = its_own.iter().find(|name| args.value(name).is_some()) {
            return Err(Failure::Usage(format!(
                "--recipe says the attributes of the key: --{name} is not for it"
            )));
        }
        let guard = guard
            .ok_or_else(|| Failure::Usage("--recipe is of the policies of --policy".into()))?;
        let name = args
            .value("name")
            .ok_or_else(|| Failure::Usage("--recipe needs --name".into()))?;
        let created = guard.create_key(client, recipe, name)?;
        let pair = created.public_key.is_some();
        (
            [Some(created.unique_identifier), created.public_key]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
            pair,
        )
    } else {
        // Without the name: of a pair, each key has its own.
        let mut common = given(args, client)?;
        let name = args.value("name").map(|_| common.remove(0));
        let algorithm = algorithm_in(args, &mut common)?;
        let length = length_in(args, &mut common, algorithm)?;
        let pair = is_pair(algorithm);
        let (own, public) = masks(args, algorithm)?;
        if let Some(group) = args.value("group") {
            common.push(Attribute::ObjectGroup(group.into()));
        }
        if let Some(curve) = curve(algorithm, length) {
            let domain = CryptographicDomainParameters::curve(curve);
            let domain = Attribute::CryptographicDomainParameters(domain);
            unless_given(&mut common, domain);
        }
        common.insert(0, Attribute::CryptographicAlgorithm(algorithm.into()));
        if let Some(length) = length {
            common.insert(1, Attribute::CryptographicLength(length));
        }
        if pair {
            let (mut private_key, mut public_key) = (Vec::new(), Vec::new());
            let says = |own: &Attribute| matches!(own, Attribute::CryptographicUsageMask(_));
            // One that --attribute says is of both.
            let said = common.iter().any(says);
            if said {
                add_usage(args, &mut common, own)?;
            } else {
                private_key.push(Attribute::CryptographicUsageMask(own));
                public_key.push(Attribute::CryptographicUsageMask(public));
            }
            // Names are unique in a server (KMIP 2.1 §4.32), so each key has its
            // own: those that a recipe gives.
            if let (Some(name), Some(own)) = (name, args.value("name")) {
                private_key.push(name);
                public_key.push(Attribute::Name(Name::new(format!("{own}{PUBLIC_SUFFIX}"))));
            }
            let some = |all: Vec<Attribute>| (!all.is_empty()).then_some(all);
            let made = client.send(&CreateKeyPairRequest::default().with(|made| {
                made.common_attributes = some(common);
                made.private_key_attributes = some(private_key);
                made.public_key_attributes = some(public_key);
            }))?;
            (
                vec![
                    made.private_key_unique_identifier,
                    made.public_key_unique_identifier,
                ],
                true,
            )
        } else {
            add_usage(args, &mut common, own)?;
            common.extend(name);
            let call = client.create(ObjectType::SymmetricKey);
            let made = call.with(|request| request.attributes = common).send()?;
            (vec![made.unique_identifier], false)
        }
    };
    let states = activated(args, client, &ids)?;
    let activated = states.active();
    Ok(if pair {
        // Once for both, unless they are not the same.
        let first = match states.said(0) {
            state if state == states.said(1) => String::new(),
            state if state.is_empty() => " (state not known)".into(),
            state => state,
        };
        Done::ok(
            json!({"private_key": ids[0].to_string(), "public_key": ids[1].to_string(), "activated": activated}),
            one_line(&format!(
                "private key {}{first} and public key {}{}",
                ids[0],
                ids[1],
                states.said(1)
            )) + "\n",
        )
    } else {
        Done::ok(
            json!({"id": ids[0].to_string(), "activated": activated}),
            one_line(&format!("{}{}", ids[0], states.said(0))) + "\n",
        )
    })
}

fn export(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let (out, show) = (args.value("out"), args.on("show"));
    if out.is_none() && !show {
        return Err(Failure::Usage(
            "key export writes to --out FILE; to the terminal only with --show".into(),
        ));
    }
    let asked = format(args)?;
    if args.value("wrapped-with").is_some() && asked == Format::Pem {
        return Err(Failure::Usage(
            "a wrapped key has no PEM: --key-format says the Key Format Type it has inside, or nothing".into(),
        ));
    }
    let with = wrapping(client, args)?;
    let wanted = match asked {
        Format::Unsaid => None,
        Format::Kmip(format) => Some(format),
        // The one that every program reads, whatever the server keeps.
        Format::Pem | Format::Der => match describe(client, &id.into())?["type"].as_str() {
            Some("Private Key") => Some(KeyFormatType::Pkcs8),
            Some("Public Key") => Some(KeyFormatType::X509),
            _ => None,
        },
    };
    let mut call = client.get(id);
    if let Some(format) = wanted {
        call = call.key_format(format);
    }
    if let Some(with) = with.clone() {
        call = call.wrapped_with(specification(with));
    }
    let object = call.send()?.object;
    in_format(&object, wanted)?;
    let (bytes, its_format) = match &with {
        Some(with) => {
            let format = object.key_block().map(|b| b.key_format_type.to_string());
            (wrapped_bytes(&object, with)?, format)
        }
        None => clear_bytes(&object).ok_or_else(|| {
            Failure::Other(
                format!("{id}: the server gave no key material in the clear"),
                Some("it may be kept wrapped, or as several numbers: --key-format pkcs8, or kmipkit object backup".into()),
            )
        })?,
    };
    let text_of = match asked {
        Format::Pem => Some(pem(&object, bytes).ok_or_else(|| {
            Failure::Other(
                format!(
                    "{id}: a {} in the format {} has no PEM",
                    object.object_type().name(),
                    its_format.as_deref().unwrap_or("-")
                ),
                Some("without --key-format its bytes are written".into()),
            )
        })?),
        _ => None,
    };
    let content = text_of.as_ref().map_or(bytes, |pem| pem.as_bytes());
    // After the server answered: a refusal leaves no empty file behind.
    let file = out.map(owner_file).transpose()?;
    let mut json = json!({"id": id, "type": object.object_type().name(), "format": its_format,
        "wrapped_with": args.value("wrapped-with"), "file": out, "bytes": content.len(),
        "key_hex": null, "pem": null});
    let mut text = String::new();
    if let (Some(file), Some(path)) = (file, out) {
        fill(file, path, content)?;
        text.push_str(&format!(
            "{id}: {} bytes written to {path}{OWNER_ONLY}\n",
            content.len()
        ));
    }
    if show {
        json["key_hex"] = json!(hex(bytes));
        json["pem"] = json!(text_of.as_ref().map(|pem| pem.as_str()));
        match &text_of {
            Some(pem) => text.push_str(pem),
            None => text.push_str(&format!("{}\n", hex(bytes))),
        }
    }
    Ok(Done::ok(json, text))
}

fn byok(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let (name, wrapping_key, out) = (
        args.needed("cloud")?,
        args.needed("wrapping-key")?,
        args.needed("out")?,
    );
    let cloud = match name {
        "aws" => Cloud::Aws,
        "azure" => Cloud::Azure {
            kek_id: args.needed("kek-id")?,
        },
        "google" => Cloud::Google,
        other => {
            return Err(Failure::Usage(format!(
                "--cloud is aws, azure or google, not {other}"
            )));
        }
    };
    if name != "azure" && args.value("kek-id").is_some() {
        return Err(Failure::Usage("--kek-id is only for azure".into()));
    }
    let public = std::fs::read(wrapping_key)
        .map_err(|error| Failure::Other(format!("{wrapping_key}: {error}"), None))?;
    let wrapped = kept(args, || {
        Ok(Secret::new(byok::wrap(client, id, cloud, &public)?))
    })?;
    Ok(Done::ok(
        json!({"id": id, "cloud": name, "file": out, "bytes": wrapped.len()}),
        format!("{id}: wrapped for {name} in {out}\n"),
    ))
}

/// Refuses an attribute that says of the key of a file another thing than what
/// the key goes with.
fn agree(
    path: &str,
    attributes: &[Attribute],
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    length: Option<i32>,
) -> Result<(), Failure> {
    for attribute in attributes {
        let (what, said, its) = match attribute {
            Attribute::CryptographicAlgorithm(said) => (
                "algorithm",
                said.to_string(),
                algorithm.map(|its| its.to_string()),
            ),
            Attribute::CryptographicLength(said) => (
                "length",
                said.to_string(),
                length.map(|its| its.to_string()),
            ),
            _ => continue,
        };
        if let Some(its) = its.filter(|its| *its != said) {
            return Err(Failure::Usage(format!(
                "{path}: its key goes with the {what} {its}, and --attribute says {said}: --{what} is what says another"
            )));
        }
    }
    Ok(())
}

fn import(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let path = args.operand()?;
    let mut object = read_key(args, path)?;
    let mut attributes = given(args, client)?;
    not_twice(args, "algorithm", &attributes, Tag::CryptographicAlgorithm)?;
    not_twice(args, "length", &attributes, Tag::CryptographicLength)?;
    let its = object.key_block().and_then(|b| b.cryptographic_algorithm);
    let length = object.key_block().and_then(|b| b.cryptographic_length);
    agree(path, &attributes, its, length)?;
    let known = its.and_then(|algorithm| algorithm.known());
    let (own, public) = match (known, &object) {
        (Some(algorithm), _) => masks(args, algorithm)?,
        (None, ManagedObject::SymmetricKey(_)) => usage(args, "encrypt,decrypt")?,
        (None, _) => usage(args, "sign")?,
    };
    // What --usage says is of the key of the file, whichever it is.
    let mask = match &object {
        ManagedObject::PublicKey(_) if args.value("usage").is_none() => public,
        _ => own,
    };
    add_usage(args, &mut attributes, mask)?;
    if let Some(with) = wrapping(client, args)?
        && let ManagedObject::SymmetricKey(block)
        | ManagedObject::PrivateKey(block)
        | ManagedObject::PublicKey(block) = &mut object
    {
        block.key_wrapping_data = Some(wrapping_data(with));
    }
    let kind = object.object_type().name();
    let call = client.register(object);
    let id = call
        .with(|request| request.attributes = attributes)
        .send()?
        .unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(Done::ok(
        json!({"id": id.to_string(), "type": kind, "algorithm": its.map(|its| its.to_string()),
            "length": length, "activated": activated.active()}),
        one_line(&format!("{id}: registered from {path}")) + "\n",
    ))
}

fn derive(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    if args.operands.is_empty() {
        return Err(args.wrong_operands());
    }
    let method: DerivationMethod = named("method", args.needed("method")?)?;
    let kind = named::<ObjectType>("type", args.value("type").unwrap_or("symmetric-key"))?;
    let hash = args.value("hash");
    let hash = hash
        .map(|text| named::<HashingAlgorithm>("hash", text))
        .transpose()?;
    let iterations = positive(args, "iterations")?;
    if method == DerivationMethod::Pbkdf2 && (args.value("salt").is_none() || iterations.is_none())
    {
        return Err(Failure::Usage(
            "--method pbkdf2 needs --salt and --iterations".into(),
        ));
    }
    let mode = args.value("mode");
    let mode = mode
        .map(|text| named::<BlockCipherMode>("mode", text))
        .transpose()?;
    let iv = hexadecimal(args, "iv")?;
    if method != DerivationMethod::Encrypt && (mode.is_some() || iv.is_some()) {
        return Err(Failure::Usage(
            "--mode and --iv are of --method encrypt".into(),
        ));
    }
    one_input(args)?;
    let mut attributes = given(args, client)?;
    match kind {
        ObjectType::SymmetricKey => {
            let algorithm = algorithm_in(args, &mut attributes)?;
            if is_pair(algorithm) {
                return Err(Failure::Usage(format!(
                    "--algorithm {}: it is of key pairs, and what is derived is a symmetric key",
                    algorithm.name()
                )));
            }
            let length = length_in(args, &mut attributes, algorithm)?.unwrap_or(256);
            attributes.push(Attribute::CryptographicAlgorithm(algorithm.into()));
            attributes.push(Attribute::CryptographicLength(length));
            add_usage(args, &mut attributes, usage(args, "encrypt,decrypt")?.0)?;
        }
        ObjectType::SecretData => {
            if args.value("algorithm").is_some() {
                return Err(Failure::Usage(
                    "--algorithm is of a key, and --type secret-data has none".into(),
                ));
            }
            let length = length_in(args, &mut attributes, CryptographicAlgorithm::Aes)?;
            let length = length.unwrap_or(256);
            attributes.push(Attribute::CryptographicLength(length));
            let mask = match args.value("usage") {
                Some(_) => usage(args, "")?.0,
                None => CryptographicUsageMask::DERIVE_KEY,
            };
            add_usage(args, &mut attributes, mask)?;
        }
        _ => {
            return Err(Failure::Usage(
                "--type is symmetric-key or secret-data".into(),
            ));
        }
    }
    let read = |flag| args.value(flag).map(items::bytes).transpose();
    let parameters = {
        let mut made = DerivationParameters::default();
        made.cryptographic_parameters = (hash.is_some() || mode.is_some()).then(|| {
            CryptographicParameters::default().with(|made| {
                made.block_cipher_mode = mode.map(Into::into);
                made.hashing_algorithm = hash.map(Into::into);
            })
        });
        made.initialization_vector = iv;
        made.derivation_data = read("data")?.into_iter().collect();
        made.salt = read("salt")?.map(|salt| salt.to_vec());
        made.iteration_count = iterations;
        made
    };
    let from = args.operands.iter().map(|id| id.as_str().into()).collect();
    let id = client
        .send(
            &DeriveKeyRequest::new(kind, method, parameters).with(|made| {
                made.unique_identifiers = from;
                made.attributes = attributes;
            }),
        )?
        .unique_identifier;
    let activated = activated(args, client, std::slice::from_ref(&id))?;
    Ok(made(
        &id,
        activated,
        json!({"derived_from": args.operands, "type": kind.name()}),
    ))
}

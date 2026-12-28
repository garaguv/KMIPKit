//! The objects themselves, made, written to a file and read from one.

use kmipkit::Client;
use kmipkit::byok::{self, Cloud};
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, RecommendedCurve};
use kmipkit_agility::{Guard, PUBLIC_SUFFIX};
use serde_json::json;

use super::{
    ALGORITHM, DRY_RUN, GROUP, NAME, OUT, OWNER_ONLY, SHOW, fill, hex, named, owner_file, usage,
};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::{Done, Failure, one_line};

const LENGTH: Flag = flag(
    "length",
    "BITS",
    "The key's length. Default: 256 for AES and EC, 3072 for RSA.",
);
const USAGE: Flag = flag(
    "usage",
    "LIST",
    "What the key may do, separated by commas: encrypt, decrypt, sign, verify, wrap, unwrap. Default: encrypt,decrypt; sign for a pair, whose public key gets the other half.",
);
const ACTIVATE: Flag = flag("activate", "", "Activate the key once made.");
const RECIPE: Flag = flag(
    "recipe",
    "NAME",
    "The recipe of --policy to make the key by.",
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
            NAME, ALGORITHM, LENGTH, USAGE, GROUP, ACTIVATE, RECIPE, DRY_RUN,
        ],
        "Makes a key on the server: AES 256 by default; RSA, EC, ECDSA, ECDH or DSA make a key pair. With --policy and --recipe, the key the policy's recipe says.",
        "kmipkit key create --name payments --activate",
        Run::Client(create),
    ),
    command(
        "key export",
        "ID",
        &[OUT, SHOW],
        "Writes the key's material to a new file only its owner can read; to the terminal, in hex, only with --show.",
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
        "FILE",
        &[ALGORITHM, NAME, USAGE, ACTIVATE, DRY_RUN],
        "Registers a symmetric key from a file of its raw bytes (AES by default).",
        "kmipkit key import payments.key --name payments-restored",
        Run::Client(import),
    ),
];

/// The algorithms that make a key pair.
fn is_pair(algorithm: CryptographicAlgorithm) -> bool {
    use CryptographicAlgorithm as A;
    matches!(algorithm, A::Rsa | A::Ec | A::Ecdsa | A::Ecdh | A::Dsa)
}

/// Refuses the other algorithms of key pairs: neither a symmetric key is made
/// of them, nor a pair, whose length or curve this command does not know.
fn not_other_pair(algorithm: CryptographicAlgorithm) -> Result<(), Failure> {
    use CryptographicAlgorithm as A;
    let name = algorithm.name();
    if matches!(
        algorithm,
        A::Dh
            | A::Ecmqv
            | A::Ed25519
            | A::Ed448
            | A::X25519
            | A::X448
            | A::Sm2
            | A::GostR34_10_2012
            | A::Xmss
            | A::Sphincs256
            | A::McEliece
            | A::McEliece6960119
            | A::McEliece8192128
            | A::X25519mlkem768
            | A::Secp256r1mlkem768
    ) || name.contains("-DSA-")
        || name.starts_with("ML-KEM-")
    {
        return Err(Failure::Usage(format!(
            "--algorithm {name}: it is of key pairs, and those made here are RSA, EC, ECDSA, ECDH and DSA; a recipe of a policy (--recipe) says the others"
        )));
    }
    Ok(())
}

/// The curve of NIST a length is of. A server that is given only the length
/// chooses: Cosmian KMS 5.30.0 makes 256 bits a Curve25519 pair, which does not
/// sign.
fn curve(algorithm: CryptographicAlgorithm, length: i32) -> Option<RecommendedCurve> {
    use CryptographicAlgorithm as A;
    match (algorithm, length) {
        (A::Ec | A::Ecdsa | A::Ecdh, 256) => Some(RecommendedCurve::P256),
        (A::Ec | A::Ecdsa | A::Ecdh, 384) => Some(RecommendedCurve::P384),
        (A::Ec | A::Ecdsa | A::Ecdh, 521) => Some(RecommendedCurve::P521),
        _ => None,
    }
}

/// An identifier that a shell takes as it is, for a command to be pasted: the
/// server chooses it.
fn shell_word(id: &str) -> Option<&str> {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte);
    (!id.starts_with('-') && id.bytes().all(is_plain)).then_some(id)
}

fn create(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let (ids, pair) = if let Some(recipe) = args.value("recipe") {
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
        let algorithm: CryptographicAlgorithm =
            named("algorithm", args.value("algorithm").unwrap_or("AES"))?;
        let length = match args.value("length") {
            Some(text) => text
                .parse()
                .ok()
                .filter(|bits| *bits > 0)
                .ok_or_else(|| Failure::Usage(format!("--length {text}: a number of bits")))?,
            None if algorithm == CryptographicAlgorithm::Rsa => 3072,
            None => 256,
        };
        let pair = is_pair(algorithm);
        not_other_pair(algorithm)?;
        let (own, public) = usage(args, if pair { "sign" } else { "encrypt,decrypt" })?;
        let mut common = Vec::new();
        let name = |name: String| Attribute::Name(kmipkit::protocol::attributes::Name::new(name));
        if let Some(group) = args.value("group") {
            common.push(Attribute::ObjectGroup(group.into()));
        }
        if let Some(curve) = curve(algorithm, length) {
            let domain = CryptographicDomainParameters::curve(curve);
            common.push(Attribute::CryptographicDomainParameters(domain));
        }
        if pair {
            let mut call = client.create_key_pair(algorithm, length).usage(own, public);
            for attribute in common {
                call = call.attribute(attribute);
            }
            // Names are unique in a server (KMIP 2.1 §4.32), so each key has its
            // own: those that a recipe gives.
            if let Some(own) = args.value("name") {
                call = call
                    .private_key_attribute(name(own.into()))
                    .public_key_attribute(name(format!("{own}{PUBLIC_SUFFIX}")));
            }
            let made = call.send()?;
            (
                vec![
                    made.private_key_unique_identifier,
                    made.public_key_unique_identifier,
                ],
                true,
            )
        } else {
            let mut call = client.create_symmetric_key(algorithm, length).usage(own);
            if let Some(own) = args.value("name") {
                call = call.attribute(name(own.into()));
            }
            for attribute in common {
                call = call.attribute(attribute);
            }
            (vec![call.send()?.unique_identifier], false)
        }
    };
    if args.on("activate") {
        for id in &ids {
            client.activate(id).send().map_err(|error| {
                let id = id.to_string();
                let word = shell_word(&id).unwrap_or("ID");
                Failure::Other(
                    one_line(&format!("{id} was created and is not active: {error}")),
                    Some(format!(
                        "kmipkit key activate {word}, or kmipkit key destroy {word}"
                    )),
                )
            })?;
        }
    }
    let activated = args.on("activate");
    let state = if activated { "Active" } else { "Pre-Active" };
    Ok(if pair {
        Done::ok(
            json!({"private_key": ids[0].to_string(), "public_key": ids[1].to_string(), "activated": activated}),
            one_line(&format!(
                "private key {} and public key {} ({state})",
                ids[0], ids[1]
            )) + "\n",
        )
    } else {
        Done::ok(
            json!({"id": ids[0].to_string(), "activated": activated}),
            one_line(&format!("{} ({state})", ids[0])) + "\n",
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
    let got = client.get(id).send()?;
    let bytes = got.object.key_bytes().ok_or_else(|| {
        Failure::Other(
            format!("{id}: the server gave no key material in the clear"),
            None,
        )
    })?;
    // After the server answered: a refusal leaves no empty file behind.
    let file = out.map(owner_file).transpose()?;
    let mut json = json!({"id": id, "file": out, "bytes": bytes.len()});
    let mut text = String::new();
    if let (Some(file), Some(path)) = (file, out) {
        fill(file, path, bytes)?;
        text.push_str(&format!(
            "{id}: {} bytes written to {path}{OWNER_ONLY}\n",
            bytes.len()
        ));
    }
    if show {
        json["key_hex"] = json!(hex(bytes));
        text.push_str(&format!("{}\n", hex(bytes)));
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
    // Before the server does anything.
    let file = owner_file(out)?;
    let wrapped = byok::wrap(client, id, cloud, &public).inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })?;
    fill(file, out, &wrapped)?;
    Ok(Done::ok(
        json!({"id": id, "cloud": name, "file": out, "bytes": wrapped.len()}),
        format!("{id}: wrapped for {name} in {out}\n"),
    ))
}

fn import(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let path = args.operand()?;
    let algorithm: CryptographicAlgorithm =
        named("algorithm", args.value("algorithm").unwrap_or("AES"))?;
    if is_pair(algorithm) {
        return Err(Failure::Usage(
            "key import takes symmetric keys, as raw bytes".into(),
        ));
    }
    not_other_pair(algorithm)?;
    let bytes =
        std::fs::read(path).map_err(|error| Failure::Other(format!("{path}: {error}"), None))?;
    let length =
        i32::try_from(bytes.len() * 8).map_err(|_| Failure::Usage(format!("{path}: too long")))?;
    let (mask, _) = usage(args, "encrypt,decrypt")?;
    let mut call = client
        .register(ManagedObject::SymmetricKey(KeyBlock::raw(
            bytes, algorithm, length,
        )))
        .attribute(Attribute::CryptographicUsageMask(mask));
    if let Some(name) = args.value("name") {
        call = call.name(name);
    }
    let id = call.send()?.unique_identifier;
    if args.on("activate") {
        client.activate(&id).send()?;
    }
    Ok(Done::ok(
        json!({"id": id.to_string(), "activated": args.on("activate")}),
        format!("{}: registered from {path}\n", one_line(&id.to_string())),
    ))
}

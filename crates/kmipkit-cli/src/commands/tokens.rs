//! What a program asks of its keys that is no operation of KMIP: tokens signed
//! by a key of the server, and the fingerprints that find an encrypted value.

use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::{self, Envelope};
use kmipkit::jws::{self, JwsKey};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::LinkType;
use kmipkit::{Client, Secret};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::envelope::{ANY_KEY, KEY_ID, sealed_by};
use super::{OWNER_ONLY, kept, one_input, place};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::connection::Settings;
use crate::{Done, Failure, items};

const OUT: Flag = flag("out", "FILE", "The new file, which only you can read.");
const SHOW: Flag = flag(
    "show",
    "",
    "Print the token on standard output, instead of --out.",
);
const PUBLIC_KEY: Flag = flag(
    "public-key",
    "ID",
    "The public key of the pair, for a server whose private key does not say which it is.",
);
const ALGORITHM: Flag = flag(
    "algorithm",
    "NAME",
    "For RSA: RS256 (default), RS384, RS512, PS256, PS384 or PS512. For Ed25519 and Ed448: EdDSA (default) or the name of the curve. Any other key has one.",
);
const JWS: Flag = flag(
    "jws",
    "",
    "FILE is not the claims of a JWT: sign it as it is, whatever it has.",
);
const CONTEXT: Flag = flag(
    "context",
    "TEXT",
    "The column the values are of, as customers.iban: always the same. Required.",
);
const COLUMN: Flag = flag(
    "context",
    "TEXT",
    "The column the key is for, as customers.iban: it opens for no other. The same that the program says.",
);
const ANY_COLUMN: Flag = flag(
    "any-column",
    "",
    "In place of --context: a key that opens for any column, for one that several share or that a program older than 1.6.0 reads.",
);
const WHOLE: Flag = flag(
    "whole",
    "",
    "FILE is one value, with its line ends, and not one in each line.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "jwt sign",
        "ID FILE|-",
        &[PUBLIC_KEY, ALGORITHM, JWS, OUT, SHOW],
        "Signs the claims of a file (JSON) with a private key of the server, as a JSON Web Token. Who has the token can use it: it goes to a new file, or to the terminal only with --show.",
        "kmipkit jwt sign 1f0c2a claims.json --out token.jwt",
        Run::Settings(sign),
    ),
    command(
        "jwt jwks",
        "ID...",
        &[ALGORITHM],
        "The public keys that verify the tokens, by their identifiers, as the JWK Set (JSON) that a program publishes.",
        "kmipkit jwt jwks 7d41be > jwks.json",
        Run::Client(jwks),
    ),
    command(
        "blind-index create-key",
        "ID",
        &[COLUMN, ANY_COLUMN, OUT],
        "Makes the key of the fingerprints that find a row by an encrypted value, sealed by the key ID of the server. Make it once and keep it: without it nothing is found.",
        "kmipkit blind-index create-key 1f0c2a --context customers.iban --out index.key",
        Run::Settings(create_key),
    ),
    command(
        "blind-index fingerprint",
        "KEY-FILE FILE|-",
        &[KEY_ID, ANY_KEY, CONTEXT, WHOLE],
        "The fingerprint of each line of a file, to look for it in the column of the fingerprints.",
        "kmipkit blind-index fingerprint index.key values.txt --key-id 1f0c2a --context customers.iban",
        Run::Settings(fingerprint),
    ),
];

fn base64url(bytes: &[u8]) -> String {
    let text = openssl::base64::encode_block(bytes);
    let text = text.trim_end_matches('=');
    text.replace('+', "-").replace('/', "_")
}

/// The public key of the pair of `id`, as the link of the private one says.
fn public_key_of(client: &mut Client, id: &str) -> Result<Identifier, Failure> {
    let link = items::reference("Public Key Link", client.version())?;
    let read = client.get_attributes(id).attribute(link).send()?;
    let mut all = read.attributes.into_iter();
    all.find_map(|attribute| match attribute {
        Attribute::Link(link) if link.link_type == LinkType::PublicKeyLink => {
            Some(link.linked_object)
        }
        Attribute::PublicKeyLink(to) => Some(to),
        _ => None,
    })
    .ok_or_else(|| {
        Failure::Other(
            format!("{id}: the server does not say its public key"),
            Some("--public-key ID says it".into()),
        )
    })
}

fn sign(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    place(args)?;
    let payload = items::bytes(path)?;
    let jws = args.on("jws");
    if !jws {
        let claims = serde_json::from_slice::<Value>(&payload).ok();
        let Some(Value::Object(claims)) = claims else {
            return Err(Failure::Usage(format!(
                "{path}: the claims of a token are a JSON object; --jws signs anything else"
            )));
        };
        if !claims.contains_key("exp") {
            eprintln!("kmipkit: the claims have no exp: the token never ends");
        }
    }
    let (mut client, _) = settings.connect(args)?;
    let (mut algorithm, mut kid) = (String::new(), String::new());
    let token = kept(args, || {
        let public = match args.value("public-key") {
            Some(public) => public.into(),
            None => public_key_of(&mut client, id)?,
        };
        let key = JwsKey::read(&mut client, public, args.value("algorithm"))?;
        (algorithm, kid) = (key.algorithm().into(), key.kid().into());
        let kind = if jws { "" } else { r#","typ":"JWT""# };
        let header = format!(r#"{{"alg":"{algorithm}","kid":"{kid}"{kind}}}"#);
        let input = Secret::new(format!(
            "{}.{}",
            base64url(header.as_bytes()),
            base64url(&payload)
        ));
        let signature = key.sign(&mut client, id, input.as_bytes())?;
        let token = format!("{}.{}", input.as_str(), base64url(&signature));
        Ok(Secret::new(token.into_bytes()))
    })?;
    let out = args.value("out");
    let shown = args.on("show").then(|| String::from_utf8_lossy(&token));
    let text = match (out, &shown) {
        (Some(out), _) => format!("{id}: a token of {algorithm} in {out}{OWNER_ONLY}\n"),
        (None, shown) => format!("{}\n", shown.as_deref().unwrap_or_default()),
    };
    Ok(Done::ok(
        json!({"id": id, "algorithm": algorithm, "kid": kid, "file": out, "token": shown}),
        text,
    ))
}

fn jwks(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    if args.operands.is_empty() {
        return Err(args.wrong_operands());
    }
    let mut keys = Vec::new();
    for id in &args.operands {
        keys.push(JwsKey::read(client, id.as_str(), args.value("algorithm"))?);
    }
    let set = jws::jwk_set(&keys);
    let json = serde_json::from_str(&set).map_err(|error| {
        Failure::Other(
            format!("the JWK Set that was made is not JSON: {error}"),
            None,
        )
    })?;
    Ok(Done::ok(json, set + "\n"))
}

fn create_key(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, out) = (args.operand()?, args.needed("out")?);
    let column = args.value("context");
    if column.is_some() == args.on("any-column") {
        return Err(Failure::Usage(
            "blind-index create-key needs --context TEXT, the column the key is for, or --any-column"
                .into(),
        ));
    }
    let (mut client, _) = settings.connect(args)?;
    let sealed = kept(args, || {
        let envelope = Envelope::new(id);
        let sealed = match column {
            Some(column) => BlindIndex::new_key(&envelope, &mut client, column.as_bytes()),
            None => BlindIndex::new_key_for_any_column(&envelope, &mut client),
        };
        Ok(Secret::new(sealed?))
    })?;
    Ok(Done::ok(
        json!({"key": id, "context": column, "file": out, "bytes": sealed.len()}),
        format!("{out}: the key of the fingerprints, sealed with {id}{OWNER_ONLY}\n"),
    ))
}

/// The values of a file: its lines, without their ends.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    if text.is_empty() {
        return Vec::new();
    }
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let all = text.split(|byte| *byte == b'\n');
    all.map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

fn fingerprint(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (key, path) = args.two()?;
    let (context, by) = (args.needed("context")?, sealed_by(args)?);
    one_input(args)?;
    let (sealed, text) = (items::bytes(key)?, items::bytes(path)?);
    let values = match args.on("whole") {
        true => vec![&text[..]],
        false => lines(&text),
    };
    let envelope = match by {
        Some(by) => Envelope::new(by),
        None => Envelope::new(envelope::info(&sealed)?.key).accept_any_key(),
    };
    let (mut client, _) = settings.connect(args)?;
    let index = BlindIndex::open(&envelope, &mut client, &sealed, context.as_bytes())?;
    let mut all = Vec::new();
    for value in values {
        all.push(index.fingerprint(value)?);
    }
    let text = all.iter().map(|one| format!("{one}\n")).collect::<String>();
    Ok(Done::ok(
        json!({"context": context, "fingerprints": all}),
        text,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_a_line_without_its_end() {
        assert_eq!(lines(b"one\ntwo\r\n"), [&b"one"[..], b"two"]);
        assert_eq!(lines(b"one\n\ntwo"), [&b"one"[..], b"", b"two"]);
        assert!(lines(b"").is_empty());
    }
}

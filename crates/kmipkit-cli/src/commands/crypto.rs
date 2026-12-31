//! The cryptography that the server does with a key that never leaves it. The
//! data go to the server and what it makes of them comes back.

use std::fs::File;
use std::io::Read;

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{
    Data, DecapsulateRequest, DecryptRequest, EncapsulateRequest, EncryptRequest, HashRequest,
    MacRequest, MacVerifyRequest, SignRequest, SignatureVerifyRequest,
};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod,
    ValidityIndicator,
};
use kmipkit::{Client, Error, Secret, Version};
use kmipkit_agility::{Encrypted, Guard, KeyError, Mode, OldKey, ReencryptOptions};
use serde_json::{Value, json};

use super::objects::given;
use super::{
    DRY_RUN, OWNER_ONLY, hex, hexadecimal, kept, kept_if, named, one_input, place, positive,
};
use crate::args::{Args, Command, Flag, Run, command, flag, many};
use crate::connection::{Settings, guard_in};
use crate::{Done, FINDINGS, Failure, OK, findings, items, one_line, say_bytes};

const OUT: Flag = flag(
    "out",
    "FILE",
    "The new file for what the server gives, which only you can read.",
);
const SHOW: Flag = flag(
    "show",
    "",
    "Print what is secret on standard output, instead of --out.",
);
const MODE: Flag = flag(
    "mode",
    "NAME",
    "The Block Cipher Mode: gcm, cbc, ctr... GCM and CCM have a tag of 16 bytes, and the server makes the IV unless --iv. Default: what the key says.",
);
const PADDING: Flag = flag(
    "padding",
    "NAME",
    "The Padding Method: oaep, pss, pkcs1-v1.5, pkcs5... OAEP and PSS use MGF1 with --hash, and the salt of PSS is as long as the hash. Default: what the key says.",
);
const HASH: Flag = flag(
    "hash",
    "NAME",
    "The Hashing Algorithm: sha-256, sha-384, sha3-256... Default: what the key says.",
);
const HASH_WITH: Flag = flag(
    "hash",
    "NAME",
    "The Hashing Algorithm: sha-256 (default), sha-384, sha3-256...",
);
const ALGORITHM: Flag = flag(
    "algorithm",
    "NAME",
    "The Cryptographic Algorithm, for a key that has several: ecdsa, hmac-sha256... Default: what the key says.",
);
const PARAMETERS: Flag = flag(
    "parameters",
    "FILE",
    "Cryptographic Parameters in JSON, XML or TTLV, for what has no option here. The options are added to them.",
);
const IV: Flag = flag(
    "iv",
    "HEX",
    "The IV, counter or nonce. To encrypt, only if the server is not to make it: never the same twice with a key.",
);
const TAG: Flag = flag(
    "tag",
    "HEX",
    "The tag that came with the data when they were encrypted (GCM, CCM).",
);
const ADDITIONAL_DATA: Flag = flag(
    "additional-data",
    "FILE",
    "What is authenticated and not encrypted (GCM, CCM): the same to decrypt.",
);
const PART_SIZE: Flag = flag(
    "part-size",
    "BYTES",
    "Send the data in parts of this size, for a file that does not fit in one message. The server has to take them.",
);
const DIGESTED: Flag = flag(
    "digested",
    "",
    "FILE is the digest of the data, made already with --hash, and not the data.",
);
const SIGNATURE: Flag = flag("signature", "FILE", "The signature, as bytes. Required.");
const MAC: Flag = flag("mac", "FILE", "The code, as bytes. Required.");
const ATTRIBUTE: Flag = many(
    "attribute",
    "NAME=VALUE",
    "An attribute of what is made: NAME=VALUE, VENDOR:NAME=VALUE, or @FILE with the item.",
);
const RECIPE: Flag = flag(
    "recipe",
    "NAME",
    "The recipe of --policy that the key in use follows. Required.",
);
const NAME: Flag = flag(
    "name",
    "NAME",
    "The name of the key in use, the one to encrypt with now. Required.",
);
const NEW_MODE: Flag = flag(
    "new-mode",
    "NAME",
    "The mode to encrypt with now. Default: the one the data has.",
);
const NEW_PARAMETERS: Flag = flag(
    "new-parameters",
    "FILE",
    "The Cryptographic Parameters to encrypt with now, as in --parameters.",
);
const THROUGH: Flag = flag(
    "through-the-client",
    "",
    "Let the data come here in clear and go back, for a server that does not do it by itself. They are erased, never written.",
);

const OLD_KEY: Flag = many(
    "old-key",
    "ID",
    "A key whose data may be encrypted again, given several times for several: ID has to be one of them. For data without a tag, in CBC or CTR, or of a key that no link of the server leads to. Default: a key that the one in use replaced, as the server says, and data with their whole tag.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "crypto encrypt",
        "ID FILE|-",
        &[
            OUT,
            MODE,
            IV,
            ADDITIONAL_DATA,
            PADDING,
            HASH,
            ALGORITHM,
            PARAMETERS,
            PART_SIZE,
        ],
        "The server encrypts the data with its key: they travel to it, and the IV and the tag it says have to be kept. To encrypt here a file of any size, which then has all it needs, use kmipkit encrypt.",
        "kmipkit crypto encrypt 1f0c2a card.txt --mode gcm --out card.enc",
        Run::Settings(encrypt),
    ),
    command(
        "crypto decrypt",
        "ID FILE|-",
        &[
            OUT,
            SHOW,
            MODE,
            IV,
            TAG,
            ADDITIONAL_DATA,
            PADDING,
            HASH,
            ALGORITHM,
            PARAMETERS,
            PART_SIZE,
        ],
        "The server decrypts what it encrypted with its key, given the IV and the tag it said then. A file of kmipkit encrypt is opened with kmipkit decrypt.",
        "kmipkit crypto decrypt 1f0c2a card.enc --mode gcm --iv 9f2c51d07a3be4c81d60a7f2 --tag 5d0be1f7a92c4418b36e0c7d1f5a2e93 --out card.txt",
        Run::Settings(decrypt),
    ),
    command(
        "crypto sign",
        "ID FILE|-",
        &[
            OUT, PADDING, HASH, ALGORITHM, PARAMETERS, DIGESTED, PART_SIZE,
        ],
        "The server signs the data with a private key. The signature goes to --out as bytes, or to the terminal in hexadecimal.",
        "kmipkit crypto sign 1f0c2a release.tar --padding pss --hash sha-256 --out release.sig",
        Run::Settings(sign),
    ),
    command(
        "crypto verify",
        "ID FILE|-",
        &[
            SIGNATURE, PADDING, HASH, ALGORITHM, PARAMETERS, DIGESTED, PART_SIZE,
        ],
        "The server says whether a signature of the data is good, with the public key. The exit status is 3 if it is not.",
        "kmipkit crypto verify 7d41be release.tar --signature release.sig --padding pss --hash sha-256",
        Run::Settings(verify),
    ),
    command(
        "crypto mac",
        "ID FILE|-",
        &[OUT, HASH, ALGORITHM, PARAMETERS, PART_SIZE],
        "The server makes a message authentication code of the data (HMAC, CMAC) with its key. It goes to --out as bytes, or to the terminal in hexadecimal.",
        "kmipkit crypto mac 1f0c2a order.json --algorithm hmac-sha256 --out order.mac",
        Run::Settings(mac),
    ),
    command(
        "crypto mac-verify",
        "ID FILE|-",
        &[MAC, HASH, ALGORITHM, PARAMETERS, PART_SIZE],
        "The server says whether a message authentication code of the data is good. The exit status is 3 if it is not.",
        "kmipkit crypto mac-verify 1f0c2a order.json --mac order.mac --algorithm hmac-sha256",
        Run::Settings(mac_verify),
    ),
    command(
        "crypto hash",
        "FILE|-",
        &[HASH_WITH, OUT, PART_SIZE],
        "The server computes a digest of the data, SHA-256 unless --hash. No key is used.",
        "kmipkit crypto hash release.tar --hash sha-384",
        Run::Settings(hash),
    ),
    command(
        "crypto random",
        "BYTES",
        &[OUT, SHOW],
        "Random bytes of the server's generator, to a new file; to the terminal, in hexadecimal, only with --show.",
        "kmipkit crypto random 32 --out seed.bin",
        Run::Settings(random),
    ),
    command(
        "crypto seed",
        "FILE|-",
        &[DRY_RUN],
        "Gives the server's random generator more seed. It says how much of it the server used, which may be nothing.",
        "kmipkit crypto seed entropy.bin",
        Run::Settings(seed),
    ),
    command(
        "crypto encapsulate",
        "ID",
        &[OUT, ATTRIBUTE, PARAMETERS, DRY_RUN],
        "Makes a shared secret for the owner of a public key (ML-KEM): the secret stays in the server, as a new object, and --out is what the other side needs to have the same. KMIP 3.0.",
        "kmipkit crypto encapsulate 7d41be --out for-the-peer.bin --attribute 'Cryptographic Usage Mask=Derive Key'",
        Run::Settings(encapsulate),
    ),
    command(
        "crypto decapsulate",
        "ID FILE|-",
        &[ATTRIBUTE, PARAMETERS, DRY_RUN],
        "Makes the shared secret of a file that the other side encapsulated, with the private key. The secret stays in the server, as a new object. KMIP 3.0.",
        "kmipkit crypto decapsulate 1f0c2a from-the-peer.bin --attribute 'Cryptographic Usage Mask=Derive Key'",
        Run::Settings(decapsulate),
    ),
    command(
        "crypto reencrypt",
        "ID FILE|-",
        &[
            OUT,
            RECIPE,
            NAME,
            MODE,
            IV,
            TAG,
            ADDITIONAL_DATA,
            PADDING,
            HASH,
            ALGORITHM,
            PARAMETERS,
            NEW_MODE,
            NEW_PARAMETERS,
            OLD_KEY,
            THROUGH,
        ],
        "What the key ID encrypted, encrypted again with the key in use of a recipe of --policy, after a rotation or a migration. The result is checked before it is written, and the data do not leave the server unless --through-the-client.",
        "kmipkit crypto reencrypt 1f0c2a card.enc --policy payments.yaml --recipe dek --name payments --mode gcm --iv 9f2c51d07a3be4c81d60a7f2 --tag 5d0be1f7a92c4418b36e0c7d1f5a2e93 --out card.new",
        Run::Settings(reencrypt),
    ),
];

// --- What the commands are given -------------------------------------------

/// The bytes of the file that an option names.
fn file(args: &Args, flag: &str) -> Result<Option<Vec<u8>>, Failure> {
    let read = args.value(flag).map(items::bytes).transpose()?;
    Ok(read.map(|bytes| bytes.to_vec()))
}

/// The *Cryptographic Parameters* of the file that an option names.
fn parameters_of(
    args: &Args,
    settings: &Settings,
    flag: &str,
) -> Result<Option<CryptographicParameters>, Failure> {
    let Some(path) = args.value(flag) else {
        return Ok(None);
    };
    let wrong = |why: String| Failure::Usage(format!("--{flag} {path}: {why}"));
    let (item, _) = items::item(&items::bytes(path)?, &settings.names()?).map_err(wrong)?;
    // KMIP 3.0 has every field there is. One that the version of the connection
    // does not have is refused when it is sent.
    match Attribute::decode(&item, Version::V3_0) {
        Ok(Attribute::CryptographicParameters(all)) => Ok(Some(all)),
        Ok(_) => Err(wrong(
            "it has to be an item Cryptographic Parameters".into(),
        )),
        Err(error) => Err(wrong(error.to_string())),
    }
}

/// How the server is to do it: the file of `--parameters`, and the options.
fn parameters(args: &Args, settings: &Settings) -> Result<CryptographicParameters, Failure> {
    let mut all = parameters_of(args, settings, "parameters")?.unwrap_or_default();
    if let Some(mode) = args.value("mode") {
        all.block_cipher_mode = Some(named::<BlockCipherMode>("mode", mode)?.into());
    }
    if let Some(hash) = args.value("hash") {
        all.hashing_algorithm = Some(named::<HashingAlgorithm>("hash", hash)?.into());
    }
    if let Some(algorithm) = args.value("algorithm") {
        let algorithm = named::<CryptographicAlgorithm>("algorithm", algorithm)?;
        all.cryptographic_algorithm = Some(algorithm.into());
    }
    if let Some(padding) = args.value("padding") {
        let padding = named::<PaddingMethod>("padding", padding)?;
        all.padding_method = Some(padding.into());
        // What is left out has another value in KMIP than in most programs,
        // which would not verify that signature.
        if matches!(padding, PaddingMethod::Pss | PaddingMethod::Oaep)
            && let Some(hash) = all.hashing_algorithm
        {
            all.mask_generator.get_or_insert(MaskGenerator::Mgf1.into());
            all.mask_generator_hashing_algorithm.get_or_insert(hash);
            if padding == PaddingMethod::Pss {
                all.salt_length = all.salt_length.or(size_of(hash));
            }
        }
    }
    Ok(all)
}

/// The bytes of a digest.
fn size_of(hash: Enumerated<HashingAlgorithm>) -> Option<i32> {
    use HashingAlgorithm as H;
    match hash.known()? {
        H::Sha1 => Some(20),
        H::Sha224 | H::Sha512_224 | H::Sha3_224 => Some(28),
        H::Sha256 | H::Sha512_256 | H::Sha3_256 => Some(32),
        H::Sha384 | H::Sha3_384 => Some(48),
        H::Sha512 | H::Sha3_512 => Some(64),
        _ => None,
    }
}

/// Whether a mode has an IV, a counter or a nonce.
fn has_iv(mode: BlockCipherMode) -> bool {
    use BlockCipherMode as M;
    matches!(
        mode,
        M::Cbc | M::Pcbc | M::Cfb | M::Ofb | M::Ctr | M::Ccm | M::Gcm | M::Xts | M::Aead
    )
}

/// The *IV Length* that KMIP asks for where a mode takes several (2.1 4.16): that
/// of `iv`, or, if the server `makes_iv`, that of the parameters ready to use.
fn iv_length(mode: BlockCipherMode, iv: Option<&Vec<u8>>, makes_iv: bool) -> Option<i32> {
    use BlockCipherMode as M;
    let own = iv.map(|iv| iv.len() as i32 * 8);
    match mode {
        M::Gcm if makes_iv => own.or(CryptographicParameters::aes_gcm(true).iv_length),
        M::Ctr if makes_iv => own.or_else(|| {
            let ready = CryptographicParameters::aes_ctr(128, None, true);
            ready.ok()?.iv_length
        }),
        // How long a nonce of CCM may be depends on the data: the server knows.
        M::Gcm | M::Ctr | M::Ccm => own,
        _ => None,
    }
}

/// Says what KMIP asks of the mode, if the mode is said: the length of the IV and
/// of the tag, and that the server makes the IV, if it does.
fn complete(
    all: &mut CryptographicParameters,
    iv: Option<&Vec<u8>>,
    tag: Option<&Vec<u8>>,
    makes_iv: bool,
) {
    let Some(mode) = all.block_cipher_mode.and_then(|mode| mode.known()) else {
        return;
    };
    all.iv_length = all.iv_length.or(iv_length(mode, iv, makes_iv));
    if matches!(mode, BlockCipherMode::Gcm | BlockCipherMode::Ccm) {
        let length = tag.map_or(16, |tag| tag.len() as i32);
        all.tag_length.get_or_insert(length);
    }
    if makes_iv && has_iv(mode) {
        all.random_iv.get_or_insert(true);
    }
}

/// The same, or nothing if nothing is said: the server then uses those of the
/// key.
fn said(all: CryptographicParameters) -> Option<CryptographicParameters> {
    (all != CryptographicParameters::default()).then_some(all)
}

// --- The data, whole or in parts -------------------------------------------

/// What a request says of the others of its operation: nothing, if it is the
/// only one (KMIP 2.1 §6.1).
struct Part {
    correlation: Option<Vec<u8>>,
    first: Option<bool>,
    last: Option<bool>,
}

impl Part {
    /// `it` if this request is the first or the only one: the parameters, the
    /// IV, the tag and the signature are said once.
    fn once<T: Clone>(&self, it: &Option<T>) -> Option<T> {
        it.clone().filter(|_| self.correlation.is_none())
    }
}

/// The value of `--part-size`.
fn part_size(args: &Args) -> Result<Option<u32>, Failure> {
    Ok(positive(args, "part-size")?.map(i32::unsigned_abs))
}

/// Sends the data of `path` with `send`, whole or in parts of `size` bytes.
/// `send` gives the *Correlation Value* of the answer.
fn feed(
    path: &str,
    size: Option<u32>,
    mut send: impl FnMut(Secret<Vec<u8>>, Part) -> Result<Option<Vec<u8>>, Error>,
) -> Result<(), Failure> {
    let Some(size) = size else {
        let whole = Part {
            correlation: None,
            first: None,
            last: None,
        };
        send(items::bytes(path)?, whole)?;
        return Ok(());
    };
    let failed = |error: std::io::Error| Failure::Other(format!("{path}: {error}"), None);
    let mut source: Box<dyn Read> = match path {
        "-" => Box::new(std::io::stdin().lock()),
        path => Box::new(File::open(path).map_err(failed)?),
    };
    let mut read = || {
        // With room, so that it does not leave copies as it grows.
        let mut part = Vec::with_capacity(size.min(16 << 20) as usize);
        let read = source.by_ref().take(size.into()).read_to_end(&mut part);
        let part = Secret::new(part);
        read.map(|_| part).map_err(failed)
    };
    let (mut data, mut correlation) = (read()?, None);
    loop {
        let next = read()?;
        let (first, last) = (correlation.is_none(), next.is_empty());
        let part = Part {
            correlation: correlation.clone(),
            first: (first && !last).then_some(true),
            last: (last && !first).then_some(true),
        };
        let given = send(data, part)?;
        if last {
            return Ok(());
        }
        correlation = given.or(correlation);
        if correlation.is_none() {
            return Err(Failure::Other(
                "the server gave no Correlation Value: it does not take data in parts".into(),
                Some("without --part-size they go in one message".into()),
            ));
        }
        data = next;
    }
}

/// What the answers brought, together. Fails if none brought any.
// shortcut: it is all in memory until it is written, so that what a tag does not
// verify is never in a file; when somebody encrypts so what does not fit.
fn joined(parts: &[Secret<Vec<u8>>]) -> Result<Secret<Vec<u8>>, Failure> {
    if parts.is_empty() {
        return Err(nothing("Data"));
    }
    let mut all = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    parts.iter().for_each(|part| all.extend_from_slice(part));
    Ok(Secret::new(all))
}

fn nothing(what: &str) -> Failure {
    Failure::Other(
        format!("the server says it did it, and gave no {what}"),
        None,
    )
}

// --- What the commands give ------------------------------------------------

/// `{"id", NAME, "file", "bytes"}` of something that is not a secret, and its
/// line: where it is, or what it is.
fn open_result(args: &Args, id: &str, name: &str, bytes: &[u8]) -> Done {
    let out = args.value("out");
    let text = match out {
        Some(out) => format!("{id}: {} bytes in {out}{OWNER_ONLY}\n", bytes.len()),
        None => hex(bytes) + "\n",
    };
    let mut json = json!({"id": id, "file": out, "bytes": bytes.len()});
    json[name] = json!(hex(bytes));
    Done::ok(json, text)
}

/// Whether the server says that it is valid.
fn checked(id: &str, validity: Option<Enumerated<ValidityIndicator>>) -> Done {
    let valid = validity == Some(ValidityIndicator::Valid.into());
    let said = validity.map(|validity| validity.to_string());
    let told = said.as_deref().unwrap_or("the server does not say");
    Done {
        text: format!("{id}: {told}\n"),
        json: json!({"id": id, "valid": valid, "validity": said}),
        code: if valid { OK } else { FINDINGS },
    }
}

/// The lines of what has to be kept with the data.
fn apart(iv: Option<&Vec<u8>>, tag: Option<&Vec<u8>>) -> String {
    let both = [("iv", iv), ("tag", tag)];
    let lines = both.iter().filter_map(|(name, bytes)| {
        let bytes = hex(bytes.as_ref()?);
        Some(format!("{name}: {bytes}\n"))
    });
    lines.collect()
}

fn as_hex(bytes: Option<&Vec<u8>>) -> Value {
    json!(bytes.map(|bytes| hex(bytes)))
}

// --- The commands ----------------------------------------------------------

fn encrypt(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    let (out, size) = (args.needed("out")?, part_size(args)?);
    one_input(args)?;
    let given = hexadecimal(args, "iv")?;
    let mut parameters = parameters(args, settings)?;
    if args.value("mode").is_some() {
        complete(&mut parameters, given.as_ref(), None, given.is_none());
    }
    let mode = parameters.block_cipher_mode.and_then(|mode| mode.known());
    let tag_length = parameters.tag_length;
    let (parameters, additional) = (said(parameters), file(args, "additional-data")?);
    let (mut client, _) = settings.connect(args)?;
    let (mut iv, mut tag): (_, Option<Vec<u8>>) = (given.clone(), None);
    let data = kept(args, || {
        let mut all = Vec::new();
        feed(path, size, |data, part| {
            let answer = client.send(&EncryptRequest::default().with(|made| {
                made.unique_identifier = Some(id.into());
                made.cryptographic_parameters = part.once(&parameters);
                made.data = Some(data.into());
                made.iv_counter_nonce = part.once(&given);
                made.authenticated_encryption_additional_data = part.once(&additional);
                made.correlation_value = part.correlation;
                made.init_indicator = part.first;
                made.final_indicator = part.last;
            }))?;
            all.extend(answer.data);
            iv = answer.iv_counter_nonce.or(iv.take());
            tag = answer.authenticated_encryption_tag.or(tag.take());
            Ok(answer.correlation_value)
        })?;
        // Without its tag nobody can decrypt it.
        let modes = [
            BlockCipherMode::Gcm,
            BlockCipherMode::Ccm,
            BlockCipherMode::Aead,
        ];
        if mode.is_some_and(|mode| modes.contains(&mode)) {
            let its = tag.as_ref().ok_or_else(|| nothing("tag"))?.len();
            // A shorter one is easier to forge.
            let asked = tag_length.and_then(|asked| usize::try_from(asked).ok());
            if let Some(asked) = asked.filter(|asked| its < *asked) {
                let why = format!("the server gave a tag of {its} bytes, not {asked}");
                return Err(Failure::Other(why, None));
            }
        }
        joined(&all)
    })?;
    if iv.is_none() && mode.is_some_and(has_iv) {
        eprintln!(
            "kmipkit: the server did not say the IV: unless it is inside {out}, the data cannot be decrypted"
        );
    }
    let (iv, tag) = (iv.as_ref(), tag.as_ref());
    Ok(Done::ok(
        json!({"id": id, "file": out, "bytes": data.len(), "iv": as_hex(iv), "tag": as_hex(tag)}),
        format!(
            "{id}: {} bytes encrypted in {out}{OWNER_ONLY}\n{}",
            data.len(),
            apart(iv, tag)
        ),
    ))
}

fn decrypt(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    place(args)?;
    one_input(args)?;
    let size = part_size(args)?;
    let (iv, tag) = (hexadecimal(args, "iv")?, hexadecimal(args, "tag")?);
    let mut parameters = parameters(args, settings)?;
    if args.value("mode").is_some() {
        complete(&mut parameters, iv.as_ref(), tag.as_ref(), false);
    }
    let (parameters, additional) = (said(parameters), file(args, "additional-data")?);
    let (mut client, _) = settings.connect(args)?;
    let data = kept(args, || {
        let mut all = Vec::new();
        feed(path, size, |data, part| {
            let answer = client.send(&DecryptRequest::default().with(|made| {
                made.unique_identifier = Some(id.into());
                made.cryptographic_parameters = part.once(&parameters);
                made.data = Some(data.into());
                made.iv_counter_nonce = part.once(&iv);
                made.authenticated_encryption_additional_data = part.once(&additional);
                made.authenticated_encryption_tag = part.once(&tag);
                made.correlation_value = part.correlation;
                made.init_indicator = part.first;
                made.final_indicator = part.last;
            }))?;
            all.extend(answer.data);
            Ok(answer.correlation_value)
        })?;
        joined(&all)
    })?;
    secret_result(args, json!({"id": id}), id, &data, Raw::AsItIs)
}

/// How a secret is written on a terminal.
pub enum Raw {
    /// Its very bytes, as `kmipkit decrypt` does.
    AsItIs,
    /// In hexadecimal.
    Hex,
}

/// `json` with `"file"`, `"bytes"` and `"data"`: the secret itself, in
/// hexadecimal, only with `--show`.
fn secret_result(
    args: &Args,
    mut json: Value,
    what: &str,
    data: &[u8],
    raw: Raw,
) -> Result<Done, Failure> {
    let (out, show) = (args.value("out"), args.on("show"));
    if show && !args.on("json") && matches!(raw, Raw::AsItIs) {
        say_bytes(data)?;
        return Ok(Done::ok(Value::Null, ""));
    }
    json["file"] = json!(out);
    json["bytes"] = json!(data.len());
    json["data"] = json!(show.then(|| hex(data)));
    let text = match out {
        Some(out) => format!("{what}: {} bytes in {out}{OWNER_ONLY}\n", data.len()),
        None => hex(data) + "\n",
    };
    Ok(Done::ok(json, text))
}

/// The data of a signature, or their digest if that is what the file has.
fn data_or_digest(args: &Args, data: Secret<Vec<u8>>) -> (Option<Data>, Option<Vec<u8>>) {
    if args.on("digested") {
        (None, Some(data.to_vec()))
    } else {
        (Some(data.into()), None)
    }
}

/// What `sign` and `verify` are given besides the data.
type OfSignature = (Option<CryptographicParameters>, Option<u32>);

fn of_signature(args: &Args, settings: &Settings) -> Result<OfSignature, Failure> {
    one_input(args)?;
    let size = part_size(args)?;
    if size.is_some() && args.on("digested") {
        return Err(Failure::Usage(
            "--digested is of data that are not sent: it goes without --part-size".into(),
        ));
    }
    Ok((said(parameters(args, settings)?), size))
}

fn sign(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    let (parameters, size) = of_signature(args, settings)?;
    let (mut client, _) = settings.connect(args)?;
    let signature = kept(args, || {
        let mut signature = None;
        feed(path, size, |data, part| {
            let (data, digested_data) = data_or_digest(args, data);
            let answer = client.send(&SignRequest::default().with(|made| {
                made.unique_identifier = Some(id.into());
                made.cryptographic_parameters = part.once(&parameters);
                made.data = data;
                made.digested_data = digested_data;
                made.correlation_value = part.correlation;
                made.init_indicator = part.first;
                made.final_indicator = part.last;
            }))?;
            signature = answer.signature_data;
            Ok(answer.correlation_value)
        })?;
        signature
            .map(Secret::new)
            .ok_or_else(|| nothing("Signature Data"))
    })?;
    Ok(open_result(args, id, "signature", &signature))
}

fn verify(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    args.needed("signature")?;
    let (parameters, size) = of_signature(args, settings)?;
    let signature = file(args, "signature")?;
    let (mut client, _) = settings.connect(args)?;
    let mut validity = None;
    feed(path, size, |data, part| {
        let (data, digested_data) = data_or_digest(args, data);
        let answer = client.send(&SignatureVerifyRequest::default().with(|made| {
            made.unique_identifier = Some(id.into());
            made.cryptographic_parameters = part.once(&parameters);
            made.data = data;
            made.digested_data = digested_data;
            made.signature_data = part.once(&signature);
            made.correlation_value = part.correlation;
            made.init_indicator = part.first;
            made.final_indicator = part.last;
        }))?;
        validity = answer.validity_indicator;
        Ok(answer.correlation_value)
    })?;
    Ok(checked(id, validity))
}

fn mac(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    one_input(args)?;
    let size = part_size(args)?;
    let parameters = said(parameters(args, settings)?);
    let (mut client, _) = settings.connect(args)?;
    let code = kept(args, || {
        let mut code = None;
        feed(path, size, |data, part| {
            let answer = client.send(&MacRequest::default().with(|made| {
                made.unique_identifier = Some(id.into());
                made.cryptographic_parameters = part.once(&parameters);
                made.data = Some(data.into());
                made.correlation_value = part.correlation;
                made.init_indicator = part.first;
                made.final_indicator = part.last;
            }))?;
            code = answer.mac_data;
            Ok(answer.correlation_value)
        })?;
        code.map(Secret::new).ok_or_else(|| nothing("MAC Data"))
    })?;
    Ok(open_result(args, id, "mac", &code))
}

fn mac_verify(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    args.needed("mac")?;
    one_input(args)?;
    let size = part_size(args)?;
    let parameters = said(parameters(args, settings)?);
    let code = file(args, "mac")?;
    let (mut client, _) = settings.connect(args)?;
    let mut validity = None;
    feed(path, size, |data, part| {
        let answer = client.send(&MacVerifyRequest::default().with(|made| {
            made.unique_identifier = Some(id.into());
            made.cryptographic_parameters = part.once(&parameters);
            made.data = Some(data.into());
            made.mac_data = part.once(&code);
            made.correlation_value = part.correlation;
            made.init_indicator = part.first;
            made.final_indicator = part.last;
        }))?;
        validity = answer.validity_indicator;
        Ok(answer.correlation_value)
    })?;
    Ok(checked(id, validity))
}

fn hash(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let path = args.operand()?;
    let size = part_size(args)?;
    let algorithm: HashingAlgorithm = named("hash", args.value("hash").unwrap_or("SHA-256"))?;
    let algorithm = Enumerated::from(algorithm);
    let parameters = CryptographicParameters::new().hashing_algorithm(algorithm);
    let (mut client, _) = settings.connect(args)?;
    let digest = kept(args, || {
        let mut digest = None;
        feed(path, size, |data, part| {
            let answer = client.send(&HashRequest::new(parameters.clone()).with(|made| {
                made.data = Some(data.into());
                made.correlation_value = part.correlation;
                made.init_indicator = part.first;
                made.final_indicator = part.last;
            }))?;
            digest = answer.data;
            Ok(answer.correlation_value)
        })?;
        digest.ok_or_else(|| nothing("Data"))
    })?;
    let out = args.value("out");
    let text = match out {
        Some(out) => format!("{path}: {} bytes in {out}{OWNER_ONLY}\n", digest.len()),
        None => format!("{}  {path}\n", hex(&digest)),
    };
    Ok(Done::ok(
        json!({"algorithm": algorithm.to_string(), "hash": hex(&digest), "file": out,
            "bytes": digest.len()}),
        text,
    ))
}

fn random(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let text = args.operand()?;
    let length: i32 = (text.parse().ok())
        .filter(|length| *length > 0)
        .ok_or_else(|| Failure::Usage(format!("{text}: a number of bytes, at least 1")))?;
    place(args)?;
    let (mut client, _) = settings.connect(args)?;
    let data = kept(args, || {
        let data = client.rng_retrieve(length).send()?.data;
        if data.len() != length as usize {
            return Err(Failure::Other(
                format!("the server gave {} random bytes, not {length}", data.len()),
                None,
            ));
        }
        Ok(data)
    })?;
    secret_result(args, json!({}), "random", &data, Raw::Hex)
}

fn seed(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let seed = items::bytes(args.operand()?)?;
    let given = seed.len();
    let (mut client, _) = settings.connect(args)?;
    let used = client.rng_seed(seed).send()?.data_length;
    Ok(Done::ok(
        json!({"bytes": given, "used": used}),
        format!("{given} bytes given: the server used {used}\n"),
    ))
}

/// The attributes of `--attribute`, or none.
fn attributes(args: &Args, client: &Client) -> Result<Option<Vec<Attribute>>, Failure> {
    let all = given(args, client)?;
    Ok((!all.is_empty()).then_some(all))
}

fn encapsulate(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, out) = (args.operand()?, args.needed("out")?);
    let parameters = said(parameters(args, settings)?);
    let (mut client, _) = settings.connect(args)?;
    let attributes = attributes(args, &client)?;
    let mut made = String::new();
    let data = kept(args, || {
        let answer = client.send(&EncapsulateRequest::new(id).with(|made| {
            made.cryptographic_parameters = parameters;
            made.attributes = attributes;
        }))?;
        made = answer.unique_identifier.to_string();
        Ok(answer.data)
    })
    .map_err(|failure| match failure {
        // The secret is made, and what the other side needs is lost.
        Failure::Other(why, hint) if !made.is_empty() => Failure::Other(
            one_line(&format!("the secret {made} was made: {why}")),
            hint,
        ),
        failure => failure,
    })?;
    Ok(Done::ok(
        json!({"id": made, "public_key": id, "file": out, "bytes": data.len()}),
        format!(
            "{}: the shared secret, in the server\n{out}: {} bytes for the owner of {id}\n",
            one_line(&made),
            data.len()
        ),
    ))
}

fn decapsulate(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    one_input(args)?;
    let parameters = said(parameters(args, settings)?);
    let data = items::bytes(path)?;
    let (mut client, _) = settings.connect(args)?;
    let attributes = attributes(args, &client)?;
    let answer = client.send(&DecapsulateRequest::new(id, data).with(|made| {
        made.cryptographic_parameters = parameters;
        made.attributes = attributes;
    }))?;
    let made = answer.unique_identifier.to_string();
    Ok(Done::ok(
        json!({"id": made, "private_key": id}),
        format!("{}: the shared secret, in the server\n", one_line(&made)),
    ))
}

/// Encrypts again with `again`. That the policies do not let the key in use
/// encrypt so, the library says only when it refuses it: where they only warn
/// (`--policy-mode warn`) it is asked first with a guard that enforces them, and
/// what it refuses is done and told. The requests go in both through the hook of
/// the client, which is of `guard`.
fn reencrypt_as_told(
    args: &Args,
    policies: &str,
    guard: &Guard,
    client: &mut Client,
    again: impl Fn(&Guard, &mut Client) -> Result<Option<Encrypted>, KeyError>,
) -> Result<Option<Encrypted>, Failure> {
    let failed = |error| match error {
        KeyError::PlaintextNeeded(why) => {
            let hint = "--through-the-client allows it, for this command";
            Failure::Other(one_line(&why), Some(hint.into()))
        }
        // Of the data, and not of the policies: the library says what it lacks.
        error => match findings::refusal(&error) {
            Some(why) if why.contains(" among the old keys") => {
                let hint =
                    "--old-key ID says so, with --mode and the rest as the data were encrypted";
                Failure::Other(one_line(why), Some(hint.into()))
            }
            _ => Failure::Kmip(error.into()),
        },
    };
    if guard.mode() == Mode::Enforce {
        return again(guard, client).map_err(failed);
    }
    match again(&guard_in(args, policies, Mode::Enforce)?, client) {
        Err(error) => {
            let Some(why) = findings::refusal(&error) else {
                return Err(failed(error));
            };
            let made = again(guard, client).map_err(failed)?;
            findings::refused("Encrypt", why);
            Ok(made)
        }
        made => made.map_err(failed),
    }
}

fn reencrypt(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (id, path) = args.two()?;
    let (out, recipe, name) = (
        args.needed("out")?,
        args.needed("recipe")?,
        args.needed("name")?,
    );
    let no_policy = || Failure::Usage("--recipe is of the policies of --policy".into());
    let policies = args.value("policy").ok_or_else(no_policy)?;
    one_input(args)?;
    let (iv, tag) = (hexadecimal(args, "iv")?, hexadecimal(args, "tag")?);
    // As `crypto encrypt` said them: the same, with the key in use, are data
    // that need nothing.
    let mut old = parameters(args, settings)?;
    if args.value("mode").is_some() {
        complete(&mut old, iv.as_ref(), tag.as_ref(), true);
    }
    let mut new = match parameters_of(args, settings, "new-parameters")? {
        Some(new) => new,
        None if args.value("new-mode").is_some() => CryptographicParameters::default(),
        None => old.clone(),
    };
    if let Some(mode) = args.value("new-mode") {
        new.block_cipher_mode = Some(named::<BlockCipherMode>("new-mode", mode)?.into());
    }
    let own = new.iv_length;
    if args.value("new-mode").is_some() {
        complete(&mut new, None, None, true);
    }
    // In the mode that the data have, what is said of the length of their IV is no
    // reason to encrypt them again.
    if new.block_cipher_mode == old.block_cipher_mode {
        new.iv_length = own.or(old.iv_length);
    }
    let mut data = Encrypted::new(id, items::bytes(path)?.to_vec());
    data.iv_counter_nonce = iv;
    data.authenticated_encryption_tag = tag;
    data.authenticated_encryption_additional_data = file(args, "additional-data")?;
    data.cryptographic_parameters = said(old);
    let mut options = ReencryptOptions::default().through_the_client(args.on(THROUGH.name));
    options.cryptographic_parameters = said(new);
    // How the data are encrypted is said here, and not by the data.
    for old in args.every(OLD_KEY.name) {
        let mut old = OldKey::new(old);
        old.cryptographic_parameters = data.cryptographic_parameters.clone();
        options = options.old_key(old);
    }
    let (mut client, guard) = settings.connect(args)?;
    let guard: Guard = guard.ok_or_else(no_policy)?;
    let mut made = None;
    kept_if(args, || {
        made = reencrypt_as_told(args, policies, &guard, &mut client, |guard, client| {
            guard.reencrypt(client, recipe, name, &data, &options)
        })?;
        Ok(made.as_ref().map(|made| Secret::new(made.data.clone())))
    })?;
    let Some(made) = made else {
        return Ok(Done::ok(
            json!({"id": id, "reencrypted": false, "file": null, "bytes": null, "iv": null, "tag": null}),
            format!("{path}: nothing to do, it is encrypted with the key in use, {id}\n"),
        ));
    };
    let key = made.unique_identifier.to_string();
    let (iv, tag) = (
        made.iv_counter_nonce.as_ref(),
        made.authenticated_encryption_tag.as_ref(),
    );
    Ok(Done::ok(
        json!({"id": key, "reencrypted": true, "file": out, "bytes": made.data.len(),
            "iv": as_hex(iv), "tag": as_hex(tag)}),
        format!(
            "{}: {} bytes encrypted in {out}{OWNER_ONLY}\n{}",
            one_line(&key),
            made.data.len(),
            apart(iv, tag)
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What was sent: the length of each part, and what it says of the others.
    fn sent(length: usize, size: u32, name: &str) -> Vec<(usize, bool, bool, bool)> {
        let path = std::env::temp_dir().join(format!("kmipkit-{}-{name}", std::process::id()));
        std::fs::write(&path, vec![7; length]).unwrap();
        let mut all = Vec::new();
        let done = feed(&path.display().to_string(), Some(size), |data, part| {
            let says = |it: Option<bool>| it == Some(true);
            all.push((
                data.len(),
                part.correlation.is_some(),
                says(part.first),
                says(part.last),
            ));
            Ok(Some(vec![1]))
        });
        std::fs::remove_file(path).unwrap();
        assert!(done.is_ok());
        all
    }

    #[test]
    fn the_parts_say_which_is_the_first_and_which_the_last() {
        let whole = [
            (4, false, true, false),
            (4, true, false, false),
            (1, true, false, true),
        ];
        assert_eq!(sent(9, 4, "nine"), whole);
        assert_eq!(sent(8, 4, "eight"), [whole[0], (4, true, false, true)]);
        // One is no operation in several.
        assert_eq!(sent(4, 4, "four"), [(4, false, false, false)]);
        assert_eq!(sent(0, 4, "none"), [(0, false, false, false)]);
    }

    #[test]
    fn what_a_mode_needs_is_said_and_what_was_said_stays() {
        let of = |mode| CryptographicParameters::new().block_cipher_mode(mode);
        let mut gcm = of(BlockCipherMode::Gcm);
        complete(&mut gcm, None, None, true);
        assert_eq!((gcm.tag_length, gcm.random_iv), (Some(16), Some(true)));
        assert_eq!(gcm.iv_length, Some(96));
        let mut short = of(BlockCipherMode::Gcm);
        complete(&mut short, Some(&vec![0; 16]), Some(&vec![0; 12]), false);
        assert_eq!((short.tag_length, short.random_iv), (Some(12), None));
        assert_eq!(short.iv_length, Some(128));
        // Nobody said how long the IV is, that may be inside the data.
        let mut inside = of(BlockCipherMode::Gcm);
        complete(&mut inside, None, None, false);
        assert_eq!(inside.iv_length, None);
        let mut own = of(BlockCipherMode::Ccm).tag_length(8).random_iv(false);
        own.iv_length = Some(104);
        complete(&mut own, None, None, true);
        assert_eq!((own.tag_length, own.random_iv), (Some(8), Some(false)));
        assert_eq!(own.iv_length, Some(104));
        let mut ctr = of(BlockCipherMode::Ctr);
        complete(&mut ctr, None, None, true);
        assert_eq!((ctr.iv_length, ctr.tag_length), (Some(128), None));
        let mut ecb = of(BlockCipherMode::Ecb);
        complete(&mut ecb, None, None, true);
        assert_eq!(ecb, of(BlockCipherMode::Ecb));
    }
}

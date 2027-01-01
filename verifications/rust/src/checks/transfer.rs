//! Keys that go to another place: wrapped for a cloud (docs/byok.md), and
//! moved to a second server (docs/transfer.md). What moves is only what the
//! check made, and its copies are destroyed in both servers.

use std::sync::OnceLock;

use kmipkit::byok::{self, Cloud};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, ObjectType,
    Operation, QueryFunction, RecommendedCurve, SecretDataType,
};
use kmipkit::transfer::{
    TransferMaterial, TransferOptions, TransferOutcome, TransferReport, transfer,
};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;

use crate::harness::{Area, Checked, Fail, Outcome, Session, Way, destroy, ensure};
use crate::options::{self, option};
use crate::{kit, local};

/// A key identifier as those of Azure. It is only written in the file.
const KEK_ID: &str = "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef";

const TO_ANOTHER: &[&str] = &["--to-host", "Get", "Register"];

pub fn run(s: &mut Session) {
    clouds(s);
    within(s);
    to_another(s);
}

fn clouds(s: &mut Session) {
    let azure = Cloud::Azure { kek_id: KEK_ID };
    for (row, cloud, hash) in [
        (
            "Cloud: an AES key for AWS",
            Cloud::Aws,
            "RSA-OAEP with SHA-256",
        ),
        (
            "Cloud: an AES key for Google",
            Cloud::Google,
            "RSA-OAEP with SHA-256",
        ),
    ] {
        // [transfer-cloud/aes]
        // The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the cloud,
        // and has the same bytes. No cloud is called.
        // It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
        // It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <PaddingMethod type="Enumeration" value="OAEP"/>
        //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //           <MaskGenerator type="Enumeration" value="MGF1"/>
        //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check_if(
            Area::Cloud,
            row,
            &format!("AES-256, {hash}"),
            "Register; Activate; Register the key of the cloud; Get (wrapped with it)",
            &["Get", "Register"],
            |s| {
                let usage = kit::cipher_usage();
                let bytes = random()?;
                let id = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &bytes, usage)?;
                match for_cloud(s, &id, cloud, true)? {
                    Some(opened) => same(&opened, &bytes),
                    None => Ok(()),
                }
            },
        );
    }
    for (row, cloud, how) in [
        (
            "Cloud: a private key for AWS",
            Cloud::Aws,
            "RSA AES key wrap with SHA-256",
        ),
        (
            "Cloud: a private key for Azure",
            azure,
            "RSA AES key wrap with SHA-1",
        ),
        (
            "Cloud: a private key for Google",
            Cloud::Google,
            "RSA AES key wrap with SHA-256",
        ),
    ] {
        for (name, algorithm, bits) in [
            ("RSA-2048", CryptographicAlgorithm::Rsa, 2048),
            ("EC P-256", CryptographicAlgorithm::Ec, 256),
        ] {
            // [transfer-cloud/private]
            // The private key goes wrapped by an AES key, and that one by the key of the cloud:
            // OpenSSL opens both, and has the key. No cloud is called.
            // It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
            // SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
            // Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
            // private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
            // It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap
            // with SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <PaddingMethod type="Enumeration" value="OAEP"/>
            //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //           <MaskGenerator type="Enumeration" value="MGF1"/>
            //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check_if(
                Area::Cloud,
                row,
                &format!("{name}, {how}"),
                "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get \
                 (the pair's private key wrapped with the AES key, and that one with the cloud's)",
                &["Create Key Pair", "Get", "Register"],
                |s| {
                    let (private, public) = signing_pair(s, algorithm, bits)?;
                    let read = SigningKey::read(s.client()?, &private, &public);
                    let key = s.keep(read);
                    let key = key.map_err(|error| Session::fail("Read the public key", error))?;
                    let public = local::ok(PKey::public_key_from_der(key.public_key_der()))?;
                    let Some(opened) = for_cloud(s, &private, cloud, false)? else {
                        return Ok(());
                    };
                    let opened = PKey::private_key_from_pkcs8(&opened)
                        .map_err(|_| Fail::wrong("what was wrapped is not a key in PKCS#8"))?;
                    ensure(opened.public_eq(&public), || {
                        "what was wrapped is not the private key of the pair".into()
                    })
                },
            );
        }
    }
}

/// Has the server wrap a key for a cloud, and opens it as that cloud does;
/// `None` with the key of a real one (`--cloud-key`), that nobody here opens.
fn for_cloud(
    s: &mut Session,
    id: &Identifier,
    cloud: Cloud<'_>,
    direct: bool,
) -> Checked<Option<Vec<u8>>> {
    let theirs = match option("cloud-key") {
        Some(path) => Some(local::io(std::fs::read(path))?),
        None => None,
    };
    let public = match &theirs {
        Some(theirs) => local::ok(read_public(theirs))?,
        None => local::ok(
            of_the_cloud()
                .public_key_to_der()
                .and_then(|der| PKey::public_key_from_der(&der)),
        )?,
    };
    if theirs.is_some() && cloud == Cloud::Google && public.bits() < 3072 {
        return Err(Fail(Outcome::NotRun(
            "Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key has fewer"
                .into(),
        )));
    }
    let der = local::ok(public.public_key_to_der())?;
    let wrapped = byok::wrap(s.client()?, id, cloud, &der);
    let wrapped = s
        .keep(wrapped)
        .map_err(|error| Session::fail("Wrap the key for the cloud", error))?;
    let (wrapped, hash) = match cloud {
        Cloud::Azure { .. } => (ciphertext(&wrapped)?, HashingAlgorithm::Sha1),
        _ => (wrapped, HashingAlgorithm::Sha256),
    };
    let first = public.size();
    ensure(
        if direct {
            wrapped.len() == first
        } else {
            wrapped.len() > first
        },
        || {
            format!(
                "{} bytes, with a wrapping key of {first}: not that form",
                wrapped.len()
            )
        },
    )?;
    if theirs.is_some() {
        s.note("wrapped with the key of --cloud-key: only its form was looked at");
        return Ok(None);
    }
    let (key, rest) = wrapped.split_at(first);
    let opens = |_| Fail::wrong("the private key of the cloud does not open it");
    let key = local::rsa_decrypt(of_the_cloud(), Some(hash), key).map_err(opens)?;
    if direct {
        return Ok(Some(key));
    }
    ensure(key.len() == 32, || {
        format!("the key in the middle has {} bytes, not 32", key.len())
    })?;
    local::aes_unwrap(&key, rest, true)
        .map(Some)
        .map_err(|_| Fail::wrong("the key in the middle does not open the private key"))
}

fn read_public(bytes: &[u8]) -> Result<PKey<Public>, openssl::error::ErrorStack> {
    PKey::public_key_from_pem(bytes).or_else(|_| PKey::public_key_from_der(bytes))
}

/// The pair of a cloud, made here once for the whole run.
fn of_the_cloud() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| {
        PKey::from_rsa(Rsa::generate(3072).expect("an RSA key")).expect("an RSA key")
    })
}

/// What the file of Azure has wrapped.
fn ciphertext(blob: &[u8]) -> Checked<Vec<u8>> {
    let text = std::str::from_utf8(blob).ok();
    let text = text.and_then(|text| text.split_once(r#""ciphertext": ""#));
    let text = text.and_then(|(_, rest)| rest.split_once('"'));
    let (text, _) = text.ok_or_else(|| Fail::wrong("the file for Azure has no ciphertext"))?;
    let padding = "=".repeat((4 - text.len() % 4) % 4);
    let standard = text.replace('-', "+").replace('_', "/") + &padding;
    openssl::base64::decode_block(&standard)
        .map_err(|_| Fail::wrong("the ciphertext of the file for Azure is not base64url"))
}

fn random() -> Checked<[u8; 32]> {
    let mut bytes = [0; 32];
    local::ok(openssl::rand::rand_bytes(&mut bytes))?;
    Ok(bytes)
}

fn same(got: &[u8], expected: &[u8]) -> Checked {
    ensure(got == expected, || "it is not the same key".into())
}

/// A pair of the server that signs: the private key and the public one.
fn signing_pair(
    s: &mut Session,
    algorithm: CryptographicAlgorithm,
    bits: i32,
) -> Checked<(Identifier, String)> {
    let curve = (algorithm == CryptographicAlgorithm::Ec).then(|| RecommendedCurve::P256.into());
    let usage = [CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY];
    let (private, public) = kit::key_pair(s, algorithm, Some(bits), curve, usage[0], usage[1])?;
    Ok((private, public.to_string()))
}

/// To move these.
fn these(ids: &[&Identifier]) -> TransferOptions {
    TransferOptions::only(ids.iter().map(ToString::to_string))
}

/// Moves the `count` objects of `options` from the server of the run to the one
/// of `target`, and notes in `made` what that one has of them, whatever happens
/// after.
fn moved(
    s: &mut Session,
    target: &mut Client,
    made: &mut Vec<Identifier>,
    journal: &local::Folder,
    count: usize,
    options: TransferOptions,
) -> Checked<TransferReport> {
    // As docs/transfer.md says: with a Digest that is not of the key, only its
    // use says that it is the same.
    let check = encrypts(s.client()?) && encrypts(target);
    let options = options.check_use(check);
    let (source, journal) = (journal.name(), journal.file("journal"));
    // A target may remember what other runs had, by the name of the source.
    let report = transfer(s.client()?, target, &source, &journal, &options);
    let report = s
        .keep(report)
        .map_err(|error| Session::fail("Move the objects", error))?;
    for object in &report.objects {
        if object.outcome != TransferOutcome::AlreadyThere
            && let Some(id) = &object.target_id
        {
            made.push(id.as_str().into());
        }
    }
    let digests = report
        .objects
        .iter()
        .flat_map(|object| &object.not_compared);
    for digest in digests.filter(|what| what.starts_with("Digest: it is another")) {
        s.note(digest.clone());
    }
    if let Some(why) = &report.stopped {
        return Err(Fail::wrong(format!("the transfer stopped: {why}")));
    }
    let bad = report.objects.iter().find(|object| {
        matches!(
            object.outcome,
            TransferOutcome::NotMoved | TransferOutcome::Differs
        )
    });
    if let Some(object) = bad {
        return Err(Fail::wrong(format!(
            "the {} is {}: {}",
            object.object_type.as_deref().unwrap_or("object"),
            object.outcome.name(),
            object.reason.as_deref().unwrap_or("it does not say why")
        )));
    }
    ensure(report.objects.len() == count, || {
        format!("{} objects, of {count}", report.objects.len())
    })?;
    Ok(report)
}

/// Whether the server encrypts and decrypts, for its keys to be used; if it
/// does not say what it does, it is tried.
fn encrypts(client: &mut Client) -> bool {
    let says = client.query([QueryFunction::QueryOperations]).send();
    says.map_or(true, |says| {
        [Operation::Encrypt, Operation::Decrypt]
            .iter()
            .all(|needed| says.operations.contains(&(*needed).into()))
    })
}

/// The identifier in the target of what was moved, by that of the source.
fn in_target(report: &TransferReport, id: &Identifier) -> Checked<Identifier> {
    let id = id.to_string();
    let found = report.objects.iter().find(|object| object.source_id == id);
    let found = found.and_then(|object| object.target_id.as_deref());
    found
        .map(Identifier::from)
        .ok_or_else(|| Fail::wrong("the report does not say where the key is"))
}

fn within(s: &mut Session) {
    // [transfer-servers/a-key-within-the-server]
    // A key is copied in the same server, and the copy has the same bytes.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Servers,
        "Transfer: a key, within the server",
        "AES-256, in clear, with Register",
        "Create; Activate; Get; Register; Get of the copy",
        &["Get", "Register"],
        |s| {
            // Without a name: the copy would have it too, and in a server no two
            // objects have the same one.
            let created = s.go("Create", |c| {
                c.create_aes_key(256, KeyPurpose::Encrypt).unwrap()
            })?;
            let key = created.unique_identifier;
            s.track(&key);
            kit::activate(s, &key)?;
            let folder = local::Folder::new(s)?;
            let mut target = another(s)?;
            let mut made = Vec::new();
            let options = these(&[&key])
                .allow_clear_material(true)
                .register_only(true);
            let report = moved(s, &mut target, &mut made, &folder, 1, options);
            made.iter().for_each(|id| s.track(id));
            let copy = in_target(&report?, &key)?;
            let bytes = kit::get_bytes(s, &key)?;
            same(&kit::get_bytes(s, &copy)?, &bytes)
        },
    );
    // [transfer-servers/a-rehearsal-writes-nothing]
    // A rehearsal says that the key would be moved, and writes nothing in the server or on the
    // disk.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Servers,
        "Transfer: a rehearsal writes nothing",
        "AES-256, within the server",
        "Create; Activate; Locate by its name; the rehearsal; Locate again",
        &["Get", "Locate", "Register"],
        |s| {
            let name = s.name();
            let created = s.go("Create", |c| {
                c.create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .name(name.clone())
            })?;
            let key = created.unique_identifier;
            s.track(&key);
            kit::activate(s, &key)?;
            let folder = local::Folder::new(s)?;
            let named = |s: &mut Session| s.go("Locate", |c| c.locate().name(name.clone()));
            let before = named(s)?.unique_identifiers;
            let mut target = another(s)?;
            let mut made = Vec::new();
            let options = these(&[&key]).allow_clear_material(true).dry_run(true);
            let report = moved(s, &mut target, &mut made, &folder, 1, options);
            made.iter().for_each(|id| s.track(id));
            let report = report?;
            ensure(
                report.objects[0].outcome == TransferOutcome::WouldMove && made.is_empty(),
                || format!("the key is {}", report.objects[0].outcome.name()),
            )?;
            ensure(!folder.file("journal").exists(), || {
                "the rehearsal wrote the journal".into()
            })?;
            let after = named(s)?.unique_identifiers;
            ensure(before == [key] && after == before, || {
                format!(
                    "{} objects with that name before the rehearsal, and {} after it",
                    before.len(),
                    after.len()
                )
            })
        },
    );
}

/// Another connection to the server of the run.
fn another(s: &mut Session) -> Checked<Client> {
    let way = if s.flexible() {
        Way::Flexible
    } else {
        Way::Standard
    };
    s.another_client(way)
        .map_err(|error| Session::fail("Connect again", error))
}

/// The server of `--to-host`, and what the check made there.
struct Second {
    client: Client,
    made: Vec<Identifier>,
}

/// Does `body` with the second server, and destroys there what was made,
/// also after a failure.
fn with_second(s: &mut Session, body: impl Fn(&mut Session, &mut Second) -> Checked) -> Checked {
    let connected = second(s.flexible());
    let client = connected.map_err(|error| Session::fail("Connect to --to-host", error))?;
    let made = Vec::new();
    let mut second = Second { client, made };
    let done = body(s, &mut second);
    let left = match destroy(&mut second.client, &second.made) {
        Ok(left) => left,
        // Its connection was lost: once more, on a new one.
        Err(all) => match self::second(s.flexible()) {
            Ok(mut client) => destroy(&mut client, &second.made).unwrap_or_else(|left| left),
            Err(_) => all,
        },
    };
    let of = |id| format!("{id} (in the server of --to-host)");
    s.left_behind.extend(left.into_iter().map(of));
    done
}

/// Connects to the second server, in the newest version it speaks.
fn second(flexible: bool) -> Result<Client, Error> {
    let mut tls = TlsConfig::new();
    if let Some(ca) = option("to-ca") {
        tls = tls.ca_file(ca);
    }
    if let (Some(certificate), Some(key)) = (option("to-cert"), option("to-key")) {
        tls = tls.identity_files(certificate, key);
    }
    let host = option("to-host").expect("the check needs it");
    let mut builder = Client::builder(host).tls(tls);
    if let Some(port) = option("to-port") {
        builder = builder.port(port.parse().expect("checked when the run started"));
    }
    if let Ok(Some(profile)) = options::to_profile()
        && flexible
    {
        builder = builder.profile(profile);
    }
    builder.connect()
}

fn to_another(s: &mut Session) {
    // The flexible way, with Register: for an Import that is not that of KMIP.
    let in_clear = |s: &Session, ids: &[&Identifier]| {
        these(ids)
            .allow_clear_material(true)
            .register_only(s.flexible())
    };
    // [transfer-servers/a-key-a-pair-and-a-secret]
    // In the other server the key decrypts what it encrypted here, the pair signs what is verified
    // here, and the secret is the same.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Servers,
        "Transfer: a key, a pair and a secret to another server",
        "AES-256, a pair of P-256 and a password, in clear, and used in both",
        "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; \
         here: Decrypt, Signature Verify",
        &["--to-host", "Create Key Pair", "Get", "Register"],
        |s| {
            with_second(s, |s, second| {
                let key = kit::active_aes(s, 256, kit::cipher_usage())?;
                let (private, public) = signing_pair(s, CryptographicAlgorithm::Ec, 256)?;
                let password = b"a secret that is not a key";
                let object = ManagedObject::SecretData(SecretData::new(
                    SecretDataType::Password,
                    (KeyBlock::raw(password.to_vec(), CryptographicAlgorithm::Aes, 0)).with(
                        |made| {
                            made.cryptographic_algorithm = None;
                            made.cryptographic_length = None;
                        },
                    ),
                ));
                let usage = CryptographicUsageMask::DERIVE_KEY;
                let usage = vec![Attribute::CryptographicUsageMask(usage)];
                let secret = kit::register(s, object, usage)?;
                let folder = local::Folder::new(s)?;
                let ids = [&key, &private, &public.as_str().into(), &secret];
                let options = in_clear(s, &ids);
                let Second { client, made } = second;
                let report = moved(s, client, made, &folder, ids.len(), options)?;
                for (id, kind) in [
                    (&key, ObjectType::SymmetricKey),
                    (&secret, ObjectType::SecretData),
                ] {
                    let bytes = kit::bytes_of(s, id, kind)?;
                    same(&bytes_there(client, &in_target(&report, id)?)?, &bytes)?;
                }
                Ok(())
            })
        },
    );
    // [transfer-servers/a-second-run-makes-nothing-again]
    // A second run, with the journal of the first, makes no object again.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Servers,
        "Transfer: a second run makes nothing again",
        "AES-256, in clear, with the same journal",
        "Create; Activate; Get; in the other: Import or Register; and all of it again",
        TO_ANOTHER,
        |s| {
            with_second(s, |s, second| {
                let key = kit::active_aes(s, 256, kit::cipher_usage())?;
                let folder = local::Folder::new(s)?;
                let options = in_clear(s, &[&key]);
                let Second { client, made } = second;
                let first = moved(s, client, made, &folder, 1, options.clone())?;
                let again = moved(s, client, made, &folder, 1, options)?;
                ensure(
                    again.objects[0].outcome == TransferOutcome::AlreadyThere
                        && in_target(&again, &key)? == in_target(&first, &key)?,
                    || {
                        format!(
                            "the second time the key is {}",
                            again.objects[0].outcome.name()
                        )
                    },
                )
            })
        },
    );
    // [transfer-servers/a-key-that-goes-wrapped]
    // The key leaves this server wrapped with a key that both have, and never in clear.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Export"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check_if(
        Area::Servers,
        "Transfer: a key that goes wrapped",
        "AES-256, with an AES-256 key that both servers have",
        "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import \
         or Register (wrapped)",
        TO_ANOTHER,
        |s| {
            with_second(s, |s, second| {
                let (aes, bytes) = (CryptographicAlgorithm::Aes, random()?);
                let object = ManagedObject::SymmetricKey(KeyBlock::raw(bytes, aes, 256));
                let mut attributes = kit::key_attributes(aes, 256, kit::wrap_usage());
                attributes.push(Attribute::CryptographicParameters(kit::mode(
                    aes,
                    BlockCipherMode::AESKeyWrapPadding,
                    None,
                )));
                let here = kit::register(s, object.clone(), attributes.clone())?;
                kit::activate(s, &here)?;
                let Second { client, made } = second;
                let name = s.name();
                let there = client
                    .register(object)
                    .with(|request| request.attributes = attributes)
                    .name(name)
                    .send()
                    .map_err(|error| Session::fail("Register in --to-host", error))?
                    .unique_identifier;
                made.push(there.clone());
                (client.activate(&there).send())
                    .map_err(|error| Session::fail("Activate in --to-host", error))?;

                let key = kit::active_aes(s, 256, kit::cipher_usage())?;
                let folder = local::Folder::new(s)?;
                let options = these(&[&key])
                    .wrapping_key(here.to_string(), there.to_string())
                    .register_only(s.flexible());
                let report = moved(s, client, made, &folder, 1, options)?;
                let material = report.objects[0].material;
                ensure(material == Some(TransferMaterial::Wrapped), || {
                    let how = material.map_or("not told", TransferMaterial::name);
                    format!("the key went {how}, not wrapped")
                })?;
                // Not with Get: a server may keep it wrapped, and give it so.
                let compared = &report.objects[0].compared;
                ensure(
                    compared
                        .iter()
                        .any(|what| what == "Digest" || what == "Use"),
                    || "nothing says that it is the same key".into(),
                )
            })
        },
    );
}

/// The bytes of a key of the second server.
fn bytes_there(client: &mut Client, id: &Identifier) -> Checked<Vec<u8>> {
    let got = client.get(id).send();
    let got = got.map_err(|error| Session::fail("Get in --to-host", error))?;
    match got.object.key_block() {
        Some(block) if block.key_wrapping_data.is_none() => kit::block_bytes(block),
        _ => Err(Fail::wrong(format!(
            "Get in --to-host returned {}",
            kit::describe(&got.object)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_of_azure_is_read() {
        let file = br#"{"schema_version": "1.0.0", "ciphertext": "-_8", "generator": "x"}"#;
        assert_eq!(ciphertext(file).unwrap(), [0xfb, 0xff]);
        for bad in [&b"{}"[..], br#"{"ciphertext": "*"}"#, &[0xff]] {
            assert!(ciphertext(bad).is_err(), "{bad:?}");
        }
    }
}

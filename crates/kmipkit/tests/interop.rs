//! Interoperability with a real KMIP server. These tests are ignored unless
//! asked for, because they need a server: `docs/interop.md` says how to
//! point them at one.
//!
//! ```text
//! KMIPKIT_INTEROP_HOST=kms.example.com cargo test -p kmipkit --test interop -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Each test creates what it needs and destroys it afterwards; nothing that
//! already exists on the server is touched.

use std::env;

use kmipkit::client::{
    ClientBuilder, Connection, EnumerationNames, ExtensionNames, MaskNames, UnreadableAttributes,
};
use kmipkit::profiles;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, RevocationReason};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, ObjectType, QueryFunction,
    RevocationReasonCode, State, Tag,
};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error, Version};

fn variable(name: &str) -> Option<String> {
    env::var(format!("KMIPKIT_INTEROP_{name}"))
        .ok()
        .filter(|value| !value.is_empty())
}

/// Whether a variable that is a switch says yes.
fn switch(name: &str) -> bool {
    let value = variable(name).unwrap_or_default().to_ascii_lowercase();
    match value.trim() {
        "1" | "true" | "yes" | "on" => true,
        "" | "0" | "false" | "no" | "off" => false,
        _ => panic!("KMIPKIT_INTEROP_{name} is neither yes nor no: {value:?}"),
    }
}

/// The connection the `KMIPKIT_INTEROP_*` variables describe.
fn builder() -> ClientBuilder {
    let host = variable("HOST").expect("set KMIPKIT_INTEROP_HOST (see docs/interop.md)");
    let mut tls = TlsConfig::new();
    if let Some(ca) = variable("CA") {
        tls = tls.ca_file(ca);
    }
    if let (Some(certificate), Some(key)) = (variable("CERT"), variable("KEY")) {
        tls = tls.identity_files(certificate, key);
    }
    if let Some(archive) = variable("PKCS12") {
        let archive = std::fs::read(archive).expect("the PKCS#12 file can be read");
        tls = tls.identity_pkcs12(archive, variable("PKCS12_PASSWORD").unwrap_or_default());
    }
    if let Some(name) = variable("SERVER_NAME") {
        tls = tls.server_name(name);
    }
    if let Some(ciphers) = variable("CIPHER_LIST") {
        tls = tls.cipher_list(ciphers);
    }
    if switch("INSECURE") {
        tls = tls.insecure_skip_verification();
    }

    let mut builder = Client::builder(host).tls(tls);
    if let Some(port) = variable("PORT") {
        builder = builder.port(port.parse().expect("KMIPKIT_INTEROP_PORT is a number"));
    }
    if let Some(path) = variable("HTTPS_PATH") {
        builder = builder.https_path(path);
    }
    builder = match variable("ENCODING").as_deref() {
        None | Some("ttlv") => builder,
        Some("json") => builder.encoding(Encoding::Json),
        Some("xml") => builder.encoding(Encoding::Xml),
        Some(other) => panic!("KMIPKIT_INTEROP_ENCODING is ttlv, json or xml, not {other}"),
    };
    if let Some(version) = variable("VERSION") {
        let version = Version::ALL
            .iter()
            .copied()
            .find(|v| v.to_string() == version);
        builder = builder.version(version.expect("KMIPKIT_INTEROP_VERSION is 2.0, 2.1 or 3.0"));
    }
    if let Some(username) = variable("USERNAME") {
        builder = builder.credential(Credential::UsernameAndPassword {
            username,
            password: variable("PASSWORD").map(Into::into),
        });
    }
    if let Some(vendor) = variable("VENDOR") {
        assert_eq!(vendor, "cosmian", "KMIPKIT_INTEROP_VENDOR is cosmian");
        builder = builder.vendor(cosmian::version(5, 30, 0));
    }
    builder = match variable("EXTENSION_NAMES").as_deref() {
        None | Some("hexadecimal") => builder,
        Some("names") => builder.extension_names(ExtensionNames::ByName),
        Some(other) => {
            panic!("KMIPKIT_INTEROP_EXTENSION_NAMES is hexadecimal or names, not {other}")
        }
    };
    builder = match variable("ENUMERATION_NAMES").as_deref() {
        None | Some("names") => builder,
        Some("hexadecimal") => builder.enumeration_names(EnumerationNames::Hexadecimal),
        Some(other) => {
            panic!("KMIPKIT_INTEROP_ENUMERATION_NAMES is names or hexadecimal, not {other}")
        }
    };
    builder = match variable("MASK_NAMES").as_deref() {
        None | Some("names") => builder,
        Some("numbers") => builder.mask_names(MaskNames::Number),
        Some(other) => panic!("KMIPKIT_INTEROP_MASK_NAMES is names or numbers, not {other}"),
    };
    if let Some(profile) = variable("PROFILE") {
        // `Cosmian KMS 5.30.0`: the product, then its version.
        let (product, version) = profile
            .rsplit_once(' ')
            .expect("KMIPKIT_INTEROP_PROFILE is a product and its version: Cosmian KMS 5.30.0");
        let profile = profiles::find(product, version).unwrap_or_else(|error| panic!("{error}"));
        builder = builder.profile(profile);
    }
    builder = match variable("CONNECTION").as_deref() {
        None | Some("persistent") => builder,
        Some("per-request") => builder.connection(Connection::PerRequest),
        Some(other) => {
            panic!("KMIPKIT_INTEROP_CONNECTION is persistent or per-request, not {other}")
        }
    };
    builder = match variable("UNREADABLE_ATTRIBUTES").as_deref() {
        None | Some("fail") => builder,
        Some("keep") => builder.unreadable_attributes(UnreadableAttributes::Keep),
        Some(other) => panic!("KMIPKIT_INTEROP_UNREADABLE_ATTRIBUTES is fail or keep, not {other}"),
    };
    builder
}

/// Connects as the `KMIPKIT_INTEROP_*` variables say.
fn connect() -> Client {
    let client = builder()
        .connect()
        .expect("the server accepts the connection");
    println!("connected, speaking KMIP {}", client.version());
    client
}

/// Destroys an object at the end of a test, whatever state it is in.
#[test]
#[ignore = "needs a KMIP server: see docs/interop.md"]
fn a_batch_creates_activates_and_reads_a_key() {
    let mut client = connect();
    let create = client
        .create_aes_key(256)
        .name(format!("kmipkit-interop-batch-{}", std::process::id()))
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .into_request();
    let placeholder = kmipkit::protocol::Identifier::placeholder;
    let activate = client.activate(placeholder()).into_request();
    let get = client.get(placeholder()).into_request();

    let mut batch = client.batch();
    let created = batch.add(&create).expect("Create is valid");
    let activated = batch.add(&activate).expect("Activate is valid");
    let got = batch.add(&get).expect("Get is valid");
    let results = batch.send().expect("the batch is answered");

    let id = results.get(&created).expect("Create").unique_identifier;
    let activation = results.get(&activated);
    let key = results.get(&got);
    clean_up(&mut client, &id);
    activation.expect("Activate");
    assert_eq!(key.expect("Get").unique_identifier, id);
}

fn clean_up(client: &mut Client, id: &kmipkit::protocol::Identifier) {
    let reason = RevocationReason {
        code: RevocationReasonCode::CessationOfOperation.into(),
        message: None,
    };
    // Only an active object needs revoking; the result does not matter.
    let _ = client.revoke(id, reason).send();
    client.destroy(id).send().expect("Destroy");
}

#[test]
#[ignore = "needs a KMIP server: see docs/interop.md"]
fn the_server_says_what_it_supports() {
    let mut client = connect();
    let versions = client
        .discover_versions()
        .send()
        .expect("Discover Versions");
    let versions: Vec<_> = versions
        .protocol_versions
        .iter()
        .map(|v| format!("{}.{}", v.major, v.minor))
        .collect();
    println!("versions: {}", versions.join(", "));

    let functions = [
        QueryFunction::QueryOperations,
        QueryFunction::QueryObjects,
        QueryFunction::QueryServerInformation,
    ];
    let answer = client.query(functions).send().expect("Query");
    println!("vendor: {:?}", answer.vendor_identification);
    println!("server: {:?}", answer.server_information);
    let names = |list: Vec<String>| list.join(", ");
    println!(
        "operations: {}",
        names(answer.operations.iter().map(ToString::to_string).collect())
    );
    println!(
        "object types: {}",
        names(
            answer
                .object_types
                .iter()
                .map(ToString::to_string)
                .collect()
        )
    );
    assert!(!answer.operations.is_empty());
}

#[test]
#[ignore = "needs a KMIP server: see docs/interop.md"]
fn a_symmetric_key_lives_and_dies() {
    let mut client = connect();
    let name = format!("kmipkit-interop-{}", std::process::id());
    let created = client
        .create_aes_key(256)
        .name(&name)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .expect("Create");
    let id = created.unique_identifier;
    println!("created {id}");
    assert_eq!(created.object_type, ObjectType::SymmetricKey);

    let got = client.get(&id).send().expect("Get");
    assert_eq!(got.object.key_bytes().map(<[u8]>::len), Some(32));

    let attributes = client
        .get_attributes(&id)
        .attribute(Tag::State)
        .attribute(Tag::CryptographicLength)
        .send()
        .expect("Get Attributes")
        .attributes;
    println!("attributes: {attributes:?}");
    assert!(attributes.contains(&Attribute::CryptographicLength(256)));
    assert!(attributes.contains(&Attribute::State(State::PreActive.into())));

    let found = client.locate().name(&name).send().expect("Locate");
    assert!(found.unique_identifiers.contains(&id), "{found:?}");

    client.activate(&id).send().expect("Activate");
    let state = client
        .get_attributes(&id)
        .attribute(Tag::State)
        .send()
        .expect("Get Attributes");
    assert!(
        state
            .attributes
            .contains(&Attribute::State(State::Active.into()))
    );

    // An active key cannot be destroyed.
    assert!(matches!(
        client.destroy(&id).send(),
        Err(Error::Server { .. })
    ));
    clean_up(&mut client, &id);
    assert!(matches!(client.get(&id).send(), Err(Error::Server { .. })));
}

#[test]
#[ignore = "needs a KMIP server: see docs/interop.md"]
fn a_registered_key_comes_back_the_same() {
    let mut client = connect();
    let material: Vec<u8> = (0..32).collect();
    let key = KeyBlock::raw(material.clone(), CryptographicAlgorithm::Aes, 256);
    let registered = client
        .register(ManagedObject::SymmetricKey(key))
        .attribute(Attribute::CryptographicAlgorithm(
            CryptographicAlgorithm::Aes.into(),
        ))
        .attribute(Attribute::CryptographicLength(256))
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .expect("Register");
    let id = registered.unique_identifier;
    println!("registered {id}");
    let got = client.get(&id).send().expect("Get");
    assert_eq!(got.object.key_bytes(), Some(&material[..]));
    clean_up(&mut client, &id);
}

#[test]
#[ignore = "needs a KMIP server: see docs/interop.md"]
fn the_server_encrypts_and_decrypts() {
    let mut client = connect();
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .expect("Create");
    let id = created.unique_identifier;
    client.activate(&id).send().expect("Activate");

    let gcm = || CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        tag_length: Some(16),
        random_iv: Some(true),
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        ..CryptographicParameters::default()
    };
    let plaintext = b"interoperability";
    let encrypted = client
        .encrypt(&id, &plaintext[..])
        .parameters(gcm())
        .send()
        .expect("Encrypt");
    let ciphertext = encrypted.data.expect("ciphertext");
    assert_ne!(ciphertext, plaintext.into());

    let mut decrypt = client.decrypt(&id, ciphertext).parameters(gcm());
    if let Some(iv) = encrypted.iv_counter_nonce {
        decrypt = decrypt.iv(iv);
    }
    if let Some(tag) = encrypted.authenticated_encryption_tag {
        decrypt = decrypt.tag(tag);
    }
    let decrypted = decrypt.send().expect("Decrypt");
    assert_eq!(decrypted.data, Some(plaintext.into()));
    clean_up(&mut client, &id);
}

/// What Cosmian KMS adds to KMIP, with the types of `vendors::cosmian`: its
/// structure for the subject of a certificate, and the curve it gives to an
/// Ed25519 key. Only with `KMIPKIT_INTEROP_VENDOR=cosmian`.
#[test]
#[ignore = "needs a Cosmian KMS: see docs/interop.md"]
fn cosmian_takes_and_gives_its_own_items() {
    if variable("VENDOR").as_deref() != Some("cosmian") {
        println!("skipped: KMIPKIT_INTEROP_VENDOR is not cosmian");
        return;
    }
    let mut client = connect();
    let name = format!("kmipkit-interop-vendor-{}", std::process::id());

    // Certify: the server only reads the subject from its own structure.
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048)
        .usage(
            CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
            CryptographicUsageMask::VERIFY,
        )
        .send()
        .expect("Create Key Pair (RSA)");
    let (private, public) = (
        pair.private_key_unique_identifier,
        pair.public_key_unique_identifier,
    );
    // The server only signs with an Active key.
    let activated = [&private, &public].map(|key| client.activate(key).send());
    let subject = cosmian::CertificateAttributes {
        subject_cn: name.clone(),
        subject_o: "KMIPKit interoperability".into(),
        subject_c: "ES".into(),
        ..cosmian::CertificateAttributes::default()
    };
    let certified = client.certify(&public).attribute(subject).send();
    let certificate = certified.as_ref().map(|c| c.unique_identifier.clone());
    let read = certificate
        .as_ref()
        .ok()
        .map(|certificate| client.get(certificate).send());

    // An Ed25519 key: the server says its curve with a value of its own.
    let edwards = client
        .create_key_pair(CryptographicAlgorithm::Ed25519, 256)
        .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
        .send();
    let edwards_public = edwards.as_ref().ok().map(|pair| {
        client
            .get_attributes(&pair.public_key_unique_identifier)
            .attribute(Tag::CryptographicDomainParameters)
            .send()
    });

    if let Ok(pair) = &edwards {
        clean_up(&mut client, &pair.private_key_unique_identifier);
        clean_up(&mut client, &pair.public_key_unique_identifier);
    }
    if let Ok(certificate) = &certificate {
        clean_up(&mut client, certificate);
    }
    clean_up(&mut client, &private);
    clean_up(&mut client, &public);

    for activation in activated {
        activation.expect("Activate");
    }
    certified.expect("Certify, with the subject in Cosmian's structure");
    let read = read.expect("there is a certificate").expect("Get");
    let ManagedObject::Certificate(read) = read.object else {
        panic!("Get returned {:?}", read.object_type);
    };
    let parsed = openssl::x509::X509::from_der(&read.certificate_value).expect("X.509");
    let subject = format!("{:?}", parsed.subject_name());
    assert!(subject.contains(&name), "{subject}");

    edwards.expect("Create Key Pair (Ed25519)");
    let attributes = edwards_public
        .expect("there is a key")
        .expect("Get Attributes")
        .attributes;
    let curve = attributes.iter().find_map(|attribute| match attribute {
        Attribute::CryptographicDomainParameters(parameters) => parameters.recommended_curve,
        _ => None,
    });
    println!("recommended curve of the Ed25519 key: {curve:?}");
    assert_eq!(
        curve.and_then(cosmian::RecommendedCurve::read),
        Some(cosmian::RecommendedCurve::CurveEd25519)
    );
}

/// The asynchronous client against the same server, as the same variables
/// say: the life of a key, the server's cryptography with it from several
/// tasks that share a pool, and a batch. Needs the feature `tokio`.
#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a KMIP server: see docs/interop.md"]
async fn the_asynchronous_client_does_the_same() {
    let pool = builder().pool_async(3).await.unwrap();
    let mut client = pool
        .acquire()
        .await
        .expect("the server accepts the connection");
    println!("connected, speaking KMIP {}", client.version());

    let name = format!("kmipkit-interop-async-{}", std::process::id());
    let created = client
        .create_aes_key(256)
        .name(&name)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .await
        .expect("Create");
    let id = created.unique_identifier;
    println!("created {id}");
    let got = client.get(&id).send().await.expect("Get");
    assert_eq!(got.object.key_bytes().map(<[u8]>::len), Some(32));
    let found = client.locate().name(&name).send().await.expect("Locate");
    assert!(found.unique_identifiers.contains(&id), "{found:?}");
    client.activate(&id).send().await.expect("Activate");

    // A batch: two requests in one message.
    let attributes = client
        .get_attributes(&id)
        .attribute(Tag::State)
        .into_request();
    let list = client.get_attribute_list(&id).into_request();
    let mut batch = client.batch();
    let state = batch.add(&attributes).expect("Get Attributes is valid");
    let listed = batch.add(&list).expect("Get Attribute List is valid");
    let results = batch.send().await.expect("the batch is answered");
    let state = results.get(&state).expect("Get Attributes").attributes;
    assert!(state.contains(&Attribute::State(State::Active.into())));
    results.get(&listed).expect("Get Attribute List");
    drop(client);

    // Six tasks encrypt and decrypt at once over three connections.
    let mut tasks = Vec::new();
    for task in 0..6 {
        let (pool, id) = (pool.clone(), id.clone());
        tasks.push(tokio::spawn(async move {
            let gcm = || CryptographicParameters {
                block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
                tag_length: Some(16),
                random_iv: Some(true),
                cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
                ..CryptographicParameters::default()
            };
            let plaintext = format!("interoperability, task {task}").into_bytes();
            let mut client = pool.acquire().await.expect("a client of the pool");
            let encrypted = client
                .encrypt(&id, plaintext.clone())
                .parameters(gcm())
                .send()
                .await
                .expect("Encrypt");
            let mut decrypt = client
                .decrypt(&id, encrypted.data.expect("ciphertext"))
                .parameters(gcm());
            if let Some(iv) = encrypted.iv_counter_nonce {
                decrypt = decrypt.iv(iv);
            }
            if let Some(tag) = encrypted.authenticated_encryption_tag {
                decrypt = decrypt.tag(tag);
            }
            let decrypted = decrypt.send().await.expect("Decrypt");
            assert_eq!(decrypted.data, Some(plaintext.into()));
        }));
    }
    for task in tasks {
        task.await.expect("the task ran");
    }
    assert!(pool.idle() <= 3);

    let mut client = pool.acquire().await.expect("a client of the pool");
    let reason = RevocationReason {
        code: RevocationReasonCode::CessationOfOperation.into(),
        message: None,
    };
    client.revoke(&id, reason).send().await.expect("Revoke");
    client.destroy(&id).send().await.expect("Destroy");
    let gone = client.get(&id).send().await;
    assert!(matches!(gone, Err(Error::Server { .. })), "{gone:?}");
}

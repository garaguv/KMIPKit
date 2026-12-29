//! Where the policies of `kmipkit-agility` are kept: in the KMS, in a folder
//! and signed, and in a central server that this program starts on its own
//! machine, with a certificate made here, and stops when the check ends. What
//! is kept in the KMS has the prefix of the run, and is destroyed.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use kmipkit::Client;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::spec::Tag;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_agility::{
    Answer, CentralServer, Change, ChangeKind, CheckOutcome, Guard, Mode, Policy, SigningKey,
    Source, Store, TrustedKey,
};
use openssl::pkey::PKey;

use super::policies::{guarded, make, ours, policy_text};
use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::local::{self, Folder};
use crate::options::option;

/// How long a check waits for what goes through a connection of its own.
const WAIT: Duration = Duration::from_secs(60);

/// *Opaque Data Type* of a policy: of a vendor, since KMIP defines none.
const POLICY_DATA_TYPE: u32 = 0x8000_0001;

pub fn run(s: &mut Session) {
    in_the_kms(s);
    signed(s);
    signed_by_the_user(s);
    central(s);
}

/// The policy of the checks, with a name and a number of version.
pub fn version(name: &str, serial: u32, length: u32) -> String {
    let named = format!("name: {name}\nserial: {serial}");
    policy_text(length).replacen("name: interop", &named, 1)
}

fn of_the_store<T>(step: &str, result: Result<T, impl std::fmt::Display>) -> Checked<T> {
    result.map_err(|error| Fail::wrong(format!("{step}: {error}")))
}

/// A key of the recipe `dek`, which must have `length` bits.
fn key_of(s: &mut Session, guard: &Guard, length: i32) -> Checked {
    let name = s.name();
    let key = make(s, guard, "dek", &name)?.unique_identifier;
    let read = crate::kit::attribute(s, &key, Tag::CryptographicLength)?;
    ensure(read == Some(Attribute::CryptographicLength(length)), || {
        format!("the key has {read:?}, the policy says {length}")
    })
}

/// What the store did with the one policy that changed.
fn expect_change(changes: &[Change], expected: ChangeKind) -> Checked {
    ensure(
        matches!(changes, [change] if change.kind == expected),
        || format!("the store says {changes:?}, not {expected:?}"),
    )
}

fn in_the_kms(s: &mut Session) {
    // [agility-store/a-policy-kept-in-the-kms-and-its-new]
    // A policy that is kept in the KMS is read from there by its name, and so is the one that takes
    // its place: each makes the keys it says.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="OpaqueObject"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <OpaqueObject>
    //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    //       <OpaqueDataValue type="ByteString" value="(bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
    ours(
        s,
        Area::Store,
        "Store: a policy kept in the KMS, and its new version",
        "an Opaque Object, found by its Name",
        "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); Destroy; Register (the new version); Locate and Get; Create (AES-256)",
        |s| {
            let name = s.name();
            let first = publish(s, &name, &version(&name, 1, 128))?;
            let builder = s.builder();
            let store = Store::builder(Source::kmip(
                move || builder.clone().connect(),
                [name.clone()],
            ))
            .every(Duration::from_secs(3600))
            .build();
            let guard = of_the_store("the store", store.guard(Mode::Enforce))?;
            guarded(s, &guard, |s| key_of(s, &guard, 128))?;
            // A name is of one object: the old one goes before.
            s.go("Destroy", |c| c.destroy(&first))?;
            publish(s, &name, &version(&name, 2, 256))?;
            expect_change(&store.refresh(), ChangeKind::Applied)?;
            guarded(s, &guard, |s| key_of(s, &guard, 256))
        },
    );
}

/// Keeps a policy in the server under exactly this name.
pub fn publish(s: &mut Session, name: &str, text: &str) -> Checked<Identifier> {
    let object = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: POLICY_DATA_TYPE,
        opaque_data_value: text.as_bytes().to_vec().into(),
    });
    let kept = s.go("Register a policy", |c| c.register(object).name(name))?;
    s.track(&kept.unique_identifier);
    Ok(kept.unique_identifier)
}

fn signed(s: &mut Session) {
    // [agility-store/signed-policies-only]
    // Only policies signed by who may are taken: one that was changed without the key is refused,
    // and so is one older than the last.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Store,
        "Store: signed policies only",
        "a folder; one changed without the key, and an older one, are refused",
        "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
        |s| {
            let folder = Folder::new(s)?;
            let file = folder.file("interop.yaml");
            let write = |text: &str| local::io(std::fs::write(&file, text));
            let pair = local::ok(PKey::generate_ed25519())?;
            let private = local::ok(pair.private_key_to_pem_pkcs8())?;
            let public = local::ok(pair.public_key_to_pem())?;
            let key = of_the_store("the key that signs", SigningKey::from_pem(&private))?;
            let trusted = of_the_store("the key trusted", TrustedKey::from_pem(&public))?;
            let sign = |serial, length| {
                let text = version("interop", serial, length);
                of_the_store("signing the policy", key.sign(&text))
            };
            let first = sign(1, 128)?;
            write(&first)?;
            let path = file.parent().expect("a folder");
            let store = Store::builder(Source::folder(path))
                .every(Duration::from_secs(3600))
                .signed_by(trusted)
                .build();
            let guard = of_the_store("the store", store.guard(Mode::Enforce))?;
            guarded(s, &guard, |s| {
                key_of(s, &guard, 128)?;
                // Changed by someone who has not the key.
                write(&first.replace("at_least: 128", "at_least: 64"))?;
                expect_change(&store.refresh(), ChangeKind::Invalid)?;
                write(&sign(2, 256)?)?;
                expect_change(&store.refresh(), ChangeKind::Applied)?;
                key_of(s, &guard, 256)?;
                // The first one again: well signed, and older.
                write(&first)?;
                expect_change(&store.refresh(), ChangeKind::Invalid)?;
                key_of(s, &guard, 256)
            })
        },
    );
}

fn signed_by_the_user(s: &mut Session) {
    // [agility-store/the-policies-of-policy-are-signed]
    // The policies of --policy are signed with a key of --policy-signers.
    // No message here: nothing is sent.
    s.check_if(
        Area::Store,
        "Store: the policies of --policy are signed",
        "with a key of --policy-signers",
        "nothing",
        &["--policy", "--policy-signers"],
        |s| {
            const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
            let given = |name: &str| option(name).expect("a check needs it");
            let path = given("policy");
            let path = Path::new(&path);
            let signers = local::io(std::fs::read_to_string(given("policy-signers")))?;
            let signers: Checked<Vec<TrustedKey>> = signers
                .split(BEGIN)
                .skip(1)
                .map(|key| {
                    let key = TrustedKey::from_pem(format!("{BEGIN}{key}").as_bytes());
                    of_the_store("a key of --policy-signers", key)
                })
                .collect();
            let signers = signers?;
            if !path.is_dir() {
                let text = local::io(std::fs::read_to_string(path))?;
                let policy = Policy::from_signed_yaml(&text, &signers);
                return of_the_store("the policy", policy).map(drop);
            }
            // None signs nothing: a store that asks for no signature is not this check.
            ensure(!signers.is_empty(), || {
                "--policy-signers has no public key".into()
            })?;
            let store = Store::builder(Source::folder(path)).every(Duration::from_secs(3600));
            let store = signers.into_iter().fold(store, |s, key| s.signed_by(key));
            let store = store.build();
            of_the_store("the policies", store.guard(Mode::Enforce))?;
            s.note(format!("{} policies", store.policies().len()));
            Ok(())
        },
    );
}

/// A central server of this program, on its own machine, and a store that
/// listens to it.
struct Central {
    server: CentralServer,
    store: Store,
    guard: Guard,
    changes: mpsc::Receiver<Change>,
}

impl Central {
    fn start(folder: &Path) -> Checked<Central> {
        let clients = "format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n";
        local::io(std::fs::write(folder.join("clients.yaml"), clients))?;
        let (certificate, key) = local::ok(local::of_this_machine())?;
        let listener = ListenerConfig::new()
            .identity_pem(certificate.clone(), key.clone())
            .ca_pem(certificate.clone());
        let server = CentralServer::builder(folder, listener)
            .address("127.0.0.1:0")
            .every(Duration::from_millis(200))
            .start();
        let server = of_the_store("the central server", server)?;
        let port = server.local_addr().port();
        let tls = TlsConfig::new()
            .ca_pem(certificate.clone())
            .identity_pem(certificate, key);
        let store = Store::builder(Source::central(move || {
            let client = Client::builder("127.0.0.1").port(port);
            client.tls(tls.clone()).connect()
        }))
        .build();
        // Before the listener is set: the first version is no change.
        let guard = of_the_store(
            "the store of the central server",
            store.guard(Mode::Enforce),
        )?;
        let (told, changes) = mpsc::channel();
        store.on_change(move |change| drop(told.send(change.clone())));
        let central = Central {
            server,
            store,
            guard,
            changes,
        };
        central.wait_for(
            "the program does not listen to the central server",
            |server| server.clients().iter().any(|client| client.listening),
        )?;
        Ok(central)
    }

    fn wait_for(&self, why: &str, done: impl Fn(&CentralServer) -> bool) -> Checked {
        let until = std::time::Instant::now() + WAIT;
        while !done(&self.server) {
            ensure(std::time::Instant::now() < until, || why.into())?;
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}

fn central(s: &mut Session) {
    // [agility-central/a-policy-and-its-new-version-reach]
    // A program that takes its policies from a central server makes its keys as they say, and as
    // the new version says when the server sends it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Central,
        "Central: a policy and its new version reach the program",
        "a central server on this machine, which pushes the version",
        "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the central server is not the KMS",
        |s| {
            let folder = Folder::new(s)?;
            let file = folder.file("interop.yaml");
            local::io(std::fs::write(&file, version("interop", 1, 128)))?;
            let central = Central::start(file.parent().expect("a folder"))?;
            guarded(s, &central.guard, |s| {
                key_of(s, &central.guard, 128)?;
                // Whole at once: the server reads the folder by itself.
                let new = folder.file(".interop.yaml.new");
                local::io(std::fs::write(&new, version("interop", 2, 256)))?;
                local::io(std::fs::rename(&new, &file))?;
                let change = central.changes.recv_timeout(WAIT);
                let change = of_the_store("the new version did not arrive", change)?;
                expect_change(&[change], ChangeKind::Applied)?;
                key_of(s, &central.guard, 256)
            })?;
            central.wait_for(
                "the central server has no answer of the program",
                |server| {
                    let clients = server.clients();
                    let mut deliveries = clients.iter().flat_map(|client| &client.deliveries);
                    deliveries.any(|delivery| delivery.answer == Answer::Applied)
                },
            )
        },
    );
    // [agility-central/what-the-kms-of-a-program-can-make]
    // The central server asks the program what its KMS can make, and has the answer for each
    // recipe.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Central,
        "Central: what the KMS of a program can make",
        "asked by a central server on this machine",
        "Query, sent by the program when the central server asks it",
        |s| {
            let folder = Folder::new(s)?;
            let file = folder.file("interop.yaml");
            local::io(std::fs::write(&file, version("interop", 1, 256)))?;
            let central = Central::start(file.parent().expect("a folder"))?;
            let builder = s.builder();
            central
                .store
                .check_with("this server", move || builder.clone().connect());
            let answers = central.server.check(&version("next", 1, 256), "*", WAIT);
            let answers = of_the_store("the question", answers)?;
            let [answer] = &answers[..] else {
                return Err(Fail::wrong(format!("{} programs answer", answers.len())));
            };
            let CheckOutcome::Checked(checks) = &answer.outcome else {
                return Err(Fail::wrong(format!("the program answers {answer}")));
            };
            let [check] = &checks[..] else {
                return Err(Fail::wrong(format!("{} connections answer", checks.len())));
            };
            let report = of_the_store("the Query of the program", check.result.as_ref())?;
            for recipe in &report.recipes {
                s.note(format!(
                    "{}: {} ({})",
                    recipe.recipe, recipe.can, recipe.why
                ));
            }
            // What it says of each is compared with the server in the row
            // "Policy: whether the server can make its keys".
            ensure(report.recipes.len() == 3, || {
                format!("it answers for {} recipes, not 3", report.recipes.len())
            })
        },
    );
}

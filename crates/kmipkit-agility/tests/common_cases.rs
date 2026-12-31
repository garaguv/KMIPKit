//! The common tests of crypto-agility: one for each case of
//! `tests/common/cases.txt`, under the same name in every language
//! (docs/testing.md#the-common-tests).

mod keys;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use keys::{At, active, connected, fake, is_refused, over, sent};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::{EncryptRequest, KeyPurpose, Payload, QueryResponse};
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Operation};
use kmipkit::ttlv::{self, Value};
use kmipkit::{Client, ErrorKind, Version, client::Verdict};
use kmipkit_agility::{
    Encrypted, Guard, InventoryOptions, KeyError, KeySignature, Mode, OldKey, Policy, PolicyError,
    ReencryptOptions, RenewOptions, RotateOptions, SignWith, SigningKey, Source, Status, Store,
    TrustedKey, VerifyOptions, certificates, inventory, renew_certificate,
};

/// The fields of each `data` line of the case `name`.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    let found: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {name}");
    found
}

/// The text a line has in hexadecimal.
fn text(hex: &str) -> String {
    String::from_utf8(bytes(hex)).unwrap()
}

fn bytes(hex: &str) -> Vec<u8> {
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

#[test]
fn common_agility_inventory_as_it_is_now() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "a-key");
    let options = InventoryOptions::default();
    let mut inventory = guard.inventory(&mut client, options).unwrap();
    for row in rows("agility_inventory_as_it_is_now") {
        inventory.keys[0].names = vec![text(row[0])];
        let csv = inventory.csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "{csv}");
        assert!(lines[1].contains(&text(row[1])), "{csv}");
    }
}

#[test]
fn common_agility_reports_as_json() {
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    for row in rows("agility_reports_as_json") {
        let version = match row[0] {
            "2.1" => Version::V2_1,
            _ => Version::V3_0,
        };
        let payload = ttlv::decode(&bytes(row[2])).unwrap();
        let Value::Structure(fields) = &payload.value else {
            panic!("{payload:?}");
        };
        let answer = QueryResponse::decode(fields, version).unwrap();
        let policy = Policy::from_yaml(&text(row[1])).unwrap();
        let report = policy.check_answer(&answer, version);
        assert_eq!(json(&report.to_json()), json(&text(row[3])));
    }
}

/// The lists have the JSON that the C library gives, with each key and certificate.
#[test]
fn the_inventories_are_written_as_json() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "a-key");
    let options = InventoryOptions::default();
    let keys = guard.inventory(&mut client, options).unwrap().to_json();
    let keys: serde_json::Value = serde_json::from_str(&keys).unwrap();
    assert_eq!(keys["complete"], true);
    assert_eq!(keys["keys"][0]["names"][0], "a-key");
    assert_eq!(keys["keys"][0]["made_under"], "in force");
    let none = certificates(&mut client, Duration::ZERO, options).unwrap();
    let none: serde_json::Value = serde_json::from_str(&none.to_json()).unwrap();
    assert_eq!(
        none,
        serde_json::json!({ "complete": true, "certificates": [] })
    );
}

#[test]
fn common_agility_inventory_ends_in_time() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    shared.0.lock().unwrap().never_ends = true;
    let limit = Duration::from_millis(100);
    let options = InventoryOptions::default().time_limit(limit);
    let started = Instant::now();
    let failures = [
        inventory(&mut client, options).map(drop),
        guard.inventory(&mut client, options).map(drop),
        certificates(&mut client, Duration::ZERO, options).map(drop),
    ];
    assert!(started.elapsed() >= 3 * limit);
    for failure in failures {
        let error = failure.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        assert!(
            error.to_string().contains("the time limit of 100ms"),
            "{error}"
        );
    }
}

#[test]
fn common_agility_status_that_needs_a_person() {
    for row in rows("agility_status_that_needs_a_person") {
        let read = Status::from_json(&text(row[1]));
        match row[0] {
            "refused" => assert!(read.is_err(), "{row:?}"),
            said => assert_eq!(read.unwrap().has_trouble(), said == "true", "{row:?}"),
        }
    }
}

#[test]
fn common_agility_name_with_a_zero() {
    let error = Policy::from_yaml("format: 1\nname: \"a\\0b\"\n").unwrap_err();
    assert!(matches!(error, PolicyError::Invalid(_)), "{error:?}");
    assert!(error.to_string().contains("zero character"), "{error}");
}

#[test]
fn common_agility_values_of_a_rule() {
    for row in rows("agility_values_of_a_rule") {
        let read = Policy::from_yaml(&text(row[1]));
        match row[0] {
            "taken" => drop(read.unwrap()),
            _ => assert!(matches!(read, Err(PolicyError::Invalid(_))), "{read:?}"),
        }
    }
}

#[test]
fn common_agility_interval_of_a_recipe() {
    for row in rows("agility_interval_of_a_recipe") {
        let policy = Policy::from_yaml(&format!(
            "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    \
             rotate_every: {} days\n",
            row[0]
        ))
        .unwrap();
        let every = policy.recipe("dek").unwrap().rotate_every().unwrap();
        assert_eq!(every.as_secs().to_string(), row[1]);
    }
}

fn pairs(recipes: &[&str]) -> Policy {
    let recipe = |name: &&str| {
        let algorithm = if *name == "signing" {
            "ECDSA"
        } else {
            "Ed25519"
        };
        format!(
            "  {name}:\n    object_type: Key Pair\n    attributes: {{Cryptographic Algorithm: \
             {algorithm}, Cryptographic Length: 256}}\n    private_key_attributes: {{Cryptographic \
             Usage Mask: [Sign]}}\n    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}\n"
        )
    };
    let recipes: String = recipes.iter().map(recipe).collect();
    Policy::from_yaml(&format!("format: 1\nname: two\nrecipes:\n{recipes}")).unwrap()
}

#[test]
fn common_agility_two_policies_do_not_sign_together() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    guard.set_policy(pairs(&["signing", "classic"]));
    active(&mut client, &guard, "signing", "one");
    active(&mut client, &guard, "classic", "other");
    shared.0.lock().unwrap().received.clear();
    guard.set_policy(pairs(&["signing"]));
    let refreshed = guard.clone();
    let change = move |_: &fake::Shared, at: usize| {
        if at == 0 {
            refreshed.set_policy(pairs(&["classic"]));
        }
    };
    let mut client = over(&guard, At(shared.clone(), 0, change), Version::V2_1);
    let keys = [
        SignWith::new("signing", "one"),
        SignWith::new("classic", "other"),
    ];
    let error = guard.sign_dual(&mut client, &keys, b"data").unwrap_err();
    assert!(error.to_string().contains("\"classic\""), "{error}");
    let sent = sent(&shared);
    assert!(
        !sent.is_empty() && !sent.contains(&Operation::Sign),
        "{sent:?}"
    );
}

#[test]
fn common_agility_reference_stays_one() {
    let (mut client, shared, guard) = connected(Version::V3_0);
    let one = active(&mut client, &guard, "dek", "one").unique_identifier;
    let other = active(&mut client, &guard, "dek", "other").unique_identifier;
    shared.0.lock().unwrap().refers = true;
    for (reference, expected) in [(false, "given as a reference"), (true, "of one kind")] {
        let signature = |id: &Identifier, bytes: &[u8]| {
            let id = id.to_string();
            let id = if reference {
                Identifier::Reference(id)
            } else {
                Identifier::from(id)
            };
            KeySignature::new(id, bytes.to_vec())
        };
        let both = [signature(&one, b"one"), signature(&other, b"other")];
        let error = guard
            .verify_dual(&mut client, b"data", &both, VerifyOptions::default())
            .unwrap_err();
        assert!(matches!(error, KeyError::NotVerified { .. }), "{error:?}");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn common_agility_link_by_name() {
    let shared = fake::Shared::new(&[Version::V3_0]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(Version::V3_0);
    (server.refers, server.links_by_name) = (true, true);
    drop(server);
    let mut client = Client::over(shared, Version::V3_0);
    let found = certificates(&mut client, Duration::ZERO, InventoryOptions::default());
    let found = found.unwrap().certificates;
    let web = found.iter().find(|one| one.names == ["web"]).unwrap();
    let mut made = Vec::new();
    for _ in 0..2 {
        let options = RenewOptions::default();
        let renewed = renew_certificate(&mut client, &web.unique_identifier, &options).unwrap();
        assert_eq!(renewed.problems, []);
        assert_eq!(renewed.created.public_key, renewed.replaced.public_key);
        assert_eq!(
            renewed.replaced.replaced_by.as_ref(),
            Some(&renewed.created.unique_identifier)
        );
        made.push(renewed.created.unique_identifier);
    }
    assert_eq!(made[0], made[1]);
}

#[test]
fn common_agility_renewal_of_a_reference() {
    let shared = fake::Shared::new(&[Version::V3_0]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(Version::V3_0);
    (server.refers, server.links_by_name) = (true, true);
    drop(server);
    let mut client = Client::over(shared, Version::V3_0);
    let found = certificates(&mut client, Duration::ZERO, InventoryOptions::default());
    let found = found.unwrap().certificates;
    let web = found.iter().find(|one| one.names == ["web"]).unwrap();
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Ec, 256, KeyPurpose::Sign)
        .unwrap()
        .send();
    let key = pair.unwrap().public_key_unique_identifier;
    assert!(matches!(key, Identifier::Reference(_)), "{key:?}");
    client.activate(&key).send().unwrap();
    let options = RenewOptions::default().public_key(key.to_string());
    let as_text = renew_certificate(&mut client, &web.unique_identifier, &options);
    let why = as_text.map(|made| made.problems).unwrap_err().to_string();
    assert!(why.contains("reference"), "{why}");
    let options = RenewOptions::default().public_key(key.clone());
    let renewed = renew_certificate(&mut client, &web.unique_identifier, &options).unwrap();
    assert_eq!(renewed.problems, []);
    assert_eq!(renewed.created.public_key, Some(key.clone()));
}

#[test]
fn common_agility_page_of_size_zero() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "a-key");
    let options = InventoryOptions::default().page_size(0);
    let inventory = guard.inventory(&mut client, options).unwrap();
    assert_eq!(inventory.keys.len(), 1);
    assert_eq!(inventory.keys[0].names, ["a-key"]);
}

#[test]
fn common_agility_later_request_refused() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let made = active(&mut client, &guard, "dek", "a-key");
    for (only, nothing_was_sent) in [(Some(Operation::ReKey), false), (None, true)] {
        client.set_request_hook(move |message| {
            let asked = message.batch_items[0].operation.known();
            match only.is_none() || asked == only {
                true => Verdict::Refuse("not now".into()),
                false => Verdict::Send,
            }
        });
        let rotated = guard.rotate(&mut client, "dek", "a-key", RotateOptions::default());
        let KeyError::Client(error) = rotated.unwrap_err() else {
            panic!("not of the client");
        };
        assert_eq!(error.kind(), ErrorKind::Refused);
        assert!(error.to_string().contains("not now"), "{error}");
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
    client.set_request_hook(guard.hook());
    let key = guard.key(&mut client, "a-key").unwrap();
    assert_eq!(key, made.unique_identifier);
}

#[test]
fn common_agility_listener_that_throws() {
    static TOLD: AtomicUsize = AtomicUsize::new(0);
    let (_, shared, _) = connected(Version::V2_1);
    let warns = "format: 1\nname: orders\nrules:\n  - {rule: only-aes-256, field: Cryptographic \
                 Length, allow: [256]}\n";
    let guard = Guard::new(Policy::from_yaml(warns).unwrap(), Mode::Warn);
    guard.on_finding(|_| {
        TOLD.fetch_add(1, Ordering::Relaxed);
        panic!("the listener panics");
    });
    let mut client = over(&guard, shared.clone(), Version::V2_1);
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(TOLD.load(Ordering::Relaxed), 1);
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

#[test]
fn common_agility_policy_signed_by_an_older_version() {
    for row in rows("agility_policy_signed_by_an_older_version") {
        let trusted = TrustedKey::from_pem(&bytes(row[0])).unwrap();
        let policy = Policy::from_signed_yaml(&text(row[1]), &[trusted]).unwrap();
        assert_eq!(policy.name(), "payments");
    }
}

#[test]
fn common_agility_serials_of_each_key() {
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("common-serials");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.join("policies")).unwrap();
    let pair = || {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        let pem = key.private_key_to_pem_pkcs8().unwrap();
        let public = key.public_key_to_pem().unwrap();
        (
            SigningKey::from_pem(&pem).unwrap(),
            TrustedKey::from_pem(&public).unwrap(),
        )
    };
    let (one, two) = (pair(), pair());
    let taken = |trusted: &str, signer: &str, serial: &str| {
        let signing = if signer == "one" { &one.0 } else { &two.0 };
        let text = format!("format: 1\nname: orders\nserial: {serial}\n");
        let path = folder.join("policies/orders.yaml");
        std::fs::write(path, signing.sign(&text).unwrap()).unwrap();
        let mut builder = Store::builder(Source::folder(folder.join("policies")))
            .remember_serials(folder.join("serials.json"))
            .signed_by(two.1.clone());
        if trusted == "both" {
            builder = builder.signed_by(one.1.clone());
        }
        let guard = builder.build().guard(Mode::Enforce);
        if let Err(why) = &guard {
            assert!(why.to_string().contains("older than the version"), "{why}");
        }
        guard.is_ok()
    };
    assert!(taken("both", "two", "2") && taken("both", "one", "9"));
    for row in rows("agility_serials_of_each_key") {
        assert_eq!(taken(row[0], row[1], row[2]), row[3] == "taken", "{row:?}");
    }
}

#[test]
fn common_agility_old_keys_of_a_reencryption() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    shared.0.lock().unwrap().authenticates = true;
    let of = |mode: BlockCipherMode| {
        CryptographicParameters::default().with(|made| {
            made.block_cipher_mode = Some(mode.into());
            made.tag_length = (mode == BlockCipherMode::Gcm).then_some(16);
            made.random_iv = Some(true);
        })
    };
    let gcm = of(BlockCipherMode::Gcm);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    let request = EncryptRequest::default().with(|made| {
        made.unique_identifier = Some(old.clone());
        made.data = Some(b"a text".into());
        made.cryptographic_parameters = Some(gcm.clone());
    });
    let kept = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
    let kept = kept.parameters(gcm.clone());
    guard.set_policy(keys::after());
    guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    let other = active(&mut client, &guard, "dek", "another").unique_identifier;
    for row in rows("agility_old_keys_of_a_reencryption") {
        let mut data = kept.clone();
        if row[0] == "other" {
            data.unique_identifier = other.clone();
        }
        if row[1] == "ctr" {
            data.cryptographic_parameters = Some(of(BlockCipherMode::Ctr));
            data.authenticated_encryption_tag = None;
        }
        if row[1] == "cut" {
            let tag = data.authenticated_encryption_tag.as_mut().unwrap();
            tag.truncate(12);
        }
        let mut options = ReencryptOptions::default().parameters(gcm.clone());
        if row[2] != "none" {
            let key = if row[2] == "its" { &old } else { &other };
            options = options.old_key(OldKey::new(key.clone()).parameters(gcm.clone()));
        }
        let again = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        match row[3] {
            "done" => assert!(again.unwrap().is_some(), "{row:?}"),
            _ => assert!(is_refused(&again, ""), "{row:?}: {again:?}"),
        }
    }
}

#[test]
fn common_agility_defaults_by_name() {
    use kmipkit_agility as agility;
    let of = |time: Duration| time.as_millis().to_string();
    let (shortest, longest) = agility::RECONNECT_BETWEEN;
    let values = [
        ("every", of(agility::DEFAULT_EVERY)),
        ("ping", of(agility::DEFAULT_PING)),
        ("handshakes", agility::DEFAULT_HANDSHAKES.to_string()),
        (
            "handshakes_per_address",
            agility::DEFAULT_HANDSHAKES_PER_ADDRESS.to_string(),
        ),
        ("handshake_timeout", of(agility::DEFAULT_HANDSHAKE_TIMEOUT)),
        (
            "max_connections",
            agility::DEFAULT_MAX_CONNECTIONS.to_string(),
        ),
        (
            "max_connections_per_client",
            agility::DEFAULT_MAX_CONNECTIONS_PER_CLIENT.to_string(),
        ),
        (
            "max_message_size",
            agility::DEFAULT_MAX_MESSAGE_SIZE.to_string(),
        ),
        ("reconnect_shortest", of(shortest)),
        ("reconnect_longest", of(longest)),
        ("shortest_interval", of(agility::SHORTEST_INTERVAL)),
        ("clients_file", agility::CLIENTS_FILE.to_string()),
        ("state_folder", agility::STATE_FOLDER.to_string()),
        ("status_file", agility::STATUS_FILE.to_string()),
    ];
    let rows = rows("agility_defaults_by_name");
    assert_eq!(rows.len(), values.len());
    for (row, (name, value)) in rows.iter().zip(values) {
        assert_eq!(row[..], [name, &value]);
    }
}

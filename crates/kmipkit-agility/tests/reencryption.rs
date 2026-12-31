//! Data encrypted again under the key in use (decision 0040), against the
//! fake server of the library's tests: nothing is given that cannot be
//! decrypted, and the plaintext does not come unless it may.

mod keys;

use keys::{Answers, At, Lost, active, after, connected, is_refused, over, sent, set, turns};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{DecryptRequest, EncryptRequest, EncryptResponse};
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{Encrypted, Guard, KeyError, Mode, OldKey, Policy, ReencryptOptions};

const PLAIN: &[u8] = b"what is kept";

fn gcm() -> CryptographicParameters {
    CryptographicParameters::default().with(|made| {
        made.block_cipher_mode = Some(BlockCipherMode::Gcm.into());
        made.random_iv = Some(true);
        made.tag_length = Some(16);
    })
}

fn through() -> ReencryptOptions {
    ReencryptOptions::default().through_the_client(true)
}

/// Data of an AES-128 key, with an IV, a tag and additional data, and the
/// key migrated to AES-256. The server then makes the IV that nobody asked for,
/// for the tests that say no parameters and have a key with none.
fn encrypted(version: Version) -> (Client, keys::fake::Shared, Guard, Encrypted) {
    let (mut client, shared, guard) = connected(version);
    shared.0.lock().unwrap().authenticates = true;
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    let request = EncryptRequest::default().with(|made| {
        made.unique_identifier = Some(old);
        made.cryptographic_parameters = Some(gcm());
        made.data = Some(PLAIN.into());
        made.authenticated_encryption_additional_data = Some(b"row 7".to_vec());
    });
    let data = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
    let data = data.additional_data(*b"row 7").parameters(gcm());
    guard.set_policy(after());
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    let mut server = shared.0.lock().unwrap();
    server.received.clear();
    server.makes_ivs = true;
    drop(server);
    (client, shared, guard, data)
}

/// `options`, for data like `data`: what the server cannot tell of it.
fn knowing(options: ReencryptOptions, data: &Encrypted) -> ReencryptOptions {
    let key = OldKey::new(data.unique_identifier.clone());
    options.old_key(match &data.cryptographic_parameters {
        Some(parameters) => key.parameters(parameters.clone()),
        None => key,
    })
}

fn is_bytes(field: &Ttlv, bytes: &[u8]) -> bool {
    matches!(&field.value, Value::ByteString(found) if found == bytes)
}

fn open(client: &mut Client, data: &Encrypted) -> Vec<u8> {
    let request = DecryptRequest::default().with(|made| {
        made.unique_identifier = Some(data.unique_identifier.clone());
        made.cryptographic_parameters = data.cryptographic_parameters.clone();
        made.data = Some(data.data.clone().into());
        made.iv_counter_nonce = data.iv_counter_nonce.clone();
        made.authenticated_encryption_additional_data =
            data.authenticated_encryption_additional_data.clone();
        made.authenticated_encryption_tag = data.authenticated_encryption_tag.clone();
    });
    client.send(&request).unwrap().data.unwrap().to_vec()
}

#[test]
fn data_is_encrypted_again_under_the_key_in_use() {
    // Data named by another item is of KMIP 2.0 and later, as all of them.
    for &version in Version::ALL {
        for options in [
            ReencryptOptions::default(),
            through(),
            ReencryptOptions::default().parameters(gcm()),
        ] {
            let (mut client, shared, guard, data) = encrypted(version);
            // With parameters, as KMIP has it.
            shared.0.lock().unwrap().makes_ivs = options.cryptographic_parameters.is_none();
            let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
            let new = new.unwrap().unwrap();
            let key = guard.key(&mut client, "k").unwrap();
            assert_eq!(new.unique_identifier, key);
            assert_ne!(new.iv_counter_nonce, data.iv_counter_nonce);
            assert_eq!(
                new.authenticated_encryption_additional_data,
                data.authenticated_encryption_additional_data
            );
            // Those of the old data are not taken.
            assert_eq!(
                new.cryptographic_parameters,
                options.cryptographic_parameters
            );
            assert_eq!(open(&mut client, &new), PLAIN);
            assert_eq!(open(&mut client, &data), PLAIN);
            let again = guard.reencrypt(&mut client, "dek", "k", &new, &options);
            assert_eq!(again.unwrap(), None);
        }
    }
}

#[test]
fn other_parameters_are_a_reason_to_do_it_with_the_same_key() {
    let (mut client, _, guard, data) = encrypted(Version::V2_1);
    let options = through();
    let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    let new = new.unwrap().unwrap();
    let options = options.parameters(gcm());
    let again = guard.reencrypt(&mut client, "dek", "k", &new, &options);
    let again = again.unwrap().unwrap();
    assert_eq!(again.cryptographic_parameters, Some(gcm()));
    assert_eq!(open(&mut client, &again), PLAIN);
    // The key's own, if none are asked for.
    let mut own = gcm();
    own.tag_length = Some(12);
    set(
        &mut client,
        &again.unique_identifier,
        Attribute::CryptographicParameters(own.clone()),
    );
    let of_its_own = guard.reencrypt(&mut client, "dek", "k", &again, &through());
    assert_eq!(of_its_own.unwrap().unwrap().cryptographic_parameters, None);
    let same = again.parameters(own);
    let nothing = guard.reencrypt(&mut client, "dek", "k", &same, &through());
    assert_eq!(nothing.unwrap(), None);
}

/// The plaintext of the program's data is in no answer, unless it may be.
#[test]
fn the_plaintext_comes_only_if_it_may() {
    for options in [ReencryptOptions::default(), through()] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        guard
            .reencrypt(&mut client, "dek", "k", &data, &options)
            .unwrap();
        let server = shared.0.lock().unwrap();
        let mut plain = 0;
        for message in &server.received {
            for item in &message.batch_items {
                let ours = item.payload.iter().any(|field| is_bytes(field, &data.data));
                let decrypts = item.operation == Operation::Decrypt;
                plain += usize::from(decrypts && ours && item.ephemeral.is_none());
            }
        }
        assert_eq!(plain, usize::from(options.through_the_client));
    }
}

#[test]
fn a_server_that_encrypts_something_else_is_caught() {
    type Change = fn(&mut keys::fake::FakeServer);
    // D27: the byte of the name of the data, and all is well.
    let cases: [(Change, &str); 3] = [
        (|s| s.encrypts_names = true, "something else"),
        (|s| s.ignores_ephemeral = true, "Ephemeral"),
        (|s| s.refuses = vec![Operation::Decrypt], "Permission"),
    ];
    for (change, expected) in cases {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        change(&mut shared.0.lock().unwrap());
        let options = ReencryptOptions::default();
        let error = guard
            .reencrypt(&mut client, "dek", "k", &data, &options)
            .unwrap_err();
        assert!(
            matches!(&error, KeyError::PlaintextNeeded(why) if why.contains(expected)),
            "{expected}: {error:?}"
        );
        // The program's data was not even sent.
        let server = shared.0.lock().unwrap();
        let mut items = server.received.iter().flat_map(|m| &m.batch_items);
        let mut fields = items.by_ref().flat_map(|item| &item.payload);
        assert!(!fields.any(|field| is_bytes(field, &data.data)));
        drop(server);
        // It works if it may come, with a server that decrypts.
        shared.0.lock().unwrap().refuses.clear();
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &through());
        assert_eq!(open(&mut client, &new.unwrap().unwrap()), PLAIN);
    }
}

#[test]
fn what_does_not_open_again_is_not_given() {
    // Through the client: it is something else, with a tag or without.
    for authenticates in [true, false] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        let mut server = shared.0.lock().unwrap();
        (server.authenticates, server.spoils) = (authenticates, true);
        drop(server);
        let data = match authenticates {
            true => data,
            false => Encrypted::new(data.unique_identifier, data.data),
        };
        let options = knowing(through(), &data);
        let error = guard
            .reencrypt(&mut client, "dek", "k", &data, &options)
            .unwrap_err();
        assert!(matches!(error, KeyError::WrongData(_)), "{error:?}");
    }
    // In the server: the last message, which opens what is to be given.
    let (_, shared, guard, data) = encrypted(Version::V2_1);
    let refuse = move |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let mut sizes = server.received.iter().map(|m| m.batch_items.len());
        if sizes.any(|size| size == 4) && server.received.last().unwrap().batch_items.len() == 1 {
            server.refuses = vec![Operation::Decrypt];
        }
    };
    let mut client = over(&guard, At(shared, 0, refuse), Version::V2_1);
    let options = ReencryptOptions::default();
    let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(matches!(error, Err(KeyError::WrongData(_))), "{error:?}");
}

/// The trial went well, and the message of the data goes to another server
/// behind the same address, which does not.
#[test]
fn the_message_of_the_data_has_the_trial_again() {
    let (_, shared, guard, data) = encrypted(Version::V2_1);
    let another = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        server.encrypts_names = server.received.iter().any(|m| m.batch_items.len() == 2);
    };
    let mut client = over(&guard, At(shared, 0, another), Version::V2_1);
    let options = ReencryptOptions::default();
    let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(
        matches!(&error, Err(KeyError::PlaintextNeeded(_))),
        "{error:?}"
    );
}

/// A server that gives less than the data, and opens what it gives.
#[test]
fn data_that_is_not_all_of_it_is_not_given() {
    for ((mode, iv, length, fits), empty) in [
        (None, false, 100, true), // an IV and a block inside
        (None, false, 101, false),
        (None, true, 84, true), // a block of padding
        (None, true, 85, false),
        (Some(BlockCipherMode::Ctr), true, 68, true), // nothing
        (Some(BlockCipherMode::Ctr), true, 69, false),
    ]
    .into_iter()
    .flat_map(|case| [(case, false), (case, true)])
    {
        let (_, shared, guard, data) = encrypted(Version::V2_1);
        shared.0.lock().unwrap().authenticates = false;
        let mut data = Encrypted::new(data.unique_identifier, vec![7; length]);
        data.iv_counter_nonce = iv.then(|| vec![0; 16]);
        if empty {
            // A field that is there and empty says that there is none.
            data.iv_counter_nonce.get_or_insert_default();
            data.authenticated_encryption_tag = Some(Vec::new());
            data.authenticated_encryption_additional_data = Some(Vec::new());
        }
        data.cryptographic_parameters = mode.map(|mode| {
            CryptographicParameters::default()
                .with(|made| made.block_cipher_mode = Some(mode.into()))
        });
        let shorter = move |number, all, payload: &mut Vec<Ttlv>| {
            if empty && number % 2 == 1 {
                let none = Value::ByteString(Vec::new());
                payload.push(Ttlv::new(Tag::AuthenticatedEncryptionTag, none));
            }
            for field in payload {
                if let (4, 1, Value::ByteString(data)) = (all, number, &mut field.value) {
                    data.truncate(68);
                }
            }
        };
        let mut client = over(&guard, Answers(shared, shorter), Version::V2_1);
        let options = knowing(ReencryptOptions::default(), &data);
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        match fits {
            true => {
                let new = new.unwrap().unwrap();
                assert_eq!(new.data.len(), 68);
                assert_eq!(new.authenticated_encryption_tag, None);
                assert_eq!(new.authenticated_encryption_additional_data, None);
            }
            false => assert!(
                matches!(&new, Err(KeyError::WrongData(why)) if why.contains("68 bytes")),
                "{length}: {new:?}"
            ),
        }
    }
}

/// The hook sees the request, which says nothing of the key: not its own
/// parameters either, which are those it encrypts with.
#[test]
fn what_a_rule_on_the_key_refuses_is_not_encrypted() {
    let ecb = CryptographicParameters::default()
        .with(|made| made.block_cipher_mode = Some(BlockCipherMode::Ecb.into()));
    for (scope, own, refused) in [
        ("names: [k]", false, true),
        ("object_types: [Symmetric Key]", false, true),
        ("when: {Cryptographic Length: 256}", false, true),
        ("when: {Cryptographic Length: 128}", false, false),
        ("operations: [Encrypt]", true, true),
    ] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        // The server may take the mode from the key's own.
        let mut options = through().parameters(
            CryptographicParameters::default().with(|made| made.random_iv = Some(true)),
        );
        match own {
            true => {
                let key = guard.key(&mut client, "k").unwrap();
                let own = Attribute::CryptographicParameters(ecb.clone());
                keys::set(&mut client, &key, own);
            }
            false => options = options.parameters(ecb.clone()),
        }
        let text = format!(
            "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt]}}
rules:
  - rule: no-ecb
    {scope}
    field: Block Cipher Mode
    deny: ECB
"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        shared.0.lock().unwrap().received.clear();
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        if refused {
            assert!(is_refused(&new, "no-ecb"), "{scope}: {new:?}");
            let used = [Operation::Decrypt, Operation::Encrypt];
            assert!(!sent(&shared).iter().any(|sent| used.contains(sent)));
            guard.set_mode(Mode::Off);
            let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
            assert!(!is_refused(&new, ""));
        } else {
            assert!(!is_refused(&new, ""), "{scope}: {new:?}");
        }
    }
}

#[test]
fn an_iv_that_is_not_said_is_an_error() {
    for (mode, tagged) in [
        (Some(BlockCipherMode::Gcm), true),
        (Some(BlockCipherMode::Ccm), true),
        (Some(BlockCipherMode::Ctr), false),
        (Some(BlockCipherMode::Ofb), false),
        (Some(BlockCipherMode::Cfb), false),
        (None, true),
    ] {
        for options in [ReencryptOptions::default(), through()] {
            for empty in [false, true] {
                let (_, shared, guard, data) = encrypted(Version::V2_1);
                let data = match tagged {
                    true => data,
                    false => Encrypted::new(data.unique_identifier, data.data),
                };
                shared.0.lock().unwrap().authenticates = tagged;
                let mut options = match tagged {
                    true => options.clone(),
                    false => knowing(options.clone(), &data),
                };
                options.cryptographic_parameters = mode.map(|mode| {
                    CryptographicParameters::default().with(|made| {
                        made.block_cipher_mode = Some(mode.into());
                        made.tag_length = tagged.then_some(16);
                    })
                });
                let silent = move |_, _, payload: &mut Vec<Ttlv>| match empty {
                    false => payload.retain(|field| field.tag != Tag::IvCounterNonce),
                    true => {
                        for field in payload {
                            if field.tag == Tag::IvCounterNonce {
                                field.value = Value::ByteString(Vec::new());
                            }
                        }
                    }
                };
                let mut client = over(&guard, Answers(shared, silent), Version::V2_1);
                let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
                assert!(
                    matches!(&new, Err(KeyError::WrongData(why)) if why.contains("Random IV")),
                    "{new:?}"
                );
            }
        }
    }
}

/// The mode may be in the key's own parameters and in no request.
#[test]
fn the_mode_of_the_key_itself_needs_its_iv_too() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    let key = guard.key(&mut client, "k").unwrap();
    let mut ctr = gcm();
    ctr.block_cipher_mode = Some(BlockCipherMode::Ctr.into());
    set(&mut client, &key, Attribute::CryptographicParameters(ctr));
    let data = Encrypted::new(data.unique_identifier, data.data);
    shared.0.lock().unwrap().authenticates = false;
    let silent =
        |_, _, payload: &mut Vec<Ttlv>| payload.retain(|field| field.tag != Tag::IvCounterNonce);
    let mut client = over(&guard, Answers(shared, silent), Version::V2_1);
    let partial = CryptographicParameters::default().with(|made| made.random_iv = Some(true));
    for options in [through(), through().parameters(partial)] {
        let options = knowing(options, &data);
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert!(
            matches!(&new, Err(KeyError::WrongData(why)) if why.contains("Random IV")),
            "{new:?}"
        );
    }
}

/// A ChaCha20 has an IV, and no mode to say so.
#[test]
fn a_chacha20_key_needs_its_iv_and_its_tag() {
    for (algorithm, expected) in [
        ("ChaCha20", "Random IV"),
        ("ChaCha20Poly1305", "Authenticated Encryption Tag"),
    ] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        let text = format!(
            "format: 1\nname: payments\nrecipes:\n  stream:\n    object_type: Symmetric Key\n    attributes: {{Cryptographic Algorithm: {algorithm}, Cryptographic Length: 256}}\n"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        active(&mut client, &guard, "stream", "s");
        let data = Encrypted::new(data.unique_identifier, data.data);
        shared.0.lock().unwrap().authenticates = false;
        let silent = |_, _, payload: &mut Vec<Ttlv>| {
            payload.retain(|field| field.tag != Tag::IvCounterNonce);
        };
        let mut client = over(&guard, Answers(shared, silent), Version::V2_1);
        let options = knowing(through(), &data);
        let new = guard.reencrypt(&mut client, "stream", "s", &data, &options);
        assert!(
            matches!(&new, Err(KeyError::WrongData(why)) if why.contains(expected)),
            "{new:?}"
        );
    }
}

/// A server that gives a tag, and leaves the additional data out of it.
#[test]
fn additional_data_the_tag_does_not_have_is_an_error() {
    for options in [ReencryptOptions::default(), through()] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        shared.0.lock().unwrap().ignores_additional = true;
        let request = EncryptRequest::default().with(|made| {
            made.unique_identifier = Some(data.unique_identifier.clone());
            made.data = Some(PLAIN.into());
        });
        let old = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
        let old = old.additional_data(*b"row 7");
        let new = guard.reencrypt(&mut client, "dek", "k", &old, &options);
        assert!(
            matches!(&new, Err(KeyError::WrongData(why)) if why.contains("other additional data")),
            "{new:?}"
        );
    }
}

#[test]
fn additional_data_without_a_tag_is_not_protected() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    shared.0.lock().unwrap().authenticates = false;
    for options in [ReencryptOptions::default(), through()] {
        let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert!(matches!(&error, Err(KeyError::WrongData(why)) if why.contains("Tag")));
        // Nor is what was to be GCM.
        let plain = Encrypted::new(data.unique_identifier.clone(), data.data.clone());
        let options = knowing(options.parameters(gcm()), &plain);
        let error = guard.reencrypt(&mut client, "dek", "k", &plain, &options);
        assert!(matches!(&error, Err(KeyError::WrongData(why)) if why.contains("Tag")));
    }
}

#[test]
fn data_that_is_not_whole_is_an_error_of_the_server() {
    let (mut client, _, guard, data) = encrypted(Version::V2_1);
    let mut broken = vec![data.clone(), data.clone(), data.clone()];
    broken[0].authenticated_encryption_tag = Some(vec![0; 16]);
    broken[1].iv_counter_nonce = Some(vec![0]);
    broken[2].authenticated_encryption_additional_data = Some(b"row 8".to_vec());
    for data in broken {
        for options in [ReencryptOptions::default(), through()] {
            let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
            assert!(
                matches!(error, Err(KeyError::Client(Error::Server { .. }))),
                "{error:?}"
            );
        }
    }
}

#[test]
fn the_key_in_use_has_to_be_what_the_recipe_says() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    let mut fails = |recipe: &str, name: &str| {
        let options = ReencryptOptions::default();
        let error = guard.reencrypt(&mut client, recipe, name, &data, &options);
        error.unwrap_err()
    };
    assert!(matches!(fails("dek", "x"), KeyError::NotFound(_)));
    assert!(matches!(fails("other", "k"), KeyError::NotAsRecipe(_)));
    for recipe in ["signing", "token"] {
        let error = fails(recipe, "k");
        assert!(matches!(error, KeyError::Client(Error::Refused(_))));
    }
    assert!(!sent(&shared).contains(&Operation::Encrypt));
    let key = guard.key(&mut client, "k").unwrap();
    keys::set(&mut client, &key, Attribute::ProtectStopDate(1000));
    let options = ReencryptOptions::default();
    let mut fails = || guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(matches!(fails(), Err(KeyError::Expired(_))));
    shared.0.lock().unwrap().garbles = vec![Tag::ProtectStopDate];
    assert!(matches!(fails(), Err(KeyError::NotKnown(_))));
    assert!(!sent(&shared).contains(&Operation::Encrypt));
}

#[test]
fn a_connection_lost_anywhere_gives_nothing_and_says_so() {
    for options in [ReencryptOptions::default(), through()] {
        for at in turns() {
            let (_, shared, guard, data) = encrypted(Version::V2_1);
            let lost = Lost {
                shared,
                at,
                done: true,
            };
            let mut client = over(&guard, lost, Version::V2_1);
            match guard.reencrypt(&mut client, "dek", "k", &data, &options) {
                Err(KeyError::Client(error)) => assert!(error.is_connection_failure()),
                Ok(Some(_)) => {
                    assert!(at > 3);
                    break;
                }
                other => panic!("{at}: {other:?}"),
            }
        }
    }
}

#[test]
fn an_answer_without_data_is_no_encrypted_data() {
    let answer = EncryptResponse::default().with(|made| made.unique_identifier = Some("1".into()));
    assert!(Encrypted::try_from(answer).is_err());
    let answer = EncryptResponse::default().with(|made| made.data = Some(vec![1].into()));
    assert!(Encrypted::try_from(answer).is_err());
}

/// With a key and an IV used twice, both data are given away.
#[test]
fn an_iv_used_twice_is_an_error() {
    for options in [ReencryptOptions::default(), through()] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        // Encrypted under the key in use, to be done again with others.
        let data = guard.reencrypt(&mut client, "dek", "k", &data, &through());
        let data = data.unwrap().unwrap();
        // That of the old data, or of the first that the server answers.
        let iv = data.iv_counter_nonce.clone().map(Value::ByteString);
        let mut iv = iv.filter(|_| options.through_the_client);
        let constant = move |_, _, payload: &mut Vec<Ttlv>| {
            for field in payload {
                if field.tag == Tag::IvCounterNonce {
                    field.value = iv.get_or_insert(field.value.clone()).clone();
                }
            }
        };
        let mut client = over(&guard, Answers(shared, constant), Version::V2_1);
        let options = options.parameters(gcm());
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert!(
            matches!(&new, Err(KeyError::WrongData(why)) if why.contains("used twice")),
            "{new:?}"
        );
    }
}

#[test]
fn what_a_program_kept_apart_is_put_together_again() {
    let (mut client, _, _, data) = encrypted(Version::V2_1);
    let kept = Encrypted::new(data.unique_identifier.clone(), data.data.clone())
        .iv(data.iv_counter_nonce.clone().unwrap())
        .tag(data.authenticated_encryption_tag.clone().unwrap())
        .additional_data(*b"row 7")
        .parameters(gcm());
    assert_eq!(kept, data);
    assert_eq!(open(&mut client, &kept), PLAIN);
}

/// Fails if `guard` decrypts `data`; why it does not.
fn refused(
    client: &mut Client,
    shared: &keys::fake::Shared,
    guard: &Guard,
    data: &Encrypted,
    options: &ReencryptOptions,
) -> String {
    shared.0.lock().unwrap().received.clear();
    let error = guard.reencrypt(client, "dek", "k", data, options);
    assert!(
        is_refused(&error, "the data is not decrypted: "),
        "{error:?}"
    );
    let decrypts = [Operation::Decrypt, Operation::Encrypt];
    assert!(!sent(shared).iter().any(|it| decrypts.contains(it)));
    error.unwrap_err().to_string()
}

/// Without a list, the key is one that the key in use replaced, and the data
/// has a tag that is checked.
#[test]
fn what_the_data_says_of_itself_is_not_believed() {
    for &version in Version::ALL {
        let (mut client, shared, guard, data) = encrypted(version);
        let other = active(&mut client, &guard, "dek", "another").unique_identifier;
        let with = |change: &dyn Fn(&mut Encrypted)| {
            let mut data = data.clone();
            change(&mut data);
            data
        };
        let ctr = |data: &mut Encrypted| {
            let mut ctr = gcm();
            ctr.block_cipher_mode = Some(BlockCipherMode::Ctr.into());
            data.cryptographic_parameters = Some(ctr);
        };
        let of_another = with(&|data| data.unique_identifier = other.clone());
        for options in [ReencryptOptions::default(), through()] {
            for (data, says) in [
                (of_another.clone(), "no link of the server says"),
                (with(&ctr), "in the mode CTR"),
                (
                    with(&|data| data.authenticated_encryption_tag = None),
                    "it has no Authenticated Encryption Tag;",
                ),
                (
                    with(&|data| data.authenticated_encryption_tag = Some(vec![1; 4])),
                    "4 bytes",
                ),
                (
                    with(&|data| {
                        let parameters = data.cryptographic_parameters.as_mut();
                        parameters.unwrap().tag_length = Some(4);
                    }),
                    "has to be whole",
                ),
                // Neither shorter nor longer than the 16 bytes it says.
                (
                    with(&|data| data.authenticated_encryption_tag = Some(vec![1; 12])),
                    "12 bytes",
                ),
                (
                    with(&|data| data.authenticated_encryption_tag = Some(vec![1; 20])),
                    "20 bytes",
                ),
                (
                    with(&|data| {
                        data.cryptographic_parameters = None;
                        data.authenticated_encryption_tag = None;
                    }),
                    "no Authenticated Encryption Tag that is checked",
                ),
                (
                    with(&|data| {
                        data.cryptographic_parameters =
                            Some(CryptographicParameters::default().with(|made| {
                                made.cryptographic_algorithm =
                                    Some(CryptographicAlgorithm::ChaCha20.into())
                            }));
                    }),
                    "no Authenticated Encryption Tag that is checked",
                ),
            ] {
                let why = refused(&mut client, &shared, &guard, &data, &options);
                assert!(why.contains(says), "{why}");
            }
        }
        // The program knows it to be right.
        for mut data in [with(&ctr), of_another.clone()] {
            shared.0.lock().unwrap().authenticates = false;
            data.authenticated_encryption_additional_data = None;
            let options = knowing(through(), &data);
            // Of the parameters of the key in use: the key's own.
            let options = options.parameters(CryptographicParameters::default());
            guard
                .reencrypt(&mut client, "dek", "k", &data, &options)
                .unwrap()
                .unwrap();
            shared.0.lock().unwrap().authenticates = true;
        }
    }
}

/// With a list, the key and the parameters are those of one of its lines.
#[test]
fn an_old_key_is_given_with_the_parameters_of_its_data() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    let old = || OldKey::new(data.unique_identifier.clone());
    let mut shorter = gcm();
    shorter.tag_length = Some(12);
    for (keys, says) in [
        (vec![OldKey::new("1")], "none of the old keys"),
        (vec![old()], "Cryptographic Parameters are not those"),
        (
            vec![old().parameters(shorter.clone())],
            "Cryptographic Parameters are not those",
        ),
    ] {
        let mut options = ReencryptOptions::default();
        options.old_keys = keys;
        let why = refused(&mut client, &shared, &guard, &data, &options);
        assert!(why.contains(says), "{why}");
    }
    // The tag is as long as they say, whoever gives them.
    let mut cut = data.clone();
    cut.authenticated_encryption_tag
        .as_mut()
        .unwrap()
        .truncate(12);
    let options = knowing(ReencryptOptions::default(), &cut);
    let why = refused(&mut client, &shared, &guard, &cut, &options);
    assert!(why.contains("12 bytes"), "{why}");
    // A length that is none does not leave the tag out.
    for length in [0, -1] {
        let mut without = data.clone();
        without.authenticated_encryption_tag = None;
        without
            .cryptographic_parameters
            .as_mut()
            .unwrap()
            .tag_length = Some(length);
        let options = knowing(ReencryptOptions::default(), &without);
        let why = refused(&mut client, &shared, &guard, &without, &options);
        assert!(why.contains("no Authenticated Encryption Tag"), "{why}");
    }
    // They leave it out, and the key says it.
    let own = Attribute::CryptographicParameters(gcm());
    set(&mut client, &data.unique_identifier, own);
    cut.cryptographic_parameters.as_mut().unwrap().tag_length = None;
    let options = knowing(ReencryptOptions::default(), &cut);
    let why = refused(&mut client, &shared, &guard, &cut, &options);
    assert!(why.contains("12 bytes"), "{why}");
    // One of several lines will do, and nothing is asked of the server for it.
    let options = ReencryptOptions::default()
        .old_key(old())
        .old_key(old().parameters(gcm()));
    let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert_eq!(open(&mut client, &new.unwrap().unwrap()), PLAIN);
}

/// The key before the last is one that it replaced too, while the links say so.
#[test]
fn an_older_key_is_known_by_the_links_of_those_after_it() {
    for (version, refers) in keys::servers() {
        let (mut client, shared, guard, data) = encrypted(version);
        keys::set_refers(&shared, refers);
        let mut data = data;
        if refers.0 {
            data.unique_identifier = Identifier::Reference(data.unique_identifier.to_string());
        }
        let mut before = data.unique_identifier.clone();
        for _ in 0..2 {
            before = guard.key(&mut client, "k").unwrap();
            let rotated = guard.rotate(&mut client, "dek", "k", Default::default());
            assert_eq!(rotated.unwrap().problems, []);
        }
        let options = ReencryptOptions::default();
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert_eq!(open(&mut client, &new.unwrap().unwrap()), PLAIN);
        // One that cannot be read ends the line.
        shared.0.lock().unwrap().unreadable.push(before.to_string());
        let why = refused(&mut client, &shared, &guard, &data, &options);
        assert!(why.contains("no link of the server says"), "{why}");
    }
}

/// What a rule requires has to be said, by the parameters or by the key; and the
/// key is one that the rules would let be made now, also in what its recipe does
/// not say.
#[test]
fn what_the_rules_ask_of_the_key_in_use_is_asked_when_encrypting() {
    let mode = "operations: [Encrypt]
    when: {Cryptographic Algorithm: AES}
    field: Block Cipher Mode
    require: true";
    let length = "operations: [Create]
    field: Cryptographic Length
    allow: {at_least: 512}";
    for (rule, own, asked, is_said) in [
        (mode, None, None, false),
        (mode, Some(gcm()), None, true),
        (mode, None, Some(gcm()), true),
        // The server may take it from the key: it is not known that nobody says it.
        (
            mode,
            Some(gcm()),
            Some(CryptographicParameters::default()),
            true,
        ),
        (length, None, None, false),
        (&length.replace("512", "256"), None, None, true),
    ] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        if let Some(own) = own {
            let key = guard.key(&mut client, "k").unwrap();
            let own = Attribute::CryptographicParameters(own);
            set(&mut client, &key, own);
        }
        let text = format!(
            "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES}}
rules:
  - rule: asked
    {rule}
"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        shared.0.lock().unwrap().received.clear();
        let mut options = through();
        options.cryptographic_parameters = asked;
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        if is_said {
            assert!(new.unwrap().is_some(), "{rule}");
            continue;
        }
        assert!(is_refused(&new, "asked"), "{rule}: {new:?}");
        let used = [Operation::Decrypt, Operation::Encrypt];
        assert!(!sent(&shared).iter().any(|sent| used.contains(sent)));
        guard.set_mode(Mode::Warn);
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert!(new.unwrap().is_some(), "{rule}");
    }
}

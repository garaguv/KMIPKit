//! A rule for the keys the program asks the server to create, in one place:
//! a function that sees each request before it leaves
//! (`ClientBuilder::request_hook`). This one refuses a *Create* of any
//! algorithm but AES, or of none, and every *Create Key Pair*, and puts the
//! key of a *Create* in a group when the program did not name one (*Object
//! Group*, which KMIP 3.0 does not have: there it would refuse every
//! *Create*). *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key
//! Pair*, *Create Split Key* and *Join Split Key* also make keys, and it
//! lets them through: a rule that has to be complete looks at them too.
//!
//! ```text
//! cargo run --example request_hook
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::client::Verdict;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{CreateRequest, KeyPurpose, Payload};
use kmipkit::spec::{CryptographicAlgorithm, Operation};
use kmipkit::{Error, ErrorKind};

/// The group the rule puts new keys in.
const GROUP: &str = "kmipkit-example-by-policy";

/// The rule: asked about every request message, says to send it, to refuse
/// it, or to send it with fields added.
fn policy(message: &RequestMessage) -> Verdict {
    let version = message.header.version;
    let mut filled = message.clone();
    let mut added = false;
    // A batch is one message: every request in it is looked at.
    for item in &mut filled.batch_items {
        if item.operation == Operation::CreateKeyPair {
            return Verdict::Refuse("key pairs are not allowed, only AES keys".into());
        }
        if item.operation != Operation::Create {
            continue;
        }
        let Ok(mut create) = CreateRequest::decode(&item.payload, version) else {
            return Verdict::Refuse("a Create this policy cannot read".into());
        };
        let algorithm = create
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::CryptographicAlgorithm(algorithm) => Some(*algorithm),
                _ => None,
            });
        let Some(algorithm) = algorithm else {
            return Verdict::Refuse(
                "the request does not say the algorithm: only AES is allowed".into(),
            );
        };
        if algorithm != CryptographicAlgorithm::Aes {
            // Refused, not changed: the program asked for this algorithm.
            return Verdict::Refuse(format!("{algorithm} keys are not allowed, only AES"));
        }
        let grouped = create
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, Attribute::ObjectGroup(_)));
        if !grouped {
            create.attributes.push(Attribute::ObjectGroup(GROUP.into()));
            match create.encode(version) {
                Ok(payload) => item.payload = payload,
                Err(error) => return Verdict::Refuse(error.to_string()),
            }
            added = true;
        }
    }
    if added {
        Verdict::Fill(filled)
    } else {
        Verdict::Send
    }
}

fn main() -> ExitCode {
    // Given where the client is made: every request of this client, and of
    // every client of a pool made with this builder, passes through it.
    let connected = common::builder().request_hook(policy).connect();
    let mut client = match connected {
        Ok(client) => client,
        Err(error) => return common::report(&error),
    };

    // 1. A key the rule lets through, filled with the group. What would be
    //    sent shows it, without sending anything.
    match client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .preview()
    {
        Ok(text) if text.contains(GROUP) => {
            println!("the request carries the group {GROUP}, which the program did not write");
        }
        Ok(text) => eprintln!("the rule did not fill the request:\n{text}"),
        Err(error) => return common::report(&error),
    }
    let key = match client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
    {
        Ok(created) => created.unique_identifier,
        Err(error) => return common::report(&error),
    };
    println!("created {key}");

    // 2. A key the rule refuses: nothing reaches the server.
    match client
        .create_symmetric_key(CryptographicAlgorithm::TripleDes, 192, KeyPurpose::Encrypt)
        .unwrap()
        .send()
    {
        Err(error @ Error::Refused(_)) => {
            assert_eq!(error.kind(), ErrorKind::Refused);
            assert!(error.nothing_was_sent());
            println!("refused: {error}");
        }
        Ok(created) => {
            eprintln!("the rule let a Triple DES key through");
            common::retire(&mut client, &created.unique_identifier);
        }
        Err(error) => eprintln!("error: {error}"),
    }

    // 3. Without the rule, requests go as the program wrote them.
    client.clear_request_hook();
    common::retire(&mut client, &key);
    println!("destroyed {key}");
    ExitCode::SUCCESS
}

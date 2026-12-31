# Checking requests before they leave

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in Rust.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](agility.md): it reads the file and gives the client
> its hook, with no code of yours. Write a hook yourself for what a policy
> does not cover: a rule of your own program, or a log of what it sends.

## The function

A request hook is any `Fn(&RequestMessage) -> Verdict + Send + Sync`. It
is given the request message as it will be sent, without the credentials
of its header, and answers with a `Verdict`:

| `Verdict` | What happens |
|---|---|
| `Verdict::Send` | The message is sent as it is. |
| `Verdict::Refuse(reason)` | The call fails with `Error::Refused(reason)`, of kind `ErrorKind::Refused`; nothing is sent. |
| `Verdict::Fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |

The simplest refuses one operation:

```rust
use kmipkit::client::Verdict;
use kmipkit::spec::Operation;

// No key may be destroyed through this connection.
let client = Client::builder("kms.example.com")
    .request_hook(|message| {
        let destroys = message
            .batch_items
            .iter()
            .any(|item| item.operation == Operation::Destroy);
        if destroys {
            Verdict::Refuse("this program never destroys keys".into())
        } else {
            Verdict::Send
        }
    })
    .connect()?;
```

## Reading and filling a request

The payload of each batch item is a list of TTLV items. `Payload::decode`
reads it as the request of its operation, and `Payload::encode` writes it
back, in the version of the message. This one puts every new key in a group
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

```rust
use kmipkit::client::Verdict;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{CreateRequest, Payload};
use kmipkit::spec::Operation;

fn grouped(message: &RequestMessage) -> Verdict {
    let version = message.header.version;
    let mut filled = message.clone();
    for item in &mut filled.batch_items {
        if item.operation != Operation::Create {
            continue;
        }
        let Ok(mut create) = CreateRequest::decode(&item.payload, version) else {
            return Verdict::Refuse("a Create this hook cannot read".into());
        };
        create.attributes.push(Attribute::ObjectGroup("by-policy".into()));
        match create.encode(version) {
            Ok(payload) => item.payload = payload,
            Err(error) => return Verdict::Refuse(error.to_string()),
        }
    }
    Verdict::Fill(filled)
}
```

A message that changes or takes away what the program wrote fails the
call with `Error::Refused`; a field the version of the connection does not
have, with `Error::InvalidRequest`. In both, nothing is sent.

## Giving it to a client

Where the client is made, with `ClientBuilder::request_hook`: that client,
every client of a [`Pool`](concurrency.md) made from the builder, and the
asynchronous client and pool (`connect_async`, `pool_async`) ask it.

On a client that exists, `set_request_hook` sets another from its next
request, and `clear_request_hook` stops asking:

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::client::Verdict;

// Nothing leaves while the program is told to stop writing.
client.set_request_hook(|_| Verdict::Refuse("this program is read-only for now".into()));
assert!(client.create_aes_key(256, KeyPurpose::Encrypt)?.send().is_err());
client.clear_request_hook();
client.create_aes_key(256, KeyPurpose::Encrypt)?.send()?; // as written
```

The asynchronous client has the same two methods; its hook is called from
the task that makes the call, and must not block it. So has an
[`aio::Pool`](concurrency.md#changing-the-pool), from any task, also one made
with `aio::Pool::over`: they hold for every client taken from then on, and a
client already lent goes on asking the hook it had.

## The error

```rust
use kmipkit::{Error, ErrorKind};

match client.destroy(&key).send() {
    Err(Error::Refused(reason)) => eprintln!("not sent: {reason}"),
    Err(error) => return Err(error.into()),
    Ok(_) => {}
}
```

`error.kind()` is `ErrorKind::Refused` (number 14),
`error.nothing_was_sent()` is true, and the message starts with
`KMIPKit: the request was refused before it was sent: ` and the reason.

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create
Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too. It runs against any
server, and against the
[test server](../../crates/kmipkit/examples/README.md#without-a-kmip-server):

<!-- example: crates/kmipkit/examples/request_hook.rs -->
```rust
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
```

# Batches and asynchronous operations

Part of the [Rust guide](../rust.md). Two things that are said about the
message rather than about one request: several requests in one message, and
a server that answers later.

## Several requests in one message

Program: [`batch.rs`](../../crates/kmipkit/examples/batch.rs).

```bash
cargo run -p kmipkit --example batch
```

```text
one message created fake-2 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-2 is destroyed")
```

A KMIP message carries one or more requests, which the server performs in
order and answers in one message. That saves round trips, and it lets a
request act on the object of the request before it without the client
knowing its identifier yet.

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::protocol::Identifier;

// The calls build the requests as usual: `into_request` instead of `send`.
let create = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").into_request();
let activate = client.activate(Identifier::placeholder()).into_request();

let mut batch = client.batch();
let created = batch.add(&create)?;
let activated = batch.add(&activate)?;
let results = batch.send()?;          // one message

let key = results.get(&created)?.unique_identifier;
results.get(&activated)?;
```

- **`batch.add`** gives a receipt that remembers the operation, so
  **`results.get(&receipt)`** returns that operation's response type.
- **`Identifier::placeholder()`** is the *ID Placeholder*: the object of the
  last request of the batch that had one. The server keeps it; the client
  never sees the identifier in between.
- **`add` fails at once** if the request cannot be written in the KMIP
  version of the connection: nothing was sent, and the batch keeps the others.
- **A batch is sent once.** After that, adding to it and sending it again are an
  `Error::InvalidRequest`: make another. If the error of sending it says that
  nothing was sent (`Error::nothing_was_sent`: a batch with no request, a request
  hook that refused, a server that cannot be reached), the batch stays as it was,
  and can be sent again. `Batch::clear_settings` (from 1.6.0 on) first takes back
  how it was to be sent; the requests stay.

### Each request has its own outcome

`batch.send()` fails only if the message could not be exchanged or the
answer is not valid KMIP. A request the server refuses is not a failure of
`send`: its error is what `results.get` returns for that request.

| `results.get(&receipt)` returns | Meaning |
|---|---|
| `Ok(response)` | The server performed it. |
| `Err(Error::Server { .. })` | The server refused or failed this request. |
| `Err(Error::NotPerformed)` | The server never got to it: an earlier request failed and the batch stopped there. |
| `Err(Error::IdentifierMismatch { .. })` | The server answered it about another object than the request named; for a request by the placeholder, about an object no earlier request of the batch was answered with; a request that goes on with a multi-part operation, by its *Correlation Value*, is not compared ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). `client.batch().identifier_check(IdentifierCheck::Off)` does not compare. |
| `Err(Error::Pending(value))` | The server will perform it later ([below](#asynchronous-operations)). |

`results.payload(&receipt)` is the payload of the answer as the server sent it, with every
field it has, also when `get` cannot read it.

What the server does with the rest of a batch when a request fails is said
on the batch:

```rust
use kmipkit::spec::BatchErrorContinuationOption;

let mut batch = client.batch().on_error(BatchErrorContinuationOption::Continue);
```

`Stop` is what happens when nothing is said; `Continue` goes on with the
next request; `Undo` asks the server to undo the ones already performed,
where the server can.

### Caveats

- **Retries.** After a lost connection a batch is sent again only if every
  request in it only reads, or is of an operation `Retry` names (`also`)
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** of the client are sent with the batch as with any
  request.
- **Vendor fields.** A field added to a call with `extension_field` belongs
  to the call: `into_request()` does not carry it into a batch. Give it to
  the request in the batch: `batch.extensions(&receipt, vec![item])` sends it
  after the fields of that request, and of no other. Called again, it adds.
  From 1.4.0 on ([vendors](vendors.md#sending)).
- **The raw message.** `results.raw_ttlv()` (or `raw_json`, `raw_xml`) is
  the response message as it arrived, readable even when no request
  succeeded.
- **Time limit.** `client.batch().timeout(Some(d))` limits the exchange of
  the batch instead of the connection's `exchange_timeout`, as
  `Call::timeout` does for one request.
- **Correlation with the server's logs.** `Batch::client_correlation_value`
  puts a text of the program's own in the header of the batch, as
  `Call::client_correlation_value` does for one request.
- **Settings of the message.** A batch takes the settings of a call
  (`client.batch().mask_names(MaskNames::Number)`), before those of the
  connection and its profile; the settings of the calls put in it are not
  carried ([profiles.md](../profiles.md)).
- **JSON and one server.** Eviden KMS (formerly Cosmian KMS) 5.30.0 does not read the placeholder
  in JSON unless the client writes enumerations in hexadecimal, which its
  profile does ([interop.md](../interop.md)). In TTLV it does.

### Keeping an output on the server (Ephemeral)

Program: [`reencrypt.rs`](../../crates/kmipkit/examples/reencrypt.rs).

```bash
cargo run -p kmipkit --example reencrypt
```

```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

A request of a batch can ask the server to keep its *Data* instead of
returning it (*Ephemeral*), and a later request of the same batch can name
that output instead of bytes (`Data::OutputOf`). So data moves to a new
key, or to a new algorithm, without the plaintext ever reaching the
program:

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::Data;
use kmipkit::spec;

let gcm = CryptographicParameters::new()
    .block_cipher_mode(spec::BlockCipherMode::Gcm)
    .iv_length(96) // in bits
    .tag_length(16) // in bytes: GCM needs both
    .random_iv(true); // the server makes the IV
// The ciphertext, and the IV and the tag its Encrypt returned.
let decrypt = client
    .decrypt(&old_key, ciphertext)
    .parameters(gcm.clone())
    .iv(iv)
    .tag(tag)
    .into_request();
let encrypt = client
    .encrypt(&new_key, Data::OutputOf(spec::Data::Decrypt.into()))
    .parameters(gcm)
    .into_request();

let mut batch = client.batch();
let decrypted = batch.add(&decrypt)?;
let encrypted = batch.add(&encrypt)?;
batch.ephemeral(&decrypted)?;          // its output stays on the server
let results = batch.send()?;

assert!(results.get(&decrypted)?.data.is_none());
// Kept: data, iv_counter_nonce and authenticated_encryption_tag.
let rewrapped = results.get(&encrypted)?;
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt*
returned (AES-GCM has both), and the new ciphertext is
kept with its own: without them neither opens.

- **`batch.ephemeral(&receipt)`** marks a request already added. KMIP 2.0
  and 2.1 write it as the Boolean true, KMIP 3.0 as the *Ephemeral*
  enumeration *Data*; both mean "the Data output of the operation is not
  returned". The answer to that request has `data: None`.
- **`Data::OutputOf(operation)`** is the output of the last request of
  that operation earlier in the batch (*Decrypt*, *Encrypt*, *Hash*, *Sign*,
  ...). `Data::Index(n)` names one by its place.
- **Whether a server does it** is its own matter: one that ignores
  *Ephemeral* returns the plaintext anyway, one that does not keep outputs
  may refuse the *Encrypt*, and one may encrypt something else, as Eviden KMS
  5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: their answer to
  an ephemeral request fails to decode. Use it with those whose output
  another request takes.

With the asynchronous client a batch is the same, with `.await` after
`send()`.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch::any_order`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is an `Error::InvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is an `Error::UnexpectedResponse`, with
`IdentifierCheck::Off` too: the order of the answers says nothing here.

## Asynchronous operations

A server may take a request and perform it later (*asynchronous
operations*, which have nothing to do with `async` in Rust: both clients
have them). It does so only when the request lets it:

```rust
use std::time::Duration;
use kmipkit::Error;
use kmipkit::protocol::operations::{CreateResponse, KeyPurpose};
use kmipkit::spec::AsynchronousIndicator;

let asked = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .asynchronous(AsynchronousIndicator::Optional)
    .send();
let created: CreateResponse = match asked {
    // Not a failure: the server gives a value to ask with later.
    Err(Error::Pending(correlation_value)) => loop {
        std::thread::sleep(Duration::from_secs(1));
        match client.poll(correlation_value.clone()).send() {
            Err(Error::Pending(_)) => continue,
            // The answer to Poll is that of the operation polled.
            polled => break polled?.response(client.version())?,
        }
    },
    answered => answered?,
};
```

| `AsynchronousIndicator` | The server |
|---|---|
| not said, or `Prohibited` | must answer now. |
| `Optional` | may answer *Operation Pending*: `send` returns `Error::Pending` with the *Asynchronous Correlation Value*. |
| `Mandatory` | must perform it asynchronously. |

With the correlation value: `client.poll(value)` asks for the result,
`client.cancel(value)` asks the server to stop, and, from KMIP 2.1,
`client.process(value)` asks it to start without waiting and
`client.query_asynchronous_requests()` lists what is pending.

`error.kind()` of a pending request is `ErrorKind::Pending`. It is not a
failure: the answer comes later.

`client.wait_for(value, up_to)` is that loop in one call: it asks until the server has the answer or the time ends, with pauses
that grow. Every error has the value to wait again with, and a *Poll* whose answer was lost is told as such, and never as
pending ([Error::Interrupted](errors.md)). A pool, and the asynchronous client and pool, have it too. From 2.0.0 on.

What servers do, tried on 2026-12-31: keytend 0.10.0-rc.1 takes *Poll* on any connection, answers later only with
`Mandatory`, and gives the same answer again to who asks twice. PyKMIP 0.11.0 and Eviden KMS 5.31.0 have no *Poll* and answer
at once: a wait ends there with the refusal, and the value.

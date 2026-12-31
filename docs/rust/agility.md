# Crypto-agility in Rust

Part of the [Rust guide](../rust.md). The crate `kmipkit-agility` applies a
policy kept outside the program to every request a client sends, and makes
keys as the policy's recipes say. What a policy says and how it is applied,
in every language: [Crypto-agility](../agility.md). The format of a policy:
[its reference](../agility/policy-format.md). What crypto-agility does not
do, in any language (it reads no calendar, rotates nothing by itself,
destroys no key): [what it is not](../agility.md#what-it-is-not).

```sh
cargo add kmipkit kmipkit-agility
```

The crate is on crates.io from 1.0.0 on, and asks for the `kmipkit` it was
released with, or a newer compatible one. For a commit that is not released,
take both from the same clone, because a `Client` of the crate of crates.io
is another type:

```toml
[dependencies]
kmipkit = { path = "KMIPKit/crates/kmipkit" }
kmipkit-agility = { path = "KMIPKit/crates/kmipkit-agility" }
```

Its feature `tokio` adds, for the asynchronous client,
`Guard::create_key_async`, `key_async`, `rotate_async`,
`rotate_if_due_async`, `inventory_async`, `migrate_async`, `plan_migration_async`,
`reencrypt_async`, `sign_dual_async` and `verify_dual_async`, and the
functions `inventory_async`, `certificates_async` and `renew_certificate_async`.
`Policy::check_async` is [`check`](#whether-a-kms-can-make-the-keys).

## The pieces

| Item | What it is |
|---|---|
| `Policy::from_file(path)`, `Policy::from_yaml(text)` | Reads a policy and checks it whole. Fails with `PolicyError::Io` if the file cannot be read, and `PolicyError::Invalid(problem)` if it is not a valid policy: `problem` has the line, the column, the key and why. |
| `Guard::new(policy, mode)` | A policy applied as `mode` says: `Mode::Enforce`, `Mode::Warn` (every rule is reported, past a refusal) or `Mode::Off` (`Mode::default()`). A policy that says `deprecated: true` is not applied (`set_policy` too). A clone of a guard is the same guard. |
| `guard.hook()` | The function to give to `ClientBuilder::request_hook`, or `Client::set_request_hook`: every request of the client goes through the policy. |
| `guard.create_key(&mut client, recipe, name)` | Makes the key `recipe` says, named `name`: a *Create* or a *Create Key Pair*. For a key pair, the private key is named `name` and the public key `name` with `PUBLIC_SUFFIX` (`-public`) after it: names are unique on a server. Returns `Created`, with `unique_identifier` and, for a key pair, `public_key`. `create_key_async` does the same with `kmipkit::aio::Client`. |
| `guard.key(&mut client, name)` | The identifier of the one *Active* key with that *Name*. None, or several, is a `KeyError`. |
| `guard.key_or_create(&mut client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `create_key`. A `KeyInUse`: `key`, `created` (whether this call made it) and `left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.rotate(&mut client, recipe, name, options)` | Gives the key in use new material, and returns `Rotated` ([below](#keys-by-name-rotation-and-the-inventory)). `RotateOptions::default()`, or `.offset(seconds)` for an overlap. |
| `guard.rotate_if_due(&mut client, recipe, name, options)` | The same if the key is older than the recipe's `rotate_every` (`recipe.rotate_every()`); `None` if it is not due. |
| `guard.inventory(&mut client, options)` | Every key the client can see, against the policies in force: an `Inventory`. It only reads. `InventoryOptions::default()`, or `.page_size(keys)`: 500 by default, and with 0; and, from 1.6.0 on, `.time_limit(limit)`: how long it may take in all ([how long it may take](../agility.md#the-inventory)), an hour by default, and with zero; `Duration::MAX`, for as long as it takes. |
| `certificates(&mut client, within, options)`, `renew_certificate(&mut client, id, &options)` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal). They need no guard (from 1.2.0 on). |
| `inventory(&mut client, options)`, `inventory.cbom_with(&certificates)` | [What is in the KMS, without policies](#what-is-in-the-kms-without-policies), and its CBOM with the certificates (from 1.3.0 on). |
| `guard.key_request(recipe, name, version)` | The request `create_key` sends, with the mark: a `KeyRequest::Object` (a `CreateRequest`) or a `KeyRequest::Pair` (a `CreateKeyPairRequest`), for the KMIP `version` of the connection. To send it another way: in a batch, through a pool. Fails as `create_key` fails before sending anything. |
| `guard.on_new_key(function)` | Calls `function` with the name and the new key of each rotation and migration, as soon as the server has made it: for [a future that is dropped](#with-a-pool-and-with-the-asynchronous-client). It takes the place of the one before. If it panics, that is logged at `error` and the task goes on. From 1.5.0 on. |
| `guard.on_finding(function)` | Calls `function` with every `Finding`: what a rule refused, warned of or filled in, of which policy, in which operation, and whether it was enforced (not in warn mode, nor a field filled in a request that was refused). Besides, `FindingKind::Unavailable` and `FindingKind::NotMarked` (an object not marked because the program wrote the attribute the mark goes in), with no rule. A call's `preview` and `validate` ask the guard too, so what they would send is reported. On the thread that sends the request, before it is sent: it must be quick. A function that panics is logged at `error`, `a listener of findings failed; the request goes on`. `guard.clear_listener()` takes it away. |
| `guard.set_policy(policy)`, `guard.set_mode(mode)` | Change the policy (one, alone) or the mode for the requests sent from now on. |
| `guard.set_tag(tag)`, `guard.tag()` | Where the guard writes which policies each object was made under ([the mark](../agility.md#which-policies-each-object-was-made-under)): `PolicyTag::ApplicationSpecificInformation` (the default; namespace `TAG_NAMESPACE`, `kmipkit-agility`), `PolicyTag::VendorAttribute` (`TAG_VENDOR`: `kmipkit`, `agility-policy`), `PolicyTag::Description` (only if the request has none) or `PolicyTag::Off`. The hook writes it in Enforce mode, but not in a request where the program wrote that attribute itself (`FindingKind::NotMarked` then); `create_key` in any mode, with the recipe. |
| `policy.version()`, `policy.serial()`, `policy.deprecated()` | The policy's version, the first 16 hexadecimal digits of the SHA-256 of the text it was read from (signature included), as the central server and the mark name it; its `serial`; whether it says `deprecated: true`. |
| `guard.policies()`, `guard.mode()` | The policies in force, by name (one for `Guard::new`, the set of a store), and the mode. |
| `guard.decide(&message)` | What the policy says of one request message, as the hook answers: `Verdict::Send`, `Verdict::Refuse(reason)` or `Verdict::Fill(message)`. To try a policy on a message without a client. |
| `policy.check(&mut client)` | Whether the client's server can make the key of each recipe, as a `KmsReport` ([below](#whether-a-kms-can-make-the-keys)). |
| `policy.recipe(name)`, `policy.recipes()` | The recipes: what each `makes` (`Makes::Object(object_type)` or `Makes::KeyPair`) and its attributes, as items. |

A refusal is the library's `Error::Refused(reason)`, of kind
`ErrorKind::Refused`: nothing was sent, and the reason names the policy,
the rule and what it found:

```text
policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

`create_key` with a recipe the policy does not have fails the same way,
before anything is sent. An attribute of the recipe the connection's KMIP
version does not have fails with `Error::InvalidRequest`, also before
anything is sent.

What the policy does is logged with the `log` facade under the target
`kmipkit_agility::LOG_TARGET`, `kmipkit::agility`: refusals and warnings at
`warn`, fields filled in at `info`.

## Making keys by recipe, and a refusal

The program asks for a "payments-dek" of the policy
[`payments.yaml`](../agility/samples/payments.yaml), and names no
algorithm; a DES key is refused before it leaves. It runs against any
server, and against the
[test server](../../crates/kmipkit/examples/README.md#without-a-kmip-server),
with the same variables as [the examples of the library](../../crates/kmipkit/examples/README.md):

```bash
cargo run -p kmipkit-agility --example policy
```

What it prints against the test server, which names objects `fake-1`,
`fake-2`... in the order it makes them (another server gives its own
identifiers):

```text
made fake-1 as the recipe payments-dek says
refused, as the policy says: policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

<!-- example: crates/kmipkit-agility/examples/policy.rs -->
```rust
//! Make keys as a policy kept outside the program says, and see the policy
//! refuse what it forbids. The policy is `docs/agility/samples/payments.yaml`:
//! the program asks for a "payments-dek" and names no algorithm; a DES key
//! is refused before the request leaves.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, Error};
use kmipkit_agility::{Guard, Mode, Policy};

/// The policy, from the folder of the samples.
const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every request of this client goes through the policy.
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. Its name starts with "payments-", so the rule
    //    "group" puts it in the group "payments" too.
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(client, "payments-dek", &name)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
    let legacy = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)?
        .name(common::unique_name("legacy"))
        .send();
    let outcome = match legacy {
        Err(Error::Refused(reason)) => {
            println!("refused, as the policy says: {reason}");
            Ok(())
        }
        Err(other) => Err(other),
        Ok(created) => {
            eprintln!("the policy did not refuse a DES key");
            common::retire(client, &created.unique_identifier);
            Ok(())
        }
    };
    common::retire(client, &key.unique_identifier);
    outcome
}
```

## Rolling out a stricter policy

A stricter policy is first tried in warn mode, where every request still
goes out and what it would refuse is reported to a function of the
program's; then it is enforced; then it is replaced while the program
runs, as a refresh from outside would:

```bash
cargo run -p kmipkit-agility --example policy_rollout
```

Against the test server, after the program above:

```text
policy strict, rule aes-256: refused (would be, once enforced): Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
warn mode: made fake-2
policy strict, rule aes-256: refused: Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
enforced: refused: policy "strict", rule "aes-256": Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged
policy relaxed: made fake-3
```

<!-- example: crates/kmipkit-agility/examples/policy_rollout.rs -->
```rust
//! Roll out a stricter policy without breaking a running program: first in
//! warn mode, where every request still goes out and what the policy would
//! refuse is reported; then enforced; then replaced while the program runs,
//! as a refresh from outside would.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_rollout
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::{Client, Error};
use kmipkit_agility::{FindingKind, Guard, Mode, Policy, PolicyError};

/// The stricter policy: symmetric keys of 256 bits only.
const STRICT: &str = "
format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
";

/// What it is replaced with: 128 bits allowed again, and reported.
const RELAXED: &str = "
format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
";

fn main() -> ExitCode {
    let strict = match Policy::from_yaml(STRICT) {
        Ok(policy) => policy,
        Err(error) => return failed(&error),
    };
    // 1. Warn mode: nothing is refused yet, everything is reported.
    let guard = Guard::new(strict, Mode::Warn);
    guard.on_finding(|finding| {
        let applied = if finding.enforced {
            ""
        } else {
            " (would be, once enforced)"
        };
        let what = match finding.kind {
            FindingKind::Refused => "refused",
            FindingKind::Warned => "warned",
            FindingKind::Filled => "filled in",
            _ => "found",
        };
        println!(
            "policy {}, rule {}: {what}{applied}: {}",
            finding.policy, finding.rule, finding.message
        );
    });
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn failed(error: &PolicyError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::FAILURE
}

/// An AES key of 128 bits: what the stricter policy retires.
fn short_key(client: &mut Client) -> Result<Identifier, Error> {
    Ok(client
        .create_aes_key(128, KeyPurpose::Encrypt)?
        .name(common::unique_name("aes-128"))
        .send()?
        .unique_identifier)
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // In warn mode the key is made, and the finding is printed.
    let first = short_key(client)?;
    println!("warn mode: made {first}");
    common::retire(client, &first);

    // 2. Enforced: the same request is refused, and nothing is sent.
    guard.set_mode(Mode::Enforce);
    match short_key(client) {
        Err(Error::Refused(reason)) => println!("enforced: refused: {reason}"),
        Err(other) => return Err(other),
        Ok(made) => {
            eprintln!("the enforced policy did not refuse a 128-bit key");
            common::retire(client, &made);
        }
    }

    // 3. A new policy, put in force while the program runs: the requests
    //    sent from now on follow it.
    match Policy::from_yaml(RELAXED) {
        Ok(relaxed) => guard.set_policy(relaxed),
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(());
        }
    }
    let last = short_key(client)?;
    println!("policy {}: made {last}", guard.policies()[0].name());
    common::retire(client, &last);
    Ok(())
}
```

## Which policies a key was made under

The guard writes them in the key, and the program reads them back with
*Get Attributes* and finds every key made under the same versions with a
*Locate*:

<!-- example: crates/kmipkit-agility/examples/policy_tag.rs -->
```rust
//! Which policies each key was made under: the guard writes them in the key
//! (*Application Specific Information*, namespace `kmipkit-agility`), the
//! program reads them back, and a *Locate* by the same text finds every key
//! made under the same versions.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_tag
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute, WithAttributes};
use kmipkit::spec::Tag;
use kmipkit_agility::{Guard, Mode, Policy, TAG_NAMESPACE};

const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    let policy = match Policy::from_yaml(PAYMENTS) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "policy {:?}, version {}, serial {}",
        policy.name(),
        policy.version(),
        policy.serial()
    );
    let guard = Guard::new(policy, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let made = guard.create_key(client, "payments-dek", &common::unique_name("dek"))?;
        let key = made.unique_identifier;

        // The mark, as the server keeps it.
        let read = client
            .get_attributes(&key)
            .attribute(Tag::ApplicationSpecificInformation)
            .send()?;
        let mark = read
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                Attribute::ApplicationSpecificInformation(information)
                    if information.namespace == TAG_NAMESPACE =>
                {
                    information.data
                }
                _ => None,
            });
        let Some(mark) = mark else {
            common::retire(client, &key);
            return Err(kmipkit::Error::Refused("the key has no mark".into()));
        };
        println!("{key} was made under {mark}");

        // Every key made under the same versions, by recipe.
        let found = client
            .locate()
            .application_specific_information(ApplicationSpecificInformation {
                namespace: TAG_NAMESPACE.to_string(),
                data: Some(mark),
            })
            .send()?;
        println!(
            "a Locate by it finds {} key(s), {key} among them: {}",
            found.unique_identifiers.len(),
            found.unique_identifiers.contains(&key)
        );
        common::retire(client, &key);
        Ok(())
    })
}
```

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

`rotate` returns `Rotated`:

| Field | What it is |
|---|---|
| `created` | The new key, as `create_key` gives it: `unique_identifier` and, for a pair, `public_key`. |
| `state`, `public_state` | Its state, and that of its public key, read afterwards; `None` if it could not be read. |
| `replaced`, `replaced_state`, `replaced_public_state` | The same of the old key. |
| `problems` | What is not as it should be; empty if nothing is. Each is a `RotationProblem`: its `kind`, a `RotationProblemKind` (`NameNotMoved`, `NotActive`, `Dates`, `ReplacedNotActive`, `NotMarked`, `Unread`, `NotAsRecipe`), and its `message`. [What to do with each](../agility.md#rotating-a-key). |

`key`, `rotate` and `rotate_if_due` fail with a `KeyError`, which says why:

| `KeyError` | What it is |
|---|---|
| `NotFound` | No *Active* key has the name. If a *Pre-Active* one has, the text has its identifier. |
| `Several` | More than one has it. |
| `NotAsRecipe` | The key is not what the recipe says (from 1.6.0 on, *Sensitive* and not *Extractable* too), or its mark names another recipe. |
| `NotKnown` | The server did not say something that has to be known, or says what cannot be. |
| `Expired` | The new key could not protect data, for the dates of the old one. |
| `Client(error)` | A request failed or was refused, or no policy in force has the recipe: the library's `Error`. What is refused once the server was asked something is an `Error::LaterRequest`, whose `kind()` is that of the refusal and whose `nothing_was_sent()` is false (from 1.6.0 on). |

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

In a function that returns the library's `Error`, `?` makes one of the `KeyError`:

- of `Client(error)`, that same `error`;
- of a `NotVerified` whose `nothing_was_sent` is true (as when the same key or the same signature
  is given twice), an `Error::Refused` with its text;
- of any other, an `Error::LaterRequest` (from 1.6.0 on) that has inside an `Error::Refused` with its text.

`inventory` returns the `keys`, each an
`InventoryKey`, and `complete`, `false` if the server did not give every
key it says it has. Of each key, `made_under` is a `MadeUnder` (`InForce`, `Other`,
`Unmarked`, `Unknown`; `NotAsked`,
[without policies](#what-is-in-the-kms-without-policies)), `quantum_safe` is `Some(true)`, `Some(false)` or
`None` when it is not known (from 1.1.0 on), `today` a `RulesToday` (`Allowed`, `Refused` with the
policy, the rule and why, `Unknown` with what was missing; `NotAsked`), `due` is `None`
when it is not known, or when the recipe is not, and `error` says why the key
could not be read. The names come from the server: escape them before
printing them.

From 1.1.0 on, `inventory.csv()` gives the inventory as CSV and
`inventory.cbom()` as a CycloneDX 1.6 CBOM in JSON, both as a `String`
([the formats](../agility.md#the-inventory)).

```bash
cargo run -p kmipkit-agility --example policy_rotate
```

What it prints against Eviden KMS (formerly Cosmian KMS) 5.30.0:

```text
rotated because it was due: false
rotated: the new key is Active, the old one Deactivated
the name leads to the new key: true
the old order is read: true
every page was read: true
the new key, Active: made under InForce, allowed today, due: Some(false)
the old key, Deactivated: made under InForce, allowed today, due: Some(false)
the CBOM is CycloneDX 1.6: true
```

<!-- example: crates/kmipkit-agility/examples/policy_rotate.rs -->
```rust
//! A key asked for by its name, rotated, and the inventory: the program
//! keeps the identifier of the key with what it encrypts, so what was
//! encrypted before the rotation is still read. It destroys at the end only
//! the two keys it made.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_rotate
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Enumeration, State};
use kmipkit::{Client, Error};
use kmipkit_agility::{Guard, InventoryOptions, Mode, Policy, RotateOptions, RulesToday};

const ORDERS: &str = "format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
";

fn main() -> ExitCode {
    let policy = match Policy::from_yaml(ORDERS) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let name = common::unique_name("orders");
        let made = guard.create_key(client, "orders-dek", &name)?;
        let mut mine = vec![made.unique_identifier];
        let result = example(&guard, client, &name, &mut mine);
        for key in &mine {
            common::retire(client, key);
        }
        result
    })
}

fn example(
    guard: &Guard,
    client: &mut Client,
    name: &str,
    mine: &mut Vec<Identifier>,
) -> Result<(), Error> {
    // A key is made Pre-Active: the program activates it, once.
    client.activate(&mine[0]).send()?;

    // The key in use, by its name. What is kept is the identifier of the
    // key with the data, not the name: the name will lead to another key.
    let key = guard.key(client, name)?;
    let order = b"order 1: 3 pens";
    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(96),  // in bits
        tag_length: Some(16), // in bytes: GCM needs both
        ..CryptographicParameters::default()
    };
    // To encrypt, the server makes the IV, and returns it.
    let random_iv = CryptographicParameters {
        random_iv: Some(true),
        ..gcm.clone()
    };
    let encrypted = client
        .encrypt(&key, &order[..])
        .parameters(random_iv)
        .send()?;

    // Just made, it is not due: nothing happens.
    let options = RotateOptions::default();
    let due = guard.rotate_if_due(client, "orders-dek", name, options)?;
    println!("rotated because it was due: {}", due.is_some());
    mine.extend(due.map(|rotated| rotated.created.unique_identifier));

    // New material now, whatever its age.
    let rotated = guard.rotate(client, "orders-dek", name, options)?;
    mine.push(rotated.created.unique_identifier.clone());
    let state = |state: Option<State>| state.map_or("not known", State::name);
    println!(
        "rotated: the new key is {}, the old one {}",
        state(rotated.state),
        state(rotated.replaced_state)
    );
    // The new key was made all the same: whether the program can go on with
    // it depends on the kind of each problem.
    for problem in &rotated.problems {
        println!("problem: {:?}: {problem}", problem.kind);
    }
    let in_use = guard.key(client, name)?;
    println!(
        "the name leads to the new key: {}",
        in_use == rotated.created.unique_identifier
    );

    // With the identifier kept, what the old key encrypted is still read.
    let data = encrypted.data.unwrap_or_default().to_vec();
    let mut decrypt = client.decrypt(&key, data).parameters(gcm);
    if let (Some(iv), Some(tag)) = (
        encrypted.iv_counter_nonce,
        encrypted.authenticated_encryption_tag,
    ) {
        decrypt = decrypt.iv(iv).tag(tag);
    }
    let read = decrypt.send()?.data.unwrap_or_default();
    println!("the old order is read: {}", read[..] == order[..]);

    // Every key this client can see; shown, only those of this example. A
    // name comes from the server: it is printed escaped.
    let inventory = guard.inventory(client, InventoryOptions::default())?;
    println!("every page was read: {}", inventory.complete);
    for key in &inventory.keys {
        if !mine.contains(&key.unique_identifier) {
            continue;
        }
        let today = match &key.today {
            RulesToday::Allowed => "allowed today".to_string(),
            RulesToday::Refused { rule, message, .. } => format!("refused by {rule}: {message}"),
            other => format!("{other:?}"),
        };
        println!(
            "{}, {}: made under {:?}, {today}, due: {:?}",
            if key.names.is_empty() {
                "the old key"
            } else {
                "the new key"
            },
            state(key.state),
            key.made_under,
            key.due
        );
    }
    // The same inventory as a CycloneDX CBOM, for tools that read one.
    let cbom = inventory.cbom();
    println!(
        "the CBOM is CycloneDX 1.6: {}",
        cbom.contains("\"specVersion\": \"1.6\"")
    );
    Ok(())
}
```

### A task a request at a time

A program that sends the requests [its own way](../agility.md#a-task-a-request-at-a-time) begins the
task with `guard.steps(asked, version)`: `asked` is an `Asked` (`Key`, `Rotate`, `Inventory`, `Migrate`, `PlanMigration`,
`Reencrypt`, `SignDual` or `VerifyDual`). `Steps::inventory`, `Steps::certificates` and
`Steps::renew_certificate` need no guard. `next(None)` gives the first `Next`, and
`next(Some(answer))` the one after it:

| `Next` | What to do |
|---|---|
| `Send(step)` | Send the `Step`: its `operation`, and its fields as KMIP writes them. The answer is `SendAnswer::Payload`, its *Response Payload* in TTLV, or `SendAnswer::Failed` |
| `SendTogether(steps)` | Send them in one batch, with *Ephemeral* on those that are `ephemeral`. The answer is `SendAnswer::Together`, with that of each, or one `Failed` for all |
| `Done(done)` | It ended: `done` has the key, the problems, and the result as JSON |

`StepsError::Sending` is the failure that the program gave, `StepsError::Key` one of the task, and
`StepsError::Misused` an answer that is missing, which changes nothing. To stop, drop it; if there may be a
new key, give a `Failed` for each request until `Done`, which has it.

## Certificates that expire, and their renewal

From 1.2.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `certificates(client, within, options)`, `certificates_async` | The certificates the client sees: a `CertificateInventory`. `within` is a `Duration`; the `page_size` of the `InventoryOptions` is the *Maximum Items* of each *Locate*, and their `time_limit` is how long it may take in all. |
| `renew_certificate(client, id, &options)`, `renew_certificate_async` | Has the server issue it again: a `Renewed`, or a `KeyError`. A new certificate made by a *Certify* is named with `RENEWING_SUFFIX` until it takes the name. |
| `RenewOptions` | `offset`, in seconds; `public_key`, that of a new pair of the server (an `Identifier`: `Identifier::Reference` for a *Reference* of KMIP 3.0); `certificate_request`, a PKCS#10 one, DER or PEM; and the `attributes` of the request. Each has a method: `RenewOptions::default().public_key(id)`. |
| `CertificateInventory`, `InventoryCertificate` | The `certificates`, and whether they are `complete`. Of each: `unique_identifier`, `names`, `state`, `subject`, `alternative_names`, `issuer`, `serial_number`, `not_before` and `not_after` (seconds since 1970), `public_key`, `replaced_by`, `expiring` (`None` if it is not known) and `error`; from 1.3.0 on, `signature_algorithm` (its name in OpenSSL), `key_algorithm` (that of its public key, its name in KMIP) and `key_length` (of an RSA, a DSA or an EC key). |
| `Renewed` | `created` and `replaced`, an `InventoryCertificate` each, read afterwards; and the `problems`, each a `RotationProblem`. `RotationProblemKind::NotAsReplaced` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
`KeyError::NotKnown` if the certificate or its *State* cannot be read, `Several` if it is not known
which one renews it, and `Client` with an error of the kind `Refused` if what is asked cannot be done
or with the error of the request.
Once there is one it does not fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `{:?}` ([`certificate_expiry.rs`](../../crates/kmipkit-agility/examples/certificate_expiry.rs)). Without an argument it lists, and
with an identifier it renews that certificate:

```bash
cargo run -p kmipkit-agility --example certificate_expiry
cargo run -p kmipkit-agility --example certificate_expiry -- 5b2e90
```

<!-- example: crates/kmipkit-agility/examples/certificate_expiry.rs -->
```rust
//! The certificates of the server that end within 30 days and, if one is
//! named, its renewal for the same key pair. Without an argument it changes
//! nothing. No policy is needed.
//!
//! ```text
//! cargo run -p kmipkit-agility --example certificate_expiry -- [IDENTIFIER]
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;
use std::time::Duration;

use kmipkit::{Client, Error};
use kmipkit_agility::{InventoryOptions, RenewOptions, certificates, renew_certificate};

const DAY: u64 = 86_400;

fn main() -> ExitCode {
    common::run(|client| match std::env::args().nth(1) {
        Some(id) => renew(client, &id),
        None => expiring(client),
    })
}

fn expiring(client: &mut Client) -> Result<(), Error> {
    let within = Duration::from_secs(30 * DAY);
    let found = certificates(client, within, InventoryOptions::default())?;
    if !found.complete {
        println!("the server did not give every certificate it says it has");
    }
    for one in &found.certificates {
        // What a server wrote goes to a terminal escaped (`{:?}`).
        let (id, subject) = (one.unique_identifier.to_string(), &one.subject);
        match one.expiring {
            Some(true) => println!("expires: {id:?}, {subject:?}, at {:?}", one.not_after),
            Some(false) => {}
            // Not a no: somebody has to look at it.
            None => println!("not known: {id:?}: {:?}", one.error),
        }
    }
    Ok(())
}

fn renew(client: &mut Client, id: &str) -> Result<(), Error> {
    // Of a new key: RenewOptions::public_key, or certificate_request.
    let renewed = renew_certificate(client, id, &RenewOptions::default())?;
    println!(
        "renewed: {:?} replaces {id:?}",
        renewed.created.unique_identifier.to_string()
    );
    for problem in &renewed.problems {
        println!("look at it before you install it: {:?}", problem.message);
    }
    // The old one is still in the server, and Active: revoke it once the new
    // one is installed everywhere.
    Ok(())
}
```

## What is in the KMS, without policies

From 1.3.0 on. For a program that has no policies and wants to know what is
in the KMS: a client is enough, with no guard. What the CBOM says of a certificate, and what an
inventory without policies leaves out:
[the certificates in the CBOM](../agility.md#the-certificates-in-the-cbom) and
[without policies](../agility.md#without-policies).

| Item | What it is |
|---|---|
| `inventory(client, options)`, `inventory_async` | Every key the client sees, compared with nothing: an `Inventory`, as that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `made_under` is `MadeUnder::NotAsked`, `today` is `RulesToday::NotAsked`, `policies` is empty, and `recipe` and `due` are `None`. `error` also says which attribute the server gave and cannot be read. |
| `inventory.cbom_with(&certificates)` | The CBOM with the `CertificateInventory` that `certificates` gave, of this inventory or of a guard's. `inventory.cbom()` has the keys only. No request is sent. |

The texts of the inventory come from the server: escape them before they go to a terminal.
The CBOM is JSON, and has them escaped as JSON does.
[`kms_cbom.rs`](../../crates/kmipkit-agility/examples/kms_cbom.rs) prints the CBOM of a KMS and changes nothing:

<!-- example: crates/kmipkit-agility/examples/kms_cbom.rs -->
```rust
//! What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys
//! and its certificates on standard output, and on standard error the keys
//! that could not be read. It changes nothing.
//!
//! ```text
//! cargo run -p kmipkit-agility --example kms_cbom > cbom.json
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;
use std::time::Duration;

use kmipkit_agility::{InventoryOptions, certificates, inventory};

fn main() -> ExitCode {
    common::run(|client| {
        let options = InventoryOptions::default();
        let keys = inventory(client, options)?;
        for key in &keys.keys {
            if let Some(why) = &key.error {
                // What a server wrote goes to a terminal escaped (`{:?}`).
                let id = key.unique_identifier.to_string();
                eprintln!("not read: {id:?}: {why:?}");
            }
        }
        // The time is for `expiring`, which a CBOM does not say.
        let certificates = certificates(client, Duration::ZERO, options)?;
        println!("{}", keys.cbom_with(&certificates));
        Ok(())
    })
}
```

## Migration, re-encryption and two signatures

> [!WARNING]
> **The old key has the data.** Nothing here destroys a key: keep the old one while anything
> is under it, and store what was encrypted again whole before you let go of what it replaces.

What each does, and what to be careful with:
[another algorithm: migration](../agility.md#another-algorithm-migration).

`migrate(client, recipe, name)` returns `None` if the key is what the recipe
says already, and otherwise a `Rotated`, the one of
[a rotation](#keys-by-name-rotation-and-the-inventory): `created` is the new
key, `replaced` the old one. Its `problems` have four more kinds,
`NotLinked`, `OtherNames` and, from 2.0.0 on, `NotTried` and `WrongAnswer`; both have `NotAsRecipe`, a new key that is not
what was asked for. `NameNotMoved` is there whenever
it stopped before its end: call it again. The new key is named with
`MIGRATING_SUFFIX` until then.

From 2.0.0 on, `plan_migration(client, recipe, name)` gives a `MigrationPlan`, with a `PlannedKey` for each key, of
[what it would do](../agility.md#what-it-would-do), or `None`, and changes nothing: print it, or read its fields.
And `migrate_with(client, recipe, name, MigrateOptions::default().trial(false))` migrates without the
[trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign.

`reencrypt(client, recipe, name, &data, &options)` takes and gives an
`Encrypted`, or gives `None` if the key in use encrypted the data already.
Make the first one with `Encrypted::try_from` of what *Encrypt* answered, and
add the additional data and the parameters, which an answer does not have.
Store all its fields.

| `ReencryptOptions` | The default | What it is |
|---|---|---|
| `through_the_client` | `false` | Whether it is done through the program: the plaintext comes and goes back, and the server is not asked to keep it. |
| `cryptographic_parameters` (`parameters`) | `None`: the key's own | Those to encrypt with under the key in use. With GCM, CCM, CTR, OFB, CFB or ChaCha20, with `random_iv`. |
| `old_keys` (`old_key`, once for each) | None: the key in use and those it replaced, by the server's links, and data with a tag | From 1.6.0 on. The old keys whose data is encrypted again: `OldKey::new(id)`, with `.parameters(parameters)` if the data says any. The key and the parameters of `data` have to be those of one of them ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |

Data that is not of those keys fails with `KeyError::Client` of an error whose `kind()` is `Refused`, and is not decrypted.

`sign_dual(client, &keys, data)` takes two `SignWith` (a recipe, the name of
a key and, if needed, its parameters) and gives two `KeySignature` (the
public key, the signature, the parameters), in the same order.
`verify_dual(client, data, &signatures, options)` fails if they are not what
was asked for, and otherwise gives a `SignatureCheck` of each: `Valid`,
`Invalid`, `Denied` with the rule, `Unknown` with why. With a rule on the
hash, write it in the parameters of an RSA or ECDSA key: without it, the
signature is `Unknown`, and `sign_dual` fails with an error of the kind `Refused` before it
signs. Ed25519 and ML-DSA need none
([how the rules are applied](../agility.md#two-signatures)).

| `VerifyOptions` | The default | What it is |
|---|---|---|
| `one_is_enough` | `false` | Whether one valid signature is enough. |
| `accept_denied` | `false` | Whether a signature counts although the policies in force refuse its key or its parameters, or none is in force. |
| `without_private_key` | `false` | Whether it counts although the server does not say the private key of the public one, as of one imported alone. |

They fail with a `KeyError`, which has four more:

| `KeyError` | What it is |
|---|---|
| `Unfinished` | Of `migrate`: there are keys of an earlier migration it does not go on with. It has an `Unfinished`: `named` (the key with the name, if any), `replaced` (the old keys: **the data is under them**), `waiting` (the new ones) and a `message` that says what to do. Of `key_or_create` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PlaintextNeeded` | Of `reencrypt`: the server cannot do it without giving the plaintext, and the program did not allow it. |
| `WrongData` | Of `reencrypt`: what the server encrypted does not decrypt to the same, or has no tag. Keep the old data. |
| `NotVerified { message, checks, nothing_was_sent }` | Of `verify_dual`: the signatures are not what was asked for. `checks` is what each is; `None` if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. `nothing_was_sent` (from 1.6.0 on) is true if it was refused before any request. |
| `Interrupted(interrupted)` | `key_or_create` stopped after its *Create*, which was done or may have been. A `kmipkit::client::Interrupted`: `left` is what is in the server, `during` what did not go well, `may_repeat` whether to call again, and `error` why. From 2.0.0 on. |

With the feature `tokio`, each has its `_async`.

```bash
cargo run -p kmipkit-agility --example policy_migrate
```

What it prints against Eviden KMS 5.30.0:

```text
migrated: the new key is Active
the name leads to the new key: true
there is nothing more to migrate: true
the server needs the plaintext to come to the program
the letter is read with the new key: true
the two signatures: valid, valid
with one altered, refused: true
if one is enough: not valid, valid
```

<!-- example: crates/kmipkit-agility/examples/policy_migrate.rs -->
```rust
//! The policy changes, and the program follows it: a key of 128 bits is
//! replaced by one of 256, what it encrypted is encrypted again, and a
//! document gets two signatures, of two algorithms. It destroys at the end
//! only the keys it made.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_migrate
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, HashingAlgorithm, MaskGenerator,
    PaddingMethod,
};
use kmipkit::{Client, Error};
use kmipkit_agility::{
    Created, Encrypted, Guard, KeyError, Mode, Policy, ReencryptOptions, SignWith, VerifyOptions,
};

/// The policy, with the length of its data keys.
fn policy(length: u32) -> Result<Policy, kmipkit_agility::PolicyError> {
    Policy::from_yaml(&format!(
        "format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {length}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  archive-ed25519:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
"
    ))
}

fn main() -> ExitCode {
    let (before, after) = match (policy(128), policy(256)) {
        (Ok(before), Ok(after)) => (before, after),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(before, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let mut mine = Vec::new();
        let result = data(&guard, client, after, &mut mine)
            .and_then(|()| signatures(&guard, client, &mut mine));
        for key in &mine {
            common::retire(client, key);
        }
        result
    })
}

/// An *Active* key by recipe, noted in `mine`.
fn make(
    guard: &Guard,
    client: &mut Client,
    (recipe, name): (&str, &str),
    mine: &mut Vec<Identifier>,
) -> Result<Created, Error> {
    let made = guard.create_key(client, recipe, name)?;
    mine.push(made.unique_identifier.clone());
    mine.extend(made.public_key.clone());
    client.activate(&made.unique_identifier).send()?;
    if let Some(public) = &made.public_key {
        client.activate(public).send()?;
    }
    Ok(made)
}

fn data(
    guard: &Guard,
    client: &mut Client,
    after: Policy,
    mine: &mut Vec<Identifier>,
) -> Result<(), Error> {
    let name = common::unique_name("archive");
    let old = make(guard, client, ("archive-dek", &name), mine)?;
    let letter = b"letter 1: dear all";
    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(96),  // in bits
        tag_length: Some(16), // in bytes: GCM needs both
        ..CryptographicParameters::default()
    };
    // To encrypt, the server makes the IV, and returns it.
    let random_iv = CryptographicParameters {
        random_iv: Some(true),
        ..gcm.clone()
    };
    let answer = client
        .encrypt(&old.unique_identifier, &letter[..])
        .parameters(random_iv.clone())
        .additional_data(&b"shelf 7"[..])
        .send()?;
    // What the program keeps: all that Decrypt needs.
    let kept = Encrypted::try_from(answer)?
        .additional_data(&b"shelf 7"[..])
        .parameters(gcm.clone());

    // The policy asks for 256 bits from now on.
    guard.set_policy(after);
    if let Some(migrated) = guard.migrate(client, "archive-dek", &name)? {
        mine.push(migrated.created.unique_identifier.clone());
        let state = migrated.state.map_or("not known", Enumeration::name);
        println!("migrated: the new key is {state}");
        // The new key was made all the same: with a problem that the name
        // did not move, migrate again goes on with it.
        for problem in &migrated.problems {
            println!("problem: {:?}: {problem}", problem.kind);
        }
        let in_use = guard.key(client, &name)?;
        println!(
            "the name leads to the new key: {}",
            in_use == migrated.created.unique_identifier
        );
    }
    let again = guard.migrate(client, "archive-dek", &name)?;
    println!("there is nothing more to migrate: {}", again.is_none());

    // First without the plaintext leaving the server; if it cannot, this
    // program accepts that it comes and goes back.
    let options = ReencryptOptions::default().parameters(random_iv);
    let moved = match guard.reencrypt(client, "archive-dek", &name, &kept, &options) {
        Err(KeyError::PlaintextNeeded(_)) => {
            println!("the server needs the plaintext to come to the program");
            let options = options.through_the_client(true);
            guard.reencrypt(client, "archive-dek", &name, &kept, &options)?
        }
        other => other?,
    };
    if let Some(moved) = moved {
        // Here a program stores `moved` whole, and only then drops `kept`.
        let mut decrypt = client
            .decrypt(&moved.unique_identifier, moved.data)
            .parameters(gcm)
            .additional_data(&b"shelf 7"[..]);
        if let (Some(iv), Some(tag)) = (moved.iv_counter_nonce, moved.authenticated_encryption_tag)
        {
            decrypt = decrypt.iv(iv).tag(tag);
        }
        let read = decrypt.send()?.data.unwrap_or_default();
        println!(
            "the letter is read with the new key: {}",
            read[..] == letter[..] && moved.unique_identifier != old.unique_identifier
        );
    }
    Ok(())
}

fn signatures(guard: &Guard, client: &mut Client, mine: &mut Vec<Identifier>) -> Result<(), Error> {
    let (rsa, ed25519) = (common::unique_name("rsa"), common::unique_name("ed25519"));
    make(guard, client, ("archive-rsa", &rsa), mine)?;
    make(guard, client, ("archive-ed25519", &ed25519), mine)?;
    // An RSA key has to be told how it signs; Ed25519 has one way.
    let pss = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
        padding_method: Some(PaddingMethod::Pss.into()),
        hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        salt_length: Some(32), // that of the digest
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
        ..CryptographicParameters::default()
    };
    let keys = [
        SignWith::new("archive-rsa", rsa).parameters(pss),
        SignWith::new("archive-ed25519", ed25519),
    ];
    let contract = b"contract 1";
    let mut signed = guard.sign_dual(client, &keys, contract)?;
    let both = VerifyOptions::default();
    let checks = guard.verify_dual(client, contract, &signed, both)?;
    println!("the two signatures: {}, {}", checks[0], checks[1]);

    // One that is not right is enough to refuse both, by default.
    signed[0].signature[0] ^= 1;
    let refused = guard.verify_dual(client, contract, &signed, both);
    println!(
        "with one altered, refused: {}",
        matches!(refused, Err(KeyError::NotVerified { .. }))
    );
    let one = both.one_is_enough(true);
    let checks = guard.verify_dual(client, contract, &signed, one)?;
    println!("if one is enough: {}, {}", checks[0], checks[1]);
    Ok(())
}
```

## With a pool, and with the asynchronous client

The hook is given to the builder, so every client of a pool, and the
asynchronous client, goes through the same guard:

<!-- example: crates/kmipkit-agility/examples/policy_async.rs -->
```rust
//! One guard for a pool of asynchronous clients: the hook is given to the
//! builder, so every client of the pool goes through the same policy, and
//! keys are made by recipe without blocking the thread.
//!
//! ```text
//! cargo run -p kmipkit-agility --features tokio --example policy_async
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::Error;
use kmipkit::aio::Pool;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, RevocationReasonCode};
use kmipkit_agility::{Guard, Mode, Policy};

const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

#[tokio::main]
async fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every client the pool opens asks this guard.
    let builder = common::builder().request_hook(guard.hook());
    match example(&guard, builder.pool_async(2)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

async fn example(
    guard: &Guard,
    pool: impl Future<Output = Result<Pool, Error>>,
) -> Result<(), Error> {
    let pool = pool.await?;
    let mut client = pool.acquire().await?;
    let name = format!("payments-{}", common::unique_name("async-dek"));
    let key = guard
        .create_key_async(&mut client, "payments-dek", &name)
        .await?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // Another client of the pool: the same policy refuses a DES key.
    let mut other = pool.acquire().await?;
    match other
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)?
        .send()
        .await
    {
        Err(Error::Refused(reason)) => println!("refused: {reason}"),
        Err(error) => eprintln!("error: {error}"),
        Ok(created) => eprintln!("the policy did not refuse {}", created.unique_identifier),
    }

    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.retire(&key.unique_identifier, reason).send().await?;
    Ok(())
}
```

**A future that is dropped** (`tokio::time::timeout`, `select!`) stops where it
was, as any of Rust, and gives nothing. `guard.on_new_key(function)` (from 1.5.0 on)
tells which key a rotation or a migration had made: the function is called with the
name and the new key as soon as the answer of the server is read, before the rest of
the task.

<!-- Not compiled here, for want of the types of kmipkit-agility: the documentation of `Guard::on_new_key` has it, compiled. -->
```rust,ignore
let made = Arc::new(Mutex::new(None));
let place = Arc::clone(&made);
guard.on_new_key(move |_name, key| *place.lock().unwrap() = Some(key.clone()));

let rotation = guard.rotate_async(&mut client, "payments-dek", "payments", RotateOptions::default());
if tokio::time::timeout(Duration::from_secs(5), rotation).await.is_err() {
    match made.lock().unwrap().take() {
        Some(key) => println!("the server made {}; the rest is to be done", key.unique_identifier),
        None => println!("no answer: look for the key by its name"),
    }
}
```

**If it was dropped before that answer was read, nobody can know**: the server may
have made the key. Look for it by its name:

- After a rotation, `guard.key_async` gives the key with the name if it is *Active*. If the
  server left it *Pre-Active*, the error has its identifier.
- After a migration, call `migrate_async` again: it finds the key and goes on with it.
- After `create_key_async`, *Locate* the name. It gives the key as soon as it has the
  answer, so it needs no function.
- After `renew_certificate_async`, call it again: it finds the new certificate.

In the other languages a task that makes a key or a certificate, if it
is cancelled, waits for the request under way and tells it. For the same here, do the task in one of its
own, `tokio::spawn`, and give the limit of time to the wait for its
`JoinHandle`, by reference: the task goes on to its end, and its handle still
has the answer. The timeouts of the client limit each request.

## Policies kept outside the program: the store

A `Store` reads policies from a `Source`, keeps them up to date and puts
each new version in force in the guards it gives
([how it works](../agility.md#where-policies-are-kept-the-store)):

| Item | What it is |
|---|---|
| `Source::folder(path)` | Every policy of the folder: each `*.yaml` or `*.yml` file, whatever it is called, is the policy its `name:` says. Two files with one name are an error. |
| `Source::kmip(connect, names)` | The policies `names` (`["base", "payments"]`), each the *Opaque Object* of that name on a KMIP server: a KMS knows nothing of who follows what, so the program names them (at least one: with none, the first guard fails). `connect` is a function that makes the store's client, `Fn() -> Result<Client, Error>`: it is called the first time, and again after a failure. A connection the server closed while it was idle is opened again at once, before the policies are said to be unavailable. |
| `Source::central(connect)` | A [central server](#a-central-server): every policy it gives the program (what its line of [`clients.yaml`](../agility/clients-format.md) names; the *Opaque Objects* its *Locate* finds), read as `Source::kmip` reads; after the first guard, on a connection of its own, the store listens to what the server pushes, and reads its set again each time that connection comes back. |
| `Store::builder(source)` | A `StoreBuilder`, then `.build()`. It reads nothing yet. |
| `.every(interval)` | Refreshes every `interval`, at least `SHORTEST_INTERVAL` (10 ms), on a thread of the store's own (`kmipkit-agility-store`). Without it, or with zero, there is no thread, and the program calls `store.refresh()`. |
| `.floor(policy)` | A local policy whose rules come first in every policy of the store (`Policy::under`): none from outside can lower it. Its rules are named `floor/<rule>`. |
| `.signed_by(trusted_key)` | Accepts only policies signed with the private key of `trusted_key`, or of another key given the same way: a version not signed by one is invalid. Without it, no signature is asked for. |
| `.reconnect_between(shortest, longest)` | For `Source::central`: the waits before opening a lost connection again, doubling from `shortest` to `longest`, each less a random part of up to half. `RECONNECT_BETWEEN` by default, and with zero: 1 second to 5 minutes. |
| `.when_unavailable(WhenUnavailable::Refuse)` | When a policy cannot be had, every request of its guards in `Mode::Enforce` is refused, and in `Mode::Warn` reported and sent (a `Finding` of kind `FindingKind::Unavailable`) until it is back. The default, `WhenUnavailable::KeepLast`, keeps the last valid one in force. |
| `store.guard(mode)` | A `Guard` that applies every policy of the store at once. The first one reads them all, and fails with `StoreError::Unavailable(why)` or `StoreError::Invalid(error)` if one cannot be had or put in force: a program does not start with part of its policies; the next ones get the policies in force. Each guard has its own mode, and is kept up to date while the program holds it or a clone of it: ask once, then clone. `set_policy` on a store's guard holds until the store's next change. |
| `store.policies()` | Every policy the store holds, deprecated ones too: `StoredPolicy`, with `policy` (`name()`, `serial()`, `deprecated()`) and `fingerprint`. |
| `store.refresh()` | Reads the source again, and returns the `Change`s: what changed, not what did not. |
| `store.on_change(function)` | Calls `function` with every `Change`: `policy`, `kind` and `message`. The kinds: `Applied` (a new version in force), `Invalid` (a version not put in force; the previous one stays; or, with `policy` empty, a file of the folder whose policy cannot be known), `Deprecated` (a new version says `deprecated: true`, and the policy is no longer applied), `Withdrawn` (a central server no longer gives the policy; from a folder, a file removed is `Invalid` and the policy stays), `Kept` (the server no longer gives it, and it stays in force: with signatures, or because the others do not go together without it), `Unavailable` and `Available` (the source cannot be read, and can again). On the thread that read the policy (the store's, or the program's in `refresh` and in the first `guard` of a policy), with no lock of the store held; when the program refreshes while the thread does, the two may tell in either order. A function that panics is logged at `error`, `a listener of changes failed; the store goes on`. `store.clear_listener()` takes it away. |

`store.close()` stops its thread, once a refresh in progress ends; its guards keep
the policy they have. A listener of the store may close it: nothing is waited for
there, and it is told no more, not even the rest of the changes of that refresh. A store that is dropped goes on while one of its guards, a clone of it or
its hook is in use, and ends with the last of them. The client `Source::kmip` makes must not
have the store's guards as its hook.
What the store does is logged under `kmipkit::agility` too: versions
applied and policies available again at `info`, invalid versions,
policies unavailable and signed policies whose serials are not remembered at
`warn`.

### From a folder, while the program runs

The policy is a file; a new version, written to another file and renamed
over it, is in force within the interval, and a version with a mistake is
reported while the previous one stays:

```bash
cargo run -p kmipkit-agility --example policy_store
```

What it prints against the test server:

```text
made fake-1 as the recipe payments-dek says
the store put a new version of "payments" in force
refused, as the new version says: policy "payments", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
the store says of "payments": not a valid policy: line 46, column 23: rules[0].deny: "Rc4" is not a value of Cryptographic Algorithm: the names are the specification's; the previous one stays in force
made fake-2 as the recipe payments-dek says
```

<!-- example: crates/kmipkit-agility/examples/policy_store.rs -->
```rust
//! Keep a policy in a folder and change it while the program runs: a store
//! reads it, checks it every 100 milliseconds, and puts each valid new
//! version in force; an invalid one is reported and the previous one stays.
//! The program never reads the policy itself.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_store
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, Error};
use kmipkit_agility::{Change, ChangeKind, Guard, Mode, Source, Store};

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    // The folder the policies are kept in; a real program is given one.
    let folder = std::env::temp_dir().join(common::unique_name("policies"));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    common::replace(folder, "payments.yaml", PAYMENTS)?;

    // 1. A store that checks the folder every 100 milliseconds, on a
    //    thread of its own, and a guard that applies every policy in it.
    let store = Store::builder(Source::folder(folder))
        .every(Duration::from_millis(100))
        .build();
    let guard = store.guard(Mode::Enforce)?;
    // What the store does from now on: a real program logs it (the store
    // logs it too, under the target "kmipkit::agility").
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = told.send(change.clone());
    });
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    make(&guard, &mut client)?;

    // 2. A new version, which also refuses ChaCha20: in force within 100
    //    milliseconds, and the program has not changed.
    common::replace(
        folder,
        "payments.yaml",
        &PAYMENTS.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"),
    )?;
    wait(&changes)?;
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256, KeyPurpose::Encrypt)?
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => println!("refused, as the new version says: {reason}"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("the new version did not refuse ChaCha20".into());
        }
    }

    // 3. A version with a mistake: reported, and the previous one stays.
    common::replace(
        folder,
        "payments.yaml",
        &PAYMENTS.replace("[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"),
    )?;
    wait(&changes)?;
    make(&guard, &mut client)?;
    Ok(())
}

/// Makes a key as the recipe "payments-dek" of the version in force says,
/// and removes it.
fn make(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(client, "payments-dek", &name)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(client, &key.unique_identifier);
    Ok(())
}

/// Waits for the store to tell what it did with the new version.
fn wait(changes: &Receiver<Change>) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    match change.kind {
        ChangeKind::Applied => println!(
            "the store put a new version of {:?} in force",
            change.policy
        ),
        _ => println!("the store says of {:?}: {}", change.policy, change.message),
    }
    Ok(())
}
```

### From a KMIP server, and replacing it

The policy is an *Opaque Object* on the server, here the KMS the keys are
made in. The program registers it, as whoever administers the policies
would, and replaces it: the old object removed, then a new one of the same
name added, since names are unique on a server. The store refreshes when
the program says. Before an object is removed, its *Name* is read back, so
that nothing of someone else's is removed:

```bash
cargo run -p kmipkit-agility --example policy_from_kmip
```

What it prints against Eviden KMS 5.30.0 (the identifiers and the name
change with each run):

```text
the store read the policy from the object 5ff6ce53-aedd-4c72-b852-170addffeefd
made b1394217-89fc-41aa-aba1-d7b9659f453c as the recipe payments-dek says
the store says of the policy: Applied
refused, as the new version says: policy "kmipkit-example-policy-1042841", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
```

<!-- example: crates/kmipkit-agility/examples/policy_from_kmip.rs -->
```rust
//! Keep a policy on a KMIP server, as an *Opaque Object* found by its name,
//! and replace it: the store reads it from there, and puts the new object in
//! force at its next refresh. The program never reads the policy itself.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_from_kmip
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::client::UnreadableAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, Tag};
use kmipkit::{Client, Error};
use kmipkit_agility::{Mode, Source, Store};

/// The sample policy, whose name is changed to the object's.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

/// The *Opaque Data Type* the policies are kept with: the specification
/// defines none, so one of the extension range.
const POLICY_DATA_TYPE: u32 = 0x8000_0001;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // The client that keeps the policies on the server: in a real
    // deployment, whoever administers them.
    // An attribute it cannot read is kept as it came, so that the Name of
    // an object can be checked on any server before it is removed.
    let mut admin = common::builder()
        .unreadable_attributes(UnreadableAttributes::Keep)
        .connect()?;
    // The policy's name is the object's: unique to this run here.
    let name = common::unique_name("policy");
    // The objects of this run on the server, removed at the end.
    let mut kept = Vec::new();
    let outcome = example(&mut admin, &name, &mut kept);
    for id in &kept {
        retire_policy(&mut admin, id, &name);
    }
    outcome
}

fn example(
    admin: &mut Client,
    name: &str,
    kept: &mut Vec<Identifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    let first = PAYMENTS.replace("name: payments", &format!("name: {name}"));
    let v1 = publish(admin, name, &first)?;
    kept.push(v1.clone());

    // 1. A store that reads from the server, with a client of its own; and
    //    a guard of the policy, named as the object. Without `every`, the
    //    program says when to refresh.
    let store = Store::builder(Source::kmip(|| common::builder().connect(), [name])).build();
    let guard = store.guard(Mode::Enforce)?;
    println!("the store read the policy from the object {v1}");
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let dek = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &dek)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(&mut client, &key.unique_identifier);

    // 2. The new version, which also refuses ChaCha20. Names are unique on
    //    a server, so the old object is removed first, then the new one
    //    added. A refresh in between finds no policy, and keeps the version
    //    in force (or refuses, with WhenUnavailable::Refuse) until the next.
    let second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    retire_policy(admin, &v1, name);
    kept.retain(|id| *id != v1);
    kept.push(publish(admin, name, &second)?);
    for change in store.refresh() {
        println!("the store says of the policy: {:?}", change.kind);
    }
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256, KeyPurpose::Encrypt)?
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => {
            println!("refused, as the new version says: {reason}");
            Ok(())
        }
        Err(other) => Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            Err("the new version did not refuse ChaCha20".into())
        }
    }
}

/// Keeps `text` on the server as an *Opaque Object* named `name`.
fn publish(admin: &mut Client, name: &str, text: &str) -> Result<Identifier, Error> {
    let object = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: POLICY_DATA_TYPE,
        opaque_data_value: text.as_bytes().to_vec().into(),
    });
    Ok(admin.register(object).name(name).send()?.unique_identifier)
}

/// Removes the object `id`, once its *Get Attributes* says it is named
/// `name`: never an object of someone else's.
fn retire_policy(admin: &mut Client, id: &Identifier, name: &str) {
    let named = admin
        .get_attributes(id)
        .attribute(Tag::Name)
        .send()
        .map(|response| {
            response
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, Attribute::Name(named) if named.value == name))
        });
    match named {
        Ok(true) => common::retire(admin, id),
        Ok(false) => eprintln!("{id} is not named {name:?}: left as it is"),
        Err(error) => eprintln!("could not read the name of {id}: {error}"),
    }
}
```

## Signed policies

Optional, and off by default: a store given a trusted key accepts only
policies signed with its private key
([the format of the signature](../agility/policy-format.md#signed-policies)).

| Item | What it is |
|---|---|
| `TrustedKey::from_pem(pem)` | A public key (`-----BEGIN PUBLIC KEY-----`) whose signatures are accepted: any key OpenSSL verifies with (Ed25519, Ed448, ML-DSA, SLH-DSA, RSA, RSA-PSS, ECDSA, DSA, SM2). Fails with `SignatureError` for a key that cannot verify (X25519, ML-KEM...). |
| `SigningKey::from_pem(pem)` | A private key (`-----BEGIN PRIVATE KEY-----`) that signs, for whoever administers the policies. Not encrypted: an encrypted one is refused, without asking for a password. |
| `signing_key.sign(text)` | `text` with its signature as the last line (`SIGNATURE_PREFIX` and the signature in base64; `sha256:` before it for a key that signs a digest); a signature it had, and blank lines at the end, are dropped, and lines keep their ending (`\r\n` if the text has any). |
| `signing_key.sign_with(text, Some("sha384"))` | The same with another digest, by the name OpenSSL knows it by ([which ones](../agility/policy-format.md#signed-policies)), for a key that signs a digest; `None` for one that signs the text itself. |
| `Policy::from_signed_yaml(text, &keys)` | Reads a signed policy without a store: what is checked is what was signed. Fails with `PolicyError::Invalid` if it is not signed by one of `keys`. |
| `Store::builder(source).signed_by(key)` | The store asks every policy for a signature of `key` (or of another key given), and takes a new version only if its `serial` is higher than the one in force. |
| `.remember_serials(path)` | With `signed_by`: keeps the highest serial taken of each policy, of [each key that signed it](../agility/policy-format.md#signed-policies), and the content of that version, in the JSON file at `path`, written whole (to a file beside it, then renamed) each time a serial rises, before the version is put in force: while it cannot be written, the versions in force stay and the policies are `Unavailable`. A program that starts again takes only the version it had, or a later one, and its first guard fails with `StoreError::Unavailable` if a policy it applied, not deprecated, is no longer given. The file says whether each was deprecated. A missing file is a first start; one that cannot be read, or written the first time, makes the first guard fail with `StoreError::Unavailable`. From 1.6.0 on the processes of one program may share the file: each keeps the higher serials of the others, and they take turns with `<path>.lock`. Two programs need two files. Off by default; with `signed_by` and without it, a line at `warn` says so. |
| `policy.serial()` | The policy's `serial`, 0 if it has none. |

A version changed without the private key is refused and the signed one
stays; a new version, with a higher `serial`, signed, is put in force; the
first version put back, signed as it was, is refused for its serial:

```bash
cargo run -p kmipkit-agility --example policy_signed
```

What it prints against the test server:

```text
made fake-1 as the signed recipe says
the store says: not a valid policy: the signature is not one of a trusted key, or the policy changed after it was signed; the previous one stays in force
AES-128 is still refused
the store says of the new signed version: Applied
the store says of the older signed version: not a valid policy: serial: serial 1 is not above 2, the serial of the version in force: a signed policy is replaced only by a later one; the previous one stays in force
```

<!-- example: crates/kmipkit-agility/examples/policy_signed.rs -->
```rust
//! Accept only policies signed by whoever administers them: a store given a
//! public key refuses a version that is not signed with its private key, or
//! that was changed after it was signed, or that is older than the one in
//! force, and keeps the previous one.
//!
//! The keys are made here, in memory; a real program reads the public key
//! from a file, and only whoever signs the policies has the private one.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_signed
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;

use kmipkit::Error;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit_agility::{ChangeKind, Mode, SigningKey, Source, Store, TrustedKey};
use openssl::pkey::PKey;

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    let folder = std::env::temp_dir().join(common::unique_name("signed"));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;

    // 1. An Ed25519 key pair: the private key signs, the public key is what
    //    the program trusts. ML-DSA, ECDSA and RSA keys work the same way.
    let pair = PKey::generate_ed25519()?;
    let signing = SigningKey::from_pem(&pair.private_key_to_pem_pkcs8()?)?;
    let trusted = TrustedKey::from_pem(&pair.public_key_to_pem()?)?;

    // 2. The policy, signed: its last line is the signature.
    common::replace(folder, "payments.yaml", &signing.sign(PAYMENTS)?)?;
    let store = Store::builder(Source::folder(folder))
        .signed_by(trusted)
        .build();
    let guard = store.guard(Mode::Enforce)?;
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &name)?;
    println!("made {} as the signed recipe says", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);

    // 3. Someone changes the file without the private key, to let 128-bit
    //    AES keys in: refused, and the signed version stays.
    let signed = std::fs::read_to_string(folder.join("payments.yaml"))?;
    common::replace(
        folder,
        "payments.yaml",
        &signed.replace("at_least: 256", "at_least: 128"),
    )?;
    let changes = store.refresh();
    let [change] = &changes[..] else {
        return Err(format!("the store said {changes:?} of the change").into());
    };
    if change.kind != ChangeKind::Invalid {
        return Err("an unsigned change was put in force".into());
    }
    println!("the store says: {}", change.message);
    match client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 128, KeyPurpose::Encrypt)?
        .name(common::unique_name("aes-128"))
        .send()
    {
        Err(Error::Refused(_)) => println!("AES-128 is still refused"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("an unsigned change was put in force".into());
        }
    }

    // 4. A new version, with a higher serial, signed with the private key:
    //    put in force. A signed version is replaced only by a later one.
    let next = PAYMENTS
        .replace("serial: 1", "serial: 2")
        .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    common::replace(folder, "payments.yaml", &signing.sign(&next)?)?;
    for change in store.refresh() {
        println!(
            "the store says of the new signed version: {:?}",
            change.kind
        );
    }

    // 5. The first version again, as whoever took the folder over would put
    //    it back: its signature is good, its serial is not higher. Refused.
    common::replace(folder, "payments.yaml", &signing.sign(PAYMENTS)?)?;
    for change in store.refresh() {
        println!(
            "the store says of the older signed version: {}",
            change.message
        );
    }
    Ok(())
}
```

## A central server

`CentralServer` is [the central server of policies](../agility/central-server.md)
inside a Rust program; the program `kmipkit-agility-server` is the same
with its settings on the command line. A store listens to it with
`Source::central`.

| Item | What it is |
|---|---|
| `CentralServer::builder(folder, listener)` | A `CentralBuilder`: the policies in `folder` (every `*.yaml` and `*.yml` file, each named by its `name:`), and how to listen, a `kmipkit::transport::listener::ListenerConfig` with the server's certificate (`identity_files`) and the authority of the programs' certificates (`ca_file`); one that accepts anyone (`insecure_accept_anyone`) is refused at `start`. Its [other settings](server-requests.md#what-the-listener-accepts) hold here too: the oldest TLS accepted (`minimum_version`), the cipher suites (`cipher_list`, `cipher_suites`) and how long a whole message may take (`message_timeout`). |
| `.clients(path)` | The assignments ([`clients.yaml`](../agility/clients-format.md)): which policies each program is given, by the Common Name of its certificate. `CLIENTS_FILE` in the folder by default. Required. |
| `.address(address)` | Where to listen: `0.0.0.0:5696` by default; port 0 for any free one. |
| `.every(interval)` | How often the folder is read: `DEFAULT_EVERY`, 1 second, by default. |
| `.ping_every(interval)` | How often each store that listens is asked (*Query*) whether it is there, when nothing else was sent: `DEFAULT_PING`, 10 seconds, by default. Keep it well under the stores' client timeout (30 seconds by default). |
| `.signed_by(trusted_key)` | Publishes only policies signed by `trusted_key` (or another key given the same way). The stores check signatures themselves. |
| `.handshakes(number)` | How many TLS handshakes are made at once, each on a thread of its own: `DEFAULT_HANDSHAKES`, 64, by default. A connection past it is closed at once. |
| `.handshakes_per_address(number)` | How many of them from one address: `DEFAULT_HANDSHAKES_PER_ADDRESS`, 8, by default. Of IPv6, one address is its network of 64 bits. |
| `.handshake_timeout(duration)` | How long a whole TLS handshake may take, however its bytes are spread: `DEFAULT_HANDSHAKE_TIMEOUT`, 5 seconds, by default. It is the listener's `handshake_timeout`. |
| `.state(path)` | The server's own folder ([what it keeps](../agility/central-server.md#what-the-server-keeps)): `history/`, `journal.jsonl` and `STATUS_FILE` (`status.json`). `STATE_FOLDER` (`.state`) in the folder of the policies by default. It must be writable, or `start` fails with `Configuration`. |
| `.max_connections(number)` | How many connections are kept open at once: `DEFAULT_MAX_CONNECTIONS`, 2048, by default. Past it, new ones wait. |
| `.max_connections_per_client(number)` | How many of them of one client, told by the Common Name of its certificate: `DEFAULT_MAX_CONNECTIONS_PER_CLIENT`, 256, by default. Past it, a new one is closed. The copies of a program that share a certificate are one client. From 1.6.0 on. |
| `.start()` | Reads the folder and the assignments, listens, and serves on threads of its own; fails with a `kmipkit::transport::Error`: `Configuration` if the assignments are missing or invalid (it says the shortest that would do), or the listener accepts anyone, or if it cannot listen or read its certificates. |
| `server.local_addr()` | The address it listens on, with the port given. |
| `server.policies()` | The policies it gives: each name, and the *Unique Identifier* of its version (`payments-26cb2313bcb69d98`). |
| `server.refresh()` | Reads the folder and the assignments now, sends what changed (*Put*) and tells what is no longer given (*Notify*), and returns the names of the policies with a new version. |
| `server.clients()` | A `ClientReport` for each connection, open or among the `ENDED_KEPT` (256) kept of those that ended: `number`, `identity` (the subject of the certificate), `address`, `connected`, `listening`, `policies` (what its line of the assignments gives it; `None` if no line matched, and it was refused), and `deliveries`: for each policy, the `Delivery` of the version last sent (`policy`, `object`) and the `Answer`: `Applied`, `Refused(why)`, `Failed(why)` or `Kept(why)` (told the policy is no longer given, the store keeps it: signatures). `ClientReport::to_json` is the JSON the C library gives. `identity` and each `why` are texts of that client, not of the server: do not trust them, and escape their control characters before a terminal or a log sees them (`{why:?}` does). |
| `server.status()` | What it knows now, as its `status.json` says it: a `Status` with `policies` (`PolicyStatus`: `name`, `version`, `serial`, `deprecated`, `since`), `clients` (`ClientStatus`, for each program that listens or was refused: `number`, `identity`, `cn`, `line` of `clients.yaml`, `connected`, `since`, and each policy given with its `PolicyState`: `Applied`, `Deprecated`, `Refused(why)`, `Kept(why)` or `Pending`), `problems`, and `written`, when it was written, in seconds since 1970 (from 1.6.0 on; `None` in the file of an older server). `status.has_trouble()`: something was refused or is wrong, or it was written over 60 seconds ago: the server writes its file every 10. `Status::to_json` and `Status::from_json` write and read the file; its `Display` is what `kmipkit-agility-server status` shows. Its `identity`, `cn` and `why` are texts of the clients too. |
| `server.check(policy, cn, wait)` | Asks the programs whose Common Name matches `cn` whether their KMSs can make the keys of `policy`, a text ([below](#whether-a-kms-can-make-the-keys)). |
| `server.stop()` | Stops listening, releasing the port, and reading the folder; closes the connections that listen, and the others at their next request. Dropping it does the same. |

**Zero is the default** of each of these times and numbers, as in the other
languages, and as if the method was not called. An interval above zero and
under `SHORTEST_INTERVAL` (10 ms) is that one. Before 1.3.0, zero was the
smallest value there is.

The rest of the listener is in the `ListenerConfig` the server is given: how
long to wait for each read and write (`timeout`) and for a connection
(`accept_timeout`), how long a whole message may take (`message_timeout`), and
the largest message and the deepest nesting accepted (`limits`)
([the settings of a listener](../configuration.md#listeners)); and whom it lets in:
the revocation lists (`crl_file`, `crl_pem`) and the names of the certificates
(`server_name`). A listener that says no `limits` has those of a central server, from
1.6.0 on: 2 MiB (`DEFAULT_MAX_MESSAGE_SIZE`), 64 levels and 16,384 items.

What it does is logged under `kmipkit::agility`: versions published at
`info`, files left out and versions refused at `warn`.

What an administrator does by hand, the commands of the program do, and
these functions too:

| Item | What it is |
|---|---|
| `kmipkit_agility::validate(folder, clients, trusted, state)` | Checks a folder as the server would publish it, without the network: each file (and its signature if `trusted` keys are given), two files with one name, the assignments (`clients`: the folder's `clients.yaml` if `None`) and each set of policies they give, and, with the server's `state` folder, that no serial goes down. Returns one line per mistake, as a compiler writes them; none if the folder can be published. It writes nothing. |
| `kmipkit_agility::deprecate(folder, name, signing)` | Writes a new version of the policy `name`'s file: `serial` raised by one, `deprecated: true`; its rules and recipes stay. A signed file is signed again with `signing` (a `SigningKey`), which it then needs, and which must be the key that signed it: with `signing`, a file not signed by it, or changed since, is refused. So is a version older than the one published last, as the journal of the server in `STATE_FOLDER` of `folder` says, if it is there. Returns the file written. |
| `kmipkit_agility::restore(folder, name, signing)` | The same, taking `deprecated` away. |

The example deprecates the policy of a central server, sees the store stop
applying it, shows the server's status, and restores it:

<!-- example: crates/kmipkit-agility/examples/policy_deprecate.rs -->
```rust
//! Deprecating a policy, and restoring it: whoever administers the
//! central server writes a new version that says `deprecated: true`
//! (`kmipkit_agility::deprecate`, or `kmipkit-agility-server deprecate`);
//! the program stops applying it, its recipes are gone, and the server's
//! status says where the program stands. Nothing is deleted:
//! `restore` brings it back as it was.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_deprecate
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use kmipkit_agility::{CentralServer, Change, ChangeKind};

const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    central::in_folder("deprecate", run)
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("payments.yaml"), PAYMENTS)?;
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;
    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .every(Duration::from_millis(200))
        .start()?;
    let port = server.local_addr().port();
    let (_store, guard, changes) = central::listen(port)?;
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let key = guard.create_key(&mut client, "payments-dek", &common::unique_name("dek"))?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(&mut client, &key.unique_identifier);

    // Deprecated: a new version of the file, serial raised, with
    // deprecated: true; its rules and recipes stay in it.
    let written = kmipkit_agility::deprecate(folder, "payments", None)?;
    println!("{}: deprecated", written.display());
    expect(&changes, ChangeKind::Deprecated)?;
    match guard.create_key(&mut client, "payments-dek", &common::unique_name("dek")) {
        Err(kmipkit::Error::Refused(why)) => println!("refused: {why}"),
        Err(other) => return Err(other.into()),
        Ok(made) => {
            common::retire(&mut client, &made.unique_identifier);
            return Err("a recipe of a deprecated policy was used".into());
        }
    }
    std::thread::sleep(Duration::from_millis(500));
    print!("{}", server.status());

    // Restored: the next version, as it was.
    kmipkit_agility::restore(folder, "payments", None)?;
    expect(&changes, ChangeKind::Applied)?;
    let key = guard.create_key(&mut client, "payments-dek", &common::unique_name("dek"))?;
    println!("made {} again", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);
    Ok(())
}

/// Waits for the store to tell a change of `kind`.
fn expect(changes: &Receiver<Change>, kind: ChangeKind) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    println!("the store: {:?} {:?}", change.policy, change.kind);
    if change.kind != kind {
        return Err(format!("expected {kind:?}: {}", change.message).into());
    }
    Ok(())
}
```

The program starts a central server on a free port, with the certificate of
`CENTRAL_CERT` and `CENTRAL_KEY`, and a store that listens to it; the keys
are made on the KMS of `KMIP_HOST`. A new version written in the server's
folder is pushed and put in force, and the server keeps the program's
answer:

<!-- example: crates/kmipkit-agility/examples/policy_central.rs -->
```rust
//! A central server of policies and a program that listens to it: the
//! server reads the policies from a folder of its own and pushes each new
//! version to the program, which puts it in force and answers; the server
//! keeps the answer. The keys are still made on the KMS, as the policy says.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_central
//! ```
//!
//! Besides the variables of every example (`KMIP_HOST`, `KMIP_CA`,
//! `KMIP_CERT`, `KMIP_KEY`...), for the KMS: `CENTRAL_CERT` and
//! `CENTRAL_KEY`, the central server's certificate for `localhost` and its
//! key, signed by the authority of `KMIP_CA`, which also signed the
//! program's certificate (`KMIP_CERT`). The test server's folder has them
//! all: `server.pem`, `server.key`, `ca.pem`, `client.pem`, `client.key`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use kmipkit::Error;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit_agility::{Answer, CentralServer, Change, ChangeKind};

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    central::in_folder("central", run)
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    common::replace(folder, "payments.yaml", PAYMENTS)?;
    // Which policies each program is given, by the Common Name of its
    // certificate: here, every program is given payments.
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;

    // 1. The central server: its certificate, the authority the programs'
    //    certificates are signed by, and its folder. It reads the folder
    //    every second; port 0 is any free port.
    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .start()?;
    let port = server.local_addr().port();
    println!("the central server listens on port {port}");

    // 2. The program: a store of the central server, which reads each
    //    policy from it and listens to what it pushes, on a connection of
    //    its own (central/mod.rs). The store is kept while the program
    //    runs: dropped, it stops listening.
    let (_store, guard, changes) = central::listen(port)?;
    // The client of the KMS, which the policy guards.
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &name)?;
    println!("made {} as the recipe says", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);

    // 3. Whoever administers the policies writes a new version, which
    //    also refuses ChaCha20, in the server's folder. The server reads
    //    it within a second and pushes it; the program has not changed.
    let next = PAYMENTS
        .replace("serial: 1", "serial: 2")
        .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    common::replace(folder, "payments.yaml", &next)?;
    wait(&changes)?;
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256, KeyPurpose::Encrypt)?
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => println!("refused, as the new version says: {reason}"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("the new version did not refuse ChaCha20".into());
        }
    }

    // 4. What the server knows of the program: who it is, and what it
    //    answered for the version it was sent.
    let version = server
        .policies()
        .into_iter()
        .find(|(policy, _)| policy == "payments")
        .map(|(_, id)| id)
        .ok_or("the server gives no policy payments")?;
    for _ in 0..100 {
        for report in server.clients() {
            if let Some(delivery) = report
                .deliveries
                .iter()
                .find(|delivery| delivery.object == version)
            {
                println!(
                    "the server: {} answered {:?} for {}",
                    report.identity, delivery.answer, delivery.object
                );
                return match delivery.answer {
                    Answer::Applied => Ok(()),
                    _ => Err("the program did not put the version in force".into()),
                };
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the server has no answer of the program".into())
}

/// Waits for the store to tell what it did with the version pushed.
fn wait(changes: &Receiver<Change>) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    match change.kind {
        ChangeKind::Applied => println!(
            "the server pushed a new version of {:?}, now in force",
            change.policy
        ),
        _ => return Err(format!("the store says: {}", change.message).into()),
    }
    Ok(())
}
```

What it prints:

```text
the central server listens on port 40059
made 72eb4179-d41d-4844-9739-beecfcc9fc6c as the recipe says
the server pushed a new version of "payments", now in force
refused, as the new version says: policy "payments", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
the server: O=KMIPKit verification, CN=kmipkit answered Applied for payments-f885bf66466669c9
```

Which policies each program is given is the server's `clients.yaml`
([its format](../agility/clients-format.md)), by the Common Name of each
program's certificate. The program below starts a server whose
assignments give every program `payments`, then also `orders`, then
`payments` alone again: the second is sent to the store (*Put*), and then
taken away (*Notify*, and the store reads its set again):

<!-- example: crates/kmipkit-agility/examples/policy_targeting.rs -->
```rust
//! Which policies each program is given: the central server's
//! `clients.yaml`, by the Common Name of each program's certificate. A
//! policy given to the program reaches it (*Put*), and one no longer given
//! is taken away (*Notify*, then the program reads its set again).
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_targeting
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use kmipkit_agility::{CentralServer, Change, ChangeKind};

/// The sample policy, and a second one.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");
const ORDERS: &str = "format: 1
name: orders
rules:
  - rule: no-rc4
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [RC4]
";

fn main() -> ExitCode {
    central::in_folder("targeting", run)
}

/// The assignments: the programs whose Common Name starts with `pay-`
/// are given `pay`; every other program, `others`. The first line that
/// matches decides.
fn assign(folder: &Path, pay: &str, others: &str) -> std::io::Result<()> {
    common::replace(
        folder,
        "clients.yaml",
        &format!(
            "format: 1\nclients:\n  - cn: pay-*\n    policies: [{pay}]\n  - cn: \"*\"\n    policies: [{others}]\n"
        ),
    )
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    common::replace(folder, "payments.yaml", PAYMENTS)?;
    common::replace(folder, "orders.yaml", ORDERS)?;
    assign(folder, "payments, orders", "payments")?;

    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .every(Duration::from_millis(200))
        .start()?;
    let port = server.local_addr().port();

    // The program: its certificate is that of KMIP_CERT, whose Common
    // Name does not start with pay-: it is given payments only.
    let (_store, guard, changes) = central::listen(port)?;
    println!("given: {:?}", names(&guard));
    central::wait_listening(&server)?;

    // Every program is given orders too: the server sends it.
    assign(folder, "payments, orders", "payments, orders")?;
    expect(&changes, ChangeKind::Applied)?;
    println!("given: {:?}", names(&guard));

    // And then no longer: the server tells the program, which reads its
    // set again, and stops applying it.
    assign(folder, "payments, orders", "payments")?;
    expect(&changes, ChangeKind::Withdrawn)?;
    println!("given: {:?}", names(&guard));
    Ok(())
}

fn names(guard: &kmipkit_agility::Guard) -> Vec<String> {
    guard
        .policies()
        .iter()
        .map(|policy| policy.name().to_string())
        .collect()
}

/// Waits for the store to tell a change of `kind`.
fn expect(changes: &Receiver<Change>, kind: ChangeKind) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    println!(
        "the store: {:?} {:?}: {}",
        change.policy, change.kind, change.message
    );
    if change.kind != kind {
        return Err(format!("expected {kind:?}").into());
    }
    Ok(())
}
```

What it prints:

```text
given: ["payments"]
the store: "orders" Applied: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: ["orders", "payments"]
the store: "orders" Withdrawn: no longer given; no longer applied
given: ["payments"]
```

The store's connection to the server is not waited for when the store is closed,
or dropped with no guard of it in use: from then on it refuses what the server sends, and the server
closes it at its next question.

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.check(&mut client)` | Checks the server of `client`. Returns a `KmsReport`, or the `Error` of the *Query*. |
| `policy.check_async(&mut client)` | The same with the asynchronous client (feature `tokio`). From 1.3.0 on. |
| `policy.check_answer(&answer, version)` | The same from the answer to a *Query* of `Policy::CHECK_ASKS` that the program sent itself. |
| `KmsReport` | What the server says it is (`vendor_identification`, `server_name`, `product_name`, `server_version`), the `version` of KMIP, `measured` (`MeasuredOn`: the `product` and the `version` whose verification it was compared with, or `None`) and `recipes`, in the policy's order. `to_json()`: the JSON [the C library gives](../c/agility.md#whether-a-kms-can-make-the-keys). |
| `RecipeCheck` | `recipe` (its name), `can` (`Capability::Yes`, `No` or `Unknown`) and `why`. |
| `store.check_with(name, connect)` | Lets a central server check the KMS that `connect` opens a connection to, under `name`. The same name again replaces it. `connect` is called for each check, on a thread of the store's: one that never returns leaves every later check without an answer, so give it a timeout (the client has one). |
| `server.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait` (an hour at most). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. Fails with a `PolicyError`, with the line and the column, if the policy is not valid. |
| `CheckAnswer` | `cn`, `connection` (its number in `server.clients()`) and `outcome`. `has_trouble()`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. `to_json()`: the JSON [the C library gives](../c/agility.md#whether-a-kms-can-make-the-keys). Its `Display` is what the command `check` shows. |
| `CheckOutcome` | `Checked(Vec<KmsCheck>)` (each connection registered: its `name`, and its `result`, a report or why there is none), `NoConnections`, `Invalid(why)`, `Unsupported`, `NotConnected`, `NoAnswer` or `Failed(why)` (it refused, its answer cannot be read, or it has no line in `clients.yaml` any more and was not asked). |
| `kmipkit_agility::check_with_server(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. Fails with a text: the policy is not valid, or no server answered. |

The example checks its own KMS, and then has a central server ask:

<!-- example: crates/kmipkit-agility/examples/policy_check.rs -->
```rust
//! Whether a KMS can make the keys of a policy, before the policy is
//! published: asked by the program of its own KMS, and by a central server
//! of the KMSs each program registered. The KMS is sent a *Query* and
//! nothing else, and no program applies the policy.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_check
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use kmipkit_agility::{CentralServer, Policy};

/// The policy in force, and the one its author thinks of publishing.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");
const NEXT: &str = "format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
";

fn main() -> ExitCode {
    central::in_folder("check", run)
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // Without a central server: the KMS of this program.
    let mut client = common::builder().connect()?;
    let report = Policy::from_yaml(NEXT)?.check(&mut client)?;
    for recipe in &report.recipes {
        println!("{}: {}, {}", recipe.recipe, recipe.can, recipe.why);
    }

    // A central server, and a program that listens to it and says which of
    // its KMSs may be checked: here two names for one KMS.
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("payments.yaml"), PAYMENTS)?;
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;
    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .start()?;
    let (store, guard, _changes) = central::listen(server.local_addr().port())?;
    for name in ["main", "backup"] {
        store.check_with(name, || common::builder().connect());
    }
    central::wait_listening(&server)?;

    // What `kmipkit-agility-server check` shows.
    for answer in server.check(NEXT, "*", Duration::from_secs(30))? {
        print!("{answer}");
        println!("trouble: {}", answer.has_trouble());
    }
    let in_force: Vec<String> = guard.policies().iter().map(|p| p.name().into()).collect();
    println!("in force: {in_force:?}");
    Ok(())
}
```

What it prints against Eviden KMS 5.31.0:

```text
next-dek: yes, verified on Cosmian KMS 5.31.0 over KMIP 2.1
next-legacy: no, Cosmian KMS 5.31.0 over KMIP 2.1 refused it when verified
next-signing: no, KMIP 2.1 does not have Cryptographic Algorithm ML-DSA-65: the library does not send it
kmipkit  connection 2
  main: Cosmian KMS 5.31.0, KMIP 2.1, compared with Cosmian KMS 5.31.0
    next-dek      yes      verified on Cosmian KMS 5.31.0 over KMIP 2.1
    next-legacy   no       Cosmian KMS 5.31.0 over KMIP 2.1 refused it when verified
    next-signing  no       KMIP 2.1 does not have Cryptographic Algorithm ML-DSA-65: the library does not send it
  backup: Cosmian KMS 5.31.0, KMIP 2.1, compared with Cosmian KMS 5.31.0
    next-dek      yes      verified on Cosmian KMS 5.31.0 over KMIP 2.1
    next-legacy   no       Cosmian KMS 5.31.0 over KMIP 2.1 refused it when verified
    next-signing  no       KMIP 2.1 does not have Cryptographic Algorithm ML-DSA-65: the library does not send it
trouble: true
in force: ["payments"]
```

`to_json()` of a `KmsReport`, of a `CheckAnswer`, of a `ClientReport`, of an `Inventory` and of a `CertificateInventory` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

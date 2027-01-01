# Every operation and its call

Part of the [Rust guide](../rust.md). Each KMIP operation is a method of
`Client` with the arguments that it always needs. The method returns a
`Call`: refine it with its methods, and `.send()?` sends it and returns the
response.

```rust
use kmipkit::protocol::operations::KeyPurpose;

let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()?;
println!("created {}", created.unique_identifier);
```

Each operation has a page, with a basic example, an advanced one, and the
fields of its request and its response. The tables below have them all, by
what they are for.

- **The response type** has the name of the operation (`CreateResponse` for
  *Create*), in `kmipkit::protocol::operations`.
- **A field that no method covers** is reached with
  `.with(|request| request.field = ...)` ([requests](requests.md)). Every
  shortcut and refinement is in [shortcuts](shortcuts.md).
- **Versions.** An operation that the KMIP version of the connection does not
  have is refused before anything is sent
  ([versioning.md](../versioning.md)). An operation that the server does not
  have is refused by the server.
- **The asynchronous client** (`kmipkit::aio::Client`) has the same methods.

<!-- generated: index -->

## Making and storing objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create](operations/create.md) | `client.create` | all | Makes a symmetric key, or a secret, on the server. |
| [Create Key Pair](operations/create-key-pair.md) | `client.create_key_pair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `client.register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `client.import` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
| [Derive Key](operations/derive-key.md) | `client.derive_key` | all | Makes a key or a secret from others the server has. |
| [Create Split Key](operations/create-split-key.md) | `client.create_split_key` | all | Makes a key in parts, or splits one the server has. |
| [Join Split Key](operations/join-split-key.md) | `client.join_split_key` | all | Rebuilds a key or a secret from its parts. |

## Reading and finding objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get](operations/get.md) | `client.get` | all | Returns an object, with its key, in the clear or wrapped. |
| [Export](operations/export.md) | `client.export` | all | Returns an object with all its attributes, to move it to another server. |
| [Locate](operations/locate.md) | `client.locate` | all | Finds the objects whose attributes match. |
| [Check](operations/check.md) | `client.check` | all | Asks whether an object may be used in a given way, without using it. |

## Life of an object

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Activate](operations/activate.md) | `client.activate` | all | Lets an object be used. |
| [Revoke](operations/revoke.md) | `client.revoke` | all | Takes an object out of use, with the reason. |
| [Deactivate](operations/deactivate.md) | `client.deactivate` | 3.0 | Ends the use of an object that is not compromised. |
| [Destroy](operations/destroy.md) | `client.destroy` | all | Destroys the key of an object; its attributes stay. |
| [Obliterate](operations/obliterate.md) | `client.obliterate` | 3.0 | Removes an object and everything the server knew of it. |
| [Archive](operations/archive.md) | `client.archive` | all | Tells the server that an object may be moved to slower storage. |
| [Recover](operations/recover.md) | `client.recover` | all | Brings an archived object back. |
| [Re-key](operations/re-key.md) | `client.re_key` | all | Replaces a symmetric key with a new one that has its attributes. |
| [Re-key Key Pair](operations/re-key-key-pair.md) | `client.re_key_key_pair` | all | Replaces a key pair with a new one that has its attributes. |
| [Obtain Lease](operations/obtain-lease.md) | `client.obtain_lease` | all | Asks for how long a copy of an object may be used. |
| [Get Usage Allocation](operations/get-usage-allocation.md) | `client.get_usage_allocation` | all | Reserves part of what a key may still be used for. |

## Attributes

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get Attributes](operations/get-attributes.md) | `client.get_attributes` | all | Returns attributes of an object. |
| [Get Attribute List](operations/get-attribute-list.md) | `client.get_attribute_list` | all | Returns which attributes an object has, without their values. |
| [Add Attribute](operations/add-attribute.md) | `client.add_attribute` | all | Gives an object an attribute it does not have, or one more value. |
| [Set Attribute](operations/set-attribute.md) | `client.set_attribute` | all | Sets an attribute that has one value, whether or not it had one. |
| [Modify Attribute](operations/modify-attribute.md) | `client.modify_attribute` | all | Changes one value of an attribute. |
| [Delete Attribute](operations/delete-attribute.md) | `client.delete_attribute` | all | Removes an attribute, or one of its values. |
| [Adjust Attribute](operations/adjust-attribute.md) | `client.adjust_attribute` | all | Adds to, subtracts from or negates an attribute, without reading it. |

## Cryptography on the server

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Encrypt](operations/encrypt.md) | `client.encrypt` | all | Encrypts data with a key that stays on the server. |
| [Decrypt](operations/decrypt.md) | `client.decrypt` | all | Decrypts data with a key that stays on the server. |
| [Sign](operations/sign.md) | `client.sign` | all | Signs data with a private key that stays on the server. |
| [Signature Verify](operations/signature-verify.md) | `client.signature_verify` | all | Checks a signature with a public key of the server. |
| [MAC](operations/mac.md) | `client.mac` | all | Computes a message authentication code with a key of the server. |
| [MAC Verify](operations/mac-verify.md) | `client.mac_verify` | all | Checks a message authentication code with a key of the server. |
| [Hash](operations/hash.md) | `client.hash` | all | Computes a digest on the server. |
| [Encapsulate](operations/encapsulate.md) | `client.encapsulate` | 3.0 | Makes a secret that only the holder of a private key can recover. |
| [Decapsulate](operations/decapsulate.md) | `client.decapsulate` | 3.0 | Recovers a secret that was encapsulated for a private key. |
| [RNG Retrieve](operations/rng-retrieve.md) | `client.rng_retrieve` | all | Returns random bytes of the server. |
| [RNG Seed](operations/rng-seed.md) | `client.rng_seed` | all | Gives the server's random generator more seed. |

## Certificates

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Certify](operations/certify.md) | `client.certify` | all | Issues a certificate for a public key. |
| [Re-certify](operations/re-certify.md) | `client.re_certify` | all | Renews a certificate, for the same key. |
| [Validate](operations/validate.md) | `client.validate` | all | Checks a chain of certificates. |
| [Re-Provision](operations/re-provision.md) | `client.re_provision` | all | Replaces the certificate this client authenticates with. |

## The server and the session

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Discover Versions](operations/discover-versions.md) | `client.discover_versions` | all | Asks which KMIP versions the server speaks. |
| [Query](operations/query.md) | `client.query` | all | Asks what the server supports and who it is. |
| [Ping](operations/ping.md) | `client.ping` | 2.1, 3.0 | Checks that the server answers. |
| [Log](operations/log.md) | `client.log` | all | Writes a message in the server's log. |
| [Login](operations/login.md) | `client.login` | all | Gets a ticket to authenticate later requests with. |
| [Delegated Login](operations/delegated-login.md) | `client.delegated_login` | all | Gets a ticket for somebody else, for only some operations. |
| [Logout](operations/logout.md) | `client.logout` | all | Ends a ticket. |
| [Set Endpoint Role](operations/set-endpoint-role.md) | `client.set_endpoint_role` | all | Exchanges the roles of client and server on this connection. |
| [Get Constraints](operations/get-constraints.md) | `client.get_constraints` | 2.1, 3.0 | Asks what limits the server puts on the attributes of new objects. |
| [Set Constraints](operations/set-constraints.md) | `client.set_constraints` | 2.1, 3.0 | Replaces the limits on the attributes of new objects. |
| [Set Defaults](operations/set-defaults.md) | `client.set_defaults` | 2.1, 3.0 | Replaces the attributes new objects get when the client gives none. |
| [PKCS#11](operations/pkcs11.md) | `client.pkcs11` | all | Calls a function of PKCS#11 on the server. |
| [Interop](operations/interop.md) | `client.interop` | all | Tells a server under test where a test case begins and ends. |

## Requests answered later

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Poll](operations/poll.md) | `client.poll` | all | Asks for the result of a request the server is still doing. |
| [Cancel](operations/cancel.md) | `client.cancel` | all | Asks the server to stop a request it is still doing. |
| [Process](operations/process.md) | `client.process` | 2.1, 3.0 | Asks the server to finish a pending request now. |
| [Query Asynchronous Requests](operations/query-asynchronous-requests.md) | `client.query_asynchronous_requests` | 2.1, 3.0 | Lists the requests the server has not finished, or nobody has collected. |

## Users, groups and credentials

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create User](operations/create-user.md) | `client.create_user` | 3.0 | Makes a user of the server. |
| [Create Group](operations/create-group.md) | `client.create_group` | 3.0 | Makes a group. |
| [Create Credential](operations/create-credential.md) | `client.create_credential` | 3.0 | Stores what a user authenticates with. |

## Sent by the server

The client answers these ([how](server-requests.md)).

| Operation | KMIP | What it does |
|---|---|---|
| [Put](operations/server/put.md) | all | The server gives the client an object. |
| [Notify](operations/server/notify.md) | all | The server says that attributes of an object changed. |
| [Query](operations/server/query.md) | all | The server asks what the client supports. |
| [Discover Versions](operations/server/discover-versions.md) | all | The server asks which KMIP versions the client speaks. |
| [Set Endpoint Role](operations/server/set-endpoint-role.md) | all | The server gives the client back its role. |

<!-- /generated -->

## Every call in one place

One line per call of `Client`, to look for a name or to copy; the comment
names the KMIP operation and, in parentheses, the KMIP versions that have it
when they are not all three. What each shortcut fills, and how it is written
in the other languages, is in [shortcuts.md](../shortcuts.md).

This page is complete by construction: `cargo xtask doc-examples --check`
compiles it and fails if a call of `Client` is missing from it.

In the fragments, `id`, `key`, `private_key`, `public_key` and
`certificate` are identifiers (`&Identifier`, `&str` or `String`), `data`
and `signature` are bytes, and `object` is a `ManagedObject`.

### Objects: create, store, fetch, retire

```rust
use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::{DerivationParameters, KeyPurpose};
use kmipkit::spec::{
    CredentialType, CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, HashingAlgorithm,
    ObjectType, RecommendedCurve, SplitKeyMethod,
};

client.create(ObjectType::SymmetricKey);                          // Create
client.create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)?;    // Create, a symmetric key
client.create_aes_key(256, KeyPurpose::Encrypt)?;                                       // Create, an AES key
client.create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)?;        // Create Key Pair
client.create_aes_key(256, KeyPurpose::Encrypt)?;               // Create, with its usage
client.create_hmac_key(HashingAlgorithm::Sha256, 256)?;             // Create, with its usage
client.create_rsa_key_pair(3072, KeyPurpose::Sign)?;                // Create Key Pair, with its usage
client.create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::Sign)?; // Create Key Pair, with its usage
client.create_key_pair_of(CryptographicAlgorithm::MlDsa65)?;        // Create Key Pair, with its usage
client.register_symmetric_key(CryptographicAlgorithm::Aes, std::fs::read("aes.key")?, CryptographicUsageMask::ENCRYPT)?; // Register, of the bytes of a key
let (pem, mask) = (std::fs::read("key.pem")?, CryptographicUsageMask::SIGN);
client.register_private_key(&pem, mask, None)?;  // Register, of what a file has
client.register_public_key(&pem, mask)?;         // Register, of what a file has
client.register_certificate(&pem, mask)?;        // Register, of what a file has
client.register(object.clone());                                  // Register
client.import(&id, object.clone());                               // Import
client.get(&id);                                                  // Get
client.export(&id);                                               // Export
client.locate();                                                  // Locate
client.check(&id);                                                // Check
client.activate(&id);                                             // Activate
client.revoke(&id, reason.clone());                               // Revoke; `reason` is a RevocationReason
client.deactivate(&id);                                           // Deactivate (3.0)
client.destroy(&id);                                              // Destroy
client.retire(&id, reason);                                       // several requests: see "Not calls" below
client.obliterate(&id);                                           // Obliterate (3.0)
client.archive(&id);                                              // Archive
client.recover(&id);                                              // Recover
client.obtain_lease(&id);                                         // Obtain Lease
client.get_usage_allocation(&id, 1000);                           // Get Usage Allocation
client.re_key(&key);                                              // Re-key
client.re_key_key_pair(&private_key);                             // Re-key Key Pair
client.derive_key(                                                // Derive Key
    ObjectType::SymmetricKey,
    &key,
    DerivationMethod::Hmac,
    DerivationParameters::default(),
);
client.create_split_key(5, 3, SplitKeyMethod::Xor);               // Create Split Key: 5 parts, any 3 rebuild it
client.join_split_key(ObjectType::SymmetricKey, [&id]);           // Join Split Key
client.certify(&public_key);                                      // Certify
client.re_certify(&certificate);                                  // Re-certify
client.validate();                                                // Validate
client.re_provision();                                            // Re-Provision
client.create_user();                                             // Create User (3.0)
client.create_group();                                            // Create Group (3.0)
client.create_credential(CredentialType::UsernameAndPassword, object);   // Create Credential (3.0)
```

Guides: [Keys, certificates and attributes](keys.md).

### Reading and changing attributes

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{AdjustmentType, Tag};

client.get_attributes(&id);                                             // Get Attributes
client.get_attribute_list(&id);                                         // Get Attribute List
client.add_attribute(&id, Attribute::Comment("first".into()));          // Add Attribute
client.set_attribute(&id, Attribute::Comment("only".into()));           // Set Attribute
client.modify_attribute(&id, Attribute::Comment("other".into()));       // Modify Attribute
client.delete_attribute(&id, Tag::Comment);                             // Delete Attribute
client.adjust_attribute(&id, Tag::ProtectionPeriod, AdjustmentType::Increment);   // Adjust Attribute
```

Guide: [Attributes](keys.md#attributes).

### Cryptography

```rust
use kmipkit::protocol::attributes::CryptographicParameters;

client.encrypt(&key, data.clone());                               // Encrypt
client.decrypt(&key, data.clone());                               // Decrypt
client.sign(&private_key, data.clone());                          // Sign
client.signature_verify(&public_key, data.clone(), signature.clone());   // Signature Verify
client.mac(&key, data.clone());                                   // MAC
client.mac_verify(&key, data.clone(), signature);                 // MAC Verify
client.hash(CryptographicParameters::default(), data.clone());    // Hash
client.rng_retrieve(32);                                          // RNG Retrieve
client.rng_seed(data.clone());                                    // RNG Seed
client.encapsulate(&public_key);                                  // Encapsulate (3.0)
client.decapsulate(&private_key, data);                           // Decapsulate (3.0)
```

Guide: [Cryptography on the server](cryptography.md).

### What programs use most

```rust
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let (aes, mask) = (CryptographicAlgorithm::Aes, CryptographicUsageMask::ENCRYPT);
let encrypted = client.encrypt_aes_gcm(&key, b"text").send()?;           // Encrypt
client.decrypt_aes_gcm(&encrypted)?;                                     // Decrypt
let encrypted = client.encrypt_chacha20_poly1305(&key, b"text").send()?; // Encrypt
client.decrypt_chacha20_poly1305(&encrypted)?;                           // Decrypt
client.find_by_name("cards");                                            // Locate
client.derive_aes_key_hkdf(&key, 256, KeyPurpose::Encrypt, b"", b"what for", None)?;    // Derive Key
let salt = client.rng_retrieve(16).send()?.data.to_vec();                // RNG Retrieve: keep it
client.derive_aes_key_pbkdf2(&key, 256, KeyPurpose::Encrypt, salt, None, None)?;        // Derive Key
let wrapped = client.get_wrapped_key(&key, &id, None).send()?;           // Get
client.register_wrapped_key(aes, 256, wrapped.clone(), &id, mask, None)?; // Register
client.import_wrapped_key("new", aes, 256, wrapped, &id, mask, None)?;   // Import
client.certify_csr(&std::fs::read("request.pem")?)?;                     // Certify
client.post_quantum_readiness()?;                                        // Query
```

Guide: [Shortcuts](../shortcuts.md#what-programs-use-most).

### Post-quantum keys

```rust
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let (algorithm, mask) = (CryptographicAlgorithm::MlDsa65, CryptographicUsageMask::SIGN);
let seed = std::fs::read("seed.bin")?; // it is the private key
client.register_private_key_seed(algorithm, seed.clone(), mask)?;    // Register (3.0)
client.import_private_key_seed("new", algorithm, seed, mask)?;       // Import (3.0)
client.get_private_key_seed(&private_key);                           // Get (3.0)
client.get_protection(&key);                                         // Get Attributes
```

Guide: [Post-quantum keys](../post-quantum.md).

### The server, sessions and asynchronous requests

```rust
use kmipkit::spec::{EndpointRole, InteropFunction, QueryFunction};

client.discover_versions();                                       // Discover Versions
client.query([QueryFunction::QueryOperations]);                   // Query
client.ping();                                                    // Ping (2.1, 3.0)
client.log("a message for the server's log");                     // Log
client.login();                                                   // Login
client.delegated_login(rights);                                   // Delegated Login; `rights` is a Rights
client.logout(ticket);                                            // Logout; `ticket` is a Ticket
client.set_defaults(None);                                        // Set Defaults (2.1, 3.0)
client.set_constraints(None);                                     // Set Constraints (2.1, 3.0)
client.get_constraints();                                         // Get Constraints (2.1, 3.0)
client.poll(correlation_value.clone());                           // Poll
client.cancel(correlation_value.clone());                         // Cancel
client.process(correlation_value);                                // Process (2.1, 3.0)
client.query_asynchronous_requests();                             // Query Asynchronous Requests (2.1, 3.0)
client.set_endpoint_role(EndpointRole::Server);                   // Set Endpoint Role
client.pkcs11(1);                                                 // PKCS#11; 1 is C_Initialize (spec::Pkcs11Function)
client.interop(InteropFunction::Begin, "TC-1");                   // Interop
```

Guides: [what the server supports](connecting.md#what-the-server-supports),
[asynchronous operations](batches.md#asynchronous-operations).
`Client::serve` sends *Set Endpoint Role* itself
([answering the server](server-requests.md#answering-on-the-clients-connection)).

## Not calls

| | How |
|---|---|
| Several requests in one message | `client.batch()` ([batches](batches.md)) |
| An AES key that two sides have from ML-KEM | `client.encapsulate_aes_key(public_key, bits, information)` and `client.decapsulate_aes_key(private_key, encapsulated, bits, information)`: *Encapsulate* or *Decapsulate*, *Derive Key* and what cleans up, each in a message of its own ([an AES key in one call](post-quantum.md#an-aes-key-in-one-call)) |
| Rotating a key or a pair | `client.rotate_key(key)`: looks at the key, *Re-key* or *Re-key Key Pair*, and looks at what came, each in a message of its own ([rotating a key in one call](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)) |
| Taking an object out of use whatever its state | `client.retire(id, reason)`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless it is compromised), *Destroy*, each in a message of its own ([the life of a key](keys.md#the-life-of-a-key)) |
| Answering *Put* and *Notify*, which a server sends | `kmipkit::s2c::Handler` ([answering the server](server-requests.md)). A program that acts as a server sends them with `client.put(id, object)` and `client.notify(id, attributes)`, from 1.4.0 on |
| A request built by hand | `client.send(&request)`, with any type that implements `protocol::operations::Operation` ([requests](requests.md#sending-any-request-send)) |
| A check or a preview without sending | `call.validate()`, `call.preview()` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |

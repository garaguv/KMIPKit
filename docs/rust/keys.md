# Keys, certificates and attributes

Part of the [Rust guide](../rust.md). The fragments below use a `client`
that is already connected ([Connecting](connecting.md)); each section names
the complete program it comes from.

- [The life of a key](#the-life-of-a-key)
- [Other key types](#other-key-types)
- [Attributes](#attributes)
- [Finding objects: Locate](#finding-objects-locate)
- [Importing and exporting keys](#importing-and-exporting-keys)
- [A secret for the program's settings](#a-secret-for-the-programs-settings)
- [Certificates](#certificates)

## The life of a key

Program: [`key_lifecycle.rs`](../../crates/kmipkit/examples/key_lifecycle.rs).

```bash
cargo run -p kmipkit --example key_lifecycle
```

An object on a KMIP server has a *state*, and KMIP has the server enforce
the order: a key is created Pre-Active, must be activated before it is
used, and must be taken out of use before it is destroyed. KMIP destroys an object
only in the Pre-Active or Deactivated state (KMIP 2.1 §6.1.15), and a
Compromised one becomes Destroyed Compromised (the state model, §4.57), so
an Active key is taken out of use first: *Revoke*, or *Deactivate* in KMIP
3.0. The library does not check the state; the server does, and a server
may not enforce the rule. Eviden KMS (formerly Cosmian KMS) 5.30.0:

- enforces it: it refuses with *Wrong Key Lifecycle State*
  ([verification](../interop/README.md));
- refuses to revoke a key that is still Pre-Active, unless the reason is a
  compromise: the only *Revoke* the state model has for that state;
- leaves the old key Deactivated after a *Re-key*
  ([what was tested](../interop.md#servers-tested)), so it is destroyed
  without revoking it. KMIP itself says nothing that changes the state of
  the old key (KMIP 2.1 §6.1.46).

`client.retire(&key, reason)` does the right thing in every state (below).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`client.deactivate(id)`), which 2.0 and 2.1 do not have. `client.retire(id, reason)`
sends the one that is due in the version of the connection.

Eviden KMS 5.30.0 also refuses a *Get* of a Deactivated key, so of the
old key after every Re-key: *Permission Denied*, `DENIED`. It is the
server's policy, not the client's identity, and the error's hint says
both; `client.export(&key)` gives the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

```mermaid
stateDiagram-v2
    direction LR
    [*] --> PreActive: create, register
    PreActive --> Active: activate
    PreActive --> Destroyed: destroy
    Active --> Deactivated: revoke
    Active --> Compromised: revoke (compromise)
    Deactivated --> Destroyed: destroy
    Deactivated --> Compromised: revoke (compromise)
    Compromised --> DestroyedCompromised: destroy
```

```rust
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicUsageMask, RevocationReasonCode};

// Create. The server makes the key and answers with its identifier. The
// usage mask says what the key may do; the server refuses the rest.
let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .name("backups-2026")
    .send()?
    .unique_identifier;

// Activate: from now on it can be used.
client.activate(&key).send()?;

// Rotate: a new key with the same attributes. The server links the two, so
// the old one still decrypts what it encrypted.
let replacement = client.re_key(&key).send()?.unique_identifier;

// Retire. Revoking says why. KMIP destroys only a Pre-Active, Deactivated
// or Compromised key (KMIP 2.1 §6.1.15, state model §4.57), so an active one
// is revoked first (in KMIP 3.0, `client.deactivate`). A server may leave
// the old key Deactivated by the Re-key (Cosmian KMS does): then there is
// nothing to revoke. `client.retire`, below, covers every case.
let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation).message("replaced");
client.revoke(&key, reason).send()?;
client.destroy(&key).send()?;
```

**Retire, whatever the state.** `client.retire(id, reason)` is a
convenience of this library over standard operations, not an operation of
KMIP. It sends, each in a message of its own: *Get Attributes* of the
object's *State* (only the state is read: an attribute of the answer the
library cannot read is set aside, whatever the options say); *Revoke* with
the reason, only if the state is *Active* (in KMIP 3.0, *Deactivate*,
unless the reason is a compromise); and *Destroy*, whose response it
returns. `.state(..)` gives the state the program knows and saves the
*Get Attributes*. The first request that fails ends the call with its
error, and what was done stays done
([retiring an object](../shortcuts.md#retiring-an-object)).

```rust
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::{RevocationReasonCode, State};

let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
client.retire(&key, reason.clone()).send()?;                  // Get Attributes, Revoke if Active, Destroy
client.retire(&id, reason).state(State::Deactivated).send()?;  // Destroy only
```

- The identifier (`unique_identifier`) is the server's choice. It is an
  `Identifier`; it prints as its text, and every call takes `&key`, a
  `String` or a `&str`.
- A *Revocation Reason Code* of `KeyCompromise` or `CaCompromise` takes the
  object to Compromised instead of Deactivated;
  `.compromised_at(seconds_since_the_epoch)` on the call says when.
- KMIP 3.0 adds *Deactivate* (`client.deactivate(&key)`) and *Obliterate*
  (`client.obliterate(&key)`). On a 2.x connection they are refused before
  anything is sent.
- `client.archive(&key)` and `client.recover(&key)` move an object to
  offline storage and back, where the server has such a thing.

If the connection is lost during a `create`, the library does **not** send
it again: the server may have made the key. What to do then is in
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Other key types

`create_aes_key(length, purpose)` is a shortcut. The general forms:

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, ObjectType, RecommendedCurve};

// Any symmetric algorithm.
client
    .create_hmac_key(HashingAlgorithm::Sha256, 256)?
    .send()?;

// A key pair: two objects, each with its usage.
let pair = client
    .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)?
    .send()?;
let (private_key, public_key) = (
    pair.private_key_unique_identifier,
    pair.public_key_unique_identifier,
);

// An elliptic curve pair: the curve is an attribute of both keys.
client
    .create_key_pair(CryptographicAlgorithm::Ec, 256, KeyPurpose::Sign)?
    .cryptographic_domain_parameters(CryptographicDomainParameters {
        recommended_curve: Some(RecommendedCurve::P256.into()),
        ..CryptographicDomainParameters::default()
    })
    .send()?;

// Anything else: the object type, and every attribute by its name.
client
    .create(ObjectType::SymmetricKey)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .cryptographic_length(256)
    .cryptographic_usage_mask(CryptographicUsageMask::WRAP_KEY)
    .extractable(false)
    .send()?;
```

Related calls, all of the same shape: `re_key_key_pair`, `derive_key`,
`create_split_key` and `join_split_key`. They are listed with their
arguments in [operations.md](operations.md).

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose::Encrypt`,
`KeyPurpose::Wrap`, `KeyPurpose::Sign` or `KeyPurpose::KeyAgreement`.

```rust
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, RecommendedCurve};

let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .name("payments")
    .active()
    .send()?;
let signer = client
    .create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::Sign)?
    .name("signer", "signer-public")
    .active()
    .send()?;
// KMIP 3.0.
let of_tomorrow = client
    .create_key_pair_of(CryptographicAlgorithm::MlDsa65)?
    .active()
    .send()?;
```

| | |
|---|---|
| `create_aes_key(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `create_hmac_key(hashing_algorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `create_rsa_key_pair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `create_ec_key_pair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `create_key_pair_of(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `create_symmetric_key(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `create_key_pair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `create_key_pair` of *ECDH* and 256 bits,
with the *Recommended Curve* CURVE25519 in the *Cryptographic Domain
Parameters*.

`.usage` and `.activation_date` said after replace what is there.

What is not of the table is `Error::InvalidRequest`, and nothing is sent: an
RSA pair of 1024 bits, an AES key to sign, a curve whose name does not say its
length. The two general ones check neither the
length nor the algorithm: the server says it.

`.active()` makes the new object *Active*, ready to use, in the same request,
so that no program finds it half made; it is of *Create*, *Create Key Pair*
and *Register*. It is an *Activation Date* that has passed, one hour ago (KMIP
2.1 §4.57). **The answer does not have the state.** If a server does not take
the date as one that has passed, because its clock is more than an hour behind
for example, the object is there and is *Pre-Active*, and using it fails with
*Wrong Key Lifecycle State*. `client.get_attributes(id).attribute(Tag::State)`
says its state, and `client.activate(id)` activates it. In the request form,
`Attribute::already_active()` is the attribute. A server may refuse the date
instead, with *Invalid Field*, as PyKMIP 0.11.0 does: nothing is made then,
and the program asks again without `.active()` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

Everything a server knows about an object besides its bytes is an
attribute: its name, state, algorithm, length, usage mask, dates, links to
other objects. `Attribute` has one variant per attribute of KMIP, with a
Rust value inside.

**Giving attributes to a new object.** The calls that create, register or
look for objects take attributes in two ways, which can be mixed:

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::client::WithAttributes;      // the methods named after attributes
use kmipkit::protocol::attributes::Attribute;

client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .attribute(Attribute::Sensitive(true))   // any attribute, as a value
    .sensitive(true)                         // the same, by its name
    .contact_information("ops@example.com")
    .send()?;
```

**Links.** A link to another object is a *Link* with a *Link Type* in KMIP
2.0 and 2.1, and in 3.0 an attribute of its own for each kind of link
(*Replacement Object Link*...). `Link` writes and reads both:

```rust
use kmipkit::protocol::attributes::{Attribute, Link};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::LinkType;

let link = Link::new(LinkType::ParentLink, "the-parent-key");
client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .attribute(link.to_attribute(client.version())?)
    .send()?;

// What Get Attributes asks for to find the links of that type.
let tag = Link::tag(LinkType::ParentLink, client.version()).ok_or("no such link")?;
let attributes = client.get_attributes(&key).attribute(tag).send()?.attributes;
for link in attributes.iter().filter_map(Attribute::as_link) {
    println!("{:?} -> {}", link.link_type, link.linked_object);
}
```

`Link::tag` is `None` for a type KMIP 3.0 does not have; `as_link` reads
either form, and is `None` for the links only 3.0 has (*Group Link*...).

**Reading them.**

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::Tag;

// Only the ones asked for, by tag. Without any, the server returns all.
let read = client
    .get_attributes(&key)
    .attribute(Tag::State)
    .attribute(Tag::Name)
    .send()?;
for attribute in &read.attributes {
    match attribute {
        Attribute::State(state) => println!("state: {state}"),
        Attribute::Name(name) => println!("name: {}", name.value),
        other => println!("{other:?}"),
    }
}

// Which attributes the object has, without their values.
let list = client.get_attribute_list(&key).send()?;
println!("{} attributes", list.attribute_references.len());
```

**Changing them.**

```rust
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::Tag;

// One more value of an attribute that can have several.
client.add_attribute(&key, Attribute::Name(Name::new("backups"))).send()?;
// This value, whether the attribute had one or not.
client.set_attribute(&key, Attribute::Description("nightly backups".into())).send()?;
// Another value for an attribute the object has.
client.modify_attribute(&key, Attribute::ContactInformation("sec@example.com".into())).send()?;
client.delete_attribute(&key, Tag::ContactInformation).send()?;
```

What may be changed, and when, is the server's to decide: most attributes
that describe the key itself (algorithm, length) are read-only, and a
server answers *Attribute Read Only* or *Permission Denied*.

**An attribute the library cannot read.** An attribute with a tag the library
does not know is kept whole, as `Attribute::Other`; a vendor's *Attribute*
structure is `Attribute::Vendor`, read with its trait
([vendors](vendors.md#receiving)). One that KMIP does not have in the version
of the response, or that is not encoded as KMIP says, makes the response fail, unless the client was built
with `.unreadable_attributes(UnreadableAttributes::Keep)`
([interop.md](../interop.md#standard-first-flexible-on-request)).

## Finding objects: Locate

A program usually keeps the name it gave a key, not the identifier the
server chose. *Locate* returns the identifiers of the objects that have
every attribute given:

```rust
use kmipkit::client::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, ObjectType, State};

let found = client.locate().name("backups-2026").send()?;
for id in &found.unique_identifiers {
    println!("{id}");
}

// By any attributes; a page at a time.
let page = client
    .locate()
    .object_type(ObjectType::SymmetricKey)
    .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    .state(State::Active)
    .maximum_items(50)
    .offset_items(100)
    .send()?;
println!("{} of {:?}", page.unique_identifiers.len(), page.located_items);
```

Without attributes, *Locate* returns every object the client may see.
`located_items`, when the server sends it, is how many objects match in
all. The fields of the request that have no method of their own are reached
with `with`: `.with(|request| request.storage_status_mask = ...)`.

A server may ignore an attribute it does not search by, and then *Locate*
finds more objects than were asked for, not fewer (the three
[servers tested](../interop.md#servers-tested) do): check what was found
before destroying it.

## Importing and exporting keys

Program: [`wrap_export.rs`](../../crates/kmipkit/examples/wrap_export.rs).

```bash
cargo run -p kmipkit --example wrap_export
```

**Out, in the clear.** *Get* returns the object. A server lets a key out
only if it is extractable and not sensitive; many keys should never be let out.

```rust
let got = client.get(&key).send()?;
if let Some(bytes) = got.object.key_bytes() {
    println!("{} bytes", bytes.len());
}
// `got` holds the key: its bytes are erased from memory when it is dropped.
```

`key_bytes()` is the key when it came as bytes (the Raw, PKCS#1, PKCS#8,
X.509 formats...). `key_format(..)` on the call asks for a format;
`got.object.key_block()` has the format, the algorithm, the length and, for
the *Transparent* formats, each number of the key as a field.

**Out, wrapped.** The server encrypts the key with another key before
returning it, so it never travels or rests in the clear:

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyInformation, KeyValue};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, EncodingOption, WrappingMethod};

let specification = KeyWrappingSpecification {
    wrapping_method: WrappingMethod::Encrypt.into(),
    encryption_key_information: Some(KeyInformation {
        unique_identifier: wrapping_key.clone(),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
            block_cipher_mode: Some(BlockCipherMode::NISTKeyWrap.into()),  // RFC 3394
            ..CryptographicParameters::default()
        }),
    }),
    mac_signature_key_information: None,
    attribute_names: Vec::new(),
    // The key bytes alone, not a TTLV structure around them: what any
    // other implementation of RFC 3394 unwraps.
    encoding_option: Some(EncodingOption::NoEncoding.into()),
};
let wrapped = client.get(&key).wrapped_with(specification).send()?;
let block = wrapped.object.key_block().expect("a key has a key block");
if let Some(KeyValue::Wrapped(bytes)) = &block.key_value {
    println!("{} bytes, wrapped", bytes.len());
}
```

The wrapping key needs `CryptographicUsageMask::WRAP_KEY`, and must be
active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`wrap_export.rs`](../../crates/kmipkit/examples/wrap_export.rs) does.

**In.** *Register* stores an object the program has:

```rust
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};

let bytes = vec![0x2B; 32];    // the key the program has
let object = ManagedObject::SymmetricKey(KeyBlock::raw(bytes, CryptographicAlgorithm::Aes, 256));
let id = client
    .register(object)
    .name("imported")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?
    .unique_identifier;
```

`KeyBlock::raw` takes the bytes over and erases them when the request is
dropped. `ManagedObject` has a variant for each kind of object: keys,
certificates, secret data, opaque objects, split keys, PGP keys. Each
structure has a constructor for what it requires and a method for each
optional field, so that no field is spelled out that the program does not
set. A password, as *Secret Data*:

```rust
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::spec::SecretDataType;

let password = SecretData::new(SecretDataType::Password, KeyBlock::opaque(b"hunter2".to_vec()));
let id = client
    .register(ManagedObject::SecretData(password))
    .name("database-password")
    .send()?
    .unique_identifier;
```

`KeyBlock::opaque` is the *Opaque* format, without algorithm or length
(`.cryptographic_algorithm(..)` and `.cryptographic_length(..)` add them);
`KeyBlock::new(format, material)` takes any format. A certificate is
`Certificate::new(CertificateType::X509, der)`.

**From one server to another.** *Export* returns an object with all its
attributes, and *Import* stores it elsewhere under the identifier it had:

```rust
let exported = client.export(&key).send()?;
let mut other = Client::builder("kms2.example.com").tls(tls).connect()?;
other
    .import(exported.unique_identifier, exported.object)
    .with(|request| request.attributes = exported.attributes)
    .send()?;
```

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```rust
use kmipkit::spec::CryptographicUsageMask;

let file = std::fs::read("signer.pem")?;
let signer = client
    .register_private_key(&file, CryptographicUsageMask::SIGN, None)?
    .name("signer")
    .active()
    .send()?;
let file = std::fs::read("signer-certificate.pem")?;
let certificate = client
    .register_certificate(&file, CryptographicUsageMask::VERIFY)?
    .send()?;

let object = client.get(&certificate.unique_identifier).send()?.object;
std::fs::write("copy.pem", object.to_pem()?.as_bytes())?;
```

| | |
|---|---|
| `register_symmetric_key(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `register_private_key(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `register_public_key(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `register_certificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `object.to_der()`, `object.to_pem()` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is `Error::Key`, a missing usage `Error::InvalidRequest`,
and nothing is sent. No error says what the file has.

`RegisterRequest::symmetric_key`, `private_key`, `public_key` and
`certificate` give the request without a client.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is `None` for one that is
  not. Without it, or with an empty one, the call fails: nothing is asked for
  on the terminal. The key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: `client.register(object)` takes a *Secret
  Data*, an *Opaque Object*, a key wrapped by another or one of another
  algorithm. The key and the certificate of a PKCS#12 file are taken out of it
  first (`openssl pkcs12 -in FILE -nodes`), and a certificate request goes to
  *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `.key_format_type(KeyFormatType::Pkcs8)` of the
  *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy this function, from
[`config_secret.rs`](../../crates/kmipkit/examples/config_secret.rs):

```rust
use kmipkit::Client;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{State, Tag};

/// The text of the secret that `reference` names: `name=NAME`, or a Unique
/// Identifier. It fails if there is not exactly one, if it was revoked, if its
/// state cannot be read, if it is empty or if it is not text; no error has the
/// value.
pub fn secret(client: &mut Client, reference: &str) -> Result<String, Box<dyn std::error::Error>> {
    let failed = |why: &dyn std::fmt::Display| format!("{reference}: {why}");
    let id = match reference.strip_prefix("name=") {
        Some(name) => {
            let found = client.locate().name(name).send();
            let found = found.map_err(|error| failed(&error))?;
            // A server may give the first alone, and say how many there are.
            let more = found.located_items.filter(|&count| count > 1);
            let ([id], None) = (&found.unique_identifiers[..], more) else {
                let count = found.unique_identifiers.len();
                let count = more.map_or(count, |all| count.max(all as usize));
                return Err(failed(&format!("the KMS has {count} objects with that name")).into());
            };
            id.clone()
        }
        None => Identifier::from(reference),
    };
    let read = client.get_attributes(&id).attribute(Tag::State).send();
    let read = read.map_err(|error| failed(&error))?;
    // Set apart, and not an error, with UnreadableAttributes::Keep or a profile that has it.
    if read
        .unread_attributes
        .iter()
        .any(|item| item.tag == Tag::State)
    {
        return Err(failed(&"its state cannot be read").into());
    }
    let revoked = |attribute: &Attribute| {
        matches!(attribute, Attribute::State(state)
            if *state != State::PreActive && *state != State::Active)
    };
    if read.attributes.iter().any(revoked) {
        return Err(failed(&"it was revoked or destroyed").into());
    }
    let got = client.get(&id).send().map_err(|error| failed(&error))?;
    let ManagedObject::SecretData(_) = &got.object else {
        return Err(failed(&"it is not a Secret Data").into());
    };
    match got.object.key_bytes().map(std::str::from_utf8) {
        None => Err(failed(&"the KMS did not give its bytes").into()),
        Some(Err(_)) => Err(failed(&"it is not text in UTF-8").into()),
        Some(Ok("")) => Err(failed(&"it is empty").into()),
        Some(Ok(text)) => Ok(text.to_string()),
    }
}
```

It gives a `String`, which any library of settings takes: `set_override` of
`config`, a `Serialized` provider of `figment`, or a field of your own structure.
Do not derive `Debug` for a structure that has it: it would print the value. If the
secret cannot be read it is an error, and the program should end there: do not go on
with an empty password. For a new value, restart the program.

To do it without code, [`kmipkit run`](../cli/run.md#kmipkit-run) gives the secret to the program
in an environment variable.

## Certificates

Program: [`certificate.rs`](../../crates/kmipkit/examples/certificate.rs).

```bash
cargo run -p kmipkit --example certificate
```

A certificate is a managed object like a key. *Certify* has the server
issue one for a public key it holds (or for a certificate request object);
*Get* returns it in DER.

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::CertificateType;

// The request names no authority, and KMIP leaves to the server which one
// signs then. Cosmian KMS 5.30.0 signs with the private key of the same pair
// (self-signed), which is why that key was made with Certificate Sign.
// The subject is one attribute per field.
let certificate = client
    .certify(&public_key)
    .attribute(Attribute::CertificateType(CertificateType::X509.into()))
    .attribute(Attribute::CertificateSubjectCn("service.example.com".into()))
    .attribute(Attribute::CertificateSubjectO("Example".into()))
    .send()?
    .unique_identifier;

let got = client.get(&certificate).send()?;
if let ManagedObject::Certificate(object) = got.object {
    println!("{} bytes of DER", object.certificate_value.len());
}
```

- `client.re_certify(&certificate)` renews one. `client.validate()` asks
  the server to validate a chain, given with `with` as certificates or as
  identifiers.
- A certificate you already have is stored with `register`, as
  `ManagedObject::Certificate`.
- How a server reads the subject varies. Eviden KMS 5.30.0 reads it only
  from a structure of its own; the program shows that form too
  (`KMIP_PROFILE="Cosmian KMS 5.30.0"`), and [vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate) explains it.

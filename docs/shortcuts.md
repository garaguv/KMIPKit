# Shortcuts: the short way to write the requests people write most

Every operation of KMIP can be sent from every language as a request with
its fields ([the request form](decisions/0006-request-response-per-operation.md)).
The Rust client also has a short way for each operation, a *call*: one
method that takes what the operation needs, refined by more methods. Each
binding has the same shortcuts, written as its language writes such
things ([decision 0028](decisions/0028-shortcuts-in-every-binding.md)):

| Language | The same request | The whole list, with the Rust name of each |
|---|---|---|
| Rust | `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()?` | [rust/shortcuts.md](rust/shortcuts.md) |
| Java | `client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").send()` | [java/shortcuts.md](java/shortcuts.md) |
| C# | `client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("backups").Send()` | [csharp/shortcuts.md](csharp/shortcuts.md) |
| C++ | `client.create_aes_key(256, KeyPurpose::Encrypt).name("backups").send()` | [cpp/shortcuts.md](cpp/shortcuts.md) |
| Python | `client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")` | [python/shortcuts.md](python/shortcuts.md) |
| Go | `client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))` | [go/shortcuts.md](go/shortcuts.md) |
| Node.js | `await client.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'backups' })` | [node/shortcuts.md](node/shortcuts.md) |
| C | `kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error)`, then `kmip_attributes_add_name` | [c/shortcuts.md](c/shortcuts.md) |

A shortcut builds the same request the request form builds: what it sends
is the same, and so is everything that can be done with a request (send it,
put it in a batch, send it without waiting, validate it, preview it). The
request form stays, for every field the shortcuts do not cover.

## What the shortcuts fill

These are the defaults: what a shortcut puts in the request that its
arguments do not say. They are the same in every language.

| Shortcut (Rust) | Operation | What it fills besides its arguments |
|---|---|---|
| `create(object_type)` | *Create* | nothing |
| `create_symmetric_key(algorithm, length, purpose)` | *Create* | *Object Type* *Symmetric Key*; the attributes *Cryptographic Algorithm*, *Cryptographic Length* and *Cryptographic Usage Mask* (*Encrypt* and *Decrypt*, or *Wrap Key* and *Unwrap Key*), first in the list; one of *AES* to wrap has the *Cryptographic Parameters* of AES Key Wrap with padding too. An algorithm of HMAC is refused |
| `create_key_pair(algorithm, length, purpose)` | *Create Key Pair* | *Cryptographic Algorithm* and *Cryptographic Length* in the *Common Attributes* (both keys), and the usage of each key: *Sign* and *Verify*, *Decrypt* and *Encrypt*, *Unwrap Key* and *Wrap Key*, or in both *Key Agreement* and *Derive Key* |
| `create_aes_key(length, purpose)` | *Create* | as `create_symmetric_key`, with the algorithm *AES*, whose length is checked |
| `create_hmac_key(hashing_algorithm, length)` | *Create* | as `create_symmetric_key`, with the HMAC of that hash, and the usage *MAC Generate* and *MAC Verify* |
| `create_rsa_key_pair(length, purpose)` | *Create Key Pair* | as `create_key_pair`, with *RSA*, and the usage of each key: *Sign* and *Verify*, *Decrypt* and *Encrypt*, or *Unwrap Key* and *Wrap Key* |
| `create_ec_key_pair(curve, purpose)` | *Create Key Pair* | *Cryptographic Algorithm* (*EC* to sign, *ECDH* to agree on a secret), the *Cryptographic Length* in the name of the curve and *Cryptographic Domain Parameters* with it; the usage *Sign* and *Verify*, or in both keys *Key Agreement* and *Derive Key* |
| `create_key_pair_of(algorithm)` | *Create Key Pair* | *Cryptographic Algorithm*; *Cryptographic Length* only for Ed25519 and X25519 (256) and Ed448 and X448 (448); the usage *Sign* and *Verify*, in both keys *Key Agreement* and *Derive Key* (X25519, X448), or in both *Key Agreement* (ML-KEM and its hybrids) |
| `register(object)` | *Register* | *Object Type*, read from the object (a *Symmetric Key* object is of type *Symmetric Key*) |
| `register_symmetric_key(algorithm, key, usage)` | *Register* | *Object Type*; the object, with its *Cryptographic Algorithm* and the *Cryptographic Length* of its bytes; the attribute *Cryptographic Usage Mask* |
| `register_private_key(key, usage, passphrase)` | *Register* | as `register_symmetric_key`, with the algorithm and the length read in the key, which goes in PKCS#8, not encrypted |
| `register_public_key(key, usage)` | *Register* | the same, in X.509 (a SubjectPublicKeyInfo) |
| `register_certificate(certificate, usage)` | *Register* | *Object Type*, the object, and the attributes *Cryptographic Usage Mask*, *Certificate Type*, *Certificate Length*, *Cryptographic Algorithm* and *Cryptographic Length*. Not the *Digital Signature Algorithm*, which the certificate has |
| `.name(text)` | the calls that take attributes | the attribute *Name*, of type *Uninterpreted Text String*. Not of a key pair, which is two objects: in KMIP a name is of one object only. A *Name* added to a list of attributes without its type (type 0 in C, Java, C#, Python, Go and Node.js; the argument left out in C++) is the same |
| `.name(private, public)` | *Create Key Pair* | a *Name* in the *Private Key Attributes* and one in the *Public Key Attributes* |
| `.usage(mask)` | *Create*, *Register* | the attribute *Cryptographic Usage Mask* |
| `.usage(private, public)` | *Create Key Pair* | a *Cryptographic Usage Mask* in the *Private Key Attributes* and one in the *Public Key Attributes* |
| `.active()` | *Create*, *Create Key Pair* (both keys), *Register*, and the *Derive Key* and the *Import* of [what programs use most](#what-programs-use-most) | an *Activation Date* of one hour ago, so that the object is *Active* as soon as it is made |
| `.attribute(tag)` | *Get Attributes* | an *Attribute Reference* to the attribute of that tag; an *Attribute Reference* given instead of the tag is sent as it is ([a tag or an Attribute Reference](#a-tag-or-an-attribute-reference)) |
| `delete_attribute(id, tag)` | *Delete Attribute* | the same, for the attribute to delete |
| `.first_part()`, `.last_part()` | the cryptographic operations | *Init Indicator* true, *Final Indicator* true |

Every other shortcut copies its arguments into the fields of the same
meaning (`encrypt(id, data)` is the *Unique Identifier* and the *Data* of
*Encrypt*; `.iv(bytes)` is its *IV/Counter/Nonce*).

No shortcut fills the *Cryptographic Parameters*. If the key has none of its own, the request
needs them: KMIP has no default for the *Block Cipher Mode*, and AES-GCM needs an *IV Length*, in
bits (96), and a *Tag Length*, in bytes (16), too (§4.16). Some servers assume them, and others
refuse the request. The [envelope](envelope.md) says them all for the program, and for
the rest there are parameters ready to use for each algorithm:
[Rust](rust/cryptography.md#parameters-ready-to-use),
[C](c/cryptography.md#parameters-ready-to-use),
[Java](java/cryptography.md#parameters-ready-to-use),
[C#](csharp/cryptography.md#parameters-ready-to-use),
[C++](cpp/cryptography.md#parameters-ready-to-use),
[Python](python/cryptography.md#parameters-ready-to-use),
[Go](go/cryptography.md#parameters-ready-to-use),
[Node.js](node/cryptography.md#parameters-ready-to-use).

## What programs use most

From 2.0.0 on, these ask for a thing in ordinary words, and read the answer. Each is one
request of KMIP. In Java and C# `send` sends it, as the others.

| Rust, C++ and Python | Java and Node.js | C# | Go | C |
|---|---|---|---|---|
| `encrypt_aes_gcm(key, data)`, `encrypt_chacha20_poly1305` | `encryptAesGcm`, `encryptChaCha20Poly1305` | `EncryptAesGcm`, `EncryptChaCha20Poly1305` | `EncryptAESGCM`, `EncryptChaCha20Poly1305` | `kmip_encrypt_request_set_aead`, then `kmip_encrypted_check` |
| `decrypt_aes_gcm(encrypted)`, `decrypt_chacha20_poly1305` | `decryptAesGcm`, `decryptChaCha20Poly1305` | `DecryptAesGcm`, `DecryptChaCha20Poly1305` | `DecryptAESGCM`, `DecryptChaCha20Poly1305` | `kmip_decrypt_request_set_aead`, then `kmip_decrypted_check` |
| `find_by_name(name)` | `findByName` | `FindByName` | `FindByName` | `kmip_locate_request_set_name`, then `kmip_located_one` |
| `derive_aes_key_hkdf(key, length, purpose, salt, info, hash)` | `deriveAesKeyHkdf` | `DeriveAesKeyHkdf` | `DeriveAESKeyHKDF` | `kmip_derive_key_request_set_aes_hkdf` |
| `derive_aes_key_pbkdf2(password, length, purpose, salt, iterations, hash)` | `deriveAesKeyPbkdf2` | `DeriveAesKeyPbkdf2` | `DeriveAESKeyPBKDF2` | `kmip_derive_key_request_set_aes_pbkdf2` |
| `get_wrapped_key(key, wrapping_key, how)` | `getWrappedKey` | `GetWrappedKey` | `GetWrappedKey` | `kmip_get_request_set_wrapped`, then `kmip_object_wrapped_key` |
| `register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage, how)` | `registerWrappedKey` | `RegisterWrappedKey` | `RegisterWrappedKey` | `kmip_register_request_set_wrapped_key` |
| `import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage, how)` | `importWrappedKey` | `ImportWrappedKey` | `ImportWrappedKey` | `kmip_import_request_set_wrapped_key` |
| `certify_csr(csr)` | `certifyCsr` | `CertifyCsr` | `CertifyCSR` | `kmip_certify_request_set_csr` |
| `post_quantum_readiness()` | `postQuantumReadiness` | `PostQuantumReadiness`, and `PostQuantumReadinessAsync` of a pool | `PostQuantumReadiness` | `kmip_post_quantum_readiness`, `kmip_async_post_quantum_readiness` |

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::operations::KeyPurpose;

// A key that never leaves the server, not even wrapped.
let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .name("cards")
    .extractable(false)
    .active()
    .send()?
    .unique_identifier;

let encrypted = client
    .encrypt_aes_gcm(key, b"4111 1111 1111 1111")
    .additional_data(b"customer 42")
    .send()?;
// The program stores key, iv, data and tag, and makes it again from them.
let card = client
    .decrypt_aes_gcm(&encrypted)?
    .additional_data(b"customer 42")
    .send()?;
```

A key that is derived, registered or imported is *Pre-Active*, and does nothing until it is
activated: `.active()` makes it ready in the same request. And what a key is derived from has to be in
the server, for *Derive Key* and *Active* too:

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::Link;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, LinkType, SecretDataType};

// The password, stored in the server; and an AES key derived from it. The salt, of 16 bytes at
// random, is kept to derive the same key again.
let block = KeyBlock::opaque(b"correct horse battery".to_vec());
let password = client
    .register(ManagedObject::SecretData(SecretData::new(SecretDataType::Password, block)))
    .usage(CryptographicUsageMask::DERIVE_KEY)
    .active()
    .send()?
    .unique_identifier;
let salt = client.rng_retrieve(16).send()?.data.to_vec();
let of_password = client
    .derive_aes_key_pbkdf2(password, 256, KeyPurpose::Encrypt, salt.clone(), None, None)?
    .active()
    .send()?
    .unique_identifier;

// A key to derive others from, and one of them.
let parent = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .usage(CryptographicUsageMask::DERIVE_KEY)
    .active()
    .send()?
    .unique_identifier;
let for_invoices = client
    .derive_aes_key_hkdf(parent, 256, KeyPurpose::Encrypt, b"", b"invoices", None)?
    .active()
    .send()?
    .unique_identifier;

// A key to wrap others with; and one of them, read wrapped with it and stored again.
let wrapping_key = client
    .create_aes_key(256, KeyPurpose::Wrap)?
    .active()
    .send()?
    .unique_identifier;
let wrapped = client.get_wrapped_key(for_invoices, &wrapping_key, None).send()?;
let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
let copied = client
    .register_wrapped_key(CryptographicAlgorithm::Aes, 256, wrapped, &wrapping_key, usage, None)?
    .active()
    .send()?
    .unique_identifier;

// A certificate for the request, signed by an authority of the server.
let version = client.version();
let certificate = client
    .certify_csr(&std::fs::read("request.pem")?)?
    .attribute(Link::new(LinkType::CertificateLink, "the authority").to_attribute(version)?)
    .send()?
    .unique_identifier;
```

The same is in the page of the shortcuts of each language, [below](#shortcuts-in-each-language).

### Data in one call, or an envelope

| | `encrypt_aes_gcm`, `encrypt_chacha20_poly1305` | [`Envelope`](envelope.md) |
|---|---|---|
| Where it is encrypted | In the server: the data goes there | In the program: only a key goes to the server |
| How much | What fits in a message | Any size, files too |
| What it gives | Four fields, stored as the program likes: it has no format | One piece of bytes with a format of its own, which the other languages open too |
| How many | Less than 2^32 with a key (NIST SP 800-38D) | A data key for each message |

Use the first for a small value, such as a card number, where the program must not have a key
in its memory; and the envelope for the rest.

### What each sends, and what it does not

- **Encrypt and decrypt.** The *Cryptographic Parameters* of the algorithm, whole: a nonce of 96
  bits that the server makes (*Random IV*) and a tag of 16 bytes. An answer without one of them is
  an invalid response, since the data could never be decrypted; and so is one of another size, which
  `encrypt` and `decrypt` take. The additional data is not kept in
  the result: it is given again to decrypt. Nor is the algorithm: the program knows which of the two
  calls it was. In the languages where more can be said after the call, what is sent is looked at
  last: other *Cryptographic Parameters*, data in parts, a nonce to encrypt with, and a nonce or a tag
  of another size are refused before anything is sent. A request taken out of the
  call with `request()` (Java, C#, C++), to put it in a batch, goes as the program left it: nothing
  looks at it again, nor at what the server answers. If the server refuses to decrypt, the hint of
  the error says that the key, the data, the nonce, the tag and the additional data have to be the
  same; the server does not say which was not.
- **Find by name.** A *Locate* of every type of object, on-line or archived. A certificate, or a
  key of a pair, may have the name of a key. The answer has *one* only if exactly one was found; if
  it has not, *all* says whether there is none or there are several. A server may have more than it
  gives, and says so: then there is no *one* either, and *all* is not whole.
- **Derive.** With HKDF each use needs an `info` of its own: the purpose is not part of what is derived,
  and the same `info` for two of them gives the same bytes. SHA-256, if another is not said; SHA-1 is refused. PBKDF2 has 600,000 iterations if
  they are not said, what OWASP advises for HMAC-SHA-256, and that number will not change, since it
  would give another key.

  > [!WARNING]
  > With fewer iterations a password is guessed sooner. Say another number only for a key that was
  > derived with it. Less than 1,000 are refused (NIST SP 800-132), and so is a salt of less than 16
  > bytes.

  The password is an object of the server, a *Secret Data* for *Derive Key*: KMIP takes it so, and not
  as a text.
- **Wrapped keys.** The bytes of the key, wrapped alone (*No Encoding*). How it is
  wrapped is said, the same, in the three places where KMIP has it: in the key that
  `create_aes_key` makes to wrap, in the *Get*, and in the *Register* or the *Import*. A server has
  to refuse in the *Get* what the wrapping key does not say (KMIP 2.1 §7.18).

  | `how` | |
  |---|---|
  | Padded, if it is not said | AES Key Wrap with padding (RFC 5649): a key of any size |
  | Unpadded | AES Key Wrap (RFC 3394): 16 bytes or more, in eights. The wrapping key has to say it: its *Cryptographic Parameters* are added when it is made |
  | Of the key | It is not said, and the server takes what the wrapping key says: only for one that refuses the other two |

  A key that comes in clear, or wrapped with another or in another way, is an invalid response, and is
  not given. *Import* asks the server to unwrap the key before it stores it; more servers take the
  *Register*. A wrapping key that was made without parameters gets them with an *Add Attribute* of those of
  AES Key Wrap with padding. PyKMIP 0.11.0 refuses *Cryptographic Parameters* in a *Create*, and these
  three calls do not work there; a key to wrap is made there with
  `create_aes_key(256, KeyPurpose::Encrypt)` and `.usage(WRAP_KEY | UNWRAP_KEY)`, which has none.
- **A certificate for a CSR.** A PKCS#10 request, sent in DER. The server signs with its authority. One
  that has several, or none of its own, takes it from a link of the new certificate to that of the
  authority (*Certificate Link*). If one asks for the private key of the authority, it is a *Private Key
  Link*, which others refuse.
- **Ready for post-quantum.** What *Query* says (*Quantum Safe Capability*, the profile *Quantum Safe
  Server*, *Encapsulate* and *Decapsulate*) and the group that TLS agreed on. What the server does not
  say is *not known*, and is never taken for a yes. In KMIP 2.0 and 2.1 *Encapsulate* is not known: they
  do not have it, and the server may in 3.0.

### Post-quantum keys

A pair made from a seed, a private key registered or imported by its seed, the seed taken out, and
a key that says for how many years it has to protect: [post-quantum keys](post-quantum.md).

### Whether a key may leave the server

No shortcut that makes, derives or registers a key says whether it may be taken out: **the server
decides**, and KMIP has it take *Sensitive* as false if the program does not say it. Two attributes
forbid it:

| | The attribute | In the request |
|---|---|---|
| The key leaves only wrapped with another | *Sensitive*, true | `.sensitive(true)` in Rust; an attribute more in the others |
| It never leaves, not even wrapped | *Extractable*, false | `.extractable(false)` in Rust; an attribute more in the others |

A server that does not know them may refuse the request, as PyKMIP 0.11.0 does with a *Create*.

## Shortcuts in each language

The Rust client has a call for each operation, and from 1.6.0 on so do Java, C#,
C++ and Go. Those that programs write most have refinements of their own; the
others take what Rust's take, and any other field is set with `with` (in Go, in
the request that the function gives). In Python and Node.js the method of each
operation takes every field. C has functions for some requests, and the program
fills the structure of the rest.
[rust/shortcuts.md](rust/shortcuts.md) lists every call and refinement of
the Rust client and says which the bindings have.

### A batch in every language

A batch is the same thing everywhere: requests added one by one, each
giving a receipt; one message; each result asked for with its receipt.
It starts from the client, or the asynchronous pool, that sends it.

| Language | Start | Add | Send | A result |
|---|---|---|---|---|
| Rust | `client.batch()` | `batch.add(&call.into_request())?` | `batch.send()?` | `results.get(&receipt)?` |
| Java | `client.batch()` | `batch.add(call.request())` | `batch.send()` | `results.get(receipt)` |
| C# | `client.Batch()` | `batch.Add(call.Request)` | `batch.Send()` | `results.Get(receipt)` |
| C++ | `client.batch()` | `batch.add(request)`, or `batch.add_<operation>(request)` | `batch.send()` | `results.get(receipt)` |
| Python | `client.batch()` | `batch.create_aes_key(...)`, one method per operation | `batch.send()` | `results.get(receipt)` |
| Go | `client.NewBatch()` | `batch.Add(request, &response)`, with the request of a function such as `kmipkit.NewGetRequest(id)` | `batch.Send(ctx)` | `results.Err(receipt)`, the response already filled |
| Node.js | `client.batch()` | `batch.createAesKey(...)`, one method per operation | `await batch.send()` | `results.get(receipt)` |
| C | `kmip_batch_new(client)` | `kmip_batch_add_<operation>(batch, &request, &receipt, &error)` | `kmip_batch_send(batch, &results, &error)` | `kmip_batch_get_<operation>(results, receipt, &response, &error)` |

In Go the functions that make a key, or read one, give an error too, and it is looked at before:

```go
request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt)
if err != nil {
	return err
}
receipt, err := batch.Add(request, &response)
```

Each guide's batches page has the whole of it:
[Rust](rust/batches.md), [Java](java/batches.md), [C#](csharp/batches.md), [C++](cpp/batches.md),
[Python](python/batches.md), [Go](go/batches.md), [Node.js](node/batches.md), [C](c/batches.md).

## Retiring an object

Taking an object out of use takes one or two operations, depending on its
state: KMIP destroys an object only in the Pre-Active or Deactivated state
(KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed Compromised
(the state model, §4.57), so an Active object is revoked first; and a server
may refuse to revoke an object that is not Active (Eviden KMS 5.30.0, formerly Cosmian KMS,
refuses it for a Pre-Active one, unless the reason is a compromise). So
every language has *retire*, a
convenience of this library over standard operations, not an operation of
KMIP. It sends, each in a message of its own:

1. *Get Attributes* of the object's *State*, unless the program gives the
   state it knows. Only the state is read: an attribute of the answer the
   library cannot read is set aside, whatever the options say;
2. only if the state is *Active*, *Revoke* with the reason given. In KMIP
   3.0 *Revoke* always makes the object Compromised (§6.1.51), so there it is
   *Deactivate*, unless the reason is a compromise (*Key Compromise*, *CA
   Compromise*, *AA Compromise*). KMIP has fewer reasons to deactivate than
   to revoke: the code sent is *Unspecified*, and the message, that of the
   reason or the name of its code (`Superseded`);
3. *Destroy*, whose response it returns.

> [!WARNING]
> **The object is destroyed, and that cannot be undone**: what only that key opens is lost.

An object whose state the server does not give is destroyed without
revoking it. The first request that fails ends the call with its error,
and what was done stays done.

The identifier is the one the server gave, as it gave it: a server of KMIP
3.0 may name its objects by a *Reference*, and take nothing else back. The
*ID Placeholder* and a place in a batch are refused, and nothing is sent:
each request goes in a message of its own, and there is no earlier one that
they could name.

| Language | Retire | The state already known |
|---|---|---|
| Rust | `client.retire(id, reason).send()?` | `.state(State::Active)` |
| Java | `client.retire(id, reason).send()` | `.state(State.ACTIVE)` |
| C# | `client.Retire(id, reason).Send()` | `.WithState(State.Active)` |
| C++ | `client.retire(id, reason)` | `spec::State::Active` as the third argument |
| Python | `client.retire(id, reason.to_item())` | `state=State.ACTIVE` |
| Go | `client.Retire(ctx, id, reason)` | `kmipkit.WithState(kmipkit.StateActive)` |
| Node.js | `await client.retire(id, revocationReason(code))` | `State.ACTIVE` as the third argument |
| C | `kmip_retire(client, &id, reason, 0, &destroyed, &error)` | `KMIP_STATE_ACTIVE` instead of 0 |

The reason is a *Revocation Reason*: `RevocationReason::new(code)` in
Rust; in the bindings an item of that structure, as each makes one: Java
`Structures.revocationReason(code)`, C# `Structures.RevocationReason(code)`, C++ `Structures::revocation_reason(code)`,
Python `RevocationReason(...).to_item()`, Go `kmipkit.RevocationReason{...}`, Node.js `revocationReason(code)`,
C `kmip_item_revocation_reason`.

Another call of several requests, `encapsulate_aes_key` and `decapsulate_aes_key`, gives two sides
the same AES key from ML-KEM ([post-quantum keys](post-quantum.md#agreeing-on-a-key)).

### Where retire is

Retire is wherever the shortcuts send something: on every client, on a
client a pool lends, and on every asynchronous pool, where it returns as
the other shortcuts return there (a future, a coroutine, a callback). The
asynchronous pool sends its requests one after the other on one of its
connections, without blocking the caller.

| Language | A client (and one a pool lends) | A synchronous pool itself | An asynchronous pool |
|---|---|---|---|
| Rust | `client.retire(..)` | `pool.acquire()?.retire(..)`: a pool lends clients and has no calls of its own | `pool.acquire().await?.retire(..).send().await` (`aio::Pool` lends `aio::Client`s) |
| Java | `client.retire(..)`, `RetireCall<DestroyResponse>` | `pool.acquire().retire(..)`: as in Rust | `pool.retire(..).send()`, `RetireCall<CompletableFuture<DestroyResponse>>` |
| C# | `client.Retire(..)`, `RetireCall<DestroyResponse>` | `pool.Acquire().Retire(..)`: as in Rust | `await pool.Retire(..).Send()`, `RetireCall<Task<DestroyResponse>>` |
| C++ | `client.retire(..)`, which sends at once | `pool.acquire().retire(..)`: as in Rust | `pool.retire(..)`, a `std::future<DestroyResponse>` |
| Python | `client.retire(..)` | `pool.acquire().retire(..)`: as in Rust | `await pool.retire(..)` |
| Go | `client.Retire(..)` | `pool.Retire(..)`: a Go pool has the methods of a client | `pool.Retire(..)`, which waits for the answer as the pool's other methods do |
| Node.js | `await client.retire(..)` | `await pool.use((client) => client.retire(..))`: as in Rust | `await pool.retire(..)` |
| C | `kmip_retire` | `kmip_pool_acquire`, then `kmip_retire`: as in Rust | `kmip_async_retire`, whose completion receives a `kmip_destroy_response` |

**Not in a batch.** A batch is one message whose requests the server
carries out in one go, and retire is up to three messages, the second and
third depending on the answer to the first. So it has no request of its
own: Python's `Batch`, which has a method for each shortcut, has no
`retire`, and no `retire` gives anything to `batch.add` in any language.
In a batch, write what retire would send, *Revoke* and then *Destroy*
(of an object you know to be Active), with the requests of their
shortcuts.

### A tag or an Attribute Reference

Rust's `delete_attribute(id, ...)` and `.attribute(...)` of
`get_attributes` take an `impl Into<AttributeReference>`, and every binding
takes the same three forms:

- **a tag**: the *Attribute Reference* to the attribute of that tag, a
  standard one (*State*) or one with a tag of a vendor;
- **the name of a vendor attribute**, its *Vendor Identification* and its
  *Attribute Name* ([vendors.md](vendors.md#vendor-attributes-by-vendor-and-name));
- **an *Attribute Reference* item**, sent as it is.

| Language | A tag | The name of a vendor attribute | An item |
|---|---|---|---|
| Rust | `delete_attribute(id, Tag::State)`, `.attribute(Tag::State)` | `("example", "tier")` | `AttributeReference` |
| C | `kmip_item_attribute_reference(KMIP_TAG_STATE)` | `kmip_item_vendor_attribute_reference("example", "tier")` | built with `kmip_item_structure` |
| Java | `deleteAttribute(id, Tag.STATE)`, `.attribute(Tag.STATE)` | `VendorAttributeName.of("example", "tier")` | `Item` |
| C# | `DeleteAttribute(id, Tag.State)`, `.WithAttribute(Tag.State)` | `("example", "tier")` | `Item` |
| C++ | `delete_attribute(id, Tag::State)`, `.attribute(Tag::State)` | `{"example", "tier"}` | `Item` |
| Python | `delete_attribute(id, Tag.STATE)`, `attribute_references=[Tag.STATE]` | `("example", "tier")` | `Item` |
| Go | `NewDeleteAttributeRequest(id, kmipkit.TagState)`, `WithAttributeReference(kmipkit.TagState)` | `kmipkit.VendorAttributeName{...}` | `*Item` |
| Node.js | `deleteAttribute(id, Tag.STATE)`, `attributeReferences: [Tag.STATE]` | `['example', 'tier']` | `Item` |

## Destroying an object and all trace of it

*Destroy* leaves a record of the object: its names, its dates, its links. In KMIP 3.0 *Obliterate* erases it too.
From 2.0.0 on two calls do both, on purpose: a **plan**, which only reads and says what would be done, for a
person or a program to look at; and a **purge**, which does what the plan says if the server and the object are still those of the plan.

> [!WARNING]
> **A purge destroys the object for ever.** What only that key opens is lost: data, and every key that was
> wrapped with it, which then opens nothing either. KMIP does not list them: a plan without links does not say
> that nothing depends on the key. Lost too is every record in the server that the key existed: its names, its
> dates, its links. No call brings any of it back.
>
> **KMIP has no request that compares and destroys.** Between the last look and *Destroy* there is a moment in
> which another program can begin to use the object, or give it a name: it is destroyed all the same. Or it can
> put another object in its place with the same identifier, and then that one is destroyed. While a purge runs
> nobody else should change the object; and where keys are imported with their identifiers, stop that first. The
> library cannot check either.
>
> **Not all that the plan shows is compared.** The purge looks at the server and its version of KMIP, and of the object at
> its type, its *Initial Date*, its state and its names. The algorithm, the length and the **links** of the plan are only for you to
> read: a link that is new since then, such as that of a key derived from it, stops nothing. Look at the plan just
> before.
>
> **A server restored from a copy passes the check.** It says that it is the same server, and has the same
> objects with the same dates. So does another server of the same product that has neither a name nor a serial
> number, if it has the object: the plan says when that is so. Look at which address the program goes to.
>
> **What changes the connection underneath is not seen**: a transport of your own, or a proxy, that goes to another
> server without closing the connection. The step then goes where nobody looked. A transport of your own has to fail
> when it loses its connection, and not open another by itself.
>
> **What stays**: the audit log and the backups of the server, the links of other objects to this one, the keys
> derived from it, and the copies given out or wrapped. `confirmed` says that the server no longer shows the
> object to this client, and nothing of its disks.

| Language | The plan | The purge | Through an asynchronous pool |
|---|---|---|---|
| Rust | `client.plan_purge(id, reason)?` | `client.purge(&plan)?` | The same of an `aio::Client`, awaited |
| Java | `client.planPurge(id)` | `client.purge(plan)` | `pool.planPurge(id)`, `pool.purge(plan)` |
| C# | `client.PlanPurge(id)` | `client.Purge(plan)` | `pool.PlanPurgeAsync(id)`, `pool.PurgeAsync(plan)` |
| C++ | `client.plan_purge(id)` | `client.purge(plan)` | `pool.plan_purge(id)`, `pool.purge(plan)` |
| Python | `client.plan_purge(id)` | `client.purge(plan)` | `await pool.plan_purge(id)`, `await pool.purge(plan)` |
| Go | `client.PlanPurge(ctx, id, nil, nil)` | `client.Purge(ctx, plan, nil)` | The same of an `AsyncPool` |
| Node.js | `await client.planPurge(id)` | `await client.purge(plan)` | The same of an `AsyncPool` |
| C | `kmip_plan_purge` | `kmip_purge` | `kmip_async_plan_purge`, `kmip_async_purge` |

Each takes a reason too, as [retiring](#retiring-an-object) does, or none; and what each request is sent with: settings, a
time limit and fields of the header.

**The plan** says who the server is, and of the object its type, date, state, names, algorithm, length and links; and
the steps. An *Active* object is deactivated first, or revoked if the reason is a compromise; one that is destroyed
already is only erased. No link is followed: the other key of a pair needs a plan of its own.

**The purge** asks again who the server is and what the object is. If one of these is not as in the plan (another
server or version, another type, *Initial Date* or state, a name that it did not have, no such object), the error is of the kind
`PlanChanged` and nothing was touched. A name less is no change, and the algorithm, the length and the links are not
looked at again. Then it sends each step once, and if one is
refused or has no answer it sends no other: the error says what was done, each with whether it is sure. After
either, make another plan. **A plan is for now**: purge with it at once, and do not keep it for another day. That a
key is in use does not show in KMIP, and one that was not when it was planned may be now.

A step goes only on the connection on which the server and the object were looked at. If that one is lost before the
step leaves, both are looked at again on another; the third time that it is lost nothing else is sent. So a purge needs
a connection that is kept: with one for each request (`Connection::PerRequest`) the plan and the purge are refused
before anything is sent, and a server that closes after each answer is neither planned nor purged. There a program does it by itself:
it [retires](#retiring-an-object) the object, looks with *Get Attributes* that its *State* is *Destroyed*, and asks for
*Obliterate*, whose request every language has. Nothing tells it then that each request went to the same server, so
it has to know which ones answer at that address.

| What it says | What it means |
|---|---|
| `Obliterate does not exist in KMIP 2.1` | It is of KMIP 3.0 only. Nothing was sent. [Retiring](#retiring-an-object) destroys the object in every version, and leaves its record. |
| `the server does not list Obliterate...` | The server does not do all the steps, and nothing was touched. |
| `the server is another: its Server Serial Number...` | Another server answers at that address, or another node of a cluster whose nodes have a number each. Make the plan and purge on one node. |
| `... is not found, which is not that it is destroyed` | The server says so too of an object that this client may not see. Nothing was touched. |
| `a purge needs a connection that is kept...` | The client opens one for each request. Nothing was sent. Use the default, `Connection::Persistent`. |
| `the connection was closed each time...` | The server closes after each answer, or something on the way does. What is read of the object, and each step, go only where the server was asked who it is. |
| `Deactivate was refused` | The server takes no reason there (keytend 0.10.0-rc.1): make the plan without one. Nothing was touched. |
| `the object is destroyed; its record stays` | The server refused *Obliterate* after *Destroy*. Utimaco ESKM 8.54.9 refuses it, and *Deactivate* too, so that there an *Active* object is not touched. |

It was tried on 2026-12-31 on keytend 0.10.0-rc.1, over TTLV, JSON and XML, from the six states: it is a server for
tests, in one node. There a reason that is not a compromise is refused, and the purge stops at *Deactivate* with the
object untouched: give none. No product of a manufacturer has been tried.

## Rotating a key or a pair in one call

From 2.0.0 on one call replaces a key with a new one of the same kind, which takes its name: a symmetric key
with *Re-key*, and a pair, by its private key, with *Re-key Key Pair*. It follows the rules of
[rotating a key](agility.md#rotating-a-key) of crypto-agility, without a policy and without a mark.

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**, which *Encrypt* answers with. After this
> call the name leads to the new key, which does not decrypt what the old one encrypted.
>
> **Look at the problems of the answer.** Once the new key is made the call does not fail: it can say that the
> new key is not *Active*, or that the name did not move, and then a program that looks for the key by its name
> goes on with the old one.

| Language | The call | Through an asynchronous pool |
|---|---|---|
| Rust | `client.rotate_key(id).send()?` | The same of an `aio::Client`, awaited |
| Java | `client.rotateKey(id)` | `pool.rotateKey(id)` |
| C# | `client.RotateKey(id)` | `pool.RotateKeyAsync(id)` |
| C++ | `client.rotate_key(id)` | `pool.rotate_key(id)` |
| Python | `client.rotate_key(id)` | `await pool.rotate_key(id)` |
| Go | `client.RotateKey(ctx, id, nil)` | `pool.RotateKey(ctx, id, nil)` |
| Node.js | `await client.rotateKey(id)` | `await pool.rotateKey(id)` |
| C | `kmip_rotate_key` | `kmip_async_rotate_key` |

The key is given by its identifier, or as an identifier that is a name: then the library looks for the one
*Active* key that has it, in every version of KMIP, and none or several is an error. Of a pair whose two keys have
the same name, give the identifier of the private key.

- **Before**, it reads the key. One that is not *Active*, that was replaced already (the error says by which key: rotate
  that one), whose dates would leave the new one without protecting
  data, or that is neither a symmetric key nor the private key of a pair is refused (the kind `Refused`), and nothing
  has changed. To replace again a key that was replaced is *Re-key* itself.
- **The *Re-key* is sent once.** If it has no clear answer the error is that of a call of several requests that
  stopped: it says what may have been done, the new key if the server tells it, and that it is not to be
  repeated without looking.
- **After**, the new key is activated if the server did not, unless its algorithm, its length or its usage are not
  those of the old one. The answer has both keys, or both pairs, with the state of each as it was read, and the
  problems, each with a kind and a text.
- **The old key stays** as the server leaves it: it is neither revoked nor destroyed. Some servers deactivate it.

Two programs that rotate the same key at once may replace it twice: rotate it from one place. The *Offset*, and
other attributes for the new key, are of *Re-key* itself.

## Where the shortcuts are tested

Each binding but that of Node.js checks that the request every shortcut
builds is the one the request form builds: `ShortcutsTest` in Java and C#, `tests/test_shortcuts.cpp` in C++
(some of them), `tests/test_shortcuts.py` in
Python, `shortcuts_test.go` in Go, and the C tests of `crates/kmipkit-ffi`
(`tests/c/abi.c`). Then it sends to the test server of the repository
those of the operations that server carries out
([testing](testing.md#the-fake-server)). A shortcut of an operation it
does not carry out (*Certify*, *Sign*, *MAC*...) is compared with the
request form only, or sent and refused as not supported, which shows that
the message went through. The tests of Node.js send some of them to that
server, and compare none.

A shortcut is the same in every binding: it takes the arguments the Rust
call takes, all of them required, and fills the same defaults. Where a
language adds something, it is a convenience over the same request (an
identifier as a string or an `Id` in Java and C#; `object_type=` for an
object the library does not know, in Python); each binding's page says so.
In one thing Go has less: the data of its cryptographic shortcuts is bytes. The
output of an earlier request of a batch, which the other languages take there
too, is given in the request the shortcut builds
([go/shortcuts.md](go/shortcuts.md#a-field-no-shortcut-covers)).

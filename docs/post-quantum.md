# Post-quantum keys: ML-DSA and ML-KEM

Two kinds of keys that a quantum computer is not known to break, made and
used in the server:

- **ML-DSA** (FIPS 204) signs and verifies, as RSA and ECDSA do.
- **ML-KEM** (FIPS 203) gives two parties the same secret. The sender uses
  the receiver's public key and gets a secret and some bytes to send; the
  receiver gets the same secret from those bytes with the private key.

The private keys and the secrets stay in the server. What a program sees is
the signature and the bytes to send. The connection itself is another
matter: a post-quantum key exchange in TLS is a setting of the connection
(in [Rust](rust/connecting.md#key-exchange-groups-and-post-quantum-tls), and
in the page *Connecting* of each language).

Every language does it with the ordinary operations, and has an example that
does everything on this page:

| Language | How | The example |
|---|---|---|
| Rust | [rust/post-quantum.md](rust/post-quantum.md) | [`post_quantum.rs`](../crates/kmipkit/examples/post_quantum.rs) |
| C | [c/post-quantum.md](c/post-quantum.md) | [`post_quantum.c`](../crates/kmipkit-ffi/examples/post_quantum.c) |
| Java | [java/post-quantum.md](java/post-quantum.md) | [`PostQuantumExample.java`](../bindings/java/examples/PostQuantumExample.java) |
| C# | [csharp/post-quantum.md](csharp/post-quantum.md) | [`PostQuantumExample.cs`](../bindings/csharp/examples/PostQuantumExample.cs) |
| C++ | [cpp/post-quantum.md](cpp/post-quantum.md) | [`post_quantum.cpp`](../bindings/cpp/examples/post_quantum.cpp) |
| Python | [python/post-quantum.md](python/post-quantum.md) | [`post_quantum.py`](../bindings/python/examples/post_quantum.py) |
| Go | [go/post-quantum.md](go/post-quantum.md) | [`post_quantum`](../bindings/go/examples/post_quantum/main.go) |
| Node.js | [node/post-quantum.md](node/post-quantum.md) | [`post-quantum.ts`](../bindings/node/examples/post-quantum.ts) |

All of them print this:

<!-- output: post_quantum -->
```text
ML-DSA-65: a signature of 3309 bytes
the document: valid = true
an altered document: valid = false
ML-KEM-768: 1088 bytes to send
the receiver reads: hello, receiver
```

## It needs KMIP 3.0

| What | KMIP 3.0 | KMIP 2.0 and 2.1 |
|---|---|---|
| The algorithms ML-DSA and ML-KEM | Yes | No |
| *Encapsulate* and *Decapsulate* | Yes | No |
| *Create Key Pair*, *Sign*, *Signature Verify*, *Derive Key* | Yes | Yes, with other algorithms |

With a server that only speaks 2.0 or 2.1, the library refuses the request
and sends nothing. The error says why:
`Cryptographic Algorithm ML-DSA-65 does not exist in KMIP 2.1`.

> INTEROP: Eviden KMS (formerly Cosmian KMS) 5.30.0 speaks KMIP 2.1 and takes the numbers that
> KMIP 3.0 gives these algorithms, as an extension of its own (D22 of
> [its report](interop/cosmian-kms-5.31.0.md)). The library lets a program
> send an algorithm as a bare number. That server has no *Encapsulate*. It
> is not KMIP 2.1, and another server may refuse it.

## Making the keys

- **No length.** `ML-DSA-65` and `ML-KEM-768` name a parameter set, which
  fixes the sizes. KMIP 3.0 asks for a *Cryptographic Length* only when the
  algorithm has more than one. `create_key_pair_of(algorithm)` makes the pair
  from its algorithm alone, with the usage below, and with `.active()` ready to use
  ([shortcuts](shortcuts.md#what-the-shortcuts-fill)). The examples write the
  request with its fields.
- **Usage.** ML-DSA: *Sign* on the private key, *Verify* on the public one.
  ML-KEM: KMIP has no usage for encapsulation; the examples give *Key
  Agreement* to both keys.
- **Both keys start Pre-Active** and each is activated on its own.

> INTEROP: Utimaco ESKM 8.54.9 does not have these algorithms. Without a
> *Cryptographic Length*, which KMIP 3.0 does not ask for, it says that the
> length is missing; with one, tried on 2026-12-22, it says *Feature Not
> Supported* (E11 of [its report](interop/utimaco-eskm-8.54.9.md)).

## Signing

*Sign* with the private key and *Signature Verify* with the public key, with
no cryptographic parameters: the key says the algorithm. An altered document
is not an error; the answer says *Invalid*. Compare the *Validity Indicator*
with *Valid*, and take anything else as a refusal.

A context, or signatures that are always the same for the same message, are said
in the parameters: each language makes them ready to use, for ML-DSA, for its form that
signs the hash of the message and for SLH-DSA, and gives the algorithm of a security
category ([shortcuts](shortcuts.md#what-the-shortcuts-fill) has the links).

## Agreeing on a key

1. The sender calls *Encapsulate* with the public key. The server keeps the
   secret as a *Secret Data* object and returns its identifier and the bytes
   to send.
2. The receiver calls *Decapsulate* with the private key and those bytes.
   The server keeps the same secret as another object. The two sides may use
   two servers.
3. Each side derives a key from its secret with *Derive Key*. The same
   method and the same *Derivation Data* give the same key.

Give the secret the usage *Derive Key* and an *Activation Date*, in the
attributes of steps 1 and 2; without the date it cannot be used until it is
activated.

**Altered bytes give no error.** ML-KEM answers with another secret. The two
sides find out when the key does not work, so use it with something that
notices: AES-GCM, as the example does, or a MAC.

**ML-KEM does not say who sent it.** Anyone with the public key can
encapsulate. If it matters, sign the bytes, with ML-DSA for instance.

The examples derive with HMAC (SHA-256), which the first three servers of
[the reports](interop/README.md) take; of those three, HKDF only Eviden KMS 5.30.0.

From 2.0.0 on one call does the three steps and destroys the secret: `encapsulate_aes_key` on one
side and `decapsulate_aes_key` on the other, in the page of each language (*An AES key in one
call*). It derives with HKDF (SHA-256), with no *Salt* and the information as *Derivation Data*,
which is not what the examples derive: use the call on both sides, or the same steps on both.

## Moving a key that signs to ML-DSA

For a key made by the recipe of a policy ([crypto-agility](agility.md)). It needs KMIP 3.0, and the names in this section
are those of Rust. Which way it is depends on where the verifiers get the public key that they trust.

**They keep it**, as a file, a certificate or a setting. Then the new public key has to reach them all before
anything is signed with it alone:

1. Make a pair by a new recipe, with ML-DSA and a name of its own (`create_key`), and activate both keys.
2. Give its public key to every verifier: *Get* gives it, or ask for a certificate of it.
3. Meanwhile sign with both pairs (`sign_dual`). A verifier that has only the old key looks at one signature, and
   the others at both ([two signatures](agility.md#two-signatures)).
4. When every verifier has the new key, sign with the new pair alone, by its name.

**Do not call `migrate` here.** It would make another pair, which no verifier has, and programs would sign with
it at once.

**They ask the server for it** each time, by the name of the pair and `-public` or by the identifier that comes
with the signature. Then `migrate` does it:

1. Change the recipe of the key to ML-DSA in the policy.
2. Look at the plan: `plan_migration` says what would change, and changes nothing
   ([what it has](agility.md#what-it-would-do)). If the old public key has a certificate, the new one needs its own.
3. `migrate` makes the new pair, tries it, and gives it the name ([replacing a key](agility.md#replacing-a-key)).
   Programs that ask for the key by its name sign with it from that moment: every verifier has to know ML-DSA
   before. Look at the problems of its answer.

In both, **keep the old pair** while somebody verifies what it signed. Nothing here destroys it.

**An RSA key that encrypts does not move to ML-KEM.** ML-KEM does not encrypt: it agrees on a secret. The plan
says it, as an operation that the new key cannot do. Write a new recipe for the ML-KEM pair, change the program
to [agree on a key](#agreeing-on-a-key) and encrypt with that, and keep the RSA key while there is data under it.

## Running the example

```sh
export KMIP_HOST=... KMIP_CA=... KMIP_CERT=... KMIP_KEY=...
cargo run --example post_quantum
```

`KMIP_CONNECTION=per-request` opens a connection for each request, for a
server that closes it after each answer.

Without a KMIP 3.0 server, the one of the tests does ML-DSA-65 and
ML-KEM-768 with the program `openssl`, 3.5 or later: start it with
`cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs`, type
`post-quantum`, and it answers with the port ([testing](testing.md)). It is
for tests only.

On 2026-12-22 the examples, but that of Node.js, which came later, printed the
lines above against PQCToday
KMIP 0.17.0 over KMIP 3.0, with `KMIP_CONNECTION=per-request`. That server
is a laboratory one.

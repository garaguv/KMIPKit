# Cryptography on the server

Part of the [Java guide](../java.md). The program sends data and gets the
result back; the key never leaves the server. That is what a key management
server is for: nothing that runs the program can leak the key, and the
server decides who may use it.

Every operation on this page is a request to the server: neither the library
nor `javax.crypto` computes any of it. To encrypt in the program with a key that
the server protects, see [envelope encryption](envelope.md). What algorithms and
modes exist is the server's to say (`client.query(...)`, in
[Connecting](connecting.md#what-the-server-supports)).

The fragments use a connected `client` and a `key` that is active
([the life of a key](keys.md#the-life-of-a-key)). Each request starts with
a [shortcut](shortcuts.md) named as the Rust client's call
(`client.encrypt(key, data)`, Rust's `client.encrypt(key, data)`); the
operations that have none (*Hash*, *RNG Retrieve*...) are written in the
[request form](requests.md).

## Encrypt and decrypt

Program: [`Encrypt.java`](../../bindings/java/examples/Encrypt.java).

```java
// How to encrypt: AES in GCM mode, which also authenticates the data.
Item gcm = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .ivLength(96) // in bits
    .tagLength(16) // in bytes: GCM needs both
    .cryptographicAlgorithm(CryptographicAlgorithm.AES)
    .randomIv(true)   // the server makes the IV
    .item();
byte[] plaintext = "the invoice of March".getBytes(StandardCharsets.UTF_8);
// Authenticated but not encrypted: decrypting with other additional data fails.
byte[] context = "customer 42".getBytes(StandardCharsets.UTF_8);

EncryptResponse encrypted = client.encrypt(key, plaintext)
    .parameters(gcm)
    .additionalData(context)
    .send();

// Three things come back, and all three are needed to decrypt: store them
// together. None of them is secret.
byte[] ciphertext = encrypted.data();
byte[] iv = encrypted.ivCounterNonce();
byte[] tag = encrypted.authenticatedEncryptionTag();

DecryptResponse decrypted = client.decrypt(key, ciphertext)
    .parameters(gcm)
    .iv(iv)
    .tag(tag)
    .additionalData(context)
    .send();
System.out.println(new String(decrypted.data(), StandardCharsets.UTF_8));
```

- **Say the parameters.** Without `.parameters(...)` the server
  uses those stored with the key, or its own defaults, which differ between
  servers. Saying them in each request gives the same result on every
  server.
- **A field the server did not send is null.** `encrypted.ivCounterNonce()`
  is null for a mode without an IV, `authenticatedEncryptionTag()` for one
  that does not authenticate.
- **The IV.** `.randomIv(true)` in the parameters asks the server to make it,
  and the answer has it. Without that, and without an IV in the request, some
  servers choose one and others refuse (Utimaco ESKM 8.54.9 does). `.iv(bytes)`
  on the *Encrypt* gives one instead.
- **A wrong tag or other additional data** makes the server refuse the
  decryption: a `KmipException` of the kind `SERVER`.
- **The plaintext is in Java's memory**, in the array given and the array
  returned. `toString()` of a request or response shows only how many bytes
  (`data=<20 bytes>`), and the library erases its own copies; the arrays
  are the program's to erase ([secrets](safety.md#secrets)).
- **Not sent again.** If the connection is lost during an *Encrypt*, the
  library does not repeat it by itself: each use may count against the
  key's usage limits. A program for which repeating is harmless says so in
  its `Retry`
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).

## Parameters ready to use

`Parameters` gives the parameters of the algorithms used most, with every field
that KMIP asks of each, and those whose default in KMIP is not what a program
expects: the mask of OAEP and PSS uses SHA-1 if nobody says another. Any field
can still be changed after, with its method. They send nothing.

```java
// RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
CryptographicParameters pss = Parameters.rsaPss(HashingAlgorithm.SHA_256, 32);
SignResponse signed = client.sign(privateKey, data).parameters(pss).send();
```

| | |
|---|---|
| `Parameters.aesGcm(randomIv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `Parameters.aesCcm(dataLength, ivLength, tagLength, randomIv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `ivLength` bits |
| `Parameters.aesCbcPkcs5(randomIv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `Parameters.aesCtr(counterLength, initialCounterValue, randomIv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `Parameters.aesKeyWrap(withPadding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `Parameters.chacha20Poly1305(randomIv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `Parameters.rsaOaep(hashingAlgorithm, maskHashingAlgorithm, pSource)` | RSA-OAEP, with the hash of its mask and its label |
| `Parameters.rsaPss(hashingAlgorithm, saltLength)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `Parameters.rsaPkcs1V15(hashingAlgorithm)` | RSA PKCS#1 v1.5, to sign |
| `Parameters.ecdsa(hashingAlgorithm)` | ECDSA |
| `Parameters.hmac(hashingAlgorithm)` | HMAC |
| `Parameters.cmac(algorithm)` | CMAC, with AES or Triple DES |
| `Parameters.mlDsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `Parameters.hashMlDsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `Parameters.slhDsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `Parameters.mlKemAlgorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `Parameters.mlDsaAlgorithm(category, preHash)` | The ML-DSA of one: 2, 3 or 5 |
| `Parameters.slhDsaAlgorithm(category, shake, fast, preHash)` | The SLH-DSA of one: 1, 3 or 5 |

- `randomIv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `ivLength` and `counterLength` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initialCounterValue` is where the counter starts, or `null` if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is a `KmipException` of the kind
  `INVALID_REQUEST`: a hash that KMIP has no signature for, a tag of 5 bytes,
  a context of 256.
- What one field says has no function, and `new CryptographicParameters()` sets
  it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode* of
  AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

Program: [`Sign.java`](../../bindings/java/examples/Sign.java).

```java
// RSASSA-PSS with SHA-256, said in every request.
Item pss = new CryptographicParameters()
    .paddingMethod(PaddingMethod.PSS)
    .hashingAlgorithm(HashingAlgorithm.SHA_256)
    .saltLength(32) // that of the digest
    .maskGenerator(MaskGenerator.MGF1)
    .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
    .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
    .item();
byte[] document = "pay 100 to Ana".getBytes(StandardCharsets.UTF_8);

byte[] signed = client.sign(privateKey, document).parameters(pss).send().signatureData();

SignatureVerifyResponse verified = client.signatureVerify(publicKey, document, signed)
    .parameters(pss)
    .send();
boolean valid = verified.validityIndicator() == ValidityIndicator.VALID;
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
The JCA provider says them by itself
([keys of the platform](platform-keys.md)).

A signature that does not match is **not an exception**: the call succeeds
and `validityIndicator()` is `ValidityIndicator.INVALID`. Check it. The
private key needs `CryptographicUsageMask.SIGN` and the public key `VERIFY`
([other key types](keys.md#other-key-types)); the public key can also
be fetched with *Get* and used locally.

A digest the program computed is signed in the request form: a
`SignRequest` with `.digestedData(bytes)` in place of `.data(bytes)`.

## MAC, hash and random bytes

```java
byte[] message = "a message".getBytes(StandardCharsets.UTF_8);

// A message authentication code, and its check.
byte[] mac = client.mac(key, message).send().macData();
MacVerifyResponse checked = client.macVerify(key, message, mac).send();
boolean authentic = checked.validityIndicator() == ValidityIndicator.VALID;

// A digest: no key, the algorithm in the parameters. In the
// request form, as RNG Retrieve below.
byte[] digest = client.hash(new HashRequest()
    .cryptographicParameters(new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item())
    .data(message)).data();

// Random bytes from the server's generator.
byte[] random = client.rngRetrieve(new RngRetrieveRequest().dataLength(32)).data();
```

KMIP 3.0 adds key encapsulation: `client.encapsulate(...)` with a public
key and `client.decapsulate(...)` with the private one.

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.encryptParts`, `decryptParts`, `signParts`, `signatureVerifyParts`, `macParts`,
`macVerifyParts` and `hashParts` take what the operation needs, and give where to add the data, in
pieces of any length. From 2.0.0 on.

```java
CryptographicParameters gcm = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .tagLength(16);
EncryptRequest request = new EncryptRequest()
    .uniqueIdentifier(key)
    .cryptographicParameters(gcm)
    .ivCounterNonce(new byte[] {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}); // another for each message
try (EncryptParts parts = client.encryptParts(request)) {
    byte[] one = parts.add("part one, ".getBytes(StandardCharsets.UTF_8));
    byte[] two = parts.add("part two".getBytes(StandardCharsets.UTF_8));
    EncryptResponse end = parts.finish(); // what was left, the IV and the tag
}
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `finish`.
- **What a *Decrypt* gives before `finish` is not verified**: it is an `Unverified`
  (`unverifiedBytes()`). Keep it apart until `finish` ends well, and delete all of it if it does
  not. Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  future that is cancelled, at any moment. No part is sent twice, whatever `Retry` says.
- Meanwhile the client sends nothing else: it is an `ErrorKind.INVALID_ARGUMENT`. A client of an
  asynchronous pool (`AsyncPool.get()`) has them too, and gives futures.
- `file(path)` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunction.QUERY_CAPABILITIES` is where
  one says it. How much data it takes is its own limit too: one may keep all of it until the tag,
  and refuse it at the end.

To write each request by hand there are `.firstPart()`, `.nextPart(value)` and `.lastPart()`: the
first and the last say so, and each after the first gives the *Correlation Value* of the answer to
the first (KMIP 2.1, section 6.1). The largest message the library reads is a setting, 16 MiB by
default ([settings](settings.md#what-is-accepted)).

## Chaining operations in a batch

In a [batch](batches.md), the data of a request can be the result of an
earlier one, without the program sending it again: `OperationData.outputOf(...)`
and `OperationData.index(n)` in place of the bytes. Each request still
answers with its output, unless it is marked ephemeral
([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

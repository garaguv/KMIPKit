# Cryptography on the server

Part of the [C# guide](../csharp.md). The program sends data and gets the result
back; the key never leaves the server. That is what a key management server is
for: nothing running in the application process can leak the key, and the server
enforces usage policy.

Every operation on this page is a request to the server: neither the library nor
`System.Security.Cryptography` computes any of it. Which algorithms and modes
exist is decided by the server
(`client.Query(...)`, in [Connecting](connecting.md#what-the-server-supports)).
What encrypts in the program is [envelope encryption](envelope.md); to give a key
of the KMS to what takes an `RSA` or an `ECDsa`, see
[platform keys](platform-keys.md).

The fragments assume a connected `client` and an Active `key`
([the life of a key](keys.md#the-life-of-a-key)). Each starts with a
[shortcut](shortcuts.md), but those of *Hash*, *RNG Retrieve*,
*Encapsulate* and *Decapsulate*, which use the [request form](requests.md).

## Encrypt and decrypt

Program: [`Encrypt.cs`](../../bindings/csharp/examples/Encrypt.cs).

```csharp
// AES in GCM mode, which also authenticates the ciphertext and AAD.
var gcm = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96) // in bits
    .WithTagLength(16) // in bytes: GCM needs both
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
    .WithRandomIv(true); // the server makes the IV

byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("the invoice of March");
// Authenticated but not encrypted: decrypting with different AAD fails.
byte[] context = System.Text.Encoding.UTF8.GetBytes("customer 42");

EncryptResponse encrypted = client.Encrypt(key, plaintext)
    .WithParameters(gcm)
    .WithAdditionalData(context)
    .Send();

// Store ciphertext, IV and authentication tag together. None of them is secret.
byte[] ciphertext = encrypted.Data!;
byte[] iv = encrypted.IvCounterNonce!;
byte[] tag = encrypted.AuthenticatedEncryptionTag!;

DecryptResponse decrypted = client.Decrypt(key, ciphertext)
    .WithParameters(gcm)
    .WithIv(iv)
    .WithTag(tag)
    .WithAdditionalData(context)
    .Send();
Console.WriteLine(System.Text.Encoding.UTF8.GetString(decrypted.Data!));
```

- **State the parameters.** Without `.WithParameters(...)` the server falls back
  to attributes stored on the key or its own defaults, which vary across KMS
  products. Passing `CryptographicParameters` explicitly keeps behavior
  consistent.
- **Omitted fields are `null`.** `encrypted.IvCounterNonce` is `null` for modes
  without an IV, and `AuthenticatedEncryptionTag` is `null` for unauthenticated
  modes.
- **IV selection.** `.WithRandomIv(true)` asks the server to make the IV, which it
  returns in `IvCounterNonce`. Without that and without `.WithIv(...)`, some
  servers choose one and others refuse (Utimaco ESKM 8.54.9 does).
- **Tampered ciphertext, tag, or AAD** causes the server to refuse *Decrypt*
  with `KmipServerException` (`ErrorKind.Server`).
- **Plaintext in memory.** `ToString()` on requests and responses shows only
  byte lengths, and `MarshalArena` wipes its temporary native buffers; your own
  `byte[]` buffers should be wiped with `CryptographicOperations.ZeroMemory`
  when done ([secrets](safety.md#secrets)).
- **Not retried by default.** If a connection drops during *Encrypt*, the
  library does not retry automatically because each call may consume key usage
  limits. Opt in explicitly with `Retry.WithAlso(Operation.Encrypt)` when safe
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).

## Parameters ready to use

`Parameters` gives the parameters of the algorithms used most, with every field
that KMIP asks of each, and those whose default in KMIP is not what a program
expects: the mask of OAEP and PSS uses SHA-1 if nobody says another. Any field
can still be changed after, with its property. They send nothing.

```csharp
// RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
CryptographicParameters pss = Parameters.RsaPss(HashingAlgorithm.Sha256, 32);
SignResponse signed = client.Sign(privateKey, data).WithParameters(pss).Send();
```

| | |
|---|---|
| `Parameters.AesGcm(randomIv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `Parameters.AesCcm(dataLength, ivLength, tagLength, randomIv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `ivLength` bits |
| `Parameters.AesCbcPkcs5(randomIv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `Parameters.AesCtr(counterLength, initialCounterValue, randomIv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `Parameters.AesKeyWrap(withPadding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `Parameters.Chacha20Poly1305(randomIv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `Parameters.RsaOaep(hashingAlgorithm, maskHashingAlgorithm, pSource)` | RSA-OAEP, with the hash of its mask and its label |
| `Parameters.RsaPss(hashingAlgorithm, saltLength)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `Parameters.RsaPkcs1V15(hashingAlgorithm)` | RSA PKCS#1 v1.5, to sign |
| `Parameters.Ecdsa(hashingAlgorithm)` | ECDSA |
| `Parameters.Hmac(hashingAlgorithm)` | HMAC |
| `Parameters.Cmac(algorithm)` | CMAC, with AES or Triple DES |
| `Parameters.MlDsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `Parameters.HashMlDsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `Parameters.SlhDsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `Parameters.MlKemAlgorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `Parameters.MlDsaAlgorithm(category, preHash)` | The ML-DSA of one: 2, 3 or 5 |
| `Parameters.SlhDsaAlgorithm(category, shake, fast, preHash)` | The SLH-DSA of one: 1, 3 or 5 |

- `randomIv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `ivLength` and `counterLength` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initialCounterValue` is where the counter starts, or `null` if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is a `KmipException` of the kind
  `InvalidRequest`: a hash that KMIP has no signature for, a tag of 5 bytes,
  a context of 256.
- What one field says has no function, and `new CryptographicParameters()` sets
  it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode* of
  AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

Program: [`Sign.cs`](../../bindings/csharp/examples/Sign.cs).

```csharp
var pss = new CryptographicParameters()
    .WithPaddingMethod(PaddingMethod.Pss)
    .WithHashingAlgorithm(HashingAlgorithm.Sha256)
    .WithSaltLength(32) // that of the digest
    .WithMaskGenerator(MaskGenerator.Mgf1)
    .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa);

byte[] document = System.Text.Encoding.UTF8.GetBytes("pay 100 to Ana");

byte[] sig = client.Sign(privateKey, document)
    .WithParameters(pss)
    .Send().SignatureData!;

SignatureVerifyResponse verified = client.SignatureVerify(publicKey, document, sig)
    .WithParameters(pss)
    .Send();
bool valid = verified.ValidityIndicator == ValidityIndicator.Valid;
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
A `KmipRsa` says them by itself
([keys of the platform](platform-keys.md)).

An invalid signature is **not an exception**: the call succeeds with
`ValidityIndicator == ValidityIndicator.Invalid`. Always check it. The private
key needs `CryptographicUsageMask.Sign` and the public key `Verify`
([other key types](keys.md#other-key-types)).

To sign a precomputed digest, use the request form with
`SignRequest.WithDigestedData(digest)` instead of `WithData`.

## MAC, hash and random bytes

```csharp
byte[] message = System.Text.Encoding.UTF8.GetBytes("a message");

// Compute and verify a MAC.
byte[] mac = client.Mac(key, message).Send().MacData!;
MacVerifyResponse checkedMac = client.MacVerify(key, message, mac).Send();
bool authentic = checkedMac.ValidityIndicator == ValidityIndicator.Valid;

// Server-side digest (request form).
byte[] digest = client.Hash(new HashRequest()
    .WithCryptographicParameters(new CryptographicParameters()
        .WithHashingAlgorithm(HashingAlgorithm.Sha256)
        .ToItem())
    .WithData(message)).Data!;

// Random bytes from the server's RNG (request form).
byte[] random = client.RngRetrieve(new RngRetrieveRequest().WithDataLength(32)).Data!;
```

KMIP 3.0 also provides key encapsulation via `client.Encapsulate(...)` and
`client.Decapsulate(...)`.

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.EncryptParts`, `DecryptParts`, `SignParts`, `SignatureVerifyParts`, `MacParts`,
`MacVerifyParts` and `HashParts` take what the operation needs, and give where to add the data, in
pieces of any length. From 2.0.0 on.

```csharp
var request = new EncryptRequest
{
    UniqueIdentifier = key,
    CryptographicParameters = new CryptographicParameters
    {
        BlockCipherMode = BlockCipherMode.Gcm,
        TagLength = 16,
    },
    IvCounterNonce = new byte[] { 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7 }, // another for each message
};
using EncryptParts parts = client.EncryptParts(request);
byte[] one = parts.Add(System.Text.Encoding.UTF8.GetBytes("part one, "));
byte[] two = parts.Add(System.Text.Encoding.UTF8.GetBytes("part two"));
EncryptResponse end = parts.Finish(); // what was left, the IV and the tag
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `Add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `Finish`.
- **What a *Decrypt* gives before `Finish` is not verified**: it is an `Unverified`
  (`UnverifiedBytes()`). Keep it apart until `Finish` ends well, and delete all of it if it does
  not. Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  part that is cancelled, at any moment. No part is sent twice, whatever `Retry` says.
- Meanwhile the client sends nothing else: it is an `ErrorKind.InvalidArgument`. A client of an
  asynchronous pool (`AsyncPool.GetAsync()`) has them too, with `AddAsync` and `FinishAsync`.
- `File(path)` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunction.QueryCapabilities` is where
  one says it. How much data it takes is its own limit too: one may keep all of it until the tag,
  and refuse it at the end.

To write each request by hand there are `FirstPart()`, `NextPart(value)` and `LastPart()`: the first
and the last say so, and each after the first gives the *Correlation Value* of the answer to the
first (KMIP 2.1, section 6.1). The largest message the library reads is a setting, 16 MiB by default
([settings](settings.md#what-is-accepted)).

## Chaining operations in a batch

In a [batch](batches.md), a cryptographic request can consume the output of an
earlier operation without the program sending it again: pass
`OperationData.OutputOf(Data.Encrypt)` or `OperationData.Index(n)` instead of raw
bytes. Each request still answers with its output, unless it is marked ephemeral
([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

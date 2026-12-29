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
[shortcut](shortcuts.md); operations without shortcuts (*Hash*, *RNG Retrieve*,
*Encapsulate*, *Decapsulate*) use the [request form](requests.md).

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

Data that does not fit in a single message or arrives as a stream can be
processed in chunks using multi-part calls. Mark the first chunk with
`FirstPart()`, pass the server's `CorrelationValue` to subsequent chunks with
`NextPart(correlation)`, and mark the final chunk with `LastPart()`:

```csharp
EncryptResponse first = client.Encrypt(key, System.Text.Encoding.UTF8.GetBytes("part one, "))
    .FirstPart()                     // Init Indicator = true
    .Send();
byte[] correlation = first.CorrelationValue!;

EncryptResponse middle = client.Encrypt(key, System.Text.Encoding.UTF8.GetBytes("part two, "))
    .NextPart(correlation)           // Correlation Value
    .Send();

EncryptResponse last = client.Encrypt(key, System.Text.Encoding.UTF8.GetBytes("part three"))
    .NextPart(correlation)
    .LastPart()                      // Final Indicator = true
    .Send();
```

Each response returns the output produced so far. All six cryptographic
shortcuts (`Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, `Mac`, `MacVerify`)
have `FirstPart()`, `NextPart(byte[])`, and `LastPart()`. In the request form,
these correspond to `WithInitIndicator(true)`, `WithCorrelationValue(bytes)`,
and `WithFinalIndicator(true)` (also available on `HashRequest`). Not every
server supports streaming; query `QueryFunction.QueryCapabilities` to check.
The maximum single message size defaults to 16 MiB
([settings](settings.md#what-is-accepted)).

## Chaining operations in a batch

In a [batch](batches.md), a cryptographic request can consume the output of an
earlier operation without the program sending it again: pass
`OperationData.OutputOf(Data.Encrypt)` or `OperationData.Index(n)` instead of raw
bytes. Each request still answers with its output, unless it is marked ephemeral
([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

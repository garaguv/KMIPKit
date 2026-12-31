# Keys, certificates and attributes

Part of the [C# guide](../csharp.md). The programs named here are in
[`bindings/csharp/examples/`](../../bindings/csharp/examples/README.md), which
says how to run them.

A key on a KMIP server is an *object* with an identifier the server chose, a set
of *attributes* (its name, algorithm, length, what it may be used for) and a
*state*. [kmip.md](../kmip.md) explains the model; this page is how to work with
it from C#. Requests start with the [shortcuts](shortcuts.md), named as the Rust
client's calls; operations that have none use the [request form](requests.md).

## The life of a key

Program: [`KeyLifecycle.cs`](../../bindings/csharp/examples/KeyLifecycle.cs).

A key is created *Pre-Active* (nobody can use it yet), becomes *Active*, and is
revoked (*Deactivated* or *Compromised*) when it is retired. KMIP destroys an
object only in the *Pre-Active* or *Deactivated* state (KMIP 2.1 §6.1.15), and a
*Compromised* one becomes *Destroyed Compromised* (the state model, §4.57), so
an Active key is taken out of use first (*Revoke*, or *Deactivate* in KMIP 3.0):
that works with every server.
The library does not check the state; the server does. A server may not
enforce the rule; Eviden KMS (formerly Cosmian KMS) 5.30.0 does (it refuses with *Wrong Key
Lifecycle State*, in the [verification](../interop/README.md)). KMIP does not
say that *Re-key* changes the state of the old key: some servers leave it
Deactivated after the Re-key (Eviden KMS 5.30.0 does), and it can then be
destroyed without revoking it. Eviden KMS 5.30.0 also refuses to revoke a key
that is still Pre-Active, unless the reason is a compromise.
`client.Retire(id, reason)` does the right thing in every state (below).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`client.Deactivate(...)`), which 2.0 and 2.1 do not have.
`client.Retire(...)` sends whichever is appropriate for the negotiated version.

Eviden KMS 5.30.0 refuses a *Get* of a Deactivated key (including the old key
after a *Re-key*) with *Permission Denied*; `client.Export(...)` returns the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

```csharp
// 1. Create. The server makes the key; it never has to leave it. The usage
//    mask says what the key may do, and the server refuses the rest.
Id created = client.CreateAesKey(256, KeyPurpose.Encrypt)
    .WithName("backups-2026")
    .Send()
    .UniqueIdentifier!;

// 2. Activate: from now on the key can be used.
client.Activate(created).Send();

// 3. Rotate: a new key with the same attributes replaces this one. The
//    server links the two, so the old one can still decrypt old data.
Id rotated = client.ReKey(created).Send().UniqueIdentifier!;

// 4. Retire. Revoking says why, and puts the key in a state KMIP lets be
//    destroyed.
client.Revoke(created, Structures.RevocationReason(
    RevocationReasonCode.CessationOfOperation, $"replaced by {rotated.Text}")).Send();
client.Destroy(created).Send();
```

- **Revoking** with `RevocationReasonCode.KeyCompromise` (or `CaCompromise`)
  leaves the key *Compromised*; any other reason leaves it *Deactivated*, but
  in KMIP 3.0 *Compromised* too (above).
  `.WithCompromisedAt(seconds)` or `.WithCompromisedAt(DateTimeOffset)` records
  when.
- **Destroying** erases the key material; a server may keep the attributes.
  KMIP 3.0 adds `client.Deactivate(...)` and `client.Obliterate(...)`, which an
  older connection refuses locally before sending
  ([versioning.md](../versioning.md)).
- **Archive and recover** (`client.Archive`, `client.Recover`) move an object to
  and from offline storage where supported by the server.

**Retire, whatever the state.** `client.Retire(id, reason)` is a library
convenience over standard KMIP operations. `.Send()` sends, in separate
messages: *Get Attributes* for *State* (setting aside any unreadable attributes);
*Revoke* (or *Deactivate* in KMIP 3.0 for non-compromise reasons) only if
*Active*; and *Destroy*, returning `DestroyResponse`. `.WithState(State.Deactivated)`
skips *Get Attributes* when the current state is already known
([retiring an object](../shortcuts.md#retiring-an-object)).

```csharp
Item reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
client.Retire(key, reason).Send();                                      // Get Attributes, Revoke if Active, Destroy
client.Retire(certificate, reason).WithState(State.Deactivated).Send(); // known state: Destroy only
```

Always clean up created keys in a `finally` block so failed tests or scripts
leave nothing behind on the server.

## Other key types

A key pair creates two objects. Each gets its own usage mask and its own name (in
KMIP a name is of one object only); shared attributes go in *Common Attributes*:

```csharp
// Algorithm and length go in Common Attributes; WithName and WithUsage take
// the private key's first, then the public key's.
CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048, KeyPurpose.Sign)
    .WithName("signing-2026", "signing-2026-public")
    .Send();
Id signingKey = pair.PrivateKeyUniqueIdentifier!;
Id verifyingKey = pair.PublicKeyUniqueIdentifier!;
```

An elliptic curve pair specifies its curve in *Common Attributes* with
*Cryptographic Domain Parameters*:

```csharp
CreateKeyPairResponse ec = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256, KeyPurpose.Sign)
    .WithAttribute(Structures.CryptographicDomainParameters(RecommendedCurve.P256))
    .Send();
Console.WriteLine($"private key {ec.PrivateKeyUniqueIdentifier}");
```

`.WithPrivateKeyAttribute(item)` and `.WithPublicKeyAttribute(item)` add
attributes to one key only.

Deriving a key with PBKDF2 from a secret on the server (*Derive Key* has no
shortcut, so use the request form):

```csharp
// Keep it: the same key needs the same salt.
byte[] salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
Item derivation = Item.Structure(Tag.DerivationParameters,
    new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
    Item.Bytes(Tag.Salt, salt),
    Item.Integer(Tag.IterationCount, 600_000));

Id derived = client.DeriveKey(new DeriveKeyRequest()
    .WithObjectType(ObjectType.SymmetricKey)
    .WithUniqueIdentifiers([Id.Of(key)])
    .WithDerivationMethod(DerivationMethod.Pbkdf2)
    .WithDerivationParameters(derivation)
    .WithAttributes(new Attributes()
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
        .AddInteger(Tag.CryptographicLength, 256)))
    .UniqueIdentifier!;
```

Non-key secrets (passwords, seeds) are stored as *Secret Data* with
[*Register*](#importing-and-exporting-keys). Split keys use
`client.CreateSplitKey` and `client.JoinSplitKey`.

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose.Encrypt`,
`KeyPurpose.Wrap`, `KeyPurpose.Sign` or `KeyPurpose.KeyAgreement`.

```csharp
CreateResponse made = client.CreateAesKey(256, KeyPurpose.Encrypt)
    .WithName("payments")
    .WithActive()
    .Send();
CreateKeyPairResponse signer = client.CreateEcKeyPair(RecommendedCurve.P256, KeyPurpose.Sign)
    .WithName("signer", "signer-public")
    .WithActive()
    .Send();
// KMIP 3.0.
CreateKeyPairResponse ofTomorrow = client.CreateKeyPairOf(CryptographicAlgorithm.MlDsa65).WithActive().Send();
```

| | |
|---|---|
| `CreateAesKey(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `CreateHmacKey(hashingAlgorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `CreateRsaKeyPair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `CreateEcKeyPair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `CreateKeyPairOf(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `CreateSymmetricKey(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `CreateKeyPair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `CreateKeyPair` of *ECDH* and 256 bits, with
the *Recommended Curve* CURVE25519 in the *Cryptographic Domain Parameters*.

`.WithUsage` and an *Activation Date* said after replace what is there.

What is not of the table is a `KmipException` of the kind `InvalidRequest`, and
nothing is sent: an RSA pair of 1024 bits, an AES key to sign, a curve whose
name does not say its length. The two general ones check neither the
length nor the algorithm: the server says it.

`.WithActive()` makes the new object *Active*, ready to use, in the same
request, so that no program finds it half made; it is of *Create*, *Create Key
Pair* and *Register*. It is an *Activation Date* that has passed, one hour ago
(KMIP 2.1 §4.57). **The answer does not have the state.** If a server does not
take the date as one that has passed, because its clock is more than an hour
behind for example, the object is there and is *Pre-Active*, and using it
fails with *Wrong Key Lifecycle State*.
`client.GetAttributes(id).WithAttribute(Tag.State)` says its state, and
`client.Activate(id)` activates it. In the request form,
`Attributes.AddActive()` adds it. A server may refuse the date instead, with
*Invalid Field*, as PyKMIP 0.11.0 does: nothing is made then, and the program
asks again without `.WithActive()` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

Building and reading `Attributes` and `Item` is covered in
[requests, responses, attributes and items](requests.md#attributes). Here are
the server operations on attributes.

**Reading them.**

```csharp
// Only the requested attributes, by tag. Omit WithAttribute to request all.
Attributes read = client.GetAttributes(key)
    .WithAttribute(Tag.State)
    .WithAttribute(Tag.Name)
    .Send().Attributes!;
Item? state = read.First(Tag.State);
if (state?.EnumerationValue is uint stateVal)
{
    Console.WriteLine($"state: {Kmip.ValueName(Tag.State, stateVal)}");
}
Console.WriteLine($"name: {read.Name()}");
foreach (Item attribute in read)
{
    Console.WriteLine(attribute.Describe());
}

// Which attributes exist on the object, without their values (request form).
var has = client.GetAttributeList(new GetAttributeListRequest()
    .WithUniqueIdentifier(key)).AttributeReferences;
Console.WriteLine($"{has?.Count ?? 0} attributes");
```

**Links.** A link to another object is a *Link* structure in KMIP 2.0 and 2.1
(carrying a *Link Type*), and a dedicated attribute per link type in KMIP 3.0
(*Replacement Object Link*...). `Item.LinkTag(linkType, version)` returns the
tag for that version, `Item.Link(linkType, linkedObject, version)` builds the
attribute, and `item.AsLink()` decodes either form as an `ItemLink?`
(`LinkType`, `LinkedObject`):

```csharp
uint replacementTag = Item.LinkTag(LinkType.ReplacementObjectLink, client.Version);
Attributes links = client.GetAttributes(key).WithAttribute(replacementTag).Send().Attributes!;
foreach (Item attribute in links)
{
    if (attribute.AsLink() is ItemLink link && link.LinkType == LinkType.ReplacementObjectLink)
    {
        Console.WriteLine($"replaced by {link.LinkedObject}");
    }
}
```

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `Item.Link` takes an `Id` too
(`Id.Name("new-key")`), and `item.LinkedId()` gives the `Id`, with its kind. From 1.6.0 on.

`item.ObjectType()` says the Object Type of a managed object built as an item (a *Symmetric Key*, a *Certificate*...),
from its tag. From 1.6.0 on.

**Changing them.**

```csharp
// Add one more value to a multi-valued attribute.
client.AddAttribute(key, Item.Text(Tag.ObjectGroup, "finance")).Send();
// Set a single-valued attribute whether or not it existed.
client.SetAttribute(key, Item.Text(Tag.Description, "nightly backups")).Send();
// Add a Name (encoded properly for KMIP 2.x vs 3.0).
client.AddAttribute(key, Structures.Name("nightly-backups")).Send();
// Modify an attribute; WithReplacing specifies which value for multi-valued ones.
client.ModifyAttribute(key, Item.Text(Tag.ContactInformation, "sec@example.com")).Send();
client.ModifyAttribute(key, Item.Text(Tag.ObjectGroup, "accounting"))
    .WithReplacing(Item.Text(Tag.ObjectGroup, "finance"))
    .Send();
// Delete an attribute by tag.
client.DeleteAttribute(key, Tag.ContactInformation).Send();
```

Read-only attributes (algorithm, length) are rejected by the server with
`ResultReason.AttributeReadOnly` or `ResultReason.PermissionDenied`.

**Unreadable attributes.** Attributes from newer KMIP versions or vendors are
preserved intact. Malformed attributes fail decoding with
`ErrorKind.InvalidResponse` unless `UnreadableAttributes.Keep` is set, in which
case they appear in `response.UnreadAttributes`
([interop.md](../interop.md#standard-first-flexible-on-request)).

## Finding objects: Locate

*Locate* returns the identifiers of objects matching all given attributes:

```csharp
foreach (Id found in client.Locate().WithName("backups-2026").Send().UniqueIdentifiers ?? [])
{
    Console.WriteLine(found.Text);
}

// Paginated lookup by multiple attributes.
LocateResponse page = client.Locate()
    .WithAttribute(Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey))
    .WithAttribute(Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes))
    .WithAttribute(Item.Enumeration(Tag.State, State.Active))
    .WithMaximumItems(50)
    .WithOffsetItems(100)
    .Send();
Console.WriteLine($"{page.UniqueIdentifiers?.Count ?? 0} of {page.LocatedItems}");
```

Without attributes, *Locate* returns every object visible to the client.
`LocatedItems` is `null` if the server does not send a total count.

## Importing and exporting keys

Program: [`WrapExport.cs`](../../bindings/csharp/examples/WrapExport.cs).

**Out, in the clear.** *Get* returns the managed object. Servers only release
raw key material if the key is extractable and not sensitive:

```csharp
GetResponse got = client.Get(key).Send();
byte[] bytes = client.KeyBytes(got.Object!);
Console.WriteLine($"{bytes.Length} bytes");
CryptographicOperations.ZeroMemory(bytes); // wipe your copy when done
```

`got.Object` is the managed object `Item` (e.g., *Symmetric Key* containing a
*Key Block*). `client.KeyBytes(obj)` extracts the raw bytes for unwrapped key
formats (`Raw`, `Pkcs1`, `Pkcs8`, `X509`...) and throws `KmipLibraryException`
if the object has none (such as a wrapped key). Pass
`.WithKeyFormat(KeyFormatType.Pkcs8)` to request a specific format.

Note that the `GetResponse` still holds its managed `Item` and raw wire bytes in
the .NET heap until garbage collected ([secrets](safety.md#secrets)).

**Out, wrapped.** The server wraps the key with another key before returning it
so it never travels in the clear:

```csharp
using KmipKit.Types;

var specification = new KeyWrappingSpecification
{
    WrappingMethod = WrappingMethod.Encrypt,
    EncryptionKeyInformation = new KeyInformation
    {
        UniqueIdentifier = wrappingKey,
        CryptographicParameters = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap) // RFC 3394
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes),
    },
    EncodingOption = EncodingOption.NoEncoding,
};

Item wrapped = client.Get(key).WithWrappedWith(specification.ToItem()).Send().Object!;
byte[]? value = SymmetricKey.Of(wrapped).KeyBlock.WrappedKeyValue; // null if it is not wrapped
Console.WriteLine($"{value?.Length} bytes, wrapped");
```

The wrapping key must be Active and have `CryptographicUsageMask.WrapKey`.
Its own *Cryptographic Parameters* have to be those that the request
says, or the server refuses (KMIP 2.1, *Key Wrapping Specification*): make it with them, as
[`WrapExport.cs`](../../bindings/csharp/examples/WrapExport.cs) does.

**In.** *Register* imports key material into the server. `Structures` constructs
the standard managed objects and `Register` infers *Object Type*:

```csharp
byte[] material = File.ReadAllBytes("aes.key"); // the key the program has: 32 bytes
Item obj = Structures.SymmetricKey(Structures.KeyBlock(
    KeyFormatType.Raw, material, CryptographicAlgorithm.Aes, 256));
Id registered = client.Register(obj)
    .WithName("imported")
    .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
    .Send().UniqueIdentifier!;
CryptographicOperations.ZeroMemory(material);
```

`Structures.PrivateKey(block)` and `Structures.PublicKey(block)` wrap asymmetric
keys (`Pkcs8`, `Pkcs1`, `X509`), `Structures.SecretData(SecretDataType.Password, Structures.KeyBlock(KeyFormatType.Opaque, bytes))`
wraps opaque secrets, and `Structures.Certificate(CertificateType.X509, der)`
wraps X.509 certificates. Other object types can be assembled directly with
`Item.Structure`.

**From one server to another.** *Export* returns an object with all its
attributes and *Import* stores it on another server under the same identifier:

```csharp
static void Copy(Client from, Client to, string key)
{
    ExportResponse exported = from.Export(new ExportRequest().WithUniqueIdentifier(key));
    to.Import(new ImportRequest()
        .WithUniqueIdentifier(exported.UniqueIdentifier)
        .WithObjectType(exported.ObjectType)
        .WithObject(exported.Object)
        .WithAttributes(exported.Attributes));
}
```

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```csharp
RegisterResponse storedKey = client.RegisterPrivateKey(File.ReadAllBytes("signer.pem"), CryptographicUsageMask.Sign)
    .WithName("signer")
    .WithActive()
    .Send();
RegisterResponse storedCertificate = client
    .RegisterCertificate(File.ReadAllBytes("signer-certificate.pem"), CryptographicUsageMask.Verify)
    .Send();

Item given = client.Get(storedCertificate.UniqueIdentifier!).Send().Object!;
File.WriteAllText("copy.pem", given.ToPem());
```

| | |
|---|---|
| `RegisterSymmetricKey(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `RegisterPrivateKey(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `RegisterPublicKey(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `RegisterCertificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `item.ToDer()`, `item.ToPem()` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is a `KmipException` of the kind `Configuration`, a
missing usage one of the kind `InvalidRequest`, and nothing is sent. No error
says what the file has.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is null for one that is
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
- **Anything else** is an object: `client.Register(item)` takes a *Secret
  Data*, an *Opaque Object*, a key wrapped by another or one of another
  algorithm. The key and the certificate of a PKCS#12 file are taken out of it
  first (`openssl pkcs12 -in FILE -nodes`), and a certificate request goes to
  *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `.WithKeyFormatType(KeyFormatType.Pkcs8)` of the
  *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts: the
configuration has its name (`name=database-password`) or its Unique Identifier.
The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md).

With `IConfiguration`, in ASP.NET Core or any .NET host, the package
`KmipKit.AspNetCore` does it: [`AddKmipSecrets`](aspnetcore.md#secrets-from-the-kms).
Without that package, copy this function, from
[`ConfigSecretExample.cs`](../../bindings/csharp/examples/ConfigSecretExample.cs).
It takes a *Secret Data*, and no other object of that page, and it accepts one
whose *State* the KMS does not give:

```csharp
using System.Security.Cryptography;
using System.Text;
using KmipKit;
using KmipKit.Spec;

/// <summary>
/// The text of the secret that <paramref name="reference"/> names: <c>name=NAME</c>, or a Unique Identifier. It fails
/// if there is not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it is not text;
/// no error has the value.
/// </summary>
public static string Secret(Client client, string reference)
{
    Exception Failed(string why, Exception? cause = null) =>
        new InvalidOperationException($"{reference}: {why}", cause);

    byte[] value;
    try
    {
        Id id = Id.Of(reference);
        if (reference.StartsWith("name=", StringComparison.Ordinal))
        {
            LocateResponse located = client.Locate().WithName(reference["name=".Length..]).Send();
            IReadOnlyList<Id> ids = located.UniqueIdentifiers ?? [];
            // A server may give the first alone, and say how many there are.
            int count = ids.Count == 1 ? Math.Max(1, located.LocatedItems ?? 1) : ids.Count;
            id = count == 1 ? ids[0] : throw Failed($"the KMS has {count} objects with that name");
        }
        GetAttributesResponse read = client.GetAttributes(id).WithAttribute(Tag.State).Send();
        // Set apart, and not an error, with UnreadableAttributes.Keep or a profile that has it.
        if (read.UnreadAttributes.Any(each => each.Tag == Tag.State))
        {
            throw Failed("its state cannot be read");
        }
        if (read.Attributes?.First(Tag.State)?.EnumerationValue is not (null or State.PreActive or State.Active))
        {
            throw Failed("it was revoked or destroyed");
        }
        Item found = client.Get(id).Send().Object!;
        value = found.Tag == Tag.SecretData ? client.KeyBytes(found) : throw Failed("it is not a Secret Data");
    }
    catch (KmipException error)
    {
        throw Failed(error.Message, error);
    }
    try
    {
        return value.Length > 0
            ? new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(value) : throw Failed("it is empty");
    }
    catch (DecoderFallbackException)
    {
        // Not the cause: its message has the bytes.
        throw Failed("it is not text in UTF-8");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(value);
    }
}
```

It gives a `string`, which stays in memory until it is collected. If the secret
cannot be read it throws `InvalidOperationException`, and the program should end
there: do not go on with an empty password. For a new value, restart the program.

## Certificates

Program: [`Certificate.cs`](../../bindings/csharp/examples/Certificate.cs).

*Certify* issues a certificate for a public key (or CSR) on the server, and
*Get* retrieves it in DER format:

```csharp
Id issued = client.Certify(publicKey)
    .WithAttribute(Item.Enumeration(Tag.CertificateType, CertificateType.X509))
    .WithAttribute(Item.Text(Tag.CertificateSubjectCn, "service.example.com"))
    .WithAttribute(Item.Text(Tag.CertificateSubjectO, "Example"))
    .Send().UniqueIdentifier!;

GetResponse fetched = client.Get(issued).Send();
if (fetched.ObjectType == ObjectType.Certificate)
{
    byte[] der = fetched.Object!.Child(Tag.CertificateValue)!.BytesValue!;
    Console.WriteLine($"{der.Length} bytes of DER");
}
```

The DER bytes can be loaded directly into `X509CertificateLoader.LoadCertificate(der)` if needed.

The request names no authority, and KMIP leaves to the server which one
signs then. Eviden KMS 5.30.0 signs with the private key of the same pair
(self-signed).

- `client.ReCertify(...)` renews a certificate; `client.Validate(...)` asks the
  server to validate a certificate chain.
- An existing certificate is stored with
  `client.Register(Structures.Certificate(CertificateType.X509, der))`.
- Servers vary in how they accept certificate subjects. Eviden KMS 5.30.0
  requires its own *Certificate Attributes* vendor structure, built with
  `Cosmian.CertificateAttributes`
  ([vendor extensions](vendors.md#cosmian-kms-certificate-attributes)).

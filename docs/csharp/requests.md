# Requests, responses, attributes and items

Part of the [C# guide](../csharp.md). How KMIP concepts look in C#: operation
fields, object attributes, and arbitrary KMIP structures.

This page covers the request form: a request class per operation, with a
property and fluent `With...` setter per field, passed to `Send` of `Client`
or to `SendAsync` of `AsyncPool`. The [shortcuts](shortcuts.md)
(`client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("k").Send()`) build the same request objects
for the 22 operations programs write most. Use the request form when:

- setting a field no shortcut covers, when `.With(req => ...)` on a shortcut is
  not simpler;
- writing generic code over any operation with `client.Send(request)`;
- building a request in one place and sending it in another, or reusing it.

[`bindings/csharp/examples/Diagnostics.cs`](../../bindings/csharp/examples/Diagnostics.cs)
is written in the request form.

## Main types

| C# | What it is | In C |
|---|---|---|
| `client.CreateAesKey(256, KeyPurpose.Encrypt)`, `client.Get(key)`... | A shortcut building a request as Rust does ([shortcuts](shortcuts.md)); `.Request` exposes the underlying request. | `kmip_create_request_set_aes_key`... |
| `CreateRequest`, `CreateResponse`... | The request class (`Request<TResponse>`) and immutable response class (`Response`) of each operation. | `kmip_create_request`... |
| `client.Send(request)`, `client.Send(request, call)` | Sends any `Request<TResponse>` and returns `TResponse` (`SendAsync` on `AsyncPool`). | `kmip_create`..., `kmip_send_with` |
| `client.SendRaw(request)`, `client.SendRaw(request, call)` | Sends any `Request` and returns the raw decoded Response Payload `Item` ([below](#payloads-the-library-does-not-read)). | `kmip_send_raw` |
| `client.SendOperation(number, fields)` | Sends an operation with a payload you write ([below](#a-payload-you-write-yourself)). | `kmip_send_operation` |
| `client.Exchange(message)` | Sends a message you encoded ([below](#a-message-already-encoded)). | `kmip_client_exchange` |
| `Id` | A *Unique Identifier*: server text, batch placeholder/index, or KMIP 3.0 reference/name. | `kmip_id` |
| `OperationData` | Data for cryptographic operations: raw `byte[]`, batch output reference, or batch index. | `kmip_data` |
| `Attributes` | The attributes of an object: an ordered list of `Item`s. | `kmip_attributes` |
| `Item` | Any KMIP TTLV item (scalar or structure). | `kmip_item` |
| `KmipKit.Spec` | Every tag, enumeration and mask of the specification as `uint` constants. | `KMIP_*` |
| `Kmip` | Library loading, logging, tag/value names, vendor lookups, key extraction, stateless replies. | `kmip_tag_name`... |

`Send` is the one method for a request that is made, of any operation
(`IOperations`; on `AsyncPool`, `SendAsync` of `IAsyncOperations`), and accepts a
[`Call`](#more-than-the-fields-a-call) too.

## The fields of an operation

Every request class inherits from `Request<TResponse>` (which inherits from
`Request`) and exposes both get/set properties and chainable `With...` methods
in PascalCase. Every response class inherits from `Response` and exposes
read-only properties, value equality (`IEquatable<T>`), and non-mutating
`With...` copy methods (useful when customizing `QueryResponse` in a `Handler`).

| Field of KMIP | In a request (property / `With...`) | In a response (property) |
|---|---|---|
| *Unique Identifier* | `Id?` (implicit conversion from `string`) | `Id?` (`id.Text` is the text) |
| An enumeration or bitmask | `uint` (constants in `KmipKit.Spec`); `0` if absent | `uint`; `0` if absent |
| An optional integer, long, or boolean | `int?`, `long?`, `bool?`; `null` if absent | `int?`, `long?`, `bool?` |
| Text | `string?` | `string?` |
| Bytes (*IV/Counter/Nonce*...) | `byte[]?` | `byte[]?` |
| *Data* | `OperationData?` (implicit conversion from `byte[]`) | `byte[]?` |
| *Attributes* | `Attributes?` | `Attributes?` |
| A structure (*Cryptographic Parameters*...), managed object | `Item?` | `Item?` |
| Repeated fields | `IReadOnlyList<T>?` | `IReadOnlyList<T>?` (a server that sends none gives an empty list; `null` only for an optional list it left out) |

```csharp
Item parameters = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96) // in bits
    .WithTagLength(16) // in bytes: GCM needs both
    .WithRandomIv(true) // the server makes the IV
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
    .ToItem();

EncryptResponse encrypted = client.Send(new EncryptRequest()
    .WithUniqueIdentifier(key)
    .WithCryptographicParameters(parameters)
    .WithData(System.Text.Encoding.UTF8.GetBytes("hello")));
byte[] ciphertext = encrypted.Data!;
```

Requests are plain mutable C# objects: you can build one once and send it
multiple times or modify it between calls. Responses are completely managed
copies: nothing inside a response points to native memory, and it remains valid
after the client is disposed.

Enumerations and masks are `uint` constants rather than C# `enum`s so that
values the binding does not know yet (vendor extensions or newer KMIP editions)
pass through unchanged. `Kmip.ValueName(Tag.State, value)` returns the
specification name of a value, `Kmip.TagName(tag)` returns the name of a tag,
and `Kmip.MaskDescribe(Tag.CryptographicUsageMask, bits)` formats mask bits
joined by `" | "`. The other way round, for a name that a program reads from its
configuration, `Kmip.ValueFromName(Tag.HashingAlgorithm, "SHA-256")` and
`Kmip.TagFromName("Unique Identifier")` take the name of the specification or
that of JSON and XML (`SHA_256`, `UniqueIdentifier`), as it is written there;
`Kmip.ValueInVersion(tag, value, version)` says whether a version of KMIP has a
value, as `Kmip.TagInVersion` does of a tag. `Kmip.TagWireName(tag)` and
`Kmip.ValueWireName(tag, value)` give the name of JSON and XML; `Kmip.AllTags()` is
every tag, and `Kmip.ValuesOf(tag)` every value of the enumeration a tag holds, or
every bit of its mask. A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`C_Initialize`, `OK`), which a message has as their number. `Kmip.ValueName`, `Kmip.TagName`, `Kmip.MaskDescribe` and `Kmip.TagInVersion` were there before; the rest is from 1.6.0 on.

### Identifiers

An identifier is normally a text assigned by the server (`Id.Of("...")`, or a
plain `string` via implicit conversion). Where KMIP supports other forms, `Id`
provides static factories:

| Form | Meaning | KMIP |
|---|---|---|
| `"7c2e..."` or `Id.Of("7c2e...")` | The object with that server-assigned identifier (`IdKind.Text`). | all |
| `Id.Placeholder()` or `Id.Placeholder(UniqueIdentifier.IdPlaceholder)` | The *ID Placeholder*: object produced by the preceding batch item ([batches](batches.md)). | all |
| `Id.Index(n)` | The nth identifier in a batch, counting from 0; a negative number counts back (`IdKind.Index`). | all |
| `Id.Reference(text)` | A KMIP 3.0 Reference (`IdKind.Reference`). | 3.0 |
| `Id.Name(text)` | A KMIP 3.0 Name Reference (`IdKind.Name`). | 3.0 |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the `Id` of the response, and not its `Text`; if
you store the text, store its `Kind` with it.

An identifier that is missing (`null`) is refused by the shortcuts: it is never
taken for the placeholder, which is said with `Id.Placeholder()`. An empty text
(`""`) is sent as it is, and the server says that there is no such object. A form unsupported by the negotiated KMIP version is refused locally before
anything is sent. In a response, `id.Text` returns the identifier string and
`id.ToString()` formats it. A zero byte in a text of a response is given as
U+FFFD; an `Item` has the text whole.

A null inside a list of texts or of bytes is a `KmipException` of kind
`InvalidArgument`, and nothing is sent.

### Fields of every response

Inherited from `Response`:

| Property | Meaning |
|---|---|
| `RawTtlv`, `RawJson`, `RawXml` | A copy of the raw response message in the connection's encoding; `null` in the other two ([diagnostics](diagnostics.md#the-raw-message)). |
| `Extensions` | Vendor extension items returned alongside standard fields ([vendor extensions](vendors.md)). |
| `UnreadAttributes` | Attributes kept unread when `UnreadableAttributes.Keep` is active ([interop.md](../interop.md#standard-first-flexible-on-request)). |

## Attributes

Everything a server stores about an object besides its raw bytes is an
attribute: name, state, algorithm, length, usage mask, dates, links. `Attributes`
implements `IEnumerable<Item>` and provides fluent `Add...` methods:

```csharp
var attributes = new Attributes()
    .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
    .AddInteger(Tag.CryptographicLength, 256)
    .AddUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
    .AddName("backups")
    .AddText(Tag.ObjectGroup, "finance")
    .AddBoolean(Tag.Sensitive, true);

Item? group = attributes.First(Tag.ObjectGroup);
Console.WriteLine($"{attributes.Count} {group?.TextValue} {attributes.Name()}");
```

| Method | For |
|---|---|
| `AddInteger`, `AddLongInteger`, `AddEnumeration`, `AddMask`, `AddUsage`, `AddBoolean`, `AddText`, `AddBytes`, `AddDateTime`, `AddInterval` | Scalar attributes of the corresponding KMIP type (`AddDateTime` accepts Unix seconds `long` or `DateTimeOffset`). |
| `AddName(text, nameType)` | The *Name* attribute (defaults to `NameType.UninterpretedTextString`). |
| `AddItem(item)` | Structured attributes (*Link*, *Digest*...) or vendor attributes built as an `Item`. |
| `AddRaw(item)` | Any `Item`, sent verbatim without client-side attribute validation. |

Attributes are validated against the negotiated KMIP version when the request is
sent or validated, not when added; a mismatch throws `KmipLibraryException`
(`ErrorKind.InvalidRequest`). `AddRaw` bypasses that check for non-standard
server attributes.

Responses return the same `Attributes` class: inspect it with `First(tag)`,
`All(tag)`, `At(index)`, `Count`, `IsEmpty`, `Name()`, or `foreach`. See
[Keys](keys.md#attributes) for reading and modifying attributes on the server.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and one of the same name that reads it, so that no tag is needed:

```csharp
var limited = new Attributes()
    .AddComment("rotated each quarter")
    .AddActivationDate(1767225600)
    .AddUsageLimits(new UsageLimits { Total = 1000, Unit = UsageLimitsUnit.Object });
long? activation = limited.ActivationDate();
UsageLimits? limits = limited.UsageLimits();
Console.WriteLine($"{limited.Comment()} {limits?.Total} {activation is not null}");
```

The first attribute of that name is read, and `null` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure throws what `Of` does ([below](#every-structure-as-a-class)).
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items: any structure of KMIP

An `Item` is an immutable tagged KMIP value (scalar or structure of child
items) holding no native memory between calls:

```csharp
Item pss = Item.Structure(Tag.CryptographicParameters,
    Item.Enumeration(Tag.PaddingMethod, PaddingMethod.Pss),
    Item.Enumeration(Tag.HashingAlgorithm, HashingAlgorithm.Sha256),
    Item.Integer(Tag.SaltLength, 32),
    Item.Enumeration(Tag.MaskGenerator, MaskGenerator.Mgf1),
    Item.Enumeration(Tag.MaskGeneratorHashingAlgorithm, HashingAlgorithm.Sha256));

Item? salt = pss.Child(Tag.SaltLength);
Console.WriteLine($"{salt?.IntegerValue} {salt?.Type == ItemType.Integer}");
foreach (Item child in pss.Children)
{
    Console.WriteLine(Kmip.TagName(child.Tag));
}
Console.WriteLine(pss.Describe());                                  // secrets redacted
byte[] asJson = pss.Encode(Encoding.Json);                          // TTLV, JSON or XML
Console.WriteLine(Item.Decode(Encoding.Json, asJson).Equals(pss));  // True
Console.WriteLine(Kmip.MaskDescribe(Tag.CryptographicUsageMask, 12)); // "Encrypt | Decrypt"
```

| Build | Read |
|---|---|
| `Item.Structure(tag, items...)`, `item.With(child)` | `IsStructure`, `Children`, `Child(tag)`, `ChildrenWith(tag)`, `Find(tag)` (recursive), `At(index)`, `Count` |
| `Item.Integer`, `Item.Mask` | `IntegerValue` (`int?`) |
| `Item.LongInteger` | `LongValue` (`long?`) |
| `Item.DateTime` (`long` seconds or `DateTimeOffset`), `Item.DateTimeExtended` (`long` microseconds) | `DateTimeValue` (`long?`) |
| `Item.Interval` (`uint` seconds) | `IntervalValue` (`uint?`) |
| `Item.Enumeration` | `EnumerationValue` (`uint?`) |
| `Item.Bool` | `BooleanValue` (`bool?`) |
| `Item.Text`, `Item.Identifier`, `Item.Reference`, `Item.NameReference` | `TextValue` (`string?`) |
| `Item.Bytes`, `Item.BigInteger` | `BytesValue` (`byte[]?`, cloned copy) |

- Structure children may be added in any order; the library serializes them in
  specification order.
- `Equals` and `GetHashCode` compare `Tag`, `Type`, and value recursively.
- `ToString()` and `Describe()` show byte lengths and redact passwords, never
  revealing secret bytes ([secrets](safety.md#secrets)). `Describe(naming)`
  writes what is of the products of a `Naming` by its name instead of its
  number. From 1.4.0 on.
- `Item.Decode(encoding, bytes)` reads TTLV of any size, and JSON and XML up to
  16 MiB, nested up to 64 levels. For bytes the program does not trust,
  `Item.Decode(encoding, bytes, naming, maxMessageSize, maxDepth)` reads within
  limits: the most bytes, in the three encodings, and the deepest nesting (at
  most 128); 0 is the default of each, 16 MiB and 64 levels. What is beyond one
  is `ErrorKind.InvalidArgument`. From 1.4.0 on. A last argument,
  `maxMessageItems`, from 1.6.0 on, is the most items, counting each structure
  and each field; 0 is 262,144, or one for each 64 bytes of `maxMessageSize` if
  that is more.
- The text of an item can have a zero character (`"\0"`), so an item that was
  read is written again as it was, but in XML, which has no such character. A
  text field of a request or a structure still refuses one before anything is
  sent. From 1.4.0 on.
- Inside a hand-built structure, build identifiers with
  `client.UniqueIdentifier(tag, text)` (or `Item.UniqueIdentifier(tag, text, version)`)
  so the item uses `TextString` in KMIP 2.x and `Identifier` in KMIP 3.0.
- `client.KeyBytes(managedObject)` (or `managedObject.KeyBytes(version)`)
  extracts raw key bytes from an unwrapped managed object
  ([keys](keys.md#importing-and-exporting-keys)).

### The structures every program builds

Common KMIP structures have typed builders so you do not have to assemble raw
tags by hand:

| Structure | In C# |
|---|---|
| *Cryptographic Parameters* | `new CryptographicParameters().WithBlockCipherMode(...).WithIvLength(96).WithTagLength(16).ToItem()`: properties and `With...` setters for all fields, including KMIP 3.0 fields. |
| *Revocation Reason* | `Structures.RevocationReason(code, message)` |
| *Name* | `Structures.Name(value)` (for `AddAttribute`/`SetAttribute`; inside `Attributes`, use `AddName`) |
| *Attribute Reference* | `Structures.AttributeReference(attributeTag)`; for a vendor attribute, `Structures.AttributeReference(("example", "tier"))`, from 1.6.0 on |
| *Cryptographic Domain Parameters* | `Structures.CryptographicDomainParameters(recommendedCurve, qlength)` (`qlength` defaults to `0`) |
| *Key Block* and managed objects for *Register* | `Structures.KeyBlock(format, material, algorithm, length)`; `Structures.SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData`, `Certificate` ([keys](keys.md#importing-and-exporting-keys)) |
| *Protocol Version* | `item.ProtocolVersionValue()` reads a `ProtocolVersion(Major, Minor)` from *Discover Versions*, and its `ToItem()` makes one |
| Eviden KMS (formerly Cosmian KMS) *Certificate Attributes* | `KmipKit.Vendors.Cosmian.CertificateAttributes` ([vendors](vendors.md#cosmian-kms-certificate-attributes)) |

```csharp
Item gcm = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96)
    .WithTagLength(16)
    .ToItem();
Item reason = Structures.RevocationReason(RevocationReasonCode.KeyCompromise, "laptop lost");
```

Every builder returns a standard `Item` that can be inspected, extended with
`.With(...)`, or passed anywhere an `Item` is accepted.

### Every structure as a class

From 1.4.0 on, each structure of KMIP the Rust API has as a type is a class of
`KmipKit.Types`, with the same fields as properties: `UsageLimits`,
`KeyWrappingSpecification`, `Digest`, `SplitKey`, `OpaqueObject`, `KeyBlock`
and the rest. `ToItem()` makes the item that a request, a list of attributes
or another item takes, and `Of(item)` reads the one of a response. One inside
another is given as it is, with no item in between:

```csharp
using KmipKit.Types;

// Ask for a key wrapped with AES Key Wrap by the key `wrappingKey`.
var wrapping = new KeyWrappingSpecification
{
    WrappingMethod = WrappingMethod.Encrypt,
    EncryptionKeyInformation = new KeyInformation
    {
        UniqueIdentifier = wrappingKey,
        CryptographicParameters = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap),
    },
};
GetResponse got = client.Send(new GetRequest()
    .WithUniqueIdentifier(key)
    .WithKeyWrappingSpecification(wrapping.ToItem()));
SymmetricKey wrapped = SymmetricKey.Of(got.Object!);
Console.WriteLine($"{wrapped.KeyBlock.WrappedKeyValue?.Length} bytes of wrapped key");
```

From 2.0.0 on a structure can be given where an item is asked for, in a request, a
shortcut or a list of attributes, with no `ToItem()`; and each of its properties has a
method, `With` and its name, that returns the structure, as those of the requests:

```csharp
client.Revoke(key, new RevocationReason()
    .WithCode(RevocationReasonCode.Superseded)
    .WithMessage("a newer one")).Send();
```

What to look at in a program of before: a structure becomes an `Item` by itself, so
where the program has one method for `object` and another for `Item`, a structure goes
now to the second.

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `RequestMessage` and `ResponseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `ToItem()` and `Of(item)`.
  The message that a request hook is given is read with
  `RequestMessage.Of(message)`, and one that arrived with
  `ResponseMessage.Of(Item.Decode(Encoding.Ttlv, got.RawTtlv!))`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the class has no place for, a required
  one that is absent or one repeated where it cannot be is a `KmipException`
  (`ErrorKind.InvalidArgument`) that names it, and the item can still be read by tag.
- **The key of a `KeyBlock` is one of three**: `KeyMaterial`, the bytes of
  most formats; `KeyMaterialStructure`, an item that
  `TransparentRsaPrivateKey` and the other transparent formats make and read
  (and `SeedPrivateKey`); or `WrappedKeyValue`, with `KeyWrappingData`.
- **Two of them have a `Tag`**, because their item may have one of two.
  `KeyInformation` is an *Encryption Key Information* or, with
  `Tag.MacSignatureKeyInformation`, a *MAC/Signature Key Information*;
  `RngParameters` is *RNG Parameters* or, with `Tag.RandomNumberGenerator`,
  a *Random Number Generator*. 0 is the first. Reading an item fills it, so
  what is read is written with the same tag; inside another structure the
  field decides it.
- **A credential for a request's header** is `CredentialDevice`,
  `CredentialAttestation`, `CredentialOneTimePassword`,
  `CredentialHashedPassword`, `CredentialTicket`,
  `CredentialUsernameAndPassword` or, in KMIP 3.0 only, `CredentialPassword`
  and `CredentialCertificate`: its item goes in `ClientOptions.WithCredential`
  or `client.AddCredential`. The credentials KMIP 3.0 stores as objects are
  `PasswordCredential`, `DeviceCredential`, `OtpCredential` and
  `HashedPasswordCredential`.
- **Secrets are not shown.** `ToString()` says how many bytes there are and
  that there is a password, not what they are ([secrets](safety.md#secrets)).
- `Equals` compares the properties. Bytes and lists are kept as they are given,
  not copied.
- **`using KmipKit.Types;`** goes only where they are used: some have a name of
  .NET too (`CertificateRequest` of `X509Certificates`).
- C# has no member with the name of its class, so the only list of `Operations`,
  `ObjectTypes`, `Constraints` and `Rights` is called `Values`.

## More than the fields: a `Call`

`Call` carries per-request options alongside a request in `client.Send(request, call)`
or `pool.SendAsync(request, call)`:

```csharp
static void Later(Client client, string key, Item vendorField)
{
    var call = new Call()
        .WithAsynchronous(AsynchronousIndicator.Optional) // server may defer execution
        .WithExtension(vendorField)                       // vendor field appended to payload
        .WithValuesAsGiven(true);                         // send enumerations unchecked
    try
    {
        client.Send(new DestroyRequest().WithUniqueIdentifier(key), call);
    }
    catch (KmipServerException pending) when (pending.Kind == ErrorKind.Pending)
    {
        client.Send(new PollRequest()
            .WithAsynchronousCorrelationValue(pending.CorrelationValue));
    }
}
```

Shortcuts accept a `Call` via `.WithCall(call)`, and expose
`.WithAsynchronous(...)` and `.WithExtensionField(...)` directly
([shortcuts](shortcuts.md#what-a-request-is-sent-with)). See
[settings](settings.md#a-call) and
[batches and asynchronous operations](batches.md#asynchronous-operations).

### How this request is written

A `Call` also overrides wire formatting and response handling for that single
request, taking precedence over `ClientOptions` and any server profile
([profiles.md](../profiles.md#in-each-language)): `WithTagNames`,
`WithEnumerationNames`, `WithMaskNames`, `WithExtensionNames`,
`WithJsonNumbers`, `WithJsonDateTimes`, `WithStructureTypes`,
`WithXmlNamespace`, `WithTextReading`, `WithUnreadableAttributes`,
`WithKeepUnreadAnswer`, `WithIdentifierCheck`, `WithExchangeTimeout`, or all
settings at once via `WithSettings(Settings)`. `WithClientCorrelationValue` puts
a text of yours in the request header, for the server's logs
([settings](settings.md)).

The same `Call` can be passed to `client.ValidateRequest(request, call)` and
`client.PreviewRequest(request, call)`:

```csharp
static void MaskAsNumber(Client client, CreateRequest request)
{
    var numbers = new Call().WithMaskNames(MaskNames.Number);
    client.ValidateRequest(request, numbers);
    Console.WriteLine(client.PreviewRequest(request, numbers));
    client.Send(request, numbers);
}
```

A `Call` cannot change connection-level properties: TLS, transport, encoding,
or KMIP version.

## Payloads the library does not read

`client.SendRaw(request)` (or `SendRaw(request, call)`) sends the request and
returns the decoded Response Payload as a raw `Item` without mapping it into a
typed response class. Use it when a server replies with a non-standard payload
that causes `Send` to fail with `ErrorKind.InvalidResponse`. Nothing is moved to
`UnreadAttributes` even if `UnreadableAttributes.Keep` is set
([profiles](../profiles.md#what-a-raw-send-gives)):

```csharp
Item payload = client.SendRaw(new GetRequest().WithUniqueIdentifier(key));
Console.WriteLine(payload.Describe());
```

`AsyncPool.SendRawAsync(request, call, cancellationToken)` does the same
asynchronously:

```csharp
Item payload = await pool.SendRawAsync(new GetRequest().WithUniqueIdentifier(key));
Console.WriteLine(payload.Describe());
```

If the response cannot be decoded as KMIP at all (corrupt TTLV or non-KMIP
JSON/XML), `SendRaw` fails too; enable `KeepUnreadAnswer` to inspect the raw
bytes in `ex.UnreadAnswer` ([exceptions](errors.md#the-answer-that-could-not-be-read)).

## A payload you write yourself

`client.SendOperation` takes the number of an operation of KMIP, from 1.5.0 on,
and the fields of its *Request Payload* as you write them: for a field that its
own request does not have. The payload of the answer comes back as an item,
unread:

```csharp
Item answer = client.SendOperation(Operation.Get, [Item.Text(Tag.UniqueIdentifier, key)]);
Console.WriteLine(answer.Child(Tag.SymmetricKey)?.Describe());
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are an
`ErrorKind.InvalidRequest`, and nothing is sent. `AsyncPool.SendOperationAsync`
does it without waiting, and `Batch.AddOperation` in a batch, whose answer
`BatchResults.Payload` gives.

## A message already encoded

`client.Exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to
send again a message that was kept, or to see what a server does with one that
is not valid. From 1.5.0 on.

```csharp
static Item SendKept(Client client, byte[] message)
{
    byte[] answer = client.Exchange(message, new Call().WithExchangeTimeout(TimeSpan.FromSeconds(10)));
    return Item.Decode(Encoding.Ttlv, answer);
}
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an exception. What is of the connection holds: its
limits of size, its time limits (`Call.WithExchangeTimeout` for this message),
its encoding (a connection in JSON or XML translates the two), opening it again
when it was lost, and the trace. A message that may have reached the server is
never sent again. The [request hook](request-hook.md) is shown it, and lets it
go or refuses it. `AsyncPool.ExchangeAsync` does it without waiting.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```csharp
static GetResponse Get(Client client, string id)
{
    KmipVersion version = client.Version;
    Item payload = new GetRequest().WithUniqueIdentifier(id).ToItem(version);
    Item answer = client.SendOperation(Operation.Get, payload.Children);
    return GetResponse.FromItem(answer, version);
}
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `Extensions` of a response go with it, and nothing else of what surrounds it. A request that the version cannot say is an `InvalidRequest`, and an
item that is not the payload of that operation an `InvalidArgument`. The whole message, with its
header and its batch items, [has its types too](#every-structure-as-a-class): `RequestMessage` and `ResponseMessage`.

## Names

All identifiers follow C# PascalCase derived from the KMIP specification:

| KMIP | C# |
|---|---|
| The operation *Re-key Key Pair* | `client.Send(new ReKeyKeyPairRequest())`, `ReKeyKeyPairResponse` |
| The field *Unique Identifier* | `UniqueIdentifier`, `WithUniqueIdentifier(...)` |
| The tag *Cryptographic Usage Mask* | `Tag.CryptographicUsageMask` |
| The value *Symmetric Key* of *Object Type* | `ObjectType.SymmetricKey` |
| The bit *Encrypt* of *Cryptographic Usage Mask* | `CryptographicUsageMask.Encrypt` |
| *Import*, and *PKCS#11* *Interface* | `client.Import(...)`, `Pkcs11Request.Interface` / `WithInterface(...)` |

No KMIP protocol number is typed by hand anywhere: all constants are generated
from `spec/` ([how it is made](internals.md#what-is-generated)).

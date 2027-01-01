# Requests, responses, attributes and items

Part of the [Java guide](../java.md). How the things of KMIP look in Java:
the fields of an operation, the attributes of an object, and any structure
the specification defines.

This page is the request form: a request object per operation, with a
setter per field, given to the method of its operation. The
[shortcuts](shortcuts.md) (`client.createAesKey(256, KeyPurpose.ENCRYPT).name("k").send()`)
build the same objects for the 24 requests programs write most, and are
what the other pages start with. The request form is the one to use:

- for a field no shortcut sets, when `.with(request -> ...)` on the shortcut
  is not simpler;
- in code that handles requests of any operation, with `client.send(request)`;
- to build a request in one place and send it in another, or several times.

`bindings/java/examples/Diagnostics.java` is written this way.

## Main types

| Java | What it is | In C |
|---|---|---|
| `client.createAesKey(256, KeyPurpose.ENCRYPT)`, `client.get(key)`... | A shortcut: the request of the operation, started as Rust starts it ([shortcuts](shortcuts.md)); `.request()` is that request. | `kmip_create_request_set_aes_key`... |
| `CreateRequest`, `CreateResponse`... | The request (a class with fluent setters) and the response (a record) of each operation. | `kmip_create_request`... |
| `client.send(request)`, `client.send(request, call)` | Sends any request; the response has the type the request says. | `kmip_create`..., `kmip_send_with` |
| `client.sendRaw(request)`, `client.sendRaw(request, call)` | Sends any request and gives the payload of the response unread, as an `Item` ([below](#payloads-the-library-does-not-read)). | `kmip_send_raw` |
| `client.sendOperation(number, fields)` | Sends an operation with a payload you write ([below](#a-payload-you-write-yourself)). | `kmip_send_operation` |
| `client.exchange(message)` | Sends a message you encoded ([below](#a-message-already-encoded)). | `kmip_client_exchange` |
| `Id` | A *Unique Identifier*: a text, or one of the special forms. | `kmip_id` |
| `Attributes` | The attributes of an object: a list of items. | `kmip_attributes` |
| `Item` | Any structure of KMIP that is not a field of a request. | `kmip_item` |
| `io.github.kmipkit.types` | A class for each structure, that makes an `Item` or reads one ([below](#every-structure-as-a-class)). | `kmip_usage_limits`... |
| `io.github.kmipkit.spec` | Every tag, enumeration and mask of the specification, as `int` constants. | `KMIP_*` |
| `Kmip` | Names of tags and values, the library's version. | `kmip_tag_name`... |

`send` is the one method for a request that is made, of any operation (the
interface `Operations`), and takes a [`Call`](#more-than-the-fields-a-call) too.

## The fields of an operation

The fields are those of the specification, in lower camel case. The Javadoc
of each request and response says what each one is.

| Field of KMIP | In a request (setter) | In a response (record component) |
|---|---|---|
| *Unique Identifier* | `String`, or an `Id` | `Id`: `text()` is the identifier |
| A number, an enumeration, a mask | `int` (the constants of `spec`); 0 is "not given" | `int`; 0 if absent |
| An optional number or boolean (*Offset*, *Init Indicator*...) | `Integer`, `Long`, `Boolean`; null is "not given" | the same; null if absent |
| Text | `String` | `String` or null |
| Bytes (*IV/Counter/Nonce*...) | `byte[]` | `byte[]` or null |
| *Data* | `byte[]`, or an `OperationData` in a batch | `byte[]` or null |
| *Attributes* | `Attributes` | `Attributes` |
| A structure (*Cryptographic Parameters*...), the object | `Item` | `Item` or null |
| Several of one | `List` | an unmodifiable `List`, empty if absent |

```java
Item parameters = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .ivLength(96) // in bits
    .tagLength(16) // in bytes: GCM needs both
    .randomIv(true) // the server makes the IV
    .cryptographicAlgorithm(CryptographicAlgorithm.AES)
    .item();
EncryptResponse encrypted = client.send(new EncryptRequest()
    .uniqueIdentifier(key)
    .cryptographicParameters(parameters)
    .data("hello".getBytes(StandardCharsets.UTF_8)));
byte[] ciphertext = encrypted.data();
```

A request is a plain object. It can be built first and sent later, sent
twice, or changed between two sends: what it holds is copied when it is
sent. A response is a record whose values were copied into Java when it
arrived: nothing in it points into the library, and it stays valid after
the client is closed.

Enumerations are `int`, not Java `enum`s, so that a value the binding does
not know (a vendor's, a later KMIP's) can be sent and received as it is.
`Kmip.valueName(Tag.STATE, value)` gives the name of a value, and
`Kmip.tagName(tag)` of a tag; both return null for a number they do not
know. The other way round, for a name that a program reads from its
configuration, `Kmip.valueFromName(Tag.HASHING_ALGORITHM, "SHA-256")` and
`Kmip.tagFromName("Unique Identifier")` take the name of the specification or
that of JSON and XML (`SHA_256`, `UniqueIdentifier`), as it is written there;
`Kmip.valueInVersion(tag, value, version)` says whether a version of KMIP has a
value, as `Kmip.tagInVersion` does of a tag. `Kmip.tagWireName(tag)` and
`Kmip.valueWireName(tag, value)` give the name of JSON and XML; `Kmip.allTags()` is
every tag, and `Kmip.valuesOf(tag)` every value of the enumeration a tag holds, or
every bit of its mask. A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`C_Initialize`, `OK`), which a message has as their number. `Kmip.valueName`, `Kmip.tagName` and `Kmip.tagInVersion` were there before; the rest is from 1.6.0 on.

### Identifiers

An identifier is a text the server chose. Where KMIP allows other forms, an
`Id` says which:

| | Means | KMIP |
|---|---|---|
| `"7c2e..."` or `Id.of("7c2e...")` | The object with that identifier. | all |
| `Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)` | The object of the previous request of the batch ([batches](batches.md)). Other values of `UniqueIdentifier` name other objects the server remembers. | all |
| `Id.index(n)` | The nth identifier of the batch, counting from 0; a negative number counts back. | all |
| `Id.reference(text)` | An object by a reference. | 3.0 |
| `Id.name(text)` | An object by its *Name*. | 3.0 |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the `Id` of the response, and not its `text()`;
if you store the text, store its `kind()` with it.

An identifier that is missing (`null`) is refused by the shortcuts: it is never
taken for the placeholder, which is said with
`Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)`. An empty text (`Id.of("")`) is
sent as it is, and the server says that there is no such object.
A form the connection's version does not have is refused before anything is
sent. In a response, `id.text()` is the identifier, and `id.toString()`
prints it.

A zero byte in a text of a response is given as U+FFFD; an `Item` has the text
whole.

### Fields of every response

Besides its own fields:

| | |
|---|---|
| `rawTtlv()`, `rawJson()`, `rawXml()` | The response message as it arrived, in the encoding it came in; null in the other two ([diagnostics](diagnostics.md#the-raw-message)). |
| `extensions()` | The fields with a vendor's tag ([vendor extensions](vendors.md)). |
| `unreadAttributes()` | The attributes kept as they arrived when the client was told `UnreadableAttributes.KEEP` ([interop.md](../interop.md#standard-first-flexible-on-request)). |

## Attributes

Everything a server knows about an object besides its bytes is an attribute:
its name, state, algorithm, length, usage mask, dates, links to other
objects. `Attributes` is a list of them. Its `add*` methods record one and
return the list, so that they chain; the tag says which attribute, the
method which type its value has:

```java
Attributes attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    .addName("backups")
    .addText(Tag.OBJECT_GROUP, "finance")
    .addBoolean(Tag.SENSITIVE, true);
Item group = attributes.first(Tag.OBJECT_GROUP);
System.out.println(attributes.size() + " " + group.textValue() + " " + attributes.name());
```

| Method | For |
|---|---|
| `addInteger`, `addLongInteger`, `addEnumeration`, `addMask`, `addBoolean`, `addText`, `addBytes`, `addDateTime`, `addInterval` | An attribute whose value is of that type. |
| `addUsage(bits)` | The *Cryptographic Usage Mask*, from 1.3.0 on; `addMask` with its tag in any version. |
| `addName(text)` | The *Name* attribute, a structure the method builds. |
| `addItem(item)` | An attribute that is a structure (*Link*, *Digest*...), or a vendor's, built as an `Item`. |
| `addRaw(item)` | Any item, sent as it is and not checked. |

The library checks each attribute against the specification (its type, and
that the version of the connection has it) when the request is sent or
validated, not when it is added: a mistake is a `KmipException` of the kind
`INVALID_REQUEST` then. `addRaw` is the way around the check, for an
attribute a server reads its own way.

What a response returns (`client.getAttributes(...).attributes()`) is the
same class, read with `first(tag)`, `all(tag)`, `at(index)`, `name()`, or a
`for` loop over its items. [Keys](keys.md#attributes) shows reading and
changing the attributes of an object on the server.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and one of the same name that reads it, so that no tag is needed:

```java
Attributes limited = new Attributes()
    .addComment("rotated each quarter")
    .addActivationDate(1767225600)
    .addUsageLimits(new UsageLimits().total(1000).unit(UsageLimitsUnit.OBJECT));
Long activation = limited.activationDate();
UsageLimits limits = limited.usageLimits();
System.out.println(limited.comment() + " " + limits.total() + " " + (activation != null));
```

The first attribute of that name is read, and `null` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure throws what `of` does ([below](#every-structure-as-a-class)).
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items: any structure of KMIP

An `Item` is a tag, a type and a value, or other items inside. Anything the
specification defines can be written as one. An item cannot change: it is
built with a factory per type, and read with a getter per type, which
returns null if the item is not of that type.

```java
Item pss = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    Item.integer(Tag.SALT_LENGTH, 32),
    Item.enumeration(Tag.MASK_GENERATOR, MaskGenerator.MGF1),
    Item.enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, HashingAlgorithm.SHA_256));
Item salt = pss.child(Tag.SALT_LENGTH);
System.out.println(salt.integerValue() + " " + (salt.type() == ItemType.INTEGER));
for (Item child : pss.children()) {
    System.out.println(Kmip.tagName(child.tag()));
}
System.out.println(pss.describe());                              // as a trace shows it
byte[] asJson = pss.encode(Encoding.JSON);                       // in any of the three encodings
System.out.println(Item.decode(Encoding.JSON, asJson).equals(pss));
System.out.println(Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 12)); // "Encrypt | Decrypt"
```

| Build | Read |
|---|---|
| `Item.structure(tag, items...)`, `item.with(child)` | `children()`, `child(tag)`, `childrenWith(tag)`, `find(tag)` (at any depth), `at(index)`, `count()` |
| `Item.integer`, `Item.mask` | `integerValue()` |
| `Item.longInteger` | `longValue()` |
| `Item.dateTime` (seconds), `Item.dateTimeExtended` (microseconds) | `dateTimeValue()` |
| `Item.interval` (seconds) | `intervalValue()` |
| `Item.enumeration` | `enumerationValue()` |
| `Item.bool` | `booleanValue()` |
| `Item.text`, `Item.identifier`, `Item.reference`, `Item.nameReference` | `textValue()` |
| `Item.bytes`, `Item.bigInteger` | `bytesValue()` |

- The fields of a structure can be given in any order: the library writes
  them as the specification orders them.
- `equals` and `hashCode` compare tag, type and value all the way down.
- The library checks an item when it is used (sent, encoded), not when it is
  built: a tag that is not one is an `INVALID_ARGUMENT` then.
- `toString()` and `describe()` show the size of bytes and of secret texts,
  never their content ([secrets](safety.md#secrets)). `describe(naming)`
  writes what is of the products of a `Naming` by its name instead of its
  number ([vendors](vendors.md#json-and-xml)). From 1.4.0 on.
- `Item.decode(encoding, bytes)` reads TTLV of any size, and JSON and XML up
  to 16 MiB, nested up to 64 levels. For bytes the program does not trust,
  `Item.decode(encoding, bytes, naming, maxMessageSize, maxDepth)` reads
  within limits: the most bytes, in the three encodings, and the deepest
  nesting (at most 128); 0 is the default of each, 16 MiB and 64 levels.
  What is beyond one is an `INVALID_ARGUMENT`. From 1.4.0 on. A last argument,
  `maxMessageItems`, from 1.6.0 on, is the most items, counting each structure
  and each field; 0 is 262,144, or one for each 64 bytes of `maxMessageSize` if
  that is more.
- The text of an item can have a zero character (`"\0"`), so an item that was
  read is written again as it was, but in XML, which has no such character. A
  text field of a request or a structure still refuses one before anything is
  sent. From 1.4.0 on.
- An identifier inside an item is written with
  `client.uniqueIdentifier(tag, text)`, which gives it the type the
  connection's KMIP version uses (a Text String before 3.0, an Identifier
  from 3.0). Inside an item the library cannot know which.
- `client.keyBytes(object)` gives the key of a managed object, whatever the
  format the server sent it in ([keys](keys.md#importing-and-exporting-keys)).

### The structures every program builds

The structures almost every program sends have a builder of their own,
which makes the item from named fields, as the Rust API does, with no tag
to write:

| Structure | In Java |
|---|---|
| *Cryptographic Parameters* | `new CryptographicParameters().blockCipherMode(...).ivLength(96).tagLength(16)...item()`: one setter per field, KMIP 3.0's too (refused before sending on an older connection). |
| *Revocation Reason* | `Structures.revocationReason(code)`, `Structures.revocationReason(code, message)` |
| *Name* | `Structures.name(value)`, for `newAttribute` (in a list of attributes, `Attributes.addName`) |
| *Attribute Reference*, of *Adjust Attribute* and *Delete Attribute* | `Structures.attributeReference(tag)`; for a vendor attribute, `Structures.attributeReference(new VendorAttributeName(vendor, name))`. From 1.5.0 on. |
| *Cryptographic Domain Parameters* | `Structures.cryptographicDomainParameters(recommendedCurve, qlength)`, 0 for one left out |
| *Key Block* in the clear, and the objects of *Register* around it | `Structures.keyBlock(format, material, algorithm, length)`; `Structures.symmetricKey(block)`, `privateKey`, `publicKey`, `secretData(type, block)`; `Structures.certificate(type, der)` ([keys](keys.md#importing-and-exporting-keys)) |
| *Protocol Version* | `ProtocolVersion.all(response.protocolVersions())` reads those of *Discover Versions*; `toString()` is `"2.1"`; `new ProtocolVersion(2, 1).item()` writes one |
| *Certificate Attributes* of Eviden KMS (formerly Cosmian KMS) | `io.github.kmipkit.vendors.Cosmian.CertificateAttributes` ([vendors](vendors.md#cosmian-kms-certificate-attributes)) |

```java
Item gcm = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .ivLength(96)
    .tagLength(16)
    .item();
Item reason = Structures.revocationReason(RevocationReasonCode.KEY_COMPROMISE, "laptop lost");
List<ProtocolVersion> versions = ProtocolVersion.all(
    client.send(new DiscoverVersionsRequest()).protocolVersions());
System.out.println("the server speaks KMIP " + versions);       // [2.1, 2.0]
```

Each gives an ordinary `Item`: what it built can be read, changed with
`with`, or sent where any item goes.

### Every structure as a class

From 1.4.0 on, each structure of KMIP the Rust API has as a type is a class of
`io.github.kmipkit.types`, with the same fields: `UsageLimits`,
`KeyWrappingSpecification`, `Digest`, `SplitKey`, `OpaqueObject`, `KeyBlock`
and the rest. A field is set with the method of its name and read with the
one without argument, `item()` makes the item that a request, a list of
attributes or another item takes, and `of(item)` reads the one of a response.
One inside another is given as it is, with no item in between:

```java
// Ask for a key wrapped with AES Key Wrap by the key `wrappingKey`.
KeyWrappingSpecification wrapping = new KeyWrappingSpecification()
    .wrappingMethod(WrappingMethod.ENCRYPT)
    .encryptionKeyInformation(new KeyInformation()
        .uniqueIdentifier(wrappingKey)
        .cryptographicParameters(new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.NISTKEYWRAP)));
GetResponse got = client.send(new GetRequest()
    .uniqueIdentifier(key)
    .keyWrappingSpecification(wrapping.item()));
SymmetricKey wrapped = SymmetricKey.of(got.object());
System.out.println(wrapped.keyBlock().wrappedKeyValue().length + " bytes of wrapped key");
```

From 2.0.0 on a structure can be given where an item is asked for (an `ItemSource`),
in a request, a shortcut or a list of attributes, with no `item()`:

```java
client.revoke(key, new RevocationReason()
    .code(RevocationReasonCode.SUPERSEDED)
    .message("a newer one")).send();
```

What to look at in a program of before: these methods have now two forms, so a method
reference whose type is taken from the method itself (`var add = wrap(client::addCredential)`)
needs its type written (`Consumer<Item> add = ...`).

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `RequestMessage` and `ResponseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `item()` and `of(item)`.
  The message that a request hook is given is read with
  `RequestMessage.of(message)`, and one that arrived with
  `ResponseMessage.of(Item.decode(Encoding.TTLV, got.rawTtlv()))`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the class has no place for, a required
  one that is absent or one repeated where it cannot be is a `KmipException`
  (`INVALID_ARGUMENT`) that names it, and the item can still be read by tag.
- **The key of a `KeyBlock` is one of three**: `keyMaterial`, the bytes of
  most formats; `keyMaterialStructure`, an item that
  `TransparentRsaPrivateKey` and the other transparent formats make and read
  (and `SeedPrivateKey`); or `wrappedKeyValue`, with `keyWrappingData`.
- **Two of them have a `tag`**, because their item may have one of two.
  `KeyInformation` is an *Encryption Key Information* or, with
  `Tag.MAC_SIGNATURE_KEY_INFORMATION`, a *MAC/Signature Key Information*;
  `RngParameters` is *RNG Parameters* or, with
  `Tag.RANDOM_NUMBER_GENERATOR`, a *Random Number Generator*. 0 is the
  first. Reading an item fills it, so what is read is written with the same
  tag; inside another structure the field decides it.
- **A credential for a request's header** is `CredentialDevice`,
  `CredentialAttestation`, `CredentialOneTimePassword`,
  `CredentialHashedPassword`, `CredentialTicket`,
  `CredentialUsernameAndPassword` or, in KMIP 3.0 only, `CredentialPassword`
  and `CredentialCertificate`: its item goes in `ClientOptions.credential`
  or `client.addCredential`. The credentials KMIP 3.0 stores as objects are
  `PasswordCredential`, `DeviceCredential`, `OtpCredential` and
  `HashedPasswordCredential`.
- **Secrets are not shown.** `toString()` says how many bytes there are and
  that there is a password, not what they are ([secrets](safety.md#secrets)).
- `equals` compares the fields. Bytes and lists are copied when they are set
  and when they are read.

## More than the fields: a `Call`

`Call` says what a request is sent with besides its fields. `client.send`
takes it:

```java
static void later(Client client, String key, Item vendorField) {
    Call call = new Call()
        .asynchronous(AsynchronousIndicator.OPTIONAL)  // the server may do it later
        .extension(vendorField)                         // a vendor's field, after the request's
        .valuesAsGiven(true);                           // enumerations sent unchecked
    try {
        client.send(new DestroyRequest().uniqueIdentifier(key), call);
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        client.send(new PollRequest().asynchronousCorrelationValue(pending.correlationValue()));
    }
}
```

A shortcut takes the same `Call` with `.call(call)`, and sets its
*Asynchronous Indicator* and fields of a vendor with `.asynchronous(...)`
and `.extensionField(...)` ([shortcuts](shortcuts.md#what-a-request-is-sent-with)).
Each of the three is in [settings](settings.md#a-call); a server that
answers later is in
[batches and asynchronous operations](batches.md#asynchronous-operations).

### How this request is written

A `Call` also says how its own request is written in JSON and XML, and how
its response is read, before what the connection and its profile say
([profiles.md](../profiles.md#in-each-language)): `tagNames`,
`enumerationNames`, `maskNames`, `extensionNames`, `jsonNumbers`,
`jsonDateTimes`, `structureTypes`, `xmlNamespace`, `textReading` and
`unreadableAttributes`; and with `keepUnreadAnswer` how much of an answer
that cannot be read the exception keeps
([settings](settings.md#an-answer-that-cannot-be-read)); and with
`identifierCheck` whether its response must be about the object the request
named ([settings](settings.md#server-compatibility)). What
it does not say, the connection decides. The
same `Call` goes to `client.validateRequest(request, call)` and
`client.previewRequest(request, call)`, which check and show the request as
it would be sent with it:

```java
static void maskAsNumber(Client client, CreateRequest request) {
    Call numbers = new Call().maskNames(MaskNames.NUMBER);
    client.validateRequest(request, numbers);
    System.out.println(client.previewRequest(request, numbers));
    client.send(request, numbers);
}
```

A call cannot change what the connection shares with every call: TLS, the
transport, the encoding and the KMIP version.

## Payloads the library does not read

`client.sendRaw(request)` (or `sendRaw(request, call)`, with what the call
adds) sends the request as always and returns the payload of the response
as an `Item`, without reading it into a record. It
is for a server that does not answer as KMIP says, where `client.send` fails
with `INVALID_RESPONSE`. Nothing is set apart or rewritten: with
`UnreadableAttributes.KEEP` in the call or the connection, the attributes a
typed response would put in `unreadAttributes()` are still where the server
put them ([profiles](../profiles.md#what-a-raw-send-gives)):

```java
Item payload = client.sendRaw(new GetRequest().uniqueIdentifier(key));
System.out.println(payload.describe());
```

`AsyncPool.sendRaw(request)` and `sendRaw(request, call)` do the same
without waiting, with the
same guarantee: the future completes with the payload as the server sent
it, nothing set apart whatever `unreadableAttributes` says, or fails with a
`KmipException` as `send` does.

A payload that cannot be read at all (TTLV that is not valid, JSON or XML
that is not KMIP) fails the raw send too; `keepUnreadAnswer` on the call or
the connection keeps it in the exception, `error.unreadAnswer()`
([exceptions](errors.md#the-answer-that-could-not-be-read)).

```java
static CompletableFuture<Void> describeLater(AsyncPool pool, String key) {
    return pool.sendRaw(new GetRequest().uniqueIdentifier(key))
        .thenAccept(item -> System.out.println(item.describe()));
}
```

## A payload you write yourself

`client.sendOperation` takes the number of an operation of KMIP, from 1.5.0 on, and
the fields of its *Request Payload* as you write them: for a field that its own
request does not have. The payload of the answer comes back as an `Item`, unread:

```java
static Item fetch(Client client, String key) {
    Item answer = client.sendOperation(Operation.GET, List.of(Item.text(Tag.UNIQUE_IDENTIFIER, key)));
    return answer.child(Tag.SYMMETRIC_KEY);
}
```

The fields are sent as given: the library checks none of them, and the server says
what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the connection
does not have, and a number that is of no operation, are an
`ErrorKind.INVALID_REQUEST`, and nothing is sent. `AsyncPool.sendOperation` does it
without waiting, and `Batch.addOperation` in a batch, whose answer
`BatchResults.payload` gives.

## A message already encoded

`client.exchange` sends a whole request message that the program encoded, in TTLV,
through the connection of the client, and gives the answer in TTLV: to send again a
message that was kept, or to see what a server does with one that is not valid. From
1.5.0 on.

```java
static Item sendKept(Client client, byte[] message) {
    byte[] answer = client.exchange(message, new Call().exchangeTimeout(Duration.ofSeconds(10)));
    return Item.decode(Encoding.TTLV, answer);
}
```

**The credentials of the client are not added**: the message has to have its own, or
the server has to know the client by its certificate. The message is sent as it is,
and the answer is not judged: a refusal of the server is an answer as any other, not
an exception. What is of the connection holds: its limits of size, its time limits
(`Call.exchangeTimeout` for this message), its encoding (a connection in JSON or XML
translates the two), opening it again when it was lost, and the trace. A message that
may have reached the server is never sent again. The [request
hook](request-hook.md) is shown it, and lets it go or refuses it.
`AsyncPool.exchange` does it without waiting.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```java
static GetResponse get(Client client, String id) {
    KmipVersion version = client.version();
    Item payload = new GetRequest().uniqueIdentifier(id).item(version);
    Item answer = client.sendOperation(Operation.GET, payload.children(), null);
    return GetResponse.of(answer, version);
}
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `extensions` of a response go with it, and nothing else of what surrounds it. A request that the version cannot say is an `INVALID_REQUEST`, and an
item that is not the payload of that operation an `INVALID_ARGUMENT`. The whole message, with its
header and its batch items, [has its types too](#every-structure-as-a-class): `RequestMessage` and `ResponseMessage`.

## Names

The names are the specification's, in Java's case.

| KMIP | Java |
|---|---|
| The operation *Re-key Key Pair* | `client.send(new ReKeyKeyPairRequest())`, `ReKeyKeyPairResponse` |
| The field *Unique Identifier* | `uniqueIdentifier` |
| The tag *Cryptographic Usage Mask* | `Tag.CRYPTOGRAPHIC_USAGE_MASK` |
| The value *Symmetric Key* of *Object Type* | `ObjectType.SYMMETRIC_KEY` |
| The bit *Encrypt* of *Cryptographic Usage Mask* | `CryptographicUsageMask.ENCRYPT` |
| *Import*, and the field *Interface* of *PKCS#11* | `client.import_(...)`, `Pkcs11Request.interface_(...)`: keywords of Java end with `_` |

No number of KMIP is written by hand anywhere: the constants are generated
from the specification's tables
([how it is made](internals.md#what-is-generated)).

# Requests, responses, attributes and items

Part of the [Go guide](../go.md). How a request is built and a response
read, for every operation alike; how the attributes of an object are
written; and how any structure of KMIP is built when a request needs one.
The requests programs send most also have a shorter way to write them,
the [shortcuts](shortcuts.md); this page is the request form underneath,
which reaches every field of every operation.

## Main types

| Type | What it is | Ended with |
|---|---|---|
| `*Client` | A connection to a server. Goroutines may share it; they take turns. | `Close` |
| `*Pool` | Connections shared by goroutines that send at the same time. | `Close` |
| `*AsyncPool` | Connections for requests that do not hold a thread each. | `Close` |
| `*CreateRequest`, `*GetRequest`... | The request of an operation: a struct with its fields, written whole or built by a [shortcut](shortcuts.md) (`kmipkit.NewGetRequest(id)`). | nothing: Go memory |
| `*CreateResponse`, `*GetResponse`... | The response of an operation. | nothing (`Wipe` to erase secrets) |
| `*Attributes` | A list of attributes. | nothing |
| `*Item` | An item of a message: a value with its tag, or a structure of items. | nothing |
| `*Batch`, `*BatchResults` | Several operations in one message, and their results ([batches](batches.md)). | nothing |
| `*Listener`, `*Incoming`, `*Connection` | Where servers connect to, and one that did, before and after its TLS handshake ([answering the server](server-requests.md)). | `Close` |
| `*Error` | The details of a failure ([errors](errors.md)). | nothing |

Everything that is not a connection or a thread is Go memory: requests,
responses, items, attributes and batches are converted to C for the length
of a call, and the C copies are erased and freed before it returns.

## Requests and shortcuts

The same request, written two ways:

```go
func twoWays(ctx context.Context, client *kmipkit.Client) error {
	// A shortcut: Rust's client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").
	short, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
	if err != nil {
		return err
	}

	// The request form: the struct of the operation, every field by hand.
	whole := &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)).
			AddName("backups", kmipkit.NameTypeUninterpretedTextString),
	}

	// The same value, and the same message: either is sent, batched,
	// validated and previewed the same way.
	for _, request := range []*kmipkit.CreateRequest{short, whole} {
		if _, err := client.Create(ctx, request); err != nil {
			return err
		}
	}
	return nil
}
```

The shortcuts are the requests programs write most, with Rust's names
([shortcuts](shortcuts.md)): the guides use them. The request form is for
the rest:

- **A field no shortcut covers**: `ProtectionStorageMasks` of *Create*,
  `StorageStatusMask` and `ObjectGroupMember` of *Locate*, `Offset` of
  *Re-key*, a *Certificate Request* for *Certify*, data an earlier item of
  a batch produced. Either set it on the request a shortcut returned, or
  write the request whole.
- **A request built from data**, or by code that handles requests of any
  operation ([Send](#sending-any-request-send)).

## The fields of an operation

One request struct and one response struct per operation, named after it:
`CreateRequest` and `CreateResponse`, `ReKeyKeyPairRequest` and
`ReKeyKeyPairResponse`. Their fields are the fields the specification gives
the operation, in its order, with its names in Go's case, and `go doc` shows
the documentation of each:

```bash
go doc github.com/garaguv/KMIPKit/bindings/go.EncryptRequest
```

What each kind of field of KMIP is in Go:

| In the specification | In Go | Absent |
|---|---|---|
| Unique Identifier | `kmipkit.ID`: `TextID("...")`; in a batch `IndexID(n)`, `PlaceholderID(...)`; in KMIP 3.0 `NameID(...)`, `ReferenceID(...)` | the zero `ID` ([in a shortcut, an error](#identifiers)) |
| Data of a cryptographic operation | `kmipkit.OperationData`: `DataBytes(b)`; in a batch `DataIndex(n)`, `DataOutputOf(...)` | the zero value |
| Byte String | `[]byte`; `kmipkit.Secret` if it may be secret | `nil` |
| Text String | `string`; `*string` if optional | `""` / `nil` |
| Integer, Long Integer, Interval, Boolean | `int32`, `int64`, `uint32`, `bool`; a pointer if optional | `nil` |
| Date Time | `int64`, seconds since 1970; a pointer if optional | `nil` |
| Enumeration | its type (`kmipkit.ObjectType`) | `0` |
| Mask | its type (`kmipkit.CryptographicUsageMask`); a pointer if optional | `nil` |
| Attributes | `*kmipkit.Attributes` | `nil` |
| Any other structure (Cryptographic Parameters, a managed object, a credential...) | `*kmipkit.Item`, of the tag the field's documentation names: the `ToItem` of [its struct](#every-structure-of-kmip-by-its-fields) | `nil` |
| A list of any of these | a slice | `nil` |

The zero value of a field is "not sent": a request has only the fields it
sets. A field the specification requires and the program left out is
refused before anything is sent, with `StatusInvalidArgument`
(`KMIPKit: ObjectType: is required`).

What a request holds is read when it is sent; the request can be changed
and sent again, and the library keeps nothing of it. What a response holds
is Go memory: it stays valid after the client is closed, and is the
caller's to keep, change or erase. A zero byte in a text of the server is
U+FFFD here; an `Item` gives the text whole.

An optional value is given through a pointer. The package has no helper
for it; a function of your own of one line does it:

```go
func ptr[T any](value T) *T { return &value }

func firstTen(ctx context.Context, client *kmipkit.Client) (*kmipkit.LocateResponse, error) {
	return client.Locate(ctx, &kmipkit.LocateRequest{
		MaximumItems: ptr(int32(10)),
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
	})
}
```

### Identifiers

A *Unique Identifier* is almost always the text the server returned:
`created.UniqueIdentifier` is a `kmipkit.ID` whose `Text` is that text, and
which prints as it. It is given back as it is, or built from a string kept
elsewhere:

```go
func activateBoth(ctx context.Context, client *kmipkit.Client, created *kmipkit.CreateResponse, stored string) error {
	if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: created.UniqueIdentifier}); err != nil {
		return err
	}
	_, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(stored)})
	return err
}
```

The other forms:

| | Means | KMIP |
|---|---|---|
| `kmipkit.TextID("7c2e...")` | The object with that identifier. | all |
| `kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)` | The object of the previous request of the batch ([batches](batches.md)). Other values of `UniqueIdentifier` name other objects the server remembers. | all |
| `kmipkit.IndexID(n)` | The nth identifier of the batch, counting from 0; a negative number counts back. | all |
| `kmipkit.ReferenceID(text)` | An object by a *Reference*. | 3.0 |
| `kmipkit.NameID(text)` | An object by its *Name*. | 3.0 |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the `ID` of the response, and not its `Text`; if
you store the text, store its `Kind` with it.

A form the connection's version does not have is refused before anything
is sent. `ID.Kind` says which form
an `ID` is (`IDText`, `IDReference`, `IDName`, `IDPlaceholder`,
`IDIndex`, of the type `IDKind`), and `ID.IsZero` whether there is one at
all.

A request left without its identifier is about the ID Placeholder: in a batch,
the object an earlier request made, and a *Destroy* destroys it. A
[shortcut](shortcuts.md) that is given none, `ID{}`, is a `StatusInvalidArgument` when the
request is sent, validated, previewed or added to a batch: write
`PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)` when it is what you mean.
An empty text, `TextID("")`, is an identifier: it is sent as it is, and the
server says that there is no such object (from 1.4.0 on; before, it was none,
the ID Placeholder). Make an `ID` with `TextID`: Go cannot tell the literal
`ID{Text: ""}` from `ID{}`.
The identifier may still be put in the request before it is sent, and
`NewCertifyRequest` needs none with a `CertificateRequestValue`. A request
written with its fields (`&kmipkit.DestroyRequest{}`) is sent as written.

The *Data* of a cryptographic operation has the same shape:
`kmipkit.DataBytes(b)` is the bytes (a `nil` is no data, and the request is sent
without its *Data*; an empty slice that is not `nil` is sent), and `DataIndex` and `DataOutputOf`
(whose `Kind`, a `DataKind`, is `DataKindIndex` and `DataKindOutputOf`;
`DataKindBytes` otherwise) take what an earlier request of the batch produced.

### Fields of every response

Every response embeds `kmipkit.ResponseInfo`:

| Field | What it holds |
|---|---|
| `RawTTLV`, `RawJSON`, `RawXML` | The whole response message as it arrived: one of the three, in the encoding of the connection; the other two `nil`. A `Secret`: it may hold a key. |
| `Extensions` | The fields of the response with a vendor's tag ([vendors](vendors.md)). |
| `UnreadAttributes` | The attributes the library could not read, when told to keep them (`Options.UnreadableAttributes`). |

`Wipe`, which every request and response has, overwrites with zeros the
secrets the value holds, `ResponseInfo` included.

## Attributes

```go
func attributesOfAKey(name string) *kmipkit.Attributes {
	return kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		AddName(name, kmipkit.NameTypeUninterpretedTextString).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)).
		AddDateTime(kmipkit.TagActivationDate, time.Now().Add(time.Hour))
}
```

`NewAttributes` is an empty list; each method adds one attribute and returns
the list, so that the calls chain. The tag says which attribute, the
method (or the function that builds the item) which type its value has:

| Method | Adds | For |
|---|---|---|
| `Add(items...)` | any item: `Enumeration(...)`, `Mask(...)`, a `Structure(...)` | everything, typed constants included |
| `AddInteger`, `AddLongInteger` | an Integer, a Long Integer | *Cryptographic Length* |
| `AddEnumeration` | an Enumeration from a `uint32` | values without a typed constant |
| `AddMask` | a mask from a `uint32` | the same, for masks |
| `AddUsage` | the *Cryptographic Usage Mask*, from its typed bits | what `WithUsage` of a shortcut adds; from 1.3.0 on |
| `AddBoolean` | a Boolean | *Sensitive*, *Extractable* |
| `AddText` | a Text String | *Object Group*, *Contact Information* |
| `AddBytes` | a Byte String | |
| `AddDateTime`, `AddInterval` | a Date Time, an Interval in seconds | *Activation Date*, *Lease Time* |
| `AddName(name, type)` | the *Name* attribute | written as the connection's version writes a Name: a structure in 2.x, a text in 3.0; a type of 0 is `NameTypeUninterpretedTextString`, what `WithName` adds |
| `AddRaw(item)` | any item, sent unchecked | what a server reads its own way |

The library checks each attribute against the specification when the
request is sent: its type, and whether the version of KMIP in use has it.
`AddRaw` skips that check, for a server that wants something KMIP does not
say; the standard way is `Add`.

Reading: `Get(tag)` is the first attribute with the tag (an `*Item`, or
`nil`), `All(tag)` every one (every attribute with tag `0`), `Name()` the
text of the first name whatever the version wrote it as, `At(n)` and
`Len()` the list. `Len` of a `nil` list is 0, so a response's optional
`Attributes` can be read without a check:

```go
func stateOf(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (kmipkit.State, error) {
	read, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    id,
		AttributeReferences: []*kmipkit.Item{kmipkit.Enumeration(kmipkit.TagAttributeReference, kmipkit.TagState)},
	})
	if err != nil {
		return 0, err
	}
	state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration()
	if !ok {
		return 0, errors.New("the server did not return the state")
	}
	return kmipkit.State(state), nil
}
```

`String` describes the attributes one per line, as `Item.String` does, and
`Wipe` overwrites what they hold.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and one of the same name that reads it, so that no tag is needed:

```go
func limited() (int64, error) {
	attributes := kmipkit.NewAttributes().
		AddComment("rotated each quarter").
		AddActivationDate(time.Now()).
		AddUsageLimits(kmipkit.UsageLimits{Total: 1000, Unit: kmipkit.UsageLimitsUnitObject})
	if activation, ok := attributes.ActivationDate(); ok {
		fmt.Println("active from", activation)
	}
	limits, err := attributes.UsageLimits()
	if err != nil || limits == nil {
		return 0, err
	}
	return limits.Total, nil
}
```

The first attribute of that name is read, and `false` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure gives a pointer, `nil` if there is none, and the error of its
`FromItem`; one added with a field missing is an error of the request that
takes the list.
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items: any structure of KMIP

An `*Item` is a tag, a type and a value, or a tag and the items inside it.
It is a plain struct (`Tag`, `Type`, `Number`, `Bool`, `Text`, `Bytes`,
`Items`), built with the functions named after the types. `Number` has 64 bits,
and an *Integer*, an *Enumeration* and an *Interval* 32: one that does not fit is
refused when the item is sent, from 1.6.0 on.

```go
func gcmParameters() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagIVLength, 96),
		kmipkit.Integer(kmipkit.TagTagLength, 16))
}
```

The items of a structure can be in any order: the library writes them in
the order the specification gives them. `Add` appends items to a structure
and returns it.

| To build | Function | Its `Type` |
|---|---|---|
| a structure | `Structure(tag, items...)` | `ItemTypeStructure` |
| an Integer, Long Integer, Big Integer | `Integer`, `LongInteger`, `BigInteger` (two's complement, big endian) | `ItemTypeInteger`... |
| an Enumeration | `Enumeration(tag, value)`, with any typed constant | `ItemTypeEnumeration` |
| a mask | `Mask(tag, bits)`: an Integer | `ItemTypeInteger` |
| a Boolean, Text String, Byte String | `Boolean`, `Text`, `Bytes` | |
| a Date Time, Date Time Extended, Interval | `DateTime(tag, time.Time)`, `DateTimeExtended`, `Interval` | |
| an Identifier, Reference, Name Reference (KMIP 3.0) | `Identifier`, `Reference`, `NameReference` | |
| the identifier of an object inside a structure | `UniqueIdentifierItem(tag, id, client.Version())`: a Text String in 2.x, an Identifier in 3.0 | |

Every structure of KMIP the Rust API has as a type is also a
[struct with named fields](#every-structure-of-kmip-by-its-fields), and it is
given as it is where an item is asked for: to the functions that make a request,
to their options and to the methods of a request, which take an `ItemSource`. If
its fields cannot be written, sending the request fails and says why. Two are an
`*Item` at once, `nil` if they cannot be written: `Name(value)` (Add and Modify
Attribute), and `cosmian.CertificateAttributes{...}.Item()`, of Eviden KMS
(formerly Cosmian KMS) ([vendors](vendors.md#sending)). `Item.AsProtocolVersion` reads a *Protocol
Version*:

```go
func typedStructures(ctx context.Context, client *kmipkit.Client) error {
	ivLength := int32(96)
	tagLength := int32(16)
	parameters := kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		IVLength:               &ivLength,
		TagLength:              &tagLength,
	}
	curve := kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}
	request, err := kmipkit.NewCreateKeyPairRequest(
		kmipkit.CryptographicAlgorithmECDSA, 256, kmipkit.KeyPurposeSign, kmipkit.WithAttribute(curve))
	if err != nil {
		return err
	}
	key, err := client.CreateKeyPair(ctx, request)
	if err != nil {
		return err
	}
	fmt.Println(key.PublicKeyUniqueIdentifier, parameters.TagLength)

	discovered, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if err != nil {
		return err
	}
	for _, item := range discovered.ProtocolVersions {
		if version, ok := item.AsProtocolVersion(); ok {
			fmt.Println("the server speaks KMIP", version) // 2.1
		}
	}
	return nil
}
```

A structure without a field that it needs (a `RevocationReason` without its
code, a `KeyBlock` without its format or its material), or with a text that
cannot be carried (a zero byte), is an error of the request it is given to,
before anything is sent. The text of an
`Item` can have a zero byte, from 1.4.0 on, so an item that was read is written
again as it was, but in XML, which has no such character.

`ItemType` names every type: `ItemTypeStructure`, `ItemTypeInteger`,
`ItemTypeLongInteger`, `ItemTypeBigInteger`, `ItemTypeEnumeration`,
`ItemTypeBoolean`, `ItemTypeTextString`, `ItemTypeByteString`,
`ItemTypeDateTime`, `ItemTypeInterval`, `ItemTypeDateTimeExtended`,
`ItemTypeIdentifier`, `ItemTypeReference`, `ItemTypeNameReference`. An
*Attribute Reference* is an Enumeration whose value is the tag of the
attribute: `kmipkit.NewAttributeReference(kmipkit.TagState)` makes it (from 1.5.0 on),
and `kmipkit.WithAttributeReference(kmipkit.TagState)` and
`kmipkit.NewDeleteAttributeRequest(id, tag)` write for an attribute given
by its tag. A vendor's attribute named by its vendor and name has a
structure instead, which the three make of a `VendorAttributeName`
([vendors](vendors.md#vendor-attributes-by-vendor-and-name)).

A link to another object is a *Link* in KMIP 2.0 and 2.1, with a *Link
Type*, and in 3.0 an attribute for each kind of link (*Replacement Object
Link*...). `kmipkit.LinkTag(linkType, version)` is the tag of the link in a
version, `kmipkit.LinkAttribute(linkType, id, version)` makes the attribute,
and `item.Link()` reads one in either form:

```go
func replacement(ctx context.Context, client *kmipkit.Client, id string) (string, bool) {
	tag := kmipkit.LinkTag(kmipkit.LinkTypeReplacementObjectLink, client.Version())
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(kmipkit.TextID(id),
		kmipkit.WithAttributeReference(tag)))
	if err != nil {
		return "", false
	}
	// In 2.x every link is a Link: keep the one of the type wanted.
	for _, attribute := range read.Attributes.All(tag) {
		if linkType, to, ok := attribute.Link(); ok && linkType == kmipkit.LinkTypeReplacementObjectLink {
			return to, true
		}
	}
	return "", false
}
```

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `LinkAttributeTo` takes an `ID`
(`kmipkit.NameID("new-key")`), and `item.LinkedID()` gives the `ID`, with its kind. From 1.6.0 on.

`item.ObjectType()` says the *Object Type* of a managed object built as an item (a *Symmetric Key*, a *Certificate*...),
from its tag. From 1.6.0 on.

Reading one: `Child(tag)` is the first item with the tag directly inside,
`Children(tag)` all of them, `Find(tag)` searches the whole tree; each is
`nil` (or empty) when there is none, and a method of a `nil` item returns
nothing. `Equal(other)` is whether two items are the same, with all that is inside; a
*Big Integer* is its bytes, so `01` is not `00 01` (from 1.6.0 on). A path reads in one line:

```go
func wrappingMethod(object *kmipkit.Item) (kmipkit.WrappingMethod, bool) {
	value, ok := object.Child(kmipkit.TagKeyBlock).
		Child(kmipkit.TagKeyWrappingData).
		Child(kmipkit.TagWrappingMethod).AsEnumeration()
	return kmipkit.WrappingMethod(value), ok
}
```

`AsInteger`, `AsLongInteger`, `AsEnumeration`, `AsBoolean`, `AsText`,
`AsBytes`, `AsDateTime`, `AsInterval` return the value and whether the item
has that type. `Clone` is a deep copy; `Wipe` overwrites its bytes and
those of every item inside with zeros.

**Printing** an item gives the library's description of it, names instead
of numbers, one item per line (a line break in a text is written `\n`),
and never the bytes of a byte string, a big integer or a password:

```text
CryptographicParameters
  BlockCipherMode: GCM
  CryptographicAlgorithm: AES
  IVLength: 96
  TagLength: 16
```

```text
KeyMaterial: (32 bytes, hidden)
```

That is what `fmt` prints for an `Item` and an `*Item` with any verb
(`%v`, `%+v`, `%#v`, `%s`, `%x`), and what `encoding/json` writes for one
(as a string): an item that holds a key can go to a log.

**Encoding.** `Encode(item, encoding)` writes an item in TTLV, JSON or XML
(`EncodingTTLV`, `EncodingJSON`, `EncodingXML`), as the KMIP profiles
define them, and `Decode(encoding, data)` reads one; `EncodeNaming` and
`DecodeNaming` take a `*Naming` that says how a vendor's names are written
([vendors](vendors.md#json-and-xml)). For data the program does not trust,
`DecodeWith(encoding, data, naming, maxMessageSize, maxDepth)` reads within
limits: the most bytes, in the three encodings, and the deepest nesting (at
most 128); 0 is the default of each, 16 MiB and 64 levels, and what is
beyond one is an error of kind `StatusInvalidArgument`. `Decode` reads TTLV
of any size. And `item.DescribeNaming(naming)` is the text of `String()`
with what is of the products in `naming.Vendors` by its name instead of its
number. Both from 1.4.0 on. `DecodeWithin`, from 1.6.0 on, takes the limits in a
`DecodeLimits`, which has the most items too (`MaxMessageItems`), counting each
structure and each field; 0 is 262,144, or one for each 64 bytes of
`MaxMessageSize` if that is more. In JSON the structure above is:

```text
{"tag":"CryptographicParameters","value":[{"tag":"BlockCipherMode","type":"Enumeration","value":"GCM"},{"tag":"CryptographicAlgorithm","type":"Enumeration","value":"AES"},{"tag":"IVLength","type":"Integer","value":96},{"tag":"TagLength","type":"Integer","value":16}]}
```

`ObjectKeyBytes(object, version)` takes the key material out of a managed
object (a *Symmetric Key*, a *Secret Data*, a key in PKCS #8...) that is not
wrapped, as a `Secret`, in any format whose material is bytes. On anything
else (a certificate, a wrapped key, a transparent format) it fails with
`StatusInvalidArgument`, whose message says why and whose hint what to
read instead: a certificate's bytes are its `Child(kmipkit.TagCertificateValue)`.

### Every structure of KMIP by its fields

`UsageLimits`, `KeyWrappingSpecification`, `Digest`, `SplitKey`,
`OpaqueObject`, `KeyBlock` and the rest: the package has a struct for each
structure the Rust API has as a type, with the same fields. `ToItem` makes the
`*Item` that a request, a list of attributes or another item takes, and
`FromItem` reads the one of a response. One inside another is given as it is, with
no item in between.

```go
func limitedKey(ctx context.Context, client *kmipkit.Client) (*kmipkit.CreateResponse, error) {
	// At most 1000 messages with this key.
	limits, err := kmipkit.UsageLimits{Total: 1000, Unit: kmipkit.UsageLimitsUnitObject}.ToItem()
	if err != nil {
		return nil, err
	}
	return client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			Add(kmipkit.Integer(kmipkit.TagCryptographicLength, 256)).
			Add(limits),
	})
}

func digestOf(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (*kmipkit.Digest, error) {
	got, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: id})
	if err != nil {
		return nil, err
	}
	digest := new(kmipkit.Digest)
	return digest, digest.FromItem(got.Attributes.Get(kmipkit.TagDigest))
}
```

From 2.0.0 on each field of a request and of a structure has a method, `With` and its
name, that gives it and returns the pointer, for several in a chain. Where the field is an
item, the method takes an `ItemSource`: an `*Item`, or a structure. One that cannot be
written fails when the request is sent, and the error says why. `WithObject` reads the
*Object Type* from the object, if the request has none. The item is a copy, made when the
structure is given: if it has a secret, such as a key, `Wipe` of the request erases that
copy, and the bytes of the structure are the program's to erase:

```go
func supersede(ctx context.Context, client *kmipkit.Client, id string) error {
	_, err := client.Revoke(ctx, new(kmipkit.RevokeRequest).
		WithUniqueIdentifier(kmipkit.TextID(id)).
		WithRevocationReason(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}))
	return err
}
```

[Taking a key out wrapped](keys.md#taking-a-key-out-get-wrapped-or-in-the-clear)
has one inside another.

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `RequestMessage` and `ResponseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `ToItem` and `FromItem`.
  The message that a request hook is given is read with
  `request.FromItem(message)`, and one that arrived (`RawTTLV`), once decoded, with
  `response.FromItem(item)`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
  A field that is not given is 0: a result says *Success*, and a response header the year 1970, until you say them.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the structure has no place for, a
  required one that is absent or one repeated where it cannot be is an error of
  kind `StatusInvalidArgument` that names it, nothing is changed, and the item
  can still be read by tag.
- **The key of a `KeyBlock` is one of three**: `KeyMaterial`, the bytes of
  most formats; `KeyMaterialStructure`, an item that
  `TransparentRSAPrivateKey` and the other transparent formats make and read
  (and `SeedPrivateKey`); or `WrappedKeyValue`, with `KeyWrappingData`.
- **Two of them have a `Tag`**, because their item may have one of two.
  `KeyInformation` is an *Encryption Key Information* or, with
  `TagMACSignatureKeyInformation`, a *MAC/Signature Key Information*;
  `RNGParameters` is *RNG Parameters* or, with `TagRandomNumberGenerator`, a
  *Random Number Generator*. 0 is the first. Reading an item fills it, so
  what is read is written with the same tag; inside another structure the
  field decides it.
- **A credential for a request's header** is `CredentialDevice`,
  `CredentialAttestation`, `CredentialOneTimePassword`,
  `CredentialHashedPassword`, `CredentialTicket`,
  `CredentialUsernameAndPassword` or, in KMIP 3.0 only, `CredentialPassword`
  and `CredentialCertificate`: its item goes in `Options.Credentials` or
  `Client.AddCredential`. The credentials KMIP 3.0 stores as objects are
  `PasswordCredential`, `DeviceCredential`, `OTPCredential` and
  `HashedPasswordCredential`.
- ***Name* is `ObjectName`**, since `Name` is the function above.
- **Keys and passwords are a `Secret` or a `SecretText`**, printed as
  `<redacted>`. `Wipe` overwrites the bytes and lets the texts go, which Go
  cannot overwrite.
- An optional field is a pointer, with a method that gives its value or zero
  (`GetCount`...). A 0 behind the pointer is sent, and nil is not.

## Sending any request: Send

The methods named after operations are `Send` with the response of the
operation. `Send(ctx, request, response)` takes any request, and the
response it is to fill (or `nil` when only success matters); `NewRequest`
and `NewResponse` make an empty one of an `Operation`. That is the way for
code that holds a request of any operation (a proxy, a replay, a test):

```go
func sendAny(ctx context.Context, client *kmipkit.Client, request kmipkit.Request) (kmipkit.Response, error) {
	response := kmipkit.NewResponse(request.Op())
	if err := client.Send(ctx, request, response); err != nil {
		return nil, err
	}
	return response, nil
}
```

`Request` and `Response` are interfaces that every request and response
struct satisfies; `Op` is the operation, an `Operation` that prints as its
name. A response of another operation than the request's is refused with
`StatusInvalidArgument`, nothing sent.

## More than the fields: CallOptions

`SendWith(ctx, request, response, options)` sends with a
`*kmipkit.CallOptions`:

| Field | What it does |
|---|---|
| `Asynchronous` | The *Asynchronous Indicator*: whether the server may answer later ([batches](batches.md#asynchronous-operations)). |
| `Extensions` | A vendor's fields, sent after those of the request ([vendors](vendors.md)). |
| `ValuesAsGiven` | Sends enumeration values as the numbers given, without checking that the version in use defines them. For a server that accepts what KMIP does not say, and for testing servers. |
| `TagNames`, `EnumerationNames`, `MaskNames`, `ExtensionNames`, `JSONNumbers`, `JSONDateTimes`, `StructureTypes`, `XMLNamespace`, `TextReading`, `UnreadableAttributes` | How this request is written in JSON and XML, and how its response is read, before what the connection and its profile say; 0 leaves each to the connection ([settings](settings.md#a-call), [profiles.md](../profiles.md#three-levels)). |
| `KeepUnreadAnswer` | How many bytes of an answer to this request that cannot be read the error keeps, for `failure.UnreadAnswer()`; 0 leaves it to the connection, negative keeps nothing. It can hold secrets: for diagnosing only ([settings](settings.md#an-answer-that-cannot-be-read)). |
| `IdentifierCheck` | Whether the response must name the object the request named (`IdentifierCheckMatch`, the default) or is read whatever object it names (`IdentifierCheckOff`); 0 leaves it to the connection ([settings](settings.md#a-response-about-another-object)). |
| `ExchangeTimeout` | The longest the exchange of this request may take, instead of `Options.ExchangeTimeout`; 0 leaves it to the connection, negative is no limit ([settings](settings.md#a-call)). |
| `ClientCorrelationValue` | The *Client Correlation Value* of the request header, a text a server may write in its logs; "" sends none ([settings](settings.md#a-call)). |
| `HeaderFields` | Other fields of the request header, such as the *Maximum Response Size* ([settings](settings.md#the-fields-of-the-request-header)). |

`nil` options is `Send`. A setting of a call is for that request only: the
next one is written as the connection says again.

```go
func maskAsNumber(ctx context.Context, client *kmipkit.Client, request *kmipkit.CreateRequest) (*kmipkit.CreateResponse, error) {
	var created kmipkit.CreateResponse
	err := client.SendWith(ctx, request, &created, &kmipkit.CallOptions{
		MaskNames:        kmipkit.MaskNamesNumber,             // 12, not "Encrypt|Decrypt"
		EnumerationNames: kmipkit.EnumerationNamesHexadecimal, // "0x00000002", not "SymmetricKey"
	})
	return &created, err
}
```

The typed methods (`client.Create`...) and the methods of the shortcuts
(`client.CreateAESKey`...) send with nothing more; a request that needs a
setting of its own, written whole or built by a shortcut, goes through
`SendWith`, on a `Client`, a `Pool` or an `AsyncPool` alike
(`AsyncPool.Go` takes the same options). `ValidateRequest(request, options)` and
`PreviewRequest(request, options)` take the same options
([diagnostics](diagnostics.md#checking-and-previewing-a-request)).

## A payload you write yourself

`client.SendOperation` takes the number of an operation of KMIP, from 1.5.0 on,
and the fields of its *Request Payload* as you write them: for a field that its
own request does not have. The payload of the answer comes back as an item,
unread:

```go
func getUnread(ctx context.Context, client *kmipkit.Client, key string) error {
	answer, err := client.SendOperation(ctx, kmipkit.OperationGet,
		[]*kmipkit.Item{kmipkit.Text(kmipkit.TagUniqueIdentifier, key)}, nil)
	if err != nil {
		return err
	}
	fmt.Println(answer.Child(kmipkit.TagSymmetricKey))
	return nil
}
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are a
`StatusInvalidRequest`, and nothing is sent. `AsyncPool.GoOperation` does it
without waiting, and `Batch.AddOperation` in a batch, whose answer
`BatchResults.Payload` gives.

## A message already encoded

`client.Exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to
send again a message that was kept, or to see what a server does with one that
is not valid. From 1.5.0 on.

```go
func sendKept(ctx context.Context, client *kmipkit.Client, message []byte) (*kmipkit.Item, error) {
	answer, err := client.Exchange(ctx, message, &kmipkit.CallOptions{ExchangeTimeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return kmipkit.Decode(kmipkit.EncodingTTLV, answer)
}
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an error. What is of the connection holds: its limits
of size, its time limits (`CallOptions.ExchangeTimeout` for this message), its
encoding (a connection in JSON or XML translates the two), opening it again when
it was lost, and the trace. A message that may have reached the server is never
sent again. The [request hook](request-hook.md) is shown it, and lets it go or
refuses it. `AsyncPool.GoExchange` does it without waiting.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```go
func get(ctx context.Context, client *kmipkit.Client, id string) (*kmipkit.GetResponse, error) {
	version := client.Version()
	payload, err := kmipkit.NewGetRequest(kmipkit.TextID(id)).ToItem(version)
	if err != nil {
		return nil, err
	}
	answer, err := client.SendOperation(ctx, kmipkit.OperationGet, payload.Items, nil)
	if err != nil {
		return nil, err
	}
	response := &kmipkit.GetResponse{}
	return response, response.FromItem(answer, version)
}
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `Extensions` of a response go with it, and nothing else of its `ResponseInfo`. A request that the version cannot say is a `StatusInvalidRequest`, and an
item that is not the payload of that operation a `StatusInvalidArgument`. The whole message, with its
header and its batch items, [has its types too](#every-structure-of-kmip-by-its-fields): `RequestMessage` and `ResponseMessage`.

## Payloads the library does not read

A server that does not follow KMIP may answer something the response struct
cannot hold, and the call fails with `StatusInvalidResponse`. `SendRaw`
sends the request as always and returns the *Response Payload* as an item,
unread. Nothing is set apart or rewritten: with `UnreadableAttributesKeep`
in the call or the connection, the attributes a typed response would put in
`UnreadAttributes` are still where the server put them
([profiles](../profiles.md#what-a-raw-send-gives)):

```go
func whatTheServerSaid(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	payload, err := client.SendRaw(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: id}, nil)
	if err != nil {
		return err
	}
	fmt.Println(payload)
	return nil
}
```

`AsyncPool.SendRaw` does the same through an asynchronous pool, with the
same guarantee, and `AsyncPool.GoRaw` without waiting: the `Pending` it
returns has the payload in `Payload` when it is sent on its channel.

The names follow those of the pool's other calls: `Go` sends without
waiting and `Send` waits for it, so `GoRaw` is the raw `Go` and `SendRaw`
the raw `Send`. C has one function for both, `kmip_async_send_raw`, as it
has `kmip_async_send_with` for `Go` and `Send`; a message or a hint of the
library that names it reads `AsyncPool.GoRaw` in Go, the call that is
the same as the C one (it gives a completion, not an answer).

## Names

Tags, enumeration values and mask bits are typed constants, generated from
the tables of the specification (`spec/` in the repository); nothing of
KMIP is written by hand in the package:

- `Tag` is every tag: `TagUniqueIdentifier`, `TagCryptographicLength`. It
  prints as the specification's name (`Cryptographic Length`), or its
  number in hexadecimal if it has none. `tag.InVersion(kmipkit.Version20)`
  says whether a version has it.
- Every enumeration is a type of its own whose values are named after it:
  `ObjectType` and `ObjectTypeSymmetricKey`, `BlockCipherMode` and
  `BlockCipherModeGCM`, `Operation` and `OperationReKey`. A value prints as
  its name (`Symmetric Key`, `Re-key`).
- Every mask is a type whose bits combine with `|`:
  `CryptographicUsageMaskEncrypt | CryptographicUsageMaskDecrypt`, which
  prints as `Encrypt | Decrypt`.

At run time, `ValueName(tag, value)` names a value of the enumeration (or a
bit of the mask) a tag holds, and `DescribeMask(tag, bits)` names every bit,
both from a number. The other way round, for a name that a program reads from
its configuration, `ValueFromName(TagHashingAlgorithm, "SHA-256")` and
`TagFromName("Unique Identifier")` take the name of the specification or that of
JSON and XML (`SHA_256`, `UniqueIdentifier`), as it is written there;
`ValueInVersion(tag, value, version)` says whether a version of KMIP has a value,
as `tag.InVersion(version)` does of a tag. `tag.WireName()` and
`ValueWireName(tag, value)` give the name of JSON and XML; `AllTags()` is
every tag, and `ValuesOf(tag)` every value of the enumeration a tag holds, or
every bit of its mask. A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`C_Initialize`, `OK`), which a message has as their number. `ValueName`, `DescribeMask` and `tag.InVersion` were there before; the rest is from 1.6.0 on.

`LibraryVersion()` is the version of the native library
(`1.6.1`), `LibraryPath()` (from 1.3.0 on) its file, `ABIVersion()` its binary
interface (`2`, which must be `ABI`), and `ModuleVersion` the version of this module.

# How KMIP looks in Python

What a request and a response are made of, and how each piece of KMIP is
written in Python: fields, identifiers, numbers, bytes, attributes, items
and the constants of the specification. The task guides use all of it.

| To | Read |
|---|---|
| Know what type a field takes and gives | [Fields](#fields) |
| Name an object | [Identifiers](#identifiers) |
| Give an object its attributes, or read them | [Attributes](#attributes) |
| Write or read any structure of KMIP | [Items](#items) |
| Find a tag, an enumeration value, a mask bit | [Constants](#constants) |
| Build a request first, send it later; the request form, and when to use it | [Requests as objects](#requests-as-objects) |
| Write a request as a Rust program does | [Shortcuts: the Rust calls in Python](shortcuts.md) |
| Send a request with more than its fields | [More than the fields: `Call`](#more-than-the-fields-call) |
| Check and see requests without a server | [Without a server](#without-a-server) |
| Have mypy check all of it | [Types](#types) |

## Fields

Every operation has a request class and a response class in
`kmipkit.operations` (`CreateRequest`, `CreateResponse`), generated from
the same declarations as the Rust and C ones: the fields have the names of
the specification in snake case, and each class's docstring says what each
field is. A method of the client takes the request's fields as keyword
arguments, and those of the Rust client's shortcuts also by position, in
the order of the Rust call and required as there (`client.encrypt(key,
data)`: [shortcuts](shortcuts.md)); the response is a frozen dataclass.

| Field of KMIP | In a request | In a response |
|---|---|---|
| *Unique Identifier* | `str`, or an `Id` ([below](#identifiers)) | `str` (an `Id` only for the forms that are not text) |
| A number, an enumeration, a mask | `int`: the enumerations of `kmipkit.constants` are `IntEnum` and `IntFlag`. `0` (or `None` where the field is optional) is "not given". | `int`, or `None` if absent. A plain `int`, not the enumeration: compare with it (`== ObjectType.SYMMETRIC_KEY`) or name it with `value_name`. |
| A boolean | `bool`, or `None` for "not given" | `bool` or `None` |
| Text | `str` | `str` or `None` |
| Bytes (*Data*, *IV/Counter/Nonce*...) | `bytes`, `bytearray` or `memoryview`; *Data* can also be a `DataSource` in a batch ([batches](batches.md#chaining-requests-in-a-batch)) | `bytes` or `None` |
| A date | `int`: seconds since 1970-01-01 UTC | `int` |
| *Attributes* | `Attributes` | `Attributes` |
| A structure (*Cryptographic Parameters*, *Revocation Reason*...) | `Item` | `Item` |
| The object (*Symmetric Key*, *Certificate*...) | `Item` | `Item` |
| Several of one | any sequence (`list`, `tuple`) | a `tuple` |

Every response also has `raw_ttlv`, `raw_json` and `raw_xml` (the whole
message as it arrived, in the encoding of the connection; the others are
`None`), `extensions` (the fields with a vendor's tag) and
`unread_attributes` (what a lenient client could not read:
[settings](settings.md#server-compatibility)). None of them
is in the `repr` of the response.

What a request holds is read when it is sent: the same request can be
changed and sent again. What a response holds was copied into Python when
it arrived, so it stays valid after the client is closed. A zero byte in a
text of the server is U+FFFD there; an `Item` has the text whole.

## Identifiers

Almost every identifier is the text a server returned, given and received
as a `str`. The other forms the specification allows are made by `Id`:

| Form | Made with | Means |
|---|---|---|
| Text | `"5f1c..."` | The object with that identifier. |
| ID Placeholder | `Id.placeholder()` | In a batch, the object of the request before ([batches](batches.md)). `Id.placeholder(value)` gives another value of the *Unique Identifier* enumeration (`UniqueIdentifier`). |
| Index | `Id.index(n)` | In a batch, the `n`th identifier of the batch, counting from 0; a negative number counts back. |
| Reference | `Id.reference(text)` | KMIP 3.0: a *Reference*. |
| Name | `Id.name(text)` | KMIP 3.0: the object whose *Name* is the text. |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the identifier as the response has it, a `str` or
an `Id`, and not its `str(...)`; if you store the text, store its `kind` with it.

`None` as the identifier of a [shortcut](shortcuts.md) (`client.destroy(None)`,
`batch.get(None)`) is a `TypeError`: without an identifier, in a batch, the server
takes the object of the request before. Write `Id.placeholder()` when it is what you
mean. An empty text is sent as
it is, and the server says that there is no such object. `certify` takes `None`
with a `certificate_request_value`, which has the key in it. A request object
is sent as written, and so is an operation whose fields are all optional
(`client.archive()`): without an identifier, the server uses the placeholder.
`None` as the data is a `TypeError` too, and `b""` is no data. It is
right where the call gives a digest (`digested_data`) or says that it is a part
of a longer operation (`correlation_value`, `init_indicator`,
`final_indicator`).

An `Id` is a frozen dataclass of `kind` (`IdKind.TEXT`,
`IdKind.REFERENCE`, `IdKind.NAME`, `IdKind.PLACEHOLDER`, `IdKind.INDEX`),
`text` and `number`; `str()` of it is its text, or its form and its number
(`PLACEHOLDER:1`) when it has none. A form the KMIP version of the connection does not
have is refused before it is sent
([as here](diagnostics.md#checking-and-previewing-a-request)).
Inside an item built by hand, where the library cannot know the version,
`Item.unique_identifier(tag, text, client.version)` writes an identifier as
that version does: a Text String before 3.0, an Identifier from 3.0.

## Attributes

`Attributes` is a list of items, each an attribute. Its `add_*` methods
check that the number is a tag and that the value is of the type and in
its range (`TypeError`, `ValueError`), and return the list, so that they chain. Whether the
attribute has that type in KMIP, and whether the KMIP version of the
connection has the attribute, is checked when the request is sent
(`InvalidRequest`, with `is_not_in_version` for the version).

<!-- python-example: bindings/python/tests/guide.py#attributes -->
```python
attributes = (
    Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
    .add_name("backups")
    .add_text(Tag.OBJECT_GROUP, "finance")
)
print(attributes)
print(len(attributes), Tag.OBJECT_GROUP in attributes, attributes.name)
group = attributes.get(Tag.OBJECT_GROUP)
print(group.get_text() if group is not None else None)
algorithm = attributes.get(Tag.CRYPTOGRAPHIC_ALGORITHM)
if algorithm is not None:
    print(value_name(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.get_enumeration() or 0))
```

<!-- python-output: guide#attributes -->
```text
<Attributes CryptographicAlgorithm=AES, CryptographicLength=256, CryptographicUsageMask=Encrypt, Name='backups', ObjectGroup='finance'>
5 True backups
finance
AES
```

| Method | Adds an attribute whose value is |
|---|---|
| `add_integer(tag, n)` | an Integer (*Cryptographic Length*) |
| `add_mask(tag, bits)` | a mask (*Cryptographic Usage Mask*, with `CryptographicUsageMask`) |
| `add_usage(bits)` | the attribute *Cryptographic Usage Mask*: `add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, bits)`, what `usage=` of a shortcut adds |
| `add_long_integer(tag, n)` | a Long Integer |
| `add_enumeration(tag, value)` | an Enumeration (*Cryptographic Algorithm*, *Object Type*, *State*) |
| `add_boolean(tag, flag)` | a Boolean (*Sensitive*, *Extractable*) |
| `add_text(tag, text)` | a Text String (*Object Group*) |
| `add_bytes(tag, data)` | a Byte String |
| `add_date_time(tag, seconds)` | a Date Time (*Activation Date*) |
| `add_interval(tag, seconds)` | an Interval |
| `add_name(text, name_type=0)` | the attribute *Name* (an *Uninterpreted Text String* unless `NameType` says otherwise) |
| `add_item(item)` | any item: a structure (*Cryptographic Parameters*, *Link*, a vendor's attribute) or a value built with `Item` |
| `add_raw(item)` | any item, sent as it is: not checked against the specification. For what a server accepts that KMIP does not say, and for testing servers. |

`Attributes(*items)` makes a list with copies of the items. What a response
returns (`client.get_attributes(...).attributes`) reads the same way:
`len()`, `attributes[i]`, iteration, `tag in attributes`, `get(tag)` (the
first with that tag, or `None`), `get_all(tag)` and `name` (the text of the
first *Name*). What is read is a copy: changing it does not change the list.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and a property that reads it, so that no tag is needed:

```python
from kmipkit import Attributes
from kmipkit.constants import UsageLimitsUnit
from kmipkit.structures import UsageLimits

limited = (
    Attributes()
    .add_comment("rotated each quarter")
    .add_activation_date(1767225600)
    .add_usage_limits(UsageLimits(total=1000, unit=UsageLimitsUnit.OBJECT))
)
limits = limited.usage_limits
print(limited.comment, limited.activation_date, limits.total if limits else None)
```

The first attribute of that name is read, and `None` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure raises what `from_item` does ([below](#structures-from-named-fields)).
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items

An `Item` is a tag, a type and a value, or a structure of items: anything
the specification defines. It is built with a class method per type and read
with a getter per type, which returns `None` if the item is not of that
type.

<!-- python-example: bindings/python/tests/guide.py#items -->
```python
parameters = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    Item.integer(Tag.SALT_LENGTH, 32),
    Item.enumeration(Tag.MASK_GENERATOR, MaskGenerator.MGF1),
    Item.enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
)
salt = parameters.child(Tag.SALT_LENGTH)
print(salt.get_integer() if salt is not None else None)  # 32
for child in parameters:  # copies of the items inside
    print(child.tag.name if isinstance(child.tag, Tag) else child.tag, child.value)
print(parameters.describe())  # names instead of numbers
as_json = parameters.encode(Encoding.JSON)  # in any of the three encodings
print(as_json.decode())
assert Item.decode(as_json, Encoding.JSON) == parameters
print(mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 12))
```

<!-- python-output: guide#items -->
```text
32
PADDING_METHOD 10
HASHING_ALGORITHM 6
SALT_LENGTH 32
MASK_GENERATOR 1
MASK_GENERATOR_HASHING_ALGORITHM 6
CryptographicParameters
  PaddingMethod: PSS
  HashingAlgorithm: SHA_256
  SaltLength: 32
  MaskGenerator: MGF1
  MaskGeneratorHashingAlgorithm: SHA_256

{"tag":"CryptographicParameters","value":[{"tag":"PaddingMethod","type":"Enumeration","value":"PSS"},{"tag":"HashingAlgorithm","type":"Enumeration","value":"SHA_256"},{"tag":"SaltLength","type":"Integer","value":32},{"tag":"MaskGenerator","type":"Enumeration","value":"MGF1"},{"tag":"MaskGeneratorHashingAlgorithm","type":"Enumeration","value":"SHA_256"}]}
Encrypt | Decrypt
```

Two items are equal (`==`) if their tag, type and value are, with all that is inside. A
*Big Integer* is its bytes, so one of `01` is not equal to one of `00 01`; before 1.6.0 they
were compared as TTLV writes them, which is what `encode()` gives.

| To build | Use |
|---|---|
| A structure, with copies of the items given | `Item.structure(tag, *children)`; `item.add(*children)` adds more and returns the item |
| Integer, Long Integer, Big Integer | `Item.integer`, `Item.long_integer`, `Item.big_integer` (bytes of the two's complement, or an `int`) |
| Enumeration, mask, Boolean | `Item.enumeration`, `Item.mask`, `Item.boolean` |
| Text String, Byte String | `Item.text`, `Item.bytes` (read with `get_bytes()`). The text of an item can have a zero character (`"\0"`), from 1.4.0 on, but it cannot be written in XML; a text field of a request or a structure refuses one |
| Date Time, Date Time Extended, Interval | `Item.date_time` (seconds), `Item.date_time_extended` (microseconds), `Item.interval` (seconds) |
| KMIP 3.0's Identifier, Reference, Name Reference | `Item.identifier`, `Item.reference`, `Item.name_reference` |
| An object's identifier, typed as a version writes it | `Item.unique_identifier(tag, text, version)` |
| An item from TTLV, JSON or XML | `Item.decode(data, encoding, naming=None)` |
| The same, from data the program does not trust | `Item.decode(data, encoding, max_message_size=65536, max_depth=8, max_message_items=1000)`: the most bytes read, in the three encodings, the deepest nesting (at most 128) and, from 1.6.0 on, the most items, counting each structure and each field; beyond one it raises `KmipError`. With one set, another, or 0, is 16 MiB, 64 levels or 262,144 items (or one for each 64 bytes of `max_message_size` if that is more). With none, TTLV of any size and JSON and XML up to 16 MiB, nested up to 64 levels. From 1.4.0 on |

| To read | Use |
|---|---|
| Its tag and type | `item.tag` (a `Tag`, or an `int` for a vendor's), `item.type` (`ItemType`) |
| A value | `get_integer()`, `get_long_integer()`, `get_enumeration()`, `get_boolean()`, `get_date_time()`, `get_interval()`, `get_text()`, `get_bytes()`; or `value`, whatever the type |
| What is inside a structure | `len(item)`, `item[i]`, iteration, `child(tag)` (the first directly inside), `children(tag)` (all of them), `find(tag)` (the first at any depth) |
| The key of an object | `item.key_bytes(version)`: the *Key Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... in a format whose material is bytes, as long as it is not wrapped. Anything else (a certificate, a wrapped key, a transparent format) raises `InvalidArgument`, whose message says why and whose hint says what to read instead (a certificate's bytes are its `child(Tag.CERTIFICATE_VALUE)`) |
| It as text for a person | `item.describe()`: names, the size instead of every Byte String and Big Integer, and `(hidden)` instead of a password or of a vendor's text or number. It is cut at 1 MiB. `item.describe(Naming(vendors=[Cosmian.PRODUCT]))` writes what is of those products by its name instead of its number (from 1.4.0 on) |
| It encoded | `item.encode(encoding, naming=None)`: TTLV, or the UTF-8 text of JSON or XML |

- What is read from an item (`item[0]`, `child`, `find`, iterating) is a
  copy: changing it does not change its parent, and the reverse.
  `item.clone()`, `copy.copy` and `copy.deepcopy` give a copy too.
- `==` compares tag, type and value all the way down. Items are not
  hashable.
- An item is always true (`if parent.child(tag):` means "if there is
  one"), even a structure with nothing in it.
- `repr(item)` shows its tag and its value by the names KMIP gives them
  in JSON and XML, as `repr` of `Attributes` shows each attribute:
  `<Item State=PreActive>`, `<Item CryptographicUsageMask=Encrypt|Decrypt>`,
  a structure with its fields in braces. A Byte String or a Big Integer
  (a key) shows only its size, and a password nothing
  (`<Item KeyMaterial=(32 bytes, hidden)>`, `<Item Password=(hidden)>`).
  Whether an item is a structure is its type: a text with a line break is
  a text (`<Item NameValue='a\nb'>`). `describe()` keeps each item on
  its line too, the line break written `\n`.
- `Naming(vendors=..., vendor_names=..., hexadecimal_enumerations=...)`
  says, for `decode` and `encode` in JSON and XML, which vendors' names are
  understood, whether their items are written by name, and whether
  enumerations are written in hexadecimal ([vendors](../vendors.md#json-and-xml)).

`Item()` itself raises `TypeError`: items are made by the class methods.

### Structures from named fields

The structures a program builds most have a class with their fields as
keyword arguments; `to_item()` gives the item a request takes, the same
`Item.structure` would make, built by the library:

| Class | Structure | Where it goes |
|---|---|---|
| `CryptographicParameters(...)` | *Cryptographic Parameters*: every field optional (an enumeration left out with 0, the rest with `None`) | `cryptographic_parameters` of Encrypt, Sign, MAC...; an attribute |
| `CryptographicDomainParameters(recommended_curve=..., qlength=...)` | *Cryptographic Domain Parameters* | an attribute of Create Key Pair |
| `RevocationReason(code, message=None)` | *Revocation Reason* | `revocation_reason` of Revoke |
| `Name(value)` | *Name* (Uninterpreted Text String), in the form of the connection's version | Add Attribute, Modify Attribute |
| `KeyBlock(key_format_type, key_material, cryptographic_algorithm=0, cryptographic_length=None)` | *Key Block* in the clear | inside the objects below |
| `SymmetricKey(block)`, `PrivateKey(block)`, `PublicKey(block)`, `SecretData(secret_data_type, block)`, `Certificate(certificate_type, value)` | the objects | `object` of Register ([keys](keys.md#importing-and-exporting-keys)) |
| `Item.attribute_reference(tag)`, `Item.attribute_reference((vendor, name))` | *Attribute Reference*, to an attribute by its tag or to a vendor attribute by its name. From 1.5.0 on. | `attribute_reference` of Adjust and Delete Attribute |
| `Item.protocol_version(version)`, `item.get_protocol_version()` | *Protocol Version*, as a `Version` | `protocol_versions` of Discover Versions |

<!-- python-example: bindings/python/tests/guide.py#structures -->
```python
from kmipkit import RevocationReason
from kmipkit.constants import HashingAlgorithm, MaskGenerator, RevocationReasonCode

# The structures built most, from named fields: each gives the item a
# request takes, the one Item.structure would make by hand.
parameters = CryptographicParameters(
    padding_method=PaddingMethod.PSS,
    hashing_algorithm=HashingAlgorithm.SHA_256,
    salt_length=32,
    mask_generator=MaskGenerator.MGF1,
    mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
)
print(parameters.to_item().describe())
reason = RevocationReason(RevocationReasonCode.KEY_COMPROMISE, "laptop lost")
print(reason.to_item().describe())
block = KeyBlock(KeyFormatType.RAW, os.urandom(32), CryptographicAlgorithm.AES, 256)
print(block)  # the key material is left out
print(SymmetricKey(block).to_item().describe())  # and a Byte String shows its size
```

<!-- python-output: guide#structures -->
```text
CryptographicParameters
  PaddingMethod: PSS
  HashingAlgorithm: SHA_256
  SaltLength: 32
  MaskGenerator: MGF1
  MaskGeneratorHashingAlgorithm: SHA_256

RevocationReason
  RevocationReasonCode: KeyCompromise
  RevocationMessage: laptop lost

KeyBlock(key_format_type=<KeyFormatType.RAW: 1>, cryptographic_algorithm=<CryptographicAlgorithm.AES: 3>, cryptographic_length=256)
SymmetricKey
  KeyBlock
    KeyFormatType: Raw
    KeyValue
      KeyMaterial: (32 bytes, hidden)
    CryptographicAlgorithm: AES
    CryptographicLength: 256
```

The fields of `CryptographicParameters` are those of the structure, named
in snake case: the enumerations `block_cipher_mode`, `padding_method`,
`hashing_algorithm`, `key_role_type`, `digital_signature_algorithm`,
`cryptographic_algorithm`, `mask_generator`,
`mask_generator_hashing_algorithm` and `kem_algorithm` (0 leaves one out);
the numbers `iv_length`, `tag_length`, `fixed_field_length`,
`invocation_field_length`, `counter_length`, `initial_counter_value`,
`salt_length` and `trailer_field`; the Booleans `random_iv`,
`deterministic`, `internal` and `external_mu`; and the bytes `p_source`,
`context_string`, `input_key_material` and `random` (`None` leaves one
out). The objects hold their `KeyBlock` as `key_block`.

An enumeration takes any number, a vendor's too: it is sent as it is. A
field of KMIP 3.0 (`kem_algorithm`, `deterministic`...) makes a request of
an older version fail when it is sent, before anything leaves. A value of
the wrong type is a `TypeError` naming the field
(`CryptographicParameters.tag_length`), and a structure the library cannot
make from the fields given (a `KeyBlock` with no format) a `ValueError`.
The `repr` of a `KeyBlock` leaves the key material out.

### Every structure as a class

From 1.4.0 on, `kmipkit.structures` has a class for each structure of KMIP the Rust API has
as a type, with the same fields: `UsageLimits`, `KeyWrappingSpecification`,
`Digest`, `SplitKey`, `OpaqueObject`... and those of the table above, which
are in `kmipkit` too. `to_item()` gives the item and `from_item(item)` reads
one. One inside another is given as it is, with no item in between:

<!-- python-example: bindings/python/tests/guide.py#types -->
```python
from kmipkit.constants import WrappingMethod
from kmipkit.structures import KeyInformation, KeyWrappingSpecification

# What `key_wrapping_specification` of a Get takes: the key wrapped with
# AES Key Wrap by another key of the server.
wrapping = KeyWrappingSpecification(
    wrapping_method=WrappingMethod.ENCRYPT,
    encryption_key_information=KeyInformation(
        unique_identifier="kek-1",
        cryptographic_parameters=CryptographicParameters(
            block_cipher_mode=BlockCipherMode.NISTKEYWRAP
        ),
    ),
)
item = wrapping.to_item()
print(item.describe())
read = KeyWrappingSpecification.from_item(item)
assert read == wrapping and read.encryption_key_information is not None
print(read.encryption_key_information.unique_identifier)
```

<!-- python-output: guide#types -->
```text
KeyWrappingSpecification
  WrappingMethod: Encrypt
  EncryptionKeyInformation
    UniqueIdentifier: kek-1
    CryptographicParameters
      BlockCipherMode: NISTKeyWrap

kek-1
```

From 2.0.0 on a structure can be given where an item is asked for, in a request, a
method or a list of attributes, with no `to_item()`:
`client.revoke(key, RevocationReason(RevocationReasonCode.SUPERSEDED))`,
`client.register(SymmetricKey(block))`. What is read from the request is the `Item`.

What to look at in a program of before: a class of the program that writes again a method
of `Client` that takes an item, such as `add_credential`, runs as before, but `mypy` asks
it to take what that takes now, `Item | Structure` (both of `kmipkit`).

The rest, by where they go (*Protocol Version* is a `Version`, above):

| Where | Classes |
|---|---|
| Attributes | `Name`, `RotateName`, `AlternativeName`, `ApplicationSpecificInformation`, `CryptographicDomainParameters`, `CryptographicParameters`, `DeactivationReason`, `Digest`, `KeyValueLocation`, `Link`, `RevocationReason`, `RngParameters`, `UsageLimits`, `VendorAttribute`, `X509CertificateIdentifier`, `X509CertificateIssuer`, `X509CertificateSubject` |
| Objects | `Certificate`, `CertificateRequest`, `OpaqueObject`, `PgpKey`, `PrivateKey`, `PublicKey`, `SecretData`, `SplitKey`, `SymmetricKey`, `PasswordCredential`, `DeviceCredential`, `OtpCredential`, `HashedPasswordCredential` |
| In a key | `KeyBlock`, `KeyInformation`, `KeyWrappingData`, `KeyWrappingSpecification`, `SeedPrivateKey`, `TransparentSymmetricKey`, `TransparentRsaPrivateKey`, `TransparentRsaPublicKey`, `TransparentDsaPrivateKey`, `TransparentDsaPublicKey`, `TransparentDhPrivateKey`, `TransparentDhPublicKey`, `TransparentEcPrivateKey`, `TransparentEcPublicKey` |
| Credentials of a request | `CredentialUsernameAndPassword`, `CredentialDevice`, `CredentialAttestation`, `CredentialOneTimePassword`, `CredentialHashedPassword`, `CredentialTicket`, `CredentialPassword`, `CredentialCertificate`, `Nonce`, `Ticket` |
| Fields of a request or a response | `AsynchronousCorrelationValues`, `AsynchronousRequest`, `CapabilityInformation`, `Constraint`, `Constraints`, `CredentialInformation`, `DefaultsInformation`, `DerivationParameters`, `ExtensionInformation`, `MessageExtension`, `ObjectDefaults`, `ObjectGroups`, `ObjectTypes`, `Objects`, `Operations`, `ProfileInformation`, `ProfileVersion`, `Right`, `Rights`, `ServerInformation`, `ValidationInformation` |

`Structure` is the base of them all.

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `RequestMessage` and `ResponseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `to_item()` and `from_item(item)`.
  The message that a request hook is given is read with
  `RequestMessage.from_item(message)`, and one that arrived with
  `ResponseMessage.from_item(Item.decode(got.raw_ttlv))`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the class has no place for, a required
  one that is absent or one repeated where it cannot be is an
  `InvalidArgument` of `from_item` that names it, and the item can still be
  read by tag. In `to_item` a mistake is a `TypeError` or a `ValueError`.
- **What is absent** is `None`, 0 for an enumeration and an empty tuple for
  several values. A number that is absent is `None`, and 0 is a 0:
  `cryptographic_length=0` is sent.
- **The key of a `KeyBlock` is one of three**: `key_material`, the bytes of
  most formats; `key_material_structure`, an item that
  `TransparentRsaPrivateKey` and the other transparent formats make and read
  (and `SeedPrivateKey`); or `wrapped_key_value`, with `key_wrapping_data`.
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
  and `CredentialCertificate`: its item goes in `Options.credentials` or
  `client.add_credential`. The credentials KMIP 3.0 stores as objects are
  `PasswordCredential`, `DeviceCredential`, `OtpCredential` and
  `HashedPasswordCredential`.
- **Secrets are not shown**: the `repr` leaves out the material of a key and
  the passwords ([secrets](safety.md#secrets)).

A `Version` is what `client.version` gives, and what a *Protocol Version*
reads as: `str()` writes it as people do, and a version the library does
not speak is one too.

<!-- python-example: bindings/python/tests/guide.py#versions -->
```python
# A Protocol Version, as Discover Versions lists them, read as a Version.
spoken = Item.protocol_version(Version.V2_1)
version = spoken.get_protocol_version()
print(version, repr(version), version == Version.V2_1)
older = Item.protocol_version(0x0104).get_protocol_version()  # one the library does not speak
print(older, repr(older))
```

<!-- python-output: guide#versions -->
```text
2.1 <Version.V2_1: 513> True
1.4 <Version.V1_4: 260>
```

## Constants

`kmipkit.constants` has every number of KMIP 2.0, 2.1 and 3.0, from the
tables of the specification (`spec/` in the repository), named as the
specification names them:

- `Tag`: every tag (`Tag.CRYPTOGRAPHIC_ALGORITHM`).
- An `IntEnum` per enumeration: `AdjustmentType`, `AlternativeNameType`,
  `AsynchronousIndicator`, `AttestationType`,
  `BatchErrorContinuationOption`, `BlockCipherMode`, `CancellationResult`,
  `CertificateRequestType`, `CertificateType`, `ClientRegistrationMethod`,
  `CredentialType`, `CryptographicAlgorithm`, `Data`,
  `DeactivationReasonCode`, `DerivationMethod`, `DestroyAction`,
  `DigitalSignatureAlgorithm`, `DrbgAlgorithm`, `EncodingOption`,
  `EndpointRole`, `Ephemeral`, `Fips186Variation`, `HashingAlgorithm`,
  `InteropFunction`, `ItemType`, `KemAlgorithm`, `KeyCompressionType`,
  `KeyFormatType`, `KeyRoleType`, `KeyValueLocationType`, `KeyWrapType`,
  `LinkType`, `MaskGenerator`, `NameType`, `NistKeyType`, `ObjectClass`,
  `ObjectGroupMember`, `ObjectType`, `Operation`, `OtpAlgorithm`,
  `PaddingMethod`, `Pkcs11Function`, `Pkcs11ReturnCode`, `ProcessingStage`, `ProfileName`,
  `ProtectionLevel`, `PutFunction`, `QueryFunction`, `RecommendedCurve`, `ResultReason`,
  `ResultStatus`, `RevocationReasonCode`, `RngAlgorithm`, `RngMode`,
  `RotateNameType`, `SecretDataType`, `ShreddingAlgorithm`,
  `SplitKeyMethod`, `SplitKeyPolynomial`, `State`, `TicketType`,
  `UniqueIdentifier`, `UnwrapMode`, `UsageLimitsUnit`,
  `ValidationAuthorityType`, `ValidationType`, `ValidityIndicator`,
  `WrappingMethod`.
- An `IntFlag` per mask: `CryptographicUsageMask`, `ObjectClassMask`,
  `ProtectionStorageMask`, `StorageStatusMask`.
- `TAG_EXTENSION_FIRST` and `TAG_EXTENSION_LAST` (`0x540000` to
  `0x54FFFF`, the tags KMIP leaves to extensions) and
  `ENUMERATION_EXTENSION_FIRST` (`0x80000000`, where values of extensions
  start).

A version of KMIP may lack a value an enumeration has in another: the
library checks it when the request is sent ([versioning](../versioning.md)).

And the numbers of the library itself:

| Enumeration | Members | Used by |
|---|---|---|
| `Status` | `Status.OK`, `Status.CONFIGURATION`, `Status.CONNECTION`, `Status.TIMEOUT`, `Status.TLS`, `Status.INVALID_REQUEST`, `Status.INVALID_RESPONSE`, `Status.SERVER`, `Status.PENDING`, `Status.NOT_PERFORMED`, `Status.POOL_TIMEOUT`, `Status.NO_COMMON_VERSION`, `Status.HTTP`, `Status.LISTENER_CLOSED`, `Status.REFUSED`, `Status.INTEGRITY`, `Status.INVALID_ARGUMENT`, `Status.INTERNAL`, `Status.CANCELLED` | `KmipError.kind` ([exceptions](errors.md)) |
| `Version` | `Version.V2_0`, `Version.V2_1`, `Version.V3_0`: the major in the high byte, the minor in the low (`0x0201`); `str()` writes `2.1`, and a version the library does not speak (`Version(0x0104)`, `1.4`) is one too | `Options.versions`, `Client.version`, `AsyncPool.version`, `Item.get_protocol_version` |
| `Encoding` | `Encoding.TTLV`, `Encoding.JSON`, `Encoding.XML` | `Options.encoding`, `Item.encode` |
| `TlsVersion` | `TlsVersion.TLS_1_2`, `TlsVersion.TLS_1_3` | `Options.minimum_tls_version`, `Options.maximum_tls_version` |
| `Connection` | `Connection.PERSISTENT`, `Connection.PER_REQUEST` | `Options.connection` |
| `EnumerationNames` | `EnumerationNames.BY_NAME`, `EnumerationNames.HEXADECIMAL` | `enumeration_names` of `Options`, `Call`, `Batch` and `Settings` |
| `ExtensionNames` | `ExtensionNames.BY_NAME`, `ExtensionNames.HEXADECIMAL` | `extension_names` of `Options`, `Call`, `Batch` and `Settings` |
| `UnreadableAttributes` | `UnreadableAttributes.FAIL`, `UnreadableAttributes.KEEP` | `unreadable_attributes` of `Options`, `Call`, `Batch` and `Settings` |
| `IdentifierCheck` | `IdentifierCheck.MATCH`, `IdentifierCheck.OFF` | `identifier_check` of `Options`, `Call`, `Batch` and `Settings` |
| `MaskNames` | `MaskNames.BY_NAME`, `MaskNames.NUMBER` | `mask_names` of `Options`, `Call`, `Batch` and `Settings` |
| `TagNames` | `TagNames.BY_NAME`, `TagNames.HEXADECIMAL` | `tag_names` of `Options`, `Call`, `Batch` and `Settings` |
| `JsonNumbers` | `JsonNumbers.NUMBER`, `JsonNumbers.HEXADECIMAL` | `json_numbers` of `Options`, `Call`, `Batch` and `Settings` |
| `JsonDateTimes` | `JsonDateTimes.TEXT`, `JsonDateTimes.HEXADECIMAL` | `json_date_times` of `Options`, `Call`, `Batch` and `Settings` |
| `StructureTypes` | `StructureTypes.OMITTED`, `StructureTypes.WRITTEN` | `structure_types` of `Options`, `Call`, `Batch` and `Settings` |
| `XmlNamespace` | `XmlNamespace.OMITTED`, `XmlNamespace.WRITTEN` | `xml_namespace` of `Options`, `Call`, `Batch` and `Settings` |
| `TextReading` | `TextReading.LENIENT`, `TextReading.STRICT` | `text_reading` of `Options`, `Call`, `Batch` and `Settings` |
| `Negotiation` | `Negotiation.UNREADABLE_IS_REFUSAL`, `Negotiation.ONLY_REFUSALS` | `Options.negotiation` |
| `EventKind` | `EventKind.REQUEST`, `EventKind.RESPONSE`, `EventKind.RECONNECTING`, `EventKind.RETRYING`, `EventKind.FAILED`, `EventKind.CALL`, `EventKind.POOL_WAITED` | `Event.kind` ([diagnostics](diagnostics.md#tracing-every-exchange)) |
| `ServeEnd` | `ServeEnd.CLOSED`, `ServeEnd.ROLES_RESTORED` | what `serve` returns ([answering the server](server-requests.md)) |
| `IdKind` | `IdKind.TEXT`, `IdKind.REFERENCE`, `IdKind.NAME`, `IdKind.PLACEHOLDER`, `IdKind.INDEX` | `Id.kind` |
| `DataKind` | `DataKind.BYTES`, `DataKind.OUTPUT_OF`, `DataKind.INDEX` | `DataSource.kind` |
| `Origin` | `Origin.LIBRARY`, `Origin.SERVER` | `KmipError.origin` ([exceptions](errors.md#the-servers-or-the-librarys)) |
| `TtlvProblem` | `TtlvProblem.TRUNCATED`, `TtlvProblem.TRAILING_BYTES`, `TtlvProblem.TOO_LARGE`, `TtlvProblem.TOO_DEEP`, `TtlvProblem.INVALID_TAG`, `TtlvProblem.UNKNOWN_ITEM_TYPE`, `TtlvProblem.INVALID_LENGTH`, `TtlvProblem.INVALID_BOOLEAN`, `TtlvProblem.INVALID_UTF8`, `TtlvProblem.STRUCTURE_OVERRUN`, `TtlvProblem.NOT_A_STRUCTURE`, `TtlvProblem.TOO_MANY_ITEMS` | `ErrorValues.ttlv_problem` ([exceptions](errors.md)). From 1.4.0 on |
| `LogLevel` | `LogLevel.OFF`, `LogLevel.ERROR`, `LogLevel.WARN`, `LogLevel.INFO`, `LogLevel.DEBUG`, `LogLevel.TRACE` | the native library; a program gives the levels of `logging` ([its logs](diagnostics.md#the-librarys-logs)) |
| `TlsDetail` | `TlsDetail.VERSION`, `TlsDetail.CIPHER_SUITE`, `TlsDetail.GROUP` | the native library; a program reads `Client.tls_details` ([connecting](connecting.md)) |
| `VersionFrom` | `VersionFrom.SERVER_VERSION` | `version_from` of a profile's `ProfileIdentity` ([connecting](connecting.md#loading-a-profile-from-a-file)) |
| `Cloud` | `Cloud.AWS`, `Cloud.AZURE`, `Cloud.GOOGLE` | `byok.wrap` ([to a cloud](byok.md)) |
| `TapeFormat` | `TapeFormat.LTO`, `TapeFormat.LTO4`, `TapeFormat.LTO5`, `TapeFormat.LTO6`, `TapeFormat.LTO7` | `kmipkit.tape` ([the keys of tapes](tape.md)) |
| `TransferOutcome`, `TransferWay`, `TransferMaterial` | [Moving the keys of a server](transfer.md) has them | `TransferredObject` |
| `ProbeTransport`, `ProbeExit`, `ProbeOutcome`, `ProbeRemains`, `ProbeVerdict` | [The probe](probe.md) has them | `kmipkit.probe` |

The settings that use them, with the server profiles that set them for a
known server: [settings](settings.md#server-compatibility)
and [profiles.md](../profiles.md).

Names at run time, from the library's tables:

| Function | Gives |
|---|---|
| `tag_name(tag)` | The name of a tag in the specification (`"Unique Identifier"`), or `None`. |
| `value_name(tag, value)` | The name of a value of the enumeration the tag holds (`"Active"` for `Tag.STATE`, `State.ACTIVE`), or of one bit of its mask; `None` if not defined. |
| `mask_describe(tag, bits)` | The bits of a mask by name, joined with `" \| "`. |
| `tag_in_version(tag, version)` | Whether the specification of that version defines the tag. |
| `value_in_version(tag, value, version)` | The same of a value of the enumeration, or of one bit of the mask. From 1.6.0 on. |
| `tag_from_name(name)` | The tag with that name, of the specification (`"Unique Identifier"`) or of JSON and XML (`"UniqueIdentifier"`), as it is written there, or `None`: for a name read from a configuration. From 1.6.0 on. |
| `value_from_name(tag, name)` | The same of a value: `value_from_name(Tag.HASHING_ALGORITHM, "SHA-256")`, or `"SHA_256"`. From 1.6.0 on. |
| `tag_wire_name(tag)`, `value_wire_name(tag, value)` | The names of `tag_name` and `value_name` as JSON and XML have them (`"UniqueIdentifier"`, `"SymmetricKey"`), or `None`. A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11. From 1.6.0 on. |
| `all_tags()` | Every tag of KMIP 2.0, 2.1 and 3.0, in the order of their numbers. From 1.6.0 on. |
| `values_of(tag)` | Every value of the enumeration the tag holds, or every bit of its mask; none if it holds neither. From 1.6.0 on. |
| `status_name(status)` | The name of a `Status` (`"TIMEOUT"`). |
| `library_version()` | The version of the native library. |
| `library_path()` | The file it was loaded from, or only its name when the system's loader found it. From 1.3.0 on. |
| `openssl_version()` | The OpenSSL the native library runs with (`"OpenSSL 3.5.4 30 Sep 2025"`). From 1.1.0 on. |
| `fips_state()` | Whether OpenSSL's FIPS module is in use by the native library, and which ([diagnostics](diagnostics.md#whether-the-fips-module-is-in-use)). From 1.5.0 on. |
| `abi_version()` | The binary interface (ABI) of the native library, which must be the package's ([releases](../releases.md#the-abi-of-the-c-library)). |

A vendor's tags and values are in `kmipkit.vendors` ([vendors](vendors.md)).

## Requests as objects

A method of the client builds the request from its arguments and calls
`send`. The request can be built first, to keep, check, show, batch or send
later: the **request form**, a request class of `kmipkit.operations` with
every field by its name in the specification. A program writes it when the
request is made in one place and sent in another (a queue of work, a
request kept to send again), to validate or preview it before sending it,
or for a field no shortcut covers; for the rest, the method of the
operation (and its [shortcut](shortcuts.md)) is shorter and builds the
same request, and the function of a shortcut
(`operations.encrypt_request(key, data)`) gives the request it would send
([without sending it](shortcuts.md#the-request-without-sending-it)). [`diagnostics.py`](../../bindings/python/examples/diagnostics.py)
is the example written in this form.

```python
from kmipkit import operations
from kmipkit.constants import KeyFormatType

request = operations.GetRequest(unique_identifier=key, key_format_type=KeyFormatType.RAW)
client.validate_request(request)          # raises what send would; sends nothing
print(client.preview_request(request))    # the message, without its secrets; sends nothing
got = client.send(request)                # a GetResponse
payload = client.send_raw(request)        # the payload of the response as an Item, not read
```

| Method of `Client` | Does |
|---|---|
| `send(request, call=None)` | Sends any request and returns its response, typed as the request's (`GetRequest` gives `GetResponse`). |
| `send_raw(request, call=None)` | Sends it and returns the payload of the response as an `Item`, without reading it: to see what a server that does not follow KMIP answered. Nothing is set apart or rewritten, whatever `unreadable_attributes` says ([profiles](../profiles.md#what-a-raw-send-gives)). An answer that is not even a message it can read is an `InvalidResponse`, as for `send`; `keep_unread_answer` keeps its start ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)). |
| `send_operation(number, fields, call=None)` | Sends an operation with a payload you write ([below](#a-payload-you-write-yourself)). |
| `exchange(message, call=None)` | Sends a message you encoded ([below](#a-message-already-encoded)). |
| `validate_request(request, call=None)` | Every check `send` makes before sending, and nothing sent ([diagnostics](diagnostics.md#checking-and-previewing-a-request)). |
| `preview_request(request, call=None)` | The whole message as text, without the values that may be secret. Nothing sent. |

`AsyncPool` has them all, as coroutines: `await pool.send_raw(request,
call)` gives the payload with the same guarantee, nothing set apart
whatever `unreadable_attributes` says.

`kmipkit.operations.REQUESTS` maps the number of every operation
(`Operation.GET`) to its request class, and every request class has its
operation as `OPERATION`.

## More than the fields: `Call`

`Call` says what a request is sent with besides its own fields; every
method of an operation takes it as `call=`:

```python
from kmipkit import Call, Item, Pending
from kmipkit.constants import AsynchronousIndicator


def destroy_later(vendor_field: Item) -> None:
    call = Call(
        asynchronous=AsynchronousIndicator.OPTIONAL,  # the server may do it later
        extensions=[vendor_field],                    # a vendor's fields, after the request's
        values_as_given=True,                         # enumerations sent unchecked
    )
    try:
        client.destroy(unique_identifier=key, call=call)
    except Pending as pending:
        client.poll(asynchronous_correlation_value=pending.correlation_value)
```

| Field | Default | Meaning |
|---|---|---|
| `asynchronous` | `0`: nothing, which a server takes as Prohibited | Whether the server may answer later (`AsynchronousIndicator`); an answer left pending raises `Pending` ([batches](batches.md#asynchronous-operations)). |
| `extensions` | none | Items with a vendor's tag, sent after the fields of the request ([vendors](vendors.md)). |
| `values_as_given` | `False` | Send enumeration values as the numbers given, without checking that the KMIP version in use defines them. |
| `tag_names` ... `unreadable_attributes`, `keep_unread_answer`, `identifier_check` | `0` (`None` for `keep_unread_answer`): the connection's | How this request is written and read in JSON and XML; and, in every encoding, what is done with an attribute that cannot be read, how much of an answer that cannot be read is kept, and whether the response must name the object the request named. Before what `Options` and its profile say ([settings](settings.md#call)): `Call(mask_names=MaskNames.NUMBER)`. |
| `exchange_timeout` | `None`: the connection's | The longest the exchange of this request may take, in seconds; negative: no limit ([settings](settings.md#call)). |
| `client_correlation_value` | `None`: none is sent | The *Client Correlation Value* of the request header, a text a server may write in its logs ([settings](settings.md#call)). |
| `header_fields` | `None`: the connection's | Other fields of the request header, such as the *Maximum Response Size* ([settings](settings.md#the-fields-of-the-request-header)). |

## A payload you write yourself

`client.send_operation` takes the number of an operation of KMIP, from 1.5.0 on,
and the fields of its *Request Payload* as you write them: for a field that its
own request does not have. The payload of the answer comes back as an item,
unread:

```python
from kmipkit import Item
from kmipkit.constants import Operation, Tag

answer = client.send_operation(Operation.GET, [Item.text(Tag.UNIQUE_IDENTIFIER, key)])
found = answer.child(Tag.SYMMETRIC_KEY)
if found is not None:
    print(found.describe())
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are an
`InvalidRequest`, and nothing is sent. `AsyncPool.send_operation` does it
without waiting, and `Batch.add_operation` in a batch, whose answer
`BatchResults.get` gives.

## A message already encoded

`client.exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to
send again a message that was kept, or to see what a server does with one that
is not valid. From 1.5.0 on.

```python
from kmipkit import Call, Client, Item


def send_kept(client: Client, message: bytes) -> Item:
    answer = client.exchange(message, Call(exchange_timeout=10))
    return Item.decode(answer)
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an exception. What is of the connection holds: its
limits of size, its time limits (`Call.exchange_timeout` for this message),
its encoding (a connection in JSON or XML translates the two), opening it again
when it was lost, and the trace. A message that may have reached the server is
never sent again. The [request hook](request-hook.md) is shown it, and lets it
go or refuses it. `AsyncPool.exchange` does it without waiting.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```python
from kmipkit import Client
from kmipkit.constants import Operation
from kmipkit.operations import GetRequest, GetResponse


def get(client: Client, key: str) -> GetResponse:
    payload = GetRequest(unique_identifier=key).to_item(client.version)
    answer = client.send_operation(Operation.GET, list(payload))
    return GetResponse.from_item(answer, client.version)
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `extensions` of a response go with it, and nothing else of what surrounds it. A request that the version cannot say is an `InvalidRequest`, and an
item that is not the payload of that operation an `InvalidArgument`. The whole message, with its
header and its batch items, [has its types too](#every-structure-as-a-class): `RequestMessage` and `ResponseMessage`.

## Without a server

`Client.over(transport, version)` makes a client that hands each message to
an object of the program's ([connecting](connecting.md#custom-transports)).
Over one that sends nothing, every request of every operation can be
validated and previewed in any version: for tests, and for seeing what a
request will look like before a server is at hand.

<!-- python-example: bindings/python/tests/guide.py#recorder -->
```python
class Recorder:
    """A transport that answers nothing: for a client that only validates
    and previews."""

    def exchange(self, request: bytes) -> bytes:
        raise ConnectionError("this client only validates and previews")
```

<!-- python-example: bindings/python/tests/guide.py#offline -->
```python
# A client over a transport that sends nothing: every request can be
# validated and previewed in the version given, without a server.
client = Client.over(Recorder(), Version.V2_1)
parameters = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    random_iv=True,  # the server makes the IV
).to_item()
encrypt = operations.EncryptRequest(
    unique_identifier="key-1",
    cryptographic_parameters=parameters,
    data=b"the data",
)
client.validate_request(encrypt)
print(client.preview_request(encrypt))
client.close()
```

<!-- python-output: guide#offline -->
```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Encrypt
    RequestPayload
      UniqueIdentifier: key-1
      CryptographicParameters
        BlockCipherMode: GCM
        RandomIV: true
        IVLength: 96
        TagLength: 16
      Data: (8 bytes, hidden)
```

## Types

The package is typed (it ships `py.typed`), and CI runs `mypy --strict`
over it, its tests and its examples. What mypy sees:

- Every method of an operation has its arguments typed as the fields are
  (`unique_identifier: str | Id | None`, `data: bytes | bytearray |
  memoryview | DataSource | None`) and returns its response class; the
  arguments of a Rust call have no default, so that leaving one out is a
  mypy error (and a `TypeError`). A shortcut's own arguments are typed
  too: `name: str | None`, `usage: int | None` (a pair, `tuple[int, int] |
  None`, for a key pair), and a tag or an item where an *Attribute
  Reference* goes. The function of a shortcut
  (`operations.create_aes_key_request`) returns its request class.
- `send(request)` is generic: `Request[_R]` gives `_R`. A batch's
  `Receipt[_R]` gives `_R` from `BatchResults.get`.
- Enumerations are typed as `int`, so that a vendor's value or a value of a
  later version can be given; mypy does not check that a value belongs to
  the right enumeration. The library does, when the request is sent.
- Responses are frozen: assigning to a field is a mypy error and a
  `dataclasses.FrozenInstanceError` at run time; `dataclasses.replace`
  makes a changed copy.

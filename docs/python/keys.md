# Keys, certificates and attributes

What a program does with the objects of a KMIP server: make them, find
them, put them in use, rotate and retire them, read and change their
attributes, take them out and bring them in, and have certificates issued.
The programs are
[`key_lifecycle.py`](../../bindings/python/examples/key_lifecycle.py),
[`wrap_export.py`](../../bindings/python/examples/wrap_export.py) and
[`certificate.py`](../../bindings/python/examples/certificate.py); the
fragments below use a connected `client` ([connecting](connecting.md)).

| To | Read |
|---|---|
| Create, find, activate, rotate, revoke and destroy a key | [The life of a key](#the-life-of-a-key) |
| Make a key pair (RSA, elliptic curve) or derive a key | [Other key types](#other-key-types) |
| Make a key that does one thing, ready to use | [Keys made for one thing](#keys-made-for-one-thing) |
| Read, set, change and delete attributes | [Attributes](#attributes) |
| Find objects by what they are | [Locate](#locate) |
| Read a password when the program starts | [A secret for the program's settings](#a-secret-for-the-programs-settings) |
| Bring a key you have; take one out, in the clear or wrapped | [Importing and exporting keys](#importing-and-exporting-keys) |
| Have a key pair certified | [Certificates](#certificates) |

## The life of a key

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and is revoked (Deactivated or Compromised)
when it is retired. KMIP destroys an object only in the Pre-Active or
Deactivated state (KMIP 2.1 §6.1.15), and a Compromised one becomes
Destroyed Compromised (the state model, §4.57), so an Active key is taken
out of use first (*Revoke*, or *Deactivate* in KMIP 3.0): that works with
every server. The library does not
check the state; the server does. A server may not enforce the rule;
Eviden KMS (formerly Cosmian KMS) 5.30.0 does (it refuses with *Wrong Key Lifecycle State*, in the
[verification](../interop/README.md)). KMIP does not say that *Re-key*
changes the state of the old key: some servers leave it Deactivated after
the Re-key (Eviden KMS 5.30.0 does), and it can then be destroyed without
revoking it. Eviden KMS 5.30.0 also refuses to revoke a key that is still
Pre-Active, unless the reason is a compromise. `client.retire(key_id,
reason.to_item())` does the right thing in every state (below).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`client.deactivate(...)`), which 2.0 and 2.1 do not have. `client.retire(...)`
sends the one that is due in the version of the connection.

Eviden KMS 5.30.0 refuses a *Get* of a Deactivated key, so of the old key
after every Re-key: *Permission Denied*, `DENIED`. It is the server's
policy, not the client's identity, and the error's hint says both;
`client.export(unique_identifier=key_id)` gives the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

```python
from kmipkit import RevocationReason
from kmipkit.constants import CryptographicUsageMask, KeyPurpose, RevocationReasonCode

# Create: the server makes the key; it never has to leave the server.
# Rust: client.create_aes_key(256, KeyPurpose.ENCRYPT).name("payments-2026")
created = client.create_aes_key(
    256,
    KeyPurpose.ENCRYPT,
    name="payments-2026")
key_id = created.unique_identifier

client.activate(key_id)                                  # usable from now on

# Rotate: a new key with the same attributes; the server links the two.
rotated = client.re_key(key_id).unique_identifier

# Retire: revoke says why (in KMIP 3.0, client.deactivate), then destroy.
reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "the contract ended")
client.revoke(key_id, reason.to_item())
client.destroy(key_id)
```

- Each call is a shortcut of the Rust client, with its name and its
  arguments ([shortcuts](shortcuts.md)): `create_aes_key` is a *Create* of
  a *Symmetric Key* whose attributes are *Cryptographic Algorithm* AES,
  *Cryptographic Length*, then the *Name* and the *Cryptographic Usage
  Mask*. `create_symmetric_key(algorithm, length, purpose)` is the same for any
  algorithm, and `create(object_type, attributes=...)` takes the
  attributes as a list ([how lists are built](requests.md#attributes)).
- The usage mask says what the key may do; the server refuses the rest.
- `create_key_pair(algorithm, length, purpose, usage=(private, public))` makes a
  private and a public key at once; `common_attributes`,
  `private_key_attributes` and `public_key_attributes` add to what each
  gets ([certificates](#certificates)).
- `deactivate`, `archive`, `recover`, `obliterate` and the other operations
  of a key's life are methods too ([every operation](operations.md)).
- `client.retire(key_id, reason.to_item())` takes an object out of use whatever its
  state: a convenience of this library over standard operations, not an
  operation of KMIP. It sends, each in a message of its own: *Get
  Attributes* of the object's *State* (only the state is read: an
  attribute of the answer the library cannot read is set aside, whatever
  the options say); *Revoke* with the reason, only if the state is
  *Active* (in KMIP 3.0, *Deactivate* unless the reason is a compromise);
  and *Destroy*, whose response it returns. `state=State.ACTIVE`
  gives the state the program knows and saves the *Get Attributes*. The
  first request that fails raises, and what was done stays done
  ([retiring an object](../shortcuts.md#retiring-an-object)):
  `client.retire(rotated, reason.to_item())`.
- A *Create* whose answer was lost may have made the key, so it is never
  sent again by itself: find it by name before trying again
  ([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)).

### Other key types

A key pair is two objects, made by one *Create Key Pair*. The algorithm and
the length go in the common attributes; `name=` and `usage=` are the private
key's, then the public key's: in KMIP a name is of one object only. An
elliptic-curve pair names its curve with *Cryptographic Domain Parameters* in the common attributes:

```python
from kmipkit import Attributes, CryptographicDomainParameters
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, KeyPurpose, RecommendedCurve

# Rust: client.create_key_pair(Ec, 256, KeyPurpose.SIGN).attribute(domain).name(...).usage(SIGN, VERIFY)
curve = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256)
ec = client.create_key_pair(
    CryptographicAlgorithm.EC,
    256,
    KeyPurpose.SIGN,
    common_attributes=Attributes(curve.to_item()),
    name=("signing-2026", "signing-2026-public"))
print("private key", ec.private_key_unique_identifier)
```

`private_key_attributes=` and `public_key_attributes=` add an attribute for
one key only; *Re-key Key Pair* rotates a pair,
`client.re_key_key_pair(private_key)`.

A key derived from another, here with PBKDF2 from a secret the server holds
(*Derive Key* has no shortcut: its fields by name):

```python
import os

from kmipkit import Attributes, CryptographicParameters, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    DerivationMethod,
    HashingAlgorithm,
    ObjectType,
    Tag,
)

salt = os.urandom(16)  # keep it: the same key needs the same salt
derivation = Item.structure(
    Tag.DERIVATION_PARAMETERS,
    CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item(),
    Item.bytes(Tag.SALT, salt),
    Item.integer(Tag.ITERATION_COUNT, 100_000),
)
derived = client.derive_key(
    object_type=ObjectType.SYMMETRIC_KEY,
    unique_identifiers=[key],
    derivation_method=DerivationMethod.PBKDF2,
    derivation_parameters=derivation,
    attributes=Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
).unique_identifier
```

A secret that is not a key (a password, a seed) is a *Secret Data* object,
stored with [*Register*](#importing-and-exporting-keys). Split keys are
`client.create_split_key` and `client.join_split_key`. Which algorithms,
lengths and curves a server has is the server's to say:
[what was tested](../interop.md) lists them for the servers this project
tests against.

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KeyPurpose.ENCRYPT`,
`KeyPurpose.WRAP`, `KeyPurpose.SIGN` or `KeyPurpose.KEY_AGREEMENT`.

```python
from kmipkit.constants import CryptographicAlgorithm, KeyPurpose, RecommendedCurve

payments = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="payments", active=True)
signer = client.create_ec_key_pair(
    RecommendedCurve.P_256, KeyPurpose.SIGN, name=("signer", "signer-public"), active=True
)
# KMIP 3.0.
of_tomorrow = client.create_key_pair_of(CryptographicAlgorithm.ML_DSA_65, active=True)
```

| | |
|---|---|
| `create_aes_key(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `create_hmac_key(hashing_algorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `create_rsa_key_pair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `create_ec_key_pair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `create_key_pair_of(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `create_symmetric_key(algorithm, length, purpose)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `create_key_pair(algorithm, length, purpose)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `create_key_pair` of *ECDH* and 256 bits,
with the *Recommended Curve* CURVE25519 in the *Cryptographic Domain
Parameters*.

A usage or an *Activation Date* in the `attributes` given takes the place of
these.

What is not of the table is a `kmipkit.InvalidRequest`, and nothing is sent: an
RSA pair of 1024 bits, an AES key to sign, a curve whose name does not say its
length. The two general ones check neither the
length nor the algorithm: the server says it.

`active=True` makes the new object *Active*, ready to use, in the same
request, so that no program finds it half made; it is of *Create*, *Create Key
Pair* and *Register*. It is an *Activation Date* that has passed, one hour ago
(KMIP 2.1 §4.57). **The answer does not have the state.** If a server does not
take the date as one that has passed, because its clock is more than an hour
behind for example, the object is there and is *Pre-Active*, and using it
fails with *Wrong Key Lifecycle State*. `client.get_attributes(id,
attribute_references=[Tag.STATE])` says its state, and `client.activate(id)`
activates it. In the request form, `Attributes.add_active()` adds it. A server
may refuse the date instead, with *Invalid Field*, as PyKMIP 0.11.0 does:
nothing is made then, and the program asks again without `active=True` and
sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

Attributes are given to *Create* and *Register* as an `Attributes` list
([how lists are built](requests.md#attributes)). On an existing object they
are read and changed one by one, each attribute an `Item`:

```python
from kmipkit import Item, Name
from kmipkit.constants import State, Tag

# Read some, by tag; without any, the server returns them all.
read = client.get_attributes(key, attribute_references=[Tag.STATE])
state = read.attributes.get(Tag.STATE)
if state is not None and state.get_enumeration() == State.ACTIVE:
    print("in use")

names = client.get_attribute_list(unique_identifier=key)   # which attributes it has

# Change: set (add or replace), add one more, modify, delete.
client.set_attribute(key, Item.text(Tag.OBJECT_GROUP, "finance"))
client.add_attribute(key, Name("payments-current").to_item())
client.add_attribute(key, Item.text(Tag.OBJECT_GROUP, "audit"))
client.modify_attribute(
    key,
    Item.text(Tag.OBJECT_GROUP, "audit-2026"),
    current_attribute=Item.text(Tag.OBJECT_GROUP, "audit"),  # Rust: .replacing(...)
)
client.delete_attribute(key, Tag.CONTACT_INFORMATION)       # every value of an attribute, by tag
# One value: no reference (None), the value itself.
client.delete_attribute(key, None, current_attribute=Item.text(Tag.OBJECT_GROUP, "audit-2026"))
```

An *Attribute Reference*, what `attribute_references` and
`attribute_reference` hold, is the tag of an attribute
(`Tag.STATE`), which the method turns into the reference, or an item
(`Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE)` is the same; a
vendor's attribute named by its vendor and name is a structure,
[vendors](vendors.md#vendor-attributes-by-vendor-and-name)). A server may refuse to change the attributes it manages
itself (*State*, *Unique Identifier*): that is a `ServerError`.

A link to another object is a *Link* in KMIP 2.0 and 2.1, with a *Link
Type*, and in 3.0 an attribute for each kind of link (*Replacement Object
Link*...). `Item.link_tag(link_type, version)` is the tag of the link in a
version, `Item.link(link_type, id, version)` makes the attribute, and
`item.as_link()` reads one in either form, as `(link_type, id)`:

```python
from kmipkit import Item
from kmipkit.constants import LinkType

tag = Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, client.version)
read = client.get_attributes(key, attribute_references=[tag])
for attribute in read.attributes or []:
    link = attribute.as_link()
    # In 2.x every link is a Link: keep the one of the type wanted.
    if link is not None and link[0] == LinkType.REPLACEMENT_OBJECT_LINK:
        print("replaced by", link[1])
```

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `Item.link` takes an `Id` too
(`Id.name("new-key")`), and `item.linked_id()` tells one from the other. From 1.6.0 on.

`item.object_type()` says the *Object Type* of a managed object built as an item (a *Symmetric Key*, a *Certificate*...),
from its tag. From 1.6.0 on.

## Locate

*Locate* finds the objects that have the attributes given:

```python
from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Tag

found = client.locate(
    attributes=Attributes()
    .add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_text(Tag.OBJECT_GROUP, "finance"),
    maximum_items=100,
)
for identifier in found.unique_identifiers or ():
    print(identifier)
by_name = client.locate(name="payments-2026").unique_identifiers   # Rust: .locate().name(...)
```

`maximum_items` and `offset_items` page through many results;
`located_items` says how many there are, if the server tells.

## Importing and exporting keys

**Bringing a key in** is *Register*, with the object as an `Item`.
`SymmetricKey` and its `KeyBlock` build it from named fields, and
`register` reads its *Object Type* from it, as Rust's
`client.register(object)` does:

```python
from kmipkit import KeyBlock, SymmetricKey
from kmipkit.constants import CryptographicAlgorithm, KeyFormatType

material = bytearray(32)  # the key, from wherever it comes
block = KeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256)
symmetric_key = SymmetricKey(block).to_item()
material[:] = bytes(len(material))  # the item has its own copy; erase this one
registered = client.register(symmetric_key, name="imported-key")
```

The other objects of *Register* are built the same way; `register` reads
the `ObjectType` of each, and `object_type=` says it for an item that is
not one of them:

| Object | Built with | Usually |
|---|---|---|
| *Symmetric Key* | `SymmetricKey(KeyBlock(...))` | `KeyFormatType.RAW` |
| *Private Key* | `PrivateKey(KeyBlock(...))` | `KeyFormatType.PKCS_8` |
| *Public Key* | `PublicKey(KeyBlock(...))` | `KeyFormatType.X_509` (SubjectPublicKeyInfo) |
| *Secret Data* | `SecretData(SecretDataType.PASSWORD, KeyBlock(...))` | `KeyFormatType.OPAQUE` |
| *Certificate* | `Certificate(CertificateType.X_509, der)` | DER |

They are the item `Item.structure(Tag.SYMMETRIC_KEY, Item.structure(Tag.KEY_BLOCK,
...))` would be ([items](requests.md#items)); the
`repr` of a `KeyBlock` leaves its key material out.

**Taking it out in the clear** is *Get*; `key_bytes` reads the key out of
the object in any format whose material is bytes (Raw, PKCS #8...). A
server gives a key out
like this only if it is extractable and not sensitive.

```python
got = client.get(key)
key_material = got.object.key_bytes(client.version)   # bytes, in Python's memory
```

**Taking it out wrapped**: the same *Get*, with a *Key Wrapping
Specification* that names the key to wrap it with. AES Key Wrap without
encoding gives what any implementation of RFC 3394 unwraps:

```python
from kmipkit import CryptographicParameters, SymmetricKey
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    EncodingOption,
    WrappingMethod,
)
from kmipkit.structures import KeyInformation, KeyWrappingSpecification

specification = KeyWrappingSpecification(
    wrapping_method=WrappingMethod.ENCRYPT,
    encryption_key_information=KeyInformation(
        unique_identifier=wrapping_key,
        cryptographic_parameters=CryptographicParameters(
            block_cipher_mode=BlockCipherMode.NISTKEYWRAP,
            cryptographic_algorithm=CryptographicAlgorithm.AES,
        ),
    ),
    encoding_option=EncodingOption.NO_ENCODING,
)
got = client.get(key, key_wrapping_specification=specification.to_item())   # Rust: .wrapped_with(...)
block = SymmetricKey.from_item(got.object).key_block
wrapped_bytes = block.wrapped_key_value   # 40 bytes for a 256-bit key; None if it is not wrapped
```

The wrapping key needs `CryptographicUsageMask.WRAP_KEY`, and must be active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`wrap_export.py`](../../bindings/python/examples/wrap_export.py) does.

*Export* and *Import* do the same with the object's
attributes along: `client.export(...)` returns `object` and `attributes`,
and `client.import_(...)` (with a `_`: `import` is a keyword of Python)
takes them. The whole program, with the checks, is
[`wrap_export.py`](../../bindings/python/examples/wrap_export.py).

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```python
from pathlib import Path

from kmipkit.constants import CryptographicUsageMask

stored_key = client.register_private_key(
    Path("signer.pem").read_bytes(), CryptographicUsageMask.SIGN, name="signer", active=True
)
stored_certificate = client.register_certificate(
    Path("signer-certificate.pem").read_bytes(), CryptographicUsageMask.VERIFY
)

given = client.get(stored_certificate.unique_identifier).object
Path("copy.pem").write_text(given.to_pem())
```

| | |
|---|---|
| `register_symmetric_key(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `register_private_key(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `register_public_key(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `register_certificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `item.to_der()`, `item.to_pem()` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is a `kmipkit.ConfigurationError`, a missing usage a
`kmipkit.InvalidRequest`, and nothing is sent. No error says what the file
has.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is `None` for one that is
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
- **Anything else** is an object: `client.register(item)` takes a *Secret
  Data*, an *Opaque Object*, a key wrapped by another or one of another
  algorithm. The key and the certificate of a PKCS#12 file are taken out of it
  first (`openssl pkcs12 -in FILE -nodes`), and a certificate request goes to
  *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `key_format_type=KeyFormatType.PKCS_8` of the
  *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy this function, from
[`config_secret.py`](../../bindings/python/examples/config_secret.py):

<!-- python-example: bindings/python/examples/config_secret.py#secret -->
```python
def secret(client: Client, reference: str) -> str:
    """The text of the secret `reference` names: `name=NAME`, or a Unique
    Identifier. Raises if there is not exactly one, if it was revoked, if its
    state cannot be read, if it is empty or if it is not text; no message has
    the value."""
    identifier: Id | str = reference
    if reference.startswith("name="):
        located = client.locate(name=reference.removeprefix("name="))
        found = located.unique_identifiers or ()
        # A server may give the first alone, and say how many there are.
        count = max(1, located.located_items or 1) if len(found) == 1 else len(found)
        if count != 1:
            raise LookupError(f"{reference}: the KMS has {count} objects with that name")
        identifier = found[0]
    read = client.get_attributes(identifier, attribute_references=[Tag.STATE])
    # Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
    if any(item.tag == Tag.STATE for item in read.unread_attributes):
        raise LookupError(f"{reference}: its state cannot be read")
    state = read.attributes.get(Tag.STATE)
    if state is not None and state.get_enumeration() not in (State.PRE_ACTIVE, State.ACTIVE):
        raise LookupError(f"{reference}: it was revoked or destroyed")
    value = client.get(identifier).object
    if value.tag != Tag.SECRET_DATA:
        raise LookupError(f"{reference}: it is not a Secret Data")
    try:
        text = value.key_bytes(client.version).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{reference}: it is not text in UTF-8") from None
    if not text:
        raise ValueError(f"{reference}: it is empty")
    return text
```

It gives a `str`, which any library of settings takes:

- pydantic-settings: `Settings(database_password=secret(client, reference))`. What
  is given there wins over the environment and `.env`. Declare the field as
  `SecretStr`, which its `repr` hides;
- Django: `"PASSWORD": secret(client, reference)` in `DATABASES`, in `settings.py`;
- a dataclass: `field(repr=False)`, as the example does.

If the secret cannot be read it raises, and the program does not start: do not
replace the error with an empty password. For a new value, restart the program.

## Certificates

A certificate is a managed object like a key. The server issues one for a
public key with *Certify*:

```python
from kmipkit import Attributes
from kmipkit.constants import CertificateType, CryptographicAlgorithm, CryptographicUsageMask, KeyPurpose, Tag

# Rust: client.create_key_pair(Rsa, 2048, KeyPurpose.SIGN).usage(SIGN | CERTIFICATE_SIGN, VERIFY)
pair = client.create_key_pair(
    CryptographicAlgorithm.RSA,
    2048,
    KeyPurpose.SIGN,
    usage=(
        CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
        CryptographicUsageMask.VERIFY,
    ))
certified = client.certify(
    pair.public_key_unique_identifier,
    attributes=Attributes()
    .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .add_text(Tag.CERTIFICATE_SUBJECT_CN, "payments.example.com"),
)
got = client.get(certified.unique_identifier)
value = got.object.child(Tag.CERTIFICATE_VALUE)
der = value.get_bytes() if value is not None else None   # the certificate, in DER
```

The request names no authority, and KMIP leaves to the server which one
signs then. Eviden KMS 5.30.0 signs with the private key of the same pair
(self-signed), which is why that key was made with *Certificate Sign*. A
certificate request made elsewhere is given as
`certificate_request_type` and `certificate_request_value` instead of the
public key. Servers differ in how they read the subject: Eviden KMS 5.30.0
refuses the attributes of KMIP for it and reads a structure of its own,
`Cosmian.CertificateAttributes` of `kmipkit.vendors`
([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)), which
[`certificate.py`](../../bindings/python/examples/certificate.py) sends
when `KMIP_PROFILE` names Eviden KMS (`"Cosmian KMS 5.30.0"`).

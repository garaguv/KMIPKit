# Shortcuts: the Rust calls in Python

The Rust client starts each request with a call that takes what the
operation needs and refines it with methods:
`client.create_aes_key(256, KeyPurpose.ENCRYPT).name("backups").send()`.
Python has the same calls, with the same names and the same arguments in
the same order, written as Python writes such things: one method, the
refinements as keyword arguments
([decision 0028](../decisions/0028-shortcuts-in-every-binding.md)).

<!-- python-example: bindings/python/tests/guide.py#shortcuts -->
```python
# Rust: client.create_aes_key(256, KeyPurpose.ENCRYPT).name("backups").send()
created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")
key = created.unique_identifier
# Rust: client.get(&key).key_format(KeyFormatType::Raw).send()
got = client.get(key, key_format_type=KeyFormatType.RAW)
print(f"{key}: {len(got.object.key_bytes(client.version))} bytes")

# The request a shortcut builds, without sending it (Rust:
# .into_request()), checked and shown (Rust: .validate(), .preview()).
request = operations.create_aes_key_request(256, KeyPurpose.ENCRYPT, name="backups")
client.validate_request(request)
print(client.preview_request(request))
client.destroy(key)
```

<!-- python-output: guide#shortcuts -->
```text
fake-4: 32 bytes
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        CryptographicUsageMask: Encrypt Decrypt
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

A shortcut builds the request the request form builds
([what each fills](../shortcuts.md#what-the-shortcuts-fill), the same in
every language): what it sends is the same, and so is everything that can
be done with a request. The methods are those of the operations
([the list](operations.md)): the client's, the asynchronous pool's (as
coroutines) and the batch's (each adds its request and gives its receipt).
A `Pool` lends clients, which have them.

| To | Read |
|---|---|
| Find the Python of a Rust call | [The starts](#starting-calls), [refinements](#refinements) |
| Know what a shortcut adds to the request | [What a shortcut fills](#what-a-shortcut-fills) |
| Get the request without sending it; batch, send without blocking, let the server answer later, preview | [With batches, asyncio, Call and previews](#with-batches-asyncio-call-and-previews) |
| Give a field no shortcut has | [A field no shortcut has](#a-field-no-shortcut-has) |

## Starting calls

The calls every binding has ([the Rust shortcuts](../rust/shortcuts.md#starting-calls)).
The arguments of the Rust call come first, by position or by name (the
names are those of the fields of the request), and are required, as in
Rust; everything else is a keyword. `key`, `data` and the rest are what the
Rust call takes.

| Rust | Python | Operation |
|---|---|---|
| `create(object_type)` | `create(object_type)` | *Create* |
| `create_symmetric_key(algorithm, length, purpose)` | `create_symmetric_key(algorithm, length, purpose)` | *Create* of a *Symmetric Key* |
| `create_aes_key(length, purpose)` | `create_aes_key(length, purpose)` | the same, *AES* |
| `create_key_pair(algorithm, length, purpose)` | `create_key_pair(algorithm, length, purpose)` | *Create Key Pair* |
| `create_hmac_key(hashing_algorithm, length)` | `create_hmac_key(hashing_algorithm, length)` | *Create* |
| `create_rsa_key_pair(length, purpose)` | `create_rsa_key_pair(length, purpose)` | *Create Key Pair* |
| `create_ec_key_pair(curve, purpose)` | `create_ec_key_pair(curve, purpose)` | *Create Key Pair* |
| `create_key_pair_of(algorithm)` | `create_key_pair_of(algorithm)` | *Create Key Pair* |
| `register(object)` | `register(object)` | *Register*, the *Object Type* read from the object |
| `register_symmetric_key(algorithm, key, usage)` | `register_symmetric_key(algorithm, key, usage)` | *Register* |
| `register_private_key(key, usage, passphrase)` | `register_private_key(key, usage, passphrase=...)` | *Register* |
| `register_public_key(key, usage)` | `register_public_key(key, usage)` | *Register* |
| `register_certificate(certificate, usage)` | `register_certificate(certificate, usage)` | *Register* |
| `locate()` | `locate()` | *Locate* |
| `get(id)` | `get(key)` | *Get* |
| `get_attributes(id)` | `get_attributes(key)` | *Get Attributes* |
| `activate(id)` | `activate(key)` | *Activate* |
| `revoke(id, reason)` | `revoke(key, reason)`: the reason is an item, `RevocationReason(code).to_item()` | *Revoke* |
| `destroy(id)` | `destroy(key)` | *Destroy* |
| `add_attribute(id, attribute)` | `add_attribute(key, attribute)`: an `Item` (`Name("alias").to_item()`) | *Add Attribute* |
| `set_attribute(id, attribute)` | `set_attribute(key, attribute)` | *Set Attribute* |
| `modify_attribute(id, attribute)` | `modify_attribute(key, attribute)` | *Modify Attribute* |
| `delete_attribute(id, tag)` | `delete_attribute(key, Tag.CONTACT_INFORMATION)`: a tag, or an *Attribute Reference* item | *Delete Attribute* |
| `re_key(id)` | `re_key(key)` | *Re-key* |
| `re_key_key_pair(private_key_id)` | `re_key_key_pair(private_key)` | *Re-key Key Pair* |
| `certify(id)` | `certify(public_key)` | *Certify* |
| `encrypt(id, data)` | `encrypt(key, data)` | *Encrypt* |
| `decrypt(id, data)` | `decrypt(key, data)` | *Decrypt* |
| `sign(id, data)` | `sign(private_key, data)` | *Sign* |
| `signature_verify(id, data, signature)` | `signature_verify(public_key, data, signature)` | *Signature Verify* |
| `mac(id, data)` | `mac(key, data)` | *MAC* |
| `mac_verify(id, data, mac)` | `mac_verify(key, data, mac)` | *MAC Verify* |

By name, the arguments are the fields: `encrypt(unique_identifier=key,
data=data)` is `encrypt(key, data)`, and `create_key_pair` takes
`algorithm=` and `length=`. Leaving one out is a `TypeError`, as leaving it
out of the Rust call does not compile. Where the field of the request may
be absent, `None` leaves it out (`client.delete_attribute(key, None,
current_attribute=value)` deletes by value instead of by tag), as the
request form does; a method sends the same request as the request form
when given no `name=` or `usage=`. `None` as the identifier, or as the data of a
call that says nothing in its place, is deprecated ([identifiers](requests.md#identifiers)).

The other 42 calls of Rust (`check`, `export`, `derive_key`, `query`...)
have no shortcut in Python: their methods take the fields of the request
by name (`client.check(unique_identifier=key, cryptographic_usage_mask=...)`),
as every method does ([operations](operations.md)).

## Refinements

Each refinement of Rust is a keyword of the same method. `name=` and
`usage=` are the two that build something; the others are the fields of
the request, named as the specification names them.

| Rust | On | Python |
|---|---|---|
| `.name(text)` | `create*`, `register`, `locate`, `re_key`, `certify` | `name="..."`: a *Name* (*Uninterpreted Text String*). `name=None` is no name, as if it was not given: `locate(name=None)` finds every object |
| `.usage(mask)` | `create*`, `register` | `usage=CryptographicUsageMask.ENCRYPT \| CryptographicUsageMask.DECRYPT`. The keys made for one thing have theirs: another is given in `attributes`, and takes its place |
| `.name(private, public)` | `create_key_pair` | `name=("signing", "verifying")`; one name for both is a `TypeError`: in KMIP a name is of one object only |
| `.usage(private, public)` | `create_key_pair` | `usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)` |
| `.active()` | *Create*, *Create Key Pair*, *Register* | `active=True`: an *Activation Date* that has passed: the object is *Active* at once |
| `.attribute(attribute)` | `create*`, `register`, `locate`, `re_key`, `certify` | `attributes=Attributes(item)`, or built with its `add_*` methods |
| `.vendor_attribute(name, value)` | the same | `attributes=Attributes().add_vendor_attribute(name, value)`: the name of a [vendor attribute](vendors.md#vendor-attributes-by-vendor-and-name) and its value |
| `.attribute(attribute)` | `create_key_pair` | `common_attributes=Attributes(...)` |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `create_key_pair` | `private_key_attributes=`, `public_key_attributes=` |
| `.maximum_items(n)`, `.offset_items(n)` | `locate` | `maximum_items=`, `offset_items=` |
| `.key_format(format)` | `get` | `key_format_type=KeyFormatType.RAW` |
| `.key_wrap_type(type)` | `get` | `key_wrap_type=` |
| `.key_compression(type)` | `get` | `key_compression_type=` |
| `.wrapped_with(specification)` | `get` | `key_wrapping_specification=` ([keys](keys.md#importing-and-exporting-keys)) |
| `.attribute(tag)` | `get_attributes` | `attribute_references=[Tag.STATE, Tag.NAME]`: tags, or *Attribute Reference* items |
| `.compromised_at(seconds)` | `revoke` | `compromise_occurrence_date=` |
| `.replacing(current)` | `modify_attribute` | `current_attribute=` |
| `.parameters(parameters)` | `encrypt`, `decrypt`, `sign`, `signature_verify`, `mac`, `mac_verify` | `cryptographic_parameters=CryptographicParameters(...)` |
| `.iv(bytes)` | `encrypt`, `decrypt` | `iv_counter_nonce=` |
| `.additional_data(bytes)` | `encrypt`, `decrypt` | `authenticated_encryption_additional_data=` |
| `.tag(bytes)` | `decrypt` | `authenticated_encryption_tag=` |
| `.first_part()` | the six cryptographic starts | `init_indicator=True` |
| `.next_part(value)` | the same | `correlation_value=` |
| `.last_part()` | the same | `final_indicator=True` |
| `.asynchronous(indicator)` | every call | `call=Call(asynchronous=AsynchronousIndicator.OPTIONAL)` |
| `.extension_field(item)` | every call | `call=Call(extensions=[item])` |
| a setting of the call (`.mask_names(...)`...) | every call | `call=Call(mask_names=MaskNames.NUMBER)` ([settings](settings.md#call)) |
| `.send()` | every call | the method itself: it sends and returns the response |
| `.request()`, `.into_request()` | every call | `operations.create_aes_key_request(256, KeyPurpose.ENCRYPT)`, the function of each start: [below](#the-request-without-sending-it) |
| `.validate()`, `.preview()` | every call | `client.validate_request(request)`, `client.preview_request(request)` |
| `.with(change)` | every call | the keyword of the field, or the [request form](requests.md#requests-as-objects) |

What Rust has besides (a method per attribute, `.extractable(false)`; the
refinements of the calls that are Rust only) is an attribute of
`attributes=` or a field by name: [the Rust shortcuts](../rust/shortcuts.md#refinements).

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import BlockCipherMode

gcm = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    random_iv=True,  # the server makes the IV
).to_item()
# Rust: client.encrypt(&key, data).parameters(gcm).additional_data(b"customer 42")
encrypted = client.encrypt(
    key, data, cryptographic_parameters=gcm, authenticated_encryption_additional_data=b"customer 42"
)
# Rust: client.decrypt(&key, ciphertext).parameters(gcm).iv(iv).tag(tag).additional_data(...)
decrypted = client.decrypt(
    key,
    ciphertext,
    cryptographic_parameters=gcm,
    iv_counter_nonce=encrypted.iv_counter_nonce,
    authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    authenticated_encryption_additional_data=b"customer 42",
)
```

## What a shortcut fills

What each shortcut puts in the request besides its arguments is the same
in every language: [shortcuts.md](../shortcuts.md#what-the-shortcuts-fill).
What is particular to Python:

- **The order of the attributes** is the order Rust gives them when its
  refinements are written in the order of this page:
  `create_aes_key(256, KeyPurpose.ENCRYPT, name="k", usage=u, attributes=more)` sends
  *Cryptographic Algorithm*, *Cryptographic Length*, *Name*, *Cryptographic
  Usage Mask*, then the attributes of `more`, as
  `create_aes_key(256, KeyPurpose.ENCRYPT).name("k").usage(u)` followed by `.attribute(...)`
  for each.
- **The `Attributes` given are not changed.** When the shortcut adds
  something, the request gets a new list with a copy of each attribute
  given after its own; one given with `add_raw` stays sent as it is. When
  it adds nothing (no `name=`, no `usage=`), the request holds the list
  given, as before.
- **`create_key_pair(algorithm, length, purpose)`** takes both, as Rust does; they
  start the `common_attributes`. A *Create Key Pair* without them (the
  algorithm in a template, a vendor's attributes) is the request form,
  `client.send(CreateKeyPairRequest(common_attributes=...))`. `name=` and
  `usage=` are pairs, private then public: a single one is a `TypeError`.
- **`register(object)`** reads the *Object Type* from the object
  (`SymmetricKey(...).to_item()` is a *Symmetric Key*). `object_type=`
  given says it instead, for an item that is not a managed object the
  library knows; without it, such an item is a `ValueError`.
- **A tag where an *Attribute Reference* goes** (`delete_attribute`,
  `attribute_references` of `get_attributes`) is the reference to the
  attribute of that tag, a standard one or one with a tag of a vendor; a
  pair of texts is the name of a vendor attribute, its vendor and its name
  ([vendors](vendors.md#vendor-attributes-by-vendor-and-name)); an item is
  sent as it is.

## With batches, asyncio, Call and previews

### In a batch

A batch has the same methods: each adds the request it builds and gives
the receipt its result is read with ([batches](batches.md)).

```python
from kmipkit import Id
from kmipkit.constants import CryptographicUsageMask, KeyPurpose

batch = client.batch()
created = batch.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups", usage=CryptographicUsageMask.ENCRYPT)
activated = batch.activate(Id.placeholder())   # the key the request before made
results = batch.send()
print(results.get(created).unique_identifier, results.get(activated).unique_identifier)
```

### Without blocking: asyncio

`AsyncPool` has the same methods as coroutines ([asyncio](concurrency.md#asyncio-the-asynchronous-pool)):

```python
from kmipkit import Id
from kmipkit.constants import KeyPurpose

async def rotate(name: str) -> str | Id:
    created = await async_pool.create_aes_key(256, KeyPurpose.ENCRYPT, name=name)
    await async_pool.activate(created.unique_identifier)
    replaced = await async_pool.re_key(created.unique_identifier)
    return replaced.unique_identifier
```

### Asynchronous operations

Rust's `.asynchronous(indicator)` is a field of `Call`, which every method
of the client and of the asynchronous pool takes as `call=`; an answer left
pending raises `Pending` ([batches](batches.md#asynchronous-operations)).
A batch says it for all its requests (`Batch(client, asynchronous=...)`).

```python
from kmipkit import Call, Pending
from kmipkit.constants import AsynchronousIndicator

try:
    client.destroy(key, call=Call(asynchronous=AsynchronousIndicator.OPTIONAL))
except Pending as pending:
    client.poll(asynchronous_correlation_value=pending.correlation_value)
```

### The settings of one call

The settings of one request, before the connection's, are the other fields
of `Call` ([settings](settings.md#call)):

```python
from kmipkit import Call
from kmipkit.constants import CryptographicUsageMask, KeyPurpose, MaskNames

client.create_aes_key(
    256,
    KeyPurpose.ENCRYPT,
    usage=CryptographicUsageMask.ENCRYPT,
    call=Call(mask_names=MaskNames.NUMBER),   # this request writes its mask as a number
)
```

### The request without sending it

Each of the starts is also a function of `kmipkit.operations`, named
after its method with `_request`, that takes the same arguments and
returns the request the method would send, without sending it: Rust's
`.into_request()`, Go's `New...Request`. The request is then what any
request is: sent (`client.send`), checked (`client.validate_request`, Rust's
`.validate()`), shown (`client.preview_request`, Rust's `.preview()`),
kept, or added to a batch (`batch.add`). The first program of this page
does it.

```python
from kmipkit import operations

request = operations.encrypt_request(key, data)
client.validate_request(request)   # raises what sending would, sends nothing
print(client.preview_request(request))
response = client.send(request)    # an EncryptResponse
```

| Rust | Python |
|---|---|
| `client.create_aes_key(256, KeyPurpose.ENCRYPT).name("k").into_request()` | `operations.create_aes_key_request(256, KeyPurpose.ENCRYPT, name="k")` |
| `client.encrypt(&key, data).into_request()` | `operations.encrypt_request(key, data)` |
| `call.validate()`, `call.preview()` | `client.validate_request(request)`, `client.preview_request(request)`; on the asynchronous pool, `await pool.validate_request(request)` |

A batch keeps the same request in the receipt its method gives:
`client.batch().create_aes_key(256, KeyPurpose.ENCRYPT).request`.

## A field no shortcut has

Every field of the request is a keyword of its method, the shortcuts'
included: `client.get(key, key_wrap_type=KeyWrapType.AS_REGISTERED)`. The
request form (`operations.GetRequest(...)`, sent with `client.send`) has
the same fields; a program writes it to keep a request, build it in one
place and send it in another, or add it to a batch with `batch.add`
([requests as objects](requests.md#requests-as-objects)).

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| What | Call |
|---|---|
| Encrypt, AES-GCM | `encrypt_aes_gcm(key, data)` |
| Decrypt it | `decrypt_aes_gcm(encrypted)` |
| Encrypt, ChaCha20-Poly1305 | `encrypt_chacha20_poly1305(key, data)` |
| Decrypt it, ChaCha20-Poly1305 | `decrypt_chacha20_poly1305(encrypted)` |
| An object by its name | `find_by_name(name)` |
| An AES key by HKDF | `derive_aes_key_hkdf(key, length, purpose, info=...)` |
| An AES key by PBKDF2 | `derive_aes_key_pbkdf2(password, length, purpose, salt)` |
| A key wrapped with another, read | `get_wrapped_key(key, wrapping_key, how=...)` |
| The same, registered | `register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage)` |
| The same, imported | `import_wrapped_key(new_identifier, algorithm, length, wrapped, wrapping_key, usage)` |
| A certificate for a CSR | `certify_csr(csr)` |
| Is the server ready for post-quantum | `post_quantum_readiness()` |

`encrypt_aes_gcm` gives an `EncryptedData` (`key`, `iv`, `data`, `tag`), which decrypting takes;
`find_by_name` a `Found` (`one`, `all`); and `post_quantum_readiness` a `PostQuantumReadiness`
(`ready`, `connection`, `server`, `encapsulation`, `explanation`), where None is *not known*. They
are in `Client` and in `AsyncPool`, and send the request.

`how` a key is wrapped is a `WrapMode`: `PADDED` if it is not said, `UNPADDED` or `OF_THE_KEY`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `active=True` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```python
import os

from kmipkit import Attributes, Client, Id, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    KeyFormatType,
    KeyPurpose,
    LinkType,
    SecretDataType,
)
from kmipkit.structures import KeyBlock, SecretData


def key_of_a_password(client: Client, password: str) -> tuple[str | Id, bytes]:
    """The password, stored in the server; and an AES key derived from it, with the salt,
    which is kept to derive the same key again."""
    block = KeyBlock(KeyFormatType.OPAQUE, password.encode())
    stored = client.register(
        SecretData(SecretDataType.PASSWORD, block).to_item(),
        usage=CryptographicUsageMask.DERIVE_KEY,
        active=True,
    )
    salt = os.urandom(16)
    key = client.derive_aes_key_pbkdf2(
        stored.unique_identifier, 256, KeyPurpose.ENCRYPT, salt, active=True
    )
    return key.unique_identifier, salt


def key_for_invoices(client: Client) -> str | Id:
    """A key to derive others from, and one of them."""
    usage = CryptographicUsageMask.DERIVE_KEY
    parent = client.create_aes_key(256, KeyPurpose.ENCRYPT, usage=usage, active=True).unique_identifier
    key = client.derive_aes_key_hkdf(
        parent, 256, KeyPurpose.ENCRYPT, info=b"invoices", active=True
    )
    return key.unique_identifier


def copied(client: Client, key: str | Id) -> str | Id:
    """A key to wrap others with; and `key`, read wrapped with it and stored again."""
    made = client.create_aes_key(256, KeyPurpose.WRAP, active=True)
    wrapping_key = made.unique_identifier
    wrapped = client.get_wrapped_key(key, wrapping_key)
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    aes = client.register_wrapped_key(
        CryptographicAlgorithm.AES, 256, wrapped, wrapping_key, usage, active=True
    )
    return aes.unique_identifier


def signed(client: Client, csr: bytes, authority: str) -> str | Id:
    """A certificate for the request, signed by an authority of the server."""
    link = Item.link(LinkType.CERTIFICATE_LINK, authority, client.version)
    return client.certify_csr(csr, attributes=Attributes().add_item(link)).unique_identifier
```

## Retiring an object

`client.retire(unique_identifier, reason, state=None)` is Rust's
`client.retire`: not the shortcut of one request but three, each in a
message of its own (*Get Attributes* of the *State*, *Revoke* only if the
object is Active, *Destroy*), and it returns the `DestroyResponse`. In KMIP
3.0, where *Revoke* always makes the object Compromised, it sends
*Deactivate* in its place unless the reason is a compromise.
`reason` is an `Item`, as `RevocationReason(code).to_item()` makes it;
a `RevocationReason` itself raises `TypeError`. `state=State.DEACTIVATED`
gives the state the program knows and saves the first. An `AsyncPool` has it too, as a coroutine with the same arguments:
`await pool.retire(unique_identifier, reason)`, whose requests the pool
sends one after the other on one of its connections. `Batch` has no
`retire`: it has no request to put in a batch
([where retire is](../shortcuts.md#where-retire-is)).

## Rotating a key or a pair in one call

From 2.0.0 on. `client.rotate_key(key)` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```python
rotated = client.rotate_key(key)
print(rotated.unique_identifier, "takes the place of", rotated.replaced)
for problem in rotated.problems:
    print(problem)
```

`key` may be a name too: `Id.name("payments")`. `RotatedKey` has `unique_identifier`, `public_key`, `state`, `public_state`, `replaced`, `replaced_public_key`, `replaced_state`, `replaced_public_state` (None for what is not of a pair, or could not be read) and `problems`, a `KeyProblem` each: its `message`, and its `kind`, a `KeyProblemKind`. `AsyncPool` has it, awaited. Cancelled, the `__cause__` of its `CancelledError` is the `KmipError` that says what may have been done.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `client.plan_purge(id)` only reads, and says what would be done; `client.purge(plan)` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```python
plan = client.plan_purge(key)
print(plan)
if input("Its identifier, to destroy it: ") == str(plan.unique_identifier):
    purged = client.purge(plan)
    print(purged.confirmed)
```

`PurgePlan` has `kmip_version`, `vendor_identification`, `server_name`, `server_serial_number`, `unique_identifier`, `object_type`, `initial_date`, `state`, `names`, `cryptographic_algorithm`, `cryptographic_length`, `links`, `reason_code`, `reason_message`, `steps` (the names of KMIP; the date in seconds since 1970), and `str(plan)` is for a person to read. Its links are `PurgeLink`: `link_type` and `object`. `Purged` has `unique_identifier`, `done` and `confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is `PlanChanged`, and nothing was touched; if it stopped half way the error has `values.interrupted`, with what was done. Both take `call`, and the plan a `RevocationReason` too. `AsyncPool` has both, awaited. Cancelled, the `__cause__` of its `CancelledError` is the `KmipError` that says what was done.

## Where they are tested

`bindings/python/tests/test_shortcuts.py` checks that the starts are
methods of `Client`, `AsyncPool` and `Batch` with Rust's arguments in
Rust's order, required, and functions of `kmipkit.operations` with the
same parameters; compares the preview of the request each builds (with
every refinement of this page), by the method and by the function, with
the one the request form builds; and makes round trips: with the test
server of the repository (*Create*, *Register*, *Get*, *Get Attributes*,
*Locate* by name, *Activate*, *Revoke*, *Destroy*, *Add*, *Set*, *Modify*
and *Delete Attribute*, *Encrypt* and *Decrypt*, a batch, the asynchronous
pool), and, for *Create Key Pair*, *Sign*, *Signature Verify*, *MAC* and
*MAC Verify*, which that server does not have, with a server in memory
behind `Client.over`. *Re-key*, *Re-key Key Pair* and *Certify* are checked
by the preview only.

# Create (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create` |
| Request | `CreateRequest` |
| Response | `CreateResponse` |

<!-- /generated -->

## Basic example

Makes an AES key of 256 bits that encrypts and decrypts. `create_aes_key`
is a [shortcut](../shortcuts.md) of *Create*.

```python
from kmipkit.constants import CryptographicUsageMask

created = client.create_aes_key(
    256,
    name="invoices-2026",
    usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
)
print("new key:", created.unique_identifier)
```

Keep the identifier, or the name: *Locate* finds the key by it. For another
algorithm there is `client.create_symmetric_key(algorithm, length)`.

`create_aes_key_for` and others like it say the usage by what the key is for,
and `active=True` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A key that can be used at once and that never leaves the server. It is the
full request, with every attribute by hand: *Activation Date* (now),
*Sensitive* and *Extractable*.

```python
import time

from kmipkit import Attributes
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, ObjectType, State, Tag
from kmipkit.operations import CreateRequest

request = CreateRequest(
    object_type=ObjectType.SYMMETRIC_KEY,
    attributes=Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .add_name("payments-2026")
    .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    .add_date_time(Tag.ACTIVATION_DATE, int(time.time()))
    .add_boolean(Tag.SENSITIVE, True)  # never given in the clear
    .add_boolean(Tag.EXTRACTABLE, False),  # never given at all, not even wrapped
)
key_id = client.send(request).unique_identifier

read = client.get_attributes(key_id, attribute_references=[Tag.STATE])
state = read.attributes.get(Tag.STATE)
if state is not None and state.get_enumeration() == State.ACTIVE:
    print(key_id, "is ready to encrypt")
```

For a key that can leave the server, but only wrapped by another key, give
*Sensitive* alone. If the clock of the server is behind yours, the key is
Pre-Active until its clock reaches the date.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `attributes` | `Attributes \| None` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | *Object Type* of the object created. Values of `ObjectType`. |
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->

# Derive Key (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server computes a new key from one or more objects it holds, with a
*Derivation Method* (PBKDF2, HKDF, HMAC, a hash, encryption...), stores
it and answers with its identifier. Neither the base nor the result
leaves the server.

The same base and the same parameters give the same key, so the
parameters (salt, iterations, derivation data) are what to keep if it
has to be derived again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.derive_key` |
| Request | `DeriveKeyRequest` |
| Response | `DeriveKeyResponse` |

<!-- /generated -->

## Basic example

Makes an AES key from a password with PBKDF2. The password is a *Secret
Data* that the server already has ([*Register*](register.md)), Active and
with the usage *Derive Key*.

```python
from kmipkit import Attributes, CryptographicParameters, Id, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    DerivationMethod,
    HashingAlgorithm,
    ObjectType,
    Tag,
)


def key_from_password(password_id: str | Id, salt: bytes) -> str | Id:
    parameters = Item.structure(
        Tag.DERIVATION_PARAMETERS,
        CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item(),
        Item.bytes(Tag.SALT, salt),
        Item.integer(Tag.ITERATION_COUNT, 600_000),
    )
    derived = client.derive_key(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=[password_id],
        derivation_method=DerivationMethod.PBKDF2,
        derivation_parameters=parameters,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    return derived.unique_identifier
```

Make the salt once, with `os.urandom(16)`, and keep it. It is not a secret,
but without it the same key cannot be derived again.

## Advanced example

One key for each customer, all from one master key, with HKDF. The server
keeps the keys, and the program has nothing to store: the name of the
customer is enough to find the key or to make it.

```python
from kmipkit import Attributes, CryptographicParameters, Id, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    HashingAlgorithm,
    ObjectType,
    Tag,
)


def customer_key(master_id: str | Id, customer: str) -> str | Id:
    name = f"customer-{customer}"
    found = client.locate(name=name).unique_identifiers
    if found:
        return found[0]
    parameters = Item.structure(
        Tag.DERIVATION_PARAMETERS,
        CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item(),
        # What makes the key of each customer different.
        Item.bytes(Tag.DERIVATION_DATA, name.encode()),
    )
    derived = client.derive_key(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=[master_id],
        derivation_method=DerivationMethod.HKDF,
        derivation_parameters=parameters,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(name)
        .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT),
    )
    client.activate(derived.unique_identifier)
    return derived.unique_identifier
```

The master key needs the usage *Derive Key* and has to be Active. If the key
of a customer is lost, the same call makes it again, with the same bytes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `int` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `unique_identifiers` | `Sequence[str \| Id] \| None` | *Unique Identifier* of each object to derive from; at least one. |
| `derivation_method` | `int` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `derivation_parameters` | `Item \| None` | **Required.** *Derivation Parameters*. An item with tag `Tag.DERIVATION_PARAMETERS`. |
| `attributes` | `Attributes \| None` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->

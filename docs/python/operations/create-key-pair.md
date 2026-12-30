# Create Key Pair (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create_key_pair` |
| Request | `CreateKeyPairRequest` |
| Response | `CreateKeyPairResponse` |

<!-- /generated -->

## Basic example

Makes an RSA pair of 3072 bits: the private key signs and the public key
verifies.

```python
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask

pair = client.create_key_pair(
    CryptographicAlgorithm.RSA,
    3072,
    usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
)
print("private key:", pair.private_key_unique_identifier)
print("public key:", pair.public_key_unique_identifier)
```

`usage=` has two masks: the one of the private key, then the one of the
public key.

`create_ec_key_pair` and others like it say the usage by what the key is for,
and `active=True` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A pair on the elliptic curve P-256, with a name for each key, so that
*Locate* finds one or the other. The curve goes in the *Cryptographic Domain
Parameters*, which are common to both keys.

```python
from kmipkit import Attributes, CryptographicDomainParameters
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve

curve = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256)
pair = client.create_key_pair(
    CryptographicAlgorithm.EC,
    256,
    common_attributes=Attributes(curve.to_item()),
    name=("orders-signing-private", "orders-signing-public"),
    usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
)

# Two objects: each one is activated on its own.
for identifier in (pair.private_key_unique_identifier, pair.public_key_unique_identifier):
    client.activate(identifier)

found = client.locate(name="orders-signing-public").unique_identifiers or ()
print("public key:", *found)
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `common_attributes` | `Attributes \| None` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `Attributes \| None` | *Private Key Attributes*. |
| `public_key_attributes` | `Attributes \| None` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `Sequence[int] \| None` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `Sequence[int] \| None` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `Sequence[int] \| None` | *Public Protection Storage Masks*. |
| `seed` | `Bytes \| None` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `str \| Id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `str \| Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->

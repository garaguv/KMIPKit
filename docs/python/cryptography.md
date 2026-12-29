# Cryptography on the server

The server encrypts, decrypts, signs, verifies, computes MACs and hashes and
makes random bytes with keys that never leave it. On this page nothing is
computed in Python or in the library: they send the data and return what the
server answered. To encrypt in the program, with a key that a key of the server
protects, use the [envelope](envelope.md). The programs are
[`encrypt.py`](../../bindings/python/examples/encrypt.py) and
[`sign.py`](../../bindings/python/examples/sign.py).

| To | Read |
|---|---|
| Encrypt and decrypt | [Encrypt and decrypt](#encrypt-and-decrypt) |
| Sign and verify | [Sign and verify](#sign-and-verify) |
| MAC, hash, random bytes | [MAC, hash and random bytes](#mac-hash-and-random-bytes) |
| Data too large for one request | [Data in several parts](#data-in-several-parts) |
| Give what one operation made to the next | [In a batch](#in-a-batch) |

Each operation is a method whose first arguments are those of the Rust
client's call, the key and the data (`client.encrypt(key, data)`); the
rest are its fields by name ([shortcuts](shortcuts.md#refinements)
maps each refinement of Rust to its keyword).

How to compute is a *Cryptographic Parameters* structure:
`CryptographicParameters(...)` with the fields as keyword arguments, and
`to_item()` gives the `Item` a request takes
([structures from named fields](requests.md#structures-from-named-fields)).
`Item.structure` builds the same, field by field. Saying it in every
request, rather than relying on the key's defaults, gives the same result
on every server.

## Encrypt and decrypt

AES in GCM mode, which authenticates as well as encrypts:

```python
from kmipkit import CryptographicParameters, KmipError
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm

gcm = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    cryptographic_algorithm=CryptographicAlgorithm.AES,
    random_iv=True,  # the server makes the IV
).to_item()
context = b"customer 42"  # authenticated, not encrypted: decrypting needs the same
# Rust: client.encrypt(&key, data).parameters(gcm).additional_data(context)
encrypted = client.encrypt(
    key,
    b"the invoice of March",
    cryptographic_parameters=gcm,
    authenticated_encryption_additional_data=context,
)
# All three are needed to decrypt: store them together. None is secret.
sealed, iv, tag = encrypted.data, encrypted.iv_counter_nonce, encrypted.authenticated_encryption_tag

try:
    decrypted = client.decrypt(
        key,
        sealed or b"",
        cryptographic_parameters=gcm,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
        authenticated_encryption_additional_data=context,
    )
    plaintext = decrypted.data
except KmipError as refused:  # another context, or tampered data: the server refuses
    print(refused.message)
```

- `random_iv=True` asks the server to make the IV, and the answer has it.
  Without that, and without an IV in the request, some servers choose one and
  others refuse (Utimaco ESKM 8.54.9 does). A program that gives its own
  (`iv_counter_nonce`) is responsible for never repeating it with the same key.
- Other modes and paddings are other fields:
  `block_cipher_mode=BlockCipherMode.CBC` with
  `padding_method=PaddingMethod.PKCS5`, RSA with
  `padding_method=PaddingMethod.OAEP` and a `hashing_algorithm`.
- The plaintext of a response is a secret: it is not in the `repr` of
  `DecryptResponse`, and the library erased its own copy once it was read
  into Python ([what is erased](safety.md#secrets)).

## Sign and verify

RSASSA-PSS with SHA-256, with a key pair made by `create_key_pair`
([keys](keys.md#certificates)):

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import (
    CryptographicAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
    PaddingMethod,
    ValidityIndicator,
)

pss = CryptographicParameters(
    padding_method=PaddingMethod.PSS,
    hashing_algorithm=HashingAlgorithm.SHA_256,
    salt_length=32,  # that of the digest
    mask_generator=MaskGenerator.MGF1,
    mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
    cryptographic_algorithm=CryptographicAlgorithm.RSA,
).to_item()
signed = client.sign(private_key, b"pay 100 to Ana", cryptographic_parameters=pss)
verified = client.signature_verify(
    public_key, b"pay 100 to Ana", signed.signature_data, cryptographic_parameters=pss
)
valid = verified.validity_indicator == ValidityIndicator.VALID
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
The private keys of `cryptography` that the library gives say them by themselves
([keys of the platform](platform-keys.md)).

A signature that does not match is not an error: the answer says
`ValidityIndicator.INVALID`. A digest computed elsewhere goes in
`digested_data` instead of `data`. Elliptic curves (`CryptographicAlgorithm.EC`,
`DigitalSignatureAlgorithm` in the parameters) and the post-quantum
algorithms of KMIP 3.0 are values of the same enumerations.

## MAC, hash and random bytes

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import CryptographicAlgorithm, HashingAlgorithm, ValidityIndicator

hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256).to_item()
mac = client.mac(key, data, cryptographic_parameters=hmac).mac_data
checked = client.mac_verify(key, data, mac, cryptographic_parameters=hmac)
assert checked.validity_indicator == ValidityIndicator.VALID

sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item()
digest = client.hash(cryptographic_parameters=sha256, data=data).data

random_bytes = client.rng_retrieve(data_length=32).data
```

`rng_seed` gives the server entropy; `derive_key` derives a key from others
([every operation](operations.md)).

## Data in several parts

Data too large for one message is sent in parts: the first request says
`init_indicator=True`, the server answers with a `correlation_value`, each
following part gives it back, and the last says `final_indicator=True`.
Every operation on data has the three fields (*Encrypt*, *Decrypt*, *Sign*,
*Signature Verify*, *MAC*, *MAC Verify*, *Hash*); they are Rust's
`.first_part()`, `.next_part(value)` and `.last_part()`:

```python
from kmipkit import Item


def hash_in_parts(parameters: Item, parts: list[bytes]) -> bytes | None:
    digest, correlation = None, None
    for number, part in enumerate(parts, start=1):
        # With one part, the first request is also the last.
        answer = client.hash(
            cryptographic_parameters=parameters,
            data=part,
            init_indicator=True if number == 1 else None,
            final_indicator=True if number == len(parts) else None,
            correlation_value=correlation,
        )
        digest, correlation = answer.data, answer.correlation_value
    return digest
```

Not every server offers it. A part of a stream cannot be repeated, so after
a lost connection the library never sends one again by itself
([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)):
the program starts the stream over.

## In a batch

In a batch, the *Data* of a request can be what an earlier request of the
same batch produced, and its key the object an earlier one made:
`DataSource.output_of(...)` and `Id.placeholder()`
([batches](batches.md#chaining-requests-in-a-batch)). To keep that output on the server too, mark the earlier request
ephemeral ([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

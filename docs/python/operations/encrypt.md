# Encrypt (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

Encrypts with AES-GCM. The server makes the IV, and the answer has the three
things to keep.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm

gcm = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    cryptographic_algorithm=CryptographicAlgorithm.AES,
    random_iv=True,  # the server makes a new IV for each call
    iv_length=96,
    tag_length=16,
)
encrypted = client.encrypt(key, b"order 1234", cryptographic_parameters=gcm.to_item())

# All three are needed to decrypt. None of them is a secret.
print("ciphertext:", (encrypted.data or b"").hex())
print("iv:", (encrypted.iv_counter_nonce or b"").hex())
print("tag:", (encrypted.authenticated_encryption_tag or b"").hex())
```

## Advanced example

Encrypts a large file in parts, so that it is never whole in memory. The
first request says how to encrypt, each answer gives the *Correlation Value*
for the next, and the last one gives the tag.

```python
from pathlib import Path

from kmipkit import CryptographicParameters
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm

PART = 1024 * 1024  # a multiple of 16, the block of AES


def encrypt_file(source: Path, target: Path) -> tuple[bytes, bytes]:
    """The IV and the tag, to keep next to the file."""
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        random_iv=True,
        iv_length=96,
        tag_length=16,
    )
    iv = tag = correlation_value = None
    with source.open("rb") as plain, target.open("wb") as encrypted:
        part, first = plain.read(PART), True
        while True:
            following = plain.read(PART)
            answer = client.encrypt(
                key,
                part,
                cryptographic_parameters=gcm.to_item() if first else None,
                init_indicator=True if first else None,
                final_indicator=None if following else True,
                correlation_value=correlation_value,
            )
            encrypted.write(answer.data or b"")
            iv = iv or answer.iv_counter_nonce
            tag = answer.authenticated_encryption_tag
            correlation_value = answer.correlation_value
            if not following:
                break
            if correlation_value is None:
                raise ValueError("the server does not work in parts")
            part, first = following, False
    if iv is None or tag is None:
        raise ValueError("the server did not return the IV and the tag")
    return iv, tag
```

A server may keep some bytes until the next part or the last one, so a
ciphertext can be shorter than its part: write what arrives, in order.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| Structure \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* to encrypt. |
| `iv_counter_nonce` | `Bytes \| None` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `Bytes \| None` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `bytes \| None` | *Data*: the ciphertext. |
| `iv_counter_nonce` | `bytes \| None` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticated_encryption_tag` | `bytes \| None` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->

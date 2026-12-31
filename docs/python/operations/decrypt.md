# Decrypt (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.decrypt` |
| Request | `DecryptRequest` |
| Response | `DecryptResponse` |

<!-- /generated -->

## Basic example

Decrypts what *Encrypt* returned ([its basic example](encrypt.md)), with the
same parameters.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm


def decrypt(ciphertext: bytes, iv: bytes, tag: bytes) -> bytes:
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        iv_length=len(iv) * 8,  # in bits
        tag_length=len(tag),  # in bytes: GCM needs both
    )
    decrypted = client.decrypt(
        key,
        ciphertext,
        cryptographic_parameters=gcm,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
    )
    return decrypted.data or b""
```

## Advanced example

Ties a ciphertext to its row of a database. The number of the row is given
as additional data, which is checked but not encrypted: if someone copies
the ciphertext to another row, it does not decrypt.

```python
from kmipkit import CryptographicParameters, Item, ServerError
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, ResultReason
from kmipkit.operations import EncryptResponse


def gcm(random_iv: bool | None = None) -> Item:
    return CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        iv_length=96,
        tag_length=16,
        random_iv=random_iv,
    ).to_item()


def encrypt_row(row: int, text: str) -> EncryptResponse:
    return client.encrypt(
        key,
        text.encode(),
        cryptographic_parameters=gcm(random_iv=True),
        authenticated_encryption_additional_data=f"row {row}".encode(),
    )


def decrypt_row(row: int, stored: EncryptResponse) -> str | None:
    """None if the data was changed, or is not of this row."""
    try:
        decrypted = client.decrypt(
            key,
            stored.data,
            cryptographic_parameters=gcm(),
            iv_counter_nonce=stored.iv_counter_nonce,
            authenticated_encryption_additional_data=f"row {row}".encode(),
            authenticated_encryption_tag=stored.authenticated_encryption_tag,
        )
    except ServerError as refused:
        if refused.result_reason != ResultReason.CRYPTOGRAPHIC_FAILURE:
            raise  # the key is not Active, there is no permission...
        return None
    return (decrypted.data or b"").decode()


stored = encrypt_row(7, "ES91 0000")
print(decrypt_row(7, stored))  # ES91 0000
print(decrypt_row(8, stored))  # None
```

KMIP does not say which *Result Reason* a wrong tag gets, of those it gives
*Decrypt* (*Cryptographic Failure* is one). See which one your server gives
before relying on it: with another, `decrypt_row` raises. Whatever the
reason, an error means that there is no data: never use a part of it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* to decrypt. |
| `iv_counter_nonce` | `Bytes \| None` | *IV/Counter/Nonce* used to encrypt. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `Bytes \| None` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticated_encryption_tag` | `Bytes \| None` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `bytes \| None` | *Data*: the plaintext. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->

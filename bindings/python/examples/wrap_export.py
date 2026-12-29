"""Take a key out of the server safely: wrapped (encrypted) with another
key, so that it never travels or rests in the clear.

The usual reason is moving a key to another system that holds the same
wrapping key, or keeping a backup that is useless without the server.

    python wrap_export.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, name_of, retire, run, unique_name

from kmipkit import Attributes, Client, CryptographicParameters, Id, SymmetricKey
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    EncodingOption,
    Tag,
    WrappingMethod,
)
from kmipkit.structures import KeyInformation, KeyWrappingSpecification

#: AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A server wraps
#: only as the *Cryptographic Parameters* of the wrapping key say (KMIP 2.1, *Key
#: Wrapping Specification*), so the key is made with them.
KEY_WRAP = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.NISTKEYWRAP,
    cryptographic_algorithm=CryptographicAlgorithm.AES,
)


def specification(wrapping_key: str | Id) -> KeyWrappingSpecification:
    """How to wrap: encrypt the key bytes with the wrapping key."""
    return KeyWrappingSpecification(
        wrapping_method=WrappingMethod.ENCRYPT,
        encryption_key_information=KeyInformation(
            unique_identifier=wrapping_key,
            cryptographic_parameters=KEY_WRAP,
        ),
        # Wrap the key bytes alone, not a TTLV structure around them: what
        # any other implementation of RFC 3394 unwraps.
        encoding_option=EncodingOption.NO_ENCODING,
    )


def example(client: Client, wrapping_key: str | Id, data_key: str | Id) -> None:
    client.activate(wrapping_key)
    client.activate(data_key)

    # Rust's `client.get(data_key).wrapped_with(...)`: the field
    # `key_wrapping_specification` of *Get*.
    wrapped = client.get(data_key, key_wrapping_specification=specification(wrapping_key).to_item())
    # The key block says how it was wrapped, for whoever unwraps it.
    block = SymmetricKey.from_item(wrapped.object).key_block
    value, how = block.wrapped_key_value, block.key_wrapping_data
    if value is None or how is None:
        sys.exit("the server returned the key unwrapped")
    # 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
    print(f"the key, wrapped: {len(value)} bytes")
    print(f"wrapping method: {name_of(Tag.WRAPPING_METHOD, how.wrapping_method)}")

    # For comparison, the same key in the clear. A server lets a key out
    # like this only if it is extractable and not sensitive; many keys
    # should be neither.
    plain = client.get(data_key)
    # The bytes of the key, whatever the format the server sent it in.
    key = plain.object.key_bytes(client.version)
    print(f"the key, in the clear: {len(key)} bytes")


def with_keys(client: Client) -> None:
    wrapping_key: str | Id | None = None
    data_key: str | Id | None = None
    try:
        # The wrapping key: it may wrap and unwrap other keys, nothing else.
        wrapping_key = client.create_aes_key(
            256,
            name=unique_name("wrapping"),
            usage=CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY,
            attributes=Attributes(KEY_WRAP.to_item()),
        ).unique_identifier
        # The key to take out.
        data_key = create_aes_key(
            client,
            unique_name("data"),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
        example(client, wrapping_key, data_key)
    finally:
        retire(client, data_key)
        retire(client, wrapping_key)


if __name__ == "__main__":
    sys.exit(run(with_keys))

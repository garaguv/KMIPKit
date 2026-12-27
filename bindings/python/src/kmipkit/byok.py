"""Taking a key of the KMS to a cloud (*bring your own key*): the KMS wraps it
with the public key the cloud gave, in the file that the command line of the
cloud imports. From 1.3.0 on (of the package and of the library).

docs/byok.md has the commands of AWS, Azure and Google before and after, what a
KMS has to support, and what does not work.
"""

from __future__ import annotations

from ctypes import byref, c_uint32, c_void_p

from . import _library
from ._convert import id_pointer
from ._core import Id
from ._values import buffer, number, text
from .client import Client, _expect_client
from .constants import Cloud
from .errors import check
from .item import _received_buffer, _take_buffer

__all__ = ["wrap"]


def wrap(
    client: Client,
    key: str | Id,
    cloud: Cloud | int,
    wrapping_key: bytes | bytearray | memoryview,
    kek_id: str | None = None,
) -> bytes:
    """Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, and gives
    the bytes of the file the cloud imports. The key is never in clear here.

    `wrapping_key` is the public key the cloud gave, in PEM or DER. `kek_id` is
    its identifier in Azure (`kid`), with its version, and `None` for the
    others.

    What it makes in the KMS it destroys at the end, also after an error; `key`
    is not changed. It raises `kmipkit.ConfigurationError` if the cloud does not
    import that key or `wrapping_key` is not one of it, and nothing was made;
    `kmipkit.ServerError` if the KMS refused, and its `hint` says what it lacks;
    `kmipkit.InvalidResponse` if it did not wrap the key as it was asked; and
    `NotImplementedError` with a `kmipkit_c` older than 1.3.0.

        wrapping_key = Path("WrappingPublicKey.bin").read_bytes()
        wrapped = byok.wrap(client, "the-key-id", Cloud.AWS, wrapping_key)
        Path("EncryptedKeyMaterial.bin").write_bytes(wrapped)
    """
    if not _library.has_release("1.3.0"):
        raise NotImplementedError(
            "the kmipkit_c library does not wrap keys for a cloud: "
            "it needs kmipkit_c 1.3.0 or later"
        )
    lib = _library.lib()
    _expect_client(client)
    named = id_pointer(key, "key")
    which = number(cloud, c_uint32, "cloud")
    kek = None if kek_id is None else text(kek_id, "kek_id")
    public, length = buffer(wrapping_key, "wrapping_key")
    error = c_void_p()
    with _received_buffer() as out:
        with client._life.call() as c:
            status = lib.kmip_byok_wrap(
                c, named, which, public, length, kek, byref(out), byref(error)
            )
        check(status, error)
        return _take_buffer(out)

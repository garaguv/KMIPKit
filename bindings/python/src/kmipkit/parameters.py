"""*Cryptographic Parameters* that are right as they come, and the post-quantum
algorithms by their security category.

Each says every field that KMIP asks of its algorithm, and those whose
default in KMIP is not what a program expects (SHA-1 in the mask of OAEP and
PSS). Any field can be changed after. They need no client and send nothing.

    from kmipkit import parameters

    gcm = parameters.aes_gcm(random_iv=True)
    sealed = client.encrypt(key, data, cryptographic_parameters=gcm.to_item())

The classes do not change: `dataclasses.replace(gcm, tag_length=12)` is
another with that field. What the algorithm does not take raises
`kmipkit.InvalidRequest`.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import POINTER, byref, c_int32, c_uint8, c_uint32, c_uint64, c_void_p, cast
from typing import Any

from . import _ffi, _library
from ._core import Bytes
from ._values import buffer, flag, number
from .constants import CryptographicAlgorithm
from .errors import check
from .item import Item
from .structures import CryptographicParameters

__all__ = [
    "aes_cbc_pkcs5",
    "aes_ccm",
    "aes_ctr",
    "aes_gcm",
    "aes_key_wrap",
    "chacha20_poly1305",
    "cmac",
    "ecdsa",
    "hash_ml_dsa",
    "hmac",
    "ml_dsa",
    "ml_dsa_algorithm",
    "ml_kem_algorithm",
    "rsa_oaep",
    "rsa_pkcs1_v15",
    "rsa_pss",
    "slh_dsa",
    "slh_dsa_algorithm",
]


def _bytes(value: Bytes, what: str) -> _ffi.kmip_bytes:
    # The structure keeps the array alive.
    array, length = buffer(value, what)
    return _ffi.kmip_bytes(cast(array, POINTER(c_uint8)), length)


def _made(function: str, *arguments: Any) -> CryptographicParameters:
    out, error = c_void_p(), c_void_p()
    call: Callable[..., int] = getattr(_library.lib(), function)
    check(call(*arguments, byref(out), byref(error)), error)
    return CryptographicParameters.from_item(Item._own(out.value, "CryptographicParameters"))


def _algorithm(function: str, *arguments: Any) -> CryptographicAlgorithm:
    out, error = c_uint32(), c_void_p()
    call: Callable[..., int] = getattr(_library.lib(), function)
    check(call(*arguments, byref(out), byref(error)), error)
    return CryptographicAlgorithm(out.value)


def aes_gcm(random_iv: bool) -> CryptographicParameters:
    """AES-GCM with an IV of 96 bits and a tag of 16 bytes. `random_iv` asks the server
    to make the IV, which it returns with the data: true to encrypt, false to decrypt or
    if the program gives the IV, which must never be the same twice with a key."""
    return _made("kmip_parameters_aes_gcm", flag(random_iv, "random_iv"))


def aes_ccm(
    data_length: int, iv_length: int, tag_length: int, random_iv: bool
) -> CryptographicParameters:
    """AES-CCM (NIST SP 800-38C) for data of `data_length` bytes, with a nonce of
    `iv_length` bits (56 to 104, in whole bytes) and a tag of `tag_length` bytes (4 to
    16, even). `random_iv` as in `aes_gcm`. Fails if a length is another, or if the data
    are too long for the nonce: with one of 104 bits CCM takes less than 64 KiB, and
    with one of 96 bits, less than 16 MiB."""
    return _made(
        "kmip_parameters_aes_ccm",
        number(data_length, c_uint64, "data_length"),
        number(iv_length, c_int32, "iv_length"),
        number(tag_length, c_int32, "tag_length"),
        flag(random_iv, "random_iv"),
    )


def aes_cbc_pkcs5(random_iv: bool) -> CryptographicParameters:
    """AES-CBC with the padding of PKCS#5. `random_iv` as in `aes_gcm`. CBC does not
    notice data that somebody changed: for new data, use `aes_gcm`."""
    return _made("kmip_parameters_aes_cbc_pkcs5", flag(random_iv, "random_iv"))


def aes_ctr(
    counter_length: int, initial_counter_value: int | None, random_iv: bool
) -> CryptographicParameters:
    """AES-CTR with a counter block of 128 bits (the *IV Length*, which KMIP requires
    for this mode), whose last `counter_length` bits are the counter.
    `initial_counter_value` is where it starts, or None if the IV says it: 1, with a
    counter of 32 bits, is RFC 3686. `random_iv` as in `aes_gcm`. CTR does not notice
    data that somebody changed, and a counter block used twice with a key gives the data
    away. Fails if the counter is not of 1 to 128 bits, or cannot start there, or if the
    server is to make the IV and a counter of 128 bits that starts at a given value
    leaves it nothing to choose."""
    start = None
    if initial_counter_value is not None:
        start = byref(c_int32(number(initial_counter_value, c_int32, "initial_counter_value")))
    return _made(
        "kmip_parameters_aes_ctr",
        number(counter_length, c_int32, "counter_length"),
        start,
        flag(random_iv, "random_iv"),
    )


def aes_key_wrap(with_padding: bool) -> CryptographicParameters:
    """AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with `with_padding` that of
    RFC 5649 (*AESKeyWrapPadding*), which takes a key of any number of bytes. For the
    *Key Information* of a key that wraps another."""
    return _made("kmip_parameters_aes_key_wrap", flag(with_padding, "with_padding"))


def chacha20_poly1305(random_iv: bool) -> CryptographicParameters:
    """ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16 bytes.
    `random_iv` asks the server to make the nonce: only of a server that never repeats
    one, since 96 bits at random are too few for many messages with a key. If that is
    not known, the program gives one of its own each time, a counter for example."""
    return _made("kmip_parameters_chacha20_poly1305", flag(random_iv, "random_iv"))


def rsa_oaep(
    hashing_algorithm: int, mask_hashing_algorithm: int, p_source: Bytes = b""
) -> CryptographicParameters:
    """RSA-OAEP with the hash `hashing_algorithm`, and `mask_hashing_algorithm` in its
    mask (MGF1). Both are said, since other programs do not agree on the second: KMIP
    takes SHA-1 if it is left out. `p_source` is the label, empty in almost every
    program, and then left out. Fails if a hash is not SHA-1 or one of SHA-2 and
    SHA-3."""
    return _made(
        "kmip_parameters_rsa_oaep",
        number(hashing_algorithm, c_uint32, "hashing_algorithm"),
        number(mask_hashing_algorithm, c_uint32, "mask_hashing_algorithm"),
        _bytes(p_source, "p_source"),
    )


def rsa_pss(hashing_algorithm: int, salt_length: int) -> CryptographicParameters:
    """RSA-PSS with the hash `hashing_algorithm`, the same in its mask (MGF1), and a
    salt of `salt_length` bytes: the size of the hash (32 for SHA-256) is what most
    programs use. Fails if it is negative, or if the hash is not SHA-1 or one of SHA-2
    and SHA-3."""
    return _made(
        "kmip_parameters_rsa_pss",
        number(hashing_algorithm, c_uint32, "hashing_algorithm"),
        number(salt_length, c_int32, "salt_length"),
    )


def rsa_pkcs1_v15(hashing_algorithm: int) -> CryptographicParameters:
    """RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to encrypt.
    Fails if the hash is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 or
    SHA3-512."""
    return _made(
        "kmip_parameters_rsa_pkcs1_v15", number(hashing_algorithm, c_uint32, "hashing_algorithm")
    )


def ecdsa(hashing_algorithm: int) -> CryptographicParameters:
    """ECDSA with the hash `hashing_algorithm`. Fails if it is not SHA-224, SHA-256,
    SHA-384 or SHA-512, the ones this takes."""
    return _made("kmip_parameters_ecdsa", number(hashing_algorithm, c_uint32, "hashing_algorithm"))


def hmac(hashing_algorithm: int) -> CryptographicParameters:
    """HMAC with the hash `hashing_algorithm`, for *MAC* and *MAC Verify*. Fails if it
    is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an HMAC for (224, 256, 384 and
    512 bits)."""
    return _made("kmip_parameters_hmac", number(hashing_algorithm, c_uint32, "hashing_algorithm"))


def cmac(algorithm: int) -> CryptographicParameters:
    """CMAC (NIST SP 800-38B) with the block cipher `algorithm`, AES or Triple DES, for
    *MAC* and *MAC Verify*. Fails if it is another."""
    return _made("kmip_parameters_cmac", number(algorithm, c_uint32, "algorithm"))


def ml_dsa(
    algorithm: int, context: Bytes = b"", deterministic: bool = False
) -> CryptographicParameters:
    """ML-DSA (FIPS 204) of the whole message, with `algorithm` ML-DSA-44, ML-DSA-65 or
    ML-DSA-87 (`ml_dsa_algorithm` gives it by its category). `context` is a text of the
    program that whoever verifies has to give too, of 255 bytes at most; empty is none.
    `deterministic` makes the same signature each time for the same message; false is
    what FIPS 204 prefers. Fails if the algorithm is another, or the context is longer.
    KMIP 3.0."""
    return _made(
        "kmip_parameters_ml_dsa",
        number(algorithm, c_uint32, "algorithm"),
        _bytes(context, "context"),
        flag(deterministic, "deterministic"),
    )


def hash_ml_dsa(
    algorithm: int, context: Bytes = b"", deterministic: bool = False
) -> CryptographicParameters:
    """HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message:
    `algorithm` is Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in
    `ml_dsa`. A signature of the one is not valid for the other. KMIP 3.0."""
    return _made(
        "kmip_parameters_hash_ml_dsa",
        number(algorithm, c_uint32, "algorithm"),
        _bytes(context, "context"),
        flag(deterministic, "deterministic"),
    )


def slh_dsa(
    algorithm: int, context: Bytes = b"", deterministic: bool = False
) -> CryptographicParameters:
    """SLH-DSA (FIPS 205), of the message or of its hash as `algorithm` says, one of the
    24 of KMIP (`slh_dsa_algorithm` gives it by its category). The rest is as in
    `ml_dsa`. KMIP 3.0."""
    return _made(
        "kmip_parameters_slh_dsa",
        number(algorithm, c_uint32, "algorithm"),
        _bytes(context, "context"),
        flag(deterministic, "deterministic"),
    )


def ml_kem_algorithm(category: int) -> CryptographicAlgorithm:
    """The ML-KEM (FIPS 203) of a security category of NIST: 1 is ML-KEM-512, 3
    ML-KEM-768 and 5 ML-KEM-1024. It has no other: they fail. KMIP 3.0."""
    return _algorithm("kmip_algorithm_ml_kem", number(category, c_int32, "category"))


def ml_dsa_algorithm(category: int, *, pre_hash: bool = False) -> CryptographicAlgorithm:
    """The ML-DSA (FIPS 204) of a security category: 2 is ML-DSA-44, 3 ML-DSA-65 and 5
    ML-DSA-87. It has no other: they fail. With `pre_hash`, the one that signs the hash
    of the message (Hash-ML-DSA-65-with-SHA512). KMIP 3.0."""
    return _algorithm(
        "kmip_algorithm_ml_dsa", number(category, c_int32, "category"), flag(pre_hash, "pre_hash")
    )


def slh_dsa_algorithm(
    category: int, *, shake: bool = False, fast: bool = False, pre_hash: bool = False
) -> CryptographicAlgorithm:
    """The SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other fails), made
    of SHA-2 or, with `shake`, of SHAKE. With `fast` it signs sooner and its signatures
    are longer (SLH-DSA-SHA2-128f, and not -128s). With `pre_hash`, the one that signs
    the hash of the message. KMIP 3.0."""
    return _algorithm(
        "kmip_algorithm_slh_dsa",
        number(category, c_int32, "category"),
        flag(shake, "shake"),
        flag(fast, "fast"),
        flag(pre_hash, "pre_hash"),
    )

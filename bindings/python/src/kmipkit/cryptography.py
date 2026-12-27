"""Private keys that stay in the KMS, as the package `cryptography` wants them:
install `kmipkit[cryptography]` (docs/python/platform-keys.md). From 1.3.0 on
(of the package and of the library).

What takes a private key of `cryptography` to sign (its certificates, requests,
revocation lists and PKCS#7) takes these, without knowing KMIP::

    key = private_key(pool, "id-of-the-private-key", "id-of-the-public-key")
    request = CertificateSigningRequestBuilder().subject_name(name).sign(key, SHA256())

The module `ssl` does not: it reads the key from a file. The page says what to use
then.
"""

from __future__ import annotations

import weakref
from collections.abc import Mapping
from ctypes import byref, c_size_t, c_void_p, string_at
from typing import Any, NoReturn, TypeVar

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

from . import _library
from ._convert import id_pointer
from ._core import Id
from ._life import Uncopied, received, taken
from ._values import BYTES, buffer
from .client import Pool
from .constants import (
    CryptographicAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
    PaddingMethod,
)
from .errors import ConfigurationError, InvalidResponse, check
from .item import _received_buffer, _take_buffer
from .operations import DecryptRequest
from .structures import CryptographicParameters

__all__ = ["private_key"]

_Self = TypeVar("_Self")

_SIGNS = {
    "sha256": HashingAlgorithm.SHA_256,
    "sha384": HashingAlgorithm.SHA_384,
    "sha512": HashingAlgorithm.SHA_512,
}
_DECRYPTS = {"sha1": HashingAlgorithm.SHA_1, **_SIGNS}


def private_key(pool: Pool, private_key: str | Id, public_key: str | Id) -> _RSA | _EC | _Ed25519:
    """The pair of `private_key` and `public_key` (their *Unique Identifiers*),
    as the class of `cryptography` for keys of its kind: an `RSAPrivateKey`, an
    `EllipticCurvePrivateKey` or an `Ed25519PrivateKey`. Its `private_key_id` is the
    identifier of the private one.

    It signs with RSA (PKCS#1 v1.5, and PSS with a salt as long as the hash) and
    with ECDSA (P-256, P-384 and P-521), both with SHA-256, SHA-384 or SHA-512, and
    with Ed25519. An RSA key also decrypts, with OAEP. Each is one operation of the
    KMS with a client of `pool`, and a signature is checked here with the public
    key before it is given: one that is not right raises
    `kmipkit.InvalidResponse`. What is not done with such a key, its material
    first of all, raises `kmipkit.ConfigurationError`, and nothing is sent.

    The public key is read here with one *Get*; nothing is asked of the private
    one, which the first signature shows to be of the pair. What is not a public
    key, and what is not RSA of 2048 bits or more, P-256, P-384, P-521 or Ed25519
    raise `kmipkit.ConfigurationError`.

    Many threads use one at once, and there is nothing to close but the pool. With
    a `kmipkit_c` older than 1.3.0 it raises `NotImplementedError`."""
    held = _Held(pool, private_key, public_key)
    public = serialization.load_der_public_key(held.public_key)
    if isinstance(public, rsa.RSAPublicKey):
        return _RSA(held, public)
    if isinstance(public, ec.EllipticCurvePublicKey):
        return _EC(held, public)
    assert isinstance(public, ed25519.Ed25519PublicKey)
    return _Ed25519(held, public)


def _refused(what: str) -> ConfigurationError:
    return ConfigurationError(f"KMIPKit: {what}", nothing_was_sent=True)


def _no_material() -> NoReturn:
    raise _refused("the private key stays in the KMS, and has no material here")


class _Held(Uncopied):
    """The pair (`kmip_signing_key` in C) and its pool."""

    def __init__(self, pool: Pool, private_key: str | Id, public_key: str | Id) -> None:
        if not _library.has_release("1.3.0"):
            raise NotImplementedError(
                "the kmipkit_c library has no signing keys: it needs kmipkit_c 1.3.0 or later"
            )
        lib = _library.lib()
        private = id_pointer(private_key, "private_key")
        public = id_pointer(public_key, "public_key")
        error = c_void_p()
        with received(lib.kmip_signing_key_free) as out:
            with pool.get() as client, client._life.call() as c:
                status = lib.kmip_signing_key_read(c, private, public, byref(out), byref(error))
            check(status, error)
            self._handle = taken(out)
            # At the exit the process frees it: a thread may still be signing.
            weakref.finalize(self, lib.kmip_signing_key_free, self._handle).atexit = False
        self.pool = pool
        self.private_key = private_key
        length = c_size_t()
        der = lib.kmip_signing_key_public_key(self._handle, byref(length))
        self.public_key = string_at(der, length.value)

    def sign(
        self, data: Any, algorithm: object = None, padding_method: int = 0, salt: object = None
    ) -> bytes:
        """The signature of `data`, or of the message it is the digest of if
        `algorithm` is `Prehashed`. `salt` is the PSS it has to be."""
        digested = isinstance(algorithm, utils.Prehashed)
        # It has no public name, and is what cryptography itself reads.
        hashing = getattr(algorithm, "_algorithm", None) if digested else algorithm
        known = 0
        if hashing is not None:
            known = _hash(hashing, _SIGNS, "a signature")
        if isinstance(salt, padding.PSS):
            _checked(salt, hashing)
        lib = _library.lib()
        given, length = buffer(data, "data")
        error = c_void_p()
        with _received_buffer() as out:
            with self.pool.get() as client, client._life.call() as c:
                status = lib.kmip_signing_key_sign(
                    self._handle,
                    c,
                    known,
                    padding_method,
                    digested,
                    given,
                    length,
                    byref(out),
                    byref(error),
                )
            check(status, error)
            return _take_buffer(out)


def _hash(algorithm: object, known: Mapping[str, int], what: str) -> int:
    name = algorithm.name if isinstance(algorithm, hashes.HashAlgorithm) else repr(algorithm)
    if name not in known:
        raise _refused(f"{what} with {name}: only {', '.join(known)}")
    return known[name]


def _checked(pss: padding.PSS, algorithm: Any) -> None:
    mask = pss.mgf
    if not isinstance(mask, padding.MGF1) or mask._algorithm.name != algorithm.name:
        raise _refused("the mask of PSS has to be MGF1 with the same hash")
    if pss._salt_length not in (padding.PSS.DIGEST_LENGTH, algorithm.digest_size):
        raise _refused(
            "a salt of PSS that is not as long as the hash: give padding.PSS.DIGEST_LENGTH"
        )


class _Remote:
    """What the three kinds of key have in common: there is no material."""

    _held: _Held

    @property
    def private_key_id(self) -> str | Id:
        """The *Unique Identifier* of the private key, as `private_key` was given it."""
        return self._held.private_key

    def private_bytes(self, *arguments: object, **named: object) -> NoReturn:
        """There is none."""
        _no_material()

    def private_numbers(self) -> NoReturn:
        """There are none."""
        _no_material()

    def __copy__(self: _Self) -> _Self:
        return self

    def __deepcopy__(self: _Self, memo: object) -> _Self:
        return self

    def __reduce__(self) -> NoReturn:
        _no_material()


class _RSA(_Remote, rsa.RSAPrivateKey):
    def __init__(self, held: _Held, public: rsa.RSAPublicKey) -> None:
        self._held, self._public = held, public

    @property
    def key_size(self) -> int:
        """The bits of the modulus."""
        return self._public.key_size

    def public_key(self) -> rsa.RSAPublicKey:
        """The public key."""
        return self._public

    def sign(self, data: Any, padding: object, algorithm: object) -> bytes:
        """One *Sign*. With `Prehashed` the KMS is sent the digest, which some
        servers hash again: that raises `InvalidResponse`."""
        # NoDigestInfo is newer than the oldest cryptography the extra allows.
        if algorithm is None or isinstance(algorithm, getattr(utils, "NoDigestInfo", ())):
            raise _refused("a signature of RSA without a hash")
        return self._held.sign(data, algorithm, _padding(padding), padding)

    def decrypt(self, ciphertext: Any, padding: object) -> bytes:
        """One *Decrypt*, with OAEP only: who can see whether PKCS#1 v1.5 failed
        can find what others encrypted."""
        parameters = _oaep(padding)
        if not isinstance(ciphertext, BYTES):
            raise TypeError(f"ciphertext is bytes, not {type(ciphertext).__name__}")
        with self._held.pool.get() as client:
            answer = client.send(
                DecryptRequest(
                    unique_identifier=self._held.private_key,
                    cryptographic_parameters=parameters.to_item(),
                    data=ciphertext,
                )
            )
        if answer.data is None:
            raise InvalidResponse("KMIPKit: the answer to Decrypt has no Data")
        return bytes(answer.data)


def _padding(given: object) -> int:
    if isinstance(given, padding.PSS):
        return PaddingMethod.PSS
    if isinstance(given, padding.PKCS1v15):
        return PaddingMethod.PKCS1_V1_5
    raise _refused(f"a signature of RSA with {given!r}: only PKCS1v15 and PSS")


def _oaep(given: object) -> CryptographicParameters:
    if not isinstance(given, padding.OAEP):
        raise _refused("only RSA-OAEP decrypts")
    if given._label:
        raise _refused("RSA-OAEP with a label")
    if not isinstance(given.mgf, padding.MGF1):
        raise _refused("the mask of RSA-OAEP has to be MGF1")
    return CryptographicParameters(
        padding_method=PaddingMethod.OAEP,
        hashing_algorithm=_hash(given.algorithm, _DECRYPTS, "RSA-OAEP"),
        cryptographic_algorithm=CryptographicAlgorithm.RSA,
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=_hash(given.mgf._algorithm, _DECRYPTS, "RSA-OAEP"),
    )


class _EC(_Remote, ec.EllipticCurvePrivateKey):
    def __init__(self, held: _Held, public: ec.EllipticCurvePublicKey) -> None:
        self._held, self._public = held, public

    @property
    def curve(self) -> ec.EllipticCurve:
        """The curve."""
        return self._public.curve

    @property
    def key_size(self) -> int:
        """The bits of the curve."""
        return self._public.key_size

    def public_key(self) -> ec.EllipticCurvePublicKey:
        """The public key."""
        return self._public

    def sign(self, data: Any, signature_algorithm: object) -> bytes:
        """One *Sign*; the signature is in ASN.1. `Prehashed` is as with RSA."""
        if (
            not isinstance(signature_algorithm, ec.ECDSA)
            or signature_algorithm.deterministic_signing
        ):
            raise _refused("a signature of this key with anything but ECDSA, not deterministic")
        return self._held.sign(data, signature_algorithm.algorithm)

    def exchange(self, algorithm: object, peer_public_key: object) -> NoReturn:
        """It signs only."""
        raise _refused("this key signs, and does not exchange keys")


class _Ed25519(_Remote, ed25519.Ed25519PrivateKey):
    def __init__(self, held: _Held, public: ed25519.Ed25519PublicKey) -> None:
        self._held, self._public = held, public

    def public_key(self) -> ed25519.Ed25519PublicKey:
        """The public key."""
        return self._public

    def sign(self, data: Any) -> bytes:
        """One *Sign*."""
        return self._held.sign(data)

    def private_bytes_raw(self) -> NoReturn:
        """There are none."""
        _no_material()

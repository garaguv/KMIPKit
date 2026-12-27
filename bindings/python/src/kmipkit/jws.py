"""Signing JSON Web Tokens with a private key of the KMS, and publishing its
public key as a JWK Set. From 1.3.0 on (of the package and of the library).

It is not a JWT library, and it goes with the one a program has:
docs/python/jwt.md has the algorithm to register in PyJWT. docs/jwt.md has the
change of a key, how long a JWKS may be cached and what each token costs.
"""

from __future__ import annotations

import weakref
from collections.abc import Iterable
from ctypes import byref, c_void_p
from typing import Any

from . import _library
from ._convert import id_pointer
from ._core import Id
from ._life import Uncopied, received, taken
from ._values import buffer, text
from .client import Client, _expect_client
from .errors import check
from .item import _received_buffer, _take_buffer, _take_string

__all__ = ["JwsKey", "jwk_set"]


def _lib() -> Any:
    if not _library.has_release("1.3.0"):
        raise NotImplementedError(
            "the kmipkit_c library does not sign tokens: it needs kmipkit_c 1.3.0 or later"
        )
    return _library.lib()


class JwsKey(Uncopied):
    """The public key of a pair of the KMS that signs JSON Web Tokens
    (`kmip_jws_key` in C): it says the algorithm, asks the KMS for the
    signature as JWS writes it, and is what the program publishes in its JWK
    Set.

    It does not change and is used by many threads at once; it has nothing
    secret and nothing to close. With a `kmipkit_c` older than 1.3.0, making
    one raises `NotImplementedError`.

        key = JwsKey(client, public_key)  # once, when the program starts
        signature = key.sign(client, private_key, header + b"." + claims)
        jwks = jwk_set([key])  # what /.well-known/jwks.json answers
    """

    #: The `alg` of the header of its tokens: `ES256`.
    algorithm: str
    #: The `kid` of the header of its tokens and of its JWK: the thumbprint of
    #: the public key (RFC 7638, SHA-256), which does not say how the KMS
    #: names it.
    kid: str
    #: The public key as a JSON Web Key, with `kid`, `alg` and `"use":"sig"`.
    jwk: str

    def __init__(self, client: Client, public_key: str | Id, algorithm: str | None = None) -> None:
        """Reads the public key `public_key` (its *Unique Identifier*) with
        one *Get* of `client`.

        `algorithm` is `None`, or the one wanted of the keys that have several:
        of RSA, `RS256` (what `None` is), `RS384`, `RS512`, `PS256`, `PS384` or
        `PS512`; of Ed25519 and Ed448, `EdDSA` (what `None` is) or the name of
        the key. It is a setting of the program, never what a token says.

        What is not a public key, a key JOSE has no algorithm for, one that is
        not of `algorithm`, and an RSA key of less than 2048 bits raise
        `kmipkit.ConfigurationError`."""
        lib = _lib()
        _expect_client(client)
        named = id_pointer(public_key, "public_key")
        wanted = None if algorithm is None else text(algorithm, "algorithm")
        error = c_void_p()
        with received(lib.kmip_jws_key_free) as out:
            with client._life.call() as c:
                status = lib.kmip_jws_key_read(c, named, wanted, byref(out), byref(error))
            check(status, error)
            self._handle = taken(out)
            # At the exit the process frees it: a thread may still be signing.
            weakref.finalize(self, lib.kmip_jws_key_free, self._handle).atexit = False
        self.algorithm = lib.kmip_jws_key_algorithm(self._handle).decode()
        self.kid = lib.kmip_jws_key_kid(self._handle).decode()
        self.jwk = lib.kmip_jws_key_jwk(self._handle).decode()

    def sign(
        self,
        client: Client,
        private_key: str | Id,
        signing_input: bytes | bytearray | memoryview,
    ) -> bytes:
        """The signature of a token, with one *Sign* of the private key
        `private_key` (its *Unique Identifier*), as JWS writes it before
        base64url: of ECDSA, R and S, each of the size of the curve.
        `signing_input` is the header and the claims, each in base64url, with
        a `.` between them.

        The signature is checked here with the public key before it is given:
        one that is not right raises `kmipkit.InvalidResponse` (the private key
        is of another pair, or the server signs in another way)."""
        lib = _lib()
        _expect_client(client)
        data, length = buffer(signing_input, "signing_input")
        named = id_pointer(private_key, "private_key")
        error = c_void_p()
        with _received_buffer() as out:
            with client._life.call() as c:
                status = lib.kmip_jws_key_sign(
                    self._handle, c, named, data, length, byref(out), byref(error)
                )
            check(status, error)
            return _take_buffer(out)


def jwk_set(keys: Iterable[JwsKey]) -> str:
    """The JWK Set (RFC 7517), `{"keys":[...]}`, a program answers with at the
    address its verifiers read: the key that signs, the one that will and
    those whose tokens have not expired. The same one twice is there once. It
    has public keys only."""
    lib = _lib()
    held = list(keys)
    for key in held:
        if not isinstance(key, JwsKey):
            raise TypeError(f"expected a JwsKey, not {type(key).__name__}")
    handles = (c_void_p * len(held))(*[key._handle for key in held])
    error = c_void_p()
    with received(lib.kmip_string_free) as out:
        check(lib.kmip_jws_jwk_set(handles, len(held), byref(out), byref(error)), error)
        made = _take_string(taken(out))
    assert made is not None
    return made

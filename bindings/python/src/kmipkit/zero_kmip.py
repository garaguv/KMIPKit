"""Level-1 Zero-KMIP shortcuts backed by the shared Rust/C ABI core.

Provides all cryptographic parameter presets (1.1), PQC/NIST/SLH-DSA selectors
(1.6.2), and one-call Zero-KMIP workflows (AEAD encrypt/decrypt, KEM
encapsulate/decapsulate, PQC seal/open, random bytes, PEM/raw extraction,
get-or-create, and purge-and-obliterate) without manual TTLV `Item` handling.
"""

from __future__ import annotations

from ctypes import byref, c_bool, c_uint32, c_void_p, sizeof, string_at
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import _convert, _ffi, _library
from ._core import Bytes, Id
from .constants import CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, KemAlgorithm
from .errors import check
from .item import Item
from .structures import CryptographicParameters

if TYPE_CHECKING:
    from .client import Client


def _lib() -> object:
    return _library.lib()


def _take_buffer(buf: _ffi.kmip_buffer) -> bytes:
    try:
        if not buf.data or buf.len == 0:
            return b""
        return string_at(buf.data, buf.len)
    finally:
        _lib().kmip_buffer_free(byref(buf))


def _new_buffer() -> _ffi.kmip_buffer:
    buf = _ffi.kmip_buffer()
    buf.size = sizeof(_ffi.kmip_buffer)
    return buf


def _take_params(status: int, out: c_void_p, error: c_void_p) -> CryptographicParameters:
    check(status, error)
    item = Item._own(out.value)
    return CryptographicParameters.from_item(item)


class CryptoPresets:
    """Level-1 cryptographic parameter presets (Roadmap section 1.1)."""

    @staticmethod
    def aes_gcm() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(_lib().kmip_params_aes_gcm(byref(out), byref(err)), out, err)

    @staticmethod
    def aes_gcm_for_decrypt() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_aes_gcm_for_decrypt(byref(out), byref(err)), out, err
        )

    @staticmethod
    def aes_ccm(iv_bits: int, tag_bytes: int) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_aes_ccm(iv_bits, tag_bytes, byref(out), byref(err)), out, err
        )

    @staticmethod
    def aes_cbc_pkcs5(for_encrypt: bool = True) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_aes_cbc_pkcs5(for_encrypt, byref(out), byref(err)), out, err
        )

    @staticmethod
    def aes_ctr(counter_length: int, initial_counter_value: int) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_aes_ctr(
                counter_length, initial_counter_value, byref(out), byref(err)
            ),
            out,
            err,
        )

    @staticmethod
    def aes_xts() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(_lib().kmip_params_aes_xts(byref(out), byref(err)), out, err)

    @staticmethod
    def aes_kw(padded: bool = False) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(_lib().kmip_params_aes_kw(padded, byref(out), byref(err)), out, err)

    @staticmethod
    def chacha20_poly1305(random_iv: bool = True) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_chacha20_poly1305(random_iv, byref(out), byref(err)), out, err
        )

    @staticmethod
    def rsa_oaep(hashing_algorithm: int = HashingAlgorithm.SHA_256) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_rsa_oaep(int(hashing_algorithm), byref(out), byref(err)), out, err
        )

    @staticmethod
    def rsa_pss(
        hashing_algorithm: int = HashingAlgorithm.SHA_256, salt_length: int = 32
    ) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_rsa_pss(
                int(hashing_algorithm), salt_length, byref(out), byref(err)
            ),
            out,
            err,
        )

    @staticmethod
    def rsa_pkcs1_v15(
        hashing_algorithm: int = HashingAlgorithm.SHA_256,
    ) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_rsa_pkcs1_v15(int(hashing_algorithm), byref(out), byref(err)),
            out,
            err,
        )

    @staticmethod
    def ecdsa(hashing_algorithm: int = HashingAlgorithm.SHA_256) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_ecdsa(int(hashing_algorithm), byref(out), byref(err)), out, err
        )

    @staticmethod
    def ed25519() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(_lib().kmip_params_eddsa(False, byref(out), byref(err)), out, err)

    @staticmethod
    def ed448() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(_lib().kmip_params_eddsa(True, byref(out), byref(err)), out, err)

    @staticmethod
    def hmac(hashing_algorithm: int = HashingAlgorithm.SHA_256) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_hmac(int(hashing_algorithm), byref(out), byref(err)), out, err
        )

    @staticmethod
    def cmac(cipher: int = CryptographicAlgorithm.AES) -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_cmac(int(cipher), byref(out), byref(err)), out, err
        )

    @staticmethod
    def ml_kem() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_kem(int(KemAlgorithm.MLKEM), byref(out), byref(err)), out, err
        )

    @staticmethod
    def dh_kem() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_kem(int(KemAlgorithm.DHKEM), byref(out), byref(err)), out, err
        )

    @staticmethod
    def rsa_sve() -> CryptographicParameters:
        out, err = c_void_p(), c_void_p()
        return _take_params(
            _lib().kmip_params_kem(int(KemAlgorithm.RSASVE), byref(out), byref(err)), out, err
        )


def slh_dsa_algorithm(
    *, shake: bool = False, category: int = 3, fast: bool = True, prehash: bool = False
) -> CryptographicAlgorithm:
    """Resolves any of the 24 FIPS 205 SLH-DSA parameter sets in KMIP 3.0."""
    out, err = c_uint32(), c_void_p()
    status = _lib().kmip_slh_dsa_algorithm(shake, category, fast, prehash, byref(out), byref(err))
    check(status, err)
    return CryptographicAlgorithm(out.value)


def ml_kem_for_nist_category(category: int) -> CryptographicAlgorithm:
    """Maps NIST category 1, 3, or 5 to ML-KEM-512, 768, or 1024."""
    out, err = c_uint32(), c_void_p()
    check(_lib().kmip_ml_kem_for_nist_category(category, byref(out), byref(err)), err)
    return CryptographicAlgorithm(out.value)


def ml_dsa_for_nist_category(category: int) -> CryptographicAlgorithm:
    """Maps NIST category 2, 3, or 5 to ML-DSA-44, 65, or 87."""
    out, err = c_uint32(), c_void_p()
    check(_lib().kmip_ml_dsa_for_nist_category(category, byref(out), byref(err)), err)
    return CryptographicAlgorithm(out.value)


@dataclass(frozen=True)
class AeadCiphertext:
    """AEAD ciphertext bundled with its IV/nonce and authentication tag."""

    ciphertext: bytes
    iv: bytes
    tag: bytes


@dataclass(frozen=True)
class GetOrCreateResult:
    """Outcome of `ZeroKmip.get_or_create_aes_key`."""

    unique_identifier: str
    created: bool


class ZeroKmip:
    """Level-1 one-call Zero-KMIP facade over a `Client`."""

    def __init__(self, client: Client) -> None:
        self._client = client

    def encrypt_aes_gcm(
        self, key_id: str | Id, plaintext: Bytes, aad: Bytes | None = None
    ) -> AeadCiphertext:
        keep = _convert.Keep()
        ct, iv, tag = _new_buffer(), _new_buffer(), _new_buffer()
        err = c_void_p()
        try:
            cid = _convert.id_pointer(key_id, "key_id")
            pt_c = keep.data(plaintext, True, "plaintext")
            aad_c = keep.data(aad, False, "aad") if aad is not None else _ffi.kmip_bytes()
            with self._client._life.call() as handle:
                status = _lib().kmip_client_encrypt_aes_gcm(
                    handle, cid, pt_c, aad_c, byref(ct), byref(iv), byref(tag), byref(err)
                )
            check(status, err)
            return AeadCiphertext(_take_buffer(ct), _take_buffer(iv), _take_buffer(tag))
        finally:
            keep.wipe()

    def decrypt_aes_gcm(
        self, key_id: str | Id, encrypted: AeadCiphertext, aad: Bytes | None = None
    ) -> bytes:
        keep = _convert.Keep()
        pt = _new_buffer()
        err = c_void_p()
        try:
            cid = _convert.id_pointer(key_id, "key_id")
            ct_c = keep.data(encrypted.ciphertext, False, "ciphertext")
            iv_c = keep.data(encrypted.iv, False, "iv")
            tag_c = keep.data(encrypted.tag, False, "tag")
            aad_c = keep.data(aad, False, "aad") if aad is not None else _ffi.kmip_bytes()
            with self._client._life.call() as handle:
                status = _lib().kmip_client_decrypt_aes_gcm(
                    handle, cid, ct_c, iv_c, tag_c, aad_c, byref(pt), byref(err)
                )
            check(status, err)
            return _take_buffer(pt)
        finally:
            keep.wipe()

    def seal_pqc(self, public_key_id: str | Id, plaintext: Bytes, aad: Bytes = b"") -> bytes:
        keep = _convert.Keep()
        bundle = _new_buffer()
        err = c_void_p()
        try:
            cid = _convert.id_pointer(public_key_id, "public_key_id")
            pt_c = keep.data(plaintext, True, "plaintext")
            aad_c = keep.data(aad, False, "aad")
            with self._client._life.call() as handle:
                status = _lib().kmip_client_seal_pqc(
                    handle, cid, pt_c, aad_c, byref(bundle), byref(err)
                )
            check(status, err)
            return _take_buffer(bundle)
        finally:
            keep.wipe()

    def open_pqc(self, private_key_id: str | Id, bundle: Bytes, aad: Bytes = b"") -> bytes:
        keep = _convert.Keep()
        pt = _new_buffer()
        err = c_void_p()
        try:
            cid = _convert.id_pointer(private_key_id, "private_key_id")
            b_c = keep.data(bundle, False, "bundle")
            aad_c = keep.data(aad, False, "aad")
            with self._client._life.call() as handle:
                status = _lib().kmip_client_open_pqc(
                    handle, cid, b_c, aad_c, byref(pt), byref(err)
                )
            check(status, err)
            return _take_buffer(pt)
        finally:
            keep.wipe()

    def random_bytes(self, length: int) -> bytes:
        out = _new_buffer()
        err = c_void_p()
        with self._client._life.call() as handle:
            status = _lib().kmip_client_random_bytes(handle, length, byref(out), byref(err))
        check(status, err)
        return _take_buffer(out)

    def get_public_key_pem(self, key_id: str | Id) -> str:
        out = _new_buffer()
        err = c_void_p()
        cid = _convert.id_pointer(key_id, "key_id")
        with self._client._life.call() as handle:
            status = _lib().kmip_client_get_public_key_pem(handle, cid, byref(out), byref(err))
        check(status, err)
        return _take_buffer(out).decode("utf-8")

    def get_certificate_pem(self, cert_id: str | Id) -> str:
        out = _new_buffer()
        err = c_void_p()
        cid = _convert.id_pointer(cert_id, "cert_id")
        with self._client._life.call() as handle:
            status = _lib().kmip_client_get_certificate_pem(handle, cid, byref(out), byref(err))
        check(status, err)
        return _take_buffer(out).decode("utf-8")

    def get_raw_symmetric_key(self, key_id: str | Id) -> bytes:
        out = _new_buffer()
        err = c_void_p()
        cid = _convert.id_pointer(key_id, "key_id")
        with self._client._life.call() as handle:
            status = _lib().kmip_client_get_raw_symmetric_key(handle, cid, byref(out), byref(err))
        check(status, err)
        return _take_buffer(out)

    def get_private_key_pkcs8_pem(self, key_id: str | Id) -> str:
        out = _new_buffer()
        err = c_void_p()
        cid = _convert.id_pointer(key_id, "key_id")
        with self._client._life.call() as handle:
            status = _lib().kmip_client_get_private_key_pkcs8_pem(
                handle, cid, byref(out), byref(err)
            )
        check(status, err)
        return _take_buffer(out).decode("utf-8")

    def get_or_create_aes_key(
        self,
        name: str,
        bits: int = 256,
        usage: int = int(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT),
    ) -> GetOrCreateResult:
        keep = _convert.Keep()
        out = _new_buffer()
        created = c_bool()
        err = c_void_p()
        try:
            cname = keep.text(name, "name")
            with self._client._life.call() as handle:
                status = _lib().kmip_client_get_or_create_aes_key(
                    handle, cname, bits, int(usage), byref(out), byref(created), byref(err)
                )
            check(status, err)
            return GetOrCreateResult(_take_buffer(out).decode("utf-8"), bool(created.value))
        finally:
            keep.wipe()

    def purge_and_obliterate(self, key_id: str | Id) -> None:
        err = c_void_p()
        cid = _convert.id_pointer(key_id, "key_id")
        with self._client._life.call() as handle:
            status = _lib().kmip_client_purge_and_obliterate(handle, cid, byref(err))
        check(status, err)


__all__ = [
    "AeadCiphertext",
    "CryptoPresets",
    "GetOrCreateResult",
    "ZeroKmip",
    "ml_dsa_for_nist_category",
    "ml_kem_for_nist_category",
    "slh_dsa_algorithm",
]

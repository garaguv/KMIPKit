"""Cryptography done on this side, to compare with what the server computes:
a round trip through the server alone does not show that both ends mean the
same algorithm.

The counterpart of verifications/runners/c/local.c and verifications/runners/rust/src/local.rs,
function by function, with the `cryptography` package (OpenSSL underneath)
and the standard library. Every function that computes something returns its
result, or None if it could not; the caller wraps the call in `ok()`, which
turns "it could not" into the failure of the check:

    mac = local.ok(s, local.cmac(key, data))
    if mac is None:
        return False

Keys are the key objects of `cryptography`; ciphers are named as OpenSSL
names them ("aes-256-gcm", "aes-128-cbc", "chacha20-poly1305",
"des-ede3-cbc"...).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac as std_hmac
import ipaddress
import warnings
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import cmac as crypto_cmac
from cryptography.hazmat.primitives import hashes, keywrap, serialization
from cryptography.hazmat.primitives import padding as block_padding
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID
from kmipkit.constants import HashingAlgorithm

from .harness import Session

_T = TypeVar("_T")

# KMIP defines algorithms `cryptography` deprecates (DSA, 3DES...): the
# battery has to try them all the same.
warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

# Why the last computation could not be done, for ok().
_last_error = "no error was recorded"

PrivateKey = Any
PublicKey = Any


def _failed(error: BaseException | str) -> None:
    global _last_error
    _last_error = error if isinstance(error, str) else f"{type(error).__name__}: {error}"


def ok(s: Session, result: _T | None) -> _T | None:
    """Turns a failure on this side into the failure of the check: returns
    `result`, recording why not if it is None."""
    global _last_error
    if result is None:
        s.fail_wrong(f"the local OpenSSL computation failed: {_last_error}")
    _last_error = "no error was recorded"
    return result


# ---- Digests and MACs ---------------------------------------------------------

# The hashlib name of a KMIP hashing algorithm.
_DIGESTS = {
    HashingAlgorithm.MD5: "md5",
    HashingAlgorithm.SHA_1: "sha1",
    HashingAlgorithm.SHA_224: "sha224",
    HashingAlgorithm.SHA_256: "sha256",
    HashingAlgorithm.SHA_384: "sha384",
    HashingAlgorithm.SHA_512: "sha512",
    HashingAlgorithm.SHA_512_224: "sha512_224",
    HashingAlgorithm.SHA_512_256: "sha512_256",
    HashingAlgorithm.SHA3_224: "sha3_224",
    HashingAlgorithm.SHA3_256: "sha3_256",
    HashingAlgorithm.SHA3_384: "sha3_384",
    HashingAlgorithm.SHA3_512: "sha3_512",
    HashingAlgorithm.RIPEMD_160: "ripemd160",
}

# The same for `cryptography`.
_HASHES: dict[int, type[hashes.HashAlgorithm]] = {
    HashingAlgorithm.MD5: hashes.MD5,
    HashingAlgorithm.SHA_1: hashes.SHA1,
    HashingAlgorithm.SHA_224: hashes.SHA224,
    HashingAlgorithm.SHA_256: hashes.SHA256,
    HashingAlgorithm.SHA_384: hashes.SHA384,
    HashingAlgorithm.SHA_512: hashes.SHA512,
    HashingAlgorithm.SHA_512_224: hashes.SHA512_224,
    HashingAlgorithm.SHA_512_256: hashes.SHA512_256,
    HashingAlgorithm.SHA3_224: hashes.SHA3_224,
    HashingAlgorithm.SHA3_256: hashes.SHA3_256,
    HashingAlgorithm.SHA3_384: hashes.SHA3_384,
    HashingAlgorithm.SHA3_512: hashes.SHA3_512,
}


def digest_name(hashing_algorithm: int) -> str | None:
    """The digest for a KMIP hashing algorithm, or None if this side does
    not have it."""
    name: str | None = _DIGESTS.get(hashing_algorithm)  # type: ignore[call-overload]
    if name is None:
        return None
    try:
        hashlib.new(name)
    except ValueError:
        return None
    return name


def hash_of(hashing_algorithm: int) -> hashes.HashAlgorithm | None:
    """The `cryptography` hash for a KMIP hashing algorithm, or None."""
    found = _HASHES.get(hashing_algorithm)
    return found() if found is not None else None


def hashed(hashing_algorithm: int, data: bytes) -> bytes | None:
    """The digest of `data`."""
    name = digest_name(hashing_algorithm)
    if name is None:
        _failed(f"no digest for hashing algorithm {hashing_algorithm}")
        return None
    return hashlib.new(name, data).digest()


def hmac(hashing_algorithm: int, key: bytes, data: bytes) -> bytes | None:
    """HMAC of `data`."""
    name = digest_name(hashing_algorithm)
    if name is None:
        _failed(f"no digest for hashing algorithm {hashing_algorithm}")
        return None
    return std_hmac.new(key, data, name).digest()


def cmac(key: bytes, data: bytes) -> bytes | None:
    """AES-CMAC of `data`."""
    try:
        mac = crypto_cmac.CMAC(algorithms.AES(key))
        mac.update(data)
        return mac.finalize()
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


# ---- Ciphers ---------------------------------------------------------------------


def _key_length(cipher: str) -> int:
    if cipher.startswith("aes-"):
        bits = int(cipher.split("-")[1])
        return bits // 4 if cipher.endswith("-xts") else bits // 8
    return 24 if cipher.startswith("des-ede3") else 32


def _cipher(cipher: str, key: bytes, iv: bytes | None) -> tuple[Any, int]:
    """The `cryptography` cipher for an OpenSSL name, and its block size in
    bits (0 for a stream)."""
    if cipher.startswith("aes-"):
        mode = cipher.split("-", 2)[2]
        made: Any
        if mode == "ecb":
            made = modes.ECB()
        elif mode == "cbc":
            made = modes.CBC(iv or b"")
        elif mode == "ctr":
            made = modes.CTR(iv or b"")
        elif mode in ("cfb", "cfb128"):
            made = modes.CFB(iv or b"")
        elif mode == "ofb":
            made = modes.OFB(iv or b"")
        elif mode == "xts":
            made = modes.XTS(iv or b"")
        else:
            raise ValueError(f"no cipher {cipher}")
        block = 128 if mode in ("ecb", "cbc") else 0
        return Cipher(algorithms.AES(key), made), block
    if cipher == "chacha20":
        return Cipher(algorithms.ChaCha20(key, iv or b""), None), 0
    if cipher == "des-ede3-cbc":
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

        # Weak on purpose: the check of a server's 3DES-CBC (a KMIP
        # algorithm) compares with this. SonarCloud S5542, S5547.
        return Cipher(TripleDES(key), modes.CBC(iv or b"")), 64  # NOSONAR
    raise ValueError(f"no cipher {cipher}")


def crypt(
    cipher: str, encrypt: bool, key: bytes, iv: bytes | None, data: bytes, padding: bool
) -> bytes | None:
    """Encrypts or decrypts with a cipher that has no tag. `iv` is None if the
    cipher has none; `padding` is PKCS#5."""
    try:
        if len(key) != _key_length(cipher):
            raise ValueError(f"{cipher} takes a key of {_key_length(cipher)} bytes")
        made, block = _cipher(cipher, key, iv)
        use_padding = padding and block != 0
        if encrypt:
            if use_padding:
                padder = block_padding.PKCS7(block).padder()
                data = padder.update(data) + padder.finalize()
            context = made.encryptor()
            return bytes(context.update(data) + context.finalize())
        context = made.decryptor()
        plain = bytes(context.update(data) + context.finalize())
        if use_padding:
            unpadder = block_padding.PKCS7(block).unpadder()
            plain = unpadder.update(plain) + unpadder.finalize()
        return plain
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def open_aead(
    cipher: str, key: bytes, iv: bytes, aad: bytes, ciphertext: bytes, tag: bytes
) -> bytes | None:
    """Decrypts with an AEAD cipher; None if the tag does not match."""
    try:
        if cipher.endswith("-gcm"):
            context = Cipher(
                algorithms.AES(key), modes.GCM(iv, tag, min_tag_length=len(tag))
            ).decryptor()
            if aad:
                context.authenticate_additional_data(aad)
            return bytes(context.update(ciphertext) + context.finalize())
        if cipher.endswith("-ccm"):
            return AESCCM(key, tag_length=len(tag)).decrypt(iv, ciphertext + tag, aad or None)
        if cipher == "chacha20-poly1305":
            return ChaCha20Poly1305(key).decrypt(iv, ciphertext + tag, aad or None)
        raise ValueError(f"no AEAD cipher {cipher}")
    except Exception as error:  # noqa: BLE001 - InvalidTag and the rest: it could not
        _failed(error)
        return None


def seal(
    cipher: str, key: bytes, iv: bytes, aad: bytes, plaintext: bytes
) -> tuple[bytes, bytes] | None:
    """Encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag."""
    try:
        if cipher.endswith("-gcm"):
            context = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
            if aad:
                context.authenticate_additional_data(aad)
            ciphertext = context.update(plaintext) + context.finalize()
            return bytes(ciphertext), bytes(context.tag)
        if cipher.endswith("-ccm"):
            sealed = AESCCM(key, tag_length=16).encrypt(iv, plaintext, aad or None)
        elif cipher == "chacha20-poly1305":
            sealed = ChaCha20Poly1305(key).encrypt(iv, plaintext, aad or None)
        else:
            raise ValueError(f"no AEAD cipher {cipher}")
        return sealed[:-16], sealed[-16:]
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def aes_gcm(key: bytes) -> str:
    """The AES-GCM cipher for a key of this length."""
    return {16: "aes-128-gcm", 24: "aes-192-gcm"}.get(len(key), "aes-256-gcm")


def aes_unwrap(kek: bytes, wrapped: bytes, padded: bool) -> bytes | None:
    """Unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649)."""
    try:
        if padded:
            return keywrap.aes_key_unwrap_with_padding(kek, wrapped)
        return keywrap.aes_key_unwrap(kek, wrapped)
    except Exception as error:  # noqa: BLE001 - InvalidUnwrap and the rest
        _failed(error)
        return None


def aes_wrap(kek: bytes, key: bytes, padded: bool) -> bytes | None:
    """Wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649)."""
    try:
        if padded:
            return keywrap.aes_key_wrap_with_padding(kek, key)
        return keywrap.aes_key_wrap(kek, key)
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


# ---- Derivation -----------------------------------------------------------------


def pbkdf2(
    hashing_algorithm: int, password: bytes, salt: bytes, iterations: int, length: int
) -> bytes | None:
    """PBKDF2 with HMAC."""
    name = digest_name(hashing_algorithm)
    if name is None:
        _failed(f"no digest for hashing algorithm {hashing_algorithm}")
        return None
    return hashlib.pbkdf2_hmac(name, password, salt, iterations, length)


def hkdf(hashing_algorithm: int, key: bytes, salt: bytes, info: bytes, length: int) -> bytes | None:
    """HKDF (extract and expand)."""
    algorithm: hashes.HashAlgorithm = {
        # Weak on purpose: the check of a server's HKDF with SHA-1 (a KMIP
        # hashing algorithm) compares with this. SonarCloud S4790.
        HashingAlgorithm.SHA_1: hashes.SHA1(),  # NOSONAR
        HashingAlgorithm.SHA_384: hashes.SHA384(),
        HashingAlgorithm.SHA_512: hashes.SHA512(),
    }.get(hashing_algorithm, hashes.SHA256())  # type: ignore[call-overload]
    try:
        return HKDF(algorithm, length, salt or None, info or None).derive(key)
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


# ---- Keys made once for the whole run ---------------------------------------------

_run_keys: dict[str, Any] = {}


class Curve(Enum):
    """The curves a key pair of the run can be on: OpenSSL's short names."""

    P256 = "prime256v1"
    P384 = "secp384r1"
    P521 = "secp521r1"
    K256 = "secp256k1"
    P192 = "prime192v1"
    P224 = "secp224r1"
    BRAINPOOL_P256 = "brainpoolP256r1"

    def curve(self) -> ec.EllipticCurve:
        factory: Any = {
            Curve.P256: ec.SECP256R1,
            Curve.P384: ec.SECP384R1,
            Curve.P521: ec.SECP521R1,
            Curve.K256: ec.SECP256K1,
            Curve.P192: ec.SECP192R1,
            Curve.P224: ec.SECP224R1,
            Curve.BRAINPOOL_P256: ec.BrainpoolP256R1,
        }[self]
        made: ec.EllipticCurve = factory()
        return made


def rsa_key() -> rsa.RSAPrivateKey:
    """The RSA key pair of the run (2048 bits)."""
    if "rsa" not in _run_keys:
        _run_keys["rsa"] = rsa.generate_private_key(65537, 2048)
    key: rsa.RSAPrivateKey = _run_keys["rsa"]
    return key


def ec_key(curve: Curve) -> ec.EllipticCurvePrivateKey:
    """The EC key pair of the run on `curve`."""
    name = f"ec-{curve.value}"
    if name not in _run_keys:
        _run_keys[name] = ec.generate_private_key(curve.curve())
    key: ec.EllipticCurvePrivateKey = _run_keys[name]
    return key


def dsa_key() -> dsa.DSAPrivateKey:
    """The DSA key pair of the run (2048 bits)."""
    if "dsa" not in _run_keys:
        # 2048 is the key size; SonarCloud S4426 reads the first argument as
        # an RSA public exponent.
        _run_keys["dsa"] = dsa.generate_private_key(key_size=2048)  # NOSONAR
    key: dsa.DSAPrivateKey = _run_keys["dsa"]
    return key


def public_of(key: PrivateKey | PublicKey) -> PublicKey:
    """The public key of a private key; a public key as it is."""
    return key.public_key() if hasattr(key, "public_key") else key


def ec_point(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes | None:
    """The uncompressed point of an EC public key."""
    try:
        return bytes(
            public_of(key).public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        )
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def ec_public(curve: Curve, point: bytes) -> ec.EllipticCurvePublicKey | None:
    """An EC public key from its curve and point; None if it cannot be made."""
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(curve.curve(), point)
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def rsa_public(modulus: bytes, exponent: bytes) -> rsa.RSAPublicKey | None:
    """An RSA public key from its modulus and exponent."""
    try:
        return rsa.RSAPublicNumbers(
            int.from_bytes(exponent, "big"), int.from_bytes(modulus, "big")
        ).public_key()
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def first_tag(der: bytes, version: int) -> int | None:
    """The tag of what comes first inside the SEQUENCE a key in DER is, after
    `version` bytes: what tells one structure of a key from another, which
    the readers of `cryptography` take all alike."""
    inside = 2 + (der[1] & 0x7F if len(der) > 1 and der[1] & 0x80 else 0) + version
    return der[inside] if len(der) > inside else None


def public_key_from_der(der: bytes) -> PublicKey | None:
    """A public key from its SubjectPublicKeyInfo in DER."""
    try:
        # `cryptography` takes a PKCS#1 RSAPublicKey here too.
        if first_tag(der, 0) != 0x30:
            raise ValueError("it is not a SubjectPublicKeyInfo")
        return serialization.load_der_public_key(der)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        _failed(error)
        return None


def read_public_key(s: Session, der: bytes) -> PublicKey | None:
    """The key in a SubjectPublicKeyInfo of the server, or the failure of the
    check."""
    global _last_error
    key = public_key_from_der(der)
    if key is None:
        s.fail_wrong(f"OpenSSL cannot read the public key: {_last_error}")
        _last_error = "no error was recorded"
    return key


def public_key_to_der(key: PrivateKey | PublicKey) -> bytes | None:
    """The SubjectPublicKeyInfo of a key, in DER."""
    try:
        return bytes(
            public_of(key).public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def private_key_to_pkcs8(key: PrivateKey) -> bytes | None:
    """The PKCS#8 PrivateKeyInfo of a key, in DER, not encrypted."""
    try:
        return bytes(
            key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def _number_bytes(number: int) -> bytes:
    """Big endian, as OpenSSL writes a number: no sign byte, zero is empty."""
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


def key_number(key: PrivateKey | PublicKey, parameter: str) -> bytes | None:
    """The value of a number of a key, big endian, as OpenSSL writes it.
    `parameter` is OpenSSL's name: "n", "e", "d", "rsa-factor1",
    "rsa-factor2", "rsa-exponent1", "rsa-exponent2", "rsa-coefficient1"
    (RSA); "p", "q", "g", "pub", "priv" (DSA); "priv" (EC)."""
    try:
        if isinstance(key, rsa.RSAPrivateKey | rsa.RSAPublicKey):
            public = public_of(key).public_numbers()
            if parameter == "n":
                return _number_bytes(public.n)
            if parameter == "e":
                return _number_bytes(public.e)
            private = key.private_numbers()  # type: ignore[union-attr]
            value = {
                "d": private.d,
                "rsa-factor1": private.p,
                "rsa-factor2": private.q,
                "rsa-exponent1": private.dmp1,
                "rsa-exponent2": private.dmq1,
                "rsa-coefficient1": private.iqmp,
            }[parameter]
            return _number_bytes(value)
        if isinstance(key, dsa.DSAPrivateKey | dsa.DSAPublicKey):
            public_dsa = public_of(key).public_numbers()
            parameters = public_dsa.parameter_numbers
            if parameter in ("p", "q", "g"):
                return _number_bytes(getattr(parameters, parameter))
            if parameter == "pub":
                return _number_bytes(public_dsa.y)
            return _number_bytes(key.private_numbers().x)  # type: ignore[union-attr]
        if isinstance(key, ec.EllipticCurvePrivateKey) and parameter == "priv":
            return _number_bytes(key.private_numbers().private_value)
    except (AttributeError, KeyError, ValueError) as error:
        _failed(error)
        return None
    _failed(f"the key has no {parameter}")
    return None


# ---- Signatures and RSA encryption ----------------------------------------------


class RsaScheme(Enum):
    """How an RSA signature is padded."""

    NONE = 0  # the key is not RSA
    PKCS1 = 1
    PSS = 2


def _hash_or_default(hashing_algorithm: int) -> hashes.HashAlgorithm:
    # No hash given: what OpenSSL uses by default for RSA, ECDSA and DSA.
    return hash_of(hashing_algorithm) or hashes.SHA256()


def verify(
    key: PrivateKey | PublicKey,
    hashing_algorithm: int,
    scheme: RsaScheme,
    data: bytes,
    signature: bytes,
    mask: int = 0,
) -> bool | None:
    """Whether `signature` is good for `data` hashed with `hashing_algorithm`
    (0: none, as EdDSA wants). For ECDSA the signature is DER. `mask` is the
    hash of the mask of PSS (0: that of the message). None if this side could
    not tell."""
    public = public_of(key)
    try:
        if hashing_algorithm != 0 and hash_of(hashing_algorithm) is None:
            raise ValueError(f"no digest for hashing algorithm {hashing_algorithm}")
        try:
            if isinstance(public, rsa.RSAPublicKey):
                digest = _hash_or_default(hashing_algorithm)
                padding: Any = (
                    rsa_padding.PSS(rsa_padding.MGF1(hash_of(mask) or digest), rsa_padding.PSS.AUTO)
                    if scheme is RsaScheme.PSS
                    else rsa_padding.PKCS1v15()
                )
                public.verify(signature, data, padding, digest)
            elif isinstance(public, ec.EllipticCurvePublicKey):
                public.verify(signature, data, ec.ECDSA(_hash_or_default(hashing_algorithm)))
            elif isinstance(public, dsa.DSAPublicKey):
                public.verify(signature, data, _hash_or_default(hashing_algorithm))
            elif isinstance(public, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
                public.verify(signature, data)
            else:
                raise TypeError("a key this side cannot verify with")
        except InvalidSignature:
            # A signature that does not verify is an answer, not a failure.
            return False
        return True
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def sign(
    key: PrivateKey, hashing_algorithm: int, scheme: RsaScheme, data: bytes, mask: int = 0
) -> bytes | None:
    """Signs `data` hashed with `hashing_algorithm` (0: none), with `mask` as in
    `verify`."""
    try:
        if hashing_algorithm != 0 and hash_of(hashing_algorithm) is None:
            raise ValueError(f"no digest for hashing algorithm {hashing_algorithm}")
        if isinstance(key, rsa.RSAPrivateKey):
            digest = _hash_or_default(hashing_algorithm)
            padding: Any = (
                rsa_padding.PSS(
                    rsa_padding.MGF1(hash_of(mask) or digest), rsa_padding.PSS.DIGEST_LENGTH
                )
                if scheme is RsaScheme.PSS
                else rsa_padding.PKCS1v15()
            )
            return key.sign(data, padding, digest)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return key.sign(data, ec.ECDSA(_hash_or_default(hashing_algorithm)))
        if isinstance(key, dsa.DSAPrivateKey):
            return key.sign(data, _hash_or_default(hashing_algorithm))
        if isinstance(key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
            return key.sign(data)
        raise TypeError("a key this side cannot sign with")
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def _rsa_padding(hashing_algorithm: int, mask: int) -> Any:
    digest = hash_of(hashing_algorithm) if hashing_algorithm != 0 else None
    if hashing_algorithm != 0 and digest is None:
        raise ValueError(f"no digest for hashing algorithm {hashing_algorithm}")
    if digest is not None:
        return rsa_padding.OAEP(rsa_padding.MGF1(hash_of(mask) or digest), digest, None)
    return rsa_padding.PKCS1v15()


def rsa_encrypt(
    key: PrivateKey | PublicKey, hashing_algorithm: int, data: bytes, mask: int = 0
) -> bytes | None:
    """RSA encryption with OAEP (`hashing_algorithm` given, that of the mask too
    unless `mask` says another) or PKCS#1 v1.5 (0)."""
    try:
        return bytes(public_of(key).encrypt(data, _rsa_padding(hashing_algorithm, mask)))
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def rsa_decrypt(
    key: PrivateKey, hashing_algorithm: int, data: bytes, mask: int = 0
) -> bytes | None:
    """RSA decryption, padded as in `rsa_encrypt`."""
    try:
        return bytes(key.decrypt(data, _rsa_padding(hashing_algorithm, mask)))
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


# ---- Certificates ------------------------------------------------------------


def _subject(common_name: str) -> x509.Name:
    """C=ES, O=KMIPKit interoperability, CN=<common name>."""
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KMIPKit interoperability"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _signing_hash(key: PrivateKey) -> hashes.SHA256 | None:
    if isinstance(key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey):
        return None
    return hashes.SHA256()


def _self_signed(key: PrivateKey, common_name: str) -> x509.Certificate:
    """A self-signed certificate for `key`, valid for 30 days from now."""
    name = _subject(common_name)
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_of(key))
        .serial_number(0x12345678)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, _signing_hash(key))
    )


def certificate(key: PrivateKey, common_name: str) -> bytes | None:
    """A self-signed X.509 certificate for `key`, DER encoded."""
    try:
        return _self_signed(key, common_name).public_bytes(serialization.Encoding.DER)
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def certificate_request(key: PrivateKey, common_name: str) -> bytes | None:
    """A PKCS#10 certificate request for `key`, DER encoded."""
    try:
        request = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(_subject(common_name))
            .sign(key, _signing_hash(key))
        )
        return request.public_bytes(serialization.Encoding.DER)
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def of_this_machine() -> tuple[bytes, bytes]:
    """A certificate of this machine alone (`127.0.0.1`) and its key, in PEM: its
    own authority, for a server and a client that this program starts."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = _subject("127.0.0.1")
    address = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    certificate_ = (
        _for_a_day(key.public_key(), name)
        .subject_name(name)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(address, critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate_.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def certificate_for(public: Any, host: str) -> bytes:
    """A certificate for `public`, whose private key is not here, in PEM: its
    authority is a key of this run."""
    names = x509.SubjectAlternativeName([x509.DNSName(host)])
    certificate_ = (
        _for_a_day(public, _subject("kmipkit-interop authority"))
        .subject_name(x509.Name([]))
        .add_extension(names, critical=True)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    return certificate_.public_bytes(serialization.Encoding.PEM)


def _for_a_day(public: Any, issuer: x509.Name) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .issuer_name(issuer)
        .public_key(public)
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
    )


def pkcs12_archive(key: PrivateKey, password: str) -> bytes | None:
    """A PKCS#12 archive with `key` and a self-signed certificate for it."""
    try:
        encryption: Any = (
            serialization.BestAvailableEncryption(password.encode())
            if password
            else serialization.NoEncryption()
        )
        return pkcs12.serialize_key_and_certificates(
            b"kmipkit-interop",
            key,
            _self_signed(key, "kmipkit-interop-pkcs12"),
            None,
            encryption,
        )
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def pkcs12_certificate(archive: bytes, password: str) -> x509.Certificate | None:
    """The certificate of the key in a PKCS#12 archive."""
    try:
        return pkcs12.load_key_and_certificates(archive, password.encode())[1]
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


def x509_from_der(der: bytes | None) -> x509.Certificate | None:
    """A certificate read from DER; None if it is not one."""
    try:
        return x509.load_der_x509_certificate(der or b"")
    except (ValueError, TypeError) as error:
        _failed(error)
        return None


# OpenSSL's long names of the attributes of a name.
_LONG_NAMES = {
    NameOID.COUNTRY_NAME: "countryName",
    NameOID.ORGANIZATION_NAME: "organizationName",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "organizationalUnitName",
    NameOID.COMMON_NAME: "commonName",
    NameOID.STATE_OR_PROVINCE_NAME: "stateOrProvinceName",
    NameOID.LOCALITY_NAME: "localityName",
    NameOID.EMAIL_ADDRESS: "emailAddress",
    NameOID.SERIAL_NUMBER: "serialNumber",
    NameOID.TITLE: "title",
    NameOID.DOMAIN_COMPONENT: "domainComponent",
    NameOID.DN_QUALIFIER: "dnQualifier",
    NameOID.USER_ID: "userId",
    NameOID.SURNAME: "surname",
    NameOID.GIVEN_NAME: "givenName",
}


def subject_of(certificate_: x509.Certificate) -> str:
    """The subject of a certificate as the Rust verifier prints it:
    [countryName = "ES", commonName = "..."]."""
    return _name_of(certificate_.subject)


def issuer_of(certificate_: x509.Certificate) -> str:
    """The issuer of a certificate, written the same way."""
    return _name_of(certificate_.issuer)


def _name_of(name: x509.Name) -> str:
    parts = []
    for attribute in name:
        field = _LONG_NAMES.get(attribute.oid, attribute.oid.dotted_string)
        value = attribute.value if isinstance(attribute.value, str) else ""
        parts.append(f'{field} = "{value}"')
    return "[" + ", ".join(parts) + "]"


def post_quantum(name: str) -> bytes:
    """A file of verifications/fixtures/post-quantum, the keys that everybody has."""
    return (Path(__file__).parents[4] / "fixtures" / "post-quantum" / name).read_bytes()


def common_data(case: str) -> list[list[str]]:
    """The fields of each `data` line of a case of tests/common/cases.txt, which
    is read where the repository has it: this program is run from there."""
    path = Path(__file__).parents[5] / "tests" / "common" / "cases.txt"
    lines = path.read_text(encoding="utf-8").splitlines()
    found = []
    for line in lines[lines.index(f"case {case}") + 1 :]:
        if line.startswith("case "):
            break
        if line.startswith("data "):
            found.append(line.split(" ")[1:])
    assert found, f"no data of {case}"
    return found


def unhex(text: str) -> bytes:
    """The bytes a line has in hexadecimal; `-` is none."""
    return bytes.fromhex("" if text == "-" else text)

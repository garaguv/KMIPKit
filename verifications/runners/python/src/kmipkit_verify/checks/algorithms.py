"""Algorithms and modes: key generation, key pairs, encryption, signatures,
MACs, hashes, key derivation and key wrapping.

Wherever OpenSSL has the algorithm, the server's result is compared with
what OpenSSL computes, in both directions.

The counterpart of verifications/runners/c/checks_algorithms.c and
verifications/runners/rust/src/checks/algorithms.rs: the same checks in the same
order, with the same rows, variants and texts.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from kmipkit import Attributes, Item, JwsKey, KmipError, byok
from kmipkit.constants import (
    BlockCipherMode,
    Cloud,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    DigitalSignatureAlgorithm,
    Encoding,
    EncodingOption,
    HashingAlgorithm,
    ItemType,
    KeyFormatType,
    KeyWrapType,
    LinkType,
    ObjectType,
    PaddingMethod,
    RecommendedCurve,
    Tag,
    ValidityIndicator,
    WrappingMethod,
)
from kmipkit.operations import (
    CreateRequest,
    DecryptRequest,
    DeriveKeyRequest,
    EncryptRequest,
    ExportRequest,
    GetRequest,
    HashRequest,
    ImportRequest,
    MacRequest,
    MacVerifyRequest,
    SignatureVerifyRequest,
    SignRequest,
)
from kmipkit.vendors import Cosmian

from .. import kit, local
from ..catalogue import Area
from ..harness import Kind, Session, is_transport_failure
from ..kit import CIPHER_USAGE, MAC_USAGE, WRAP_USAGE, CryptoParameters
from . import objects, operations

SIGN = CryptographicUsageMask.SIGN
VERIFY = CryptographicUsageMask.VERIFY

# ---- Small helpers ------------------------------------------------------------

# OpenSSL's numbers for what the texts print, as the C and Rust verifiers
# print them: NIDs of curves and identifiers of key types.
NID_X9_62_PRIME192V1 = 409
NID_SECP224R1 = 713
NID_X9_62_PRIME256V1 = 415
NID_SECP384R1 = 715
NID_SECP521R1 = 716
NID_SECP256K1 = 714
NID_BRAINPOOLP256R1 = 927

EVP_PKEY_RSA = 6
EVP_PKEY_DSA = 116
EVP_PKEY_DH = 28
EVP_PKEY_EC = 408
EVP_PKEY_X25519 = 1034
EVP_PKEY_X448 = 1035
EVP_PKEY_ED25519 = 1087
EVP_PKEY_ED448 = 1088

# The NID of a curve, by the name `cryptography` gives it.
_CURVE_NIDS = {
    "secp192r1": NID_X9_62_PRIME192V1,
    "secp224r1": NID_SECP224R1,
    "secp256r1": NID_X9_62_PRIME256V1,
    "secp384r1": NID_SECP384R1,
    "secp521r1": NID_SECP521R1,
    "secp256k1": NID_SECP256K1,
    "brainpoolP256r1": NID_BRAINPOOLP256R1,
}

# The curve of the run's key pairs, by NID.
_LOCAL_CURVES = {
    NID_X9_62_PRIME256V1: local.Curve.P256,
    NID_SECP384R1: local.Curve.P384,
    NID_SECP521R1: local.Curve.P521,
    NID_SECP256K1: local.Curve.K256,
}


def _key_type(key: Any) -> int:
    """OpenSSL's identifier of the type of a key (EVP_PKEY_get_base_id)."""
    kinds: tuple[tuple[Any, int], ...] = (
        (rsa.RSAPublicKey, EVP_PKEY_RSA),
        (ec.EllipticCurvePublicKey, EVP_PKEY_EC),
        (x25519.X25519PublicKey, EVP_PKEY_X25519),
        (x448.X448PublicKey, EVP_PKEY_X448),
        (ed25519.Ed25519PublicKey, EVP_PKEY_ED25519),
        (ed448.Ed448PublicKey, EVP_PKEY_ED448),
        (dsa.DSAPublicKey, EVP_PKEY_DSA),
        (dh.DHPublicKey, EVP_PKEY_DH),
    )
    public = local.public_of(key)
    return next((number for kind, number in kinds if isinstance(public, kind)), 0)


def validity_text(indicator: int) -> str:
    """A Validity Indicator of a response as the Rust verifier prints it."""
    if indicator == 0:
        return "None"
    if indicator == ValidityIndicator.VALID:
        return "Some(Valid)"
    if indicator == ValidityIndicator.INVALID:
        return "Some(Invalid)"
    if indicator == ValidityIndicator.UNKNOWN:
        return "Some(Unknown)"
    return f"Some(Unknown(0x{indicator:08x}))"


def invalid_or_refused(s: Session, sent: bool, indicator: int, what: str) -> bool:
    """What a check does when the server may either answer Invalid or refuse:
    `sent` is whether the request was answered. A refusal is noted, with
    `what` naming what was verified, and the check goes on."""
    if sent:
        return s.ensure(
            indicator == ValidityIndicator.INVALID, f"{what} gives {validity_text(indicator)}"
        )
    if not s.was_refused():
        return False
    reason = s.refusal_reason()
    s.forgive()
    s.note(f"{what} is refused with {reason} instead of answered Invalid")
    return True


# ---- Create -------------------------------------------------------------------


@dataclass(frozen=True)
class GeneratedKey:
    row: str
    algorithm: int
    bits: int
    usage: int


GENERATED_KEYS = (
    GeneratedKey("AES-128", CryptographicAlgorithm.AES, 128, CIPHER_USAGE),
    GeneratedKey("AES-192", CryptographicAlgorithm.AES, 192, CIPHER_USAGE),
    GeneratedKey("AES-256", CryptographicAlgorithm.AES, 256, CIPHER_USAGE),
    GeneratedKey("AES-512 (for XTS)", CryptographicAlgorithm.AES, 512, CIPHER_USAGE),
    GeneratedKey("ChaCha20-256", CryptographicAlgorithm.CHACHA20, 256, CIPHER_USAGE),
    GeneratedKey(
        "ChaCha20-Poly1305-256", CryptographicAlgorithm.CHACHA20POLY1305, 256, CIPHER_USAGE
    ),
    GeneratedKey("HMAC-SHA1", CryptographicAlgorithm.HMAC_SHA1, 160, MAC_USAGE),
    GeneratedKey("HMAC-SHA224", CryptographicAlgorithm.HMAC_SHA224, 224, MAC_USAGE),
    GeneratedKey("HMAC-SHA256", CryptographicAlgorithm.HMAC_SHA256, 256, MAC_USAGE),
    GeneratedKey("HMAC-SHA384", CryptographicAlgorithm.HMAC_SHA384, 384, MAC_USAGE),
    GeneratedKey("HMAC-SHA512", CryptographicAlgorithm.HMAC_SHA512, 512, MAC_USAGE),
    GeneratedKey("HMAC-SHA3-256", CryptographicAlgorithm.HMAC_SHA3_256, 256, MAC_USAGE),
    GeneratedKey("HMAC-SHA3-512", CryptographicAlgorithm.HMAC_SHA3_512, 512, MAC_USAGE),
    # The length the test cases of the standard give a three-key 3DES key
    # (SKFF-M-4-21 and the others of the kind).
    GeneratedKey("3DES-168", CryptographicAlgorithm.TRIPLE_DES, 168, CIPHER_USAGE),
    GeneratedKey("Camellia-256", CryptographicAlgorithm.CAMELLIA, 256, CIPHER_USAGE),
    GeneratedKey("ARIA-256", CryptographicAlgorithm.ARIA, 256, CIPHER_USAGE),
    GeneratedKey("SM4-128", CryptographicAlgorithm.SM4, 128, CIPHER_USAGE),
    GeneratedKey("Twofish-256", CryptographicAlgorithm.TWOFISH, 256, CIPHER_USAGE),
)


def create_and_get(s: Session, wanted: GeneratedKey) -> bool:
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, wanted.usage)
        .add_name(s.new_name(), 0)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)

    key = kit.get_bytes(s, identifier)
    if key is None or not s.ensure(
        kit.key_bits(wanted.algorithm, len(key)) == wanted.bits, f"the key has {len(key) * 8} bits"
    ):
        return False
    found = kit.attributes(s, identifier, [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH])
    if found is None:
        return False
    algorithm = Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm)
    length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits)
    return s.ensure(
        kit.items_contain(found, algorithm) and kit.items_contain(found, length),
        f"the attributes are {kit.items_line(found)}",
    )


def key_generation(s: Session) -> None:
    for key in GENERATED_KEYS:
        sent = (
            f"Create (Symmetric Key, {s.enum_name(Tag.CRYPTOGRAPHIC_ALGORITHM, key.algorithm)}, "
            f"{key.bits}); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length)"
        )
        # [key-generation/create]
        # The server makes a key of that algorithm: Get gives as many bytes as its length says, and
        # its attributes are those that were asked for.
        # It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
        # KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
        # Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
        # It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
        # CryptographicLength, CryptographicUsageMask):
        #   <Operation type="Enumeration" value="Create"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="128"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #     </Attributes>
        #   </RequestPayload>
        s.check(Area.KEY_GENERATION, key.row, "Create and Get", sent, create_and_get, key)


# ---- Create Key Pair ----------------------------------------------------------


class PairKind(Enum):
    """What the public key of a generated pair must be."""

    RSA = 0  # `expected` is the number of bits
    EC = 1  # `expected` is the OpenSSL NID of the curve
    OTHER = 2  # `expected` is the OpenSSL identifier of the key type
    DSA = 3  # `expected` is the number of bits
    DH = 4  # the same
    SPKI = 5  # An algorithm this OpenSSL may not have: see SPKI


@dataclass(frozen=True)
class KeyPair:
    row: str
    variant: str
    algorithm: int
    # The algorithm is one of a later KMIP version, to be sent as the number
    # the server reads and not by its name.
    by_value: bool
    bits: int  # 0: no Cryptographic Length
    curve: int  # 0: no Recommended Curve
    kind: PairKind
    expected: int


# How the SubjectPublicKeyInfo of a key starts, up to the key, and the bytes of
# the key: FIPS 203, 204 and 205, with the object identifiers NIST gives them.
SPKI = {
    CryptographicAlgorithm.ML_KEM_512: (
        bytes.fromhex("30820332300B06096086480165030404010382032100"),
        800,
    ),
    CryptographicAlgorithm.ML_KEM_768: (
        bytes.fromhex("308204B2300B0609608648016503040402038204A100"),
        1184,
    ),
    CryptographicAlgorithm.ML_KEM_1024: (
        bytes.fromhex("30820632300B06096086480165030404030382062100"),
        1568,
    ),
    CryptographicAlgorithm.ML_DSA_44: (
        bytes.fromhex("30820532300B06096086480165030403110382052100"),
        1312,
    ),
    CryptographicAlgorithm.ML_DSA_65: (
        bytes.fromhex("308207B2300B0609608648016503040312038207A100"),
        1952,
    ),
    CryptographicAlgorithm.ML_DSA_87: (
        bytes.fromhex("30820A32300B060960864801650304031303820A2100"),
        2592,
    ),
    CryptographicAlgorithm.SLH_DSA_SHA2_128S: (
        bytes.fromhex("3030300B0609608648016503040314032100"),
        32,
    ),
}

BY_VALUE = "by the KMIP 3.0 value, in this version's message"

_A = CryptographicAlgorithm
_C = RecommendedCurve

KEY_PAIRS = (
    KeyPair("RSA-1024", "RSA", _A.RSA, False, 1024, 0, PairKind.RSA, 1024),
    KeyPair("RSA-2048", "RSA", _A.RSA, False, 2048, 0, PairKind.RSA, 2048),
    KeyPair("RSA-3072", "RSA", _A.RSA, False, 3072, 0, PairKind.RSA, 3072),
    KeyPair("RSA-4096", "RSA", _A.RSA, False, 4096, 0, PairKind.RSA, 4096),
    KeyPair("EC P-192", "EC", _A.EC, False, 192, _C.P_192, PairKind.EC, NID_X9_62_PRIME192V1),
    KeyPair("EC P-224", "EC", _A.EC, False, 224, _C.P_224, PairKind.EC, NID_SECP224R1),
    KeyPair("EC P-256", "EC", _A.EC, False, 256, _C.P_256, PairKind.EC, NID_X9_62_PRIME256V1),
    KeyPair("EC P-256", "ECDSA", _A.ECDSA, False, 256, _C.P_256, PairKind.EC, NID_X9_62_PRIME256V1),
    KeyPair("EC P-256", "ECDH", _A.ECDH, False, 256, _C.P_256, PairKind.EC, NID_X9_62_PRIME256V1),
    KeyPair(
        "EC P-256",
        "EC, the curve implied by the length",
        _A.EC,
        False,
        256,
        0,
        PairKind.EC,
        NID_X9_62_PRIME256V1,
    ),
    KeyPair("EC P-384", "EC", _A.EC, False, 384, _C.P_384, PairKind.EC, NID_SECP384R1),
    KeyPair("EC P-521", "EC", _A.EC, False, 521, _C.P_521, PairKind.EC, NID_SECP521R1),
    KeyPair("EC secp256k1", "EC", _A.EC, False, 256, _C.SECP256K1, PairKind.EC, NID_SECP256K1),
    KeyPair(
        "EC brainpoolP256r1",
        "EC",
        _A.EC,
        False,
        256,
        _C.BRAINPOOLP256R1,
        PairKind.EC,
        NID_BRAINPOOLP256R1,
    ),
    KeyPair(
        "X25519",
        "ECDH with CURVE25519",
        _A.ECDH,
        False,
        256,
        _C.CURVE25519,
        PairKind.OTHER,
        EVP_PKEY_X25519,
    ),
    KeyPair(
        "X25519",
        "EC with CURVE25519",
        _A.EC,
        False,
        256,
        _C.CURVE25519,
        PairKind.OTHER,
        EVP_PKEY_X25519,
    ),
    KeyPair(
        "X448",
        "ECDH with CURVE448",
        _A.ECDH,
        False,
        448,
        _C.CURVE448,
        PairKind.OTHER,
        EVP_PKEY_X448,
    ),
    KeyPair(
        "Ed25519",
        "Cryptographic Algorithm Ed25519",
        _A.ED25519,
        False,
        256,
        0,
        PairKind.OTHER,
        EVP_PKEY_ED25519,
    ),
    KeyPair(
        "Ed25519",
        "Cryptographic Algorithm Ed25519 with CURVE25519",
        _A.ED25519,
        False,
        256,
        _C.CURVE25519,
        PairKind.OTHER,
        EVP_PKEY_ED25519,
    ),
    KeyPair(
        "Ed448",
        "Cryptographic Algorithm Ed448",
        _A.ED448,
        False,
        456,
        0,
        PairKind.OTHER,
        EVP_PKEY_ED448,
    ),
    KeyPair("DSA-2048", "DSA", _A.DSA, False, 2048, 0, PairKind.DSA, 2048),
    KeyPair("DH-2048", "DH", _A.DH, False, 2048, 0, PairKind.DH, 2048),
    KeyPair("ML-KEM-512", "by name", _A.ML_KEM_512, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-KEM-512", BY_VALUE, _A.ML_KEM_512, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-KEM-768", "by name", _A.ML_KEM_768, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-KEM-768", BY_VALUE, _A.ML_KEM_768, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-KEM-1024", "by name", _A.ML_KEM_1024, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-KEM-1024", BY_VALUE, _A.ML_KEM_1024, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-44", "by name", _A.ML_DSA_44, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-44", BY_VALUE, _A.ML_DSA_44, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-65", "by name", _A.ML_DSA_65, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-65", BY_VALUE, _A.ML_DSA_65, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-87", "by name", _A.ML_DSA_87, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("ML-DSA-87", BY_VALUE, _A.ML_DSA_87, True, 0, 0, PairKind.SPKI, 0),
    KeyPair("SLH-DSA-SHA2-128s", "by name", _A.SLH_DSA_SHA2_128S, False, 0, 0, PairKind.SPKI, 0),
    KeyPair("SLH-DSA-SHA2-128s", BY_VALUE, _A.SLH_DSA_SHA2_128S, True, 0, 0, PairKind.SPKI, 0),
)


def key_type_text(kind: int) -> str:
    """An OpenSSL key type as the Rust verifier prints it."""
    return f"Id({kind})"


def curve_text(key: Any) -> tuple[str, int]:
    """The curve of a key as the Rust verifier prints it, and its NID (0,
    NID_undef, if the key is not on a named curve)."""
    nid = 0
    public = local.public_of(key)
    if isinstance(public, ec.EllipticCurvePublicKey):
        nid = _CURVE_NIDS.get(public.curve.name, 0)
    return ("None" if nid == 0 else f"Some(Nid({nid}))"), nid


# How the SubjectPublicKeyInfo of a key of RFC 8410 starts, by the algorithm its
# key block says and the bytes of the key.
_EDWARDS: dict[tuple[int, int], str] = {
    (_A.ED25519, 32): "302A300506032B6570032100",
    (_A.ED448, 57): "3043300506032B6571033A00",
    (_A.ECDH, 32): "302A300506032B656E032100",
    (_A.ECDH, 56): "3042300506032B656F033900",
}


def public_key_info(s: Session, algorithm: int, raw: bytes) -> bytes | None:
    """The SubjectPublicKeyInfo of a public key that came as its bytes: one of
    RFC 8410 by its algorithm, since one of SLH-DSA has as many, and a
    post-quantum one by how many there are."""
    edwards = _EDWARDS.get((algorithm, len(raw)))
    if edwards is not None:
        return bytes.fromhex(edwards) + raw
    for start, length in SPKI.values():
        if length == len(raw):
            return start + raw
    s.fail_wrong(f"the public key came as {len(raw)} bytes, of no known algorithm")
    return None


def create_key_pair(s: Session, pair: KeyPair) -> bool:
    private_usage, public_usage = SIGN, VERIFY
    if pair.kind is PairKind.OTHER and pair.expected in (EVP_PKEY_X25519, EVP_PKEY_X448):
        private_usage, public_usage = (
            CryptographicUsageMask.DECRYPT,
            CryptographicUsageMask.ENCRYPT,
        )
    elif pair.kind is PairKind.DH:
        private_usage = public_usage = CryptographicUsageMask.KEY_AGREEMENT
    elif pair.algorithm in (_A.ML_KEM_512, _A.ML_KEM_768, _A.ML_KEM_1024):
        private_usage, public_usage = kit.KEM_USAGE
    made = (
        kit.create_key_pair_by_value(
            s, pair.algorithm, pair.bits, pair.curve, private_usage, public_usage
        )
        if pair.by_value
        else kit.create_key_pair(
            s, pair.algorithm, pair.bits, pair.curve, private_usage, public_usage
        )
    )
    if made is None:
        return False
    private, public = made
    if not operations.expect_link(
        s, private, LinkType.PUBLIC_KEY_LINK, public
    ) or not operations.expect_link(s, public, LinkType.PRIVATE_KEY_LINK, private):
        return False
    der = kit.public_key_info(s, public)
    if der is None:
        return False
    if pair.kind is PairKind.SPKI:
        start, length = SPKI[CryptographicAlgorithm(pair.algorithm)]
        return s.ensure(
            der.startswith(start) and len(der) == len(start) + length,
            f"the public key is not a SubjectPublicKeyInfo of {pair.row}: {kit.hex_of(der)}",
        )
    key = local.read_public_key(s, der)
    if key is None:
        return False
    kind = _key_type(key)
    sized = {
        PairKind.RSA: EVP_PKEY_RSA,
        PairKind.DSA: EVP_PKEY_DSA,
        PairKind.DH: EVP_PKEY_DH,
    }
    if pair.kind in sized:
        bits = getattr(key, "key_size", 0)
        return s.ensure(
            kind == sized[pair.kind] and bits == pair.expected,
            f"the public key is {key_type_text(kind)} of {bits} bits",
        )
    if pair.kind is PairKind.EC:
        curve, nid = curve_text(key)
        return s.ensure(nid == pair.expected, f"the public key is {key_type_text(kind)} on {curve}")
    if pair.kind is PairKind.OTHER:
        return s.ensure(
            kind == pair.expected,
            f"the public key is {key_type_text(kind)}, expected {key_type_text(pair.expected)}",
        )
    raise AssertionError("compared above")


def key_pairs(s: Session) -> None:
    for pair in KEY_PAIRS:
        if pair.by_value:
            algorithm = f"0x{pair.algorithm:08X}"
        else:
            algorithm = s.enum_name(Tag.CRYPTOGRAPHIC_ALGORITHM, pair.algorithm)
        sent = f"Create Key Pair (Cryptographic Algorithm {algorithm}"
        if pair.bits != 0:
            sent += f", Cryptographic Length {pair.bits}"
        if pair.curve != 0:
            sent += f", Recommended Curve {s.enum_name(Tag.RECOMMENDED_CURVE, pair.curve)}"
        sent += "); Get the public key (PKCS#8); Get Attributes (Link)"
        # [key-pairs/create]
        # The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
        # reads the public one as a key of that algorithm, length or curve.
        # It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and
        # more.
        # KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
        # Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
        # It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
        # CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and
        # more):
        #   <Operation type="Enumeration" value="CreateKeyPair"/>
        #   <RequestPayload>
        #     <CommonAttributes>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #       <CryptographicLength type="Integer" value="1024"/>
        #     </CommonAttributes>
        #     <PrivateKeyAttributes>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0-private"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #       <CryptographicUsageMask type="Integer" value="Sign"/>
        #     </PrivateKeyAttributes>
        #     <PublicKeyAttributes>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0-public"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #       <CryptographicUsageMask type="Integer" value="Verify"/>
        #     </PublicKeyAttributes>
        #   </RequestPayload>
        s.check(Area.KEY_PAIR, pair.row, pair.variant, sent, create_key_pair, pair)


# ---- Encrypt and Decrypt ------------------------------------------------------


@dataclass(frozen=True)
class Symmetric:
    """A symmetric cipher to check against OpenSSL."""

    row: str
    variant: str
    key_algorithm: int
    key_bytes: int
    parameters: CryptoParameters
    iv_bytes: int
    plaintext_bytes: int
    # The OpenSSL cipher (None: none), and whether it pads.
    local: str | None
    padding: bool
    aead: bool


AES = CryptographicAlgorithm.AES


def aes_mode(mode: int, padding: int = 0) -> CryptoParameters:
    return kit.mode_fields(AES, mode, padding)


def plain(algorithm: int) -> CryptoParameters:
    return CryptoParameters(cryptographic_algorithm=algorithm)


_M = BlockCipherMode
_P = PaddingMethod

# INTEROP (2026-12-08, Cosmian KMS 5.30.0)
# Change: a Block Cipher Mode value outside the standard, tried only against
#   that product (--vendor cosmian).
#   It is Cosmian.BlockCipherMode.GCM_SIV in the table below.
# Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
#   Cosmian KMS adds for it.
# Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
#   from 0x80000000 are extensions.
SYMMETRIC = (
    Symmetric("AES-GCM", "AES-128", AES, 16, aes_mode(_M.GCM), 12, 45, "aes-128-gcm", False, True),
    Symmetric("AES-GCM", "AES-192", AES, 24, aes_mode(_M.GCM), 12, 45, "aes-192-gcm", False, True),
    Symmetric("AES-GCM", "AES-256", AES, 32, aes_mode(_M.GCM), 12, 45, "aes-256-gcm", False, True),
    Symmetric(
        "AES-CBC (PKCS#5 padding)",
        "AES-256",
        AES,
        32,
        aes_mode(_M.CBC, _P.PKCS5),
        16,
        45,
        "aes-256-cbc",
        True,
        False,
    ),
    Symmetric(
        "AES-CBC (PKCS#5 padding)",
        "AES-128",
        AES,
        16,
        aes_mode(_M.CBC, _P.PKCS5),
        16,
        45,
        "aes-128-cbc",
        True,
        False,
    ),
    Symmetric(
        "AES-CBC (no padding)",
        "AES-256, Padding Method None",
        AES,
        32,
        aes_mode(_M.CBC, _P.NONE),
        16,
        48,
        "aes-256-cbc",
        False,
        False,
    ),
    Symmetric(
        "AES-CBC (PKCS#5 padding)",
        "AES-256, no Padding Method: the server pads (the standard gives no default)",
        AES,
        32,
        aes_mode(_M.CBC),
        16,
        48,
        "aes-256-cbc",
        True,
        False,
    ),
    Symmetric(
        "AES-ECB",
        "AES-256, Padding Method None",
        AES,
        32,
        aes_mode(_M.ECB, _P.NONE),
        0,
        48,
        "aes-256-ecb",
        False,
        False,
    ),
    Symmetric(
        "AES-ECB",
        "AES-256, PKCS5",
        AES,
        32,
        aes_mode(_M.ECB, _P.PKCS5),
        0,
        45,
        "aes-256-ecb",
        True,
        False,
    ),
    Symmetric("AES-CTR", "AES-256", AES, 32, aes_mode(_M.CTR), 16, 45, "aes-256-ctr", False, False),
    Symmetric(
        "AES-CFB", "AES-256", AES, 32, aes_mode(_M.CFB), 16, 45, "aes-256-cfb128", False, False
    ),
    Symmetric("AES-OFB", "AES-256", AES, 32, aes_mode(_M.OFB), 16, 45, "aes-256-ofb", False, False),
    Symmetric("AES-CCM", "AES-256", AES, 32, aes_mode(_M.CCM), 12, 45, "aes-256-ccm", False, True),
    Symmetric(
        "AES-XTS", "a 512-bit key", AES, 64, aes_mode(_M.XTS), 16, 48, "aes-256-xts", False, False
    ),
    Symmetric(
        "AES-XTS", "a 256-bit key", AES, 32, aes_mode(_M.XTS), 16, 48, "aes-128-xts", False, False
    ),
    Symmetric(
        "AES-GCM-SIV",
        "AES-256, Cosmian's Block Cipher Mode 0x80000002",
        AES,
        32,
        aes_mode(Cosmian.BlockCipherMode.GCM_SIV),
        12,
        45,
        None,
        False,
        True,
    ),
    Symmetric(
        "AES Key Wrap (RFC 3394) as a mode of Encrypt",
        "AES-256",
        AES,
        32,
        aes_mode(_M.NISTKEYWRAP),
        0,
        32,
        None,
        False,
        False,
    ),
    Symmetric(
        "AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
        "AES-256",
        AES,
        32,
        aes_mode(_M.AESKEYWRAPPADDING),
        0,
        20,
        None,
        False,
        False,
    ),
    Symmetric(
        "ChaCha20-Poly1305",
        "a ChaCha20-Poly1305 key",
        _A.CHACHA20POLY1305,
        32,
        plain(_A.CHACHA20POLY1305),
        12,
        45,
        "chacha20-poly1305",
        False,
        True,
    ),
    Symmetric(
        "ChaCha20-Poly1305",
        "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
        _A.CHACHA20,
        32,
        plain(_A.CHACHA20POLY1305),
        12,
        45,
        "chacha20-poly1305",
        False,
        True,
    ),
    Symmetric(
        "ChaCha20",
        "a 12-byte nonce (RFC 8439)",
        _A.CHACHA20,
        32,
        plain(_A.CHACHA20),
        12,
        45,
        "chacha20",
        False,
        False,
    ),
    Symmetric(
        "ChaCha20",
        "an 8-byte nonce (the original ChaCha20)",
        _A.CHACHA20,
        32,
        plain(_A.CHACHA20),
        8,
        45,
        "chacha20",
        False,
        False,
    ),
    Symmetric(
        "3DES-CBC",
        "a 192-bit key, PKCS5",
        _A.TRIPLE_DES,
        24,
        CryptoParameters(
            cryptographic_algorithm=_A.TRIPLE_DES,
            block_cipher_mode=_M.CBC,
            padding_method=_P.PKCS5,
        ),
        8,
        45,
        "des-ede3-cbc",
        True,
        False,
    ),
)


# What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data of
# symmetric_cipher: the ciphertext and the tag, computed with OpenSSL 3.5,
# since older ones do not have it.
GCM_SIV = (
    bytes.fromhex(
        "8ae923e8ee2f1245621155701770e4a8ea181d1c9284ff681b79cc159b6e1028f6c692e998898c38950770254e"
    ),
    bytes.fromhex("75db0fd5e1619d831e48ed14c7245d44"),
)


def symmetric_cipher(s: Session, cipher: Symmetric) -> bool:
    material = kit.kit_bytes(50, cipher.key_bytes)
    identifier = kit.register_symmetric(s, cipher.key_algorithm, material, CIPHER_USAGE)
    if identifier is None:
        return False
    plaintext = kit.kit_bytes(51, cipher.plaintext_bytes)
    iv = kit.kit_bytes(52, cipher.iv_bytes)
    parameters = kit.make_parameters(cipher.parameters)

    encrypted = s.go(
        "Encrypt",
        EncryptRequest(
            unique_identifier=identifier,
            cryptographic_parameters=parameters,
            data=plaintext,
            iv_counter_nonce=iv if len(iv) > 0 else None,
        ),
    )
    if encrypted is None:
        return False
    if encrypted.data is None:
        return s.fail_wrong("no Data")
    ciphertext = encrypted.data
    tag = encrypted.authenticated_encryption_tag
    if cipher.aead and not s.ensure(
        tag is not None, "no Authenticated Encryption Tag in the response"
    ):
        return False
    if encrypted.iv_counter_nonce is not None and not s.ensure(
        encrypted.iv_counter_nonce == iv,
        "the response has another IV/Counter/Nonce than the request",
    ):
        return False

    # The server's ciphertext is the one OpenSSL computes.
    expected: bytes | None
    expected_tag: bytes | None = None
    if cipher.local is not None and cipher.aead:
        sealed = local.ok(s, local.seal(cipher.local, material, iv, b"", plaintext))
        if sealed is None:
            return False
        expected, expected_tag = sealed
    elif cipher.local is not None:
        # OpenSSL's ChaCha20 takes the block counter, zero, in front of the
        # nonce.
        counter = 16 - len(iv) if cipher.row == "ChaCha20" else 0
        local_iv = bytes(counter) + iv if counter + len(iv) > 0 else None
        expected = local.ok(
            s, local.crypt(cipher.local, True, material, local_iv, plaintext, cipher.padding)
        )
        if expected is None:
            return False
    elif cipher.parameters.block_cipher_mode == _M.NISTKEYWRAP:
        expected = local.ok(s, local.aes_wrap(material, plaintext, False))
        if expected is None:
            return False
    elif cipher.parameters.block_cipher_mode == _M.AESKEYWRAPPADDING:
        expected = local.ok(s, local.aes_wrap(material, plaintext, True))
        if expected is None:
            return False
    else:
        expected, expected_tag = GCM_SIV
    if not s.ensure(
        ciphertext == expected,
        f"the ciphertext ({kit.hex_of(ciphertext)}) is not the one OpenSSL computes "
        f"({kit.hex_of(expected)})",
    ) or not s.ensure(
        expected_tag is None or tag == expected_tag, "the tag is not the one OpenSSL computes"
    ):
        return False

    # And the server decrypts it.
    decrypted = s.go(
        "Decrypt",
        DecryptRequest(
            unique_identifier=identifier,
            cryptographic_parameters=parameters,
            data=expected,
            iv_counter_nonce=iv if len(iv) > 0 else None,
            authenticated_encryption_tag=tag,
        ),
    )
    if decrypted is None:
        return False
    return s.ensure(
        decrypted.data is not None and decrypted.data == plaintext, "Decrypt returned other data"
    )


def gcm_without_tag_length(s: Session, argument: None) -> bool:
    material = kit.kit_bytes(50, 32)
    identifier = kit.register_symmetric(s, AES, material, CIPHER_USAGE)
    plaintext, iv = kit.kit_bytes(51, 45), kit.kit_bytes(52, 12)
    sealed = local.ok(s, local.seal("aes-256-gcm", material, iv, b"", plaintext))
    if identifier is None or sealed is None:
        return False
    ciphertext, expected = sealed
    request = EncryptRequest(
        unique_identifier=identifier,
        cryptographic_parameters=kit.make_parameters(aes_mode(_M.GCM)),
        data=plaintext,
        iv_counter_nonce=iv,
    )
    # Without this, a server that has no AES-GCM would pass.
    whole = s.go("Encrypt", request)
    if whole is None or not s.ensure(
        whole.data == ciphertext and whole.authenticated_encryption_tag == expected,
        "with a Tag Length, it is not what OpenSSL computes",
    ):
        return False
    request.cryptographic_parameters = kit.make_parameters(
        replace(aes_mode(_M.GCM), tag_length=None)
    )
    # A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
    request.iv_counter_nonce = iv = kit.kit_bytes(53, 12)
    sealed = local.ok(s, local.seal("aes-256-gcm", material, iv, b"", plaintext))
    if sealed is None:
        return False
    ciphertext, expected = sealed
    encrypted = s.go("Encrypt", request)
    if encrypted is None:
        if not s.was_refused():
            return False
        s.note(f"refused with {s.refusal_reason()}: KMIP 2.1 (4.16) says that it SHALL be provided")
        s.forgive()
        return True
    tag = encrypted.authenticated_encryption_tag or b""
    s.note(f"the server takes it, with a tag of {len(tag)} bytes")
    return s.ensure(
        encrypted.data == ciphertext, "the ciphertext is not the one OpenSSL computes"
    ) and s.ensure(
        len(tag) >= 4 and expected.startswith(tag), "the tag is not the one OpenSSL computes"
    )


def symmetric_encryption(s: Session) -> None:
    for cipher in SYMMETRIC:
        # KMIP has no Block Cipher Mode for GCM-SIV.
        area = Area.VENDOR_COSMIAN if cipher.row == "AES-GCM-SIV" else Area.ENCRYPTION
        p = cipher.parameters
        sent = (
            f"Register ({s.enum_name(Tag.CRYPTOGRAPHIC_ALGORITHM, cipher.key_algorithm)} key of "
            f"{kit.key_bits(cipher.key_algorithm, cipher.key_bytes)} bits); Activate; Encrypt ("
        )
        sent += (
            f"Cryptographic Algorithm "
            f"{s.enum_name(Tag.CRYPTOGRAPHIC_ALGORITHM, p.cryptographic_algorithm)}"
        )
        if p.block_cipher_mode != 0:
            sent += f", Block Cipher Mode {s.enum_name(Tag.BLOCK_CIPHER_MODE, p.block_cipher_mode)}"
        if p.padding_method != 0:
            sent += f", Padding Method {s.enum_name(Tag.PADDING_METHOD, p.padding_method)}"
        sent += (
            f", IV/Counter/Nonce of {cipher.iv_bytes} bytes, {cipher.plaintext_bytes} bytes of "
            "data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext"
        )
        # [encryption/symmetric]
        # With a key that was registered, the server encrypts what OpenSSL gives with the same key,
        # IV and data, and decrypts it again.
        # It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC
        # (PKCS#5 padding): AES-256 | and more.
        # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        # 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        # It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
        # CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
        #   <Operation type="Enumeration" value="Encrypt"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <BlockCipherMode type="Enumeration" value="GCM"/>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <TagLength type="Integer" value="16"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(45 bytes)"/>
        #     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
        #   </RequestPayload>
        s.check(area, cipher.row, cipher.variant, sent, symmetric_cipher, cipher)
    # What a server does then says something of it, and is no failure.
    # [encryption/aes-gcm]
    # With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
    # Without it, which KMIP says has to be given with GCM, it refuses, or gives the same ciphertext
    # and that tag, whole or its start.
    # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    # and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(45 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
    #   </RequestPayload>
    s.check(
        Area.ENCRYPTION,
        "AES-GCM",
        "AES-256, without Tag Length",
        "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length "
        "16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext "
        "and the tag are those OpenSSL computes",
        gcm_without_tag_length,
    )


def round_trip(
    s: Session, encryption_key: str, decryption_key: str, parameters: Item | None
) -> bool:
    """Encrypts with one key and decrypts with the other, on the server.
    `parameters` may be None."""
    plaintext = kit.kit_bytes(53, 32)
    encrypted = s.go(
        "Encrypt",
        EncryptRequest(
            unique_identifier=encryption_key, cryptographic_parameters=parameters, data=plaintext
        ),
    )
    if encrypted is None:
        return False
    if encrypted.data is None:
        return s.fail_wrong("no Data")
    ciphertext = encrypted.data
    if not s.ensure(ciphertext != plaintext, "the data came back as it was sent"):
        return False
    iv = encrypted.iv_counter_nonce
    tag = encrypted.authenticated_encryption_tag
    s.note(
        f"{len(ciphertext)} bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce "
        f"{'absent' if iv is None else f'{len(iv)} bytes'}, "
        f"tag {'absent' if tag is None else f'{len(tag)} bytes'}"
    )

    decrypted = s.go(
        "Decrypt",
        DecryptRequest(
            unique_identifier=decryption_key,
            cryptographic_parameters=parameters,
            data=ciphertext,
            iv_counter_nonce=iv,
            authenticated_encryption_tag=tag,
        ),
    )
    if decrypted is None:
        return False
    return s.ensure(
        decrypted.data is not None and decrypted.data == plaintext, "Decrypt returned other data"
    )


_H = HashingAlgorithm
RSA = CryptographicAlgorithm.RSA


def rsa_padded(padding: int, hashing: int) -> CryptoParameters:
    return kit.padded_fields(RSA, padding, hashing)


def oaep(hashing: int) -> CryptoParameters:
    return rsa_padded(_P.OAEP, hashing)


def maskless(parameters: CryptoParameters) -> CryptoParameters:
    """The same parameters with nothing of the mask."""
    return replace(parameters, mask_generator=0, mask_generator_hashing_algorithm=0)


def with_either_mask(s: Session, body: Callable[[int], bool]) -> bool:
    """A check whose request leaves out the Mask Generator Hashing Algorithm,
    with SHA-256 for the message. The standard says two things of it: SHA-1
    (KMIP 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is right,
    and a note says which it is."""
    mask = _H.SHA_1
    passed = body(mask)
    if not passed:
        failure = s.set_aside()
        if failure is None or failure.kind is not Kind.WRONG:
            s.put_back(failure)
            return False
        mask = _H.SHA_256
        passed = body(mask)
    if passed:
        s.note(
            "without a Mask Generator Hashing Algorithm this server takes "
            f"{s.enum_name(Tag.HASHING_ALGORITHM, mask)}"
        )
    return passed


@dataclass(frozen=True)
class RsaEncryption:
    """A way of encrypting with RSA."""

    row: str
    variant: str
    parameters: CryptoParameters
    # What OpenSSL pads with: OAEP with this hash, or PKCS#1 v1.5 (0).
    hash: int
    # The hash of the mask (0: the same).
    mask: int = 0


RSA_ENCRYPTION = (
    RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-1", oaep(_H.SHA_1), _H.SHA_1),
    RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-256", oaep(_H.SHA_256), _H.SHA_256),
    RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-384", oaep(_H.SHA_384), _H.SHA_384),
    RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-512", oaep(_H.SHA_512), _H.SHA_512),
    RsaEncryption("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsa_padded(_P.PKCS1_V1_5, 0), 0),
)


def rsa_encrypt_both_ways(s: Session, scheme: RsaEncryption) -> bool:
    pair = objects.register_rsa(s)
    if pair is None:
        return False
    private, public = pair
    plaintext = kit.kit_bytes(54, 32)
    parameters = kit.make_parameters(scheme.parameters)
    encrypted = s.go(
        "Encrypt",
        EncryptRequest(
            unique_identifier=public, cryptographic_parameters=parameters, data=plaintext
        ),
    )
    if encrypted is None:
        return False
    if encrypted.data is None:
        return s.fail_wrong("no Data")
    opened = local.rsa_decrypt(local.rsa_key(), scheme.hash, encrypted.data, scheme.mask)
    if not s.ensure(
        opened is not None and opened == plaintext,
        "OpenSSL cannot decrypt what the server encrypted with these parameters",
    ):
        return False
    ciphertext = local.ok(
        s, local.rsa_encrypt(local.rsa_key(), scheme.hash, plaintext, scheme.mask)
    )
    if ciphertext is None:
        return False
    decrypted = s.go(
        "Decrypt",
        DecryptRequest(
            unique_identifier=private, cryptographic_parameters=parameters, data=ciphertext
        ),
    )
    if decrypted is None:
        return False
    return s.ensure(
        decrypted.data is not None and decrypted.data == plaintext, "Decrypt returned other data"
    )


def oaep_without_mask(s: Session, argument: None) -> bool:
    asked = RsaEncryption("", "", maskless(oaep(_H.SHA_256)), _H.SHA_256)
    return with_either_mask(s, lambda mask: rsa_encrypt_both_ways(s, replace(asked, mask=mask)))


def rsa_hybrid(s: Session, argument: None) -> bool:
    pair = objects.register_rsa(s)
    if pair is None:
        return False
    private, public = pair
    return round_trip(s, public, private, kit.padded(CryptographicAlgorithm.AES, 0, 0))


@dataclass(frozen=True)
class EncryptionPair:
    """A key pair the server generates to encrypt with."""

    variant: str
    algorithm: int
    curve: int
    bits: int


ECIES_PAIRS = (
    EncryptionPair("P-256", _A.EC, _C.P_256, 256),
    EncryptionPair("P-384", _A.EC, _C.P_384, 384),
    EncryptionPair("P-521", _A.EC, _C.P_521, 521),
)

X25519_PAIR = EncryptionPair("an X25519 pair", _A.ECDH, _C.CURVE25519, 256)


def pair_round_trip(s: Session, pair: EncryptionPair) -> bool:
    made = kit.key_pair(
        s,
        pair.algorithm,
        pair.bits,
        pair.curve,
        CryptographicUsageMask.DECRYPT,
        CryptographicUsageMask.ENCRYPT,
    )
    if made is None:
        return False
    private, public = made
    return round_trip(s, public, private, None)


def asymmetric_encryption(s: Session) -> None:
    for scheme in RSA_ENCRYPTION:
        # [encryption/rsa]
        # OpenSSL decrypts what the server encrypts with the public key, and the server decrypts
        # with the private one what OpenSSL encrypts.
        # It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm SHA-256
        # | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and more.
        # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        # 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        # It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
        # HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
        #   <Operation type="Enumeration" value="Encrypt"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <PaddingMethod type="Enumeration" value="OAEP"/>
        #       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #       <MaskGenerator type="Enumeration" value="MGF1"/>
        #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(32 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.ENCRYPTION,
            scheme.row,
            scheme.variant,
            "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and "
            "decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key",
            rsa_encrypt_both_ways,
            scheme,
        )
    # [encryption/rsa-oaep]
    # The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    # the server took that one or the hash of OAEP.
    # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    # and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="OAEP"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.ENCRYPTION,
        "RSA-OAEP",
        "SHA-256, without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        oaep_without_mask,
    )

    # KMIP does not say how data is encrypted with these keys: each product
    # has its own way.
    # [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
    # Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with
    # the RSA one: Decrypt gives the data back.
    # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "RSA-OAEP with AES-128-GCM (hybrid)",
        "an RSA key, Cryptographic Algorithm AES",
        "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic "
        "Algorithm AES); Decrypt with the private key",
        rsa_hybrid,
    )
    for pair in ECIES_PAIRS:
        # [vendor-cosmian/ecies]
        # Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
        # Decrypt gives the data back.
        # It makes 3 checks: P-256 | P-384 | P-521.
        # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        # 6.1.16 in 3.0).
        # It sends, in KMIP 2.1, for P-256:
        #   <Operation type="Enumeration" value="Encrypt"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <Data type="ByteString" value="(32 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.VENDOR_COSMIAN,
            "ECIES (NIST curves)",
            pair.variant,
            "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the "
            "public key, no Cryptographic Parameters; Decrypt with the private key",
            pair_round_trip,
            pair,
        )
    # [vendor-cosmian/salsa-sealed-box-x25519]
    # Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have: Decrypt
    # gives the data back.
    # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicDomainParameters>
    #         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    #       </CryptographicDomainParameters>
    #     </CommonAttributes>
    #     <PrivateKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-private"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="Decrypt"/>
    #     </PrivateKeyAttributes>
    #     <PublicKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-public"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="Encrypt"/>
    #     </PublicKeyAttributes>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Salsa sealed box (X25519)",
        X25519_PAIR.variant,
        "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the "
        "public key, no Cryptographic Parameters; Decrypt with the private key",
        pair_round_trip,
        X25519_PAIR,
    )


# ---- Sign and Signature Verify ------------------------------------------------


def verify_here(
    s: Session,
    key: Any,
    hashing: int,
    scheme: local.RsaScheme,
    data: bytes,
    signature: bytes,
    mask: int = 0,
) -> bool | None:
    """Verifies with OpenSSL. An ECDSA signature may come as the two numbers
    one after the other instead of as the usual DER structure. None only if
    this side failed; else whether the signature is valid."""
    if local.verify(key, hashing, scheme, data, signature, mask):
        return True
    public = local.public_of(key)
    if isinstance(public, ec.EllipticCurvePublicKey) and len(signature) == 2 * (
        (public.key_size + 7) // 8
    ):
        half = len(signature) // 2
        r = int.from_bytes(signature[:half], "big")
        t = int.from_bytes(signature[half:], "big")
        structure = local.ok(s, encode_dss_signature(r, t))
        if structure is None:
            return None
        if local.verify(key, hashing, scheme, data, structure):
            s.note("the ECDSA signature is r || s, not the DER structure")
            return True
    return False


def what_it_is(s: Session, key: Any, data: bytes, signature: bytes) -> str:
    """Says which signature scheme a signature the check did not expect is
    valid under, if any of the usual ones."""
    hashes = (_H.SHA_1, _H.SHA_256, _H.SHA_384, _H.SHA_512)
    is_rsa = isinstance(local.public_of(key), rsa.RSAPublicKey)
    schemes = (local.RsaScheme.PKCS1, local.RsaScheme.PSS) if is_rsa else (local.RsaScheme.NONE,)
    for scheme in schemes:
        for hashing in hashes:
            if local.verify(key, hashing, scheme, data, signature):
                name = (
                    "RSA PKCS#1 v1.5 with "
                    if scheme is local.RsaScheme.PKCS1
                    else "RSASSA-PSS with "
                    if scheme is local.RsaScheme.PSS
                    else "ECDSA with "
                )
                return (
                    f"it is a valid {name}{s.enum_name(Tag.HASHING_ALGORITHM, hashing)} signature"
                )
    return (
        "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or "
        "SHA-512 either"
    )


def signature_verify(
    s: Session,
    step: str,
    public: str,
    parameters: Item | None,
    data: bytes,
    signature: bytes,
) -> int | None:
    """Signature Verify: the Validity Indicator, or None if it was not
    answered (as `go()` says)."""
    verified = s.go(
        step,
        SignatureVerifyRequest(
            unique_identifier=public,
            cryptographic_parameters=parameters,
            data=data,
            signature_data=signature,
        ),
    )
    return verified.validity_indicator if verified is not None else None


def sign_both_ways(
    s: Session,
    private: str,
    public: str,
    key: Any,
    parameters: Item | None,
    hashing: int,
    scheme: local.RsaScheme,
    mask: int = 0,
) -> bool:
    """Signs on the server and verifies here, signs here and verifies on the
    server, and checks that the server rejects a signature of other data.
    `mask` is as in `local.verify`."""
    data = b"the message both ends sign"
    signed = s.go(
        "Sign",
        SignRequest(unique_identifier=private, cryptographic_parameters=parameters, data=data),
    )
    if signed is None:
        return False
    if signed.signature_data is None:
        return s.fail_wrong("no Signature Data")
    valid = verify_here(s, key, hashing, scheme, data, signed.signature_data, mask)
    if valid is None:
        return False
    if not valid:
        return s.fail_wrong(
            "OpenSSL does not accept the server's signature for these parameters; "
            f"{what_it_is(s, key, data, signed.signature_data)}"
        )

    signature = local.ok(s, local.sign(key, hashing, scheme, data, mask))
    if signature is None:
        return False
    indicator = signature_verify(s, "Signature Verify", public, parameters, data, signature)
    if indicator is None or not s.ensure(
        indicator == ValidityIndicator.VALID,
        f"a signature made by OpenSSL gives {validity_text(indicator)}",
    ):
        return False
    indicator = signature_verify(
        s, "Signature Verify of other data", public, parameters, b"another message", signature
    )
    return invalid_or_refused(s, indicator is not None, indicator or 0, "a signature of other data")


def server_signature(
    s: Session, private: str, public: str, parameters: Item | None, here: bool
) -> bool:
    """Signs and verifies on the server with a key it generated; with `here`,
    OpenSSL verifies the signature too, with the public key the server
    returns. `parameters` may be None."""
    data = b"the message the server signs"
    signed = s.go(
        "Sign",
        SignRequest(unique_identifier=private, cryptographic_parameters=parameters, data=data),
    )
    if signed is None:
        return False
    signature = signed.signature_data
    if signature is None:
        return s.fail_wrong("no Signature Data")
    s.note(f"a signature of {len(signature)} bytes")
    if here:
        spki = kit.public_key_info(s, public)
        if spki is None:
            return False
        key = local.ok(s, local.public_key_from_der(spki))
        if key is None:
            return False
        valid = local.ok(s, local.verify(key, 0, local.RsaScheme.NONE, data, signature))
        if valid is None or not s.ensure(valid, "OpenSSL does not accept the server's signature"):
            return False
    indicator = signature_verify(s, "Signature Verify", public, parameters, data, signature)
    if indicator is None or not s.ensure(
        indicator == ValidityIndicator.VALID,
        f"the server's own signature gives {validity_text(indicator)}",
    ):
        return False
    indicator = signature_verify(
        s, "Signature Verify of other data", public, parameters, b"another message", signature
    )
    return invalid_or_refused(s, indicator is not None, indicator or 0, "a signature of other data")


def digested(
    s: Session,
    private: str,
    public: str,
    key: Any,
    parameters: Item,
    scheme: local.RsaScheme,
) -> bool:
    """Signs and verifies the digest of a message instead of the message."""
    data = b"the message whose digest is signed"
    digest = local.ok(s, local.hashed(_H.SHA_256, data))
    if digest is None:
        return False
    signed = s.go(
        "Sign",
        SignRequest(
            unique_identifier=private, cryptographic_parameters=parameters, digested_data=digest
        ),
    )
    if signed is None:
        return False
    if signed.signature_data is None:
        return s.fail_wrong("no Signature Data")
    valid = verify_here(s, key, _H.SHA_256, scheme, data, signed.signature_data)
    if valid is None or not s.ensure(
        valid, "OpenSSL does not accept the signature as one of the message with that digest"
    ):
        return False
    signature = local.ok(s, local.sign(key, _H.SHA_256, scheme, data))
    if signature is None:
        return False
    verified = s.go(
        "Signature Verify",
        SignatureVerifyRequest(
            unique_identifier=public,
            cryptographic_parameters=parameters,
            digested_data=digest,
            signature_data=signature,
        ),
    )
    if verified is None:
        return False
    return s.ensure(
        verified.validity_indicator == ValidityIndicator.VALID,
        f"a valid signature gives {validity_text(verified.validity_indicator)}",
    )


def by_signature_algorithm(algorithm: int) -> CryptoParameters:
    return CryptoParameters(digital_signature_algorithm=algorithm)


def ecdsa(hashing: int) -> CryptoParameters:
    return CryptoParameters(hashing_algorithm=hashing, cryptographic_algorithm=_A.ECDSA)


@dataclass(frozen=True)
class SignatureCase:
    """A signature scheme with a key made here. `curve` is None for RSA, or
    the curve of the EC key."""

    row: str
    variant: str
    curve: local.Curve | None
    parameters: CryptoParameters
    hash: int
    scheme: local.RsaScheme


_D = DigitalSignatureAlgorithm
_PSS = local.RsaScheme.PSS
_PKCS1 = local.RsaScheme.PKCS1
_NO_SCHEME = local.RsaScheme.NONE


def padding_and_hash(padding: str) -> str:
    return f"Padding Method {padding} and Hashing Algorithm"


RSA_SIGNATURES = (
    SignatureCase(
        "RSASSA-PSS, SHA-256",
        padding_and_hash("PSS"),
        None,
        rsa_padded(_P.PSS, _H.SHA_256),
        _H.SHA_256,
        _PSS,
    ),
    SignatureCase(
        "RSASSA-PSS, SHA-256",
        "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm",
        None,
        replace(
            rsa_padded(_P.PSS, _H.SHA_256),
            padding_method=0,
            cryptographic_algorithm=0,
            digital_signature_algorithm=_D.RSASSA_PSS,
        ),
        _H.SHA_256,
        _PSS,
    ),
    SignatureCase(
        "RSASSA-PSS, SHA-384",
        padding_and_hash("PSS"),
        None,
        rsa_padded(_P.PSS, _H.SHA_384),
        _H.SHA_384,
        _PSS,
    ),
    SignatureCase(
        "RSASSA-PSS, SHA-512",
        padding_and_hash("PSS"),
        None,
        rsa_padded(_P.PSS, _H.SHA_512),
        _H.SHA_512,
        _PSS,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-1",
        padding_and_hash("PKCS1 v1.5"),
        None,
        rsa_padded(_P.PKCS1_V1_5, _H.SHA_1),
        _H.SHA_1,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-256",
        padding_and_hash("PKCS1 v1.5"),
        None,
        rsa_padded(_P.PKCS1_V1_5, _H.SHA_256),
        _H.SHA_256,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-256",
        "Digital Signature Algorithm SHA-256 with RSA Encryption",
        None,
        by_signature_algorithm(_D.SHA_256_WITH_RSA_ENCRYPTION),
        _H.SHA_256,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-384",
        padding_and_hash("PKCS1 v1.5"),
        None,
        rsa_padded(_P.PKCS1_V1_5, _H.SHA_384),
        _H.SHA_384,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-384",
        "Digital Signature Algorithm SHA-384 with RSA Encryption",
        None,
        by_signature_algorithm(_D.SHA_384_WITH_RSA_ENCRYPTION),
        _H.SHA_384,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-512",
        padding_and_hash("PKCS1 v1.5"),
        None,
        rsa_padded(_P.PKCS1_V1_5, _H.SHA_512),
        _H.SHA_512,
        _PKCS1,
    ),
    SignatureCase(
        "RSA PKCS#1 v1.5, SHA-512",
        "Digital Signature Algorithm SHA-512 with RSA Encryption",
        None,
        by_signature_algorithm(_D.SHA_512_WITH_RSA_ENCRYPTION),
        _H.SHA_512,
        _PKCS1,
    ),
)

ALGORITHM_AND_HASH = "Cryptographic Algorithm ECDSA and Hashing Algorithm"

EC_SIGNATURES = (
    SignatureCase(
        "ECDSA P-256, SHA-256",
        ALGORITHM_AND_HASH,
        local.Curve.P256,
        ecdsa(_H.SHA_256),
        _H.SHA_256,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA P-256, SHA-256",
        "Digital Signature Algorithm ECDSA with SHA256",
        local.Curve.P256,
        by_signature_algorithm(_D.ECDSA_WITH_SHA256),
        _H.SHA_256,
        _NO_SCHEME,
    ),
    # The Cryptographic Parameters of this one are a structure with nothing
    # inside, as in the Rust verifier.
    SignatureCase(
        "ECDSA P-256, SHA-256",
        "no Cryptographic Parameters",
        local.Curve.P256,
        CryptoParameters(),
        _H.SHA_256,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA P-384, SHA-384",
        ALGORITHM_AND_HASH,
        local.Curve.P384,
        ecdsa(_H.SHA_384),
        _H.SHA_384,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA P-384, SHA-384",
        "Digital Signature Algorithm ECDSA with SHA384",
        local.Curve.P384,
        by_signature_algorithm(_D.ECDSA_WITH_SHA384),
        _H.SHA_384,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA P-521, SHA-512",
        ALGORITHM_AND_HASH,
        local.Curve.P521,
        ecdsa(_H.SHA_512),
        _H.SHA_512,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA P-521, SHA-512",
        "Digital Signature Algorithm ECDSA with SHA512",
        local.Curve.P521,
        by_signature_algorithm(_D.ECDSA_WITH_SHA512),
        _H.SHA_512,
        _NO_SCHEME,
    ),
    SignatureCase(
        "ECDSA secp256k1, SHA-256",
        ALGORITHM_AND_HASH,
        local.Curve.K256,
        ecdsa(_H.SHA_256),
        _H.SHA_256,
        _NO_SCHEME,
    ),
)


def sign_with_local_key(s: Session, wanted: SignatureCase) -> bool:
    key: Any
    if wanted.curve is None:
        pair = objects.register_rsa(s)
        if pair is None:
            return False
        key = local.rsa_key()
    else:
        pair = objects.register_ec(s, wanted.curve)
        if pair is None:
            return False
        key = local.ec_key(wanted.curve)
    private, public = pair
    return sign_both_ways(
        s,
        private,
        public,
        key,
        kit.make_parameters(wanted.parameters),
        wanted.hash,
        wanted.scheme,
    )


@dataclass(frozen=True)
class ServerSigner:
    """A signature algorithm the server makes the keys of."""

    row: str
    variant: str
    algorithm: int
    bits: int  # 0: no Cryptographic Length
    # Whether OpenSSL verifies the signature too.
    here: bool
    # Whether the algorithm goes as its number, unchecked.
    by_value: bool


def sign_with_server_key(s: Session, signer: ServerSigner) -> bool:
    made = (
        kit.key_pair_by_value(s, signer.algorithm, signer.bits, 0, SIGN, VERIFY)
        if signer.by_value
        else kit.key_pair(s, signer.algorithm, signer.bits, 0, SIGN, VERIFY)
    )
    if made is None:
        return False
    private, public = made
    return server_signature(s, private, public, None, signer.here)


def digested_rsa(s: Session, argument: None) -> bool:
    pair = objects.register_rsa(s)
    if pair is None:
        return False
    private, public = pair
    return digested(
        s,
        private,
        public,
        local.rsa_key(),
        kit.padded(CryptographicAlgorithm.RSA, _P.PSS, _H.SHA_256),
        _PSS,
    )


def digested_rsa_pkcs1(s: Session, argument: None) -> bool:
    pair = objects.register_rsa(s)
    if pair is None:
        return False
    private, public = pair
    parameters = replace(
        rsa_padded(_P.PKCS1_V1_5, _H.SHA_256),
        digital_signature_algorithm=_D.SHA_256_WITH_RSA_ENCRYPTION,
    )
    return digested(s, private, public, local.rsa_key(), kit.make_parameters(parameters), _PKCS1)


def digested_ec(s: Session, argument: None) -> bool:
    curve = local.Curve.P256
    pair = objects.register_ec(s, curve)
    if pair is None:
        return False
    private, public = pair
    return digested(
        s,
        private,
        public,
        local.ec_key(curve),
        kit.padded(CryptographicAlgorithm.ECDSA, 0, _H.SHA_256),
        _NO_SCHEME,
    )


EDWARDS = (
    ServerSigner("Ed25519", "a pair the server generates", _A.ED25519, 256, True, False),
    ServerSigner("Ed448", "a pair the server generates", _A.ED448, 456, True, False),
)

POST_QUANTUM = (
    ServerSigner("ML-DSA-65", "by name", _A.ML_DSA_65, 0, False, False),
    ServerSigner("ML-DSA-65", BY_VALUE, _A.ML_DSA_65, 0, False, True),
    ServerSigner("SLH-DSA-SHA2-128s", "by name", _A.SLH_DSA_SHA2_128S, 0, False, False),
    ServerSigner("SLH-DSA-SHA2-128s", BY_VALUE, _A.SLH_DSA_SHA2_128S, 0, False, True),
)


@dataclass(frozen=True)
class JwsSigner:
    row: str
    name: str
    algorithm: int
    bits: int
    curve: int


JWS = (
    JwsSigner("JWS: RS256", "RS256", _A.RSA, 2048, 0),
    JwsSigner("JWS: PS256", "PS256", _A.RSA, 2048, 0),
    JwsSigner("JWS: ES256", "ES256", _A.EC, 256, RecommendedCurve.P_256),
    JwsSigner("JWS: EdDSA (Ed25519)", "EdDSA", _A.ED25519, 256, 0),
)


def sign_token(s: Session, signer: JwsSigner) -> bool:
    """The signature of a token through the library, which verifies it before
    it gives it."""
    made = kit.key_pair(s, signer.algorithm, signer.bits, signer.curve, SIGN, VERIFY)
    client = s.client()
    if made is None or client is None:
        return False
    private, public = made
    step = "Read the public key"
    try:
        key = JwsKey(client, public, signer.name)
        step = "Sign"
        key.sign(client, private, b"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ")
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        return s.fail_step(step, error)
    return True


def pss_without_mask(s: Session, argument: None) -> bool:
    def body(mask: int) -> bool:
        pair = objects.register_rsa(s)
        return pair is not None and sign_both_ways(
            s,
            *pair,
            local.rsa_key(),
            kit.make_parameters(maskless(rsa_padded(_P.PSS, _H.SHA_256))),
            _H.SHA_256,
            _PSS,
            mask,
        )

    return with_either_mask(s, body)


def signatures(s: Session) -> None:
    for case in RSA_SIGNATURES:
        # [signatures/rsa]
        # OpenSSL verifies what the server signs with an RSA key that was registered, and the server
        # what OpenSSL signs. A signature of other data is not Valid.
        # It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
        # RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
        # RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
        # Padding Method PSS and Hashing Algorithm | and more.
        # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
        # 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
        # 3.0).
        # It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm
        # (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
        # MaskGenerator, MaskGeneratorHashingAlgorithm and more):
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <PaddingMethod type="Enumeration" value="PSS"/>
        #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #       <SaltLength type="Integer" value="32"/>
        #       <MaskGenerator type="Enumeration" value="MGF1"/>
        #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(26 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.SIGNATURE,
            case.row,
            case.variant,
            "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign "
            "with OpenSSL and Signature Verify; Signature Verify of other data",
            sign_with_local_key,
            case,
        )
    # [signatures/rsassa-pss-without-the-hash-of-the-mask]
    # The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    # the server took that one or the hash of the signature.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    # 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PSS"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <SaltLength type="Integer" value="32"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(26 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.SIGNATURE,
        "RSASSA-PSS, SHA-256",
        "without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        pss_without_mask,
    )
    for case in EC_SIGNATURES:
        # [signatures/ec]
        # OpenSSL verifies what the server signs with an EC key that was registered, and the server
        # what OpenSSL signs. A signature of other data is not Valid.
        # It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
        # Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA
        # P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic
        # Algorithm ECDSA and Hashing Algorithm | and more.
        # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
        # 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
        # 3.0).
        # It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
        # Algorithm (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
        # HashingAlgorithm):
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(26 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.SIGNATURE,
            case.row,
            case.variant,
            "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with "
            "OpenSSL and Signature Verify; Signature Verify of other data",
            sign_with_local_key,
            case,
        )

    for signer in EDWARDS:
        # [signatures/edwards-curves]
        # OpenSSL verifies the signature with the public key of a pair that the server made. The key
        # says how to sign: the request has no parameters.
        # It makes 2 checks: Ed25519 | Ed448.
        # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
        # 6.1.56 in 2.1, 6.1.63 in 3.0).
        # It sends, in KMIP 2.1, for Ed25519:
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <Data type="ByteString" value="(28 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.SIGNATURE,
            signer.row,
            signer.variant,
            "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; "
            "Get the public key and verify with OpenSSL; Signature Verify (valid, then other "
            "data)",
            sign_with_server_key,
            signer,
        )

    # [signatures/digested-data/rsassa-pss]
    # The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    # the signature over the message.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    # 6.1.56 in 2.1, 6.1.63 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PSS"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <SaltLength type="Integer" value="32"/>
    #       <MaskGenerator type="Enumeration" value="MGF1"/>
    #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <DigestedData type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.SIGNATURE,
        "Digested Data (RSASSA-PSS, SHA-256)",
        "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, "
        "SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        digested_rsa,
    )
    # [signatures/digested-data/rsa-pkcs-1-v1-5]
    # The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    # the signature over the message.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    # 6.1.56 in 2.1, 6.1.63 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #     </CryptographicParameters>
    #     <DigestedData type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.SIGNATURE,
        "Digested Data (RSA PKCS#1 v1.5, SHA-256)",
        "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
        "PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "
        "over the message; Signature Verify (Digested Data)",
        digested_rsa_pkcs1,
    )
    # [signatures/digested-data/ecdsa]
    # The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    # the signature over the message.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    # 6.1.56 in 2.1, 6.1.63 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    #     </CryptographicParameters>
    #     <DigestedData type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.SIGNATURE,
        "Digested Data (ECDSA P-256, SHA-256)",
        "the digest computed here",
        "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
        "ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested "
        "Data)",
        digested_ec,
    )

    for signer in POST_QUANTUM:
        # [signatures/post-quantum]
        # A signature of a pair that the server made is Valid for its data, and is not for other
        # data. In KMIP 2.x the algorithm has no name: a check sends the number it has in 3.0.
        # It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
        # version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0 value,
        # in this version's message.
        # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
        # 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0).
        # It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's message (in
        # the others change CryptographicAlgorithm, Name, NameType, NameValue):
        #   <Operation type="Enumeration" value="CreateKeyPair"/>
        #   <RequestPayload>
        #     <CommonAttributes>
        #       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
        #     </CommonAttributes>
        #     <PrivateKeyAttributes>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0-private"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #       <CryptographicUsageMask type="Integer" value="Sign"/>
        #     </PrivateKeyAttributes>
        #     <PublicKeyAttributes>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0-public"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #       <CryptographicUsageMask type="Integer" value="Verify"/>
        #     </PublicKeyAttributes>
        #   </RequestPayload>
        s.check(
            Area.SIGNATURE,
            signer.row,
            signer.variant,
            f"Create Key Pair ({signer.row}); Activate; Sign with no Cryptographic Parameters; "
            "Signature Verify (valid, then other data)",
            sign_with_server_key,
            signer,
        )

    for token in JWS:
        # [signing-tokens/generated-pair]
        # With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a
        # JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
        # It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
        # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
        # in 2.0 and 2.1, 4.18 in 3.0).
        # It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
        # CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
        # more):
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(39 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.TOKENS,
            token.row,
            "a pair the server generates",
            "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md "
            "gives); verify with OpenSSL the signature as JWS writes it",
            sign_token,
            token,
        )


# ---- MAC and MAC Verify -------------------------------------------------------


def mac_verify(
    s: Session, identifier: str, data: bytes, mac: bytes, parameters: Item | None
) -> bool:
    """MAC Verify of the right data, and then of other data. `parameters` may
    be None."""
    verified = s.go(
        "MAC Verify",
        MacVerifyRequest(
            unique_identifier=identifier,
            cryptographic_parameters=parameters,
            data=data,
            mac_data=mac,
        ),
    )
    if verified is None or not s.ensure(
        verified.validity_indicator == ValidityIndicator.VALID,
        f"a valid MAC gives {validity_text(verified.validity_indicator)}",
    ):
        return False
    answer = s.go(
        "MAC Verify of other data",
        MacVerifyRequest(
            unique_identifier=identifier,
            cryptographic_parameters=parameters,
            data=b"other data",
            mac_data=mac,
        ),
    )
    return invalid_or_refused(
        s,
        answer is not None,
        answer.validity_indicator if answer is not None else 0,
        "the MAC of other data",
    )


def mac_of(s: Session, identifier: str, data: bytes, parameters: Item | None) -> bytes | None:
    """MAC: the code, which the response must have."""
    answer = s.go(
        "MAC",
        MacRequest(unique_identifier=identifier, cryptographic_parameters=parameters, data=data),
    )
    if answer is None:
        return None
    if answer.mac_data is None:
        s.fail_wrong("no MAC Data")
        return None
    return answer.mac_data


@dataclass(frozen=True)
class HmacRow:
    row: str
    algorithm: int
    hash: int


HMACS = (
    HmacRow("HMAC-MD5", _A.HMAC_MD5, _H.MD5),
    HmacRow("HMAC-SHA1", _A.HMAC_SHA1, _H.SHA_1),
    HmacRow("HMAC-SHA224", _A.HMAC_SHA224, _H.SHA_224),
    HmacRow("HMAC-SHA256", _A.HMAC_SHA256, _H.SHA_256),
    HmacRow("HMAC-SHA384", _A.HMAC_SHA384, _H.SHA_384),
    HmacRow("HMAC-SHA512", _A.HMAC_SHA512, _H.SHA_512),
    HmacRow("HMAC-SHA3-224", _A.HMAC_SHA3_224, _H.SHA3_224),
    HmacRow("HMAC-SHA3-256", _A.HMAC_SHA3_256, _H.SHA3_256),
    HmacRow("HMAC-SHA3-384", _A.HMAC_SHA3_384, _H.SHA3_384),
    HmacRow("HMAC-SHA3-512", _A.HMAC_SHA3_512, _H.SHA3_512),
)


class HmacNaming(Enum):
    """How the request says which HMAC it wants."""

    BY_ALGORITHM = "Cryptographic Algorithm in the parameters"
    BY_KEY = "no Cryptographic Parameters: the key's algorithm"
    BY_HASH = "Hashing Algorithm in the parameters"


def hmac_both_ways(s: Session, wanted: tuple[HmacRow, HmacNaming]) -> bool:
    hmac, naming = wanted
    parameters: Item | None = None
    if naming is HmacNaming.BY_ALGORITHM:
        parameters = kit.padded(hmac.algorithm, 0, 0)
    elif naming is HmacNaming.BY_HASH:
        parameters = kit.padded(0, 0, hmac.hash)
    material = kit.kit_bytes(60, 32)
    identifier = kit.register_symmetric(s, hmac.algorithm, material, MAC_USAGE)
    if identifier is None:
        return False
    data = b"the data both ends authenticate"
    mac = mac_of(s, identifier, data, parameters)
    if mac is None:
        return False
    expected = local.hmac(hmac.hash, material, data)
    if expected is None:
        return s.fail_wrong("this OpenSSL does not have the hash")
    if not s.ensure(
        mac == expected, f"MAC Data is {kit.hex_of(mac)}, OpenSSL computes {kit.hex_of(expected)}"
    ):
        return False
    return mac_verify(s, identifier, data, expected, parameters)


def cmac_both_ways(s: Session, size: int) -> bool:
    material = kit.kit_bytes(61, size)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, MAC_USAGE)
    if identifier is None:
        return False
    data = b"the data both ends authenticate"
    parameters = kit.mode(CryptographicAlgorithm.AES, _M.CMAC, 0)
    mac = mac_of(s, identifier, data, parameters)
    if mac is None:
        return False
    expected = local.ok(s, local.cmac(material, data))
    if expected is None or not s.ensure(
        mac == expected, f"MAC Data is {kit.hex_of(mac)}, OpenSSL computes {kit.hex_of(expected)}"
    ):
        return False
    return mac_verify(s, identifier, data, expected, parameters)


def gmac(s: Session, argument: None) -> bool:
    material = kit.kit_bytes(62, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, MAC_USAGE)
    if identifier is None:
        return False
    data = b"the data both ends authenticate"
    parameters = kit.mode(CryptographicAlgorithm.AES, _M.GCM, 0)
    mac = mac_of(s, identifier, data, parameters)
    if mac is None or not s.ensure(
        len(mac) == 28, f"MAC Data has {len(mac)} bytes, expected IV (12) and tag (16)"
    ):
        return False
    iv, tag = mac[:12], mac[12:28]
    # GMAC is GCM over no plaintext, with the data as additional data.
    sealed = local.ok(s, local.seal("aes-256-gcm", material, iv, data, b""))
    if sealed is None or not s.ensure(tag == sealed[1], "the tag is not the GMAC OpenSSL computes"):
        return False
    return mac_verify(s, identifier, data, mac, parameters)


def macs(s: Session) -> None:
    for hmac in HMACS:
        for naming in HmacNaming:
            # [macs/hmac]
            # The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
            # for it and not for other data. The algorithm is said in one of three ways.
            # It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5: no
            # Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
            # parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
            # KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
            # 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
            # 3.0).
            # It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in the
            # others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
            #   <Operation type="Enumeration" value="MAC"/>
            #   <RequestPayload>
            #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            #     <CryptographicParameters>
            #       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
            #     </CryptographicParameters>
            #     <Data type="ByteString" value="(31 bytes)"/>
            #   </RequestPayload>
            s.check(
                Area.MAC,
                hmac.row,
                naming.value,
                "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with "
                "OpenSSL; MAC Verify (valid, then other data)",
                hmac_both_ways,
                (hmac, naming),
            )

    for size in (16, 24, 32):
        # [macs/aes-cmac]
        # The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
        # it and not for other data.
        # It makes 3 checks: AES-128 | AES-192 | AES-256.
        # KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33
        # in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        # It sends, in KMIP 2.1, for AES-128:
        #   <Operation type="Enumeration" value="MAC"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <BlockCipherMode type="Enumeration" value="CMAC"/>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(31 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.MAC,
            "AES-CMAC",
            f"AES-{size * 8}",
            "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "
            "Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data)",
            cmac_both_ways,
            size,
        )

    # [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
    # Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
    # it: OpenSSL computes the same tag with that IV.
    # KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
    # 2.1, 6.1.39 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="MAC"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(31 bytes)"/>
    #   </RequestPayload>
    s.check(
        # The answer of MAC has no place for an IV: where it goes is its own.
        Area.VENDOR_COSMIAN,
        "AES-GMAC, the IV before the tag",
        "AES-256",
        "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "
        "Mode GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other data)",
        gmac,
    )


# ---- Hash ---------------------------------------------------------------------

HASHES = (
    ("MD5", _H.MD5),
    ("SHA-1", _H.SHA_1),
    ("SHA-224", _H.SHA_224),
    ("SHA-256", _H.SHA_256),
    ("SHA-384", _H.SHA_384),
    ("SHA-512", _H.SHA_512),
    ("SHA-512/224", _H.SHA_512_224),
    ("SHA-512/256", _H.SHA_512_256),
    ("SHA3-224", _H.SHA3_224),
    ("SHA3-256", _H.SHA3_256),
    ("SHA3-384", _H.SHA3_384),
    ("SHA3-512", _H.SHA3_512),
    ("RIPEMD-160", _H.RIPEMD_160),
)


def hash_one_request(s: Session, algorithm: int) -> bool:
    data = b"The quick brown fox jumps over the lazy dog"
    hashed = s.go(
        "Hash", HashRequest(cryptographic_parameters=kit.padded(0, 0, algorithm), data=data)
    )
    if hashed is None:
        return False
    if hashed.data is None:
        return s.fail_wrong("no Data")
    expected = local.hashed(algorithm, data)
    if expected is None:
        s.note("this OpenSSL does not have the algorithm: the digest is not compared")
        return True
    return s.ensure(
        hashed.data == expected,
        f"the digest is {kit.hex_of(hashed.data)}, OpenSSL computes {kit.hex_of(expected)}",
    )


def hashes(s: Session) -> None:
    for row, algorithm in HASHES:
        # [hashes/one-request]
        # The hash is the one that OpenSSL computes of the same data.
        # It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
        # KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
        # (11.21 in 2.0 and 2.1, 11.23 in 3.0).
        # It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
        #   <Operation type="Enumeration" value="Hash"/>
        #   <RequestPayload>
        #     <CryptographicParameters>
        #       <HashingAlgorithm type="Enumeration" value="MD5"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(43 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.HASH,
            row,
            "one request",
            "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL",
            hash_one_request,
            algorithm,
        )


# ---- Derive Key ---------------------------------------------------------------


def derivation_parameters(
    cryptographic: CryptoParameters | None,
    initialization_vector: bytes | None,
    derivation_data: bytes | None,
    salt: bytes | None,
    iteration_count: int | None,
) -> Item:
    """A Derivation Parameters structure. What is None is left out."""
    item = Item.structure(Tag.DERIVATION_PARAMETERS)
    if cryptographic is not None:
        item.add(kit.make_parameters(cryptographic))
    if initialization_vector is not None:
        item.add(Item.bytes(Tag.INITIALIZATION_VECTOR, initialization_vector))
    if derivation_data is not None:
        item.add(Item.bytes(Tag.DERIVATION_DATA, derivation_data))
    if salt is not None:
        item.add(Item.bytes(Tag.SALT, salt))
    if iteration_count is not None:
        item.add(Item.integer(Tag.ITERATION_COUNT, iteration_count))
    return item


def derive(s: Session, base: str, method: int, parameters: Item, bits: int) -> bytes | None:
    """Derive Key: an AES key of `bits` bits from `base`; its bytes."""
    derived = s.go(
        "Derive Key",
        DeriveKeyRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            unique_identifiers=[base],
            derivation_method=method,
            derivation_parameters=parameters,
            attributes=kit.key_attributes(CryptographicAlgorithm.AES, bits, CIPHER_USAGE),
        ),
    )
    if derived is None:
        return None
    s.track(derived.unique_identifier)
    return kit.get_bytes(s, str(derived.unique_identifier))


def derivation_base(s: Session, material: bytes) -> str | None:
    """A 256-bit AES key the check knows, allowed to derive keys."""
    return kit.register_symmetric(
        s,
        CryptographicAlgorithm.AES,
        material,
        CryptographicUsageMask.DERIVE_KEY | CIPHER_USAGE,
    )


def derive_pbkdf2(s: Session, hashing: int) -> bool:
    # Not a credential: the input of the PBKDF2 check, known on both sides
    # so that the key the server derives can be compared. SonarCloud S2068.
    password = b"correct horse battery staple"  # NOSONAR
    base = operations.register_password(s, password)
    if base is None:
        return False
    salt = kit.kit_bytes(70, 16)
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=hashing), None, None, salt, 1000
    )
    key = derive(s, base, DerivationMethod.PBKDF2, parameters, 256)
    if key is None:
        return False
    expected = local.pbkdf2(hashing, password, salt, 1000, 32)
    return s.ensure(
        expected is not None and key == expected, "the derived key is not what OpenSSL derives"
    )


def derive_hkdf(s: Session, hashing: int) -> bool:
    material = kit.kit_bytes(71, 32)
    base = derivation_base(s, material)
    if base is None:
        return False
    salt = kit.kit_bytes(72, 16)
    info = b"kmipkit-interop"
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=hashing), None, info, salt, None
    )
    key = derive(s, base, DerivationMethod.HKDF, parameters, 256)
    if key is None:
        return False
    expected = local.ok(s, local.hkdf(hashing, material, salt, info, 32))
    if expected is None:
        return False
    return s.ensure(key == expected, "the derived key is not what OpenSSL derives")


def derive_hash(s: Session, argument: None) -> bool:
    material = kit.kit_bytes(73, 32)
    base = derivation_base(s, material)
    if base is None:
        return False
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=_H.SHA_256), None, None, None, None
    )
    key = derive(s, base, DerivationMethod.HASH, parameters, 128)
    if key is None:
        return False
    expected = local.ok(s, local.hashed(_H.SHA_256, material))
    if expected is None:
        return False
    return s.ensure(
        key == expected[:16], "the derived key is not the truncated hash of the base key"
    )


def derive_hmac(s: Session, argument: None) -> bool:
    material = kit.kit_bytes(74, 32)
    base = derivation_base(s, material)
    if base is None:
        return False
    data = b"kmipkit-interop"
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=_H.SHA_256), None, data, None, None
    )
    key = derive(s, base, DerivationMethod.HMAC, parameters, 128)
    if key is None:
        return False
    expected = local.ok(s, local.hmac(_H.SHA_256, material, data))
    if expected is None:
        return False
    return s.ensure(
        key == expected[:16], "the derived key is not the truncated HMAC of the derivation data"
    )


def agree(s: Session, private: str, public: str) -> bytes | None:
    """One side of a key agreement: the shared secret of a private key and the
    other side's public key, and a key derived from it."""
    attributes = (
        Attributes()
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
    )
    derived = s.go(
        "Derive Key",
        DeriveKeyRequest(
            object_type=ObjectType.SECRET_DATA,
            unique_identifiers=[private, public],
            derivation_method=DerivationMethod.ASYMMETRIC_KEY,
            derivation_parameters=derivation_parameters(None, None, None, None, None),
            attributes=attributes,
        ),
    )
    if derived is None:
        return None
    secret = str(derived.unique_identifier)
    s.track(secret)
    if not kit.activate(s, secret):
        return None
    # The server does not let the shared secret out (Not Extractable), so a
    # key derived from it is compared.
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=_H.SHA_256),
        None,
        b"kmipkit-interop",
        kit.kit_bytes(78, 16),
        None,
    )
    return derive(s, secret, DerivationMethod.HKDF, parameters, 256)


def derive_by_agreement(s: Session, argument: None) -> bool:
    usage = CryptographicUsageMask.KEY_AGREEMENT | CryptographicUsageMask.DERIVE_KEY
    a = kit.key_pair(s, _A.ECDH, 256, _C.CURVE25519, usage, usage)
    if a is None:
        return False
    b = kit.key_pair(s, _A.ECDH, 256, _C.CURVE25519, usage, usage)
    if b is None:
        return False
    one = agree(s, a[0], b[1])
    if one is None:
        return False
    other = agree(s, b[0], a[1])
    if other is None:
        return False
    if not s.ensure(len(one) == 32 and one == other, "the two sides derive different keys"):
        return False
    c = kit.key_pair(s, _A.ECDH, 256, _C.CURVE25519, usage, usage)
    if c is None:
        return False
    third = agree(s, a[0], c[1])
    return third is not None and s.ensure(
        third != one, "the key agreed with a third pair is the same"
    )


def aws_parameters(region: bytes) -> Item:
    """The Derivation Data of AWS Signature Version 4 are three, in order: the
    Date, the Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256."""
    parameters = derivation_parameters(
        CryptoParameters(hashing_algorithm=_H.SHA_256), None, None, None, None
    )
    for part in (b"20150830", region, b"iam"):
        parameters.add(Item.bytes(Tag.DERIVATION_DATA, part))
    return parameters


def derive_other(s: Session, method: int) -> bool:
    material = kit.kit_bytes(75, 32)
    base = derivation_base(s, material)
    if base is None:
        return False
    aws = method == DerivationMethod.AWS_SIGNATURE_VERSION_4
    iv, data = kit.kit_bytes(76, 16), kit.kit_bytes(77, 16)
    cryptographic = CryptoParameters(
        block_cipher_mode=_M.CBC,
        hashing_algorithm=_H.SHA_256,
        cryptographic_algorithm=CryptographicAlgorithm.AES,
    )
    parameters = (
        aws_parameters(b"us-east-1")
        if aws
        else derivation_parameters(cryptographic, iv, data, None, None)
    )
    key = derive(s, base, method, parameters, 128)
    if key is None or not s.ensure(len(key) == 16, f"the derived key has {len(key)} bytes"):
        return False
    if method == DerivationMethod.ENCRYPT:
        expected = local.ok(s, local.crypt("aes-256-cbc", True, material, iv, data, False))
        return expected is not None and s.ensure(
            key == expected,
            "the derived key is not the Derivation Data encrypted with the base key",
        )
    again = derive(s, base, method, parameters, 128)
    if again is None or not s.ensure(key == again, "the same request gives another key"):
        return False
    parameters = (
        aws_parameters(b"eu-west-1")
        if aws
        else derivation_parameters(cryptographic, iv, kit.kit_bytes(79, 16), None, None)
    )
    other = derive(s, base, method, parameters, 128)
    return (
        other is not None
        and s.ensure(len(other) == 16, f"the derived key has {len(other)} bytes")
        and s.ensure(key != other, "other Derivation Data gives the same key")
    )


def derivations(s: Session) -> None:
    for row, hashing in (
        ("PBKDF2, SHA-1", _H.SHA_1),
        ("PBKDF2, SHA-256", _H.SHA_256),
        ("PBKDF2, SHA-512", _H.SHA_512),
    ):
        # [derivations/pbkdf2]
        # The key derived from a password is the one that OpenSSL derives with the same salt,
        # iterations and hash.
        # It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
        # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        # 2.0, 7.12 in 2.1, 7.13 in 3.0).
        # It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
        #   <Operation type="Enumeration" value="DeriveKey"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <DerivationMethod type="Enumeration" value="PBKDF2"/>
        #     <DerivationParameters>
        #       <CryptographicParameters>
        #         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        #       </CryptographicParameters>
        #       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
        #       <IterationCount type="Integer" value="1000"/>
        #     </DerivationParameters>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            Area.DERIVATION,
            row,
            "from Secret Data, 1000 iterations",
            "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing "
            "Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL",
            derive_pbkdf2,
            hashing,
        )

    for row, hashing in (("HKDF, SHA-256", _H.SHA_256), ("HKDF, SHA-512", _H.SHA_512)):
        # [derivations/hkdf]
        # The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data
        # are the `info` of HKDF.
        # It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
        # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        # 2.0, 7.12 in 2.1, 7.13 in 3.0).
        # It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
        #   <Operation type="Enumeration" value="DeriveKey"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <DerivationMethod type="Enumeration" value="HKDF"/>
        #     <DerivationParameters>
        #       <CryptographicParameters>
        #         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       </CryptographicParameters>
        #       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
        #       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
        #     </DerivationParameters>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            Area.DERIVATION,
            row,
            "with Salt and Derivation Data as info",
            "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing "
            "Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL",
            derive_hkdf,
            hashing,
        )

    # [derivations/hash-sha-256]
    # The key is the start of the hash of the base key.
    # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    # 7.12 in 2.1, 7.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeriveKey"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <DerivationMethod type="Enumeration" value="HASH"/>
    #     <DerivationParameters>
    #       <CryptographicParameters>
    #         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       </CryptographicParameters>
    #     </DerivationParameters>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="128"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.DERIVATION,
        "HASH, SHA-256",
        "the hash of the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; "
        "compare with the first 16 bytes of SHA-256 of the key",
        derive_hash,
    )
    # [derivations/hmac-sha-256]
    # The key is the start of the HMAC of the Derivation Data with the base key.
    # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    # 7.12 in 2.1, 7.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeriveKey"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <DerivationMethod type="Enumeration" value="HMAC"/>
    #     <DerivationParameters>
    #       <CryptographicParameters>
    #         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       </CryptographicParameters>
    #       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
    #     </DerivationParameters>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="128"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.DERIVATION,
        "HMAC, SHA-256",
        "HMAC of the Derivation Data under the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; "
        "AES-128); Get; compare with the first 16 bytes of the HMAC",
        derive_hmac,
    )

    # [derivations/asymmetric-key]
    # Two pairs agree on one secret, from both sides, and another pair does not get it. It is looked
    # at in the keys derived from it, because the secret may not leave the server.
    # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    # 7.12 in 2.1, 7.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicDomainParameters>
    #         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    #       </CryptographicDomainParameters>
    #     </CommonAttributes>
    #     <PrivateKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-private"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    #     </PrivateKeyAttributes>
    #     <PublicKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-public"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    #     </PublicKeyAttributes>
    #   </RequestPayload>
    s.check(
        Area.DERIVATION,
        "Asymmetric Key",
        "key agreement between two X25519 pairs, from both sides",
        "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; "
        "Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data "
        "of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; "
        "Get both keys; compare; the same from the first side with a third pair, which must "
        "give another key",
        derive_by_agreement,
    )

    for row, method in (
        ("ENCRYPT", DerivationMethod.ENCRYPT),
        ("NIST 800-108-C", DerivationMethod.NIST800_108_C),
        ("NIST 800-108-F", DerivationMethod.NIST800_108_F),
        ("NIST 800-108-DPI", DerivationMethod.NIST800_108_DPI),
        ("AWS Signature Version 4", DerivationMethod.AWS_SIGNATURE_VERSION_4),
    ):
        # The standard leaves open what the others give (the counter, the
        # label).
        proof = (
            "Get; compare with OpenSSL"
            if method == DerivationMethod.ENCRYPT
            else "Get; the same request again, which must give the same key; the same with other "
            "Derivation Data, which must give another key"
        )
        sent = (
            "the method, SHA-256, Derivation Data: a date, a region and a service"
            if method == DerivationMethod.AWS_SIGNATURE_VERSION_4
            else "the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data"
        )
        # [derivations/from-a-key]
        # The key is the one that is computed here in the same way if KMIP says enough to do it; if
        # not, the same request gives the same key, and other data another one.
        # It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
        # more.
        # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        # 2.0, 7.12 in 2.1, 7.13 in 3.0).
        # It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
        # DerivationMethod, InitializationVector):
        #   <Operation type="Enumeration" value="DeriveKey"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
        #     <DerivationParameters>
        #       <CryptographicParameters>
        #         <BlockCipherMode type="Enumeration" value="CBC"/>
        #         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       </CryptographicParameters>
        #       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
        #       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
        #     </DerivationParameters>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="128"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            Area.DERIVATION,
            row,
            "from an AES-256 key",
            f"Register (AES-256, Derive Key); Activate; Derive Key ({sent}; AES-128); {proof}",
            derive_other,
            method,
        )


# ---- Key wrapping -------------------------------------------------------------


def key_information(s: Session, tag: int, key: str, parameters: CryptoParameters | None) -> Item:
    """An Encryption Key Information or MAC/Signature Key Information
    structure (`tag`). `parameters` may be None."""
    information = Item.structure(tag, Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, key, s.version))
    if parameters is not None:
        information.add(kit.make_parameters(parameters))
    return information


def specification(s: Session, kek: str, parameters: CryptoParameters | None, encoding: int) -> Item:
    """A Key Wrapping Specification that encrypts with `kek`. `parameters`
    may be None, and `encoding` 0: not given."""
    item = Item.structure(
        Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        key_information(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters),
    )
    if encoding != 0:
        item.add(Item.enumeration(Tag.ENCODING_OPTION, encoding))
    return item


def wrapped_bytes(s: Session, item: Item | None) -> tuple[bytes, Item] | None:
    """The wrapped bytes of a key block, which must say how it was wrapped,
    and its Key Wrapping Data."""
    block = kit.key_block(item)
    if block is None:
        s.fail_wrong("the response has no key block")
        return None
    data = block.child(Tag.KEY_WRAPPING_DATA)
    if data is None:
        s.fail_wrong("the key block has no Key Wrapping Data: the key came unwrapped")
        return None
    value = block.child(Tag.KEY_VALUE)
    if value is None or value.type != ItemType.BYTE_STRING:
        s.fail_wrong(
            "the key block has Key Wrapping Data, and a Key Value that is a "
            "structure instead of the wrapped bytes"
        )
        return None
    return value.get_bytes() or b"", data


def get_wrapped(s: Session, key: str, spec: Item) -> tuple[Item, bytes, Item] | None:
    """Get with a Key Wrapping Specification: what comes back, its wrapped
    bytes and its Key Wrapping Data."""
    got = s.go("Get", GetRequest(unique_identifier=key, key_wrapping_specification=spec))
    if got is None:
        return None
    found = wrapped_bytes(s, got.object)
    if found is None:
        return None
    return got.object, found[0], found[1]


def expect_encoding(s: Session, data: Item, expected: int) -> bool:
    """Key Wrapping Data must say how the key was encoded before it was
    wrapped: without an Encoding Option, in TTLV (2.1 §3.1, Key Wrapping
    Data)."""
    said = kit.child_enumeration(data, Tag.ENCODING_OPTION)
    none = " (it has no Encoding Option)" if said == 0 else ""
    said = said or EncodingOption.TTLV_ENCODING
    return s.ensure(
        said == expected,
        f"Key Wrapping Data says {s.enum_name(Tag.ENCODING_OPTION, said)}{none}, and the key is "
        f"wrapped with {s.enum_name(Tag.ENCODING_OPTION, expected)}",
    )


class WrapScheme(Enum):
    """A symmetric wrapping scheme to check against OpenSSL."""

    KEY_WRAP = 0
    KEY_WRAP_PADDED = 1
    # The IV in Key Wrapping Data, "if required by the wrapping method" (KMIP
    # 2.1, 3.3), and the tag after the ciphertext.
    GCM = 2
    # The IV before the ciphertext, and nothing in Key Wrapping Data.
    GCM_IV_INSIDE = 3


def scheme_parameters(scheme: WrapScheme) -> CryptoParameters:
    mode = (
        _M.NISTKEYWRAP
        if scheme is WrapScheme.KEY_WRAP
        else _M.AESKEYWRAPPADDING
        if scheme is WrapScheme.KEY_WRAP_PADDED
        else _M.GCM
    )
    return aes_mode(mode)


def scheme_unwrap(
    s: Session, scheme: WrapScheme, kek: bytes, wrapped: bytes, data: Item
) -> bytes | None:
    """Unwraps with OpenSSL what the server wrapped; `data` is its Key
    Wrapping Data."""
    out: bytes | None
    if scheme is WrapScheme.KEY_WRAP:
        out = local.aes_unwrap(kek, wrapped, False)
        if out is None:
            s.fail_wrong("OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)")
        return out
    if scheme is WrapScheme.KEY_WRAP_PADDED:
        out = local.aes_unwrap(kek, wrapped, True)
        if out is None:
            s.fail_wrong("OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)")
        return out
    if scheme is WrapScheme.GCM:
        iv = kit.child_bytes(data, Tag.IV_COUNTER_NONCE)
        if iv is None:
            s.fail_wrong("no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it")
            return None
        body = len(wrapped) - 16 if len(wrapped) > 16 else 0
        if not kit.is_sealed(s, iv, wrapped[body:]):
            return None
        out = local.open_aead("aes-256-gcm", kek, iv, b"", wrapped[:body], wrapped[body:])
        if out is None:
            s.fail_wrong("OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data")
        return out
    if not s.ensure(len(wrapped) > 28, "the wrapped key is too short"):
        return None
    out = local.open_aead(
        "aes-256-gcm", kek, wrapped[:12], b"", wrapped[12 : len(wrapped) - 16], wrapped[-16:]
    )
    if out is None:
        s.fail_wrong("OpenSSL cannot open the wrapped key as IV || ciphertext || tag")
    return out


def scheme_wrap(
    s: Session, scheme: WrapScheme, kek: bytes, key: bytes
) -> tuple[bytes, bytes | None] | None:
    """Wraps with OpenSSL, the way the server is expected to unwrap: the wrapped
    key, and the IV that goes in Key Wrapping Data."""
    if scheme in (WrapScheme.KEY_WRAP, WrapScheme.KEY_WRAP_PADDED):
        wrapped = local.ok(s, local.aes_wrap(kek, key, scheme is WrapScheme.KEY_WRAP_PADDED))
        return None if wrapped is None else (wrapped, None)
    iv = kit.kit_bytes(80, 12)
    sealed = local.ok(s, local.seal("aes-256-gcm", kek, iv, b"", key))
    if sealed is None:
        return None
    body = sealed[0] + sealed[1]
    return (body, iv) if scheme is WrapScheme.GCM else (iv + body, None)


def wrapping_pair(s: Session, scheme: WrapScheme) -> tuple[str, bytes, str, bytes] | None:
    """Registers the key encryption key and the key to wrap, both known here:
    (kek, its bytes, key, its bytes). A server wraps only with Cryptographic
    Parameters that the wrapping key has as an attribute (KMIP 2.1, 7.18), so
    it is given those of `scheme`."""
    kek_material = kit.kit_bytes(81, 32)
    key_material = kit.kit_bytes(82, 32)
    kek = kit.register_symmetric(
        s, CryptographicAlgorithm.AES, kek_material, WRAP_USAGE, scheme_parameters(scheme)
    )
    if kek is None:
        return None
    key = kit.register_symmetric(s, CryptographicAlgorithm.AES, key_material, CIPHER_USAGE)
    if key is None:
        return None
    return kek, kek_material, key, key_material


def wrapped_key(
    s: Session, kek: str, parameters: CryptoParameters | None, wrapped: bytes, iv: bytes | None
) -> Item:
    """A Symmetric Key whose key block holds a wrapped key and says how it was
    wrapped. `iv` is None if there is none."""
    data = Item.structure(
        Tag.KEY_WRAPPING_DATA,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        key_information(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters),
    )
    if iv is not None:
        data.add(Item.bytes(Tag.IV_COUNTER_NONCE, iv))
    data.add(Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING))

    block = Item.structure(
        Tag.KEY_BLOCK,
        Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
        # The Key Value of a wrapped key is the wrapped bytes themselves.
        Item.bytes(Tag.KEY_VALUE, wrapped),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
        data,
    )
    return kit.make_key(Tag.SYMMETRIC_KEY, block)


def import_unwrapping(s: Session, item: Item, key_material: bytes) -> bool:
    """Import of a wrapped key the server is to unwrap, and Get of the result:
    its key bytes must be `key_material`."""
    imported = s.go(
        "Import",
        ImportRequest(
            unique_identifier=s.new_name(),
            object_type=ObjectType.SYMMETRIC_KEY,
            key_wrap_type=KeyWrapType.NOT_WRAPPED,
            attributes=kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE),
            object=item,
        ),
    )
    if imported is None:
        return False
    s.track(imported.unique_identifier)
    got = kit.get(s, str(imported.unique_identifier))
    if got is None:
        return False
    found = kit.key_bytes(s, got)
    return s.ensure(
        found is not None and found == key_material, f"Get returned {kit.describe(s, got)}"
    )


def get_as(s: Session, step: str, identifier: str, key_wrap_type: int) -> Item | None:
    """Get with a Key Wrap Type: the object."""
    got = s.go(step, GetRequest(unique_identifier=identifier, key_wrap_type=key_wrap_type))
    return got.object if got is not None else None


def get_wrapped_and_unwrap(s: Session, scheme: WrapScheme) -> bool:
    pair = wrapping_pair(s, scheme)
    if pair is None:
        return False
    kek, kek_material, key, key_material = pair
    spec = specification(s, kek, scheme_parameters(scheme), EncodingOption.NO_ENCODING)
    found = get_wrapped(s, key, spec)
    if found is None:
        return False
    _, wrapped, data = found
    method = kit.child_enumeration(data, Tag.WRAPPING_METHOD)
    if not s.ensure(
        method == WrappingMethod.ENCRYPT,
        f"the Wrapping Method is {s.enum_name(Tag.WRAPPING_METHOD, method)}",
    ) or not expect_encoding(s, data, EncodingOption.NO_ENCODING):
        return False
    unwrapped = scheme_unwrap(s, scheme, kek_material, wrapped, data)
    if unwrapped is None:
        return False
    return s.ensure(
        unwrapped == key_material,
        f"what OpenSSL unwraps ({len(unwrapped)} bytes) is not the key",
    )


def export_wrapped_and_unwrap(s: Session, scheme: WrapScheme) -> bool:
    pair = wrapping_pair(s, scheme)
    if pair is None:
        return False
    kek, kek_material, key, key_material = pair
    request = ExportRequest(
        unique_identifier=key,
        key_wrapping_specification=specification(
            s, kek, scheme_parameters(scheme), EncodingOption.NO_ENCODING
        ),
    )
    out = kit.export(s, request)
    if out is None:
        return False
    found = wrapped_bytes(s, out.object)
    if found is None or not expect_encoding(s, found[1], EncodingOption.NO_ENCODING):
        return False
    unwrapped = scheme_unwrap(s, scheme, kek_material, found[0], found[1])
    if unwrapped is None:
        return False
    return s.ensure(unwrapped == key_material, "what OpenSSL unwraps is not the key")


def register_wrapped(s: Session, scheme: WrapScheme) -> bool:
    kek_material = kit.kit_bytes(83, 32)
    kek = kit.register_symmetric(s, CryptographicAlgorithm.AES, kek_material, WRAP_USAGE)
    if kek is None:
        return False
    key_material = kit.kit_bytes(84, 32)
    made = scheme_wrap(s, scheme, kek_material, key_material)
    if made is None:
        return False
    wrapped, iv = made
    item = wrapped_key(s, kek, scheme_parameters(scheme), wrapped, iv)
    identifier = kit.register(
        s, item, kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE)
    )
    if identifier is None:
        return False
    plain_object = get_as(s, "Get (Not Wrapped)", identifier, KeyWrapType.NOT_WRAPPED)
    if plain_object is None:
        return False
    found = kit.key_bytes(s, plain_object)
    if not s.ensure(
        found is not None and found == key_material,
        f"Get (Not Wrapped) returned {kit.describe(s, plain_object)}",
    ):
        return False
    registered = get_as(s, "Get (As Registered)", identifier, KeyWrapType.AS_REGISTERED)
    if registered is None:
        return False
    as_registered = wrapped_bytes(s, registered)
    if as_registered is None:
        return False
    return s.ensure(
        as_registered[0] == wrapped,
        "Get (As Registered) returned other bytes than the ones registered",
    )


def import_wrapped(s: Session, scheme: WrapScheme) -> bool:
    kek_material = kit.kit_bytes(85, 32)
    kek = kit.register_symmetric(s, CryptographicAlgorithm.AES, kek_material, WRAP_USAGE)
    if kek is None:
        return False
    key_material = kit.kit_bytes(86, 32)
    made = scheme_wrap(s, scheme, kek_material, key_material)
    if made is None:
        return False
    wrapped, iv = made
    return import_unwrapping(
        s, wrapped_key(s, kek, scheme_parameters(scheme), wrapped, iv), key_material
    )


def encoding_text(data: Item) -> str:
    """An Encoding Option of a response as the Rust verifier prints it."""
    encoding = kit.child_enumeration(data, Tag.ENCODING_OPTION)
    if encoding == 0:
        return "None"
    if encoding == EncodingOption.NO_ENCODING:
        return "Some(NoEncoding)"
    if encoding == EncodingOption.TTLV_ENCODING:
        return "Some(TtlvEncoding)"
    return f"Some(Unknown(0x{encoding:08x}))"


def expect_ttlv_key_value(s: Session, unwrapped: bytes, key_material: bytes) -> bool:
    """The unwrapped bytes must be the TTLV encoding of a Key Value with the
    key."""
    try:
        item = Item.decode(unwrapped, Encoding.TTLV)
    except KmipError as error:
        why = error.message if error.message is not None else "(null)"
        return s.fail_wrong(f"the unwrapped data ({len(unwrapped)} bytes) is not TTLV: {why}")
    if not s.ensure(
        item.tag == Tag.KEY_VALUE,
        f"the unwrapped TTLV is a {s.tag_label(item.tag)}, expected a Key Value",
    ):
        return False
    material = item.child(Tag.KEY_MATERIAL)
    if material is None:
        return s.fail_wrong("the Key Value has no Key Material")
    s.note("the unwrapped data is a TTLV-encoded Key Value")
    if material.type == ItemType.BYTE_STRING:
        return s.ensure(material.get_bytes() == key_material, "the Key Material is not the key")
    inner = material.child(Tag.KEY) if material.type == ItemType.STRUCTURE else None
    return s.ensure(
        inner is not None
        and inner.type == ItemType.BYTE_STRING
        and inner.get_bytes() == key_material,
        "the Key Material structure does not hold the key",
    )


def get_encoded(s: Session, encoding: int, note_encoding: bool) -> tuple[bytes, Item, bytes] | None:
    """Get wrapped with AES Key Wrap with Padding and this Encoding Option (0:
    none), unwrapped with OpenSSL: (the key's bytes, Key Wrapping Data, the
    unwrapped bytes)."""
    pair = wrapping_pair(s, WrapScheme.KEY_WRAP_PADDED)
    if pair is None:
        return None
    kek, kek_material, key, key_material = pair
    parameters = scheme_parameters(WrapScheme.KEY_WRAP_PADDED)
    found = get_wrapped(s, key, specification(s, kek, parameters, encoding))
    if found is None:
        return None
    _, wrapped, data = found
    if note_encoding:
        s.note(f"Encoding Option in the response: {encoding_text(data)}")
    unwrapped = scheme_unwrap(s, WrapScheme.KEY_WRAP_PADDED, kek_material, wrapped, data)
    if unwrapped is None:
        return None
    return key_material, data, unwrapped


def ttlv_encoding_asked(s: Session, argument: None) -> bool:
    found = get_encoded(s, EncodingOption.TTLV_ENCODING, False)
    if found is None:
        return False
    key_material, data, unwrapped = found
    if not expect_encoding(s, data, EncodingOption.TTLV_ENCODING):
        return False
    return expect_ttlv_key_value(s, unwrapped, key_material)


def ttlv_encoding_by_default(s: Session, argument: None) -> bool:
    found = get_encoded(s, 0, True)
    if found is None:
        return False
    key_material, data, unwrapped = found
    if unwrapped == key_material:
        if not expect_encoding(s, data, EncodingOption.NO_ENCODING):
            return False
        s.note("the server chose No Encoding and said so")
        return True
    if not expect_encoding(s, data, EncodingOption.TTLV_ENCODING):
        return False
    return expect_ttlv_key_value(s, unwrapped, key_material)


@dataclass(frozen=True)
class RsaWrapping:
    """A way of wrapping with an RSA key."""

    row: str
    variant: str
    parameters: CryptoParameters
    area: Area = Area.WRAPPING


RSA_WRAPPING = (
    RsaWrapping("RSA-OAEP", "SHA-256", oaep(_H.SHA_256)),
    RsaWrapping("RSA-OAEP", "SHA-1", oaep(_H.SHA_1)),
    RsaWrapping("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsa_padded(_P.PKCS1_V1_5, 0)),
    RsaWrapping(
        "Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)",
        "Padding Method None, SHA-256",
        rsa_padded(_P.NONE, _H.SHA_256),
        Area.VENDOR_COSMIAN,
    ),
)


def rsa_get_wrapped(s: Session, wanted: RsaWrapping) -> bool:
    public = objects.register_rsa_public(s, wanted.parameters)
    if public is None:
        return False
    key_material = kit.kit_bytes(87, 32)
    key = kit.register_symmetric(s, CryptographicAlgorithm.AES, key_material, CIPHER_USAGE)
    if key is None:
        return False
    spec = specification(s, public, wanted.parameters, EncodingOption.NO_ENCODING)
    found = get_wrapped(s, key, spec)
    if found is None:
        return False
    _, wrapped, data = found
    if not expect_encoding(s, data, EncodingOption.NO_ENCODING):
        return False
    hashing = wanted.parameters.hashing_algorithm
    unwrapped: bytes | None
    if wanted.parameters.padding_method == _P.NONE:
        # RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649.
        if not s.ensure(len(wrapped) > 256, f"the wrapped key has only {len(wrapped)} bytes"):
            return False
        aes = local.rsa_decrypt(local.rsa_key(), hashing, wrapped[:256])
        if aes is None:
            return s.fail_wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP")
        unwrapped = local.aes_unwrap(aes, wrapped[256:], True)
        if unwrapped is None:
            return s.fail_wrong("OpenSSL cannot unwrap the rest with RFC 5649")
    else:
        unwrapped = local.rsa_decrypt(local.rsa_key(), hashing, wrapped)
        if unwrapped is None:
            return s.fail_wrong("OpenSSL cannot decrypt the wrapped key with these parameters")
    return s.ensure(unwrapped == key_material, "what OpenSSL unwraps is not the key")


def wrapped_for_a_cloud(s: Session, argument: None) -> bool:
    """A private key wrapped through the library, which asks for the two
    wrappings and reads nothing: OpenSSL opens them."""
    pair = objects.register_rsa(s)
    cloud = local.ok(s, local.public_key_to_der(local.rsa_key()))
    client = s.client()
    if pair is None or cloud is None or client is None:
        return False
    try:
        wrapped = byok.wrap(client, pair[0], Cloud.AWS, cloud)
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        return s.fail_step("Wrap for a cloud", error)
    if not s.ensure(len(wrapped) > 256, f"the wrapped key has only {len(wrapped)} bytes"):
        return False
    aes = local.rsa_decrypt(local.rsa_key(), _H.SHA_256, wrapped[:256])
    if aes is None:
        return s.fail_wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP")
    unwrapped = local.aes_unwrap(aes, wrapped[256:], True)
    if unwrapped is None:
        return s.fail_wrong("OpenSSL cannot unwrap the rest with RFC 5649")
    # Its bytes may be others: PKCS#8 has more than one way to write a key.
    rsa = CryptographicAlgorithm.RSA
    key = objects.private_of(s, kit.make_key_block(KeyFormatType.PKCS_8, unwrapped, rsa, 2048))
    return key is not None and s.ensure(
        local.public_key_to_der(key) == local.public_key_to_der(local.rsa_key()),
        "what OpenSSL unwraps is not the key",
    )


def rsa_register_wrapped(s: Session, argument: None) -> bool:
    pair = objects.register_rsa(s)
    if pair is None:
        return False
    private, _ = pair
    key_material = kit.kit_bytes(88, 32)
    wrapped = local.ok(s, local.rsa_encrypt(local.rsa_key(), _H.SHA_256, key_material))
    if wrapped is None:
        return False
    item = wrapped_key(s, private, oaep(_H.SHA_256), wrapped, None)
    identifier = kit.register(
        s, item, kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE)
    )
    if identifier is None:
        return False
    plain_object = get_as(s, "Get (Not Wrapped)", identifier, KeyWrapType.NOT_WRAPPED)
    if plain_object is None:
        return False
    found = kit.key_bytes(s, plain_object)
    return s.ensure(
        found is not None and found == key_material,
        f"Get (Not Wrapped) returned {kit.describe(s, plain_object)}",
    )


def copy_child(parent: Item, source: Item | None, tag: int) -> None:
    """Adds to `parent` a copy of the item `tag` of `source`, if it has one."""
    child = source.child(tag) if source is not None else None
    if child is not None:
        parent.add(child)


@dataclass(frozen=True)
class WrappingPairRow:
    """A key pair the server generates to wrap with."""

    row: str
    variant: str
    algorithm: int
    curve: int


def wrap_with_pair(s: Session, wanted: WrappingPairRow) -> bool:
    made = kit.key_pair(
        s,
        wanted.algorithm,
        256,
        wanted.curve,
        CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY,
        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY,
    )
    if made is None:
        return False
    private, public = made
    key_material = kit.kit_bytes(89, 32)
    key = kit.register_symmetric(s, CryptographicAlgorithm.AES, key_material, CIPHER_USAGE)
    if key is None:
        return False
    spec = specification(s, public, None, EncodingOption.NO_ENCODING)
    found = get_wrapped(s, key, spec)
    if found is None:
        return False
    item, wrapped, data = found
    if not expect_encoding(s, data, EncodingOption.NO_ENCODING) or not s.ensure(
        wrapped != key_material, "the key came back unwrapped"
    ):
        return False
    # The block as it came, with the private key named as the one that
    # unwraps it.
    new_data = Item.structure(Tag.KEY_WRAPPING_DATA)
    copy_child(new_data, data, Tag.WRAPPING_METHOD)
    new_data.add(key_information(s, Tag.ENCRYPTION_KEY_INFORMATION, private, None))
    copy_child(new_data, data, Tag.MAC_SIGNATURE_KEY_INFORMATION)
    copy_child(new_data, data, Tag.MAC_SIGNATURE)
    copy_child(new_data, data, Tag.IV_COUNTER_NONCE)
    copy_child(new_data, data, Tag.ENCODING_OPTION)
    block = kit.key_block(item)
    new_block = Item.structure(Tag.KEY_BLOCK)
    copy_child(new_block, block, Tag.KEY_FORMAT_TYPE)
    copy_child(new_block, block, Tag.KEY_COMPRESSION_TYPE)
    copy_child(new_block, block, Tag.KEY_VALUE)
    copy_child(new_block, block, Tag.CRYPTOGRAPHIC_ALGORITHM)
    copy_child(new_block, block, Tag.CRYPTOGRAPHIC_LENGTH)
    new_block.add(new_data)
    again = kit.make_key(Tag.SYMMETRIC_KEY, new_block)
    return import_unwrapping(s, again, key_material)


def get_with_mac(s: Session, argument: None) -> bool:
    mac_material, key_material = kit.kit_bytes(90, 32), kit.kit_bytes(91, 32)
    parameters = plain(CryptographicAlgorithm.HMAC_SHA256)
    mac_key = kit.register_symmetric(
        s, CryptographicAlgorithm.HMAC_SHA256, mac_material, MAC_USAGE, parameters
    )
    if mac_key is None:
        return False
    key = kit.register_symmetric(s, CryptographicAlgorithm.AES, key_material, CIPHER_USAGE)
    if key is None:
        return False
    spec = Item.structure(
        Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.MAC_SIGN),
        key_information(s, Tag.MAC_SIGNATURE_KEY_INFORMATION, mac_key, parameters),
        Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING),
    )
    got = s.go("Get", GetRequest(unique_identifier=key, key_wrapping_specification=spec))
    if got is None:
        return False
    block = kit.key_block(got.object)
    if block is None:
        return s.fail_wrong("no key block")
    data = block.child(Tag.KEY_WRAPPING_DATA)
    if data is None:
        return s.fail_wrong("the key block has no Key Wrapping Data")
    method = kit.child_enumeration(data, Tag.WRAPPING_METHOD)
    information = data.child(Tag.MAC_SIGNATURE_KEY_INFORMATION)
    if not s.ensure(
        method == WrappingMethod.MAC_SIGN,
        f"the Wrapping Method is {s.enum_name(Tag.WRAPPING_METHOD, method)}",
    ) or not s.ensure(
        information is not None and kit.child_text(information, Tag.UNIQUE_IDENTIFIER) == mac_key,
        "Key Wrapping Data does not name the MAC key",
    ):
        return False
    # Nothing is encrypted: the key is there, as it is.
    value = block.child(Tag.KEY_VALUE)
    if value is not None and value.type == ItemType.BYTE_STRING:
        found = value.get_bytes()
    else:
        found = kit.block_bytes(s, block)
        if found is None:
            return False
    expected = local.hmac(_H.SHA_256, mac_material, key_material)
    return s.ensure(found == key_material, "Get returned other key material") and s.ensure(
        kit.child_bytes(data, Tag.MAC_SIGNATURE) == expected,
        "the MAC/Signature is not the HMAC-SHA256 of the key",
    )


def wrapping(s: Session) -> None:
    for area, row, scheme in (
        (Area.WRAPPING, "AES Key Wrap (RFC 3394)", WrapScheme.KEY_WRAP),
        (Area.WRAPPING, "AES Key Wrap with Padding (RFC 5649)", WrapScheme.KEY_WRAP_PADDED),
        (Area.WRAPPING, "AES-GCM", WrapScheme.GCM),
        (
            Area.VENDOR_COSMIAN,
            "Key wrapping: AES-GCM, the IV inside the wrapped key",
            WrapScheme.GCM_IV_INSIDE,
        ),
    ):
        # [wrapping/aes-get]
        # OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
        # It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
        # Specification | AES Key Wrap with Padding (RFC 5649) | and more.
        # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
        # 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        # It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        # TagLength):
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyWrappingSpecification>
        #       <WrappingMethod type="Enumeration" value="Encrypt"/>
        #       <EncryptionKeyInformation>
        #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #         <CryptographicParameters>
        #           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #         </CryptographicParameters>
        #       </EncryptionKeyInformation>
        #       <EncodingOption type="Enumeration" value="NoEncoding"/>
        #     </KeyWrappingSpecification>
        #   </RequestPayload>
        s.check(
            area,
            row,
            "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
            "and a key (AES-256); Activate; Get (Key Wrapping "
            "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "
            "OpenSSL",
            get_wrapped_and_unwrap,
            scheme,
        )
        if scheme is WrapScheme.KEY_WRAP:
            s.also(Area.BASE_OBJECT, "Key Wrapping Data")
            s.also(Area.BASE_OBJECT, "Key Wrapping Specification")
        # [wrapping/aes-export]
        # OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
        # It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        # AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        # KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in
        # 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        # It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        # TagLength):
        #   <Operation type="Enumeration" value="Export"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyWrappingSpecification>
        #       <WrappingMethod type="Enumeration" value="Encrypt"/>
        #       <EncryptionKeyInformation>
        #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #         <CryptographicParameters>
        #           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #         </CryptographicParameters>
        #       </EncryptionKeyInformation>
        #       <EncodingOption type="Enumeration" value="NoEncoding"/>
        #     </KeyWrappingSpecification>
        #   </RequestPayload>
        s.check(
            area,
            row,
            "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
            "and a key (AES-256); Activate; Export (Key Wrapping "
            "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "
            "OpenSSL",
            export_wrapped_and_unwrap,
            scheme,
        )
        # [wrapping/aes-register]
        # The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it
        # not wrapped, and the wrapped ones if it is asked for it as it was registered.
        # It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        # AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3); Get
        # (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
        # It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        # IVCounterNonce, KeyValue, TagLength):
        #   <Operation type="Enumeration" value="Register"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #     </Attributes>
        #     <SymmetricKey>
        #       <KeyBlock>
        #         <KeyFormatType type="Enumeration" value="Raw"/>
        #         <KeyValue type="ByteString" value="(40 bytes)"/>
        #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #         <CryptographicLength type="Integer" value="256"/>
        #         <KeyWrappingData>
        #           <WrappingMethod type="Enumeration" value="Encrypt"/>
        #           <EncryptionKeyInformation>
        #             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #             <CryptographicParameters>
        #               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        #               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #             </CryptographicParameters>
        #           </EncryptionKeyInformation>
        #           <EncodingOption type="Enumeration" value="NoEncoding"/>
        #         </KeyWrappingData>
        #       </KeyBlock>
        #     </SymmetricKey>
        #   </RequestPayload>
        s.check(
            area,
            row,
            "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
            "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the "
            "wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No "
            "Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)",
            register_wrapped,
            scheme,
        )
        # [wrapping/aes-import]
        # Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
        # It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        # AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
        # It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        # IVCounterNonce, KeyValue, TagLength):
        #   <Operation type="Enumeration" value="Import"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <KeyWrapType type="Enumeration" value="NotWrapped"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #     <SymmetricKey>
        #       <KeyBlock>
        #         <KeyFormatType type="Enumeration" value="Raw"/>
        #         <KeyValue type="ByteString" value="(40 bytes)"/>
        #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #         <CryptographicLength type="Integer" value="256"/>
        #         <KeyWrappingData>
        #           <WrappingMethod type="Enumeration" value="Encrypt"/>
        #           <EncryptionKeyInformation>
        #             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #             <CryptographicParameters>
        #               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        #               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #             </CryptographicParameters>
        #           </EncryptionKeyInformation>
        #           <EncodingOption type="Enumeration" value="NoEncoding"/>
        #         </KeyWrappingData>
        #       </KeyBlock>
        #     </SymmetricKey>
        #   </RequestPayload>
        s.check(
            area,
            row,
            "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
            "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not "
            "Wrapped; the wrapped key block); Get",
            import_wrapped,
            scheme,
        )

    # [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
    # What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and
    # has the bytes of the key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    # 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyWrappingSpecification>
    #       <WrappingMethod type="Enumeration" value="Encrypt"/>
    #       <EncryptionKeyInformation>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         </CryptographicParameters>
    #       </EncryptionKeyInformation>
    #       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
    #     </KeyWrappingSpecification>
    #   </RequestPayload>
    s.check(
        Area.WRAPPING,
        "Encoding Option: TTLV Encoding",
        "Get wrapped, Encoding Option TTLV Encoding",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
        "and a key; Activate; Get (Key Wrapping Specification: "
        "Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the "
        "TTLV",
        ttlv_encoding_asked,
    )
    # [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
    # With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
    # Value.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    # 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyWrappingSpecification>
    #       <WrappingMethod type="Enumeration" value="Encrypt"/>
    #       <EncryptionKeyInformation>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         </CryptographicParameters>
    #       </EncryptionKeyInformation>
    #     </KeyWrappingSpecification>
    #   </RequestPayload>
    s.check(
        Area.WRAPPING,
        "Encoding Option: TTLV Encoding",
        "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
        "and a key; Activate; Get (Key Wrapping Specification: "
        "Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode "
        "the TTLV",
        ttlv_encoding_by_default,
    )

    for rsa_wrapping in RSA_WRAPPING:
        # [wrapping/rsa-get]
        # OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has
        # the bytes of the key.
        # It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
        # wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
        # v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
        # (Padding Method None, SHA-256); unwrap with OpenSSL.
        # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
        # 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        # It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
        # others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
        # PaddingMethod):
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyWrappingSpecification>
        #       <WrappingMethod type="Enumeration" value="Encrypt"/>
        #       <EncryptionKeyInformation>
        #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #         <CryptographicParameters>
        #           <PaddingMethod type="Enumeration" value="OAEP"/>
        #           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #           <MaskGenerator type="Enumeration" value="MGF1"/>
        #           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        #         </CryptographicParameters>
        #       </EncryptionKeyInformation>
        #       <EncodingOption type="Enumeration" value="NoEncoding"/>
        #     </KeyWrappingSpecification>
        #   </RequestPayload>
        s.check(
            rsa_wrapping.area,
            rsa_wrapping.row,
            f"Get wrapped ({rsa_wrapping.variant}); unwrap with OpenSSL",
            "Register an RSA-2048 public key made here (with the parameters as its "
            "Cryptographic Parameters) and an AES-256 key; Activate; Get (Key "
            "Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); "
            "unwrap with OpenSSL",
            rsa_get_wrapped,
            rsa_wrapping,
        )
    # [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
    # A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an RSA
    # key. OpenSSL opens both, and has the key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    # 7.18 in 2.1, 7.19 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="PKCS_8"/>
    #     <KeyWrappingSpecification>
    #       <WrappingMethod type="Enumeration" value="Encrypt"/>
    #       <EncryptionKeyInformation>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         </CryptographicParameters>
    #       </EncryptionKeyInformation>
    #       <EncodingOption type="Enumeration" value="NoEncoding"/>
    #     </KeyWrappingSpecification>
    #   </RequestPayload>
    s.check(
        Area.WRAPPING,
        "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
        "a private key, PKCS#8; unwrap with OpenSSL",
        "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "
        "key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "
        "Key Wrap with Padding); unwrap both with OpenSSL",
        wrapped_for_a_cloud,
    )
    # [wrapping/rsa-oaep]
    # The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives
    # the bytes of the key.
    # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <SymmetricKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue type="ByteString" value="(bytes)"/>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #         <KeyWrappingData>
    #           <WrappingMethod type="Enumeration" value="Encrypt"/>
    #           <EncryptionKeyInformation>
    #             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #             <CryptographicParameters>
    #               <PaddingMethod type="Enumeration" value="OAEP"/>
    #               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #               <MaskGenerator type="Enumeration" value="MGF1"/>
    #               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #             </CryptographicParameters>
    #           </EncryptionKeyInformation>
    #           <EncodingOption type="Enumeration" value="NoEncoding"/>
    #         </KeyWrappingData>
    #       </KeyBlock>
    #     </SymmetricKey>
    #   </RequestPayload>
    s.check(
        Area.WRAPPING,
        "RSA-OAEP",
        "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
        "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); "
        "Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap "
        "Type Not Wrapped)",
        rsa_register_wrapped,
    )

    for pair in (
        WrappingPairRow("ECIES (NIST curves)", "P-256", _A.EC, _C.P_256),
        WrappingPairRow("Salsa sealed box (X25519)", "X25519", _A.ECDH, _C.CURVE25519),
    ):
        # [vendor-cosmian/wrapped-with-a-public-key]
        # Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not
        # have, and unwraps it with the private one: the key is the same.
        # It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it
        # back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public
        # key; Import it back with the private key.
        # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
        # 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
        # It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
        # Import it back with the private key:
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyWrappingSpecification>
        #       <WrappingMethod type="Enumeration" value="Encrypt"/>
        #       <EncryptionKeyInformation>
        #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #       </EncryptionKeyInformation>
        #       <EncodingOption type="Enumeration" value="NoEncoding"/>
        #     </KeyWrappingSpecification>
        #   </RequestPayload>
        s.check(
            Area.VENDOR_COSMIAN,
            pair.row,
            f"Get wrapped with a {pair.variant} public key; Import it back with the private key",
            "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping "
            "Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not "
            "Wrapped; the wrapped block naming the private key); Get",
            wrap_with_pair,
            pair,
        )

    # [wrapping/wrapping-method-mac-sign]
    # Get gives the key with a MAC over it, which is the one that OpenSSL computes.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    # 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyWrappingSpecification>
    #       <WrappingMethod type="Enumeration" value="MACSign"/>
    #       <MACSignatureKeyInformation>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    #         </CryptographicParameters>
    #       </MACSignatureKeyInformation>
    #       <EncodingOption type="Enumeration" value="NoEncoding"/>
    #     </KeyWrappingSpecification>
    #   </RequestPayload>
    s.check(
        Area.WRAPPING,
        "Wrapping Method: MAC/sign",
        "Get with a MAC over the key",
        "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) "
        "and an AES-256 key; Activate; Get (Key Wrapping "
        "Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key "
        "and the MAC with OpenSSL",
        get_with_mac,
    )


def run(s: Session) -> None:
    key_generation(s)
    key_pairs(s)
    symmetric_encryption(s)
    asymmetric_encryption(s)
    signatures(s)
    macs(s)
    hashes(s)
    derivations(s)
    wrapping(s)

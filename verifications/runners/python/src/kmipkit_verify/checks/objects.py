"""Managed objects, base objects, transparent key structures and key format
types. The counterpart of verifications/runners/c/checks_objects.c and
verifications/runners/rust/src/checks/objects.rs: the same checks, in the same order.
"""

from __future__ import annotations

import base64
import warnings
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa
from kmipkit import Attributes, Item, value_name
from kmipkit.constants import (
    BlockCipherMode,
    CertificateRequestType,
    CertificateType,
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    ItemType,
    KeyCompressionType,
    KeyFormatType,
    LinkType,
    ObjectType,
    PaddingMethod,
    QueryFunction,
    RecommendedCurve,
    SecretDataType,
    SplitKeyMethod,
    Tag,
    ValidityIndicator,
)
from kmipkit.operations import (
    CreateRequest,
    DecryptRequest,
    EncryptRequest,
    ExportRequest,
    GetAttributesRequest,
    GetRequest,
    HashRequest,
    ImportRequest,
    MacRequest,
    QueryRequest,
    SignatureVerifyRequest,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Reach, Session, Way
from ..options import option
from .operations import (
    certificate_der,
    expect_invalid,
    gcm_random_iv,
    get_certificate,
    register_password,
)

SIGN = CryptographicUsageMask.SIGN
VERIFY = CryptographicUsageMask.VERIFY

# What a private key that is registered to be used may do, and its public key.
PRIVATE_USAGE = SIGN | CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY
PUBLIC_USAGE = VERIFY | CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY

# The curve of the EC keys these checks register.
CURVE = local.Curve.P256

# ---- Small things -------------------------------------------------------------


def _signed_number(number: bytes) -> bytes:
    """A positive number as KMIP writes a Big Integer: two's complement, so
    with a zero byte in front when its top bit is set."""
    if not number or (number[0] & 0x80) == 0:
        return number
    return b"\x00" + number


def _number_of(material: Item | None, tag: int) -> int | None:
    """The number in the Big Integer `tag` of a transparent key structure (as
    OpenSSL reads it: unsigned); None if the structure does not have it."""
    data = kit.child_bytes(material, tag)
    return int.from_bytes(data, "big") if data is not None else None


def _expect_object(s: Session, item: Item | None, tag: int) -> bool:
    """Fails unless Get returned the kind of object `tag` is the item of."""
    found = item.tag if item is not None else 0
    return s.ensure(found == tag, f"Get returned a {kit.describe(s, item)}")


def _format_name(s: Session, format_type: int) -> str:
    return s.enum_name(Tag.KEY_FORMAT_TYPE, format_type)


def _format_of(block: Item | None) -> int:
    return kit.child_enumeration(block, Tag.KEY_FORMAT_TYPE)


def _expect_format(s: Session, block: Item | None, format_type: int) -> bool:
    return s.ensure(
        _format_of(block) == format_type,
        f"the key came in the format {_format_name(s, _format_of(block))}, "
        f"expected {_format_name(s, format_type)}",
    )


_CURVES = {
    RecommendedCurve.P_256: local.Curve.P256,
    RecommendedCurve.P_384: local.Curve.P384,
    RecommendedCurve.P_521: local.Curve.P521,
    RecommendedCurve.SECP256K1: local.Curve.K256,
    RecommendedCurve.P_224: local.Curve.P224,
    RecommendedCurve.P_192: local.Curve.P192,
    RecommendedCurve.BRAINPOOLP256R1: local.Curve.BRAINPOOL_P256,
}


def _curve_of(s: Session, curve: int) -> local.Curve | None:
    """The local curve of a Recommended Curve; None, failing the check, for
    one this suite does not use."""
    found = _CURVES.get(curve)  # type: ignore[call-overload]
    if found is None:
        s.fail_wrong(f"the key is on the curve {s.enum_name(Tag.RECOMMENDED_CURVE, curve)}")
    return found  # type: ignore[no-any-return]


def _reason(error: BaseException) -> str:
    """Why the local side could not do the last thing asked of it."""
    return f"{type(error).__name__}: {error}"


# ---- Keys out of key blocks ------------------------------------------------------


def _rsa_private(material: Item) -> rsa.RSAPrivateKey | None:
    """The RSA private key in a Transparent RSA Private Key that has, at
    least, the modulus and both exponents. None if it cannot be held."""
    n = _number_of(material, Tag.MODULUS)
    e = _number_of(material, Tag.PUBLIC_EXPONENT)
    d = _number_of(material, Tag.PRIVATE_EXPONENT)
    if n is None or e is None or d is None:
        return None
    crt = [
        _number_of(material, tag)
        for tag in (
            Tag.P,
            Tag.Q,
            Tag.PRIME_EXPONENT_P,
            Tag.PRIME_EXPONENT_Q,
            Tag.CRT_COEFFICIENT,
        )
    ]
    try:
        if all(value is not None for value in crt):
            p, q, dmp1, dmq1, iqmp = (int(value or 0) for value in crt)
        else:
            # Without the CRT values the key can still be held.
            p, q = rsa.rsa_recover_prime_factors(n, e, d)
            dmp1, dmq1, iqmp = (
                rsa.rsa_crt_dmp1(d, p),
                rsa.rsa_crt_dmq1(d, q),
                rsa.rsa_crt_iqmp(p, q),
            )
        return rsa.RSAPrivateNumbers(
            p, q, d, dmp1, dmq1, iqmp, rsa.RSAPublicNumbers(e, n)
        ).private_key()
    except (ValueError, TypeError) as error:
        local._failed(error)
        return None


def _ec_private(curve: local.Curve, d: bytes | None) -> ec.EllipticCurvePrivateKey | None:
    """The EC private key with the secret number `d` on `curve`: the public
    point is computed from it."""
    try:
        return ec.derive_private_key(int.from_bytes(d or b"", "big"), curve.curve())
    except (ValueError, TypeError) as error:
        local._failed(error)
        return None


# The tag after the version number of a private key: a SEQUENCE (the
# algorithm), an INTEGER (the modulus) or an OCTET STRING (the key).
_PRIVATE_TAGS: dict[int, int] = {
    KeyFormatType.PKCS_8: 0x30,
    KeyFormatType.PKCS_1: 0x02,
    KeyFormatType.ECPRIVATEKEY: 0x04,
}


def private_of(s: Session, block: Item | None) -> local.PrivateKey | None:
    """The private key in a key block, read as its format says, whose numbers
    must fit together; None, with the failure recorded, if it cannot be
    read."""
    key = _read_private(s, block)
    if key is None or not s.ensure(
        _works(key), "the private key does not belong to its public key"
    ):
        return None
    return key


def _works(key: local.PrivateKey) -> bool:
    """Whether the private part of an RSA or EC key is the one of its public
    part, which is all that comparing public keys looks at."""
    data = b"signed with the key returned"
    signature = local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data)
    return signature is not None and bool(
        local.verify(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data, signature)
    )


def _read_private(s: Session, block: Item | None) -> local.PrivateKey | None:
    format_type = _format_of(block)
    material = kit.key_material(block)
    kind = material.type if material is not None else None
    if material is not None and kind == ItemType.BYTE_STRING:
        der = material.get_bytes() or b""
        expected = _PRIVATE_TAGS.get(format_type)
        try:
            if expected is not None and local.first_tag(der, 3) != expected:
                raise ValueError("it is another structure")
            return serialization.load_der_private_key(der, None)
        except (ValueError, TypeError) as error:
            s.fail_wrong(
                f"OpenSSL cannot read the {_format_name(s, format_type)} private key: "
                f"{_reason(error)}"
            )
            return None
    if (
        material is not None
        and kind == ItemType.STRUCTURE
        and format_type == KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY
        and material.child(Tag.MODULUS) is not None
        and material.child(Tag.PRIVATE_EXPONENT) is not None
        and material.child(Tag.PUBLIC_EXPONENT) is not None
    ):
        key = _rsa_private(material)
        # `cryptography` does not hold a key whose numbers do not fit together.
        s.ensure(key is not None, "the private key does not belong to its public key")
        return key
    if (
        material is not None
        and kind == ItemType.STRUCTURE
        and format_type == KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY
        and material.child(Tag.D) is not None
    ):
        curve = _curve_of(s, kit.child_enumeration(material, Tag.RECOMMENDED_CURVE))
        if curve is None:
            return None
        return local.ok(s, _ec_private(curve, kit.child_bytes(material, Tag.D)))
    s.fail_wrong(
        f"the {_format_name(s, format_type)} key block does not hold a private key this "
        "suite can read"
    )
    return None


def public_of(s: Session, block: Item | None) -> local.PublicKey | None:
    """The public key in a key block, read as its format says."""
    format_type = _format_of(block)
    material = kit.key_material(block)
    kind = material.type if material is not None else None
    if material is not None and kind == ItemType.BYTE_STRING:
        # A PKCS#1 RSAPublicKey starts with a number, a SubjectPublicKeyInfo
        # with a SEQUENCE.
        der = material.get_bytes() or b""
        try:
            if local.first_tag(der, 0) != (0x02 if format_type == KeyFormatType.PKCS_1 else 0x30):
                raise ValueError("it is another structure")
            return serialization.load_der_public_key(der)
        except (ValueError, TypeError) as error:
            s.fail_wrong(
                f"OpenSSL cannot read the {_format_name(s, format_type)} public key: "
                f"{_reason(error)}"
            )
            return None
    if (
        material is not None
        and kind == ItemType.STRUCTURE
        and format_type == KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY
        and material.child(Tag.MODULUS) is not None
        and material.child(Tag.PUBLIC_EXPONENT) is not None
    ):
        return local.ok(
            s,
            local.rsa_public(
                kit.child_bytes(material, Tag.MODULUS) or b"",
                kit.child_bytes(material, Tag.PUBLIC_EXPONENT) or b"",
            ),
        )
    if (
        material is not None
        and kind == ItemType.STRUCTURE
        and format_type == KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY
        and material.child(Tag.Q_STRING) is not None
    ):
        curve = _curve_of(s, kit.child_enumeration(material, Tag.RECOMMENDED_CURVE))
        if curve is None:
            return None
        return local.ok(s, local.ec_public(curve, kit.child_bytes(material, Tag.Q_STRING) or b""))
    s.fail_wrong(
        f"the {_format_name(s, format_type)} key block does not hold a public key this "
        "suite can read"
    )
    return None


def _same_key(s: Session, found: Any, expected: Any) -> bool:
    """Fails unless both are the same key: their public parts are compared,
    so one may be private and the other public. `found` None is a key that
    could not be read, whose failure is already recorded."""
    if found is None or expected is None:
        return False
    same = local.public_key_to_der(found)
    return s.ensure(
        same is not None and same == local.public_key_to_der(expected),
        "the key returned is not the key that was stored",
    )


def _key_of(s: Session, block: Item | None, private: bool) -> Any:
    """The key in a key block: the private one, or the public one."""
    return private_of(s, block) if private else public_of(s, block)


def _get_is_key(
    s: Session, identifier: str, asked: int, expected: int, private: bool, key: Any
) -> bool:
    """Get in the format `asked` (0: the server's choice) and fail unless the
    key block comes in the format `expected` (0: whichever) and holds `key`."""
    block = kit.get_block(s, identifier, asked)
    if block is None:
        return False
    if expected != 0 and not _expect_format(s, block, expected):
        return False
    return _same_key(s, _key_of(s, block, private), key)


def _public_key_is(s: Session, identifier: str, key: Any) -> bool:
    """Whether a public key of the server is `key`."""
    der = kit.public_key_info(s, identifier)
    return der is not None and _same_key(s, local.read_public_key(s, der), key)


def _of_private_keys(s: Session, passed: bool) -> bool:
    """KMIP says of PKCS#8 that it is an encoded private key: a server that
    refuses to have a public key so does nothing wrong. The first time, the
    standard way, it may be refused for something else."""
    if passed or not s.was_refused() or s.way is not Way.FLEXIBLE:
        return passed
    refused = s.set_aside()
    assert refused is not None
    return s.fail_not_in_version(f"KMIP has PKCS#8 for private keys only ({refused.text})")


def _traditional_private_der(key: Any) -> bytes | None:
    """The traditional encoding of a private key: PKCS#1 RSAPrivateKey for
    RSA, SEC 1 ECPrivateKey for EC."""
    try:
        return bytes(
            key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    except (ValueError, TypeError) as error:
        local._failed(error)
        return None


def _pkcs1_public_der(key: Any) -> bytes | None:
    """The PKCS#1 RSAPublicKey of an RSA key."""
    try:
        return bytes(
            local.public_of(key).public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.PKCS1
            )
        )
    except (ValueError, TypeError) as error:
        local._failed(error)
        return None


def _register_pair(s: Session, key: Any, algorithm: int, bits: int) -> tuple[str, str] | None:
    """Registers a local key pair (PKCS#8 and SubjectPublicKeyInfo) and
    activates both keys."""
    der = local.ok(s, local.private_key_to_pkcs8(key))
    if der is None:
        return None
    item = kit.make_key(
        Tag.PRIVATE_KEY, kit.make_key_block(KeyFormatType.PKCS_8, der, algorithm, bits)
    )
    private_id = kit.register(s, item, kit.key_attributes(algorithm, bits, PRIVATE_USAGE))
    if private_id is None:
        return None
    der = local.ok(s, local.public_key_to_der(key))
    if der is None:
        return None
    item = kit.make_key(
        Tag.PUBLIC_KEY, kit.make_key_block(KeyFormatType.X_509, der, algorithm, bits)
    )
    public_id = kit.register(s, item, kit.key_attributes(algorithm, bits, PUBLIC_USAGE))
    if public_id is None:
        return None
    if not kit.activate(s, private_id) or not kit.activate(s, public_id):
        return None
    return private_id, public_id


def register_rsa(s: Session) -> tuple[str, str] | None:
    """Registers and activates the RSA key pair of the run (local.rsa_key()):
    (private, public)."""
    return _register_pair(s, local.rsa_key(), CryptographicAlgorithm.RSA, 2048)


def register_rsa_public(s: Session, parameters: kit.CryptoParameters) -> str | None:
    """Registers and activates the RSA public key of the run as a wrapping key,
    with these Cryptographic Parameters as an attribute."""
    der = local.ok(s, local.public_key_to_der(local.rsa_key()))
    if der is None:
        return None
    algorithm = CryptographicAlgorithm.RSA
    block = kit.make_key_block(KeyFormatType.X_509, der, algorithm, 2048)
    attributes = kit.key_attributes(algorithm, 2048, PUBLIC_USAGE)
    attributes.add_item(kit.make_parameters(parameters))
    public_id = kit.register(s, kit.make_key(Tag.PUBLIC_KEY, block), attributes)
    if public_id is None or not kit.activate(s, public_id):
        return None
    return public_id


def _ec_bits(curve: local.Curve) -> int:
    """The KMIP length of a local EC key on `curve`."""
    return {local.Curve.P384: 384, local.Curve.P521: 521}.get(curve, 256)


def register_ec(s: Session, curve: local.Curve) -> tuple[str, str] | None:
    """Registers and activates the EC key pair of the run on `curve`:
    (private, public)."""
    return _register_pair(s, local.ec_key(curve), CryptographicAlgorithm.EC, _ec_bits(curve))


# ---- Managed objects ------------------------------------------------------------


def _symmetric_create_and_get(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    item = kit.get(s, identifier)
    if item is None:
        return False
    return _expect_object(s, item, Tag.SYMMETRIC_KEY)


def _symmetric_register_and_get(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(20, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    got = kit.get_bytes(s, identifier)
    if got is None:
        return False
    return s.ensure(got == material, "Get returned other key material")


def password_object(format_type: int, secret: bytes) -> Item:
    """A Secret Data that is a password in a key block of `format_type`, with
    neither algorithm nor length."""
    return Item.structure(
        Tag.SECRET_DATA,
        Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
        kit.make_key_block(format_type, secret, 0, 0),
    )


def _secret_register_and_get(s: Session, argument: Any) -> bool:
    secret = b"a secret that is not a key"
    attributes = Attributes().add_mask(
        Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY
    )
    identifier = kit.register(s, password_object(KeyFormatType.RAW, secret), attributes)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.SECRET_DATA):
        return False
    kind = kit.child_enumeration(got, Tag.SECRET_DATA_TYPE)
    if not s.ensure(
        kind == SecretDataType.PASSWORD,
        f"the Secret Data Type is {s.enum_name(Tag.SECRET_DATA_TYPE, kind)}",
    ):
        return False
    found = kit.block_bytes(s, got.child(Tag.KEY_BLOCK))
    if found is None:
        return False
    return s.ensure(found == secret, "Get returned another secret")


def _secret_create_and_get(s: Session, argument: Any) -> bool:
    attributes = (
        Attributes()
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
        .add_name(s.new_name())
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SECRET_DATA, attributes=attributes)
    )
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.SECRET_DATA):
        return False
    found = kit.block_bytes(s, got.child(Tag.KEY_BLOCK))
    if found is None:
        return False
    return s.ensure(len(found) == 32, f"the secret has {len(found)} bytes, expected 32")


def _private_create_and_get(s: Session, argument: Any) -> bool:
    pair = kit.create_key_pair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY)
    if pair is None:
        return False
    private_block = kit.get_block(s, pair[0], 0)
    if private_block is None:
        return False
    private_key = private_of(s, private_block)
    if private_key is None:
        return False
    public_block = kit.get_block(s, pair[1], 0)
    if public_block is None:
        return False
    return _same_key(s, private_key, public_of(s, public_block))


def _private_register_and_get(s: Session, argument: Any) -> bool:
    pair = register_rsa(s)
    if pair is None:
        return False
    item = kit.get(s, pair[0])
    if item is None or not _expect_object(s, item, Tag.PRIVATE_KEY):
        return False
    return _same_key(s, private_of(s, kit.key_block(item)), local.rsa_key())


def _public_register_and_get(s: Session, argument: Any) -> bool:
    pair = register_rsa(s)
    if pair is None:
        return False
    item = kit.get(s, pair[1])
    if item is None or not _expect_object(s, item, Tag.PUBLIC_KEY):
        return False
    return _same_key(s, public_of(s, kit.key_block(item)), local.rsa_key())


def _certificate_object(der: bytes) -> Item:
    """A Certificate object with an X.509 certificate."""
    return Item.structure(
        Tag.CERTIFICATE,
        Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        Item.bytes(Tag.CERTIFICATE_VALUE, der),
    )


def _certificate_register_and_get(s: Session, argument: Any) -> bool:
    der = local.ok(s, local.certificate(local.rsa_key(), "kmipkit-interop-certificate"))
    if der is None:
        return False
    identifier = kit.register(s, _certificate_object(der))
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.CERTIFICATE):
        return False
    kind = kit.child_enumeration(got, Tag.CERTIFICATE_TYPE)
    if not s.ensure(
        kind == CertificateType.X_509,
        f"the Certificate Type is {s.enum_name(Tag.CERTIFICATE_TYPE, kind)}",
    ):
        return False
    return s.ensure(
        kit.child_bytes(got, Tag.CERTIFICATE_VALUE) == der, "Get returned another certificate"
    )


def _request_register_and_get(s: Session, argument: Any) -> bool:
    der = local.ok(s, local.certificate_request(local.rsa_key(), "kmipkit-interop-request"))
    if der is None:
        return False
    item = Item.structure(
        Tag.CERTIFICATE_REQUEST,
        Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
        Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, der),
    )
    identifier = kit.register(s, item)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.CERTIFICATE_REQUEST):
        return False
    kind = kit.child_enumeration(got, Tag.CERTIFICATE_REQUEST_TYPE)
    if not s.ensure(
        kind == CertificateRequestType.PKCS_10,
        f"the Certificate Request Type is {s.enum_name(Tag.CERTIFICATE_REQUEST_TYPE, kind)}",
    ):
        return False
    return s.ensure(
        kit.child_bytes(got, Tag.CERTIFICATE_REQUEST_VALUE) == der,
        "Get returned another certificate request",
    )


# An extension value: the standard defines no Opaque Data Type. It is not a
# number of KMIP, so `constants` has no name for it.
VENDOR_OPAQUE_DATA_TYPE = 0x80000001


def _opaque_register_and_get(s: Session, argument: Any) -> bool:
    value = kit.kit_bytes(21, 100)
    item = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, VENDOR_OPAQUE_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, value),
    )
    identifier = kit.register(s, item)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.OPAQUE_OBJECT):
        return False
    if not s.ensure(
        kit.child_bytes(got, Tag.OPAQUE_DATA_VALUE) == value, "Get returned other data"
    ):
        return False
    kind = kit.child_enumeration(got, Tag.OPAQUE_DATA_TYPE)
    return s.ensure(kind == VENDOR_OPAQUE_DATA_TYPE, f"the Opaque Data Type is 0x{kind:08X}")


def _child_integer(parent: Item | None, tag: int) -> int:
    """The Integer `tag` directly inside `parent`; -1 if there is none."""
    child = parent.child(tag) if parent is not None else None
    value = child.get_integer() if child is not None else None
    return -1 if value is None else value


def _split_register_and_get(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(22, 32)
    item = Item.structure(
        Tag.SPLIT_KEY,
        Item.integer(Tag.SPLIT_KEY_PARTS, 3),
        Item.integer(Tag.KEY_PART_IDENTIFIER, 1),
        Item.integer(Tag.SPLIT_KEY_THRESHOLD, 3),
        Item.enumeration(Tag.SPLIT_KEY_METHOD, SplitKeyMethod.XOR),
        kit.make_key_block(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256),
    )
    identifier = kit.register(
        s, item, kit.key_attributes(CryptographicAlgorithm.AES, 256, kit.CIPHER_USAGE)
    )
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.SPLIT_KEY):
        return False
    parts = _child_integer(got, Tag.SPLIT_KEY_PARTS)
    part = _child_integer(got, Tag.KEY_PART_IDENTIFIER)
    threshold = _child_integer(got, Tag.SPLIT_KEY_THRESHOLD)
    method = kit.child_enumeration(got, Tag.SPLIT_KEY_METHOD)
    # The Rust verifier prints the whole Split Key here, with its key
    # material masked; the values compared say the same.
    if not s.ensure(
        parts == 3 and part == 1 and threshold == 3 and method == SplitKeyMethod.XOR,
        f"the split key came back with other values: Split Key Parts {parts}, Key Part "
        f"Identifier {part}, Split Key Threshold {threshold}, Split Key Method "
        f"{s.enum_name(Tag.SPLIT_KEY_METHOD, method)}",
    ):
        return False
    found = kit.block_bytes(s, got.child(Tag.KEY_BLOCK))
    if found is None:
        return False
    return s.ensure(found == material, "Get returned other key material")


def _pgp_create_get_register(s: Session, argument: Any) -> bool:
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
        .add_name(s.new_name())
    )
    created = s.go("Create", CreateRequest(object_type=ObjectType.PGP_KEY, attributes=attributes))
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)
    key = kit.get(s, identifier)
    if key is None or not _expect_object(s, key, Tag.PGP_KEY):
        return False
    version = _child_integer(key, Tag.PGP_KEY_VERSION)
    s.note(
        f"PGP Key Version {version}, key block format "
        f"{_format_name(s, _format_of(key.child(Tag.KEY_BLOCK)))}"
    )
    material = kit.key_material(kit.key_block(key))
    expected = material.clone() if material is not None else None
    copy = kit.register(s, key)
    if copy is None:
        return False
    again = kit.get(s, copy)
    if again is None or not _expect_object(s, again, Tag.PGP_KEY):
        return False
    copied = _child_integer(again, Tag.PGP_KEY_VERSION)
    return s.ensure(
        copied == version, f"the registered copy has PGP Key Version {copied}"
    ) and s.ensure(
        kit.key_material(kit.key_block(again)) == expected,
        "the registered copy has other key material",
    )


# A public key of RFC 4880, with the name `kmipkit-interop`: a new one, of nobody.
_OPENPGP = (
    b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
    b"\n"
    b"mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx\n"
    b"91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5\n"
    b"pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ\n"
    b"rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys\n"
    b"R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/\n"
    b"vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv\n"
    b"cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC\n"
    b"BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ\n"
    b"T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V\n"
    b"QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve\n"
    b"qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu\n"
    b"pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp\n"
    b"bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh\n"
    b"8qQ=\n"
    b"=1heq\n"
    b"-----END PGP PUBLIC KEY BLOCK-----"
)


def _openpgp_packets(key: bytes) -> bytes:
    """The packets of an OpenPGP key, armored or not. A server may write the armor
    again: other lines, other headers, no checksum (RFC 9580, 6.1)."""
    if not key.lstrip().startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        return key
    lines = [line.strip() for line in key.splitlines()]
    body = [one for one in lines if not one.startswith((b"-----", b"=")) and b":" not in one]
    try:
        return base64.b64decode(b"".join(body), validate=True)
    except ValueError:
        return b""


def _pgp_register_made_here(s: Session, argument: Any) -> bool:
    rsa = CryptographicAlgorithm.RSA
    item = Item.structure(
        Tag.PGP_KEY,
        Item.integer(Tag.PGP_KEY_VERSION, 4),
        kit.make_key_block(KeyFormatType.RAW, _OPENPGP, rsa, 2048),
    )
    attributes = kit.key_attributes(rsa, 2048, CryptographicUsageMask.VERIFY)
    identifier = kit.register(s, item, attributes)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.PGP_KEY):
        return False
    version = _child_integer(got, Tag.PGP_KEY_VERSION)
    if not s.ensure(version == 4, f"the key returned has PGP Key Version {version}"):
        return False
    found = _openpgp_packets(kit.key_bytes(s, got) or b"")
    return s.ensure(
        found == _openpgp_packets(_OPENPGP),
        "the key returned is not the key that was stored",
    )


def _object_types(s: Session) -> None:
    area = Area.OBJECT_TYPE

    # [managed-objects/symmetric-key/create-and-get]
    # Get gives a Symmetric Key for a key that the server made.
    # KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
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
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key",
        "Create and Get",
        "Create (Symmetric Key, AES-256); Get",
        _symmetric_create_and_get,
    )
    # [managed-objects/symmetric-key/register-and-get]
    # Get gives the same bytes that were registered.
    # KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
    # 2.1, 6.1.50 in 3.0).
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
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </SymmetricKey>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key",
        "Register and Get",
        "Register (Symmetric Key, Raw); Get",
        _symmetric_register_and_get,
    )

    # [managed-objects/secret-data/register-and-get]
    # Get gives the same Secret Data, a password: its type and its bytes.
    # KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SecretData"/>
    #     <Attributes>
    #       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <SecretData>
    #       <SecretDataType type="Enumeration" value="Password"/>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(26 bytes)"/>
    #         </KeyValue>
    #       </KeyBlock>
    #     </SecretData>
    #   </RequestPayload>
    s.check(
        area,
        "Secret Data",
        "Register and Get",
        "Register (Secret Data, Password, Raw); Get",
        _secret_register_and_get,
    )
    # [managed-objects/secret-data/create-and-get]
    # The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
    # It makes 2 checks: Secret Data | Secret Data (Create).
    # KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
    # It sends, in KMIP 2.1, for Secret Data:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SecretData"/>
    #     <Attributes>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        area,
        "Secret Data",
        "Create and Get",
        "Create (Secret Data, Cryptographic Length 256); Get",
        _secret_create_and_get,
    )
    s.also(Area.KEY_GENERATION, "Secret Data (Create)")

    # [managed-objects/private-key/create-key-pair-and-get]
    # Get gives the private key of a pair that the server made, and it is that of its public key.
    # It makes 2 checks: Private Key | Public Key.
    # KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1,
    # 6.1.11 in 3.0).
    # It sends, in KMIP 2.1, for Private Key:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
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
        area,
        "Private Key",
        "Create Key Pair and Get",
        "Create Key Pair (RSA 2048); Get the private key",
        _private_create_and_get,
    )
    s.also(area, "Public Key")
    # [managed-objects/private-key/register-and-get]
    # Get gives the same private key that was registered.
    # KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="PKCS_8"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(1217 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "Private Key",
        "Register and Get",
        "Register (Private Key, RSA 2048, PKCS#8); Get",
        _private_register_and_get,
    )
    # [managed-objects/public-key]
    # Get gives the same public key that was registered.
    # KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PublicKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PublicKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="X_509"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(294 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PublicKey>
    #   </RequestPayload>
    s.check(
        area,
        "Public Key",
        "Register and Get",
        "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get",
        _public_register_and_get,
    )

    # [managed-objects/certificate]
    # Get gives the same X.509 certificate that was registered, byte for byte.
    # It makes 2 checks: Certificate | Certificate: X.509.
    # KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1, for Certificate:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="Certificate"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <Certificate>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <CertificateValue type="ByteString" value="(bytes)"/>
    #     </Certificate>
    #   </RequestPayload>
    s.check(
        area,
        "Certificate",
        "Register and Get",
        "Register (Certificate, X.509 DER); Get",
        _certificate_register_and_get,
    )
    s.also(Area.KEY_FORMAT, "Certificate: X.509")

    # [managed-objects/certificate-request]
    # Get gives the same PKCS#10 request that was registered, byte for byte.
    # It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
    # KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0, 6.1.43
    # in 2.1, 6.1.50 in 3.0).
    # It sends, in KMIP 2.1, for Certificate Request:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="CertificateRequest"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <CertificateRequest>
    #       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    #       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
    #     </CertificateRequest>
    #   </RequestPayload>
    s.check(
        area,
        "Certificate Request",
        "Register and Get",
        "Register (Certificate Request, PKCS#10 DER); Get",
        _request_register_and_get,
    )
    s.also(Area.KEY_FORMAT, "Certificate Request: PKCS#10")

    # [managed-objects/opaque-object]
    # Get gives the same bytes that were registered, and their type, which is of a vendor.
    # KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
    # 2.1, 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="OpaqueObject"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <OpaqueObject>
    #       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    #       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
    #     </OpaqueObject>
    #   </RequestPayload>
    s.check(
        area,
        "Opaque Object",
        "Register and Get",
        "Register (Opaque Object, a vendor Opaque Data Type); Get",
        _opaque_register_and_get,
    )

    # [managed-objects/split-key/register-and-get]
    # Get gives the same part of a key that was registered: which one it is, of how many, the
    # threshold and its bytes.
    # KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SplitKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <SplitKey>
    #       <SplitKeyParts type="Integer" value="3"/>
    #       <KeyPartIdentifier type="Integer" value="1"/>
    #       <SplitKeyThreshold type="Integer" value="3"/>
    #       <SplitKeyMethod type="Enumeration" value="XOR"/>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </SplitKey>
    #   </RequestPayload>
    s.check(
        area,
        "Split Key",
        "Register and Get",
        "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get",
        _split_register_and_get,
    )

    # [managed-objects/pgp-key/create-get-and-register-what-get]
    # The server makes a PGP key, and what Get gives of it can be registered again as it came.
    # KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PGPKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        area,
        "PGP Key",
        "Create, Get, and Register what Get returned",
        "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
        _pgp_create_get_register,
    )
    # [managed-objects/pgp-key/register-a-key-block-made-here]
    # The server takes a PGP key whose bytes it is not asked to understand.
    # KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    # 6.1.50 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PGPKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PGPKey>
    #       <PGPKeyVersion type="Integer" value="4"/>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(928 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PGPKey>
    #   </RequestPayload>
    s.check(
        area,
        "PGP Key",
        "Register a key block made here",
        "Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives "
        "the same key",
        _pgp_register_made_here,
    )


# ---- Base objects ------------------------------------------------------------------


def _vendor_attribute(s: Session, argument: Any) -> bool:
    # A vendor attribute travels as an Attribute structure.
    vendor = Item.structure(
        Tag.ATTRIBUTE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
        Item.text(Tag.ATTRIBUTE_NAME, "interop-note"),
        Item.text(Tag.ATTRIBUTE_VALUE, "set by the client"),
    )
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, kit.CIPHER_USAGE)
        .add_item(vendor)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)

    reference = Item.structure(
        Tag.ATTRIBUTE_REFERENCE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
        Item.text(Tag.ATTRIBUTE_NAME, "interop-note"),
    )
    answer = s.go(
        "Get Attributes",
        GetAttributesRequest(unique_identifier=identifier, attribute_references=[reference]),
    )
    if answer is None:
        return False
    found = list(answer.attributes)
    return s.ensure(
        kit.items_contain(found, vendor), f"Get Attributes returned {kit.items_line(found)}"
    )


def _credential_in_header(s: Session, argument: Any) -> bool:
    credential = Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
        Item.structure(
            Tag.CREDENTIAL_VALUE,
            Item.text(Tag.USERNAME, "kmipkit-interop-user"),
            Item.text(Tag.PASSWORD, "not checked by a server that trusts the certificate"),
        ),
    )
    if not s.with_credential(credential):
        return False
    answered = (
        s.go(
            "Query",
            QueryRequest(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION]),
        )
        is not None
    )
    # The next check does not inherit the credential.
    s.reconnect()
    return answered


def _device_in_header(s: Session, argument: Any) -> bool:
    credential = Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
        Item.structure(
            Tag.CREDENTIAL_VALUE,
            Item.text(Tag.DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"),
            Item.text(Tag.PASSWORD, "not checked by a server that trusts the certificate"),
            Item.text(Tag.DEVICE_IDENTIFIER, "kmipkit-interop-device"),
            Item.text(Tag.NETWORK_IDENTIFIER, "kmipkit-interop-network"),
            Item.text(Tag.MACHINE_IDENTIFIER, "kmipkit-interop-machine"),
            Item.text(Tag.MEDIA_IDENTIFIER, "kmipkit-interop-media"),
        ),
    )
    if not s.with_credential(credential):
        return False
    answered = (
        s.go(
            "Query",
            QueryRequest(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION]),
        )
        is not None
    )
    # The next check does not inherit the credential.
    s.reconnect()
    return answered


def _no_credential(s: Session, argument: Any) -> bool:
    if option("username") is None:
        s.note("no request of this run has a Credential (no --username)")
    s.reach(Reach(no_credential=True))
    request = QueryRequest(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
    return s.go("Query", request) is not None


def _gcm() -> Item:
    return kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0)


def _nonce_from_client(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(24, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    plaintext = b"the nonce is the client's"
    iv = kit.kit_bytes(25, 12)
    encrypted = s.go(
        "Encrypt",
        EncryptRequest(
            unique_identifier=identifier,
            data=plaintext,
            cryptographic_parameters=_gcm(),
            iv_counter_nonce=iv,
        ),
    )
    if encrypted is None:
        return False
    sealed = local.ok(s, local.seal(local.aes_gcm(material), material, iv, b"", plaintext))
    if sealed is None:
        return False
    ciphertext, tag = sealed
    if not s.ensure(
        encrypted.data == ciphertext,
        "the ciphertext is not AES-GCM under the IV the client gave",
    ):
        return False
    return s.ensure(
        encrypted.authenticated_encryption_tag == tag, "the tag is not the one OpenSSL computes"
    )


def _additional_data(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(26, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    plaintext = b"bound to its header"
    aad = b"header"
    encrypted = s.go(
        "Encrypt",
        EncryptRequest(
            unique_identifier=identifier,
            data=plaintext,
            cryptographic_parameters=gcm_random_iv(),
            authenticated_encryption_additional_data=aad,
        ),
    )
    if encrypted is None:
        return False
    ciphertext = encrypted.data
    iv = encrypted.iv_counter_nonce
    tag = encrypted.authenticated_encryption_tag
    if (
        not s.ensure(ciphertext is not None, "no Data")
        or not s.ensure(iv is not None, "no IV/Counter/Nonce")
        or not s.ensure(tag is not None, "no Authenticated Encryption Tag")
    ):
        return False
    assert ciphertext is not None and iv is not None and tag is not None
    if not kit.is_sealed(s, iv, tag):
        return False
    opened = local.open_aead(local.aes_gcm(material), material, iv, aad, ciphertext, tag)
    if not s.ensure(
        opened is not None and opened == plaintext,
        "OpenSSL cannot open the ciphertext with the same additional data",
    ):
        return False

    def decrypt(additional: bytes) -> DecryptRequest:
        return DecryptRequest(
            unique_identifier=identifier,
            data=ciphertext,
            cryptographic_parameters=_gcm(),
            iv_counter_nonce=iv,
            authenticated_encryption_tag=tag,
            authenticated_encryption_additional_data=additional,
        )

    same = s.go("Decrypt with the same additional data", decrypt(aad))
    if same is None or not s.ensure(same.data == plaintext, "Decrypt returned other data"):
        return False
    if s.go("Decrypt with other additional data", decrypt(b"another header")) is not None:
        return s.fail_wrong("Decrypt accepted other additional data")
    if not s.was_refused():
        return False
    s.note(f"Decrypt with other additional data: {s.refusal_reason()}")
    s.forgive()
    return True


def _hash_in_parts(s: Session, argument: Any) -> bool:
    parameters = kit.make_parameters(
        kit.CryptoParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
    )
    first = s.go(
        "Hash (Init)",
        HashRequest(cryptographic_parameters=parameters, data=b"a", init_indicator=True),
    )
    if first is None:
        return False
    correlation = first.correlation_value
    if not s.ensure(correlation is not None, "no Correlation Value after Init Indicator"):
        return False
    middle = s.go(
        "Hash (middle)",
        HashRequest(cryptographic_parameters=parameters, data=b"b", correlation_value=correlation),
    )
    if middle is None:
        return False
    correlation = middle.correlation_value or correlation
    last = s.go(
        "Hash (Final)",
        HashRequest(
            cryptographic_parameters=parameters,
            data=b"c",
            correlation_value=correlation,
            final_indicator=True,
        ),
    )
    if last is None:
        return False
    expected = local.ok(s, local.hashed(HashingAlgorithm.SHA_256, b"abc"))
    if expected is None:
        return False
    return s.ensure(last.data == expected, "the digest of the parts is not SHA-256 of the whole")


def _mac_in_parts(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(27, 32)
    identifier = kit.register_symmetric(
        s, CryptographicAlgorithm.HMAC_SHA256, material, kit.MAC_USAGE
    )
    if identifier is None:
        return False
    parameters = kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0)
    first = s.go(
        "MAC (Init)",
        MacRequest(
            unique_identifier=identifier,
            data=b"one ",
            cryptographic_parameters=parameters,
            init_indicator=True,
        ),
    )
    if first is None:
        return False
    correlation = first.correlation_value
    if not s.ensure(correlation is not None, "no Correlation Value after Init Indicator"):
        return False
    middle = s.go(
        "MAC (middle)",
        MacRequest(
            unique_identifier=identifier,
            data=b"two ",
            cryptographic_parameters=parameters,
            correlation_value=correlation,
        ),
    )
    if middle is None:
        return False
    correlation = middle.correlation_value or correlation
    last = s.go(
        "MAC (Final)",
        MacRequest(
            unique_identifier=identifier,
            data=b"three",
            cryptographic_parameters=parameters,
            correlation_value=correlation,
            final_indicator=True,
        ),
    )
    if last is None:
        return False
    expected = local.ok(s, local.hmac(HashingAlgorithm.SHA_256, material, b"one two three"))
    if expected is None:
        return False
    return s.ensure(last.mac_data == expected, "the MAC of the parts is not the MAC of the whole")


def _or_empty(data: bytes | None) -> bytes:
    """What an absent Data of a response adds to the parts joined: nothing."""
    return data if data is not None else b""


def _cipher_in_parts(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(28, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    iv = kit.kit_bytes(29, 16)
    parameters = kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.CBC, PaddingMethod.PKCS5)
    head, tail = kit.kit_bytes(30, 32), kit.kit_bytes(31, 20)

    first = s.go(
        "Encrypt (Init)",
        EncryptRequest(
            unique_identifier=identifier,
            data=head,
            cryptographic_parameters=parameters,
            iv_counter_nonce=iv,
            init_indicator=True,
        ),
    )
    if first is None:
        return False
    if not s.ensure(
        first.correlation_value is not None, "no Correlation Value after Init Indicator"
    ):
        return False
    last = s.go(
        "Encrypt (Final)",
        EncryptRequest(
            unique_identifier=identifier,
            data=tail,
            cryptographic_parameters=parameters,
            correlation_value=first.correlation_value,
            final_indicator=True,
        ),
    )
    if last is None:
        return False
    ciphertext = _or_empty(first.data) + _or_empty(last.data)
    whole = head + tail
    expected = local.ok(s, local.crypt("aes-256-cbc", True, material, iv, whole, True))
    if expected is None:
        return False
    if not s.ensure(
        ciphertext == expected, "the ciphertext of the parts is not the ciphertext of the whole"
    ):
        return False

    # The ciphertext is the expected one: 64 bytes, split after two blocks.
    first_plain = s.go(
        "Decrypt (Init)",
        DecryptRequest(
            unique_identifier=identifier,
            data=ciphertext[:32],
            cryptographic_parameters=parameters,
            iv_counter_nonce=iv,
            init_indicator=True,
        ),
    )
    if first_plain is None:
        return False
    if not s.ensure(
        first_plain.correlation_value is not None, "no Correlation Value after Init Indicator"
    ):
        return False
    last_plain = s.go(
        "Decrypt (Final)",
        DecryptRequest(
            unique_identifier=identifier,
            data=ciphertext[32:],
            cryptographic_parameters=parameters,
            correlation_value=first_plain.correlation_value,
            final_indicator=True,
        ),
    )
    if last_plain is None:
        return False
    plaintext = _or_empty(first_plain.data) + _or_empty(last_plain.data)
    return s.ensure(
        plaintext == whole, "the plaintext of the parts is not the plaintext of the whole"
    )


def _base_objects(s: Session) -> None:
    area = Area.BASE_OBJECT

    # [base-objects/attribute]
    # The server keeps an attribute of a vendor that it does not know, and gives it back with its
    # value.
    # It makes 2 checks: Attribute | Vendor Attribute.
    # KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference (5.5).
    # It sends, in KMIP 2.1, for Attribute:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Attribute>
    #         <VendorIdentification type="TextString" value="kmipkit"/>
    #         <AttributeName type="TextString" value="interop-note"/>
    #         <AttributeValue type="TextString" value="set by the client"/>
    #       </Attribute>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        area,
        "Attribute",
        "a vendor attribute, set with Create and read back",
        "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute "
        "Value: Text String); Get Attributes (Attribute Reference: vendor, name)",
        _vendor_attribute,
    )
    s.also(Area.ATTRIBUTE, "Vendor Attribute")

    # [base-objects/credential/username-and-password-in-the-request]
    # The server answers a request with a user name and a password: those of --username, if it gives
    # them.
    # KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <Authentication>
    #         <Credential>
    #           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
    #           <CredentialValue>
    #             <Username type="TextString" value="kmipkit-interop-user"/>
    #             <Password type="TextString"
    #                 value="not checked by a server that trusts the certificate"/>
    #           </CredentialValue>
    #         </Credential>
    #       </Authentication>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        area,
        "Credential",
        "Username and Password in the request header",
        "Query with a Credential (Username and Password)",
        _credential_in_header,
    )
    # [base-objects/credential/device-in-the-request-header]
    # The server answers a request whose client says which device it is.
    # KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <Authentication>
    #         <Credential>
    #           <CredentialType type="Enumeration" value="Device"/>
    #           <CredentialValue>
    #             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
    #             <Password type="TextString"
    #                 value="not checked by a server that trusts the certificate"/>
    #             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
    #             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
    #             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
    #             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
    #           </CredentialValue>
    #         </Credential>
    #       </Authentication>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        area,
        "Credential",
        "Device in the request header",
        "Query with a Credential (Device: serial number, password, device, network, machine "
        "and media identifiers)",
        _device_in_header,
    )
    # [base-objects/credential/none-in-the-request-header]
    # The server answers a client that sends no Credential, and is known by its certificate alone.
    # KMIP: Authentication (9.4).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        area,
        "Credential",
        "none in the request header",
        "Query (Server Information) without a Credential, even if --username gives one",
        _no_credential,
    )

    # [base-objects/nonce]
    # With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes and the
    # same tag.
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
    #     <Data type="ByteString" value="(25 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
    #   </RequestPayload>
    s.check(
        area,
        "Nonce",
        "IV/Counter/Nonce given by the client",
        "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL",
        _nonce_from_client,
    )

    # [base-objects/authenticated-encryption-additional-data]
    # The additional data protects the message: OpenSSL opens it with them, and Decrypt gives the
    # data with the same ones and refuses others.
    # KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
    # (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <RandomIV type="Boolean" value="true"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(19 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
    #   </RequestPayload>
    s.check(
        area,
        "Authenticated Encryption Additional Data",
        "AES-GCM with additional data",
        "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; "
        "Decrypt with the same Additional Data, then with other (must fail)",
        _additional_data,
    )

    # [base-objects/correlation-value/hash-in-three-parts]
    # A hash made in three requests is that of the three parts together. The server gives a
    # Correlation Value with the first, and the others carry it.
    # It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    # KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
    # 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash (6.1.23 in
    # 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
    # It sends, in KMIP 2.1, for Correlation Value:
    #   <Operation type="Enumeration" value="Hash"/>
    #   <RequestPayload>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="61"/>
    #     <InitIndicator type="Boolean" value="true"/>
    #   </RequestPayload>
    s.check(
        area,
        "Correlation Value",
        "Hash in three parts",
        'Hash (SHA-256, Init Indicator, "a"); Hash (Correlation Value, "b"); Hash '
        '(Correlation Value, Final Indicator, "c"); compare with SHA-256 of "abc"',
        _hash_in_parts,
    )
    s.also(area, "Init Indicator")
    s.also(area, "Final Indicator")

    # [base-objects/correlation-value/mac-in-three-parts]
    # A MAC made in three requests is the one that OpenSSL computes of the three parts together.
    # It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    # KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
    # 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC (6.1.31 in
    # 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
    # It sends, in KMIP 2.1, for Correlation Value:
    #   <Operation type="Enumeration" value="MAC"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="6F6E6520"/>
    #     <InitIndicator type="Boolean" value="true"/>
    #   </RequestPayload>
    s.check(
        area,
        "Correlation Value",
        "MAC in three parts",
        "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC "
        "(Correlation Value, Final Indicator); compare with OpenSSL",
        _mac_in_parts,
    )
    s.also(area, "Init Indicator")
    s.also(area, "Final Indicator")

    # [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
    # Data encrypted in several requests are what OpenSSL gives for all of it, and are decrypted in
    # several requests too.
    # It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    # KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17 in
    # 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Encrypt (6.1.17 in
    # 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
    # It sends, in KMIP 2.1, for Correlation Value:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="CBC"/>
    #       <PaddingMethod type="Enumeration" value="PKCS5"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
    #     <InitIndicator type="Boolean" value="true"/>
    #   </RequestPayload>
    s.check(
        area,
        "Correlation Value",
        "Encrypt and Decrypt in parts (AES-256-CBC)",
        "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation "
        "Value, Final Indicator); the same with Decrypt; compare with OpenSSL",
        _cipher_in_parts,
    )
    s.also(area, "Init Indicator")
    s.also(area, "Final Indicator")


# ---- Transparent key structures -----------------------------------------------------


@dataclass(frozen=True)
class _NumberField:
    """One number of a transparent key structure: its tag, and the name
    OpenSSL gives it in a key."""

    tag: int
    parameter: str
    optional: bool = False  # left out if the key does not have it


# The Diffie-Hellman group of RFC 5114 section 2.3: 2048 bits with a 256-bit
# subgroup (OpenSSL's "dh_2048_256").
_RFC5114_P = int(
    "87a8e61db4b6663cffbbd19c651959998ceef608660dd0f25d2ceed4435e3b00e00df8f1d61957d4faf7df45"
    "61b2aa3016c3d91134096faa3bf4296d830e9a7c209e0c6497517abd5a8a9d306bcf67ed91f9e6725b4758c0"
    "22e0b1ef4275bf7b6c5bfc11d45f9088b941f54eb1e59bb8bc39a0bf12307f5c4fdb70c581b23f76b63acae1"
    "caa6b7902d52526735488a0ef13c6d9a51bfa4ab3ad8347796524d8ef6a167b5a41825d967e144e514056425"
    "1ccacb83e6b486f6b3ca3f7971506026c0b857f689962856ded4010abd0be621c3a3960a54e710c375f2637"
    "5d7014103a4b54330c198af126116d2276e11715f693877fad7ef09cadb094ae91e1a1597",
    16,
)
_RFC5114_G = int(
    "3fb32c9b73134d0b2e77506660edbd484ca7b18f21ef205407f4793a1a0ba12510dbc15077be463fff4fed4a"
    "ac0bb555be3a6c1b0c6b47b1bc3773bf7e8c6f62901228f8c28cbb18a55ae31341000a650196f931c77a57f2"
    "ddf463e5e9ec144b777de62aaab8a8628ac376d282d6ed3864e67982428ebc831d14348f6f2f9193b5045af2"
    "767164e1dfc967c1fb3f2e55a4bd1bffe83b9c80d052b985d182ea0adb2a3b7313d3fe14c8484b1e052588b9"
    "b7d2bbd2df016199ecd06e1557cd0915b3353bbb64e0ec377fd028370df92b52c7891428cdc67eb6184b523d"
    "1db246c32f63078490f00ef8d647d148d47954515e2327cfef98c582664b4c0f6cc41659",
    16,
)
_RFC5114_Q = int("8cf83642a709a097b447997640129da299b1a47d1eb3750ba308b0fe64f5fbd3", 16)


def _dh_key() -> dh.DHPrivateKey | None:
    """A new Diffie-Hellman key of the 2048-bit group with a 256-bit subgroup
    of RFC 5114 (one that keeps the Q of its group); None if it cannot be
    made."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return (
                dh.DHParameterNumbers(_RFC5114_P, _RFC5114_G, _RFC5114_Q)
                .parameters()
                .generate_private_key()
            )
    except (ValueError, TypeError) as error:
        local._failed(error)
        return None


def _key_number(key: Any, parameter: str) -> bytes | None:
    """local.key_number, and the numbers of a DH key too."""
    with warnings.catch_warnings():
        # cryptography warns that finite-field DH is deprecated.
        warnings.simplefilter("ignore")
        is_dh = isinstance(key, dh.DHPrivateKey)
    if is_dh:
        numbers = key.private_numbers()
        group = numbers.public_numbers.parameter_numbers
        value: int | None = {
            "p": group.p,
            "q": group.q,
            "g": group.g,
            "pub": numbers.public_numbers.y,
            "priv": numbers.x,
        }.get(parameter)
        if value is None:
            local._failed(f"the key has no {parameter}")
            return None
        return value.to_bytes((value.bit_length() + 7) // 8, "big")
    return local.key_number(key, parameter)


def _key_numbers(s: Session, key: Any, fields: tuple[_NumberField, ...]) -> Item | None:
    """A Key Material structure with these numbers of `key`, as Big Integers.
    None, with the failure recorded, if the key does not have one of them."""
    material = Item.structure(Tag.KEY_MATERIAL)
    for number_field in fields:
        number = _key_number(key, number_field.parameter)
        if number is None:
            if number_field.optional:
                continue
            local.ok(s, None)
            return None
        material.add(Item.big_integer(number_field.tag, _signed_number(number)))
    return material


def _register_transparent(
    s: Session,
    tag: int,
    format_type: int,
    material: Item,
    algorithm: int,
    bits: int,
    usage: int,
) -> str | None:
    """Registers a key that is a transparent structure: `material` is its
    Key Material. `tag` is that of the object (Tag.PRIVATE_KEY...)."""
    item = kit.make_key(tag, kit.make_transparent_block(format_type, material, algorithm, bits))
    return kit.register(s, item, kit.key_attributes(algorithm, bits, usage))


def _transparent_symmetric(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(40, 32)
    structure = Item.structure(Tag.KEY_MATERIAL, Item.bytes(Tag.KEY, material))
    identifier = _register_transparent(
        s,
        Tag.SYMMETRIC_KEY,
        KeyFormatType.TRANSPARENT_SYMMETRIC_KEY,
        structure,
        CryptographicAlgorithm.AES,
        256,
        kit.CIPHER_USAGE,
    )
    if identifier is None:
        return False
    block = kit.get_block(s, identifier, KeyFormatType.RAW)
    if block is None or not _expect_format(s, block, KeyFormatType.RAW):
        return False
    found = kit.block_bytes(s, block)
    if found is None or not s.ensure(found == material, "Get returned other key material"):
        return False
    transparent = kit.get_block(s, identifier, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
    if transparent is None or not _expect_format(
        s, transparent, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY
    ):
        return False
    got = kit.key_material(transparent)
    return s.ensure(
        got is not None
        and got.type == ItemType.STRUCTURE
        and kit.child_bytes(got, Tag.KEY) == material,
        "the transparent structure holds other key material",
    )


_RSA_PRIVATE_FIELDS = (
    _NumberField(Tag.MODULUS, "n"),
    _NumberField(Tag.PRIVATE_EXPONENT, "d"),
    _NumberField(Tag.PUBLIC_EXPONENT, "e"),
    _NumberField(Tag.P, "rsa-factor1"),
    _NumberField(Tag.Q, "rsa-factor2"),
    _NumberField(Tag.PRIME_EXPONENT_P, "rsa-exponent1"),
    _NumberField(Tag.PRIME_EXPONENT_Q, "rsa-exponent2"),
    _NumberField(Tag.CRT_COEFFICIENT, "rsa-coefficient1"),
)


def _transparent_rsa_private(s: Session, argument: Any) -> bool:
    material = _key_numbers(s, local.rsa_key(), _RSA_PRIVATE_FIELDS)
    if material is None:
        return False
    identifier = _register_transparent(
        s,
        Tag.PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
        material,
        CryptographicAlgorithm.RSA,
        2048,
        SIGN,
    )
    if identifier is None:
        return False
    return _get_is_key(
        s, identifier, KeyFormatType.PKCS_8, 0, True, local.rsa_key()
    ) and _get_is_key(
        s,
        identifier,
        KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
        True,
        local.rsa_key(),
    )


@dataclass(frozen=True)
class _GeneratedPair:
    """A pair the server generates, each key got in its transparent
    structure: both must be the same key."""

    algorithm: int
    bits: int
    curve: int
    private_format: int
    public_format: int


def _transparent_generated(s: Session, argument: Any) -> bool:
    pair: _GeneratedPair = argument
    ids = kit.create_key_pair(s, pair.algorithm, pair.bits, pair.curve, SIGN, VERIFY)
    if ids is None:
        return False
    private_block = kit.get_block(s, ids[0], pair.private_format)
    if private_block is None or not _expect_format(s, private_block, pair.private_format):
        return False
    public_block = kit.get_block(s, ids[1], pair.public_format)
    if public_block is None or not _expect_format(s, public_block, pair.public_format):
        return False
    private_key = private_of(s, private_block)
    if private_key is None:
        return False
    return _same_key(s, private_key, public_of(s, public_block))


def _transparent_rsa_public(s: Session, argument: Any) -> bool:
    fields = (_NumberField(Tag.MODULUS, "n"), _NumberField(Tag.PUBLIC_EXPONENT, "e"))
    material = _key_numbers(s, local.rsa_key(), fields)
    if material is None:
        return False
    identifier = _register_transparent(
        s,
        Tag.PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
        material,
        CryptographicAlgorithm.RSA,
        2048,
        VERIFY,
    )
    if identifier is None:
        return False
    return _public_key_is(s, identifier, local.rsa_key()) and _get_is_key(
        s,
        identifier,
        KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
        False,
        local.rsa_key(),
    )


def _transparent_ec_private(s: Session, argument: Any) -> bool:
    key = local.ec_key(CURVE)
    d = local.ok(s, local.key_number(key, "priv"))
    if d is None:
        return False
    material = Item.structure(
        Tag.KEY_MATERIAL,
        Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
        Item.big_integer(Tag.D, _signed_number(d)),
    )
    identifier = _register_transparent(
        s,
        Tag.PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
        material,
        CryptographicAlgorithm.EC,
        256,
        SIGN,
    )
    if identifier is None:
        return False
    return _get_is_key(s, identifier, KeyFormatType.PKCS_8, 0, True, key) and _get_is_key(
        s,
        identifier,
        KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
        True,
        key,
    )


def _transparent_ec_public(s: Session, argument: Any) -> bool:
    key = local.ec_key(CURVE)
    point = local.ok(s, local.ec_point(key))
    if point is None:
        return False
    material = Item.structure(
        Tag.KEY_MATERIAL,
        Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
        Item.bytes(Tag.Q_STRING, point),
    )
    identifier = _register_transparent(
        s,
        Tag.PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
        material,
        CryptographicAlgorithm.EC,
        256,
        VERIFY,
    )
    if identifier is None:
        return False
    return _get_is_key(
        s,
        identifier,
        KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
        False,
        key,
    )


@dataclass(frozen=True)
class _NumbersCase:
    """A key of four or five numbers registered in its transparent structure
    (DSA and DH): what is registered and what Get must return."""

    dh: bool  # a new DH key of the RFC 5114 group; else the DSA key of the run
    tag: int  # of the object
    format_type: int
    algorithm: int
    usage: int
    fields: tuple[_NumberField, ...] = field(default=())


def _same_numbers(found: Item | None, expected: Item, fields: tuple[_NumberField, ...]) -> bool:
    """Whether two structures hold the same numbers in these fields, whatever
    their leading zeros. The optional ones are not compared."""
    if found is None or found.type != ItemType.STRUCTURE:
        return False
    return all(
        number_field.optional
        or _number_of(found, number_field.tag) == _number_of(expected, number_field.tag)
        for number_field in fields
    )


def _transparent_numbers(s: Session, argument: Any) -> bool:
    case: _NumbersCase = argument
    key: Any = _dh_key() if case.dh else local.dsa_key()
    if local.ok(s, key) is None:
        return False
    material = _key_numbers(s, key, case.fields)
    if material is None:
        return False
    # What Get returns is compared with a copy of what is registered.
    expected = material.clone()
    identifier = _register_transparent(
        s, case.tag, case.format_type, material, case.algorithm, 2048, case.usage
    )
    if identifier is None:
        return False
    got = kit.get_block(s, identifier, 0)
    if got is None or not _expect_format(s, got, case.format_type):
        return False
    return s.ensure(
        _same_numbers(kit.key_material(got), expected, case.fields),
        f"Get returned another {'DH' if case.dh else 'DSA'} key",
    )


def _transparent_keys(s: Session) -> None:
    area = Area.TRANSPARENT_KEY

    # [transparent-keys/symmetric-key]
    # A key registered in this structure is given back in it and as its bytes.
    # It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
    # KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
    # It sends, in KMIP 2.1, for Symmetric Key:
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
    #         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <Key type="ByteString" value="(32 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </SymmetricKey>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key",
        "Register in this structure, Get in it and in Raw",
        "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key "
        "Format Type Transparent Symmetric Key)",
        _transparent_symmetric,
    )
    s.also(Area.KEY_FORMAT, "Symmetric Key: Transparent Symmetric Key")

    # [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
    # A key registered with all its numbers is the same key in PKCS#8 and in this structure.
    # It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
    # KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <Modulus type="BigInteger" value="(264 bytes)"/>
    #             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
    #             <PublicExponent type="BigInteger" value="0000000000010001"/>
    #             <P type="BigInteger" value="(136 bytes)"/>
    #             <Q type="BigInteger" value="(136 bytes)"/>
    #             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
    #             <PrimeExponentQ type="BigInteger" value="(128 bytes)"/>
    #             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "RSA Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); "
        "Get (Transparent RSA Private Key)",
        _transparent_rsa_private,
    )
    s.also(Area.KEY_FORMAT, "RSA Private Key: Transparent RSA Private Key")
    rsa_pair = _GeneratedPair(
        CryptographicAlgorithm.RSA,
        2048,
        0,
        KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
    )
    # [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
    # Both keys of a pair that the server made are given in their structures, with the same modulus.
    # It makes 2 checks: RSA Private Key | RSA Public Key.
    # KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA Public Key
    # (3.8 in 2.0 and 2.1, 3.9 in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
    #   </RequestPayload>
    s.check(
        area,
        "RSA Private Key",
        "Get a key the server generated",
        "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public "
        "(Transparent RSA Public Key); compare the moduli",
        _transparent_generated,
        rsa_pair,
    )
    s.also(area, "RSA Public Key")

    # [transparent-keys/rsa-public-key]
    # A key registered with its two numbers is the same key in X.509 and in this structure.
    # It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
    # KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
    # It sends, in KMIP 2.1, for RSA Public Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PublicKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PublicKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <Modulus type="BigInteger" value="(264 bytes)"/>
    #             <PublicExponent type="BigInteger" value="0000000000010001"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PublicKey>
    #   </RequestPayload>
    s.check(
        area,
        "RSA Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA "
        "Public Key)",
        _transparent_rsa_public,
    )
    s.also(Area.KEY_FORMAT, "RSA Public Key: Transparent RSA Public Key")

    # [transparent-keys/ec-private-key/register-in-this-structure-and-get]
    # A key registered with its curve and its number is the same key in PKCS#8 and in this
    # structure.
    # It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
    # KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
    # It sends, in KMIP 2.1, for EC Private Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <RecommendedCurve type="Enumeration" value="P_256"/>
    #             <D type="BigInteger" value="(32 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "EC Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get "
        "(Transparent EC Private Key)",
        _transparent_ec_private,
    )
    s.also(Area.KEY_FORMAT, "EC Private Key: Transparent EC Private Key")
    ec_pair = _GeneratedPair(
        CryptographicAlgorithm.EC,
        256,
        RecommendedCurve.P_256,
        KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
    )
    # [transparent-keys/ec-private-key/get-a-key-the-server-generated]
    # Both keys of a pair that the server made are given in their structures: the point of the
    # public key is that of the private one.
    # It makes 2 checks: EC Private Key | EC Public Key.
    # KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC Public Key
    # (3.12 in 2.0 and 2.1, 3.13 in 3.0).
    # It sends, in KMIP 2.1, for EC Private Key:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
    #   </RequestPayload>
    s.check(
        area,
        "EC Private Key",
        "Get a key the server generated",
        "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public "
        "(Transparent EC Public Key); compare",
        _transparent_generated,
        ec_pair,
    )
    s.also(area, "EC Public Key")

    # [transparent-keys/ec-public-key]
    # A key registered with its curve and its point is given back with the same ones.
    # It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
    # KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
    # It sends, in KMIP 2.1, for EC Public Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PublicKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PublicKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <RecommendedCurve type="Enumeration" value="P_256"/>
    #             <QString type="ByteString" value="(65 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </PublicKey>
    #   </RequestPayload>
    s.check(
        area,
        "EC Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get "
        "(Transparent EC Public Key)",
        _transparent_ec_public,
    )
    s.also(Area.KEY_FORMAT, "EC Public Key: Transparent EC Public Key")

    dsa_private = _NumbersCase(
        False,
        Tag.PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_DSA_PRIVATE_KEY,
        CryptographicAlgorithm.DSA,
        SIGN,
        (
            _NumberField(Tag.P, "p"),
            _NumberField(Tag.Q, "q"),
            _NumberField(Tag.G, "g"),
            _NumberField(Tag.X, "priv"),
        ),
    )
    # [transparent-keys/dsa-private-key]
    # A key registered with its numbers is given back with the same ones.
    # It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
    # KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
    # It sends, in KMIP 2.1, for DSA Private Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <P type="BigInteger" value="(264 bytes)"/>
    #             <Q type="BigInteger" value="(40 bytes)"/>
    #             <G type="BigInteger" value="(256 bytes)"/>
    #             <X type="BigInteger" value="(32 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "DSA Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get",
        _transparent_numbers,
        dsa_private,
    )
    s.also(Area.KEY_FORMAT, "DSA Private Key: Transparent DSA Private Key")

    dsa_public = _NumbersCase(
        False,
        Tag.PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_DSA_PUBLIC_KEY,
        CryptographicAlgorithm.DSA,
        VERIFY,
        (
            _NumberField(Tag.P, "p"),
            _NumberField(Tag.Q, "q"),
            _NumberField(Tag.G, "g"),
            _NumberField(Tag.Y, "pub"),
        ),
    )
    # [transparent-keys/dsa-public-key]
    # A key registered with its numbers is given back with the same ones.
    # It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
    # KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
    # It sends, in KMIP 2.1, for DSA Public Key:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PublicKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PublicKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <P type="BigInteger" value="(264 bytes)"/>
    #             <Q type="BigInteger" value="(40 bytes)"/>
    #             <G type="BigInteger" value="(256 bytes)"/>
    #             <Y type="BigInteger" value="(256 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PublicKey>
    #   </RequestPayload>
    s.check(
        area,
        "DSA Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get",
        _transparent_numbers,
        dsa_public,
    )
    s.also(Area.KEY_FORMAT, "DSA Public Key: Transparent DSA Public Key")

    # Of a DH key the format Get answers in is all that is looked at; J,
    # which is optional, is not sent.
    dh_private = _NumbersCase(
        True,
        Tag.PRIVATE_KEY,
        KeyFormatType.TRANSPARENT_DH_PRIVATE_KEY,
        CryptographicAlgorithm.DH,
        CryptographicUsageMask.KEY_AGREEMENT,
        (
            _NumberField(Tag.P, "p"),
            _NumberField(Tag.Q, "q", True),
            _NumberField(Tag.G, "g"),
            _NumberField(Tag.X, "priv"),
        ),
    )
    # [transparent-keys/dh-private-key]
    # A key registered with its numbers is given back with the same ones.
    # KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="DH"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <P type="BigInteger" value="(264 bytes)"/>
    #             <Q type="BigInteger" value="(40 bytes)"/>
    #             <G type="BigInteger" value="(256 bytes)"/>
    #             <X type="BigInteger" value="(32 bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="DH"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "DH Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get",
        _transparent_numbers,
        dh_private,
    )
    dh_public = _NumbersCase(
        True,
        Tag.PUBLIC_KEY,
        KeyFormatType.TRANSPARENT_DH_PUBLIC_KEY,
        CryptographicAlgorithm.DH,
        CryptographicUsageMask.KEY_AGREEMENT,
        (
            _NumberField(Tag.P, "p"),
            _NumberField(Tag.Q, "q", True),
            _NumberField(Tag.G, "g"),
            _NumberField(Tag.Y, "pub"),
        ),
    )
    # [transparent-keys/dh-public-key]
    # A key registered with its numbers is given back with the same ones.
    # KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="PublicKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="DH"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <PublicKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
    #         <KeyValue>
    #           <KeyMaterial>
    #             <P type="BigInteger" value="(264 bytes)"/>
    #             <Q type="BigInteger" value="(40 bytes)"/>
    #             <G type="BigInteger" value="(256 bytes)"/>
    #             <Y type="BigInteger" value="(bytes)"/>
    #           </KeyMaterial>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="DH"/>
    #         <CryptographicLength type="Integer" value="2048"/>
    #       </KeyBlock>
    #     </PublicKey>
    #   </RequestPayload>
    s.check(
        area,
        "DH Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get",
        _transparent_numbers,
        dh_public,
    )


# ---- Key format types: symmetric keys and secrets ----------------------------------


def _raw_by_default(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    block = kit.get_block(s, identifier, 0)
    if block is None:
        return False
    return _expect_format(s, block, KeyFormatType.RAW)


def _raw_asked_for(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(41, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    block = kit.get_block(s, identifier, KeyFormatType.RAW)
    if block is None or not _expect_format(s, block, KeyFormatType.RAW):
        return False
    found = kit.block_bytes(s, block)
    if found is None or not s.ensure(found == material, "Get returned other key material"):
        return False
    out = kit.export(
        s, ExportRequest(unique_identifier=identifier, key_format_type=KeyFormatType.RAW)
    )
    if out is None:
        return False
    exported = kit.key_bytes(s, out.object)
    return s.ensure(
        exported is not None and exported == material,
        f"Export returned {kit.describe(s, out.object)}",
    )


def _transparent_symmetric_generated(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    raw = kit.get_bytes(s, identifier)
    if raw is None:
        return False
    block = kit.get_block(s, identifier, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
    if block is None or not _expect_format(s, block, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY):
        return False
    found = kit.block_bytes(s, block)
    if found is None:
        return False
    return s.ensure(found == raw, "the transparent structure holds other key material")


def _opaque_asked_for(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, kit.CIPHER_USAGE)
    if identifier is None:
        return False
    block = kit.get_block(s, identifier, KeyFormatType.OPAQUE)
    if block is None:
        return False
    return _expect_format(s, block, KeyFormatType.OPAQUE)


def _secret_raw_by_default(s: Session, argument: Any) -> bool:
    identifier = register_password(s, b"a password")
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.SECRET_DATA):
        return False
    return _expect_format(s, got.child(Tag.KEY_BLOCK), KeyFormatType.RAW)


def _secret_opaque(s: Session, argument: Any) -> bool:
    secret = kit.kit_bytes(42, 24)
    identifier = kit.register(s, password_object(KeyFormatType.OPAQUE, secret))
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None or not _expect_object(s, got, Tag.SECRET_DATA):
        return False
    block = got.child(Tag.KEY_BLOCK)
    s.note(f"returned as {_format_name(s, _format_of(block))}")
    found = kit.block_bytes(s, block)
    if found is None:
        return False
    return s.ensure(found == secret, "Get returned another secret")


def _symmetric_formats(s: Session) -> None:
    area = Area.KEY_FORMAT

    # [key-formats/symmetric-key-raw/the-default-format-of-get]
    # Get without a format gives a symmetric key as its bytes: Raw.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key: Raw",
        "the default format of Get",
        "Create (AES-256); Get without Key Format Type",
        _raw_by_default,
    )
    # [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
    # Get and Export give the bytes that were registered when they are asked for Raw.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
    # 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="Raw"/>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key: Raw",
        "Get and Export asking for the format",
        "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)",
        _raw_asked_for,
    )
    # [key-formats/symmetric-key-transparent-symmetric-key]
    # A key that the server made is the same in this structure and as its bytes.
    # It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0 and
    # 2.1, 3.5 in 3.0).
    # It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key: Transparent Symmetric Key",
        "Get a key the server generated",
        "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
        _transparent_symmetric_generated,
    )
    s.also(Area.TRANSPARENT_KEY, "Symmetric Key")
    # [key-formats/symmetric-key-opaque]
    # The server gives a symmetric key as Opaque when it is asked for so.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="Opaque"/>
    #   </RequestPayload>
    s.check(
        area,
        "Symmetric Key: Opaque",
        "Get asking for the format",
        "Create (AES-256); Get (Key Format Type Opaque)",
        _opaque_asked_for,
    )

    # [key-formats/secret-data-raw]
    # Get without a format gives a secret as its bytes: Raw.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in
    # 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        "Secret Data: Raw",
        "the default format of Get",
        "Register (Secret Data, Raw); Get without Key Format Type",
        _secret_raw_by_default,
    )
    # [key-formats/secret-data-opaque]
    # A secret registered as Opaque is given back with the same bytes.
    # KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
    # 4.29 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SecretData"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <SecretData>
    #       <SecretDataType type="Enumeration" value="Password"/>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Opaque"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(24 bytes)"/>
    #         </KeyValue>
    #       </KeyBlock>
    #     </SecretData>
    #   </RequestPayload>
    s.check(
        area,
        "Secret Data: Opaque",
        "Register in the format and Get",
        "Register (Secret Data, Opaque key block); Get",
        _secret_opaque,
    )


# ---- Key format types: RSA and EC keys -----------------------------------------------


@dataclass(frozen=True)
class _FormatCase:
    """One check of the formats of the RSA or the EC key pair of the run."""

    row: str
    ec: bool  # the EC key pair; else the RSA one
    private: bool  # the private key; else the public one
    format_type: int  # the Key Format Type the check is about
    sent: str | None = None


def _local_key(case: _FormatCase) -> Any:
    return local.ec_key(CURVE) if case.ec else local.rsa_key()


def _register_case_key(s: Session, case: _FormatCase) -> str | None:
    """Registers the key pair of the case and gives the key it is about."""
    pair = register_ec(s, CURVE) if case.ec else register_rsa(s)
    if pair is None:
        return None
    return pair[0] if case.private else pair[1]


def _default_format(s: Session, argument: Any) -> bool:
    """Get without Key Format Type: the format is the one of the case."""
    case: _FormatCase = argument
    identifier = _register_case_key(s, case)
    return identifier is not None and _get_is_key(
        s, identifier, 0, case.format_type, case.private, _local_key(case)
    )


def _fetch_in_format(s: Session, argument: Any) -> bool:
    """Get and Export a key in the format of the case, checking it is the
    local key."""
    case: _FormatCase = argument
    identifier = _register_case_key(s, case)
    if identifier is None or not _get_is_key(
        s, identifier, case.format_type, case.format_type, case.private, _local_key(case)
    ):
        return False
    out = kit.export(
        s, ExportRequest(unique_identifier=identifier, key_format_type=case.format_type)
    )
    if out is None:
        return False
    block = kit.key_block(out.object)
    if block is None:
        return s.fail_wrong("Export returned no key block")
    return _expect_format(s, block, case.format_type) and _same_key(
        s, _key_of(s, block, case.private), _local_key(case)
    )


class _Der(Enum):
    """The encodings a key is registered in."""

    TRADITIONAL = 0  # PKCS#1 RSAPrivateKey or SEC 1 ECPrivateKey
    PKCS8 = 1  # PrivateKeyInfo
    PKCS1_PUBLIC = 2  # PKCS#1 RSAPublicKey
    SPKI = 3  # SubjectPublicKeyInfo


@dataclass(frozen=True)
class _RegisterCase:
    key: _FormatCase
    der: _Der


def _register_in_format(s: Session, argument: Any) -> bool:
    """Register a key in the format of the case and Get it: a private key in
    PKCS#8, a public one in X.509."""
    case: _RegisterCase = argument
    key = _local_key(case.key)
    if case.der is _Der.TRADITIONAL:
        encoded = _traditional_private_der(key)
    elif case.der is _Der.PKCS8:
        encoded = local.private_key_to_pkcs8(key)
    elif case.der is _Der.PKCS1_PUBLIC:
        encoded = _pkcs1_public_der(key)
    else:
        encoded = local.public_key_to_der(key)
    der = local.ok(s, encoded)
    if der is None:
        return False
    algorithm = CryptographicAlgorithm.EC if case.key.ec else CryptographicAlgorithm.RSA
    bits = 256 if case.key.ec else 2048
    item = kit.make_key(
        Tag.PRIVATE_KEY if case.key.private else Tag.PUBLIC_KEY,
        kit.make_key_block(case.key.format_type, der, algorithm, bits),
    )
    identifier = kit.register(
        s, item, kit.key_attributes(algorithm, bits, SIGN if case.key.private else VERIFY)
    )
    if identifier is None:
        return False
    if not case.key.private:
        return _public_key_is(s, identifier, key)
    return _get_is_key(s, identifier, KeyFormatType.PKCS_8, KeyFormatType.PKCS_8, True, key)


def _public_pkcs8(case: _FormatCase) -> bool:
    return not case.private and case.format_type == KeyFormatType.PKCS_8


def _fetch(s: Session, argument: Any) -> bool:
    passed = _fetch_in_format(s, argument)
    return _of_private_keys(s, passed) if _public_pkcs8(argument) else passed


def _register(s: Session, argument: Any) -> bool:
    passed = _register_in_format(s, argument)
    return _of_private_keys(s, passed) if _public_pkcs8(argument.key) else passed


def _fetch_checks(s: Session, cases: tuple[_FormatCase, ...], registered: str) -> None:
    """Runs the checks "Get and Export asking for the format" of a table:
    what is sent names the format of each row. `registered` is what the
    check registers first."""
    for case in cases:
        name = value_name(Tag.KEY_FORMAT_TYPE, case.format_type) or "?"
        sent = f"Register ({registered}); Get (Key Format Type {name}); Export (the same)"
        # [key-formats/get-and-export-in-the-format]
        # Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
        # key that was registered.
        # It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
        # Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
        # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
        # 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyFormatType type="Enumeration" value="PKCS_1"/>
        #   </RequestPayload>
        s.check(
            Area.KEY_FORMAT,
            case.row,
            "Get and Export asking for the format",
            sent,
            _fetch,
            case,
        )


def _register_checks(s: Session, cases: tuple[_RegisterCase, ...]) -> None:
    for case in cases:
        # [key-formats/register-and-get-in-the-format]
        # The server takes a key in that format, and gives the same key in PKCS#8 if it is private
        # and in X.509 if it is public.
        # It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key:
        # PKCS#1 | RSA Public Key: PKCS#8 | and more.
        # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
        # and 2.1, 4.29 in 3.0).
        # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
        # CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
        # KeyMaterial and more):
        #   <Operation type="Enumeration" value="Register"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="PrivateKey"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #       <CryptographicLength type="Integer" value="2048"/>
        #       <CryptographicUsageMask type="Integer" value="Sign"/>
        #       <Name>
        #         <NameValue type="TextString" value="$NAME_0"/>
        #         <NameType type="Enumeration" value="UninterpretedTextString"/>
        #       </Name>
        #     </Attributes>
        #     <PrivateKey>
        #       <KeyBlock>
        #         <KeyFormatType type="Enumeration" value="PKCS_1"/>
        #         <KeyValue>
        #           <KeyMaterial type="ByteString" value="(1191 bytes)"/>
        #         </KeyValue>
        #         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #         <CryptographicLength type="Integer" value="2048"/>
        #       </KeyBlock>
        #     </PrivateKey>
        #   </RequestPayload>
        s.check(
            Area.KEY_FORMAT,
            case.key.row,
            "Register in the format and Get",
            case.key.sent or "",
            _register,
            case,
        )


def _rsa_formats(s: Session) -> None:
    area = Area.KEY_FORMAT

    private_default = _FormatCase("RSA Private Key: PKCS#1", False, True, KeyFormatType.PKCS_1)
    # [key-formats/default-format-of-a-generated-pair]
    # Get without a format gives a key of a pair in the one that KMIP says is the default of its
    # type.
    # It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    # Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        private_default.row,
        "the default format of Get",
        "Register (RSA private key, PKCS#8); Get without Key Format Type",
        _default_format,
        private_default,
    )
    public_default = _FormatCase("RSA Public Key: PKCS#1", False, False, KeyFormatType.PKCS_1)
    # [key-formats/default-format-of-a-generated-pair]
    # Get without a format gives a key of a pair in the one that KMIP says is the default of its
    # type.
    # It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    # Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        public_default.row,
        "the default format of Get",
        "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
        _default_format,
        public_default,
    )

    _fetch_checks(
        s,
        (
            _FormatCase("RSA Private Key: PKCS#1", False, True, KeyFormatType.PKCS_1),
            _FormatCase("RSA Private Key: PKCS#8", False, True, KeyFormatType.PKCS_8),
            _FormatCase(
                "RSA Private Key: Transparent RSA Private Key",
                False,
                True,
                KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
            ),
        ),
        "RSA private key, PKCS#8",
    )
    _fetch_checks(
        s,
        (
            _FormatCase("RSA Public Key: PKCS#1", False, False, KeyFormatType.PKCS_1),
            _FormatCase("RSA Public Key: PKCS#8", False, False, KeyFormatType.PKCS_8),
            _FormatCase(
                "RSA Public Key: Transparent RSA Public Key",
                False,
                False,
                KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY,
            ),
            _FormatCase("RSA Public Key: X.509", False, False, KeyFormatType.X_509),
        ),
        "RSA public key, SubjectPublicKeyInfo",
    )

    _register_checks(
        s,
        (
            _RegisterCase(
                _FormatCase(
                    "RSA Private Key: PKCS#1",
                    False,
                    True,
                    KeyFormatType.PKCS_1,
                    "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)",
                ),
                _Der.TRADITIONAL,
            ),
            _RegisterCase(
                _FormatCase(
                    "RSA Private Key: PKCS#8",
                    False,
                    True,
                    KeyFormatType.PKCS_8,
                    "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)",
                ),
                _Der.PKCS8,
            ),
            _RegisterCase(
                _FormatCase(
                    "RSA Public Key: PKCS#1",
                    False,
                    False,
                    KeyFormatType.PKCS_1,
                    "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)",
                ),
                _Der.PKCS1_PUBLIC,
            ),
            _RegisterCase(
                _FormatCase(
                    "RSA Public Key: PKCS#8",
                    False,
                    False,
                    KeyFormatType.PKCS_8,
                    "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
                ),
                _Der.SPKI,
            ),
            _RegisterCase(
                _FormatCase(
                    "RSA Public Key: X.509",
                    False,
                    False,
                    KeyFormatType.X_509,
                    "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)",
                ),
                _Der.SPKI,
            ),
        ),
    )


@dataclass(frozen=True)
class _CompressionCase:
    """Get of the EC public key as a Transparent EC Public Key with a Key
    Compression Type: the point must be of the kind asked for."""

    compression: int
    point_length: int
    first_bytes: tuple[int, int]  # what a point of that kind may start with
    wrong: str


def _compressed_point(s: Session, argument: Any) -> bool:
    case: _CompressionCase = argument
    pair = register_ec(s, CURVE)
    if pair is None:
        return False
    got = s.go(
        "Get",
        GetRequest(
            unique_identifier=pair[1],
            key_format_type=KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
            key_compression_type=case.compression,
        ),
    )
    if got is None:
        return False
    block = kit.key_block(got.object)
    if block is None:
        return s.fail_wrong("no key block")
    material = kit.key_material(block)
    point = None
    if (
        material is not None
        and material.type == ItemType.STRUCTURE
        and _format_of(block) == KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY
    ):
        point = kit.child_bytes(material, Tag.Q_STRING)
    return s.ensure(
        point is not None and len(point) == case.point_length and point[0] in case.first_bytes,
        case.wrong,
    ) and _same_key(s, public_of(s, block), local.ec_key(CURVE))


def _ec_formats(s: Session) -> None:
    area = Area.KEY_FORMAT

    private_default = _FormatCase(
        "EC Private Key: Transparent EC Private Key",
        True,
        True,
        KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
    )
    # [key-formats/default-format-of-a-generated-pair]
    # Get without a format gives a key of a pair in the one that KMIP says is the default of its
    # type.
    # It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    # Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        private_default.row,
        "the default format of Get",
        "Register (EC P-256 private key, PKCS#8); Get without Key Format Type",
        _default_format,
        private_default,
    )
    public_default = _FormatCase(
        "EC Public Key: Transparent EC Public Key",
        True,
        False,
        KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
    )
    # [key-formats/default-format-of-a-generated-pair]
    # Get without a format gives a key of a pair in the one that KMIP says is the default of its
    # type.
    # It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    # Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    # in 3.0).
    # It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        area,
        public_default.row,
        "the default format of Get",
        "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
        _default_format,
        public_default,
    )

    _fetch_checks(
        s,
        (
            _FormatCase(
                "EC Private Key: Transparent EC Private Key",
                True,
                True,
                KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY,
            ),
            _FormatCase("EC Private Key: PKCS#8", True, True, KeyFormatType.PKCS_8),
            _FormatCase("EC Private Key: ECPrivateKey", True, True, KeyFormatType.ECPRIVATEKEY),
        ),
        "EC P-256 private key, PKCS#8",
    )
    _fetch_checks(
        s,
        (
            _FormatCase(
                "EC Public Key: Transparent EC Public Key",
                True,
                False,
                KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY,
            ),
            _FormatCase("EC Public Key: PKCS#8", True, False, KeyFormatType.PKCS_8),
            _FormatCase("EC Public Key: X.509", True, False, KeyFormatType.X_509),
        ),
        "EC P-256 public key, SubjectPublicKeyInfo",
    )

    _register_checks(
        s,
        (
            _RegisterCase(
                _FormatCase(
                    "EC Private Key: PKCS#8",
                    True,
                    True,
                    KeyFormatType.PKCS_8,
                    "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)",
                ),
                _Der.PKCS8,
            ),
            _RegisterCase(
                _FormatCase(
                    "EC Private Key: ECPrivateKey",
                    True,
                    True,
                    KeyFormatType.ECPRIVATEKEY,
                    "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)",
                ),
                _Der.TRADITIONAL,
            ),
            _RegisterCase(
                _FormatCase(
                    "EC Public Key: PKCS#8",
                    True,
                    False,
                    KeyFormatType.PKCS_8,
                    "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
                ),
                _Der.SPKI,
            ),
            _RegisterCase(
                _FormatCase(
                    "EC Public Key: X.509",
                    True,
                    False,
                    KeyFormatType.X_509,
                    "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)",
                ),
                _Der.SPKI,
            ),
        ),
    )

    # An uncompressed point starts with 4; a compressed one with 2 or 3,
    # which says the sign of the coordinate left out.
    uncompressed = _CompressionCase(
        KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED,
        65,
        (4, 4),
        "the point is not an uncompressed P-256 point",
    )
    # [key-formats/key-compression-type-ec-public-key-type]
    # The server gives the point of a public key with its two coordinates when it is asked for so.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
    # 2.1, 3.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    #     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
    #   </RequestPayload>
    s.check(
        area,
        "Key Compression Type: EC Public Key Type Uncompressed",
        "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
        "Compression Type Uncompressed)",
        _compressed_point,
        uncompressed,
    )
    compressed = _CompressionCase(
        KeyCompressionType.EC_PUBLIC_KEY_TYPE_X9_62_COMPRESSED_PRIME,
        33,
        (2, 3),
        "the point is not a compressed P-256 point",
    )
    # [key-formats/key-compression-type-ec-public-key-type-2]
    # The server gives the point of a public key compressed, with one coordinate, when it is asked
    # for so.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
    # 2.1, 3.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    #     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
    #   </RequestPayload>
    s.check(
        area,
        "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
        "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
        "Compression Type X9.62 Compressed Prime)",
        _compressed_point,
        compressed,
    )


# ---- Key format types: PKCS#12 and certificates --------------------------------------

PKCS12_PASSWORD = "kmipkit-interop-password"


def _import_pkcs12(s: Session, archive: bytes, linked: str) -> tuple[str, str] | None:
    """Import: a PKCS#12 archive with the EC key of the run, as a Private Key
    with a PKCS#12 Password Link to `linked`. Gives the identifier asked for
    and the one the server answered."""
    item = kit.make_key(
        Tag.PRIVATE_KEY,
        kit.make_key_block(KeyFormatType.PKCS_12, archive, CryptographicAlgorithm.EC, 256),
    )
    attributes = Attributes().add_item(
        kit.make_link_attribute(s, LinkType.PKCS_12_PASSWORD_LINK, linked)
    )
    asked = s.new_name()
    answer = s.go(
        "Import",
        ImportRequest(
            unique_identifier=asked,
            object_type=ObjectType.PRIVATE_KEY,
            attributes=attributes,
            object=item,
        ),
    )
    if answer is None:
        return None
    imported = str(answer.unique_identifier)
    s.track(imported)
    return asked, imported


def _linked_object(link: Item) -> str | None:
    """The object a Link attribute points to; None if the item is not a Link."""
    if link.tag != Tag.LINK:
        return None
    return kit.child_text(link, Tag.LINKED_OBJECT_IDENTIFIER)


def _track_linked(s: Session, identifier: str, archive: bytes) -> None:
    """Tracks an object that a Link of the imported key names, or that the server
    may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
    told, and never destroyed."""
    its = False
    found = kit.get(s, identifier)
    if kit.was_gone(s):
        s.forgive()
        return
    if found is not None and found.tag == Tag.CERTIFICATE:
        certificate = local.pkcs12_certificate(archive, PKCS12_PASSWORD)
        value = found.child(Tag.CERTIFICATE_VALUE)
        its = (
            certificate is not None
            and value is not None
            and value.get_bytes() == certificate_der(certificate)
        )
    elif found is not None and found.tag == Tag.PUBLIC_KEY:
        its = _same_key(s, public_of(s, kit.key_block(found)), local.ec_key(CURVE))
    s.forgive()
    if its:
        s.track(identifier)
    else:
        s.note(f"the server has {identifier}, which is not of the archive: it is left as it was")


def _pkcs12_import(s: Session, argument: Any) -> bool:
    archive = local.ok(s, local.pkcs12_archive(local.ec_key(CURVE), PKCS12_PASSWORD))
    if archive is None:
        return False
    secret = register_password(s, PKCS12_PASSWORD.encode())
    if secret is None:
        return False
    ids = _import_pkcs12(s, archive, secret)
    if ids is None:
        return False
    new_id, imported = ids
    # Cosmian KMS also makes a public key, which no Link of the private key
    # names: "<identifier>_pk".
    if s.server_is("cosmian"):
        _track_linked(s, f"{new_id}_pk", archive)
    if not _get_is_key(s, imported, KeyFormatType.PKCS_8, 0, True, local.ec_key(CURVE)):
        return False
    kinds = (LinkType.PKCS_12_CERTIFICATE_LINK, LinkType.CERTIFICATE_LINK)
    # In 2.x both are in Link.
    links = kit.attributes(s, imported, list(dict.fromkeys(kit.link_tag(s, k) for k in kinds)))
    if links is None:
        return False
    s.note(f"links of the private key: {kit.items_line(links)}")
    certificate = None
    for item in links:
        link = item.as_link()
        if link is None or link[1] == secret:
            continue
        _track_linked(s, link[1], archive)
        if link[0] in kinds:
            certificate = link[1]
    if certificate is None:
        return s.fail_wrong(
            f"the private key has no link to its certificate: {kit.items_line(links)}"
        )
    expected = local.ok(s, local.pkcs12_certificate(archive, PKCS12_PASSWORD))
    if expected is None:
        return False
    found = get_certificate(s, certificate)
    return found is not None and s.ensure(
        certificate_der(found) == certificate_der(expected),
        "the certificate it links to is not the one of the archive",
    )


def _pkcs12_import_cosmian(s: Session, argument: Any) -> bool:
    archive = local.ok(s, local.pkcs12_archive(local.ec_key(CURVE), PKCS12_PASSWORD))
    if archive is None:
        return False
    ids = _import_pkcs12(s, archive, PKCS12_PASSWORD)
    if ids is None:
        return False
    new_id, imported = ids
    _track_linked(s, f"{new_id}_pk", archive)
    links = kit.attributes(s, imported, [Tag.LINK])
    if links is None:
        return False
    for link in links:
        linked = _linked_object(link)
        if linked is not None:
            _track_linked(s, linked, archive)
    return _get_is_key(s, imported, KeyFormatType.PKCS_8, 0, True, local.ec_key(CURVE))


def _verify_with_certificate(s: Session, argument: Any) -> bool:
    key = local.rsa_key()
    der = local.ok(s, local.certificate(key, "kmipkit-interop-verify"))
    if der is None:
        return False
    usage = Attributes().add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)
    identifier = kit.register(s, _certificate_object(der), usage)
    if identifier is None:
        return False
    # A server may or may not have certificates activated: either is fine.
    if not kit.activate(s, identifier):
        s.forgive()
    data = b"verified with a certificate"
    signature = local.ok(s, local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PKCS1, data))
    if signature is None:
        return False

    def verify(data: bytes) -> SignatureVerifyRequest:
        return SignatureVerifyRequest(
            unique_identifier=identifier,
            data=data,
            signature_data=signature,
            cryptographic_parameters=kit.padded(
                CryptographicAlgorithm.RSA, PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_256
            ),
        )

    verified = s.go("Signature Verify", verify(data))
    if verified is None:
        return False
    validity = verified.validity_indicator
    # As the Rust verifier prints an optional enumeration.
    found = "None" if validity == 0 else f"Some({s.enum_name(Tag.VALIDITY_INDICATOR, validity)})"
    if not s.ensure(validity == ValidityIndicator.VALID, f"a valid signature gives {found}"):
        return False
    what = "Signature Verify of altered data"
    altered = s.go(what, verify(b"something else"))
    return expect_invalid(
        s, what, altered is not None, altered.validity_indicator if altered is not None else 0
    )


def _other_formats(s: Session) -> None:
    area = Area.KEY_FORMAT

    # [key-formats/private-key-pkcs-12]
    # From an archive whose password is in a secret of the server, it takes the key and its
    # certificate: the key has a Link to the certificate, which is that of the archive.
    # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Import"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <Link>
    #         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
    #         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #       </Link>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="PKCS_12"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        area,
        "Private Key: PKCS#12",
        "Import an archive with a key and its certificate",
        "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link "
        "PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the "
        "certificate it links to, which must be the one of the archive",
        _pkcs12_import,
    )
    # [vendor-cosmian/import-a-pkcs-12-with-its-password]
    # Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and has
    # a Link to its certificate.
    # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Import"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    #     <ObjectType type="Enumeration" value="PrivateKey"/>
    #     <Attributes>
    #       <Link>
    #         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
    #         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
    #       </Link>
    #     </Attributes>
    #     <PrivateKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="PKCS_12"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </PrivateKey>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Import: a PKCS#12 with its password in the link",
        "an EC P-256 key",
        "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked "
        "Object Identifier is the password itself); Get",
        _pkcs12_import_cosmian,
    )

    # Verifying with the registered certificate shows the server reads the
    # key inside an X.509 certificate.
    # [key-formats/certificate-x-509]
    # A signature is verified with a certificate that was registered: Valid for its data, and not
    # for other data.
    # KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in 2.0
    # and 2.1, 2.2.1 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SignatureVerify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(27 bytes)"/>
    #     <SignatureData type="ByteString" value="(256 bytes)"/>
    #   </RequestPayload>
    s.check(
        area,
        "Certificate: X.509",
        "Signature Verify with a registered certificate",
        "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; "
        "Signature Verify (PKCS#1 v1.5, SHA-256) "
        "with the certificate's identifier (valid, then altered data)",
        _verify_with_certificate,
    )


def run(s: Session) -> None:
    _object_types(s)
    _base_objects(s)
    _transparent_keys(s)
    _symmetric_formats(s)
    _rsa_formats(s)
    _ec_formats(s)
    _other_formats(s)

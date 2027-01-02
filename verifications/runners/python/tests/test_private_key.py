"""The check of the private keys a server returns, without a server:
python tests/test_private_key.py"""

from __future__ import annotations

from typing import Any, cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from kmipkit import Item
from kmipkit.constants import CryptographicAlgorithm, KeyFormatType, Tag

from kmipkit_verify import kit, local
from kmipkit_verify.checks.objects import private_of
from kmipkit_verify.harness import Session


class _Step:
    """What private_of() uses of a Session."""

    def fail_wrong(self, message: str) -> bool:
        return False

    def ensure(self, right: bool, message: str) -> bool:
        return right

    enum_name = staticmethod(Session.enum_name)


def _read(block: Item) -> Any:
    return private_of(cast(Session, _Step()), block)


def test_a_private_key_of_another_public_key_is_not_accepted() -> None:
    """The private part is looked at too, with the CRT values and without."""
    numbers = local.rsa_key().private_numbers()

    def block(d: int, crt: bool) -> Item:
        values = {
            Tag.MODULUS: numbers.public_numbers.n,
            Tag.PRIVATE_EXPONENT: d,
            Tag.PUBLIC_EXPONENT: numbers.public_numbers.e,
        }
        if crt:
            values |= {
                Tag.P: numbers.p,
                Tag.Q: numbers.q,
                Tag.PRIME_EXPONENT_P: numbers.dmp1,
                Tag.PRIME_EXPONENT_Q: numbers.dmq1,
                Tag.CRT_COEFFICIENT: numbers.iqmp,
            }
        material = Item.structure(Tag.KEY_MATERIAL)
        for tag, value in values.items():
            material.add(Item.big_integer(tag, value))
        return kit.make_transparent_block(
            KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY, material, CryptographicAlgorithm.RSA, 2048
        )

    for crt in (True, False):
        assert isinstance(_read(block(numbers.d, crt)), rsa.RSAPrivateKey)
        assert _read(block(numbers.d - 2, crt)) is None


def test_a_private_key_is_read_as_its_format_says() -> None:
    sec1 = local.ec_key(local.Curve.P256).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    def read(format_type: int, der: bytes) -> Any:
        return _read(kit.make_key_block(format_type, der, CryptographicAlgorithm.EC, 256))

    assert read(KeyFormatType.ECPRIVATEKEY, sec1) is not None
    assert read(KeyFormatType.PKCS_8, sec1) is None
    # Another private number (its last byte), with the same public point.
    wrong = bytearray(sec1)
    wrong[38] ^= 1
    assert read(KeyFormatType.ECPRIVATEKEY, bytes(wrong)) is None


if __name__ == "__main__":
    test_a_private_key_of_another_public_key_is_not_accepted()
    test_a_private_key_is_read_as_its_format_says()

"""What a product adds to KMIP, the one that --vendor names: here what no other
check is near to. The rows of its algorithms are where those of KMIP are, in
`algorithms`, `objects` and `operations`.

The counterpart of verifications/rust/src/checks/vendor.rs: the same checks,
in the same order, with the same rows and texts. The cases in files are only
in the program in Rust (docs/vendor-cases.md).
"""

from __future__ import annotations

from typing import Any

from kmipkit import Item
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, Tag
from kmipkit.vendors import Cosmian

from .. import kit
from ..catalogue import Area
from ..harness import Session

CURVES = (
    ("Ed25519", CryptographicAlgorithm.ED25519, 256, Cosmian.RecommendedCurve.CURVE_ED25519),
    ("Ed448", CryptographicAlgorithm.ED448, 456, Cosmian.RecommendedCurve.CURVE_ED448),
)


def _opaque_of_the_vendor(s: Session, argument: Any) -> bool:
    item = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, Cosmian.OpaqueDataType.VENDOR),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, kit.kit_bytes(21, 100)),
    )
    identifier = kit.register(s, item)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    return got is not None and s.ensure(got == item, f"Get returned {kit.describe(s, got)}")


def _curve_of_the_vendor(s: Session, wanted: tuple[str, int, int, int]) -> bool:
    _, algorithm, bits, curve = wanted
    pair = kit.key_pair(
        s, algorithm, bits, 0, CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY
    )
    if pair is None:
        return False
    found = kit.attribute(s, pair[1], Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS)
    if isinstance(found, kit.Failed):
        return False
    its_curve = kit.child_enumeration(found, Tag.RECOMMENDED_CURVE)
    if its_curve == 0:
        return s.fail_wrong("the public key has no Recommended Curve")
    return s.ensure(
        its_curve == curve,
        f"the Recommended Curve is {s.enum_name(Tag.RECOMMENDED_CURVE, its_curve)}",
    )


def run(s: Session) -> None:
    s.check(
        Area.VENDOR_COSMIAN,
        "Opaque Data Type: Vendor",
        "100 bytes",
        "Register (Opaque Object, Opaque Data Type 0x80123456); Get",
        _opaque_of_the_vendor,
    )
    for wanted in CURVES:
        s.check(
            Area.VENDOR_COSMIAN,
            "Recommended Curve: Curve Ed25519 and Curve Ed448",
            wanted[0],
            "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
            _curve_of_the_vendor,
            wanted,
        )
    for row in ("Those of the product", "Those of --vendor-cases"):
        s.not_run(
            Area.VENDOR_CASES,
            row,
            "every case",
            "the requests of the cases",
            "only the program in Rust",
        )

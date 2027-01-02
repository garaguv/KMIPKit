"""What a product adds to KMIP, the one that --vendor names: here what no other
check is near to. The rows of its algorithms are where those of KMIP are, in
`algorithms`, `objects` and `operations`.

The counterpart of verifications/runners/rust/src/checks/vendor.rs: the same checks,
in the same order, with the same rows and texts. The cases in files are only
in the program in Rust (docs/vendor-cases.md).
"""

from __future__ import annotations

import json
from typing import Any

from kmipkit import Attributes, Item
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, Tag
from kmipkit.vendors import Cosmian

from .. import kit
from ..catalogue import Area
from ..harness import Session
from .envelope import checked, ensure, need, step
from .operations import _texts, locate

CURVES = (
    ("Ed25519", CryptographicAlgorithm.ED25519, 256, Cosmian.RecommendedCurve.CURVE_ED25519),
    ("Ed448", CryptographicAlgorithm.ED448, 456, Cosmian.RecommendedCurve.CURVE_ED448),
)


def _tagged(s: Session) -> tuple[str, str]:
    """A new key with a tag that no other object has, and the tag."""
    tag = s.new_name()
    key = need(kit.create_aes(s, 256, kit.CIPHER_USAGE))
    # Its value is a JSON array of texts.
    attribute = Item.vendor_attribute(Cosmian.Attribute.TAG, json.dumps([tag]))
    step(s, "Add Attribute", lambda c: c.add_attribute(key, attribute))
    return key, tag


def _tag_of(s: Session, key: str) -> str:
    """The tag of an object as the server gives it; empty if it has none."""
    wanted = [Cosmian.Attribute.TAG]
    answer = step(s, "Get Attributes", lambda c: c.get_attributes(key, attribute_references=wanted))
    value = need(answer.attributes).vendor_attribute(Cosmian.Attribute.TAG)
    return str(value.value) if value is not None else ""


def _with_the_tag(s: Session, tag: str) -> list[str | None]:
    wanted = Attributes().add_vendor_attribute(Cosmian.Attribute.TAG, json.dumps([tag]))
    return _texts(need(locate(s, wanted)).unique_identifiers)


@checked
def _tag_set(s: Session) -> None:
    key, tag = _tagged(s)
    read = _tag_of(s, key)
    ensure(s, tag in read, f"Get Attributes returned {read}, without the tag {tag}")
    found = _with_the_tag(s, tag)
    what = f"Locate by the tag found {len(found)} objects, and not the key alone"
    ensure(s, found == [key], what)


@checked
def _tag_deleted(s: Session) -> None:
    key, tag = _tagged(s)
    step(s, "Delete Attribute", lambda c: c.delete_attribute(key, Cosmian.Attribute.TAG))
    read = _tag_of(s, key)
    ensure(s, tag not in read, f"Get Attributes returned {read} after Delete Attribute")
    found = _with_the_tag(s, tag)
    ensure(s, not found, "Locate by the tag finds the key after Delete Attribute")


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
    # [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
    # The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
    # Locate finds the key by its value.
    # KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
    # in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="AddAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Attribute>
    #         <VendorIdentification type="TextString" value="cosmian"/>
    #         <AttributeName type="TextString" value="tag"/>
    #         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
    #       </Attribute>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Vendor Attribute: tag",
        "set, read and located by",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by "
        "its name; Locate, by its value, which must find the key and nothing else",
        _tag_set,
    )
    # [vendor-cosmian/vendor-attribute-tag/deleted]
    # The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
    # nothing by it.
    # KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13 in
    # 2.0 and 2.1, 6.1.18 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeleteAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference>
    #       <VendorIdentification type="TextString" value="cosmian"/>
    #       <AttributeName type="TextString" value="tag"/>
    #     </AttributeReference>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Vendor Attribute: tag",
        "deleted",
        "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, "
        "by its name; Get Attributes, by its name, and Locate, by its value, which "
        "must find nothing",
        _tag_deleted,
    )
    # [vendor-cosmian/opaque-data-type-vendor]
    # An object with the type of opaque data of Cosmian KMS is given back the same.
    # KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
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
    #       <OpaqueDataType type="Enumeration" value="0x80123456"/>
    #       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
    #     </OpaqueObject>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Opaque Data Type: Vendor",
        "100 bytes",
        "Register (Opaque Object, Opaque Data Type 0x80123456); Get",
        _opaque_of_the_vendor,
    )
    for wanted in CURVES:
        # [vendor-cosmian/curve]
        # The public key says the curve of the pair, with the value that Cosmian KMS adds to those
        # of KMIP.
        # It makes 2 checks: Ed25519 | Ed448.
        # KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
        # Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
        # It sends, in KMIP 2.1, for Ed25519:
        #   <Operation type="Enumeration" value="GetAttributes"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
        #   </RequestPayload>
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

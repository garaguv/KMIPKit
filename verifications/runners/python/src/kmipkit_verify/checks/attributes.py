"""Attributes: for each one the server says it supports, whether a client can
set it, read it back and find objects by it, or, for the ones only the server
sets, whether the server sets it.

The counterpart of verifications/runners/c/checks_attributes.c and
verifications/runners/rust/src/checks/attributes.rs.

An attribute is an item here (a tag, a type and a value or other items
inside), where the Rust library has a type for each: the tables below say how
to build each item, and two attributes are the same if their items are.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from kmipkit import Attributes, Item, KmipError, tag_in_version, tag_name
from kmipkit.constants import (
    AlternativeNameType,
    BlockCipherMode,
    CertificateType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ItemType,
    KeyFormatType,
    KeyValueLocationType,
    LinkType,
    NistKeyType,
    ObjectType,
    PaddingMethod,
    ProtectionLevel,
    ProtectionStorageMask,
    RecommendedCurve,
    RevocationReasonCode,
    RotateNameType,
    State,
    Tag,
    UsageLimitsUnit,
    Version,
)
from kmipkit.operations import (
    AddAttributeRequest,
    ArchiveRequest,
    CreateRequest,
    DestroyRequest,
    EncryptRequest,
    GetAttributesRequest,
    GetRequest,
    LocateRequest,
    ModifyAttributeRequest,
    ObtainLeaseRequest,
    RevokeRequest,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, Way, version_label
from ..kit import CIPHER_USAGE
from .operations import gcm, issued, self_signed

AREA = Area.ATTRIBUTE

# A date far in the future: 1 January 2100.
LATER = 4102444800
# A date in the past: 14 November 2023.
EARLIER = 1700000000

CERTIFICATE_NAME = "kmipkit-interop-attributes"

# An extension value: the standard defines no Opaque Data Type.
OPAQUE_DATA_TYPE = 0x80000001

# ---- Reading attributes -----------------------------------------------------


def _reference_to(attribute: Item) -> Item:
    """How to ask for an attribute: by its tag, or, for a vendor attribute,
    by the vendor and the name."""
    if attribute.tag != Tag.ATTRIBUTE:
        return kit.make_reference(attribute.tag)
    reference = Item.structure(Tag.ATTRIBUTE_REFERENCE)
    for tag in (Tag.VENDOR_IDENTIFICATION, Tag.ATTRIBUTE_NAME):
        child = attribute.child(tag)
        if child is not None:
            reference.add(child.clone())
    return reference


def _request_for(identifier: str, reference: Item) -> GetAttributesRequest:
    """The request of Get Attributes for one attribute."""
    return GetAttributesRequest(unique_identifier=identifier, attribute_references=[reference])


def _read_attribute(s: Session, identifier: str, reference: Item) -> list[Item] | None:
    """Get Attributes: what the server returns for one reference."""
    answer = s.go("Get Attributes", _request_for(identifier, reference))
    if answer is None:
        return None
    return list(answer.attributes)


def _has(found: Sequence[Item], expected: Item) -> bool:
    """Whether the object has the attribute with the value the client gave
    it. The server may add what it computes (the count of Usage Limits)."""
    if expected.tag == Tag.PROTECTION_STORAGE_MASK:
        # KMIP 3.0, 4.50: the attribute records which of the requested
        # values were used, so any of them, and only them.
        asked = expected.get_integer() or 0
        for mask in found:
            value = mask.get_integer() if mask.tag == Tag.PROTECTION_STORAGE_MASK else None
            if value and (value & asked) == value:
                return True
        return False
    if expected.tag != Tag.USAGE_LIMITS:
        return kit.items_contain(found, expected)
    for limits in found:
        if (
            limits.tag == Tag.USAGE_LIMITS
            and kit.item_equal(
                limits.child(Tag.USAGE_LIMITS_TOTAL), expected.child(Tag.USAGE_LIMITS_TOTAL)
            )
            and kit.item_equal(
                limits.child(Tag.USAGE_LIMITS_UNIT), expected.child(Tag.USAGE_LIMITS_UNIT)
            )
        ):
            return True
    return False


def _expect_attribute(s: Session, identifier: str, expected: Item) -> bool:
    reference = _reference_to(expected)
    found = _read_attribute(s, identifier, reference)
    if found is None:
        if s.was_library_error():
            # The library cannot read the response: say whether the value is
            # there, for the report, and keep the failure (the first failure
            # of an attempt is the one that counts, so reading again does not
            # change it).
            payload = kit.send_tolerant(s, "Get Attributes", _request_for(identifier, reference))
            if payload is not None:
                attributes = payload.child(Tag.ATTRIBUTES)
                by_hand = list(attributes) if attributes is not None else []
                value = "the one that was set" if _has(by_hand, expected) else "another"
                s.note(f"read by hand, accepting the server's encoding, the value is {value}")
        return False
    if not found:
        return s.fail_wrong("Get Attributes does not return the attribute")
    return s.ensure(_has(found, expected), f"Get Attributes returns {kit.items_line(found)}")


def _create_with(s: Session, attribute: Item) -> str | None:
    """Create: an AES-256 key with this attribute. The server sets the
    Protection Storage Mask (KMIP 2.1, 4.44): the client says in Protection
    Storage Masks which it takes, here each one of these."""
    storage = attribute.tag == Tag.PROTECTION_STORAGE_MASK
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    )
    if not storage:
        attributes.add_item(attribute.clone())
    # A key has one Cryptographic Usage Mask: the one being tried, if that is
    # the attribute.
    if attribute.tag != Tag.CRYPTOGRAPHIC_USAGE_MASK:
        attributes.add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    masks = (ProtectionStorageMask.SOFTWARE, ProtectionStorageMask.HARDWARE) if storage else None
    created = s.go(
        "Create",
        CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=attributes,
            protection_storage_masks=masks,
        ),
    )
    if created is None:
        return None
    s.track(created.unique_identifier)
    return str(created.unique_identifier)


def _optional_line(attribute: Item | None) -> str:
    """ "None" or "Some(...)": how the Rust verifier prints an attribute that
    may not be there."""
    return "None" if attribute is None else f"Some({kit.item_line(attribute)})"


# ---- Attributes a client sets -------------------------------------------------


class ValueKind(Enum):
    """What kind of value an attribute of the table has."""

    DATE = 0  # `number`: seconds since 1970
    TEXT = 1  # `text`
    BOOLEAN = 2  # `number`: 0 or 1
    ENUMERATION = 3  # `number`
    INTERVAL = 4  # `number`: seconds
    MASK = 5  # `number`: the bits
    BUILT = 6  # a structure: `build` makes it


class Settable(Enum):
    """When a client may set an attribute."""

    ALWAYS = 0  # when the object is created and later
    # Only when the object is created. Its rules say "Modifiable by client:
    # No", and a server may count an Add Attribute as a change of the value
    # it set itself ("The server policy MAY further restrict these attribute
    # characteristics", Spec 2.1, Attributes).
    AT_CREATION = 1


@dataclass(frozen=True)
class ClientAttribute:
    row: str
    # The attribute as the Rust verifier prints it: the report lists what was
    # sent with it, and both reports are to say the same.
    printed: str
    tag: int
    kind: ValueKind
    settable: Settable
    number: int = 0
    text: str = ""
    # Makes the item (ValueKind.BUILT).
    build: Callable[[Session], Item] | None = None


def _build_alternative_name(s: Session) -> Item:
    return Item.structure(
        Tag.ALTERNATIVE_NAME,
        Item.text(Tag.ALTERNATIVE_NAME_VALUE, "kmipkit-interop-alternative"),
        Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING),
    )


def _build_application_information(s: Session) -> Item:
    return Item.structure(
        Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, "kmipkit-interop"),
        Item.text(Tag.APPLICATION_DATA, "application data"),
    )


def _build_parameters(s: Session) -> Item:
    return kit.make_parameters(
        kit.CryptoParameters(
            block_cipher_mode=BlockCipherMode.CBC, padding_method=PaddingMethod.PKCS5
        )
    )


def _build_link(s: Session) -> Item:
    return kit.make_link(s, LinkType.PARENT_LINK, "kmipkit-interop-parent")


def _build_name(s: Session) -> Item:
    return kit.make_name("kmipkit-interop-named")


def _build_rotate_name(s: Session) -> Item:
    return _rotate_name(s, "kmipkit-interop-rotated")


def _rotate_name(s: Session, value: str) -> Item:
    # A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0
    # made it a Text String.
    if s.version == Version.V3_0:
        return Item.text(Tag.ROTATE_NAME, value)
    return Item.structure(
        Tag.ROTATE_NAME,
        Item.text(Tag.ROTATE_NAME_VALUE, value),
        Item.enumeration(Tag.ROTATE_NAME_TYPE, RotateNameType.UNINTERPRETED_TEXT_STRING),
    )


def _by_the_rule_of_the_server(s: Session, wanted: Any, identifier: str) -> Item | None:
    """The value of an attribute for which the server has a rule of its own,
    in the flexible way; None the standard way and for the others."""
    # INTEROP
    # Date:     2026-12-08
    # Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
    # Change:   the flexible way, a Rotate Name is set with Add Attribute and
    #           is the Unique Identifier of its object, instead of a name of
    #           the suite's.
    # Reason:   the server refuses any other Rotate Name: "rotate_name must
    #           equal the key's UID".
    # Standard: "The key management system MAY specify rules by which the
    #           client creates valid rotate names. Clients are informed of such
    #           rules by a mechanism that is not specified by this standard."
    #           (Spec 2.1, Rotate Name). The standard way stays the first one
    #           tried.
    if wanted.tag != Tag.ROTATE_NAME or s.way is not Way.FLEXIBLE:
        return None
    s.note("the Rotate Name is the Unique Identifier of the object: a rule of the server")
    return _rotate_name(s, identifier)


def _make_usage_limits(total: int) -> Item:
    """Usage Limits of `total` objects, with no count: the server keeps it."""
    return Item.structure(
        Tag.USAGE_LIMITS,
        Item.long_integer(Tag.USAGE_LIMITS_TOTAL, total),
        Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
    )


def _build_usage_limits(s: Session) -> Item:
    return _make_usage_limits(1000)


def _build_vendor_attribute(s: Session) -> Item:
    return Item.structure(
        Tag.ATTRIBUTE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
        Item.text(Tag.ATTRIBUTE_NAME, "interop"),
        Item.text(Tag.ATTRIBUTE_VALUE, "a vendor value"),
    )


CLIENT_ATTRIBUTES = (
    ClientAttribute(
        row="Activation Date",
        printed="ActivationDate(4102444800)",
        tag=Tag.ACTIVATION_DATE,
        kind=ValueKind.DATE,
        number=LATER,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Alternative Name",
        printed='AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", '
        "name_type: UninterpretedTextString })",
        tag=Tag.ALTERNATIVE_NAME,
        kind=ValueKind.BUILT,
        build=_build_alternative_name,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Application Specific Information",
        printed="ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "
        '"kmipkit-interop", data: Some("application data") })',
        tag=Tag.APPLICATION_SPECIFIC_INFORMATION,
        kind=ValueKind.BUILT,
        build=_build_application_information,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Comment",
        printed='Comment("a comment by kmipkit-interop")',
        tag=Tag.COMMENT,
        kind=ValueKind.TEXT,
        text="a comment by kmipkit-interop",
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Contact Information",
        printed='ContactInformation("kmipkit-interop@example.com")',
        tag=Tag.CONTACT_INFORMATION,
        kind=ValueKind.TEXT,
        text="kmipkit-interop@example.com",
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Cryptographic Parameters",
        printed="CryptographicParameters(CryptographicParameters { block_cipher_mode: "
        "Some(Cbc), "
        "padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, "
        "digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, "
        "iv_length: None, tag_length: None, fixed_field_length: None, "
        "invocation_field_length: None, counter_length: None, initial_counter_value: None, "
        "salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, "
        "p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, "
        "context_string: None, input_key_material: None, internal: None, external_mu: None, "
        "random: None })",
        tag=Tag.CRYPTOGRAPHIC_PARAMETERS,
        kind=ValueKind.BUILT,
        build=_build_parameters,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Cryptographic Usage Mask",
        printed="CryptographicUsageMask(CryptographicUsageMask(20))",
        tag=Tag.CRYPTOGRAPHIC_USAGE_MASK,
        kind=ValueKind.MASK,
        number=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Deactivation Date",
        printed="DeactivationDate(4102531200)",
        tag=Tag.DEACTIVATION_DATE,
        kind=ValueKind.DATE,
        number=LATER + 86400,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Description",
        printed='Description("a description by kmipkit-interop")',
        tag=Tag.DESCRIPTION,
        kind=ValueKind.TEXT,
        text="a description by kmipkit-interop",
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Extractable",
        printed="Extractable(false)",
        tag=Tag.EXTRACTABLE,
        kind=ValueKind.BOOLEAN,
        number=0,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Link",
        printed='Link(Link { link_type: ParentLink, linked_object: Id("kmipkit-interop-parent") })',
        tag=Tag.LINK,
        kind=ValueKind.BUILT,
        build=_build_link,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Name",
        printed='Name(Name { value: "kmipkit-interop-named", name_type: UninterpretedTextString })',
        tag=Tag.NAME,
        kind=ValueKind.BUILT,
        build=_build_name,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="NIST Key Type",
        printed="NistKeyType(SymmetricDataEncryptionKey)",
        tag=Tag.NIST_KEY_TYPE,
        kind=ValueKind.ENUMERATION,
        number=NistKeyType.SYMMETRIC_DATA_ENCRYPTION_KEY,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Object Group",
        printed='ObjectGroup("kmipkit-interop-group")',
        tag=Tag.OBJECT_GROUP,
        kind=ValueKind.TEXT,
        text="kmipkit-interop-group",
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="PKCS#12 Friendly Name",
        printed='Pkcs12FriendlyName("kmipkit-interop-friendly")',
        tag=Tag.PKCS_12_FRIENDLY_NAME,
        kind=ValueKind.TEXT,
        text="kmipkit-interop-friendly",
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Process Start Date",
        printed="ProcessStartDate(4102448400)",
        tag=Tag.PROCESS_START_DATE,
        kind=ValueKind.DATE,
        number=LATER + 3600,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Protect Stop Date",
        printed="ProtectStopDate(4102452000)",
        tag=Tag.PROTECT_STOP_DATE,
        kind=ValueKind.DATE,
        number=LATER + 7200,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Protection Level",
        printed="ProtectionLevel(High)",
        tag=Tag.PROTECTION_LEVEL,
        kind=ValueKind.ENUMERATION,
        number=ProtectionLevel.HIGH,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Protection Period",
        printed="ProtectionPeriod(86400)",
        tag=Tag.PROTECTION_PERIOD,
        kind=ValueKind.INTERVAL,
        number=86400,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Protection Storage Mask",
        printed="ProtectionStorageMask(ProtectionStorageMask(3))",
        tag=Tag.PROTECTION_STORAGE_MASK,
        kind=ValueKind.MASK,
        number=ProtectionStorageMask.SOFTWARE | ProtectionStorageMask.HARDWARE,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Quantum Safe",
        printed="QuantumSafe(true)",
        tag=Tag.QUANTUM_SAFE,
        kind=ValueKind.BOOLEAN,
        number=1,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Rotate Automatic",
        printed="RotateAutomatic(true)",
        tag=Tag.ROTATE_AUTOMATIC,
        kind=ValueKind.BOOLEAN,
        number=1,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Rotate Interval",
        printed="RotateInterval(86400)",
        tag=Tag.ROTATE_INTERVAL,
        kind=ValueKind.INTERVAL,
        number=86400,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Rotate Name",
        printed='RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: '
        "UninterpretedTextString })",
        tag=Tag.ROTATE_NAME,
        kind=ValueKind.BUILT,
        build=_build_rotate_name,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Rotate Offset",
        printed="RotateOffset(3600)",
        tag=Tag.ROTATE_OFFSET,
        kind=ValueKind.INTERVAL,
        number=3600,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Sensitive",
        printed="Sensitive(true)",
        tag=Tag.SENSITIVE,
        kind=ValueKind.BOOLEAN,
        number=1,
        settable=Settable.ALWAYS,
    ),
    ClientAttribute(
        row="Usage Limits",
        printed="UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
        tag=Tag.USAGE_LIMITS,
        kind=ValueKind.BUILT,
        build=_build_usage_limits,
        settable=Settable.AT_CREATION,
    ),
    ClientAttribute(
        row="Vendor Attribute",
        printed='Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: '
        '"interop", attribute_value: Some(TextString("a vendor value")) })',
        tag=Tag.ATTRIBUTE,
        kind=ValueKind.BUILT,
        build=_build_vendor_attribute,
        settable=Settable.ALWAYS,
    ),
)


def _attribute_of(s: Session, attribute: ClientAttribute) -> Item:
    """The item of an attribute of the table."""
    if attribute.kind is ValueKind.DATE:
        return Item.date_time(attribute.tag, attribute.number)
    if attribute.kind is ValueKind.TEXT:
        return Item.text(attribute.tag, attribute.text)
    if attribute.kind is ValueKind.BOOLEAN:
        return Item.boolean(attribute.tag, attribute.number != 0)
    if attribute.kind is ValueKind.ENUMERATION:
        return Item.enumeration(attribute.tag, attribute.number)
    if attribute.kind is ValueKind.INTERVAL:
        return Item.interval(attribute.tag, attribute.number)
    if attribute.kind is ValueKind.MASK:
        return Item.mask(attribute.tag, attribute.number)
    assert attribute.build is not None
    return attribute.build(s)


def _set_with_create(s: Session, argument: Any) -> bool:
    attribute = _attribute_of(s, argument)
    identifier = _create_with(s, attribute)
    return identifier is not None and _expect_attribute(s, identifier, attribute)


def _set_on_an_existing_object(s: Session, argument: Any) -> bool:
    attribute = _attribute_of(s, argument)
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    attribute = _by_the_rule_of_the_server(s, argument, identifier) or attribute
    added = s.go(
        "Add Attribute",
        AddAttributeRequest(unique_identifier=identifier, new_attribute=attribute),
    )
    if added is None:
        # A server may give every object the attribute when it is created
        # (Sensitive, false): there is then nothing to add, and Modify
        # Attribute is the operation.
        if s.refusal_reason() != "Attribute Single Valued":
            return False
        s.forgive()
        s.note("the object had the attribute: set with Modify Attribute")
        modified = s.go(
            "Modify Attribute",
            ModifyAttributeRequest(unique_identifier=identifier, new_attribute=attribute),
        )
        if modified is None:
            return False
    return _expect_attribute(s, identifier, attribute)


def _locate_by_storage(s: Session, attribute: Item) -> bool:
    """Every object has a Protection Storage Mask, so that there is none without
    it: a key is found by the mask it has, and not by the other one."""
    identifier = _create_with(s, attribute)
    if identifier is None:
        return False
    found = _read_attribute(s, identifier, _reference_to(attribute))
    if found is None:
        return False
    its = kit.items_get(found, Tag.PROTECTION_STORAGE_MASK)
    if its is None:
        return s.fail_wrong("Get Attributes does not return the attribute")
    if not s.ensure(_has([its], attribute), f"it has {kit.item_line(its)}"):
        return False
    has, asked = its.get_integer() or 0, attribute.get_integer() or 0
    # One that has both is not found by a third.
    other = asked & ~has or int(ProtectionStorageMask.ON_PROCESSOR)
    for mask, finds in ((has, True), (other, False)):
        wanted = Attributes().add_mask(Tag.PROTECTION_STORAGE_MASK, mask)
        located = s.go("Locate", LocateRequest(attributes=wanted))
        if located is None:
            return False
        there = any(each == identifier for each in located.unique_identifiers or ())
        how = "does not find" if finds else "finds"
        if not s.ensure(
            there == finds,
            f"Locate by the Protection Storage Mask {mask} {how} the key, which has {has}",
        ):
            return False
    return True


def _locate_by(s: Session, argument: Any) -> bool:
    attribute = _attribute_of(s, argument)
    if argument.tag == Tag.PROTECTION_STORAGE_MASK:
        return _locate_by_storage(s, attribute)
    if argument.tag == Tag.ROTATE_NAME and s.way is Way.FLEXIBLE:
        with_it = kit.create_aes(s, 256, CIPHER_USAGE)
        if with_it is None:
            return False
        attribute = _by_the_rule_of_the_server(s, argument, with_it) or attribute
        added = s.go(
            "Add Attribute",
            AddAttributeRequest(unique_identifier=with_it, new_attribute=attribute),
        )
        if added is None:
            return False
    else:
        with_it = _create_with(s, attribute)
    if with_it is None:
        return False
    without = kit.create_aes(s, 256, CIPHER_USAGE)
    if without is None:
        return False
    located = s.go("Locate", LocateRequest(attributes=Attributes().add_item(attribute.clone())))
    if located is None:
        return False
    identifiers = located.unique_identifiers or ()
    finds_with = any(found == with_it for found in identifiers)
    finds_without = any(found == without for found in identifiers)
    if not s.ensure(
        finds_with, f"Locate does not find the object ({len(identifiers)} others found)"
    ):
        return False
    return s.ensure(
        not finds_without, "Locate also finds the object that does not have the attribute"
    )


def _set_by_the_client(s: Session) -> None:
    for attribute in CLIENT_ATTRIBUTES:
        storage = attribute.tag == Tag.PROTECTION_STORAGE_MASK
        given = (
            "Protection Storage Masks: Software, Hardware"
            if storage
            else f"the attribute {attribute.printed}"
        )
        sent = f"Create (AES-256, {given}); Get Attributes (the attribute)"
        # [attributes/set-with-create]
        # The server keeps the attribute that the Create gives, and Get Attributes gives it back
        # with the same value.
        # It makes 28 checks: Activation Date | Alternative Name | Application Specific Information
        # | Comment | and more.
        # KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        # It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
        # AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
        #   <Operation type="Enumeration" value="Create"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            AREA, attribute.row, "set with Create and read back", sent, _set_with_create, attribute
        )

        if attribute.settable is Settable.ALWAYS:
            sent = (
                f"Create (AES-256); Add Attribute ({attribute.printed}), or Modify Attribute "
                "if the object has it already; Get Attributes (the attribute)"
            )
            # [attributes/set-on-an-object]
            # An object that exists takes the attribute, or another value of it if it has one, and
            # Get Attributes gives it back.
            # It makes 22 checks: Activation Date | Alternative Name | Application Specific
            # Information | Comment | and more.
            # KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in
            # 3.0).
            # It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
            # AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
            #   <Operation type="Enumeration" value="AddAttribute"/>
            #   <RequestPayload>
            #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            #     <NewAttribute>
            #       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
            #     </NewAttribute>
            #   </RequestPayload>
            s.check(
                AREA,
                attribute.row,
                "set on an existing object and read back",
                sent,
                _set_on_an_existing_object,
                attribute,
            )

        then = (
            "Get Attributes (the attribute); Locate (the attribute); "
            "Locate (the other mask, which must not find it)"
            if storage
            else "Create another without it; Locate (the attribute)"
        )
        sent = f"Create (AES-256, {given}); {then}"
        # [operations/locate/by-attribute]
        # Of two keys, Locate finds the one that has the attribute, and not the other.
        # It makes 28 checks: by Activation Date | by Alternative Name | by Application Specific
        # Information | by Comment | and more.
        # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        # It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
        # AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
        #   <Operation type="Enumeration" value="Locate"/>
        #   <RequestPayload>
        #     <Attributes>
        #       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
        #     </Attributes>
        #   </RequestPayload>
        beside = ", beside a key without it" if attribute.row == "Name" else ""
        s.check(
            Area.OPERATION, "Locate", f"by {attribute.row}{beside}", sent, _locate_by, attribute
        )


# ---- Attributes the server sets -------------------------------------------------


class Fixture(Enum):
    """The object on which an attribute the server sets is read, and what is
    sent to make it."""

    # a key just created
    NEW_KEY = "Create (AES-256)"
    # a key created and activated
    ACTIVE_KEY = "Create (AES-256); Activate"
    # a key revoked as compromised, with a Compromise Occurrence Date
    COMPROMISED_KEY = (
        "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)"
    )
    # a key revoked and destroyed
    DESTROYED_KEY = "Create (AES-256); Activate; Revoke; Destroy"
    # the key that replaced another in Re-key
    REPLACEMENT_KEY = "Create (AES-256); Activate; Re-key"
    # the private key of an EC P-256 pair the server generated
    EC_PRIVATE_KEY = "Create Key Pair (EC, P-256)"
    # a registered X.509 certificate
    CERTIFICATE = "Register (Certificate, X.509, self-signed here)"
    # a certificate the server issued with Certify
    ISSUED_CERTIFICATE = "Certify (a certificate the server issues)"
    # a certificate the server issued with Certify of a public key it holds,
    # which the certificate links to
    KEY_CERTIFICATE = "Certify (of a public key the server holds)"
    # a registered opaque object
    OPAQUE_OBJECT = "Register (Opaque Object)"
    # a symmetric key registered without its Key Value, which is kept
    # elsewhere: the only object KMIP says has Key Value Present, and the one
    # a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1)
    KEY_WITHOUT_VALUE = "Register (AES-256 key without its Key Value, with a Key Value Location)"


def _key_value_location() -> Item:
    """Where the Key Value of `Fixture.KEY_WITHOUT_VALUE` is said to be."""
    return Item.structure(
        Tag.KEY_VALUE_LOCATION,
        Item.text(Tag.KEY_VALUE_LOCATION_VALUE, "kmipkit-interop-elsewhere"),
        Item.enumeration(
            Tag.KEY_VALUE_LOCATION_TYPE, KeyValueLocationType.UNINTERPRETED_TEXT_STRING
        ),
    )


def _revoke_as_compromised(s: Session, identifier: str) -> bool:
    """Revoke: the key was compromised, at a date the server is told."""
    reason = Item.structure(
        Tag.REVOCATION_REASON,
        Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE),
        Item.text(Tag.REVOCATION_MESSAGE, "kmipkit interoperability test"),
    )
    revoked = s.go(
        "Revoke",
        RevokeRequest(
            unique_identifier=identifier,
            revocation_reason=reason,
            compromise_occurrence_date=EARLIER,
        ),
    )
    return revoked is not None


def _fixture_make(s: Session, fixture: Fixture) -> tuple[str, str | None] | None:
    """Makes the object of a fixture on the server: the object, and the
    public key it must link to, if it is made with one."""
    if fixture is Fixture.EC_PRIVATE_KEY:
        return kit.create_key_pair(
            s,
            CryptographicAlgorithm.EC,
            256,
            RecommendedCurve.P_256,
            CryptographicUsageMask.SIGN,
            CryptographicUsageMask.VERIFY,
        )
    if fixture is Fixture.KEY_CERTIFICATE:
        # KMIP links the certificate to the public key it certifies (2.1,
        # 6.1.7): only if the server holds that key. A PKCS#10 request has its
        # key in it, which is no object of the server.
        made = self_signed(s, CERTIFICATE_NAME)
        return (made[0], made[2]) if made is not None else None
    identifier = _fixture_object(s, fixture)
    return (identifier, None) if identifier is not None else None


def _fixture_object(s: Session, fixture: Fixture) -> str | None:
    """The fixtures that are one object."""
    if fixture is Fixture.NEW_KEY:
        return kit.create_aes(s, 256, CIPHER_USAGE)
    if fixture is Fixture.ACTIVE_KEY:
        return kit.active_aes(s, 256, CIPHER_USAGE)
    if fixture is Fixture.COMPROMISED_KEY:
        identifier = kit.active_aes(s, 256, CIPHER_USAGE)
        if identifier is None or not _revoke_as_compromised(s, identifier):
            return None
        return identifier
    if fixture is Fixture.DESTROYED_KEY:
        identifier = kit.active_aes(s, 256, CIPHER_USAGE)
        if identifier is None or not kit.revoke(
            s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION
        ):
            return None
        if s.go("Destroy", DestroyRequest(unique_identifier=identifier)) is None:
            return None
        return identifier
    if fixture is Fixture.REPLACEMENT_KEY:
        old = kit.active_aes(s, 256, CIPHER_USAGE)
        if old is None:
            return None
        return kit.re_key(s, old)
    if fixture is Fixture.CERTIFICATE:
        der = local.ok(s, local.certificate(local.rsa_key(), CERTIFICATE_NAME))
        if der is None:
            return None
        certificate = Item.structure(
            Tag.CERTIFICATE,
            Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
            Item.bytes(Tag.CERTIFICATE_VALUE, der),
        )
        return kit.register(s, certificate)
    if fixture is Fixture.ISSUED_CERTIFICATE:
        return issued(s, CERTIFICATE_NAME)
    if fixture is Fixture.KEY_WITHOUT_VALUE:
        # A key block with no Key Value: the format, the algorithm and the
        # length, and nothing else.
        block = Item.structure(
            Tag.KEY_BLOCK,
            Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
            Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
        )
        attributes = kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE).add_item(
            _key_value_location()
        )
        return kit.register(s, kit.make_key(Tag.SYMMETRIC_KEY, block), attributes)
    data = kit.kit_bytes(95, 64)
    opaque = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, data),
    )
    return kit.register(s, opaque)


# Whether the value the server set is the one it must be. Each function is
# given an attribute that already has the tag asked for.
Expectation = Callable[[Item | None], bool]


def _is_boolean(attribute: Item | None, expected: bool) -> bool:
    return attribute is not None and attribute.get_boolean() is expected


def _is_enumeration(attribute: Item | None, expected: int) -> bool:
    if attribute is None:
        return False
    value = attribute.get_enumeration()
    return value is not None and value == expected


def _is_true(attribute: Item | None) -> bool:
    return _is_boolean(attribute, True)


def _is_false(attribute: Item | None) -> bool:
    return _is_boolean(attribute, False)


def _is_the_certificate_name(attribute: Item | None) -> bool:
    return (
        attribute is not None
        and attribute.type == ItemType.TEXT_STRING
        and attribute.get_text() == CERTIFICATE_NAME
    )


def _is_over_500(attribute: Item | None) -> bool:
    """A certificate of an RSA-2048 key is longer than this."""
    length = attribute.get_integer() if attribute is not None else None
    return length is not None and length > 500


def _is_x509(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, CertificateType.X_509)


def _is_the_date_given(attribute: Item | None) -> bool:
    date = attribute.get_date_time() if attribute is not None else None
    return date is not None and date == EARLIER


def _is_aes(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, CryptographicAlgorithm.AES)


def _is_on_p256(attribute: Item | None) -> bool:
    return kit.child_enumeration(attribute, Tag.RECOMMENDED_CURVE) == RecommendedCurve.P_256


def _is_256(attribute: Item | None) -> bool:
    length = attribute.get_integer() if attribute is not None else None
    return length is not None and length == 256


def _has_a_digest_value(attribute: Item | None) -> bool:
    return len(kit.child_bytes(attribute, Tag.DIGEST_VALUE) or b"") > 0


def _is_a_symmetric_key_format(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, KeyFormatType.RAW) or _is_enumeration(
        attribute, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY
    )


def _is_the_location_given(attribute: Item | None) -> bool:
    return kit.item_equal(attribute, _key_value_location())


def _is_symmetric_key(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, ObjectType.SYMMETRIC_KEY)


def _is_the_opaque_data_type(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, OPAQUE_DATA_TYPE)


def _is_key_compromise(attribute: Item | None) -> bool:
    return (
        kit.child_enumeration(attribute, Tag.REVOCATION_REASON_CODE)
        == RevocationReasonCode.KEY_COMPROMISE
    )


def _is_at_least_one(attribute: Item | None) -> bool:
    generation = attribute.get_integer() if attribute is not None else None
    return generation is not None and generation >= 1


def _is_active(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, State.ACTIVE)


def _is_destroyed(attribute: Item | None) -> bool:
    return _is_enumeration(attribute, State.DESTROYED) or _is_enumeration(
        attribute, State.DESTROYED_COMPROMISED
    )


@dataclass(frozen=True)
class ServerAttribute:
    row: str
    tag: int
    fixture: Fixture
    # None when any value will do.
    expected: Expectation | None


SERVER_ATTRIBUTES = (
    ServerAttribute("Activation Date", Tag.ACTIVATION_DATE, Fixture.ACTIVE_KEY, None),
    ServerAttribute("Always Sensitive", Tag.ALWAYS_SENSITIVE, Fixture.NEW_KEY, _is_false),
    ServerAttribute(
        "Certificate Attributes",
        Tag.CERTIFICATE_SUBJECT_CN,
        Fixture.CERTIFICATE,
        _is_the_certificate_name,
    ),
    ServerAttribute(
        "Certificate Attributes",
        Tag.CERTIFICATE_ISSUER_CN,
        Fixture.CERTIFICATE,
        _is_the_certificate_name,
    ),
    ServerAttribute(
        "Certificate Attributes",
        Tag.CERTIFICATE_SUBJECT_CN,
        Fixture.ISSUED_CERTIFICATE,
        _is_the_certificate_name,
    ),
    ServerAttribute(
        "Certificate Length", Tag.CERTIFICATE_LENGTH, Fixture.CERTIFICATE, _is_over_500
    ),
    ServerAttribute("Certificate Length", Tag.CERTIFICATE_LENGTH, Fixture.ISSUED_CERTIFICATE, None),
    ServerAttribute("Certificate Type", Tag.CERTIFICATE_TYPE, Fixture.ISSUED_CERTIFICATE, _is_x509),
    ServerAttribute(
        "Digital Signature Algorithm",
        Tag.DIGITAL_SIGNATURE_ALGORITHM,
        Fixture.ISSUED_CERTIFICATE,
        None,
    ),
    ServerAttribute(
        "X.509 Certificate Identifier",
        Tag.X_509_CERTIFICATE_IDENTIFIER,
        Fixture.ISSUED_CERTIFICATE,
        None,
    ),
    ServerAttribute(
        "X.509 Certificate Issuer", Tag.X_509_CERTIFICATE_ISSUER, Fixture.ISSUED_CERTIFICATE, None
    ),
    ServerAttribute(
        "X.509 Certificate Subject",
        Tag.X_509_CERTIFICATE_SUBJECT,
        Fixture.ISSUED_CERTIFICATE,
        None,
    ),
    ServerAttribute("Link", Tag.LINK, Fixture.KEY_CERTIFICATE, None),
    ServerAttribute("Certificate Type", Tag.CERTIFICATE_TYPE, Fixture.CERTIFICATE, _is_x509),
    ServerAttribute("Compromise Date", Tag.COMPROMISE_DATE, Fixture.COMPROMISED_KEY, None),
    ServerAttribute(
        "Compromise Occurrence Date",
        Tag.COMPROMISE_OCCURRENCE_DATE,
        Fixture.COMPROMISED_KEY,
        _is_the_date_given,
    ),
    ServerAttribute(
        "Cryptographic Algorithm", Tag.CRYPTOGRAPHIC_ALGORITHM, Fixture.NEW_KEY, _is_aes
    ),
    ServerAttribute(
        "Cryptographic Domain Parameters",
        Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
        Fixture.EC_PRIVATE_KEY,
        _is_on_p256,
    ),
    ServerAttribute("Cryptographic Length", Tag.CRYPTOGRAPHIC_LENGTH, Fixture.NEW_KEY, _is_256),
    ServerAttribute("Deactivation Date", Tag.DEACTIVATION_DATE, Fixture.DESTROYED_KEY, None),
    ServerAttribute("Destroy Date", Tag.DESTROY_DATE, Fixture.DESTROYED_KEY, None),
    ServerAttribute("Digest", Tag.DIGEST, Fixture.NEW_KEY, _has_a_digest_value),
    ServerAttribute(
        "Digital Signature Algorithm", Tag.DIGITAL_SIGNATURE_ALGORITHM, Fixture.CERTIFICATE, None
    ),
    ServerAttribute("Extractable", Tag.EXTRACTABLE, Fixture.NEW_KEY, _is_true),
    ServerAttribute("Fresh", Tag.FRESH, Fixture.NEW_KEY, _is_true),
    ServerAttribute("Initial Date", Tag.INITIAL_DATE, Fixture.NEW_KEY, None),
    ServerAttribute(
        "Key Format Type", Tag.KEY_FORMAT_TYPE, Fixture.NEW_KEY, _is_a_symmetric_key_format
    ),
    ServerAttribute(
        "Key Value Location",
        Tag.KEY_VALUE_LOCATION,
        Fixture.KEY_WITHOUT_VALUE,
        _is_the_location_given,
    ),
    ServerAttribute(
        "Key Value Present", Tag.KEY_VALUE_PRESENT, Fixture.KEY_WITHOUT_VALUE, _is_false
    ),
    ServerAttribute("Last Change Date", Tag.LAST_CHANGE_DATE, Fixture.NEW_KEY, None),
    ServerAttribute("Lease Time", Tag.LEASE_TIME, Fixture.NEW_KEY, None),
    ServerAttribute("Link", Tag.LINK, Fixture.EC_PRIVATE_KEY, None),
    ServerAttribute("Never Extractable", Tag.NEVER_EXTRACTABLE, Fixture.NEW_KEY, _is_false),
    ServerAttribute("Object Type", Tag.OBJECT_TYPE, Fixture.NEW_KEY, _is_symmetric_key),
    ServerAttribute(
        "Opaque Data Type", Tag.OPAQUE_DATA_TYPE, Fixture.OPAQUE_OBJECT, _is_the_opaque_data_type
    ),
    ServerAttribute("Original Creation Date", Tag.ORIGINAL_CREATION_DATE, Fixture.NEW_KEY, None),
    ServerAttribute("Random Number Generator", Tag.RANDOM_NUMBER_GENERATOR, Fixture.NEW_KEY, None),
    ServerAttribute(
        "Revocation Reason", Tag.REVOCATION_REASON, Fixture.COMPROMISED_KEY, _is_key_compromise
    ),
    ServerAttribute("Rotate Date", Tag.ROTATE_DATE, Fixture.REPLACEMENT_KEY, None),
    ServerAttribute(
        "Rotate Generation", Tag.ROTATE_GENERATION, Fixture.REPLACEMENT_KEY, _is_at_least_one
    ),
    ServerAttribute("Rotate Latest", Tag.ROTATE_LATEST, Fixture.REPLACEMENT_KEY, _is_true),
    ServerAttribute("Sensitive", Tag.SENSITIVE, Fixture.NEW_KEY, _is_false),
    ServerAttribute("State", Tag.STATE, Fixture.ACTIVE_KEY, _is_active),
    ServerAttribute("State", Tag.STATE, Fixture.DESTROYED_KEY, _is_destroyed),
    ServerAttribute("Unique Identifier", Tag.UNIQUE_IDENTIFIER, Fixture.NEW_KEY, None),
    ServerAttribute(
        "X.509 Certificate Identifier", Tag.X_509_CERTIFICATE_IDENTIFIER, Fixture.CERTIFICATE, None
    ),
    ServerAttribute(
        "X.509 Certificate Issuer", Tag.X_509_CERTIFICATE_ISSUER, Fixture.CERTIFICATE, None
    ),
    ServerAttribute(
        "X.509 Certificate Subject", Tag.X_509_CERTIFICATE_SUBJECT, Fixture.CERTIFICATE, None
    ),
)


def _set_by_the_server_body(s: Session, argument: Any) -> bool:
    wanted: ServerAttribute = argument
    # Before making an object a server may refuse to make.
    if not tag_in_version(wanted.tag, s.version):
        return s.fail_not_in_version(
            f"{tag_name(wanted.tag)} does not exist in KMIP {version_label(s.version)}"
        )
    made = _fixture_make(s, wanted.fixture)
    if made is None:
        return False
    identifier, public = made
    found = _read_attribute(s, identifier, kit.make_reference(wanted.tag))
    if found is None:
        return False
    attribute = kit.items_get(found, wanted.tag)
    if attribute is None:
        # Lease Time need not have a value ("SHALL always have a value: No"):
        # a server that gives no leases has none, and what it answers to
        # Obtain Lease says so.
        if (
            wanted.tag == Tag.LEASE_TIME
            and s.go("Obtain Lease", ObtainLeaseRequest(unique_identifier=identifier)) is None
        ):
            return False
        return s.fail_wrong("Get Attributes does not return the attribute")
    s.note(f"the server's value: {kit.item_line(attribute)}")
    if wanted.tag == Tag.LINK and public is not None:
        link = kit.make_link(s, LinkType.PUBLIC_KEY_LINK, public)
        if not s.ensure(
            kit.items_contain(found, link),
            f"no Public Key Link to the public key: {kit.items_line(found)}",
        ):
            return False
    if wanted.tag == Tag.UNIQUE_IDENTIFIER:
        text = kit.item_text(attribute)
        if not s.ensure(
            text is not None and text == identifier,
            f"the attribute is {kit.item_line(attribute)}",
        ):
            return False
    if wanted.expected is None:
        return True
    # In KMIP 3.0 Revoke leaves the object Compromised whatever the reason
    # (6.1.51), and State only for a compromise (4.67).
    compromised = wanted.tag == Tag.STATE and _is_enumeration(
        attribute, State.DESTROYED_COMPROMISED
    )
    return s.ensure(
        wanted.expected(attribute) and (not compromised or s.version >= Version.V3_0),
        f"the attribute is {kit.item_line(attribute)}",
    )


def _set_by_the_server(s: Session) -> None:
    for attribute in SERVER_ATTRIBUTES:
        # The name of a standard tag is always known.
        name = tag_name(attribute.tag)
        made = attribute.fixture.value
        # [attributes/set-by-the-server]
        # The server sets the attribute by itself after that operation, with the value that KMIP
        # says it has then.
        # It makes 48 checks: Activation Date: set by the server: Activation Date after Create
        # (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after Create
        # (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN after
        # Register (Certificate, X.509, self-signed here) | Certificate Attributes: set by the
        # server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | and
        # more.
        # KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
        # It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
        # Create (AES-256); Activate (in the others change AttributeReference):
        #   <Operation type="Enumeration" value="GetAttributes"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <AttributeReference type="Enumeration" value="ActivationDate"/>
        #   </RequestPayload>
        s.check(
            AREA,
            attribute.row,
            f"set by the server: {name} after {made}",
            f"{made}; Get Attributes ({name})",
            _set_by_the_server_body,
            attribute,
        )


# ---- Special cases ------------------------------------------------------------


def _rotate_name_as_text(s: Session, argument: Any) -> bool:
    """The attribute goes as an item the library does not check (add_raw): a
    Rotate Name written as KMIP 3.0 writes it, a Text String, in a message of
    a version where it is a structure or does not exist."""
    value = "kmipkit-interop-rotated"
    if s.version == Version.V2_0:
        return s.fail_not_in_version("Rotate Name does not exist in KMIP 2.0")
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_raw(Item.text(Tag.ROTATE_NAME, value))
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return False
    s.track(created.unique_identifier)
    identifier = str(created.unique_identifier)
    # Read by hand: the library would refuse the answer for the same reason.
    payload = kit.send_tolerant(
        s, "Get Attributes", _request_for(identifier, kit.make_reference(Tag.ROTATE_NAME))
    )
    if payload is None:
        return False
    found = False
    for child in payload:
        name = child.child(Tag.ROTATE_NAME)
        if name is not None and name.type == ItemType.TEXT_STRING and name.get_text() == value:
            found = True
    return s.ensure(found, f"Get Attributes returns {kit.item_line(payload)}")


def _archive_date(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    if s.go("Archive", ArchiveRequest(unique_identifier=identifier)) is None:
        return False
    found = kit.attribute(s, identifier, Tag.ARCHIVE_DATE)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(found is not None, "Get Attributes does not return the attribute")


def _short_identifier_as_read(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    found = kit.attribute(s, identifier, Tag.SHORT_UNIQUE_IDENTIFIER)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(
        found is not None
        and found.type == ItemType.BYTE_STRING
        and len(found.get_bytes() or b"") > 0,
        f"Get Attributes returns {_optional_line(found)}",
    )


def _quoted(data: bytes) -> str:
    """Bytes as text between quotes, for a note; what is not printable ASCII
    is written as \\xNN."""
    out = ['"']
    for byte in data:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    out.append('"')
    return "".join(out)


def _short_identifier_by_hand(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    payload = kit.send_tolerant(
        s,
        "Get Attributes",
        _request_for(identifier, kit.make_reference(Tag.SHORT_UNIQUE_IDENTIFIER)),
    )
    if payload is None:
        return False
    attributes = payload.child(Tag.ATTRIBUTES)
    first = attributes[0] if attributes is not None and len(attributes) > 0 else None
    if (
        first is None
        or first.tag != Tag.SHORT_UNIQUE_IDENTIFIER
        or first.type != ItemType.BYTE_STRING
    ):
        return s.fail_wrong(f"Get Attributes returns {kit.item_line(attributes)}")
    short = first.get_bytes() or b""
    s.note(f"{len(short)} bytes: {_quoted(short)}")
    return s.ensure(len(short) > 0, "the Short Unique Identifier is empty")


def _refused_in_the_clear(s: Session, identifier: str) -> bool:
    """Get must not return the key value in the clear, where it returns that
    of an ordinary key."""
    ordinary = kit.create_aes(s, 256, CIPHER_USAGE)
    if ordinary is None or kit.get_bytes(s, ordinary) is None:
        return False
    got = s.go("Get", GetRequest(unique_identifier=identifier))
    if got is not None:
        return s.fail_wrong(f"Get returns {kit.describe(s, got.object)}")
    if not s.was_refused():
        return False
    s.note(f"Get is refused with {s.refusal_reason()}")
    s.forgive()
    return True


@dataclass(frozen=True)
class ProtectedKey:
    """Create with one Boolean attribute; then either Get must be refused
    (`then_read` 0) or the attribute `then_read` must be true."""

    created_with: int
    value: bool
    then_read: int


def _protected_key_body(s: Session, argument: Any) -> bool:
    key: ProtectedKey = argument
    identifier = _create_with(s, Item.boolean(key.created_with, key.value))
    if identifier is None:
        return False
    if key.then_read == 0:
        return _refused_in_the_clear(s, identifier)
    found = kit.attribute(s, identifier, key.then_read)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(_is_true(found), f"Get Attributes returns {_optional_line(found)}")


def _fresh_after_get(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None or kit.get(s, identifier) is None:
        return False
    found = kit.attribute(s, identifier, Tag.FRESH)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(_is_false(found), f"Get Attributes returns {_optional_line(found)}")


def _encrypt_once(s: Session, identifier: str, nonce: int) -> bool:
    request = EncryptRequest(
        unique_identifier=identifier,
        cryptographic_parameters=gcm(),
        data=kit.kit_bytes(96, 16),
        iv_counter_nonce=kit.kit_bytes(nonce, 12),
    )
    return s.go("Encrypt", request) is not None


def _usage_limits_count(s: Session, argument: Any) -> bool:
    identifier = _create_with(s, _make_usage_limits(2))
    if identifier is None or not kit.activate(s, identifier):
        return False
    if not _encrypt_once(s, identifier, 97) or not _encrypt_once(s, identifier, 98):
        return False
    third = _encrypt_once(s, identifier, 99)
    refusal = s.set_aside()
    found = kit.attribute(s, identifier, Tag.USAGE_LIMITS)
    if isinstance(found, kit.Failed):
        return False
    s.note(f"after three uses: {_optional_line(found)}")
    if third:
        return s.fail_wrong("a key limited to two uses encrypted three times")
    s.put_back(refusal)
    if not s.was_refused():
        return False
    s.note(f"the third Encrypt is refused with {s.refusal_reason()}")
    s.forgive()
    # 2.1 §4.59: the count is of the uses that remain.
    count = found.child(Tag.USAGE_LIMITS_COUNT) if found is not None else None
    return s.ensure(
        count is not None and count.get_long_integer() == 0,
        "the Usage Limits Count is not 0 after the two uses",
    )


def _activation_date_in_the_past(s: Session, argument: Any) -> bool:
    identifier = _create_with(s, Item.date_time(Tag.ACTIVATION_DATE, EARLIER))
    return identifier is not None and kit.expect_state(s, identifier, State.ACTIVE)


def _special_cases(s: Session) -> None:
    # [attributes/rotate-name]
    # The server takes a Rotate Name written as a text, and gives it back.
    # KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Rotate Name",
        "written as a Text String, as KMIP 3.0 writes it",
        "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read "
        "by hand",
        _rotate_name_as_text,
    )

    # [attributes/archive-date]
    # A key that was archived has the date of it.
    # KMIP: Archive (6.1.4); Archive Date (4.5).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Archive"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Archive Date",
        "set by the server: Archive Date after Archive",
        "Create (AES-256); Archive; Get Attributes (Archive Date)",
        _archive_date,
    )

    # [attributes/short-unique-identifier/set-by-the-server-as-the-library]
    # The key has a Short Unique Identifier, as bytes, which the library reads.
    # KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Short Unique Identifier",
        "set by the server, as the library reads it",
        "Create (AES-256); Get Attributes (Short Unique Identifier)",
        _short_identifier_as_read,
    )
    # [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
    # The key has a Short Unique Identifier, and it is not empty, though it comes as text where KMIP
    # has bytes.
    # KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Short Unique Identifier",
        "set by the server, accepting a Text String where the standard has a Byte String",
        "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand",
        _short_identifier_by_hand,
    )

    sensitive = ProtectedKey(Tag.SENSITIVE, True, 0)
    always_sensitive = ProtectedKey(Tag.SENSITIVE, True, Tag.ALWAYS_SENSITIVE)
    not_extractable = ProtectedKey(Tag.EXTRACTABLE, False, 0)
    never_extractable = ProtectedKey(Tag.EXTRACTABLE, False, Tag.NEVER_EXTRACTABLE)
    # [attributes/sensitive]
    # Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives one
    # that was not.
    # KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Sensitive type="Boolean" value="true"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Sensitive",
        "a sensitive key is not returned in the clear",
        "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of "
        "the first, which must fail",
        _protected_key_body,
        sensitive,
    )
    # [attributes/always-sensitive]
    # A key that was made Sensitive is Always Sensitive.
    # KMIP: Always Sensitive (4.3).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Always Sensitive",
        "true for a key created sensitive",
        "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
        _protected_key_body,
        always_sensitive,
    )
    # [attributes/extractable]
    # Get refuses a key that was made not Extractable, and gives one that was not.
    # KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Extractable type="Boolean" value="false"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Extractable",
        "a key that is not extractable is not returned",
        "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of "
        "the first, which must fail",
        _protected_key_body,
        not_extractable,
    )
    # [attributes/never-extractable]
    # A key that was made not Extractable is Never Extractable.
    # KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="NeverExtractable"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Never Extractable",
        "true for a key created not extractable",
        "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
        _protected_key_body,
        never_extractable,
    )

    # [attributes/fresh]
    # Fresh is false once a Get has given the key.
    # KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="Fresh"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Fresh",
        "false once the key has been returned",
        "Create (AES-256); Get; Get Attributes (Fresh)",
        _fresh_after_get,
    )
    # [attributes/usage-limits]
    # A key for two objects encrypts two and refuses the third, and its count goes down.
    # KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
    # 6.1.23 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <UsageLimits>
    #         <UsageLimitsTotal type="LongInteger" value="2"/>
    #         <UsageLimitsUnit type="Enumeration" value="Object"/>
    #       </UsageLimits>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Usage Limits",
        "the count goes down with use",
        "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, "
        "IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)",
        _usage_limits_count,
    )
    # [attributes/activation-date]
    # A key made with an Activation Date that is past is Active at once.
    # KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Activation Date",
        "a date in the past at Create makes the key Active",
        "Create (AES-256, Activation Date in the past); Get Attributes (State)",
        _activation_date_in_the_past,
    )


# ---- The Digest of the Key Material -------------------------------------------


def _digest_of_the_material(s: Session, made: tuple[int, bool]) -> bool:
    """The Digest of a key the server makes: it is calculated on the Key Material
    (2.1 section 4.21, 3.0 section 4.24), and says that two copies are one key."""
    algorithm, private = made
    if algorithm == CryptographicAlgorithm.AES:
        identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    else:
        rsa = algorithm == CryptographicAlgorithm.RSA
        bits, curve = (2048, 0) if rsa else (256, RecommendedCurve.P_256)
        sign, verify = CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY
        pair = kit.create_key_pair(s, algorithm, bits, curve, sign, verify)
        identifier = pair and pair[0 if private else 1]
    digests = identifier and kit.attributes(s, identifier, [Tag.DIGEST])
    if identifier is None or digests is None:
        return False
    compared = 0
    for digest in digests or ():
        value = kit.child_bytes(digest, Tag.DIGEST_VALUE)
        if digest.tag != Tag.DIGEST or value is None:
            continue
        said = kit.child_enumeration(digest, Tag.KEY_FORMAT_TYPE)
        found = _material_of(s, identifier, said)
        if found is None:
            return False
        hashing = kit.child_enumeration(digest, Tag.HASHING_ALGORITHM)
        right = local.hashed(hashing, found[1])
        if right is None:
            continue
        if not s.ensure(
            value == right,
            f"the Digest is not the {s.enum_name(Tag.HASHING_ALGORITHM, hashing)} of the Key "
            f"Material in {_format_name(s, found[0])}, and says that it is of "
            f"{_format_name(s, said)}",
        ):
            return False
        compared += 1
    return compared > 0 or s.fail_not_run("the server gives no Digest that can be compared")


def _format_name(s: Session, format_type: int) -> str:
    return s.enum_name(Tag.KEY_FORMAT_TYPE, format_type) if format_type else "no format"


def _material_of(s: Session, identifier: str, format_type: int) -> tuple[int, bytes] | None:
    """Get in this format, as the server sends it: the Key Format Type, and what a
    Digest is made of: the bytes of the Key Material, or its TTLV if it is a
    structure."""
    client = s.client()
    if client is None:
        return None
    try:
        payload = client.send_raw(
            GetRequest(unique_identifier=identifier, key_format_type=format_type)
        )
    except KmipError as error:
        if error.is_connection_failure:
            s.reconnect()
        s.fail_step("Get", error)
        return None
    block = next(filter(None, (item.child(Tag.KEY_BLOCK) for item in payload)), None)
    value = block and block.child(Tag.KEY_VALUE)
    material = value and value.child(Tag.KEY_MATERIAL)
    if material is None:
        s.fail_wrong("Get returned no Key Material")
        return None
    of_bytes = material.type == ItemType.BYTE_STRING
    return (
        kit.child_enumeration(block, Tag.KEY_FORMAT_TYPE),
        (material.get_bytes() or b"") if of_bytes else material.encode(),
    )


def _digests(s: Session) -> None:
    for variant, algorithm, private in (
        ("AES-256", CryptographicAlgorithm.AES, False),
        ("RSA-2048, the private key", CryptographicAlgorithm.RSA, True),
        ("RSA-2048, the public key", CryptographicAlgorithm.RSA, False),
        ("EC P-256, the private key", CryptographicAlgorithm.EC, True),
        ("EC P-256, the public key", CryptographicAlgorithm.EC, False),
    ):
        made = "Create" if algorithm == CryptographicAlgorithm.AES else "Create Key Pair"
        # [attributes/digest-of-the-key-material]
        # The Digest that the server says of a key is the hash of its Key Material in the format
        # that the Digest names.
        # It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key | EC
        # P-256, the private key | and more.
        # KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
        # It sends, in KMIP 2.1, for AES-256:
        #   <Operation type="Enumeration" value="GetAttributes"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <AttributeReference type="Enumeration" value="Digest"/>
        #   </RequestPayload>
        s.check(
            AREA,
            "Digest: of the Key Material",
            variant,
            f"{made}; Get Attributes (Digest); Get in the format the Digest says; the hash of "
            "its Key Material with OpenSSL",
            _digest_of_the_material,
            (algorithm, private),
        )


def run(s: Session) -> None:
    _set_by_the_client(s)
    _set_by_the_server(s)
    _special_cases(s)
    _digests(s)

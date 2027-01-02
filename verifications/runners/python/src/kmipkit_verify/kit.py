"""Small steps most checks share: making keys on the server, reading
attributes, building parameters. The counterpart of verifications/runners/c/kit.c
and verifications/runners/rust/src/kit.rs.

Every step that talks to the server returns a false value (False, or None
where it gives something) with the failure recorded in the session if the
server or the library did not do it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from kmipkit import Attributes, Item, KmipError, Request, tag_in_version, tag_name
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicUsageMask,
    HashingAlgorithm,
    ItemType,
    KeyFormatType,
    MaskGenerator,
    ObjectType,
    PaddingMethod,
    Tag,
)
from kmipkit.operations import (
    ActivateRequest,
    CreateKeyPairRequest,
    CreateRequest,
    ExportRequest,
    GetAttributesRequest,
    GetRequest,
    RegisterRequest,
    ReKeyRequest,
    RevokeRequest,
)

from .harness import Session

# Encrypt and Decrypt.
CIPHER_USAGE = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
# MAC Generate and MAC Verify.
MAC_USAGE = CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.MAC_VERIFY
# Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by
# encrypting).
WRAP_USAGE = CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY | CIPHER_USAGE
# What the private and the public key of an encapsulation are for. KMIP has no
# usage of its own for it; these are those of agreeing on a key.
KEM_USAGE = (
    CryptographicUsageMask.UNWRAP_KEY | CryptographicUsageMask.DECRYPT,
    CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.ENCRYPT,
)

# ---- Bytes --------------------------------------------------------------------


def kit_bytes(seed: int, length: int) -> bytes:
    """Bytes that are different for every `seed`, to use as keys and data."""
    return bytes(((i * 31) + seed) & 0xFF for i in range(length))


def hex_of(data: bytes) -> str:
    """Lower-case hexadecimal, shortened in the middle when long."""
    text = data.hex()
    if len(text) > 48:
        return f"{text[:16]}…{text[-16:]} ({len(data)} bytes)"
    return text


# ---- Reading items ----------------------------------------------------------


def items_get(items: Sequence[Item], tag: int) -> Item | None:
    """The first item with this tag, or None."""
    return next((item for item in items if item.tag == tag), None)


def items_contain(items: Sequence[Item], item: Item) -> bool:
    """Whether one of the items is equal to `item`."""
    return any(item_equal(one, item) for one in items)


def name_text(item: Item) -> str | None:
    """The text of a Name; None if the item is another thing. KMIP 3.0 made a
    Text String of what is in 2.x a structure with the text and its type
    (`make_name` builds the structure, and the library writes it as the
    version has it): the same name is read back in either form."""
    from kmipkit.constants import NameType

    if item.tag != Tag.NAME:
        return None
    text = item.get_text()
    if text is not None:
        return text
    if child_enumeration(item, Tag.NAME_TYPE) != NameType.UNINTERPRETED_TEXT_STRING:
        return None
    value = item.child(Tag.NAME_VALUE)
    return value.get_text() if value is not None else None


def item_equal(a: Item | None, b: Item | None) -> bool:
    """Whether two items are the same: tag, type and value, all the way down
    (they are written the same), or the same Name in the form of two versions
    (`name_text`)."""
    if a is None or b is None:
        return a is b
    name, other = name_text(a), name_text(b)
    if name is not None and other is not None:
        return name == other
    return a == b


def child_enumeration(parent: Item | None, tag: int) -> int:
    """The value of the Enumeration `tag` directly inside `parent`; 0 if there
    is none (no enumeration of KMIP has the value 0 but Result Status)."""
    child = parent.child(tag) if parent is not None else None
    value = child.get_enumeration() if child is not None else None
    return value or 0


def child_bytes(parent: Item | None, tag: int) -> bytes | None:
    """The bytes of the Byte String or Big Integer `tag` directly inside
    `parent`; None if there is none."""
    child = parent.child(tag) if parent is not None else None
    return child.get_bytes() if child is not None else None


def item_text(item: Item | None) -> str | None:
    """The text of an item, or None."""
    return item.get_text() if item is not None else None


def child_text(parent: Item | None, tag: int) -> str | None:
    """The text of the item `tag` directly inside `parent`, or None."""
    return item_text(parent.child(tag) if parent is not None else None)


def item_line(item: Item | None) -> str:
    """An item in one line, for messages: what `Item.describe()` says, with
    its lines joined. "nothing" for None."""
    if item is None:
        return "nothing"
    described = item.describe()
    # One item per line, indented, becomes "Parent, Child: value, ...": the
    # lines joined with commas, without the indentation.
    lines = [line.lstrip(" ") for line in described.split("\n")]
    return ", ".join(line for line in lines if line)


def items_line(items: Sequence[Item]) -> str:
    """The same for several items: "[a; b]"."""
    return "[" + "; ".join(item_line(item) for item in items) + "]"


# ---- Building items ---------------------------------------------------------


def make_name(name: str) -> Item:
    """The attribute Name, of type Uninterpreted Text String."""
    from kmipkit.constants import NameType

    return Item.structure(
        Tag.NAME,
        Item.text(Tag.NAME_VALUE, name),
        Item.enumeration(Tag.NAME_TYPE, NameType.UNINTERPRETED_TEXT_STRING),
    )


def make_link(s: Session, link_type: int, linked: str) -> Item:
    """A Link attribute of `link_type` to the object `linked`."""
    return Item.structure(
        Tag.LINK,
        Item.enumeration(Tag.LINK_TYPE, link_type),
        Item.unique_identifier(Tag.LINKED_OBJECT_IDENTIFIER, linked, s.version),
    )


def link_tag(s: Session, link_type: int) -> int:
    """The tag of the attribute that holds a link of this type: 2.x has one
    Link with its type inside; 3.0, an attribute for each type."""
    from kmipkit.constants import LinkType, Version

    if s.version < Version.V3_0:
        return Tag.LINK
    tags: dict[int, int] = {
        LinkType.CERTIFICATE_LINK: Tag.CERTIFICATE_LINK,
        LinkType.PRIVATE_KEY_LINK: Tag.PRIVATE_KEY_LINK,
        LinkType.PUBLIC_KEY_LINK: Tag.PUBLIC_KEY_LINK,
        LinkType.PKCS_12_CERTIFICATE_LINK: Tag.PKCS_12_CERTIFICATE_LINK,
        LinkType.PKCS_12_PASSWORD_LINK: Tag.PKCS_12_PASSWORD_LINK,
        LinkType.REPLACED_OBJECT_LINK: Tag.REPLACED_OBJECT_LINK,
        LinkType.REPLACEMENT_OBJECT_LINK: Tag.REPLACEMENT_OBJECT_LINK,
    }
    return tags.get(link_type, Tag.LINK)


def make_link_attribute(s: Session, link_type: int, linked: str) -> Item:
    """The attribute that says `linked` is linked so, as the version has it
    (`link_tag`)."""
    tag = link_tag(s, link_type)
    if tag == Tag.LINK:
        return make_link(s, link_type, linked)
    return Item.reference(tag, linked)


def make_reference(attribute_tag: int) -> Item:
    """An Attribute Reference to a standard attribute."""
    return Item.enumeration(Tag.ATTRIBUTE_REFERENCE, attribute_tag)


def _finish_block(block: Item, algorithm: int, bits: int) -> Item:
    """The fields every key block ends with."""
    if algorithm != 0:
        block.add(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm))
    if bits != 0:
        block.add(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, bits))
    return block


def make_key_block(format_type: int, material: bytes, algorithm: int = 0, bits: int = 0) -> Item:
    """A key block whose key material is a byte string in `format_type`.
    `algorithm` 0 and `bits` 0 leave those fields out."""
    return _finish_block(
        Item.structure(
            Tag.KEY_BLOCK,
            Item.enumeration(Tag.KEY_FORMAT_TYPE, format_type),
            Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, material)),
        ),
        algorithm,
        bits,
    )


def make_transparent_block(
    format_type: int, material: Item, algorithm: int = 0, bits: int = 0
) -> Item:
    """A key block with a transparent key structure: `material` is the Key
    Material structure."""
    return _finish_block(
        Item.structure(
            Tag.KEY_BLOCK,
            Item.enumeration(Tag.KEY_FORMAT_TYPE, format_type),
            Item.structure(Tag.KEY_VALUE, material),
        ),
        algorithm,
        bits,
    )


def make_key(tag: int, block: Item) -> Item:
    """A managed object that is a key block and nothing else: `tag` is
    Tag.SYMMETRIC_KEY, Tag.PUBLIC_KEY or Tag.PRIVATE_KEY."""
    return Item.structure(tag, block)


def symmetric_key(material: bytes, algorithm: int, bits: int) -> Item:
    """A Symmetric Key with `material` in the Raw format."""
    return make_key(Tag.SYMMETRIC_KEY, make_key_block(KeyFormatType.RAW, material, algorithm, bits))


_OBJECT_TYPES = {
    Tag.CERTIFICATE: ObjectType.CERTIFICATE,
    Tag.SYMMETRIC_KEY: ObjectType.SYMMETRIC_KEY,
    Tag.PUBLIC_KEY: ObjectType.PUBLIC_KEY,
    Tag.PRIVATE_KEY: ObjectType.PRIVATE_KEY,
    Tag.SPLIT_KEY: ObjectType.SPLIT_KEY,
    Tag.SECRET_DATA: ObjectType.SECRET_DATA,
    Tag.OPAQUE_OBJECT: ObjectType.OPAQUE_OBJECT,
    Tag.PGP_KEY: ObjectType.PGP_KEY,
    Tag.CERTIFICATE_REQUEST: ObjectType.CERTIFICATE_REQUEST,
}


def object_type(item: Item | None) -> int:
    """The Object Type of a managed object item, from its tag; 0 if it is
    not one."""
    return int(_OBJECT_TYPES.get(item.tag, 0)) if item is not None else 0  # type: ignore[call-overload]


@dataclass
class CryptoParameters:
    """Cryptographic Parameters. 0 and None mean "not given"."""

    block_cipher_mode: int = 0
    padding_method: int = 0
    hashing_algorithm: int = 0
    key_role_type: int = 0
    digital_signature_algorithm: int = 0
    cryptographic_algorithm: int = 0
    random_iv: bool | None = None
    iv_length: int | None = None
    tag_length: int | None = None
    fixed_field_length: int | None = None
    invocation_field_length: int | None = None
    counter_length: int | None = None
    initial_counter_value: int | None = None
    salt_length: int | None = None
    mask_generator: int = 0
    mask_generator_hashing_algorithm: int = 0
    p_source: bytes | None = None
    trailer_field: int | None = None
    # KMIP 3.0.
    kem_algorithm: int = 0
    context_string: bytes | None = None


def make_parameters(p: CryptoParameters) -> Item:
    """The Cryptographic Parameters structure, in the order the specification
    lists the fields."""
    item = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS)

    def enumeration(tag: int, value: int) -> None:
        if value != 0:
            item.add(Item.enumeration(tag, value))

    def integer(tag: int, value: int | None) -> None:
        if value is not None:
            item.add(Item.integer(tag, value))

    enumeration(Tag.BLOCK_CIPHER_MODE, p.block_cipher_mode)
    enumeration(Tag.PADDING_METHOD, p.padding_method)
    enumeration(Tag.HASHING_ALGORITHM, p.hashing_algorithm)
    enumeration(Tag.KEY_ROLE_TYPE, p.key_role_type)
    enumeration(Tag.DIGITAL_SIGNATURE_ALGORITHM, p.digital_signature_algorithm)
    enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, p.cryptographic_algorithm)
    if p.random_iv is not None:
        item.add(Item.boolean(Tag.RANDOM_IV, p.random_iv))
    integer(Tag.IV_LENGTH, p.iv_length)
    integer(Tag.TAG_LENGTH, p.tag_length)
    integer(Tag.FIXED_FIELD_LENGTH, p.fixed_field_length)
    integer(Tag.INVOCATION_FIELD_LENGTH, p.invocation_field_length)
    integer(Tag.COUNTER_LENGTH, p.counter_length)
    integer(Tag.INITIAL_COUNTER_VALUE, p.initial_counter_value)
    integer(Tag.SALT_LENGTH, p.salt_length)
    enumeration(Tag.MASK_GENERATOR, p.mask_generator)
    enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, p.mask_generator_hashing_algorithm)
    if p.p_source is not None:
        item.add(Item.bytes(Tag.P_SOURCE, p.p_source))
    integer(Tag.TRAILER_FIELD, p.trailer_field)
    enumeration(Tag.KEM_ALGORITHM, p.kem_algorithm)
    if p.context_string is not None:
        item.add(Item.bytes(Tag.CONTEXT_STRING, p.context_string))
    return item


def mode_fields(algorithm: int, block_cipher_mode: int, padding: int = 0) -> CryptoParameters:
    """Cryptographic parameters for a block cipher mode (`padding` 0: none).
    GCM has its Tag Length, which KMIP 2.1 (4.16) says SHALL be provided."""
    return CryptoParameters(
        block_cipher_mode=block_cipher_mode,
        tag_length=16 if block_cipher_mode == BlockCipherMode.GCM else None,
        padding_method=padding,
        cryptographic_algorithm=algorithm,
    )


def mode(algorithm: int, block_cipher_mode: int, padding: int = 0) -> Item:
    """The same as an item."""
    return make_parameters(mode_fields(algorithm, block_cipher_mode, padding))


# The bytes of each digest, for the Salt Length of PSS.
SALT_LENGTHS: dict[int, int] = {
    HashingAlgorithm.SHA_256: 32,
    HashingAlgorithm.SHA_384: 48,
    HashingAlgorithm.SHA_512: 64,
}


def padded_fields(algorithm: int, padding: int, hashing: int = 0) -> CryptoParameters:
    """Cryptographic parameters naming an algorithm, a padding and a hash (0:
    not given). The paddings with a mask, OAEP and PSS, name its hash too, the
    same one: KMIP 2.1 (4.16) says SHA-1 for one that is left out, whatever the
    other is. PSS has its Salt Length too, that of the digest: one left out is the
    block size."""
    masked = hashing != 0 and padding in (PaddingMethod.OAEP, PaddingMethod.PSS)
    return CryptoParameters(
        padding_method=padding,
        hashing_algorithm=hashing,
        salt_length=SALT_LENGTHS.get(hashing) if padding == PaddingMethod.PSS else None,
        mask_generator=MaskGenerator.MGF1 if masked else 0,
        mask_generator_hashing_algorithm=hashing if masked else 0,
        cryptographic_algorithm=algorithm,
    )


def padded(algorithm: int, padding: int, hashing: int = 0) -> Item:
    """The same as an item."""
    return make_parameters(padded_fields(algorithm, padding, hashing))


def key_attributes(algorithm: int, bits: int, usage: int) -> Attributes:
    """The attributes for registering a key: Cryptographic Algorithm,
    Cryptographic Length and Cryptographic Usage Mask."""
    return (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage)
    )


# ---- Steps ------------------------------------------------------------------


def create_aes(s: Session, bits: int, usage: int) -> str | None:
    """Create: an AES key, named, in the Pre-Active state. Its identifier."""
    from kmipkit.constants import CryptographicAlgorithm

    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
        .add_name(s.new_name())
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return None
    s.track(created.unique_identifier)
    return str(created.unique_identifier)


def activate(s: Session, identifier: str) -> bool:
    """Activate."""
    return s.go("Activate", ActivateRequest(unique_identifier=identifier)) is not None


def active_aes(s: Session, bits: int, usage: int) -> str | None:
    """Create and Activate: an AES key ready to use."""
    identifier = create_aes(s, bits, usage)
    if identifier is None or not activate(s, identifier):
        return None
    return identifier


def register(s: Session, item: Item, attributes: Attributes | None = None) -> str | None:
    """Register: stores `item` with `attributes` and a name."""
    if attributes is None:
        attributes = Attributes()
    attributes.add_name(s.new_name())
    registered = s.go(
        "Register",
        RegisterRequest(object_type=object_type(item), attributes=attributes, object=item),
    )
    if registered is None:
        return None
    s.track(registered.unique_identifier)
    return str(registered.unique_identifier)


def key_bits(algorithm: int, length: int) -> int:
    """The Cryptographic Length of a key of `length` bytes: that of a 3DES key
    does not count the parity bit every byte has."""
    from kmipkit.constants import CryptographicAlgorithm

    return length * (7 if algorithm == CryptographicAlgorithm.TRIPLE_DES else 8)


def register_symmetric(
    s: Session,
    algorithm: int,
    material: bytes,
    usage: int,
    parameters: CryptoParameters | None = None,
) -> str | None:
    """Register and Activate: a symmetric key the check knows the bytes of,
    with `parameters` as its Cryptographic Parameters if they are given."""
    bits = key_bits(algorithm, len(material))
    key = symmetric_key(material, algorithm, bits)
    attributes = key_attributes(algorithm, bits, usage)
    if parameters is not None:
        attributes.add_item(make_parameters(parameters))
    identifier = register(s, key, attributes)
    if identifier is None or not activate(s, identifier):
        return None
    return identifier


def _create_key_pair(
    s: Session,
    algorithm: int,
    by_value: bool,
    bits: int,
    curve: int,
    private_usage: int,
    public_usage: int,
) -> tuple[str, str] | None:
    """`by_value`: the algorithm goes as its number, unchecked, which is how
    an algorithm of a later KMIP version is put in a message of this one."""
    name = s.new_name()
    common = Attributes()
    if by_value:
        common.add_raw(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm))
    else:
        common.add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
    if bits != 0:
        common.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    if curve != 0:
        common.add_item(
            Item.structure(
                Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS, Item.enumeration(Tag.RECOMMENDED_CURVE, curve)
            )
        )
    private_attributes = (
        Attributes()
        .add_name(f"{name}-private")
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, private_usage)
    )
    public_attributes = (
        Attributes().add_name(f"{name}-public").add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, public_usage)
    )
    pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest(
            common_attributes=common,
            private_key_attributes=private_attributes,
            public_key_attributes=public_attributes,
        ),
    )
    if pair is None:
        return None
    s.track(pair.public_key_unique_identifier)
    s.track(pair.private_key_unique_identifier)
    return str(pair.private_key_unique_identifier), str(pair.public_key_unique_identifier)


def create_key_pair(
    s: Session, algorithm: int, bits: int, curve: int, private_usage: int, public_usage: int
) -> tuple[str, str] | None:
    """Create Key Pair, leaving both keys Pre-Active: (private, public).
    `bits` 0 and `curve` 0 leave Cryptographic Length and Cryptographic
    Domain Parameters out."""
    return _create_key_pair(s, algorithm, False, bits, curve, private_usage, public_usage)


def create_key_pair_by_value(
    s: Session, algorithm: int, bits: int, curve: int, private_usage: int, public_usage: int
) -> tuple[str, str] | None:
    """The same, with the algorithm sent as its number, unchecked: an
    algorithm of a later KMIP version in a message of this one."""
    return _create_key_pair(s, algorithm, True, bits, curve, private_usage, public_usage)


def key_pair(
    s: Session, algorithm: int, bits: int, curve: int, private_usage: int, public_usage: int
) -> tuple[str, str] | None:
    """Create Key Pair and Activate both keys."""
    pair = create_key_pair(s, algorithm, bits, curve, private_usage, public_usage)
    if pair is None or not activate(s, pair[0]) or not activate(s, pair[1]):
        return None
    return pair


def key_pair_by_value(
    s: Session, algorithm: int, bits: int, curve: int, private_usage: int, public_usage: int
) -> tuple[str, str] | None:
    """The same, with the algorithm sent as its number."""
    pair = create_key_pair_by_value(s, algorithm, bits, curve, private_usage, public_usage)
    if pair is None or not activate(s, pair[0]) or not activate(s, pair[1]):
        return None
    return pair


def attributes(s: Session, identifier: str, tags: Sequence[int] = ()) -> list[Item] | None:
    """Get Attributes: the attributes with these tags (all, if none)."""
    request = GetAttributesRequest(unique_identifier=identifier)
    if tags:
        request.attribute_references = [make_reference(tag) for tag in tags]
    answer = s.go("Get Attributes", request)
    if answer is None:
        return None
    return list(answer.attributes)


class Failed:
    """What `attribute()` gives when the step failed, apart from None (the
    object does not have the attribute)."""


FAILED = Failed()


def attribute(s: Session, identifier: str, tag: int) -> Item | Failed | None:
    """Get Attributes: the one attribute with this tag; None if the object
    does not have it; FAILED if the step failed."""
    found = attributes(s, identifier, [tag])
    if found is None:
        return FAILED
    return items_get(found, tag)


def was_gone(s: Session) -> bool:
    """Whether the attempt failed because the server says that it does not have
    the object, and not that this client may not see it."""
    return s.was_refused() and s.refusal_reason() in (
        "Item Not Found",
        "Object Not Found",
        "Object Destroyed",
    )


def is_sealed(s: Session, iv: bytes, tag: bytes) -> bool:
    """What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV."""
    return s.ensure(
        len(tag) == 16, f"the tag has {len(tag)} bytes, and 16 were asked for"
    ) and s.ensure(len(iv) > 0, "the IV/Counter/Nonce is empty")


def track_named(s: Session, found: Sequence[str], name: str) -> list[str]:
    """Tracks those of `found`, what Locate gives by a Name that only this check
    uses, that have it, and gives them. A server may give others too, which are
    not of the check: they are told, and never destroyed."""
    own: list[str] = []
    failure = s.set_aside()
    for identifier in found:
        names = attributes(s, identifier, [Tag.NAME]) or ()
        s.forgive()
        if any(name_text(its) == name for its in names):
            s.track(identifier)
            own.append(identifier)
        else:
            s.note(
                f"Locate gives {identifier} too, which is not of this check: it is left as it was"
            )
    s.put_back(failure)
    return own


def state(s: Session, identifier: str) -> int | None:
    """Get Attributes: the State of an object."""
    found = attribute(s, identifier, Tag.STATE)
    if isinstance(found, Failed):
        return None
    value = found.get_enumeration() if found is not None else None
    if value is None:
        s.fail_wrong(f"Get Attributes(State) returned {item_line(found)}")
        return None
    return value


def expect_state(s: Session, identifier: str, expected: int) -> bool:
    """Fails unless the object is in `expected` state."""
    found = state(s, identifier)
    if found is None:
        return False
    return s.ensure(
        found == expected,
        f"the State is {s.enum_name(Tag.STATE, found)}, "
        f"expected {s.enum_name(Tag.STATE, expected)}",
    )


def revoke(s: Session, identifier: str, revocation_reason_code: int) -> bool:
    """Revoke with this reason."""
    reason = Item.structure(
        Tag.REVOCATION_REASON,
        Item.enumeration(Tag.REVOCATION_REASON_CODE, revocation_reason_code),
        Item.text(Tag.REVOCATION_MESSAGE, "kmipkit interoperability test"),
    )
    return (
        s.go("Revoke", RevokeRequest(unique_identifier=identifier, revocation_reason=reason))
        is not None
    )


def get(s: Session, identifier: str) -> Item | None:
    """Get: the object."""
    got = s.go("Get", GetRequest(unique_identifier=identifier))
    return got.object if got is not None else None


def key_block(item: Item | None) -> Item | None:
    """The key block of an object, or None if it is one that has none."""
    if item is None or item.tag not in (
        Tag.PRIVATE_KEY,
        Tag.PUBLIC_KEY,
        Tag.SYMMETRIC_KEY,
        Tag.PGP_KEY,
        Tag.SECRET_DATA,
        Tag.SPLIT_KEY,
    ):
        return None
    return item.child(Tag.KEY_BLOCK)


def key_material(block: Item | None) -> Item | None:
    """The Key Material of a key block that is not wrapped, or None."""
    # A wrapped key has Key Wrapping Data, and its Key Value is not to be
    # read as key material.
    if block is None or block.child(Tag.KEY_WRAPPING_DATA) is not None:
        return None
    value = block.child(Tag.KEY_VALUE)
    return value.child(Tag.KEY_MATERIAL) if value is not None else None


def key_bytes(s: Session, item: Item | None) -> bytes | None:
    """The key (or secret) of an object as bytes, if its key material is a
    byte string that is not wrapped; None, recording nothing, if it is not."""
    if item is None:
        return None
    try:
        return item.key_bytes(s.version)
    except KmipError:
        return None


def get_bytes(s: Session, identifier: str) -> bytes | None:
    """Get: the bytes of a Symmetric Key."""
    return bytes_of(s, identifier, ObjectType.SYMMETRIC_KEY)


def bytes_of(s: Session, identifier: str, expected: int) -> bytes | None:
    """Get: the bytes of an object, which must be of this type."""
    item = get(s, identifier)
    if item is None or not s.ensure(
        object_type(item) == expected,
        f"Get returned a {describe(s, item)}, not a {s.enum_name(Tag.OBJECT_TYPE, expected)}",
    ):
        return None
    block = key_block(item)
    if block is None:
        s.fail_wrong("Get returned no key block")
        return None
    return block_bytes(s, block)


def re_key(
    s: Session, old: str, offset: int | None = None, attributes: Attributes | None = None
) -> str | None:
    """Re-key: the new key, which must be another object."""
    request = ReKeyRequest(unique_identifier=old, offset=offset, attributes=attributes)
    answer = s.go("Re-key", request)
    if answer is None:
        return None
    new = str(answer.unique_identifier)
    s.track(new)
    if not s.ensure(new != old, "Re-key returned the same Unique Identifier"):
        return None
    return new


def get_block(s: Session, identifier: str, format_type: int = 0) -> Item | None:
    """Get in a format (0: the server's choice): the key block."""
    got = s.go("Get", GetRequest(unique_identifier=identifier, key_format_type=format_type))
    if got is None:
        return None
    block = key_block(got.object)
    if block is None:
        s.fail_wrong(f"Get returned no key block: {describe(s, got.object)}")
    return block


def block_bytes(s: Session, block: Item | None) -> bytes | None:
    """The byte-string key material of a key block; fails the check if it
    has none."""
    material = key_material(block)
    format_type = child_enumeration(block, Tag.KEY_FORMAT_TYPE)
    if material is not None and material.type == ItemType.BYTE_STRING:
        return material.get_bytes() or b""
    if (
        material is not None
        and format_type == KeyFormatType.TRANSPARENT_SYMMETRIC_KEY
        and material.child(Tag.KEY) is not None
    ):
        return child_bytes(material, Tag.KEY) or b""
    s.fail_wrong(
        f"the key block ({s.enum_name(Tag.KEY_FORMAT_TYPE, format_type)}) has no byte-string "
        f"key material: {'nothing' if material is None else 'another structure'}"
    )
    return None


def public_key_info(s: Session, identifier: str) -> bytes | None:
    """The SubjectPublicKeyInfo of a public key, by whatever name this server
    gives it: a check that tries something else does not fail for a format.

    It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A
    server that refuses it is asked as Cosmian KMS calls it, and then for the
    key as it gives it when nobody says a format."""
    from . import local
    from .checks import algorithms, objects

    block = get_block(s, identifier, KeyFormatType.X_509)
    if block is not None:
        return block_bytes(s, block)
    if not s.was_refused():
        return None
    refused = s.set_aside()
    block = get_block(s, identifier, KeyFormatType.PKCS_8)
    if block is not None:
        der = block_bytes(s, block)
        if der is not None:
            s.note(
                "the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP "
                "has for private keys only"
            )
        return der
    if not s.was_refused():
        return None
    s.forgive()
    block = get_block(s, identifier)
    if block is None:
        s.forgive()
        s.put_back(refused)
        return None
    came = child_enumeration(block, Tag.KEY_FORMAT_TYPE)
    s.note(
        "the server refuses the public key in X.509: read as it gives it, "
        f"{s.enum_name(Tag.KEY_FORMAT_TYPE, came)}"
    )
    if came == KeyFormatType.RAW:
        raw = block_bytes(s, block)
        algorithm = child_enumeration(block, Tag.CRYPTOGRAPHIC_ALGORITHM)
        return None if raw is None else algorithms.public_key_info(s, algorithm, raw)
    key = objects.public_of(s, block)
    return None if key is None else local.ok(s, local.public_key_to_der(key))


def describe(s: Session, item: Item | None) -> str:
    """What an object is, without its secrets, for messages."""
    kind = s.enum_name(Tag.OBJECT_TYPE, object_type(item))
    block = key_block(item)
    if block is None:
        return kind
    wrapped = " (wrapped)" if block.child(Tag.KEY_WRAPPING_DATA) is not None else ""
    format_type = s.enum_name(Tag.KEY_FORMAT_TYPE, child_enumeration(block, Tag.KEY_FORMAT_TYPE))
    return f"{kind} with a {format_type} key block{wrapped}"


# ---- Reading what the library rejects ---------------------------------------

# INTEROP (2026-12-08, Cosmian KMS 5.30.0)
# Change: a copy of an item of a response in which Short Unique Identifier
#   sent as a Text String becomes a Byte String, and Protection Period,
#   Rotate Interval and Rotate Offset sent as Long Integers become Intervals.
# Reason: Cosmian KMS sends them so, the library rejects the whole response
#   (rightly), and the checks of Export and Get Attributes could not look at
#   the rest of it. The variants "as the library reads it" of those checks
#   record the rejection itself.
# Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte String),
#   4.38, 4.63 and 4.66 (Interval).
#
# The attributes of a later KMIP version than the message's are left out
# too: the server has no business sending them, and the library rejects them.


def _tolerable(item: Item, version: int) -> Item:
    tag = item.tag
    kind = item.type
    if kind == ItemType.STRUCTURE:
        copy = Item.structure(tag)
        for child in item:
            # A tag the standard does not define at all (a vendor's) stays.
            if (
                tag == Tag.ATTRIBUTES
                and tag_name(child.tag) is not None
                and not tag_in_version(child.tag, version)
            ):
                continue
            copy.add(_tolerable(child, version))
        return copy
    if kind == ItemType.TEXT_STRING and tag == Tag.SHORT_UNIQUE_IDENTIFIER:
        return Item.bytes(tag, (item.get_text() or "").encode())
    seconds = item.get_long_integer() if kind == ItemType.LONG_INTEGER else None
    if seconds is not None and tag in (
        Tag.PROTECTION_PERIOD,
        Tag.ROTATE_INTERVAL,
        Tag.ROTATE_OFFSET,
    ):
        return Item.interval(tag, 0xFFFFFFFF if seconds < 0 or seconds > 0xFFFFFFFF else seconds)
    return item.clone()


def send_tolerant(s: Session, step: str, request: Request[Any]) -> Item | None:
    """Sends a request and gives the payload of the response as the server
    sent it (`send_raw`), after tolerating what Cosmian KMS 5.30.0 sends in a
    way the library rejects (see above). It arrives whole the flexible way
    too: a raw send never sets attributes apart."""
    client = s.client()
    if client is None:
        return None
    try:
        sent = client.send_raw(request)
    except KmipError as error:
        if error.is_connection_failure:
            s.reconnect()
        s.fail_step(step, error)
        return None
    return _tolerable(sent, s.version)


@dataclass
class Exported:
    """What Export answered, read by `export()`."""

    object_type: int
    unique_identifier: str | None
    object: Item
    attributes: list[Item]


def export(s: Session, request: ExportRequest) -> Exported | None:
    """Export, read tolerantly (see send_tolerant): the check "Export as the
    library reads it" records what happens without that."""
    payload = send_tolerant(s, "Export", request)
    if payload is None:
        return None
    attributes_item = payload.child(Tag.ATTRIBUTES)
    # The object is the field that is a managed object.
    found = None
    for child in payload:
        if object_type(child) != 0:
            found = child
    if found is None:
        s.fail_wrong("Export: the response has no object")
        return None
    return Exported(
        object_type=child_enumeration(payload, Tag.OBJECT_TYPE),
        unique_identifier=child_text(payload, Tag.UNIQUE_IDENTIFIER),
        object=found,
        attributes=list(attributes_item) if attributes_item is not None else [],
    )


def all_attributes(s: Session, identifier: str) -> list[Item] | None:
    """Get Attributes for every attribute, read tolerantly."""
    payload = send_tolerant(s, "Get Attributes", GetAttributesRequest(unique_identifier=identifier))
    if payload is None:
        return None
    found = payload.child(Tag.ATTRIBUTES)
    return list(found) if found is not None else []

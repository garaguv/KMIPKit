"""Items: any structure or value of a KMIP message.

A field of a request that is a structure (*Cryptographic Parameters*, a
*Key Wrapping Specification*, an object to register) is an `Item`, built
with its tag and the items inside it; what a response holds as a structure
(a key, a certificate) is an `Item` too, read with the methods below. This
is what makes the binding complete: there is nothing in the protocol that
cannot be written this way.

    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
        Item.integer(Tag.TAG_LENGTH, 16),
    )

The structures built most have a class with named fields whose
`to_item()` gives the same item (`kmipkit.structures`:
`CryptographicParameters(block_cipher_mode=BlockCipherMode.GCM,
iv_length=96, tag_length=16).to_item()`).

An item belongs to Python and is freed (its secrets erased) when it is no
longer used. What is read from another item (`item[0]`, `child`, `find`,
iterating) is a copy of that part of it: changing the copy does not change
the item, and changing the item does not change the copy.
"""

from __future__ import annotations

import builtins
import math
import os
import threading
import weakref
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from ctypes import (
    byref,
    c_bool,
    c_char_p,
    c_int32,
    c_int64,
    c_size_t,
    c_uint16,
    c_uint32,
    c_void_p,
    string_at,
)
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, NamedTuple, NoReturn

from . import _ffi, _library
from ._life import received, taken
from ._values import buffer, flag, number, text, utf8, wipe
from .constants import Encoding, ItemType, LinkType, ObjectType, Tag, Version
from .errors import check

if TYPE_CHECKING:
    from ._core import Id


def _lib() -> Any:
    return _library.lib()


def _whole(kind: int, tag: int, value: str) -> Any:
    """An item of a text with a zero byte, where C text would end: one that was
    read can have it. None for any other."""
    if not isinstance(value, str) or "\0" not in value:
        return None
    text = utf8(value, "a text of KMIP")
    return _library.lib().kmip_item_text_of(_tag(tag), kind, text, len(text))


def _text(value: str, what: str = "a text of KMIP") -> bytes:
    return text(value, what)


def _tag(tag: int) -> int:
    return number(tag, c_uint32, "the tag")


def _call_with_bytes(value: object, what: str, call: Callable[[Any, int], Any]) -> Any:
    """Calls `call` with a C copy of the bytes `value` and their length, and
    erases the copy after: the library keeps its own."""
    array, length = buffer(value, what)
    try:
        return call(array, length)
    finally:
        wipe(array)


def _take_string(pointer: int | None) -> str | None:
    """A `char *` of the library, read and freed."""
    if not pointer:
        return None
    try:
        return string_at(pointer).decode("utf-8", "replace")
    finally:
        _lib().kmip_string_free(pointer)


def _new_buffer() -> _ffi.kmip_buffer:
    """An empty `kmip_buffer` for the library to fill, with its size set as
    `KMIP_BUFFER_INIT` sets it: the library writes only what fits in it."""
    buffer = _ffi.kmip_buffer()
    buffer.size = _sizeof(_ffi.kmip_buffer)
    return buffer


@contextmanager
def _received_buffer() -> Iterator[_ffi.kmip_buffer]:
    """An empty `kmip_buffer`, freed (erased) at the end whatever comes: what a
    signal raises (Ctrl+C) comes as soon as C returns."""
    buffer = _new_buffer()
    try:
        yield buffer
    finally:
        _lib().kmip_buffer_free(byref(buffer))


def _take_buffer(buffer: _ffi.kmip_buffer) -> bytes:
    """The bytes of a `kmip_buffer`, copied and freed (erased)."""
    try:
        return string_at(buffer.data, buffer.len) if buffer.data else b""
    finally:
        _lib().kmip_buffer_free(byref(buffer))


@dataclass(frozen=True)
class Naming:
    """How names are written and read in JSON and XML, besides those of the
    specification.

    Attributes:
        vendors: The products (`vendor_product`) whose names are understood
            when reading.
        vendor_names: Whether their items are written by name instead of in
            hexadecimal.
        hexadecimal_enumerations: Whether the values of KMIP's enumerations
            are written in hexadecimal instead of by name.
        hexadecimal_tags: Whether KMIP's tags are written in hexadecimal
            instead of by name.
        mask_numbers: Whether masks are written as their numbers instead of
            the names of their bits.
        hexadecimal_numbers: JSON only: whether Integer, Long Integer,
            Interval, Date-Time Extended and Boolean values are written as
            hexadecimal strings instead of JSON numbers and booleans.
        hexadecimal_date_times: JSON only: whether Date-Time values are
            written in hexadecimal instead of ISO 8601 text.
        structure_types: Whether structures are written with their type.
        xml_namespace: XML only: whether the root element is in KMIP's
            namespace.
        strict_reading: Whether reading accepts only the forms the KMIP
            Profiles define, instead of also a name that differs from KMIP's
            only in underscores or in upper and lower case and a hexadecimal
            number with fewer digits than its width.
    """

    vendors: Sequence[str] = field(default_factory=tuple)
    vendor_names: bool = False
    hexadecimal_enumerations: bool = False
    hexadecimal_tags: bool = False
    mask_numbers: bool = False
    hexadecimal_numbers: bool = False
    hexadecimal_date_times: bool = False
    structure_types: bool = False
    xml_namespace: bool = False
    strict_reading: bool = False

    def _c(self, keep: list[Any]) -> _ffi.kmip_naming:
        naming = _ffi.kmip_naming()
        naming.size = _sizeof(_ffi.kmip_naming)
        if isinstance(self.vendors, (str, bytes)):
            # A str is a sequence too: of letters, none of them a product.
            raise TypeError("Naming.vendors is a sequence of names, not one name")
        flags = {name: flag(getattr(self, name), f"Naming.{name}") for name in _NAMING_FLAGS}
        vendors = [_text(vendor) for vendor in self.vendors]
        if vendors:
            texts = (c_char_p * len(vendors))(*vendors)
            keep.append(texts)
            naming.vendors.items = texts
            naming.vendors.count = len(vendors)
        for name, value in flags.items():
            setattr(naming, name, value)
        return naming


#: The flags of `Naming`: the fields of `kmip_naming` of the same names.
_NAMING_FLAGS = (
    "vendor_names",
    "hexadecimal_enumerations",
    "hexadecimal_tags",
    "mask_numbers",
    "hexadecimal_numbers",
    "hexadecimal_date_times",
    "structure_types",
    "xml_namespace",
    "strict_reading",
)


def _sizeof(structure: Any) -> int:
    from ctypes import sizeof

    return sizeof(structure)


class VendorAttributeName(NamedTuple):
    """The name of a vendor attribute: its *Vendor Identification* and its
    *Attribute Name*. A pair of texts is one too, `("example", "tier")`; the
    names of a product are constants of it
    (`Cosmian.Attribute.REQUESTED_VALIDITY_DAYS`)."""

    vendor_identification: str
    attribute_name: str


def _vendor_name(name: tuple[str, str]) -> tuple[str, str]:
    if (
        not isinstance(name, tuple)
        or len(name) != 2
        or not all(isinstance(each, str) for each in name)
    ):
        raise TypeError(
            "the name of a vendor attribute is a pair of texts, the Vendor Identification and "
            "the Attribute Name"
        )
    return name


class Item:
    """An item of a KMIP message: a value with its tag, or a structure of
    items. Built with the class methods (`Item.structure`, `Item.integer`...)
    and read with the properties and `get_*` methods."""

    __slots__ = ("__weakref__", "_finalizer", "_handle", "_lock")

    _handle: int
    # `add` moves the items inside the library, which runs without the GIL:
    # whatever reads them holds this. A value has none, and does not change.
    _lock: threading.RLock
    _finalizer: weakref.finalize[Any, Any] | None

    def __init__(self) -> None:
        raise TypeError("items are made with Item.structure(), Item.integer()...")

    def __reduce__(self) -> NoReturn:
        """Refuses: a pickled item would be the address of this one's
        native object, which means nothing once this one is gone or in
        another process."""
        raise TypeError(
            "an Item cannot be pickled: send item.encode(Encoding.TTLV) and Item.decode it there"
        )

    @classmethod
    def _own(cls, handle: int | None, what: str = "item") -> Item:
        """An item the caller owns from now on, freed with it."""
        if not handle:
            raise ValueError(f"the {what} could not be made")
        item = object.__new__(cls)
        item._handle = handle
        item._lock = threading.RLock()
        item._finalizer = weakref.finalize(item, _lib().kmip_item_free, handle)
        # Not at the exit: a daemon thread, or an exit handler, may be using it.
        item._finalizer.atexit = False
        return item

    @classmethod
    def _copy_of(cls, handle: int | None) -> Item | None:
        """An owned copy of an item that belongs to something else."""
        if not handle:
            return None
        return cls._own(_lib().kmip_item_clone(handle))

    def _copied(self) -> int:
        """A copy in the library, for the caller to give away."""
        with self._lock:
            handle: int = _lib().kmip_item_clone(self._handle)
        return handle

    # ---- Building ------------------------------------------------------

    @classmethod
    def structure(cls, tag: int, *children: Item) -> Item:
        """A structure, with the items given inside it (copies of them)."""
        item = cls._own(_lib().kmip_item_structure(_tag(tag)), f"structure {tag:#08x}")
        item.add(*children)
        return item

    @classmethod
    def integer(cls, tag: int, value: int) -> Item:
        """An Integer."""
        return cls._own(_lib().kmip_item_integer(_tag(tag), number(value, c_int32, "an Integer")))

    @classmethod
    def long_integer(cls, tag: int, value: int) -> Item:
        """A Long Integer."""
        value = number(value, c_int64, "a Long Integer")
        return cls._own(_lib().kmip_item_long_integer(_tag(tag), value))

    @classmethod
    def big_integer(cls, tag: int, value: builtins.bytes | int) -> Item:
        """A Big Integer: the bytes of its two's complement, big endian, or an
        `int`."""
        if isinstance(value, int) and not isinstance(value, bool):
            # The fewest bytes: -128 is `80`, where `(-128).bit_length()` is 8.
            length = (value if value >= 0 else ~value).bit_length() // 8 + 1
            value = value.to_bytes(length, "big", signed=True)
        tag = _tag(tag)
        return cls._own(
            _call_with_bytes(
                value, "a Big Integer", lambda data, n: _lib().kmip_item_big_integer(tag, data, n)
            )
        )

    @classmethod
    def enumeration(cls, tag: int, value: int) -> Item:
        """An Enumeration."""
        value = number(value, c_uint32, "an Enumeration")
        return cls._own(_lib().kmip_item_enumeration(_tag(tag), value))

    @classmethod
    def boolean(cls, tag: int, value: bool) -> Item:
        """A Boolean."""
        return cls._own(_lib().kmip_item_boolean(_tag(tag), flag(value, "a Boolean")))

    @classmethod
    def text(cls, tag: int, value: str) -> Item:
        """A Text String."""
        whole = _whole(ItemType.TEXT_STRING, tag, value)
        return cls._own(whole or _lib().kmip_item_text(_tag(tag), _text(value, "a Text String")))

    @classmethod
    def bytes(cls, tag: int, value: builtins.bytes | bytearray | memoryview) -> Item:
        """A Byte String (`get_bytes` reads it)."""
        tag = _tag(tag)
        return cls._own(
            _call_with_bytes(
                value, "a Byte String", lambda data, n: _lib().kmip_item_bytes(tag, data, n)
            )
        )

    @classmethod
    def date_time(cls, tag: int, seconds: int) -> Item:
        """A Date Time: seconds since 1970-01-01 UTC."""
        seconds = number(seconds, c_int64, "a Date Time")
        return cls._own(_lib().kmip_item_date_time(_tag(tag), seconds))

    @classmethod
    def interval(cls, tag: int, seconds: int) -> Item:
        """An Interval: seconds."""
        seconds = number(seconds, c_uint32, "an Interval")
        return cls._own(_lib().kmip_item_interval(_tag(tag), seconds))

    @classmethod
    def date_time_extended(cls, tag: int, microseconds: int) -> Item:
        """A Date Time Extended: microseconds since 1970-01-01 UTC."""
        microseconds = number(microseconds, c_int64, "a Date Time Extended")
        return cls._own(_lib().kmip_item_date_time_extended(_tag(tag), microseconds))

    @classmethod
    def identifier(cls, tag: int, value: str) -> Item:
        """An Identifier (KMIP 3.0)."""
        whole = _whole(ItemType.IDENTIFIER, tag, value)
        return cls._own(
            whole or _lib().kmip_item_identifier(_tag(tag), _text(value, "an Identifier"))
        )

    @classmethod
    def unique_identifier(cls, tag: int, value: str, version: int) -> Item:
        """The identifier of an object inside a structure built by hand, in the
        type the KMIP `version` gives it (`client.version`): a Text String
        in 2.x, an Identifier from 3.0."""
        version = number(version, c_uint32, "the version")
        identifier = _text(value, "a Unique Identifier")
        return cls._own(_lib().kmip_item_unique_identifier(_tag(tag), identifier, version))

    @classmethod
    def mask(cls, tag: int, bits: int) -> Item:
        """An Integer that is a bit mask (`CryptographicUsageMask`...)."""
        return cls._own(_lib().kmip_item_mask(_tag(tag), number(bits, c_uint32, "a mask")))

    @classmethod
    def reference(cls, tag: int, value: str) -> Item:
        """A Reference (KMIP 3.0)."""
        whole = _whole(ItemType.REFERENCE, tag, value)
        return cls._own(whole or _lib().kmip_item_reference(_tag(tag), _text(value, "a Reference")))

    @classmethod
    def name_reference(cls, tag: int, value: str) -> Item:
        """A Name Reference (KMIP 3.0)."""
        whole = _whole(ItemType.NAME_REFERENCE, tag, value)
        return cls._own(
            whole or _lib().kmip_item_name_reference(_tag(tag), _text(value, "a Name Reference"))
        )

    @classmethod
    def protocol_version(cls, version: int) -> Item:
        """A *Protocol Version*: what the `protocol_versions` of a Discover
        Versions request hold. `version` is a `Version` (`Version.V2_1`),
        or any number 256 * major + minor."""
        version = number(version, c_uint16, "the version")
        return cls.structure(
            Tag.PROTOCOL_VERSION,
            cls.integer(Tag.PROTOCOL_VERSION_MAJOR, version >> 8),
            cls.integer(Tag.PROTOCOL_VERSION_MINOR, version & 0xFF),
        )

    @classmethod
    def attribute_reference(cls, attribute: int | tuple[str, str]) -> Item:
        """An *Attribute Reference* to an attribute, by its tag (`Tag.STATE`), of
        KMIP or of a vendor, or, for a vendor attribute, by its name, the pair
        `("example", "tier")`: what *Adjust Attribute* and *Delete Attribute*
        take. From 1.5.0 on."""
        if isinstance(attribute, tuple):
            vendor, name = _vendor_name(attribute)
            return cls.structure(
                Tag.ATTRIBUTE_REFERENCE,
                cls.text(Tag.VENDOR_IDENTIFICATION, vendor),
                cls.text(Tag.ATTRIBUTE_NAME, name),
            )
        made = _lib().kmip_item_attribute_reference(_tag(attribute))
        if not made:
            raise ValueError(f"{attribute:#08x} is not a tag")
        return cls._own(made, "Attribute Reference")

    @classmethod
    def vendor_attribute(
        cls,
        name: tuple[str, str],
        value: str | int | bool | datetime | builtins.bytes | bytearray | memoryview | Item,
    ) -> Item:
        """A vendor attribute, by its name and its value: the item that
        *Add Attribute*, *Set Attribute* and *Modify Attribute* take.

            Item.vendor_attribute(("example", "tier"), "gold")

        The value is a text, an `int` (an Integer: 32 bits), a `bool`, a
        `datetime` with its time zone (a Date Time, of whole seconds), bytes,
        or, for any other type, an item with the tag `Tag.ATTRIBUTE_VALUE`:
        `Item.long_integer(Tag.ATTRIBUTE_VALUE, 2**40)`."""
        tag = Tag.ATTRIBUTE_VALUE
        vendor, attribute = _vendor_name(name)
        if isinstance(value, Item):
            if value.tag != tag:
                raise ValueError(
                    "an item that is the value of a vendor attribute has the tag "
                    "Tag.ATTRIBUTE_VALUE"
                )
        elif isinstance(value, str):
            value = cls.text(tag, value)
        elif isinstance(value, bool):
            value = cls.boolean(tag, value)
        elif isinstance(value, int):
            value = cls.integer(tag, value)
        elif isinstance(value, datetime):
            if value.tzinfo is None:
                raise ValueError("a datetime needs a time zone: datetime.now(timezone.utc)")
            value = cls.date_time(tag, math.floor(value.timestamp()))
        elif isinstance(value, (builtins.bytes, bytearray, memoryview)):
            value = cls.bytes(tag, value)
        else:
            raise TypeError(
                "the value of a vendor attribute is a str, an int, a bool, a datetime, bytes "
                f"or an Item, not {type(value).__name__}"
            )
        return cls.structure(
            Tag.ATTRIBUTE,
            cls.text(Tag.VENDOR_IDENTIFICATION, vendor),
            cls.text(Tag.ATTRIBUTE_NAME, attribute),
            value,
        )

    @classmethod
    def link(cls, link_type: int, linked_object: str | Id, version: int) -> Item:
        """A link to the object `linked_object` as an attribute of KMIP
        `version`: a *Link* of type `link_type` (`LinkType`) in 2.0 and 2.1,
        and in 3.0, which has an attribute for each kind of link, the one of
        that kind (*Replacement Object Link*...). From 1.6.0 on it takes an
        `Id` too: in 3.0, `Id.reference(...)` or, with `Id.name(...)`, the *Name*
        of the object. Raises `ValueError` for a type 3.0 does not have, or a
        kind of identifier that `version` does not have."""
        from ._convert import id_pointer

        made = _lib().kmip_item_link_to(
            number(link_type, c_uint32, "the link type"),
            id_pointer(linked_object, "the linked object"),
            number(version, c_uint32, "the version"),
        )
        if not made:
            raise ValueError(f"no attribute is a link of type {link_type:#x} in {version:#x}")
        return cls._own(made, "a link")

    @staticmethod
    def link_tag(link_type: int, version: int) -> int:
        """The tag of the attribute a link of `link_type` is in KMIP
        `version`: `Tag.LINK` in 2.0 and 2.1, and in 3.0 the one of its kind
        (`Tag.REPLACEMENT_OBJECT_LINK`...). What `Attributes.get` looks
        for, and what Get Attributes takes to ask for the links (in 2.x
        every *Link*: keep those of the type with `as_link`). 0 for a type
        3.0 does not have."""
        found: int = _lib().kmip_link_tag(
            number(link_type, c_uint32, "the link type"), number(version, c_uint32, "the version")
        )
        try:
            return Tag(found)
        except ValueError:
            return found

    def as_link(self) -> tuple[int, str] | None:
        """This attribute as a link, whichever version it came in: its type
        (`LinkType`) and the identifier of the object it points to. None for
        any other attribute, and for the links only 3.0 has (*Group Link*,
        *Credential Link*...)."""
        with self._lock:
            found = _lib().kmip_item_link_type(self._handle)
            if not found:
                return None
            linked = _take_string(_lib().kmip_item_copy_linked_object(self._handle))
        if linked is None:
            return None
        try:
            return LinkType(found), linked
        except ValueError:
            return found, linked

    def linked_id(self) -> str | Id | None:
        """The identifier of the object that this attribute, a link, points
        to: a str, or an `Id` for a kind that is not a text, which tells the
        *Name* of the object (KMIP 3.0) from its identifier. None for what is
        not a link to `as_link`. From 1.6.0 on."""
        from ._convert import _read_id

        out = _ffi.kmip_id()
        with self._lock:
            if not _lib().kmip_item_copy_linked_id(self._handle, byref(out)):
                return None
        try:
            return _read_id(out)
        finally:
            # Where the text is, which `out.text` copies.
            _lib().kmip_string_free(c_void_p.from_buffer(out, _ffi.kmip_id.text.offset))

    def object_type(self) -> int | None:
        """The *Object Type* (`ObjectType`) of this item as a managed object (a
        *Symmetric Key*, a *Certificate*...), read from its tag; None if it is
        not one. From 1.6.0 on."""
        with self._lock:
            found: int = _lib().kmip_item_object_type(self._handle)
        try:
            return ObjectType(found) if found else None
        except ValueError:
            return found

    @classmethod
    def decode(
        cls,
        data: builtins.bytes | bytearray | memoryview,
        encoding: int = Encoding.TTLV,
        naming: Naming | None = None,
        *,
        max_message_size: int | None = None,
        max_depth: int | None = None,
        max_message_items: int | None = None,
    ) -> Item:
        """Reads an item from TTLV, or from the text of JSON or XML.

        For data the program does not trust, `max_message_size` is the most
        bytes read, in the three encodings, and `max_depth` the deepest
        nesting (at most 128): what is beyond either raises `KmipError`, as
        anything else that cannot be read. With one of them set, the other,
        or 0, is 16 MiB or 64 levels. With none: TTLV of any size and JSON
        and XML up to 16 MiB, nested up to 64 levels. Both are from 1.4.0 on.

        `max_message_items`, from 1.6.0 on, is the most items, counting each
        structure and each field: with one of the three set and not this one,
        or 0, 262,144, or one for each 64 bytes of `max_message_size` if that
        is more."""
        encoding = number(encoding, c_uint32, "the encoding")
        limits = None
        given = (max_message_size, max_depth, max_message_items)
        if any(limit is not None for limit in given):
            size, depth, items = (0 if limit is None else limit for limit in given)
            limits = (
                number(size, c_size_t, "max_message_size"),
                number(depth, c_size_t, "max_depth"),
                number(items, c_size_t, "max_message_items"),
            )
        keep: list[Any] = []
        names = None if naming is None else naming._c(keep)
        item: Item = _call_with_bytes(
            data,
            "the data",
            lambda given, length: decode_memory(given, length, encoding, names, limits),
        )
        return item

    def add(self, *children: Item) -> Item:
        """Adds copies of `children` at the end of this structure; returns it,
        so that calls can be chained."""
        for child in children:
            if not isinstance(child, Item):
                raise TypeError(f"a structure holds items, not {type(child).__name__}")
            copy = child._copied()
            with self._lock:
                added = _lib().kmip_item_add(self._handle, copy)
            if not added:
                raise ValueError(
                    f"cannot add to {self!r}: it is not a structure, or the item is nested too deep"
                )
        return self

    def clone(self) -> Item:
        """A copy that belongs to Python and can be changed."""
        return Item._own(self._copied())

    def __copy__(self) -> Item:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> Item:
        return self.clone()

    # ---- Reading -------------------------------------------------------

    @property
    def tag(self) -> int:
        """Its tag (a `Tag`, or a vendor's)."""
        value: int = _lib().kmip_item_tag(self._handle)
        try:
            return Tag(value)
        except ValueError:
            return value

    @property
    def type(self) -> ItemType:
        """Its type: Structure, Integer, Text String..."""
        return ItemType(_lib().kmip_item_type(self._handle))

    def __bool__(self) -> bool:
        """Always true: an item is something even if it holds nothing, so
        that `if parent.child(tag):` means "if there is one"."""
        return True

    def __len__(self) -> int:
        """How many items a structure has; 0 if it is not one."""
        with self._lock:
            count: int = _lib().kmip_item_count(self._handle)
        return count

    def __getitem__(self, index: int) -> Item:
        """A copy of the item at `index` of this structure."""
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError(f"an index is a whole number, not {type(index).__name__}")
        count = len(self)
        if index < 0:
            index += count
        if not 0 <= index < count:
            raise IndexError("no item at that index")
        with self._lock:
            child = Item._copy_of(_lib().kmip_item_at(self._handle, index))
        assert child is not None
        return child

    def __iter__(self) -> Iterator[Item]:
        for index in range(len(self)):
            yield self[index]

    def child(self, tag: int) -> Item | None:
        """A copy of the first item with tag `tag` directly inside this
        structure."""
        with self._lock:
            return Item._copy_of(_lib().kmip_item_child(self._handle, _tag(tag)))

    def children(self, tag: int) -> list[Item]:
        """Every item with tag `tag` directly inside this structure."""
        return [item for item in self if item.tag == tag]

    def find(self, tag: int) -> Item | None:
        """The first item with tag `tag` anywhere inside this one (or itself),
        in depth and in order: a copy of it."""
        with self._lock:
            return Item._copy_of(_lib().kmip_item_find(self._handle, _tag(tag)))

    def get_integer(self) -> int | None:
        """The value of an Integer, or None if it is not one."""
        out = c_int32()
        return out.value if _lib().kmip_item_get_integer(self._handle, byref(out)) else None

    def get_long_integer(self) -> int | None:
        """The value of a Long Integer."""
        out = c_int64()
        ok = _lib().kmip_item_get_long_integer(self._handle, byref(out))
        return out.value if ok else None

    def get_enumeration(self) -> int | None:
        """The value of an Enumeration."""
        out = c_uint32()
        ok = _lib().kmip_item_get_enumeration(self._handle, byref(out))
        return out.value if ok else None

    def get_boolean(self) -> bool | None:
        """The value of a Boolean."""
        out = c_bool()
        return out.value if _lib().kmip_item_get_boolean(self._handle, byref(out)) else None

    def get_date_time(self) -> int | None:
        """The value of a Date Time (seconds) or a Date Time Extended
        (microseconds)."""
        out = c_int64()
        return out.value if _lib().kmip_item_get_date_time(self._handle, byref(out)) else None

    def get_interval(self) -> int | None:
        """The value of an Interval, in seconds."""
        out = c_uint32()
        return out.value if _lib().kmip_item_get_interval(self._handle, byref(out)) else None

    def get_text(self) -> str | None:
        """The text of a Text String, Identifier, Reference or Name Reference."""
        text = _lib().kmip_item_get_text(self._handle)
        return string_at(text.data, text.len).decode("utf-8") if text.data else None

    def get_bytes(self) -> builtins.bytes | None:
        """The bytes of a Byte String or Big Integer."""
        data = _lib().kmip_item_get_bytes(self._handle)
        return string_at(data.data, data.len) if data.data else None

    def get_protocol_version(self) -> Version | None:
        """The version a *Protocol Version* says (one of the
        `protocol_versions` of a Discover Versions response), as a
        `Version`: `str()` writes it `"2.1"`. A version the library does not
        speak (1.4) is a `Version` too. None if the item is not a Protocol
        Version."""
        out = c_uint32()
        with self._lock:
            ok = _lib().kmip_item_get_protocol_version(self._handle, byref(out))
        return Version(out.value) if ok else None

    @property
    def value(self) -> Any:
        """The value, whatever the type: an `int` (Integer, Long Integer,
        Enumeration, Interval, Date Time...), a `bool`, a `str`, `bytes`
        (Byte String, Big Integer), or for a structure the list of its
        items."""
        kind = self.type
        if kind == ItemType.STRUCTURE:
            return list(self)
        for getter in (
            self.get_integer,
            self.get_long_integer,
            self.get_enumeration,
            self.get_boolean,
            self.get_date_time,
            self.get_interval,
            self.get_text,
            self.get_bytes,
        ):
            value = getter()
            if value is not None:
                return value
        return None

    def describe(self, naming: Naming | None = None) -> str:
        """The item as text for a person: names instead of numbers, one item
        per line (a line break in a text is written `\\n`). What may be a
        secret is hidden: every Byte String and Big Integer, what a
        credential holds but for who it is for, and the texts and numbers
        that stand where a secret goes.

        With `naming`, the items and values of the products in its `vendors`
        are written by their names instead of their numbers; nothing else of
        it is looked at. From 1.4.0 on. A product the library does not know
        raises `ValueError`."""
        if naming is None:
            with self._lock:
                return _take_string(_lib().kmip_item_describe(self._handle)) or ""
        keep: list[Any] = []
        names = naming._c(keep)
        with self._lock:
            described = _take_string(
                _library.lib().kmip_item_describe_naming(self._handle, byref(names))
            )
        if described is None:
            raise ValueError("Naming.vendors: the library knows no product called so")
        return described

    def encode(self, encoding: int = Encoding.TTLV, naming: Naming | None = None) -> builtins.bytes:
        """The item in TTLV, or the UTF-8 text of JSON or XML."""
        with self._encoded(number(encoding, c_uint32, "the encoding"), naming) as out:
            return string_at(out.data, out.len)

    @contextmanager
    def _encoded(
        self, encoding: int = Encoding.TTLV, naming: Naming | None = None
    ) -> Iterator[_ffi.kmip_buffer]:
        """The item encoded in memory of the library, which erases it after."""
        out = _new_buffer()
        error = c_void_p()
        keep: list[Any] = []
        names = None if naming is None else naming._c(keep)
        try:
            with self._lock:
                if names is None:
                    status = _lib().kmip_item_encode(
                        self._handle, encoding, byref(out), byref(error)
                    )
                else:
                    status = _lib().kmip_item_encode_naming(
                        self._handle, encoding, byref(names), byref(out), byref(error)
                    )
            check(status, error)
            yield out
        finally:
            _lib().kmip_buffer_free(byref(out))

    def key_bytes(self, version: int) -> builtins.bytes:
        """The key (or secret) of an object as bytes: what is inside the *Key
        Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... as
        long as it is not wrapped. `version` is the one of the client that
        got it (`client.version`).

        An object with no key in bytes raises `InvalidArgument`, whose
        message says why and whose hint what to read instead: a wrapped key,
        a key in a transparent format (a structure of fields), a credential;
        a Certificate, a Certificate Request or an Opaque Object, whose
        bytes are their *Certificate Value*, *Certificate Request Value* or
        *Opaque Data Value* (`child(Tag.CERTIFICATE_VALUE)`)."""
        version = number(version, c_uint32, "the version")
        out = _new_buffer()
        error = c_void_p()
        with self._lock:
            status = _lib().kmip_object_key_bytes(self._handle, version, byref(out), byref(error))
        check(status, error)
        return _take_buffer(out)

    def to_der(self) -> builtins.bytes:
        """The DER of a managed object, the `object` of a `GetResponse` for
        example: that of an X.509 certificate, of a PKCS#10 request, of a public
        key (SubjectPublicKeyInfo) or of a private one (PKCS#8, not encrypted),
        which is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC
        Private Key*.

        Another object, one that is wrapped, or a format that is not read here
        is a `ConfigurationError`: a *Get* with `key_format_type` PKCS_8 or X_509 may
        give it."""
        return self._file(_lib().kmip_item_to_der)

    def to_pem(self) -> str:
        """The same as `to_der` in PEM: the text of a `.pem` file."""
        return self._file(_lib().kmip_item_to_pem).decode("ascii")

    def _file(self, call: Any) -> builtins.bytes:
        out = _new_buffer()
        error = c_void_p()
        with self._lock:
            status = call(self._handle, byref(out), byref(error))
        check(status, error)
        return _take_buffer(out)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Item):
            return NotImplemented
        # Always in the same order: two threads may compare the same two.
        first, second = sorted((self, other), key=lambda item: item._handle)
        with first._lock, second._lock:
            same: bool = _library.lib().kmip_item_equal(first._handle, second._handle)
        return same

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        """The item with its value, as people read it, as `Attributes`
        shows each of its own: `<Item State=PreActive>`,
        `<Item CryptographicUsageMask=Encrypt|Decrypt>`, `<Item Name='k'>`,
        a structure with its fields in braces. Tags and values by the names
        KMIP gives them in JSON and XML, a value KMIP does not name in
        hexadecimal; a Byte String or a Big Integer (a key, a digest) only
        by its size, and a password never (`describe`, which shows every
        field one per line, hides the same)."""
        try:
            return f"<Item {_shown(self)}>"
        except Exception:  # noqa: BLE001 - a repr does not raise
            tag = self.tag
            name = tag.name if isinstance(tag, Tag) else f"{tag:#08x}"
            return f"<Item {name} {self.type.name}>"


def _shown(item: Item) -> str:
    """One item as `Name=value` (the `repr` of an `Item`, and of each item
    of `Attributes`): a text in quotes, a mask by the names of its bits,
    a structure as its fields in braces. What is a structure is said by its
    type, never by its text; names, and what is hidden, by `Item.describe`,
    which hides what may be secret."""
    if item.type == ItemType.STRUCTURE:
        # A Name of KMIP 2.x is its text.
        first = item[0] if item.tag == Tag.NAME and len(item) else None
        text = first.get_text() if first is not None and first.tag == Tag.NAME_VALUE else None
        return _on_one_line(item.describe()) if text is None else f"Name={text!r}"
    head, _, value = item.describe().partition("\n")[0].partition(": ")
    text = None if value == "(hidden)" else item.get_text()
    if text is not None:
        return f"{head}={text!r}"
    bits = item.get_integer()
    if bits is not None:
        mask = mask_describe(item.tag, bits & 0xFFFFFFFF)
        if mask:
            return f"{head}={mask.replace(' | ', '|')}"
    return f"{head}={value}"


def _on_one_line(described: str) -> str:
    """What `Item.describe` writes, on one line: `Name=value` (a text as it is,
    with a line break as `\\n`), or a structure as `Name={...}`. It has all that
    is needed, so nothing of the item is copied: a structure has no value, and
    what is inside it is after it, with two spaces more."""
    shown: list[str] = []
    levels = 0  # The structures that are open.
    between = ""
    end = ""
    for line in described.splitlines():
        if line.startswith("... ("):  # It was cut here.
            end = f" {line}"
            break
        field = line.lstrip(" ")
        level = (len(line) - len(field)) // 2
        if level < levels:
            shown.append("}" * (levels - level))
            between = ", "
        name, found, value = field.partition(": ")
        shown.append(f"{between}{name}={value if found else '{'}")
        levels = level if found else level + 1
        between = ", " if found else ""
    return f"{''.join(shown)}{'}' * levels}{end}"


def tag_name(tag: int) -> str | None:
    """The name of a tag in the specification (`"Unique Identifier"`), or None
    if the standard does not define it."""
    name = _lib().kmip_tag_name(_tag(tag))
    return None if name is None else bytes(name).decode("utf-8")


def value_name(tag: int, value: int) -> str | None:
    """The name the specification gives to a value of the enumeration the tag
    holds (`"Active"` for `Tag.STATE` and `State.ACTIVE`), or to one bit of
    the mask it holds; None if it does not define it."""
    name = _lib().kmip_value_name(_tag(tag), number(value, c_uint32, "the value"))
    return None if name is None else bytes(name).decode("utf-8")


def tag_wire_name(tag: int) -> str | None:
    """The name of a tag in JSON and XML (`"UniqueIdentifier"`), or None if the
    standard does not define it. From 1.6.0 on."""
    name = _lib().kmip_tag_wire_name(_tag(tag))
    return None if name is None else bytes(name).decode("utf-8")


def value_wire_name(tag: int, value: int) -> str | None:
    """The name in JSON and XML of a value of the enumeration the tag holds
    (`"SymmetricKey"`), or of one bit of the mask it holds; None as
    `value_name`. Those of a *PKCS#11 Function* and a *PKCS#11 Return Code* are
    read in a message, and the library writes their number. From 1.6.0 on."""
    name = _lib().kmip_value_wire_name(_tag(tag), number(value, c_uint32, "the value"))
    return None if name is None else bytes(name).decode("utf-8")


def all_tags() -> list[int]:
    """The tags of KMIP 2.0, 2.1 and 3.0, in the order of their numbers;
    `tag_in_version` says which versions have each. From 1.6.0 on."""
    lib = _lib()
    return [lib.kmip_tag_at(index) for index in range(lib.kmip_tag_count())]


def values_of(tag: int) -> list[int]:
    """The values of the enumeration the tag holds, or the bits of the mask it
    holds, in KMIP 2.0, 2.1 and 3.0 together, in the order of their numbers
    (`value_in_version` says which versions have each); none if it holds
    neither. From 1.6.0 on."""
    lib, of, value = _lib(), _tag(tag), c_uint32()
    found = []
    for index in range(lib.kmip_value_count(of)):
        lib.kmip_value_at(of, index, byref(value))
        found.append(value.value)
    return found


def tag_from_name(name: str) -> int | None:
    """The tag with a name, as a program reads it from a configuration: the one
    of the specification (`"Unique Identifier"`) or the one of JSON and XML
    (`"UniqueIdentifier"`), written as they are. None if the standard has none
    called so; for those of a vendor, `vendor_tag`. From 1.6.0 on."""
    tag: int = _lib().kmip_tag_from_name(_text(name))
    return tag or None


def value_from_name(tag: int, name: str) -> int | None:
    """The value of the enumeration the tag holds, or the bit of the mask it
    holds, with a name: the one of the specification (`"SHA-256"`, for
    `Tag.HASHING_ALGORITHM`) or the one of JSON and XML (`"SHA_256"`), written as
    they are. None if the tag holds neither or the standard has no value called
    so; for those of a vendor, `vendor_value`. From 1.6.0 on."""
    value = c_uint32()
    found = _lib().kmip_value_from_name(_tag(tag), _text(name), byref(value))
    return value.value if found else None


def value_in_version(tag: int, value: int, version: int) -> bool:
    """Whether the specification of `version` defines that value of the
    enumeration the tag holds, or that bit of the mask it holds. False for a
    value that the standard does not define, which says nothing of one of a
    vendor. From 1.6.0 on."""
    given = number(value, c_uint32, "the value")
    of = number(version, c_uint32, "the version")
    return bool(_lib().kmip_value_in_version(_tag(tag), given, of))


def mask_describe(tag: int, bits: int) -> str | None:
    """The bits of a mask by their names, joined with `" | "`; None if the tag
    does not hold a mask."""
    return _take_string(_lib().kmip_mask_describe(_tag(tag), number(bits, c_uint32, "the mask")))


def tag_in_version(tag: int, version: int) -> bool:
    """Whether the specification of `version` defines the tag."""
    return bool(_lib().kmip_tag_in_version(_tag(tag), number(version, c_uint32, "the version")))


def status_name(status: int) -> str | None:
    """The name of a status (`"TIMEOUT"`), or None if the number is not one."""
    name = _lib().kmip_status_name(number(status, c_uint32, "the status"))
    return None if name is None else bytes(name).decode("utf-8")


def library_version() -> str:
    """The version of the C library (`"1.6.1"`), for information: which release
    of `kmipkit_c` was loaded. Whether the package can use it is
    `abi_version()`."""
    return bytes(_lib().kmip_library_version()).decode("utf-8")


def library_path() -> str:
    """The file the C library was loaded from, to know which of several it was.
    Only its name (`"libkmipkit_c.so"`) when the system's loader found it, since
    it does not say where. From 1.3.0 on."""
    return str(_lib()._name)


def openssl_version() -> str:
    """The OpenSSL the C library runs with, as OpenSSL names itself
    (`"OpenSSL 3.5.4 30 Sep 2025"`): whether a vulnerability of OpenSSL
    reaches the program is a question of this version."""
    return bytes(_lib().kmip_openssl_version()).decode("utf-8")


@dataclass(frozen=True)
class FipsState:
    """Whether OpenSSL's FIPS module is in use by the library, and which
    (`fips_state()`): facts that OpenSSL gives. It does not say that the
    program complies with FIPS 140, which no program can know of itself: a
    certificate is of one version of a module, on the platforms it was tested
    on (docs/fips.md).

    Attributes:
        in_use: Whether what the library asks of OpenSSL goes to the FIPS
            module: both `fips_by_default` and `provider_loaded`.
        openssl_version: The OpenSSL that this is about (`openssl_version()`).
            Its version is not that of the module.
        fips_by_default: Whether the default properties of OpenSSL ask for
            `fips=yes`.
        provider_loaded: Whether a provider with the name `fips` is loaded
            and active.
        provider_name: The name that provider gives itself (`"OpenSSL FIPS
            Provider"`). None if it is not loaded, or does not say.
        provider_version: The version that provider gives itself (`"3.5.9"`),
            the one to look for in a certificate. None if it is not loaded,
            or does not say.
    """

    in_use: bool
    openssl_version: str
    fips_by_default: bool
    provider_loaded: bool
    provider_name: str | None
    provider_version: str | None


def fips_state() -> FipsState:
    """Whether OpenSSL's FIPS module is in use by the C library, and which: to
    write it in a log when a program starts, to refuse to start without it, or
    to show it to an auditor. It is about the OpenSSL of the library, not that
    of the `ssl` module of Python, and it is read each time. From 1.5.0 on."""
    library = _library.lib()
    by_default, loaded = c_bool(), c_bool()
    name, version = c_void_p(), c_void_p()
    in_use = library.kmip_copy_fips_state(
        byref(by_default), byref(loaded), byref(name), byref(version)
    )
    return FipsState(
        in_use=bool(in_use),
        openssl_version=openssl_version(),
        fips_by_default=by_default.value,
        provider_loaded=loaded.value,
        provider_name=_take_string(name.value),
        provider_version=_take_string(version.value),
    )


def abi_version() -> int:
    """The binary interface of the C library that was loaded: the one the
    package was generated for, or the library would have been refused
    (`load_library(check_abi=False)` lets another one in)."""
    found: int = _lib().kmip_abi_version()
    return found


def vendor_product(name: str) -> str | None:
    """The full name of a product the library has the extensions of
    (`"Cosmian KMS"` for `"cosmian"`), or None."""
    found = _lib().kmip_vendor_product(_text(name))
    return None if found is None else bytes(found).decode("utf-8")


def load_vendor(path: str | os.PathLike[str]) -> str:
    """Loads what a vendor's product adds to KMIP from the file at `path`, a
    `vendor.yaml` (vendors/README.md in the repository), for the rest of the
    program: for a product the library does not have. Gives the name of the
    product, which from then on goes wherever the library takes one
    (`Vendor`, `Naming.vendors`, `vendor_tag`).

    The same table loaded again is the one loaded first. The file is refused
    with `InvalidArgument`, whose message says all that is wrong, each with
    its line and key, if it is not in the format, if it uses a number or a
    name KMIP does not leave to vendors, if it says something else than the
    table the library has of that product, or once the program has loaded 256.
    Its `attributes` are checked and not kept: a vendor attribute is asked for
    with its two texts. Safe from any thread. From 1.5.0 on."""
    if not isinstance(path, (str, os.PathLike)):
        raise TypeError(f"path is a str or a path, not {type(path).__name__}")
    return _loaded_vendor("kmip_vendor_load_file", _text(os.fspath(path)))


def load_vendor_text(text: str) -> str:
    """Loads what a vendor's product adds to KMIP from the text of a
    `vendor.yaml`, as `load_vendor` does from a file. From 1.5.0 on."""
    return _loaded_vendor("kmip_vendor_load_text", _text(text))


def validate_vendor(text: str) -> None:
    """Checks the text of a `vendor.yaml` without loading it, as the command
    `kmipkit vendor check` does: `InvalidArgument`, whose `problems` are all that
    is wrong, if it is refused. It is stricter than `load_vendor_text` in one
    thing: the file has to be in the format of now, and one of KMIPKit 1.5.0,
    without `format`, is refused. It is not compared with the table the library
    has of that product. From 1.6.0 on."""
    error = c_void_p()
    check(_lib().kmip_vendor_validate(_text(text), byref(error)), error)


def _loaded_vendor(function: str, given: bytes) -> str:
    product = c_void_p()
    error = c_void_p()
    load = getattr(_lib(), function)
    check(load(given, byref(product), byref(error)), error)
    assert product.value is not None
    return string_at(product.value).decode("utf-8")


def vendor_products() -> list[str]:
    """The products the library has the extensions of."""
    c = _lib()
    count: int = c.kmip_vendor_product_count()
    return [bytes(c.kmip_vendor_product_at(index)).decode("utf-8") for index in range(count)]


@dataclass(frozen=True)
class VendorEntry:
    """One tag, or one enumeration value, that a vendor's product adds to KMIP
    (`vendor_tags`, `vendor_values`).

    Attributes:
        value: The number of the tag, or of the value.
        name: A name for people: `"Certificate Attributes"`.
        wire_name: The name the product uses in JSON and XML. None if it is
            always written in hexadecimal, because the product's name is one
            KMIP gives to something else.
        item_type: The type of a tag's value; None for an enumeration value.
        enumeration: The name of the enumeration in the specification; None
            for a tag.
        tags: The standard tags whose values are of that enumeration; empty
            for a tag, and for an enumeration of the vendor's own, which has
            the name of its tag.
        since: The first version of the product known to have it; "0.0.0" if
            its file says none.
        introduced: Whether the product introduced it in `since`; if not,
            that is the oldest version checked.
        until: The last version that has it, or None while it is still there.
    """

    value: int
    name: str
    wire_name: str | None
    item_type: ItemType | int | None
    enumeration: str | None
    tags: tuple[Tag | int, ...]
    since: str
    introduced: bool
    until: str | None


def _said(text: bytes | None) -> str | None:
    return None if text is None else text.decode("utf-8")


def _known(kind: Any, number: int) -> Any:
    """`number` as one of `kind`, or the number itself: a newer library may
    have a tag or a type this package has no name for."""
    try:
        return kind(number)
    except ValueError:
        return number


def _vendor_entries(found: list[Any]) -> list[VendorEntry]:
    entries = []
    for one in found:
        entry = one.contents
        entries.append(
            VendorEntry(
                value=entry.value,
                name=_said(entry.name) or "",
                wire_name=_said(entry.wire_name),
                item_type=_known(ItemType, entry.item_type) if entry.item_type else None,
                enumeration=_said(entry.enumeration),
                tags=tuple(_known(Tag, entry.tags.items[n]) for n in range(entry.tags.count)),
                since=_said(entry.since) or "",
                introduced=entry.introduced,
                until=_said(entry.until),
            )
        )
    return entries


def vendor_tags(product: str) -> list[VendorEntry]:
    """Every tag a vendor's product adds to KMIP; empty if the product is not
    known. From 1.4.0 on."""
    c = _library.lib()
    of = _text(product)
    return _vendor_entries(
        [c.kmip_vendor_tag_at(of, index) for index in range(c.kmip_vendor_tag_count(of))]
    )


def vendor_values(product: str) -> list[VendorEntry]:
    """Every value a vendor's product adds to the enumerations of KMIP; empty
    if the product is not known. From 1.4.0 on."""
    c = _library.lib()
    of = _text(product)
    return _vendor_entries(
        [c.kmip_vendor_value_at(of, index) for index in range(c.kmip_vendor_value_count(of))]
    )


def vendor_tag(product: str, name: str) -> int:
    """The number of a vendor's tag from the name of its product and the name
    the vendor writes it with in JSON and XML; 0 if either is not known."""
    tag: int = _lib().kmip_vendor_tag(_text(product), _text(name))
    return tag


def vendor_value(product: str, tag: int, name: str) -> int:
    """The number of a value a vendor adds to the enumeration of the tag `tag`,
    of KMIP or of the vendor; 0 if it is not known."""
    value: int = _lib().kmip_vendor_value(_text(product), _tag(tag), _text(name))
    return value


__all__ = [
    "Item",
    "Naming",
    "VendorAttributeName",
    "VendorEntry",
    "abi_version",
    "all_tags",
    "library_version",
    "load_vendor",
    "load_vendor_text",
    "mask_describe",
    "status_name",
    "tag_from_name",
    "tag_in_version",
    "tag_name",
    "tag_wire_name",
    "validate_vendor",
    "value_from_name",
    "value_in_version",
    "value_name",
    "value_wire_name",
    "values_of",
    "vendor_product",
    "vendor_products",
    "vendor_tag",
    "vendor_tags",
    "vendor_value",
    "vendor_values",
]


def decode_memory(
    given: Any,
    length: int,
    encoding: int = Encoding.TTLV,
    names: Any = None,
    limits: tuple[int, int, int] | None = None,
) -> Item:
    """Reads an item from memory of C, which is not copied into Python.
    `limits` are the most bytes, the deepest nesting and the most items, 0 for
    the default of each; without them, TTLV of any size."""
    error = c_void_p()
    with received(_lib().kmip_item_free) as out:
        if limits is not None:
            status = _library.lib().kmip_item_decode_within(
                encoding,
                given,
                length,
                None if names is None else byref(names),
                limits[0],
                limits[1],
                limits[2],
                byref(out),
                byref(error),
            )
        elif names is None:
            status = _lib().kmip_item_decode(encoding, given, length, byref(out), byref(error))
        else:
            status = _lib().kmip_item_decode_naming(
                encoding, given, length, byref(names), byref(out), byref(error)
            )
        check(status, error)
        return Item._own(taken(out))

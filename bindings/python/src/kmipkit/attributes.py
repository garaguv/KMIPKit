"""Lists of attributes.

An attribute is a value with the tag that says which attribute it is:

    attributes = (
        Attributes()
        .add_name("payments-2026")
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    )

The library checks each attribute against the specification (its type, and
whether the KMIP version in use has it) when the request that carries the
list is sent: a mistake is an `InvalidRequest` that names the attribute.
`add_raw` is the exception: what it adds is sent as it is.

A list read from a response is a copy that belongs to Python, and so is
an attribute read from a list (`attributes[0]`, `get`, iterating): changing
the list does not change it.
"""

from __future__ import annotations

import threading
import weakref
from collections.abc import Callable, Iterator
from ctypes import byref, c_int32, c_int64, c_uint32, c_void_p
from datetime import datetime
from typing import TYPE_CHECKING, Any, NoReturn

from . import _library
from ._attributes import StandardAttributes
from ._values import flag, number
from .constants import Tag
from .errors import check
from .item import (
    Item,
    _call_with_bytes,
    _shown,
    _tag,
    _take_string,
    _text,
    _vendor_name,
)

if TYPE_CHECKING:
    from ._convert import Structure


def _lib() -> Any:
    return _library.lib()


class Attributes(StandardAttributes):
    """A list of attributes; each method that adds one returns the list."""

    __slots__ = ("__weakref__", "_as_they_are", "_finalizer", "_handle", "_lock")

    def __init__(self, *items: Item | Structure) -> None:
        """An empty list, or one with copies of `items` (added with
        `add_item`)."""
        handle = _lib().kmip_attributes_new()
        if not handle:
            raise MemoryError("no memory for a list of attributes")
        self._handle: int = handle
        # As in `Item`: adding one moves those there are.
        self._lock = threading.RLock()
        self._finalizer = weakref.finalize(self, _lib().kmip_attributes_free, handle)
        self._finalizer.atexit = False
        # The indexes of what `add_raw` added: a copy of the list keeps them so.
        self._as_they_are: list[int] = []
        for item in items:
            self.add_item(item)

    def _list(self) -> Attributes:
        return self

    def __reduce__(self) -> NoReturn:
        """Refuses: a pickled list would be the address of this one's
        native object, which means nothing once this one is gone or in
        another process."""
        raise TypeError("Attributes cannot be pickled: send each item encoded (Item.encode)")

    @classmethod
    def _copy_of(cls, handle: int | None) -> Attributes | None:
        """A copy of a list that belongs to something else (a response)."""
        if not handle:
            return None
        attributes = cls()
        c = _lib()
        for index in range(c.kmip_attributes_count(handle)):
            item = c.kmip_attributes_at(handle, index)
            if not c.kmip_attributes_add_item(attributes._handle, c.kmip_item_clone(item)):
                raise ValueError("an attribute of the response could not be copied")
        return attributes

    def _add(self, tag: int, add: Callable[[int], bool], why: str = "is not a tag") -> Attributes:
        """Calls `add`, a function of the library, with the handle."""
        with self._lock:
            added = add(self._handle)
        if not added:
            raise ValueError(f"{tag:#08x} {why}")
        return self

    def add_integer(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is an Integer (*Cryptographic Length*...;
        for a bit mask, `add_mask`)."""
        value = number(value, c_int32, "an Integer")
        return self._add(
            tag, lambda attributes: _lib().kmip_attributes_add_integer(attributes, _tag(tag), value)
        )

    def add_mask(self, tag: int, bits: int) -> Attributes:
        """An attribute whose value is a bit mask (*Cryptographic Usage Mask*
        with `CryptographicUsageMask`...)."""
        bits = number(bits, c_uint32, "a mask")
        return self._add(
            tag, lambda attributes: _lib().kmip_attributes_add_mask(attributes, _tag(tag), bits)
        )

    def add_usage(self, bits: int) -> Attributes:
        """The attribute *Cryptographic Usage Mask*: what the object may be
        used for, `CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT`
        for example. Rust's `.usage(mask)` of a call; the same as
        `add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, bits)`."""
        bits = number(bits, c_uint32, "a usage mask")
        return self._add(
            Tag.CRYPTOGRAPHIC_USAGE_MASK,
            lambda attributes: _lib().kmip_attributes_add_usage(attributes, bits),
        )

    def add_active(self) -> Attributes:
        """Adds an *Activation Date* that has passed (one hour ago), which makes
        the new object *Active*, ready to use, in the one request that makes it,
        without an *Activate*. Of a pair, in the common attributes.

        The answer does not have the state. If a server does not take the date
        as one that has passed, the object is there and is *Pre-Active*: its
        attribute *State* says so, and `client.activate` activates it.
        A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid
        Field): nothing is made then, and the program asks again without it and
        sends an Activate."""
        return self._add(Tag.ACTIVATION_DATE, lambda a: _lib().kmip_attributes_add_active(a))

    def add_protection(self, years: int, level: int) -> Attributes:
        """Says for how many years, 1 to 136, what the object protects has to be safe, and
        how well (`ProtectionLevel`), also against a quantum computer: the attributes
        *Protection Period*, *Protection Level* and *Quantum Safe*, in the place of those
        that are in the list. Of a pair, in the common attributes. Another number of years
        is an `InvalidRequest`. A year is of 365.25 days.

        KMIP does not say what the server does with them: it may refuse the key, which is
        its error as it came, keep what it was told, or drop it. `Client.get_protection`
        says what it kept.

        The *NIST Security Category* of KMIP 3.0 is not among them: it is a fact of the
        algorithm, which the server may set. A program that has to say it writes
        `add_integer(Tag.NIST_SECURITY_CATEGORY, 5)`.

        Rust: `.protected_for(years, level)`. From 2.0.0 on."""
        for_years = number(years, c_int32, "the years")
        of, error = number(level, c_uint32, "the level"), c_void_p()
        with self._lock:
            call = _lib().kmip_attributes_add_protection
            check(call(self._handle, for_years, of, byref(error)), error)
        return self

    def add_long_integer(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is a Long Integer."""
        value = number(value, c_int64, "a Long Integer")
        return self._add(
            tag,
            lambda attributes: _lib().kmip_attributes_add_long_integer(
                attributes, _tag(tag), value
            ),
        )

    def add_enumeration(self, tag: int, value: int) -> Attributes:
        """An attribute whose value is an Enumeration (*Cryptographic
        Algorithm*, *Object Type*, *State*...)."""
        value = number(value, c_uint32, "an Enumeration")
        return self._add(
            tag,
            lambda attributes: _lib().kmip_attributes_add_enumeration(attributes, _tag(tag), value),
        )

    def add_boolean(self, tag: int, value: bool) -> Attributes:
        """An attribute whose value is a Boolean (*Sensitive*, *Extractable*...)."""
        value = flag(value, "a Boolean")
        return self._add(
            tag, lambda attributes: _lib().kmip_attributes_add_boolean(attributes, _tag(tag), value)
        )

    def add_text(self, tag: int, value: str) -> Attributes:
        """An attribute whose value is a Text String (*Object Group*...)."""
        return self._add(
            tag,
            lambda attributes: _lib().kmip_attributes_add_text(
                attributes, _tag(tag), _text(value, "a Text String")
            ),
        )

    def add_bytes(self, tag: int, value: bytes | bytearray | memoryview) -> Attributes:
        """An attribute whose value is a Byte String."""
        tag = _tag(tag)
        added: Attributes = _call_with_bytes(
            value,
            "a Byte String",
            lambda data, n: self._add(
                tag, lambda attributes: _lib().kmip_attributes_add_bytes(attributes, tag, data, n)
            ),
        )
        return added

    def add_date_time(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is a Date Time, in seconds since
        1970-01-01 UTC (*Activation Date*...)."""
        seconds = number(seconds, c_int64, "a Date Time")
        return self._add(
            tag,
            lambda attributes: _lib().kmip_attributes_add_date_time(attributes, _tag(tag), seconds),
        )

    def add_interval(self, tag: int, seconds: int) -> Attributes:
        """An attribute whose value is an Interval, in seconds."""
        seconds = number(seconds, c_uint32, "an Interval")
        return self._add(
            tag,
            lambda attributes: _lib().kmip_attributes_add_interval(attributes, _tag(tag), seconds),
        )

    def add_name(self, name: str, name_type: int = 0) -> Attributes:
        """The attribute *Name*: the text and its type (*Uninterpreted Text
        String* if 0)."""
        name_type = number(name_type, c_uint32, "the name type")
        return self._add(
            Tag.NAME,
            lambda attributes: _lib().kmip_attributes_add_name(
                attributes, _text(name, "a Name"), name_type
            ),
        )

    def add_item(self, item: Item | Structure) -> Attributes:
        """An attribute that is any item (a copy of it): a structure
        (*Cryptographic Parameters*, *Link*, a vendor's attribute...) or a
        value built with `Item`."""
        from ._convert import as_items

        item = as_items(item)
        if not isinstance(item, Item):
            raise TypeError(f"an attribute is an Item, not {type(item).__name__}")
        return self._add(
            item.tag,
            lambda attributes: _lib().kmip_attributes_add_item(attributes, item._copied()),
            "is nested too deep",
        )

    def add_vendor_attribute(
        self,
        name: tuple[str, str],
        value: str | int | bool | datetime | bytes | bytearray | memoryview | Item,
    ) -> Attributes:
        """A vendor attribute, by its name and its value:

            Attributes().add_vendor_attribute(("example", "tier"), "gold")
            Attributes().add_vendor_attribute(Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 365)

        What the value may be: `Item.vendor_attribute`."""
        return self.add_item(Item.vendor_attribute(name, value))

    def vendor_attribute(self, name: tuple[str, str]) -> Item | None:
        """The value of the first vendor attribute with this name that has one,
        or None if none has: `attributes.vendor_attribute(("example", "tier"))`,
        an item (`Item.value`, `Item.get_text`...). Both parts of the name are
        compared exactly."""
        vendor, attribute = _vendor_name(name)
        for item in self.get_all(Tag.ATTRIBUTE):
            parts = [item.child(Tag.VENDOR_IDENTIFICATION), item.child(Tag.ATTRIBUTE_NAME)]
            if [part and part.get_text() for part in parts] == [vendor, attribute]:
                value = item.child(Tag.ATTRIBUTE_VALUE)
                if value is not None:
                    return value
        return None

    def add_raw(self, item: Item) -> Attributes:
        """An attribute sent as it is (a copy of it): the library does not check
        it against the specification as it does every other. For what a
        server accepts and KMIP does not say, and for testing servers."""
        if not isinstance(item, Item):
            raise TypeError(f"an attribute is an Item, not {type(item).__name__}")
        with self._lock:
            self._add(
                item.tag,
                lambda attributes: _lib().kmip_attributes_add_raw(attributes, item._copied()),
                "is nested too deep",
            )
            self._as_they_are.append(len(self) - 1)
        return self

    def _add_copies(self, other: Attributes) -> None:
        """Adds a copy of every attribute of `other`, in its order; what it
        has as it is (`add_raw`) stays so."""
        with other._lock:
            copies = [(item, index in other._as_they_are) for index, item in enumerate(other)]
        for item, as_it_is in copies:
            if as_it_is:
                self.add_raw(item)
            else:
                self.add_item(item)

    def _clone(self) -> Attributes:
        made = Attributes()
        made._add_copies(self)
        return made

    def __len__(self) -> int:
        with self._lock:
            count: int = _lib().kmip_attributes_count(self._handle)
        return count

    def __getitem__(self, index: int) -> Item:
        """A copy of the attribute at `index`."""
        if isinstance(index, bool) or not isinstance(index, int):
            raise TypeError(f"an index is a whole number, not {type(index).__name__}")
        count = len(self)
        if index < 0:
            index += count
        if not 0 <= index < count:
            raise IndexError("no attribute at that index")
        with self._lock:
            item = Item._copy_of(_lib().kmip_attributes_at(self._handle, index))
        assert item is not None
        return item

    def __iter__(self) -> Iterator[Item]:
        for index in range(len(self)):
            yield self[index]

    def get(self, tag: int) -> Item | None:
        """A copy of the first attribute with tag `tag`, or None."""
        with self._lock:
            return Item._copy_of(_lib().kmip_attributes_get(self._handle, _tag(tag)))

    def get_all(self, tag: int) -> list[Item]:
        """Every attribute with tag `tag`."""
        return [item for item in self if item.tag == tag]

    def __contains__(self, tag: object) -> bool:
        if isinstance(tag, bool) or not isinstance(tag, int) or not 0 <= tag < 2**32:
            return False
        with self._lock:
            return _lib().kmip_attributes_get(self._handle, tag) is not None

    @property
    def name(self) -> str | None:
        """The text of the first attribute *Name*, or None."""
        with self._lock:
            return _take_string(_lib().kmip_attributes_copy_name(self._handle))

    def __repr__(self) -> str:
        """The attributes with their values, as people read them:
        `<Attributes Name='k', State=PreActive, CryptographicUsageMask=Encrypt|Decrypt>`.
        Tags and values by the names KMIP gives them in JSON and XML, a
        value KMIP does not name in hexadecimal, a structure in braces; a
        Byte String or a Big Integer (a key, a digest) only by its size,
        and a password never (`Item.describe`)."""
        shown = ", ".join(_shown(item) for item in self)
        return f"<Attributes {shown}>" if shown else "<Attributes>"


__all__ = ["Attributes"]

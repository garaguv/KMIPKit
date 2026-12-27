"""What the shortcuts of the Rust client fill, for the generated methods of
`operations.py` (docs/shortcuts.md and docs/python/shortcuts.md in the
repository).

`client.create_aes_key(256, name="k", usage=...)` is Rust's
`client.create_aes_key(256).name("k").usage(...)`: a *Create* of a
*Symmetric Key* whose attributes are, in this order, *Cryptographic
Algorithm*, *Cryptographic Length*, *Name*, *Cryptographic Usage Mask*, and
then those of the `attributes` given. The methods call these functions to
build the fields of their request; nothing here sends anything.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from . import _library
from ._core import Bytes, DataSource, Id
from .attributes import Attributes
from .constants import Tag
from .item import Item, _tag, _vendor_name


def _lib() -> Any:
    return _library.lib()


def attributes(
    given: Attributes | None,
    *,
    algorithm: int | None = None,
    length: int | None = None,
    name: str | None = None,
    usage: int | None = None,
) -> Attributes | None:
    """The attributes of a request: those the shortcut adds, first, then a
    copy of `given`. `given` itself, unchanged, if the shortcut adds none."""
    if algorithm is None and length is None and name is None and usage is None:
        return given
    if given is not None and not isinstance(given, Attributes):
        raise TypeError(f"attributes are Attributes, not {type(given).__name__}")
    made = Attributes()
    if algorithm is not None:
        made.add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
    if length is not None:
        made.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length)
    if name is not None:
        made.add_name(name)
    if usage is not None:
        made.add_usage(usage)
    if given is not None:
        made._add_copies(given)
    return made


def given(identifier: str | Id | None, instead: object = None) -> str | Id | None:
    """The identifier a shortcut was given. Without one a server takes the
    object an earlier request of the batch left, which has to be asked for.
    `instead` is what the call may give in its place."""
    if identifier is None and instead is None:
        raise TypeError(
            "the identifier is None: for the object of an earlier request of the batch, "
            "write Id.placeholder()"
        )
    return identifier


def given_data(data: Bytes | DataSource | None, *instead: object) -> Bytes | DataSource | None:
    """The data a shortcut was given; without it, the call has to say why: a
    digest in its place, or a part of a longer operation."""
    if data is None and all(other is None for other in instead):
        raise TypeError(
            "the data is None: for none, write b''; None is for a call with a digest or with "
            "a part of a longer operation (final_indicator)"
        )
    return data


def name_of(name: tuple[str, str] | None, key: int) -> str | None:
    """The name of one key of a pair (0: the private key, 1: the public key)
    from `name=(private, public)`, Rust's `.name(private, public)`."""
    if name is None:
        return None
    if not isinstance(name, tuple) or len(name) != 2:
        raise TypeError(
            "a key pair is two objects, and in KMIP a name is of one only: give a tuple "
            f'(private, public), not {type(name).__name__}: name=("signing", "verifying")'
        )
    return name[key]


def usage_of(usage: tuple[int, int] | None, key: int) -> int | None:
    """The usage mask of one key of a pair (0: the private key, 1: the
    public key) from `usage=(private, public)`, Rust's `.usage(private,
    public)`."""
    if usage is None:
        return None
    if not isinstance(usage, tuple) or len(usage) != 2:
        raise TypeError(
            "the usage of a key pair is a tuple (private, public), "
            f"not {type(usage).__name__}: usage=(CryptographicUsageMask.SIGN, "
            "CryptographicUsageMask.VERIFY)"
        )
    return usage[key]


def object_type(given: int, object: Item | None) -> int:
    """The *Object Type* of *Register*: `given`, or if it is 0 that of the
    managed object `object` (a *Symmetric Key* is of type *Symmetric Key*),
    as Rust's `client.register(object)` reads it."""
    if given or not isinstance(object, Item):
        return given
    found: int = _lib().kmip_item_object_type(object._handle)
    if not found:
        raise ValueError(
            f"{object!r} is not a managed object (a Symmetric Key, a Certificate...): "
            "give its object_type"
        )
    return found


def reference(attribute: Item | int | tuple[str, str] | None) -> Item | None:
    """An *Attribute Reference*: `attribute` itself if it is an item, or, if
    it is a tag (`Tag.STATE`), the reference to the attribute of that tag, a
    standard one or one with a tag of a vendor. The name of a vendor
    attribute, `("example", "tier")`, is the reference to that one."""
    if attribute is None or isinstance(attribute, Item):
        return attribute
    if isinstance(attribute, tuple):
        vendor, name = _vendor_name(attribute)
        return Item.structure(
            Tag.ATTRIBUTE_REFERENCE,
            Item.text(Tag.VENDOR_IDENTIFICATION, vendor),
            Item.text(Tag.ATTRIBUTE_NAME, name),
        )
    made = _lib().kmip_item_attribute_reference(_tag(attribute))
    if not made:
        raise ValueError(f"{attribute:#08x} is not a tag")
    return Item._own(made, "Attribute Reference")


def references(
    attributes: Sequence[Item | int | tuple[str, str]] | None,
) -> list[Item] | None:
    """The *Attribute Reference* of each of `attributes`, as `reference`."""
    if attributes is None:
        return None
    found = []
    for attribute in attributes:
        made = reference(attribute)
        if made is None:
            raise TypeError("an attribute reference is an Item, a tag or a pair, not None")
        found.append(made)
    return found

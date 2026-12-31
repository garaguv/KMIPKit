"""How the fields of a request or a response cross the ABI.

Each generated payload class lists its fields with the kind the ABI gives
each (`_FIELDS`: `("unique_identifier", "optional_id")`...), which is the
function of `crates/kmipkit-ffi/src/convert.rs` that reads it. One function
per direction converts any payload from it.

What is given to C lives in a `Keep` until the call returns: the bytes and
texts the structure points to. The bytes of a field that may hold a secret
are overwritten with zeros then (`Keep.wipe`).
"""

from __future__ import annotations

from collections.abc import Sequence
from ctypes import (
    POINTER,
    Array,
    addressof,
    byref,
    c_bool,
    c_char_p,
    c_int32,
    c_int64,
    c_uint8,
    c_uint32,
    c_void_p,
    cast,
    pointer,
    sizeof,
    string_at,
)
from dataclasses import fields
from typing import Any, ClassVar, TypeVar

from . import _ffi, _library
from ._core import CALL_SETTINGS, Call, DataSource, HeaderFields, Id, Request, Response
from ._values import buffer, flag, kept, limit, number, set_field, text, wipe
from .attributes import Attributes
from .constants import DataKind, IdKind, Tag
from .errors import InvalidArgument, InvalidRequest, check
from .item import Item

_NUMBERS: dict[str, Any] = {
    "bool": c_bool,
    "int32_t": c_int32,
    "int64_t": c_int64,
    "uint32_t": c_uint32,
}

_SECRET = frozenset({"secret", "optional_secret", "secrets"})

#: The kinds that are an item.
_ITEMS = frozenset(
    {
        "attribute",
        "optional_attribute",
        "object",
        "structure",
        "optional_structure",
        "optional_item",
    }
)

#: The kinds that are several values: a tuple once in a `Structure`.
_LISTS = ("ids", "bytes_list", "secrets", "texts", "items", "enumerations", "nested_list")


class Keep:
    """What a C structure given to the library points to, alive until the
    call returns (the items and lists too, whose handles it holds); the
    secrets among it are erased then."""

    def __init__(self) -> None:
        self.alive: list[Any] = []
        self.secrets: list[Array[c_uint8]] = []

    def data(
        self, value: bytes | bytearray | memoryview, secret: bool, what: str = "bytes"
    ) -> _ffi.kmip_bytes:
        # A buffer of at least one byte: empty is not the same as absent.
        array, length = buffer(value, what)
        self.alive.append(array)
        if secret:
            self.secrets.append(array)
        return _ffi.kmip_bytes(cast(array, POINTER(c_uint8)), length)

    def secret_text(self, value: str, what: str) -> Any:
        """A C text whose copy is erased."""
        encoded = text(value, what)
        array = (c_uint8 * (len(encoded) + 1)).from_buffer_copy(encoded + b"\0")
        self.alive.append(array)
        self.secrets.append(array)
        return cast(array, c_char_p)

    def text(self, value: str, what: str = "a text") -> bytes:
        encoded = text(value, what)
        self.alive.append(encoded)
        return encoded

    def item(self, value: Item | Attributes) -> int:
        """The handle of a copy of `value`: another thread may change it while
        the library, which runs without the GIL, reads it."""
        copy = value.clone() if isinstance(value, Item) else value._clone()
        self.alive.append(copy)
        return copy._handle

    def array(self, kind: Any, values: Sequence[Any]) -> Any:
        array = (kind * max(len(values), 1))(*values)
        self.alive.append(array)
        return array

    def wipe(self) -> None:
        for array in self.secrets:
            wipe(array)
        self.secrets.clear()
        self.alive.clear()


# ---------------------------------------------------------------------------
# Python to C
# ---------------------------------------------------------------------------


def _id(value: str | Id | None, keep: Keep, what: str) -> _ffi.kmip_id:
    out = _ffi.kmip_id()
    if value is None:
        return out
    if isinstance(value, str):
        out.text = keep.text(value, what)
        out.kind = IdKind.TEXT
        return out
    if not isinstance(value, Id):
        raise TypeError(f"{what} is a str or an Id, not {type(value).__name__}")
    set_field(out, "kind", value.kind, what)
    set_field(out, "number", value.number, what)
    if value.text is not None:
        out.text = keep.text(value.text, what)
    return out


def id_pointer(value: str | Id, what: str) -> Any:
    """The identifier of a function that is not a request; it keeps its text."""
    if value is None:
        raise TypeError(f"{what} is a str or an Id, not None")
    return pointer(_id(value, Keep(), what))


def _handle(value: Any, kind: type[Any], keep: Keep, what: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, kind):
        raise TypeError(f"{what} is {kind.__name__}, not {type(value).__name__}")
    return keep.item(value)


def _list(structure: Any, items: Any, count: int) -> Any:
    out = structure()
    out.items = items
    out.count = count
    return out


def _sequence(value: Any, what: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes, bytearray, memoryview)) or not isinstance(value, Sequence):
        raise TypeError(f"{what} is a list or a tuple, not {type(value).__name__}")
    return value


def _number(value: Any, ctype: Any, what: str) -> Any:
    return flag(value, what) if ctype is c_bool else number(value, ctype, what)


def to_c_field(c: Any, name: str, kind: str, value: Any, keep: Keep, *, what: str) -> None:
    """Sets the field `name` of the C structure `c` from a Python value,
    checked against what C makes of it; `what` names it in an error."""
    if kind in ("id", "optional_id"):
        setattr(c, name, _id(value, keep, what))
    elif kind == "ids":
        if value is not None:
            ids = [_id(each, keep, what) for each in _sequence(value, what)]
            setattr(c, name, _list(_ffi.kmip_id_list, keep.array(_ffi.kmip_id, ids), len(ids)))
    elif kind in ("bytes", "optional_bytes", "secret", "optional_secret"):
        if value is not None:
            setattr(c, name, keep.data(value, kind in _SECRET, what))
    elif kind in ("bytes_list", "secrets"):
        if value is not None:
            each = [keep.data(v, kind in _SECRET, what) for v in _sequence(value, what)]
            array = keep.array(_ffi.kmip_bytes, each)
            setattr(c, name, _list(_ffi.kmip_bytes_list, array, len(each)))
    elif kind in ("text", "optional_text"):
        if value is not None:
            setattr(c, name, keep.text(value, what))
    elif kind in ("secret_text", "optional_secret_text"):
        if value is not None:
            setattr(c, name, keep.secret_text(value, what))
    elif kind == "texts":
        if value is not None:
            texts = [keep.text(v, what) for v in _sequence(value, what)]
            array = keep.array(c_char_p, texts)
            setattr(c, name, _list(_ffi.kmip_text_list, array, len(texts)))
    elif kind in ("attributes", "optional_attributes"):
        setattr(c, name, _handle(value, Attributes, keep, what))
    elif kind in _ITEMS:
        setattr(c, name, _handle(value, Item, keep, what))
    elif kind in ("items", "structures"):
        if value is not None:
            handles = [_handle(v, Item, keep, what) for v in _sequence(value, what)]
            array = keep.array(c_void_p, handles)
            setattr(c, name, _list(_ffi.kmip_item_list, array, len(handles)))
    elif kind == "optional_data":
        data = _ffi.kmip_data()
        if isinstance(value, DataSource):
            set_field(data, "kind", value.kind, what)
            set_field(data, "number", value.number, what)
        elif value is not None:
            given = keep.data(value, True, what)
            data.data = given.data
            data.len = given.len
            data.kind = DataKind.BYTES
        setattr(c, name, data)
    elif kind in ("enumeration", "optional_enumeration"):
        setattr(c, name, number(0 if value is None else value, c_uint32, what))
    elif kind in ("enumerations", "optional_masks"):
        if value is not None:
            numbers = [number(v, c_uint32, what) for v in _sequence(value, what)]
            array = keep.array(c_uint32, numbers)
            setattr(c, name, _list(_ffi.kmip_u32_list, array, len(numbers)))
    elif kind == "optional_mask":
        if value is not None:
            mask = c_uint32(number(value, c_uint32, what))
            keep.alive.append(mask)
            setattr(c, name, pointer(mask))
    elif kind.startswith("value:"):
        setattr(c, name, _number(value, _NUMBERS[kind.split(":", 1)[1]], what))
    elif kind.startswith("optional:"):
        if value is not None:
            ctype = _NUMBERS[kind.split(":", 1)[1]]
            given_number = ctype(_number(value, ctype, what))
            keep.alive.append(given_number)
            setattr(c, name, pointer(given_number))
    elif kind.startswith(("nested:", "optional_nested:")):
        if value is not None:
            setattr(c, name, pointer(_nested_to_c(value, kind, keep, what)))
    elif kind.startswith("nested_list:"):
        structures = [
            addressof(_nested_to_c(each, kind, keep, what)) for each in _sequence(value or (), what)
        ]
        items = cast(keep.array(c_void_p, structures), POINTER(c_void_p))
        setattr(c, name, _list(dict(c._fields_)[name], items, len(structures)))
    else:
        raise AssertionError(f"no conversion for the kind {kind}")


def check_request(request: object) -> None:
    """Raises `TypeError` if `request` is not a request of an operation."""
    if not isinstance(request, Request) or not hasattr(request, "_FIELDS"):
        raise TypeError(f"expected a request of an operation, not {type(request).__name__}")


def vendor_payload(payload: Any, what: str = "payload") -> tuple[Item, ...]:
    """The fields of the payload of an operation of a vendor, or those of a
    vendor of another request, checked."""
    fields = tuple(_sequence(payload, what))
    for field in fields:
        if not isinstance(field, Item):
            raise TypeError(f"{what} is of Item, not {type(field).__name__}")
    return fields


def message_extensions(given: Any, what: str) -> tuple[Item, ...]:
    """The items of the *Message Extensions* a program gives."""
    from .structures import MessageExtension

    extensions = _sequence(given, what)
    for each in extensions:
        if not isinstance(each, MessageExtension):
            raise TypeError(f"{what} is of MessageExtension, not {type(each).__name__}")
    return tuple(each.to_item() for each in extensions)


def vendor_payload_to_c(payload: tuple[Item, ...], keep: Keep) -> int:
    """The *Request Payload* item with those fields."""
    return keep.item(Item.structure(Tag.REQUEST_PAYLOAD, *payload))


def request_to_c(request: Request[Any], keep: Keep) -> Any:
    """The C structure of a request, which points into `keep`."""
    check_request(request)
    c = request._C()
    c.size = sizeof(request._C)
    keep.alive.append(request)
    owner = type(request).__name__
    for name, kind in request._FIELDS:
        to_c_field(c, name, kind, getattr(request, name), keep, what=f"{owner}.{name}")
    return c


def response_to_c(response: Response, c: Any, keep: Keep) -> None:
    """Writes the fields of a response into its C structure (for the answer a
    handler gives to *Query*); its `owner` is left as it is. `keep` holds
    what it points to, the items included."""
    fields_to_c(response, c, tuple(name for name, _ in response._FIELDS), keep)
    _extensions_to_c(response, c, keep)


def fields_to_c(response: Response, c: Any, names: tuple[str, ...], keep: Keep) -> None:
    """Writes only the fields `names` of a response into its C structure,
    as `response_to_c` writes them all."""
    keep.alive.append(response)
    owner = type(response).__name__
    for name, kind in response._FIELDS:
        if name in names:
            to_c_field(c, name, kind, getattr(response, name), keep, what=f"{owner}.{name}")


_HEADER_FIELDS = (
    ("maximum_response_size", "value:int32_t"),
    ("attestation_capable", "optional:bool"),
    ("attestation_types", "enumerations"),
    ("server_correlation_value", "optional_text"),
    ("time_stamp", "enumeration"),
    ("time_stamp_at", "value:int64_t"),
)


def header_fields_to_c(fields: HeaderFields, keep: Keep, what: str) -> Any:
    """A pointer to a `kmip_header_fields`, kept alive by `keep`."""
    if not isinstance(fields, HeaderFields):
        raise TypeError(f"{what} is a HeaderFields, not {type(fields).__name__}")
    c = _ffi.kmip_header_fields()
    c.size = sizeof(_ffi.kmip_header_fields)
    most = fields.maximum_response_size
    if most is not None and number(most, c_int32, "HeaderFields.maximum_response_size") <= 0:
        raise ValueError("HeaderFields.maximum_response_size must be above 0")
    for name, kind in _HEADER_FIELDS:
        if name == "maximum_response_size" and most is None:
            continue
        to_c_field(c, name, kind, getattr(fields, name), keep, what=f"HeaderFields.{name}")
    keep.alive.append(c)
    return pointer(c)


def wait_to_c(
    value: bytes,
    seconds: float | None,
    every: float | None,
    silence: float | None,
    call: Call | None,
) -> tuple[Any, Any, Any, Keep]:
    """The value, a `kmip_wait` and a `kmip_call` or None, and what keeps them:
    for the caller to wipe."""

    def milliseconds(given: float | None, what: str, none: int, zero: int | None = None) -> int:
        if given is None:
            return none
        if isinstance(given, bool) or not isinstance(given, (int, float)):
            raise TypeError(f"{what} is a number of seconds, not {type(given).__name__}")
        if zero is not None and given <= 0:
            # A negative is a time that has ended.
            return zero if given == 0 else -1
        if not given > 0:
            raise ValueError(f"{what} is above 0")
        # At least one: 0 is one not given. An infinite one is the longest.
        return max(1, int(min(given * 1000, float(1 << 62))))

    no_limit = 2**63 - 1  # KMIP_NO_LIMIT
    wait = _ffi.kmip_wait()
    wait.size = sizeof(_ffi.kmip_wait)
    wait.up_to_ms = milliseconds(seconds, "seconds", no_limit, -(2**63))  # KMIP_NO_WAIT
    wait.every_ms = milliseconds(every, "every", 0)
    wait.silence_ms = milliseconds(silence, "silence", no_limit)
    keep = Keep()
    return keep.data(value, False, "value"), wait, call_to_c(call, keep), keep


def call_to_c(call: Call | None, keep: Keep) -> Any:
    """A `kmip_call`, or None."""
    if call is None:
        return None
    if not isinstance(call, Call):
        raise TypeError(f"expected a Call, not {type(call).__name__}")
    c = _ffi.kmip_call()
    c.size = sizeof(_ffi.kmip_call)
    set_field(c, "asynchronous", call.asynchronous, "Call.asynchronous")
    set_field(c, "values_as_given", call.values_as_given, "Call.values_as_given")
    c.send_once = call._send_once
    for name in CALL_SETTINGS:
        if name != "keep_unread_answer":
            set_field(c, name, getattr(call, name), f"Call.{name}")
    c.keep_unread_answer = kept(call.keep_unread_answer, "Call.keep_unread_answer")
    c.exchange_timeout_ms = limit(call.exchange_timeout_ms, "Call.exchange_timeout_ms")
    if call.client_correlation_value is not None:
        c.client_correlation_value = keep.text(
            call.client_correlation_value, "Call.client_correlation_value"
        )
    if call.header_fields is not None:
        c.header_fields = header_fields_to_c(call.header_fields, keep, "Call.header_fields")
    _extensions_to_c(call, c, keep)
    if given := message_extensions(call.message_extensions, "Call.message_extensions"):
        items = keep.array(c_void_p, [keep.item(each) for each in given])
        c.message_extensions = _list(_ffi.kmip_item_list, items, len(given))
    keep.alive.append(c)
    return byref(c)


def _extensions_to_c(value: Call | Response, c: Any, keep: Keep) -> None:
    """The vendor extensions: none also takes away those `c` had."""
    what = f"{type(value).__name__}.extensions"
    handles = [_handle(item, Item, keep, what) for item in _sequence(value.extensions or (), what)]
    array = keep.array(c_void_p, handles) if handles else None
    c.extensions = _list(_ffi.kmip_item_list, array, len(handles))


# ---------------------------------------------------------------------------
# C to Python
# ---------------------------------------------------------------------------


def _read_bytes(value: Any) -> bytes | None:
    return string_at(value.data, value.len) if value.data else None


def _read_text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8")


def _read_id(value: Any) -> str | Id | None:
    text = _read_text(value.text)
    if value.kind == IdKind.TEXT:
        return text
    return Id(IdKind(value.kind), text, value.number)


def _items(value: Any) -> tuple[Item, ...]:
    if not value.items:
        return ()
    found = (Item._copy_of(value.items[i]) for i in range(value.count))
    return tuple(item for item in found if item is not None)


def from_c_field(c: Any, name: str, kind: str) -> Any:
    """The Python value of the field `name` of a C structure. What it points
    to is copied: nothing returned points into the structure."""
    value = getattr(c, name)
    if kind in ("id", "optional_id"):
        found = _read_id(value)
        return "" if found is None and kind == "id" else found
    if kind == "ids":
        if not value.items:
            return None
        return tuple(_read_id(value.items[i]) for i in range(value.count))
    if kind in ("bytes", "secret"):
        return _read_bytes(value) or b""
    if kind in ("optional_bytes", "optional_secret"):
        return _read_bytes(value)
    if kind in ("bytes_list", "secrets"):
        if not value.items:
            return None
        return tuple(_read_bytes(value.items[i]) or b"" for i in range(value.count))
    if kind == "text":
        return _read_text(value) or ""
    if kind in ("optional_text", "secret_text", "optional_secret_text"):
        return _read_text(value)
    if kind == "texts":
        if not value.items:
            return None
        return tuple(_read_text(value.items[i]) or "" for i in range(value.count))
    if kind in ("attributes", "optional_attributes"):
        found_attributes = Attributes._copy_of(value)
        if found_attributes is None and kind == "attributes":
            return Attributes()
        return found_attributes
    if kind in _ITEMS:
        return Item._copy_of(value)
    if kind in ("items", "structures"):
        return _items(value) if value.items else None
    if kind == "optional_data":
        if value.kind == DataKind.BYTES:
            return string_at(value.data, value.len) if value.data else None
        return DataSource(DataKind(value.kind), value.number)
    if kind in ("enumeration", "optional_enumeration") or kind.startswith("value:"):
        return value
    if kind in ("enumerations", "optional_masks"):
        if not value.items:
            return None
        return tuple(value.items[i] for i in range(value.count))
    if kind == "optional_mask" or kind.startswith("optional:"):
        return value[0] if value else None
    if kind.startswith(("nested:", "optional_nested:")):
        return _nested_from_c(value[0], kind) if value else None
    if kind.startswith("nested_list:"):
        c_type = _STRUCTURES[kind.split(":", 1)[1]]._C
        return tuple(
            _nested_from_c(cast(value.items[i], POINTER(c_type))[0], kind)
            for i in range(value.count)
        )
    raise AssertionError(f"no conversion for the kind {kind}")


# ---------------------------------------------------------------------------
# The structures of KMIP
# ---------------------------------------------------------------------------

#: The classes of `structures.py`, by name: a field says which one it is.
_STRUCTURES: dict[str, type[Structure]] = {}

_S = TypeVar("_S", bound="Structure")


class Structure:
    """What the classes of `kmipkit.structures` do: a structure of KMIP by
    its fields, which becomes the item of a request and is read from the one
    of a response.

    The library writes and reads the items, as it does in Rust:

    - No version of KMIP is asked for. A request sends the structure as the
      version of its connection writes it, and fails, before anything
      leaves, if that version does not have something it says.
    - A value of an enumeration the library does not know is its number,
      read and written.
    - A field the class has no place for, or a required one that is absent,
      is an `InvalidArgument` that names it: nothing an item says is lost
      without a word, and the item can still be read by tag.

    An object does not change. What may be absent is None, 0 for an
    enumeration and an empty tuple for several values. A secret (the
    material of a key, a password) is not in its `repr`."""

    _TYPE: ClassVar[int]
    _C: ClassVar[Any]
    _FIELDS: ClassVar[tuple[tuple[str, str], ...]]
    _C_NAMES: ClassVar[dict[str, str]] = {}

    def __init_subclass__(cls) -> None:
        _STRUCTURES.setdefault(cls.__name__, cls)

    def __post_init__(self) -> None:
        # Several values as a tuple, which nobody can change afterwards and
        # is equal to the one read from an item.
        for name, kind in self._FIELDS:
            value = getattr(self, name)
            if kind.split(":", 1)[0] in _LISTS and (value is None or isinstance(value, list)):
                object.__setattr__(self, name, tuple(value or ()))

    def __repr__(self) -> str:
        # As a data class writes it. The fields given only by name of a class
        # that takes others by position came after 1.3.0: shown if set.
        shown = [each for each in fields(self) if each.repr]  # type: ignore[arg-type]
        later = any(not each.kw_only for each in shown)
        text = ", ".join(
            f"{each.name}={getattr(self, each.name)!r}"
            for each in shown
            if not later or not each.kw_only or getattr(self, each.name) != each.default
        )
        return f"{type(self).__qualname__}({text})"

    def to_item(self) -> Item:
        """The structure as an item. Raises `TypeError` if a field is not of
        its type, and `ValueError` if it is not what it must be or the
        library refuses the fields, with the error of the library as its
        cause."""
        keep = Keep()
        out, error = c_void_p(), c_void_p()
        try:
            c = _structure_to_c(self, keep)
            check(
                _library.lib().kmip_type_to_item(self._TYPE, byref(c), byref(out), byref(error)),
                error,
            )
        except (InvalidArgument, InvalidRequest) as refused:
            raise ValueError(f"{type(self).__name__}: {refused}") from refused
        finally:
            keep.wipe()
        return Item._own(out.value, type(self).__name__)

    @classmethod
    def from_item(cls: type[_S], item: Item) -> _S:
        """What an item says: a field of a response, an attribute, an object.
        Raises `InvalidArgument` if it is another structure, lacks a required
        field or has one the class has no place for."""
        if not isinstance(item, Item):
            raise TypeError(f"expected an Item, not {type(item).__name__}")
        lib = _library.lib()
        # Another thread may change it meanwhile.
        copy = item.clone()
        c, error = cls._C(), c_void_p()
        c.size = sizeof(c)
        check(lib.kmip_type_from_item(cls._TYPE, copy._handle, byref(c), byref(error)), error)
        try:
            return _structure_from_c(cls, c)
        finally:
            lib.kmip_type_free(cls._TYPE, byref(c))


def _structure_to_c(value: Structure, keep: Keep) -> Any:
    c = value._C()
    c.size = sizeof(c)
    keep.alive.append(c)
    owner = type(value).__name__
    for name, kind in value._FIELDS:
        given, what = getattr(value, name), f"{owner}.{name}"
        if kind == "enumeration" and given == 0:
            raise ValueError(f"{what} is required, not 0")
        to_c_field(c, value._C_NAMES.get(name, name), kind, given, keep, what=what)
    return c


#: How the classes of 1.3.0 are made by a library that has no `kmip_type_to_item`:
#: the function, and the fields it takes. The others need 1.4.0.
def _nested_to_c(value: Any, kind: str, keep: Keep, what: str) -> Any:
    name = kind.split(":", 1)[1]
    if not isinstance(value, _STRUCTURES[name]):
        raise TypeError(f"{what} is {name}, not {type(value).__name__}")
    return _structure_to_c(value, keep)


def _structure_from_c(cls: type[_S], c: Any) -> _S:
    return cls(
        **{name: from_c_field(c, cls._C_NAMES.get(name, name), kind) for name, kind in cls._FIELDS}
    )


def _nested_from_c(c: Any, kind: str) -> Structure:
    return _structure_from_c(_STRUCTURES[kind.split(":", 1)[1]], c)


_P = TypeVar("_P")


def payload_from_c(
    cls: type[_P], c: Any, raw: tuple[bytes | None, bytes | None, bytes | None] | None = None
) -> _P:
    """A request or response of class `cls` from its C structure; `raw`, the
    message a response came in (TTLV, JSON, XML) if it was copied already."""
    values = {name: from_c_field(c, name, kind) for name, kind in cls._FIELDS}  # type: ignore[attr-defined]
    if issubclass(cls, Response):
        # ABI: the encodings a response did not arrive in come as empty bytes
        # with a pointer, where the header says null: both are "not this one".
        if raw is None:
            ttlv, json, xml = (_read_bytes(each) for each in (c.raw_ttlv, c.raw_json, c.raw_xml))
            raw = (ttlv or None, json or None, xml or None)
        values["raw_ttlv"], values["raw_json"], values["raw_xml"] = raw
        values["extensions"] = _items(c.extensions)
        values["unread_attributes"] = _items(c.unread_attributes)
        if c.message_extensions.count:
            from .structures import MessageExtension

            values["message_extensions"] = tuple(
                map(MessageExtension.from_item, _items(c.message_extensions))
            )
    return cls(**values)


def _operation_of(response: type[Any]) -> int:
    """The operation whose response is this class."""
    from .operations import REQUESTS

    operation = next(
        (of for of, request in REQUESTS.items() if request._RESPONSE is response), None
    )
    if operation is None:
        raise TypeError(f"{response.__name__} is not the response of an operation")
    return operation


def _given_payload(payload: Item, version: int) -> Item:
    """A copy, which no other thread changes meanwhile."""
    if not isinstance(payload, Item):
        raise TypeError(f"payload is an Item, not {type(payload).__name__}")
    number(version, c_uint32, "version")
    return payload.clone()


def request_to_item(request: Request[Any], version: int) -> Item:
    """The *Request Payload* of a request, in `version`."""
    number(version, c_uint32, "version")
    made, error, keep = c_void_p(), c_void_p(), Keep()
    try:
        c = request_to_c(request, keep)
        to_item = _library.lib().kmip_request_to_item
        check(to_item(request.OPERATION, byref(c), version, byref(made), byref(error)), error)
    finally:
        keep.wipe()
    return Item._own(made.value, type(request).__name__)


def request_from_item(cls: type[_P], payload: Item, version: int) -> _P:
    """The request `cls` that a *Request Payload* of `version` says."""
    if not hasattr(cls, "_C") or not hasattr(cls, "OPERATION"):
        raise TypeError(f"{cls.__name__} is not the request of an operation")
    copy, lib = _given_payload(payload, version), _library.lib()
    c, owner, error = cls._C(), c_void_p(), c_void_p()  # type: ignore[attr-defined]
    c.size, operation = sizeof(c), cls.OPERATION  # type: ignore[attr-defined]
    check(
        lib.kmip_request_from_item(
            operation, copy._handle, version, byref(c), byref(owner), byref(error)
        ),
        error,
    )
    try:
        return payload_from_c(cls, c)
    finally:
        lib.kmip_owner_free(owner)


def response_to_item(response: Response, version: int) -> Item:
    """The *Response Payload* of a response, in `version`."""
    number(version, c_uint32, "version")
    operation = _operation_of(type(response))
    c, made, error, keep = response._C(), c_void_p(), c_void_p(), Keep()
    c.size = sizeof(c)
    try:
        response_to_c(response, c, keep)
        to_item = _library.lib().kmip_response_to_item
        check(to_item(operation, byref(c), version, byref(made), byref(error)), error)
    finally:
        keep.wipe()
    return Item._own(made.value, type(response).__name__)


def response_from_item(cls: type[_P], payload: Item, version: int) -> _P:
    """The response `cls` that a *Response Payload* of `version` says."""
    operation = _operation_of(cls)
    copy, lib = _given_payload(payload, version), _library.lib()
    c, error = cls._C(), c_void_p()  # type: ignore[attr-defined]
    c.size = sizeof(c)
    check(
        lib.kmip_response_from_item(operation, copy._handle, version, byref(c), byref(error)), error
    )
    try:
        return payload_from_c(cls, c)
    finally:
        lib.kmip_response_free(byref(c))


def response_from_poll(cls: type[_P], polled: Response, version: int) -> _P:
    """The answer of a *Poll*, read as the response `cls`, in `version`."""
    from .operations import PollResponse

    if not isinstance(polled, PollResponse):
        raise TypeError(f"expected a PollResponse, not {type(polled).__name__}")
    operation = _operation_of(cls)
    number(version, c_uint32, "version")
    lib = _library.lib()
    given, c, error, keep = polled._C(), cls._C(), c_void_p(), Keep()  # type: ignore[attr-defined]
    given.size, c.size = sizeof(given), sizeof(c)
    try:
        response_to_c(polled, given, keep)
        to_c_field(
            given,
            "unread_attributes",
            "items",
            polled.unread_attributes,
            keep,
            what="PollResponse.unread_attributes",
        )
        extensions = [each.to_item() for each in polled.message_extensions]
        to_c_field(
            given,
            "message_extensions",
            "items",
            extensions,
            keep,
            what="PollResponse.message_extensions",
        )
        status = lib.kmip_from_poll(byref(given), operation, version, byref(c), byref(error))
        check(status, error)
    finally:
        keep.wipe()
    try:
        return payload_from_c(cls, c, (polled.raw_ttlv, polled.raw_json, polled.raw_xml))
    finally:
        lib.kmip_response_free(byref(c))


def as_items(value: Any) -> Any:
    """`value` as a request keeps it: the item of a structure, and that of each
    structure of a list."""
    if isinstance(value, Structure):
        return value.to_item()
    if isinstance(value, (list, tuple)) and any(isinstance(each, Structure) for each in value):
        return type(value)(as_items(each) for each in value)
    return value

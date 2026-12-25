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
from typing import Any, TypeVar

from . import _ffi
from ._core import CALL_SETTINGS, Call, DataSource, HeaderFields, Id, Request, Response
from ._values import buffer, flag, number, set_field, text, wipe
from .attributes import Attributes
from .constants import DataKind, IdKind, Tag
from .item import Item

_NUMBERS: dict[str, Any] = {
    "bool": c_bool,
    "int32_t": c_int32,
    "int64_t": c_int64,
    "uint32_t": c_uint32,
}

_SECRET = frozenset({"secret", "optional_secret", "secrets"})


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
    elif kind == "texts":
        if value is not None:
            texts = [keep.text(v, what) for v in _sequence(value, what)]
            array = keep.array(c_char_p, texts)
            setattr(c, name, _list(_ffi.kmip_text_list, array, len(texts)))
    elif kind in ("attributes", "optional_attributes"):
        setattr(c, name, _handle(value, Attributes, keep, what))
    elif kind in ("attribute", "optional_attribute", "object", "structure", "optional_structure"):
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
    else:
        raise AssertionError(f"no conversion for the kind {kind}")


def check_request(request: object) -> None:
    """Raises `TypeError` if `request` is not a request of an operation."""
    if not isinstance(request, Request) or not hasattr(request, "_FIELDS"):
        raise TypeError(f"expected a request of an operation, not {type(request).__name__}")


def vendor_payload(payload: Any) -> tuple[Item, ...]:
    """The fields of the payload of an operation of a vendor, checked."""
    fields = tuple(_sequence(payload, "payload"))
    for field in fields:
        if not isinstance(field, Item):
            raise TypeError(f"payload is of Item, not {type(field).__name__}")
    return fields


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
    for name, kind in _HEADER_FIELDS:
        to_c_field(c, name, kind, getattr(fields, name), keep, what=f"HeaderFields.{name}")
    keep.alive.append(c)
    return pointer(c)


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
    for name in CALL_SETTINGS:
        set_field(c, name, getattr(call, name), f"Call.{name}")
    set_field(c, "exchange_timeout_ms", call.exchange_timeout_ms, "Call.exchange_timeout_ms")
    if call.client_correlation_value is not None:
        c.client_correlation_value = keep.text(
            call.client_correlation_value, "Call.client_correlation_value"
        )
    if call.header_fields is not None:
        c.header_fields = header_fields_to_c(call.header_fields, keep, "Call.header_fields")
    _extensions_to_c(call, c, keep)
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
    if kind == "optional_text":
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
    if kind in ("attribute", "optional_attribute", "object", "structure", "optional_structure"):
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
    raise AssertionError(f"no conversion for the kind {kind}")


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
    return cls(**values)

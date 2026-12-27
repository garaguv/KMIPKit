"""Batches: several operations in one message.

    batch = Batch(once=True)
    first = batch.activate(id)
    # The object of the previous operation of the batch.
    second = batch.get_attributes(Id.placeholder())
    results = client.send_batch(batch)
    print(len(results.get(second).attributes))

Each request added gives a receipt; the results of the batch give, for each
receipt, the response of that operation, or raise the error it had: as it
would have failed alone, or `NotPerformed` if the server did not do it
because an earlier one failed.

A batch is only a list of requests until it is sent, by a client
(`client.send_batch`) or by the asynchronous pool (`await
pool.send_batch(batch)`). `Batch(once=True)` is sent once; one without it can be
sent again, and every request of it is then performed again (a second key, a
second destruction). A request that the library cannot write is an error of
`send_batch`, before anything is sent.
"""

from __future__ import annotations

import copy
from collections.abc import Sequence
from ctypes import byref, c_size_t, c_uint32, c_void_p, sizeof, string_at
from dataclasses import dataclass, field
from typing import Any, TypeAlias, TypeVar

from . import _convert, _ffi, _library
from ._core import (
    CALL_SETTINGS,
    HeaderFields,
    Receipt,
    Request,
    Response,
    Settings,
    VendorRequest,
    _given,
)
from ._life import received, taken
from ._values import flag, number, set_field, text
from .attributes import Attributes
from .constants import Encoding, Operation
from .errors import InvalidArgument, InvalidRequest, KmipError, check, error_from
from .item import Item
from .operations import BatchOperations
from .structures import MessageExtension

_R = TypeVar("_R", bound=Response | Item)

_OPERATIONS = frozenset(Operation)

#: What was sent: the number in C and the request of each, the token of the
#: batch, and whether its payloads are kept.
_Sent: TypeAlias = "tuple[list[tuple[int, Request[Any]]], object, bool]"


def _lib() -> Any:
    return _library.lib()


class Batch(BatchOperations):
    """Requests to send in one message. Every operation is a method that adds
    its request (`batch.create(...)`) and returns its receipt; `add` adds a
    request object.

    Attributes:
        error_continuation: What the server does with the rest when an
            operation fails (`BatchErrorContinuationOption`); 0: the
            server's default.
        asynchronous: Whether the server may answer later
            (`AsynchronousIndicator`); 0: nothing is said.
        exchange_timeout_ms: The longest the exchange of the batch may
            take, in milliseconds: that of `Call`.
        client_correlation_value: The *Client Correlation Value* of the
            header of the batch: that of `Call`.
        header_fields: Other fields of the header of the batch: those of
            `Call`.
        any_order: Lets the server perform the requests in any order, and
            not in the one they were added in (the *Batch Order Option*,
            false): for requests that do not depend on one another. None of
            them may name the object of another by `Id.placeholder()`. KMIP
            2.0 and 2.1 only: in 3.0, where the field does not exist, sending
            the batch is an `InvalidRequest` and nothing is sent. From 1.4.0
            on.
        keep_payloads: Whether `BatchResults.payload` gives the payload of
            every answer of the batch, those `get` reads too. Off by default,
            as each is then kept twice: without it, only that of a request of
            `add_operation` and of an answer that could not be read. From
            1.5.0 on.
        once: Refuses to send the batch a second time, whether the first one
            worked or not: `send_batch` raises `InvalidArgument` and nothing
            is sent. One that was refused before it reached a connection (a
            request the library cannot write) can still be sent. False, the
            default: sent again, every request of it is performed again. From
            1.5.0 on.

    The settings `tag_names`, `enumeration_names`, `mask_names`,
    `extension_names`, `json_numbers`, `json_date_times`, `structure_types`,
    `xml_namespace`, `text_reading`, `unreadable_attributes`,
    `keep_unread_answer` and `identifier_check` say how the message of the
    batch is written and read where servers differ, before what the
    connection says: they are the fields of `Call` of the same names, with
    the same values; 0 says nothing, and the connection decides.
    `keep_unread_answer` keeps the start of an answer to the batch that
    cannot be read in the error `send_batch` raises
    (`KmipError.unread_answer`); it can hold secrets. With
    `identifier_check` at `IdentifierCheck.MATCH` (the default), an answer
    to a request by `Id.placeholder()` or `Id.index(n)` must name an object
    an earlier request of the batch returned.
    """

    def __init__(
        self,
        error_continuation: int = 0,
        asynchronous: int = 0,
        *,
        tag_names: int = 0,
        enumeration_names: int = 0,
        mask_names: int = 0,
        extension_names: int = 0,
        json_numbers: int = 0,
        json_date_times: int = 0,
        structure_types: int = 0,
        xml_namespace: int = 0,
        text_reading: int = 0,
        unreadable_attributes: int = 0,
        keep_unread_answer: int = 0,
        identifier_check: int = 0,
        exchange_timeout_ms: int = 0,
        client_correlation_value: str | None = None,
        header_fields: HeaderFields | None = None,
        any_order: bool = False,
        keep_payloads: bool = False,
        once: bool = False,
    ) -> None:
        self._requests: list[Request[Any]] = []
        self._ephemeral: set[int] = set()
        self._extensions: dict[int, tuple[Item, ...]] = {}
        self._message_extensions: dict[int, tuple[Item, ...]] = {}
        # Which batch it is, in its receipts and its results.
        self._token = object()
        self.error_continuation = error_continuation
        self.asynchronous = asynchronous
        self.tag_names = tag_names
        self.enumeration_names = enumeration_names
        self.mask_names = mask_names
        self.extension_names = extension_names
        self.json_numbers = json_numbers
        self.json_date_times = json_date_times
        self.structure_types = structure_types
        self.xml_namespace = xml_namespace
        self.text_reading = text_reading
        self.unreadable_attributes = unreadable_attributes
        self.keep_unread_answer = keep_unread_answer
        self.identifier_check = identifier_check
        self.exchange_timeout_ms = exchange_timeout_ms
        self.client_correlation_value = client_correlation_value
        self.header_fields = header_fields
        self.any_order = any_order
        self.keep_payloads = keep_payloads
        self.once = once
        self._sent = False

    @property
    def requests(self) -> tuple[Request[Any], ...]:
        """The requests added, in their order, which `add` alone changes."""
        return tuple(self._requests)

    @property
    def ephemeral_requests(self) -> frozenset[int]:
        """The indexes of those `ephemeral` marked."""
        return frozenset(self._ephemeral)

    def set_settings(self, settings: Settings) -> None:
        """Sets what `settings` says over the batch's own settings, in
        place; what `settings` leaves at 0 stays as it was."""
        for name, value in _given(settings).items():
            setattr(self, name, value)

    def add(self, request: Request[_R]) -> Receipt[_R]:
        """Adds a request; returns what its result is asked for with. The
        batch has a copy, `Receipt.request`: what is changed in the request
        afterwards (a field, its attributes, an item, a list) is not sent.
        Only a `bytearray` is not copied, for the program to erase it once the
        batch has been sent."""
        if not isinstance(request, Request):
            raise TypeError(f"expected a request, not {type(request).__name__}")
        return self._add(request)

    def _add(self, request: Request[_R]) -> Receipt[_R]:
        request = copy.copy(request)
        for name, value in vars(request).items():
            setattr(request, name, _taken(value))
        self._requests.append(request)
        return Receipt(len(self._requests) - 1, request, self._token)

    def add_operation(self, operation: int, payload: Sequence[Item] = ()) -> Receipt[Item]:
        """Adds a request of an operation by its number, of a vendor or of
        KMIP, with the fields of its payload, as `Client.send_operation` takes
        them. Its result is the payload of the response, an `Item`. A number
        of neither is an `InvalidRequest`; an operation the version of the
        connection does not have is one when the batch is sent, before
        anything is. From 1.4.0 on; the number of an operation of KMIP, from
        1.5.0 on."""
        if number(operation, c_uint32, "operation") >> 28 != 0x8 and operation not in _OPERATIONS:
            raise InvalidRequest(
                f"KMIPKit: 0x{operation:08X} is not an operation of KMIP, nor of a vendor, "
                "which are 0x80000000 to 0x8FFFFFFF",
                nothing_was_sent=True,
            )
        return self._add(
            VendorRequest(operation=operation, payload=_convert.vendor_payload(payload))
        )

    def ephemeral(self, receipt: Receipt[Any]) -> None:
        """Asks the server not to return the *Data* output of the request
        `receipt` was given for (*Ephemeral*): what it makes stays on the
        server, for a later request of the batch to name
        (`DataSource.output_of(Data.DECRYPT)`). So a key can be changed under encrypted
        data without the plaintext reaching the program: *Decrypt* with the
        old key, ephemeral, then *Encrypt* with the new one of the output of
        that *Decrypt*. Its response then has `data` None.

        KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as the
        *Ephemeral* enumeration *Data*. Raises `ValueError` if `receipt` is
        not of a request of this batch."""
        _of_this_batch(receipt, self._token)
        self._ephemeral.add(receipt.index)

    def extensions(self, receipt: Receipt[Any], fields: Sequence[Item]) -> None:
        """Adds fields of a vendor to the request `receipt` was given for,
        after the fields it has: what `Call.extensions` is for a request sent
        alone. No other request of the batch has them. Called again for the
        same request, it adds after those of before. Raises `ValueError` if
        `receipt` is not of a request of this batch. From 1.4.0 on."""
        _of_this_batch(receipt, self._token)
        given = _convert.vendor_payload(fields, "extensions")
        self._extensions[receipt.index] = self._extensions.get(receipt.index, ()) + _taken(given)

    def message_extensions(
        self, receipt: Receipt[Any], extensions: Sequence[MessageExtension]
    ) -> None:
        """Adds *Message Extensions* to the request `receipt` was given for:
        what `Call.message_extensions` is for a request sent alone, with the
        rules of `extensions`. From 1.5.0 on."""
        _of_this_batch(receipt, self._token)
        given = _convert.message_extensions(extensions, "message_extensions")
        before = self._message_extensions.get(receipt.index, ())
        self._message_extensions[receipt.index] = before + given

    def __len__(self) -> int:
        return len(self._requests)


def _taken(value: Any) -> Any:
    """A field of a request as it is now: a copy of what can change, but for
    the buffers, which are the program's to erase."""
    if isinstance(value, Item):
        return value.clone()
    if isinstance(value, Attributes):
        return value._clone()
    if isinstance(value, (list, tuple)):
        copies = map(_taken, value)
        return tuple(copies) if isinstance(value, tuple) else list(copies)
    return value


def _of_this_batch(receipt: Receipt[Any], token: object) -> None:
    if not isinstance(receipt, Receipt):
        raise TypeError(f"expected a Receipt, not {type(receipt).__name__}")
    if receipt._batch is not token:
        raise ValueError("the receipt is not of a request of this batch")


@dataclass(frozen=True)
class BatchResults:
    """The results of a batch that was sent: one per request, in order.

    Attributes:
        raw_ttlv: The whole response message as it arrived, if it was TTLV.
        raw_json: The same, if it was JSON.
        raw_xml: The same, if it was XML.
    """

    _results: tuple[Response | Item | KmipError, ...]
    raw_ttlv: bytes | None = field(default=None, repr=False)
    raw_json: bytes | None = field(default=None, repr=False)
    raw_xml: bytes | None = field(default=None, repr=False)
    _batch: object = field(default=None, repr=False, compare=False)
    # Of the responses that could not be read, or of all, by index.
    _payloads: dict[int, Item | KmipError] = field(default_factory=dict, repr=False, compare=False)

    def _of(self, receipt: Receipt[Any]) -> int:
        """Its index, if it is of a request that was sent."""
        _of_this_batch(receipt, self._batch)
        if receipt.index >= len(self._results):
            raise ValueError("the request was added to the batch after it was sent")
        return receipt.index

    def get(self, receipt: Receipt[_R]) -> _R:
        """The response of the request with this receipt, or the `KmipError`
        it failed with, raised. A receipt of another batch, or of a request
        added after this one was sent, is a `ValueError`, also for `error`
        and `payload`."""
        result = self._results[self._of(receipt)]
        if isinstance(result, KmipError):
            raise result
        return result  # type: ignore[return-value]

    def payload(self, receipt: Receipt[Any]) -> Item:
        """The payload of a response that `get` cannot read, as the server
        sent it: a *Response Payload* item with every field it has. Also what
        `get` gives of a request of `add_operation`. The `KmipError` of a
        request the server refused is raised, as `get` does. A response that
        was read is a `ValueError`, unless the batch was told to keep the
        payloads (`Batch.keep_payloads`). From 1.4.0 on."""
        index = self._of(receipt)
        _library.lib_since("1.4.0")
        result = self._payloads.get(index, self._results[index])
        if isinstance(result, KmipError):
            raise result
        if not isinstance(result, Item):
            raise ValueError(
                "the response of the request was read: get gives it; to have its payload too, "
                "keep_payloads=True in the Batch"
            )
        return result

    def error(self, receipt: Receipt[Any]) -> KmipError | None:
        """The error of the request with this receipt, or None if it worked."""
        result = self._results[self._of(receipt)]
        return result if isinstance(result, KmipError) else None

    def __len__(self) -> int:
        return len(self._results)


def _fill(batch: Batch, handle: int) -> _Sent:
    """Adds the requests of `batch` to the C batch `handle`."""
    c = _lib()
    if flag(batch.once, "Batch.once") and batch._sent:
        raise InvalidArgument(
            "KMIPKit: the batch was sent already, and is sent once: make another",
            nothing_was_sent=True,
        )
    receipts = []
    keep_payloads = flag(batch.keep_payloads, "Batch.keep_payloads")
    error_continuation = number(batch.error_continuation, c_uint32, "Batch.error_continuation")
    asynchronous = number(batch.asynchronous, c_uint32, "Batch.asynchronous")
    if error_continuation:
        error = c_void_p()
        check(
            c.kmip_batch_set_error_continuation(handle, error_continuation, byref(error)),
            error,
        )
    if asynchronous:
        error = c_void_p()
        check(c.kmip_batch_set_asynchronous(handle, asynchronous, byref(error)), error)
    if flag(batch.any_order, "Batch.any_order"):
        library = _library.lib_since("1.4.0")
        error = c_void_p()
        check(library.kmip_batch_set_any_order(handle, True, byref(error)), error)
    settings = {name: getattr(batch, name) for name in CALL_SETTINGS}
    settings["exchange_timeout_ms"] = batch.exchange_timeout_ms
    call = _ffi.kmip_call()
    call.size = sizeof(_ffi.kmip_call)
    for name, value in settings.items():
        set_field(call, name, value, f"Batch.{name}")
    correlation = batch.client_correlation_value
    if correlation is not None:
        # ctypes keeps the bytes while `call` lives.
        call.client_correlation_value = text(correlation, "Batch.client_correlation_value")
    header = _convert.Keep()
    if batch.header_fields is not None:
        call.header_fields = _convert.header_fields_to_c(
            batch.header_fields, header, "Batch.header_fields"
        )
    if any(settings.values()) or correlation is not None or batch.header_fields is not None:
        error = c_void_p()
        check(c.kmip_batch_set_call(handle, byref(call), byref(error)), error)
    for index, request in enumerate(batch.requests):
        keep = _convert.Keep()
        receipt = c_size_t()
        error = c_void_p()
        try:
            if isinstance(request, VendorRequest):
                status = _library.lib_since("1.4.0").kmip_batch_add_operation(
                    handle,
                    number(request.operation, c_uint32, "operation"),
                    _convert.vendor_payload_to_c(request.payload, keep),
                    byref(receipt),
                    byref(error),
                )
            else:
                c_request = _convert.request_to_c(request, keep)
                status = c.kmip_batch_add(
                    handle, request.OPERATION, byref(c_request), byref(receipt), byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)
        if index in batch._ephemeral:
            error = c_void_p()
            check(c.kmip_batch_set_ephemeral(handle, receipt.value, byref(error)), error)
        for given, release, function in (
            (batch._extensions, "1.4.0", "kmip_batch_set_extensions"),
            (batch._message_extensions, "1.5.0", "kmip_batch_set_message_extensions"),
        ):
            if not (extensions := given.get(index)):
                continue
            set_extensions = getattr(_library.lib_since(release), function)
            keep = _convert.Keep()
            error = c_void_p()
            try:
                items = keep.array(c_void_p, [keep.item(each) for each in extensions])
                status = set_extensions(handle, receipt.value, items, len(extensions), byref(error))
            finally:
                keep.wipe()
            check(status, error)
        receipts.append((receipt.value, request))
    batch._sent = True
    return receipts, batch._token, keep_payloads


def _payload(results: int, receipt: int) -> Item | KmipError:
    """The payload of an answer, as an item."""
    c = _lib()
    with received(c.kmip_item_free) as payload:
        error = c_void_p()
        status = c.kmip_batch_get_payload(results, receipt, byref(payload), byref(error))
        if status != 0:
            failed = error_from(status, error.value)
            c.kmip_error_free(error.value)
            return failed
        return Item._own(taken(payload))


def _results(results: int, sent: _Sent) -> BatchResults:
    """Everything a C `kmip_batch_results` holds, copied."""
    c = _lib()
    receipts, token, keep_payloads = sent

    def message(encoding: int) -> bytes | None:
        data = c.kmip_batch_results_raw(results, encoding)
        return string_at(data.data, data.len) if data.data else None

    # One copy of the message, which every response of it shares.
    raw = message(Encoding.TTLV), message(Encoding.JSON), message(Encoding.XML)
    assert c.kmip_batch_results_count(results) == len(receipts)
    found: list[Response | Item | KmipError] = []
    payloads: dict[int, Item | KmipError] = {}
    given = _library.has_release("1.4.0")
    for receipt, request in receipts:
        if isinstance(request, VendorRequest):
            found.append(_payload(results, receipt))
            continue
        response_class = request._RESPONSE
        c_response = response_class._C()
        c_response.size = sizeof(response_class._C)  # as its _INIT macro sets it
        error = c_void_p()
        status = c.kmip_batch_get(
            results, receipt, request.OPERATION, byref(c_response), byref(error)
        )
        if given and (status != 0 or keep_payloads):
            payloads[len(found)] = _payload(results, receipt)
        if status != 0:
            found.append(error_from(status, error.value))
            c.kmip_error_free(error.value)
            continue
        c.kmip_error_free(error.value)
        try:
            found.append(_convert.payload_from_c(response_class, c_response, raw))
        finally:
            c.kmip_response_free(byref(c_response))

    return BatchResults(tuple(found), *raw, token, payloads)


def _send(batch: Batch, handle: int | None) -> BatchResults:
    """Sends `batch` through the C batch `handle` (of a client), freeing it."""
    if not handle:
        raise ValueError("no batch could be made for the client")
    c = _lib()
    try:
        sent = _fill(batch, handle)
        results = c_void_p()
        error = c_void_p()
        try:
            check(c.kmip_batch_send(handle, byref(results), byref(error)), error)
            assert results.value is not None
            return _results(results.value, sent)
        finally:
            c.kmip_batch_results_free(results.value)
    finally:
        c.kmip_batch_free(handle)


__all__ = ["Batch", "BatchResults"]

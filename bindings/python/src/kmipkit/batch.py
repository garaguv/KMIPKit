"""Batches: several operations in one message.

    batch = Batch()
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
pool.send_batch(batch)`), so it can be sent again. A request that the
library cannot write is an error of `send_batch`, before anything is sent.
"""

from __future__ import annotations

from ctypes import byref, c_size_t, c_uint32, c_void_p, sizeof, string_at
from dataclasses import dataclass, field
from typing import Any, TypeAlias, TypeVar

from . import _convert, _ffi, _library
from ._core import CALL_SETTINGS, Receipt, Request, Response, Settings, _given
from ._values import number, set_field, text
from .constants import Encoding
from .errors import KmipError, check, error_from
from .operations import BatchOperations

_R = TypeVar("_R", bound=Response)

#: What was sent: the number in C and the request of each, and the token of the
#: batch.
_Sent: TypeAlias = "tuple[list[tuple[int, Request[Any]]], object]"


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
    ) -> None:
        self._requests: list[Request[Any]] = []
        self._ephemeral: set[int] = set()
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
        """Adds a request; returns what its result is asked for with."""
        if not isinstance(request, Request):
            raise TypeError(f"expected a request, not {type(request).__name__}")
        self._requests.append(request)
        return Receipt(len(self._requests) - 1, request, self._token)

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

    def __len__(self) -> int:
        return len(self._requests)


def _of_this_batch(receipt: Receipt[Any], token: object) -> None:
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

    _results: tuple[Response | KmipError, ...]
    raw_ttlv: bytes | None = field(default=None, repr=False)
    raw_json: bytes | None = field(default=None, repr=False)
    raw_xml: bytes | None = field(default=None, repr=False)
    _batch: object = field(default=None, repr=False, compare=False)

    def get(self, receipt: Receipt[_R]) -> _R:
        """The response of the request with this receipt, or the `KmipError`
        it failed with, raised. A receipt of another batch is a `ValueError`,
        also for `error`."""
        _of_this_batch(receipt, self._batch)
        result = self._results[receipt.index]
        if isinstance(result, KmipError):
            raise result
        return result  # type: ignore[return-value]

    def error(self, receipt: Receipt[Any]) -> KmipError | None:
        """The error of the request with this receipt, or None if it worked."""
        _of_this_batch(receipt, self._batch)
        result = self._results[receipt.index]
        return result if isinstance(result, KmipError) else None

    def __len__(self) -> int:
        return len(self._results)


def _fill(batch: Batch, handle: int) -> _Sent:
    """Adds the requests of `batch` to the C batch `handle`."""
    c = _lib()
    receipts = []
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
    if any(settings.values()) or correlation is not None:
        error = c_void_p()
        check(c.kmip_batch_set_call(handle, byref(call), byref(error)), error)
    for index, request in enumerate(batch.requests):
        keep = _convert.Keep()
        receipt = c_size_t()
        error = c_void_p()
        try:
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
        receipts.append((receipt.value, request))
    return receipts, batch._token


def _results(results: int, sent: _Sent) -> BatchResults:
    """Everything a C `kmip_batch_results` holds, copied."""
    c = _lib()
    receipts, token = sent

    def message(encoding: int) -> bytes | None:
        data = c.kmip_batch_results_raw(results, encoding)
        return string_at(data.data, data.len) if data.data else None

    # One copy of the message, which every response of it shares.
    raw = message(Encoding.TTLV), message(Encoding.JSON), message(Encoding.XML)
    assert c.kmip_batch_results_count(results) == len(receipts)
    found: list[Response | KmipError] = []
    for receipt, request in receipts:
        response_class = request._RESPONSE
        c_response = response_class._C()
        c_response.size = sizeof(response_class._C)  # as its _INIT macro sets it
        error = c_void_p()
        status = c.kmip_batch_get(
            results, receipt, request.OPERATION, byref(c_response), byref(error)
        )
        if status != 0:
            found.append(error_from(status, error.value))
            c.kmip_error_free(error.value)
            continue
        c.kmip_error_free(error.value)
        try:
            found.append(_convert.payload_from_c(response_class, c_response, raw))
        finally:
            c.kmip_response_free(byref(c_response))

    return BatchResults(tuple(found), *raw, token)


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

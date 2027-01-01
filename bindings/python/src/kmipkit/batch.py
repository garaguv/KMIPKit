"""Batches: several operations in one message.

    batch = client.batch()
    first = batch.activate(id)
    # The object of the previous operation of the batch.
    second = batch.get_attributes(Id.placeholder())
    results = batch.send()
    print(len(results.get(second).attributes))

Each request added gives a receipt; the results of the batch give, for each
receipt, the response of that operation, or raise the error it had: as it
would have failed alone, or `NotPerformed` if the server did not do it
because an earlier one failed.

A batch is made for a client (`client.batch()`, or `Batch(client, ...)` with
its options), and `batch.send()` sends it. That of the asynchronous pool is an
`AsyncBatch` (`pool.batch()`), sent with `await batch.send()`. It is sent once:
to send the same again, make another. A request that the version of KMIP of the
connection does not have, or that the library cannot write, is an error where
it is added, and the batch keeps the others.
"""

from __future__ import annotations

import weakref
from collections.abc import Sequence
from ctypes import byref, c_size_t, c_uint32, c_void_p, sizeof, string_at
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeAlias, TypeVar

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
from ._life import Life, Uncopied, received, taken
from ._values import Time, flag, kept, limit, number, set_field, text
from .constants import Encoding, Operation
from .errors import InvalidRequest, KmipError, check, error_from
from .item import Item
from .operations import BatchOperations
from .structures import MessageExtension

if TYPE_CHECKING:
    from .aio import AsyncPool, _Answer  # noqa: F401
    from .client import Client  # noqa: F401

_R = TypeVar("_R", bound=Response | Item)
_C = TypeVar("_C")

_OPERATIONS = frozenset(Operation)

#: What was sent: the number in C and the request of each, the token of the
#: batch, and whether its payloads are kept.
_Sent: TypeAlias = "tuple[list[tuple[int, Request[Any]]], object, bool]"


def _lib() -> Any:
    return _library.lib()


def _free(handle: int) -> None:
    _lib().kmip_batch_free(handle)


class _Batch(BatchOperations, Uncopied, Generic[_C]):
    """Requests to send in one message, with `send`, by the client or the pool
    it is made for, whose `batch()` is one without options.
    Every operation is a method that adds its request (`batch.create(...)`)
    and returns its receipt; `add` adds a request object.

    It is sent once: after that, adding to it and sending it again are an
    `InvalidRequest`. If the error of sending it says that nothing was sent
    (`KmipError.nothing_was_sent`: a batch with no request, a request hook that
    refused, a server that cannot be reached), it stays as it was, and can be
    sent again.

    What the attributes below say is read when the batch is sent, but for
    `values_as_given`.

    Attributes:
        error_continuation: What the server does with the rest when an
            operation fails (`BatchErrorContinuationOption`); 0: the
            server's default.
        asynchronous: Whether the server may answer later
            (`AsynchronousIndicator`); 0: nothing is said.
        exchange_timeout: The longest the exchange of the batch may take:
            that of `Call`.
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
        values_as_given: Send the values of enumerations as the numbers
            given, in the requests added after it is set, without checking
            that the version of KMIP in use defines them, as
            `Call.values_as_given` does. Once one was added with it, it is so
            for the rest of the batch. From 1.5.0 on.

    The settings `tag_names`, `enumeration_names`, `mask_names`,
    `extension_names`, `json_numbers`, `json_date_times`, `structure_types`,
    `xml_namespace`, `text_reading`, `unreadable_attributes`,
    `keep_unread_answer` and `identifier_check` say how the message of the
    batch is written and read where servers differ, before what the
    connection says: they are the fields of `Call` of the same names, with
    the same values; 0, or None for `keep_unread_answer`, says nothing, and
    the connection decides.
    `keep_unread_answer` keeps the start of an answer to the batch that
    cannot be read in the error `send` raises
    (`KmipError.unread_answer`); it can hold secrets. With
    `identifier_check` at `IdentifierCheck.MATCH` (the default), an answer
    to a request by `Id.placeholder()` or `Id.index(n)` must name an object
    an earlier request of the batch returned.
    """

    #: What makes one in C, in what it is made for, and what that is.
    _MADE_BY: ClassVar[tuple[str, str]]

    def __init__(
        self,
        client: _C,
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
        keep_unread_answer: int | None = None,
        identifier_check: int = 0,
        exchange_timeout: Time | None = None,
        client_correlation_value: str | None = None,
        header_fields: HeaderFields | None = None,
        any_order: bool = False,
        keep_payloads: bool = False,
        values_as_given: bool = False,
    ) -> None:
        maker, expected = self._MADE_BY
        make = getattr(client, maker, None)
        if make is None:
            raise TypeError(f"expected {expected}, not {type(client).__name__}")
        handle = make()
        if not handle:
            raise ValueError("no batch could be made for the client")
        self._life = Life(handle, _free, "batch", one_at_a_time=True)
        weakref.finalize(self, self._life.finalize)
        self._client = client
        # What C gave for each request, and the request.
        self._receipts: list[tuple[int, Request[Any]]] = []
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
        self.exchange_timeout = exchange_timeout
        self.client_correlation_value = client_correlation_value
        self.header_fields = header_fields
        self.any_order = any_order
        self.keep_payloads = keep_payloads
        self.values_as_given = values_as_given
        # As `Call._send_once`, of the whole message.
        self._send_once = False
        self._made = True

    if not TYPE_CHECKING:  # with it, mypy would take any name

        def __setattr__(self, name: str, value: object) -> None:
            # Nothing would read another name, and what it asked for would be lost. A
            # class of the program may have names of its own.
            its = name in self.__dict__ or hasattr(type(self), name)
            its = its or not type(self).__module__.startswith("kmipkit.")
            if "_made" in self.__dict__ and not its:
                raise AttributeError(f"a {type(self).__name__} has no attribute {name!r} to set")
            super().__setattr__(name, value)

    @property
    def requests(self) -> tuple[Request[Any], ...]:
        """The requests added, in their order, which `add` alone changes."""
        return tuple(request for _, request in self._receipts)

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
        """Adds a request, as it is now; returns what its result is asked for
        with. One that the version of KMIP of the connection does not have is
        an `InvalidRequest`, and one that cannot be written an error too: the
        batch then keeps the others. What is changed in the request afterwards
        is not sent, and a `bytearray` of it can be erased at once."""
        _convert.check_request(request)
        return self._add(request)

    def _add(self, request: Request[_R]) -> Receipt[_R]:
        c = _lib()
        keep = _convert.Keep()
        receipt = c_size_t()
        error = c_void_p()
        with self._life.call() as handle:
            if flag(self.values_as_given, "Batch.values_as_given"):
                call = _ffi.kmip_call()
                call.size = sizeof(_ffi.kmip_call)
                set_field(call, "values_as_given", True, "Batch.values_as_given")
                check(c.kmip_batch_set_call(handle, byref(call), byref(error)), error)
            try:
                if isinstance(request, VendorRequest):
                    status = _library.lib().kmip_batch_add_operation(
                        handle,
                        request.operation,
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
            self._receipts.append((receipt.value, request))
            return Receipt(len(self._receipts) - 1, request, self._token)

    def add_operation(self, operation: int, payload: Sequence[Item] = ()) -> Receipt[Item]:
        """Adds a request of an operation by its number, of a vendor or of
        KMIP, with the fields of its payload, as `Client.send_operation` takes
        them. Its result is the payload of the response, an `Item`. A number
        of neither, or of an operation the version of the connection does not
        have, is an `InvalidRequest`, as in `add`. From 1.4.0 on; the number
        of an operation of KMIP, from 1.5.0 on."""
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
        given = self._given(receipt)
        error = c_void_p()
        with self._life.call() as handle:
            check(_lib().kmip_batch_set_ephemeral(handle, given, byref(error)), error)
        self._ephemeral.add(receipt.index)

    def extensions(self, receipt: Receipt[Any], fields: Sequence[Item]) -> None:
        """Adds fields of a vendor to the request `receipt` was given for,
        after the fields it has: what `Call.extensions` is for a request sent
        alone. No other request of the batch has them. Called again for the
        same request, it adds after those of before. Raises `ValueError` if
        `receipt` is not of a request of this batch. From 1.4.0 on."""
        given = self._given(receipt)
        items = _convert.vendor_payload(fields, "extensions")
        library = _library.lib()
        keep = _convert.Keep()
        error = c_void_p()
        with self._life.call() as handle:
            try:
                array = keep.array(c_void_p, [keep.item(each) for each in items])
                status = library.kmip_batch_set_extensions(
                    handle, given, array, len(items), byref(error)
                )
            finally:
                keep.wipe()
        check(status, error)

    def message_extensions(
        self, receipt: Receipt[Any], extensions: Sequence[MessageExtension]
    ) -> None:
        """Adds *Message Extensions* to the request `receipt` was given for:
        what `Call.message_extensions` is for a request sent alone, with the
        rules of `extensions`. From 1.5.0 on."""
        given = self._given(receipt)
        items = _convert.message_extensions(extensions, "message_extensions")
        keep = _convert.Keep()
        error = c_void_p()
        with self._life.call() as handle:
            try:
                array = keep.array(c_void_p, [keep.item(each) for each in items])
                status = _lib().kmip_batch_set_message_extensions(
                    handle, given, array, len(items), byref(error)
                )
            finally:
                keep.wipe()
        check(status, error)

    def _given(self, receipt: Receipt[Any]) -> int:
        """What C gave for the request of `receipt`, if it is of this batch."""
        _of_this_batch(receipt, self._token)
        return self._receipts[receipt.index][0]

    def _to_send(self) -> _Sent:
        """What reads the results of the batch, about to be sent."""
        return self._receipts, self._token, flag(self.keep_payloads, "Batch.keep_payloads")

    def __len__(self) -> int:
        return len(self._receipts)


class Batch(_Batch["Client"]):
    __doc__ = _Batch.__doc__

    _MADE_BY = ("_new_batch", "a Client (the batch of an AsyncPool is an AsyncBatch)")

    def send(self) -> BatchResults:
        """Sends the requests in one message and waits for the answer. Each
        result is read from what this returns."""
        c = _lib()
        with self._client._life.call(), self._life.call() as handle:
            sent = self._to_send()
            _write_options(self, handle)
            results = c_void_p()
            error = c_void_p()
            try:
                check(c.kmip_batch_send(handle, byref(results), byref(error)), error)
                assert results.value is not None
                return _results(results.value, sent)
            finally:
                c.kmip_batch_results_free(results.value)


class AsyncBatch(_Batch["AsyncPool"]):
    __doc__ = _Batch.__doc__

    _MADE_BY = ("_new_async_batch", "an AsyncPool (the batch of a Client is a Batch)")

    async def send(self) -> BatchResults:
        """Sends the requests in one message without blocking and waits for
        the answer. Each result is read from what this returns."""
        from .aio import _waited

        results: BatchResults = await _waited(self._answer())
        return results

    def _answer(self) -> _Answer:
        from .aio import _BATCH_COMPLETION

        c = _lib()
        with self._life.call() as handle:
            _write_options(self, handle)
            return self._client._submit(
                self._to_send(),
                lambda pool, ticket, error: c.kmip_async_batch_send(
                    pool, handle, _BATCH_COMPLETION, ticket, error
                ),
            )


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
        """Its index, if it is of this batch."""
        _of_this_batch(receipt, self._batch)
        return receipt.index

    def get(self, receipt: Receipt[_R]) -> _R:
        """The response of the request with this receipt, or the `KmipError`
        it failed with, raised. A receipt of another batch is a
        `ValueError`, also for `error` and `payload`."""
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


def _write_options(batch: _Batch[Any], handle: int) -> None:
    """Tells the C batch `handle`, that of `batch`, what its attributes say."""
    c = _library.lib()
    error_continuation = number(batch.error_continuation, c_uint32, "Batch.error_continuation")
    asynchronous = number(batch.asynchronous, c_uint32, "Batch.asynchronous")
    # What an attempt that sent nothing said, and the batch no longer does.
    error = c_void_p()
    check(c.kmip_batch_clear_settings(handle, byref(error)), error)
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
        error = c_void_p()
        check(c.kmip_batch_set_any_order(handle, True, byref(error)), error)
    settings = {name: getattr(batch, name) for name in CALL_SETTINGS}
    settings["keep_unread_answer"] = kept(batch.keep_unread_answer, "Batch.keep_unread_answer")
    settings["exchange_timeout_ms"] = limit(batch.exchange_timeout, "Batch.exchange_timeout")
    call = _ffi.kmip_call()
    call.size = sizeof(_ffi.kmip_call)
    for name, value in settings.items():
        set_field(call, name, value, f"Batch.{name}")
    settings["send_once"] = call.send_once = batch._send_once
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
        if status != 0 or keep_payloads:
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


__all__ = ["AsyncBatch", "Batch", "BatchResults"]

"""Encrypted columns for SQLAlchemy 2: install `kmipkit[sqlalchemy]`
(docs/python/field-encryption.md). From 1.2.0 on.

A column of these types is sealed with an `Envelope` when it is written and
opened when it is read; `None` is stored as NULL::

    iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))

`fingerprint_of` fills the column a value is looked for by
(docs/blind-index.md). From 1.3.0 on.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any, NoReturn, TypeVar
from weakref import WeakSet

from sqlalchemy import LargeBinary, Text, event
from sqlalchemy.engine import Dialect, Engine, ExceptionContext
from sqlalchemy.engine.interfaces import ExecuteStyle
from sqlalchemy.exc import DontWrapMixin, StatementError
from sqlalchemy.orm import QueryableAttribute
from sqlalchemy.types import TypeDecorator, TypeEngine

from .blind_index import BlindIndex
from .client import Pool
from .envelope import Envelope
from .errors import KmipError

__all__ = ["EncryptedBytes", "EncryptedString", "fingerprint_of"]

# SQLAlchemy puts an error raised while it binds the parameters in a
# StatementError, whose text has them as the program gave them: the clear
# values. With this mixin, which is its way to say so, it raises the error as
# it is.
if not issubclass(KmipError, DontWrapMixin):  # the module may be loaded again
    KmipError.__bases__ = (*KmipError.__bases__, DontWrapMixin)


def _as_given(context: ExceptionContext) -> bool:
    """Whether the parameters of an error are those the program gave: it came
    before the statement was sent, as when another column refuses its value.
    Later, they are as they were sent: sealed."""
    execution = context.execution_context
    if execution is None:
        return True
    if execution.execute_style is ExecuteStyle.INSERTMANYVALUES:  # those of a part of the rows
        return False
    sent = execution.parameters
    return context.parameters is not sent and context.parameters is not sent[0]


def _hide_what_was_not_sealed(context: ExceptionContext) -> None:
    """Takes out of an error the parameters that were not sealed."""
    error = context.sqlalchemy_exception
    if (
        context.dialect in _dialects
        and isinstance(error, StatementError)
        and error.params
        and _as_given(context)
    ):
        error.params = None
        error.add_detail("without its parameters, which were not sealed yet")


# If the module is loaded again, both stay: a statement that an engine already compiled does not
# ask for the type of its columns, and so would not note its dialect again.
if "_dialects" not in globals():
    # Each engine has its dialect: those of the engines with a column of these types.
    _dialects: WeakSet[Dialect] = WeakSet()
    event.listen(Engine, "handle_error", _hide_what_was_not_sealed, insert=True)


_T = TypeVar("_T")


class _ValueRefused(DontWrapMixin, ValueError):
    """A value that is not sealed or opened for a reason that is not of
    KMIPKit: its type, its characters, the pool closed."""


def _without_values(context: str, convert: Callable[[], _T]) -> _T:
    """`convert()`, with no value of the column in what it raises."""
    try:
        return convert()
    except KmipError:
        raise
    except UnicodeError:
        # Its text has a character of the value and where it is.
        why = f"{context}: the value is not valid Unicode text"
    except Exception as error:  # noqa: BLE001
        why = f"{context}: {type(error).__name__}: {error}"
    # Out of the `except`, so that the error is not kept as the context: one
    # of Unicode carries the whole value.
    raise _ValueRefused(why)


def _no_literal(context: str) -> NoReturn:
    """SQLAlchemy would write the clear value in the text of the statement: a
    literal does not go through `process_bind_param`."""
    raise _ValueRefused(
        f"{context}: a value of an encrypted column is not written in the text of a "
        "statement: send it as a parameter, without literal_binds"
    )


class EncryptedBytes(TypeDecorator[bytes]):
    """Bytes sealed in a binary column. `context` says where the value
    lives, such as `customers.photo`: a value copied to a column of another
    context does not open there (`Integrity`). Each value takes a client from
    `pool`; the envelope and the pool are the program's to close, once
    nothing uses the column."""

    impl = LargeBinary
    # The envelope, the pool and the context are part of the key of the
    # statement cache: SQLAlchemy reads them by the names of __init__.
    cache_ok = True

    def __init__(self, envelope: Envelope, pool: Pool, context: str) -> None:
        """The type of one column."""
        super().__init__()
        self.envelope = envelope
        self.pool = pool
        self.context = context

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        """Notes whose errors are to hide what was not sealed."""
        _dialects.add(dialect)
        return super().load_dialect_impl(dialect)

    def process_bind_param(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        """Seals the value."""
        if value is None:
            return None
        return _without_values(self.context, lambda: self._seal(value))

    def _seal(self, value: bytes) -> bytes:
        with self.pool.acquire() as client:
            return self.envelope.seal(client, value, self.context.encode())

    def literal_processor(self, dialect: Dialect) -> NoReturn:
        """Refuses a statement compiled with `literal_binds`."""
        _no_literal(self.context)

    def process_result_value(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        """Opens the column."""
        if value is None:
            return None
        with self.pool.acquire() as client:
            opened = self.envelope.open(client, value, self.context.encode())
        try:
            return bytes(opened)
        finally:
            opened[:] = bytes(len(opened))


class EncryptedString(TypeDecorator[str]):
    """A text sealed in a text column, in base64. Its parameters are those
    of `EncryptedBytes`."""

    impl = Text
    cache_ok = True

    def __init__(self, envelope: Envelope, pool: Pool, context: str) -> None:
        """The type of one column."""
        super().__init__()
        self.envelope = envelope
        self.pool = pool
        self.context = context

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        """Notes whose errors are to hide what was not sealed."""
        _dialects.add(dialect)
        return super().load_dialect_impl(dialect)

    def process_bind_param(self, value: str | None, dialect: Dialect) -> str | None:
        """Seals the value."""
        if value is None:
            return None
        return _without_values(self.context, lambda: self._seal(value))

    def _seal(self, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"the value is str, not {type(value).__name__}")
        data = value.encode()
        with self.pool.acquire() as client:
            sealed = self.envelope.seal(client, data, self.context.encode())
        return base64.b64encode(sealed).decode()

    def literal_processor(self, dialect: Dialect) -> NoReturn:
        """Refuses a statement compiled with `literal_binds`."""
        _no_literal(self.context)

    def process_result_value(self, value: str | None, dialect: Dialect) -> str | None:
        """Opens the column."""
        if value is None:
            return None
        with self.pool.acquire() as client:
            opened = self.envelope.open(
                client, base64.b64decode(value, validate=True), self.context.encode()
            )
        try:
            return _without_values(self.context, opened.decode)
        finally:
            opened[:] = bytes(len(opened))


def fingerprint_of(
    column: QueryableAttribute[Any], fingerprint: QueryableAttribute[Any], index: BlindIndex
) -> None:
    """Each time `column` of an object is set, sets `fingerprint` to the
    fingerprint of its value, or to `None` for `None`. `fingerprint` is a
    column of `String(64)`, and `index` the index of `column`. Call it once,
    after the class is declared::

        fingerprint_of(Customer.iban, Customer.iban_fingerprint, ibans)
        select(Customer).where(Customer.iban_fingerprint == ibans.fingerprint(iban))

    What does not set the attribute of an object, as a `Table` of SQLAlchemy
    Core or an `insert` or `update` of many rows, gives both columns itself.
    """

    def fill(target: Any, value: Any, _old: Any, _initiator: Any) -> None:
        setattr(target, fingerprint.key, index.fingerprint(value))

    event.listen(column, "set", fill, propagate=True)

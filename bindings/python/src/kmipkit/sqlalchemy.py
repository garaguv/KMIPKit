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
from typing import Any

from sqlalchemy import LargeBinary, Text, event
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import QueryableAttribute
from sqlalchemy.types import TypeDecorator

from .blind_index import BlindIndex
from .client import Pool
from .envelope import Envelope

__all__ = ["EncryptedBytes", "EncryptedString", "fingerprint_of"]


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

    def process_bind_param(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        """Seals the value."""
        if value is None:
            return None
        with self.pool.get() as client:
            return self.envelope.seal(client, value, self.context.encode())

    def process_result_value(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        """Opens the column."""
        if value is None:
            return None
        with self.pool.get() as client:
            return bytes(self.envelope.open(client, value, self.context.encode()))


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

    def process_bind_param(self, value: str | None, dialect: Dialect) -> str | None:
        """Seals the value."""
        if value is None:
            return None
        with self.pool.get() as client:
            sealed = self.envelope.seal(client, value.encode(), self.context.encode())
        return base64.b64encode(sealed).decode()

    def process_result_value(self, value: str | None, dialect: Dialect) -> str | None:
        """Opens the column."""
        if value is None:
            return None
        with self.pool.get() as client:
            opened = self.envelope.open(
                client, base64.b64decode(value, validate=True), self.context.encode()
            )
        return opened.decode()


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

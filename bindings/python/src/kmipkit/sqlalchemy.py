"""Encrypted columns for SQLAlchemy 2: install `kmipkit[sqlalchemy]`
(docs/python/field-encryption.md). From 1.2.0 on.

A column of these types is sealed with an `Envelope` when it is written and
opened when it is read; `None` is stored as NULL::

    iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))
"""

from __future__ import annotations

import base64

from sqlalchemy import LargeBinary, Text
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator

from .client import Pool
from .envelope import Envelope

__all__ = ["EncryptedBytes", "EncryptedString"]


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

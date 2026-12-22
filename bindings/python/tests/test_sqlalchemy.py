"""Encrypted columns through SQLAlchemy (docs/field-encryption.md), on
SQLite in memory."""

from __future__ import annotations

import base64
import pickle
import socket
import traceback
from typing import Any

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import Column, Integer, MetaData, Table, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from kmipkit import ConnectionFailure, Envelope, Integrity, Pool, ServerError
from kmipkit.sqlalchemy import EncryptedBytes, EncryptedString

from .conftest import Servers
from .test_docs import environment, run
from .test_envelope import ACME, kms_key, options

IBAN = "ES91 2100 0418 4502 0005 1332"


def test_sealed_on_write_opened_on_read(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool:
        with pool.get() as client:
            key = kms_key(client)
        with Envelope(key) as envelope:

            class Base(DeclarativeBase):
                pass

            class Customer(Base):
                __tablename__ = "customers"
                id: Mapped[int] = mapped_column(primary_key=True)
                iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))
                note: Mapped[str | None] = mapped_column(
                    EncryptedString(envelope, pool, "customers.note")
                )
                photo: Mapped[bytes | None] = mapped_column(
                    EncryptedBytes(envelope, pool, "customers.photo")
                )

            engine = create_engine("sqlite://", poolclass=StaticPool)
            Base.metadata.create_all(engine)
            with Session(engine) as session, session.begin():
                session.add(Customer(id=1, iban=IBAN, photo=b"\x00\x01"))

            with Session(engine) as session:
                stored = session.execute(text("select iban, note, photo from customers")).one()
                assert Envelope.info(base64.b64decode(stored.iban)).plaintext_size == len(IBAN)
                assert stored.note is None
                assert Envelope.info(stored.photo).plaintext_size == 2
                customer = session.scalars(select(Customer)).one()
                assert (customer.iban, customer.note) == (IBAN, None)
                assert customer.photo == b"\x00\x01"
                # No row is found by a sealed value: each sealing is different.
                assert session.scalars(select(Customer).where(Customer.iban == IBAN)).all() == []

            # A value copied to another column does not open there.
            with Session(engine) as session:
                session.execute(text("update customers set note = iban"))
                with pytest.raises(Integrity):
                    session.scalars(select(Customer)).one()
            engine.dispose()


def shown(error: BaseException) -> str:
    """All that a log may write of an exception and of those behind it."""
    text = "".join(traceback.format_exception(error))
    behind: list[BaseException | None] = [error]
    seen: set[int] = set()
    while behind:
        one = behind.pop()
        if one is not None and id(one) not in seen:
            seen.add(id(one))
            text += f"{one} {one!r} {one.args!r} {vars(one)!r}"
            behind += [one.__cause__, one.__context__]
    return text


def test_a_failure_to_seal_does_not_show_the_values(servers: Servers) -> None:
    with socket.socket() as unused:
        unused.bind(("localhost", 0))
        nowhere = options(servers)
        nowhere.port = unused.getsockname()[1]
    with (
        Pool(nowhere, 1) as down,
        Pool(options(servers), 1) as up,
        Envelope("no-such-key") as envelope,
    ):
        for pool, kind in ((down, ConnectionFailure), (up, ServerError)):
            table = Table(
                "customers",
                MetaData(),
                Column("id", Integer, primary_key=True),
                Column("iban", EncryptedString(envelope, pool, "customers.iban")),
                Column("photo", EncryptedBytes(envelope, pool, "customers.photo")),
            )
            engine = create_engine("sqlite://", poolclass=StaticPool)
            table.metadata.create_all(engine)
            row = {"iban": IBAN, "photo": b"ES91 in bytes"}
            statements: list[tuple[Any, Any]] = [
                (table.insert(), row),
                (table.insert(), [row | {"id": 1}, row | {"id": 2}]),
                (table.insert().values([row, row]), None),
                (table.update().where(table.c.id == 1), row),
                (select(table).where(table.c.iban == IBAN), None),
                (select(table).where(table.c.iban.in_([IBAN, IBAN])), None),
            ]
            for statement, parameters in statements:
                with engine.connect() as connection, pytest.raises(kind) as raised:
                    connection.execute(statement, parameters)
                assert "ES91" not in shown(raised.value), statement
                again = pickle.loads(pickle.dumps(raised.value))
                assert type(again) is kind and str(again) == str(raised.value)
            engine.dispose()


@pytest.mark.parametrize("value", [IBAN + "\ud800", IBAN.encode()])
def test_a_value_that_is_not_text_is_refused_without_showing_it(
    servers: Servers, value: object
) -> None:
    with Pool(options(servers), 1) as pool, Envelope("no-such-key") as envelope:
        iban: Column[str] = Column("iban", EncryptedString(envelope, pool, "customers.iban"))
        table = Table("customers", MetaData(), iban)
        engine = create_engine("sqlite://")
        with engine.connect() as connection, pytest.raises(ValueError, match="iban") as raised:
            connection.execute(table.insert(), {"iban": value})
        assert "ES91" not in shown(raised.value)
        engine.dispose()


def test_the_example(servers: Servers) -> None:
    printed = run(
        ["examples/field_encryption.py"],
        environment(servers.ca.parent, servers.identity_ports[ACME]),
    )
    assert f"read: {IBAN}" in printed
    assert "stored: ES91" not in printed

"""Encrypted columns through SQLAlchemy (docs/field-encryption.md), on
SQLite in memory."""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import Column, MetaData, Table, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from kmipkit import Envelope, Integrity, Pool, ServerError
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


def test_a_column_uses_the_data_keys_its_envelope_keeps(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool:
        with pool.get() as client:
            key = kms_key(client)
        with Envelope(key) as envelope:
            envelope.reuse_data_key(100, 3600).cache_data_keys(100, 3600)
            engine = create_engine("sqlite://", poolclass=StaticPool)
            table = Table(
                "customers", MetaData(), Column("iban", EncryptedString(envelope, pool, "c.iban"))
            )
            table.create(engine)
            with engine.begin() as connection:
                connection.execute(table.insert(), [{"iban": IBAN}, {"iban": "another"}])
                assert connection.scalars(select(table.c.iban)).all() == [IBAN, "another"]
                # The rows share a data key, which is still here when the KMS key is not.
                with pool.get() as client:
                    client.destroy(key)
                assert connection.scalars(select(table.c.iban)).all() == [IBAN, "another"]
                envelope.clear_data_keys()
                with pytest.raises(ServerError):
                    connection.scalars(select(table.c.iban)).all()
            engine.dispose()


def test_the_example(servers: Servers) -> None:
    printed = run(
        ["examples/field_encryption.py"],
        environment(servers.ca.parent, servers.identity_ports[ACME]),
    )
    assert f"read: {IBAN}" in printed
    assert "stored: ES91" not in printed

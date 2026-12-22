"""Encrypted columns through SQLAlchemy (docs/field-encryption.md), on
SQLite in memory."""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import Column, MetaData, String, Table, create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from kmipkit import BlindIndex, Envelope, Integrity, Pool, ServerError
from kmipkit.sqlalchemy import EncryptedBytes, EncryptedString, fingerprint_of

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
    assert f"found: {IBAN.replace(' ', '')}" in printed
    assert "stored: ES91" not in printed


def test_a_row_is_found_by_the_value_of_an_encrypted_column(servers: Servers) -> None:
    iban = IBAN.replace(" ", "")
    with Pool(options(servers), 1) as pool:
        with pool.get() as client:
            envelope = Envelope(kms_key(client))
            key, next_key = (BlindIndex.new_key(envelope, client) for _ in range(2))
            ibans = BlindIndex(envelope, client, key, b"customers.iban")
            payers = BlindIndex(envelope, client, key, b"customers.payer")
            next_ibans = BlindIndex(envelope, client, next_key, b"customers.iban")

        class Base(DeclarativeBase):
            pass

        class Customer(Base):
            __tablename__ = "customers"
            id: Mapped[int] = mapped_column(primary_key=True)
            iban: Mapped[str | None] = mapped_column(
                EncryptedString(envelope, pool, "customers.iban")
            )
            iban_fingerprint: Mapped[str | None] = mapped_column(String(64), unique=True)
            iban_fingerprint_2: Mapped[str | None] = mapped_column(String(64), unique=True)
            payer: Mapped[str | None] = mapped_column(
                EncryptedString(envelope, pool, "customers.payer")
            )
            payer_fingerprint: Mapped[str | None] = mapped_column(String(64))

        fingerprint_of(Customer.iban, Customer.iban_fingerprint, ibans)
        fingerprint_of(Customer.payer, Customer.payer_fingerprint, payers)

        engine = create_engine("sqlite://", poolclass=StaticPool)
        Base.metadata.create_all(engine)

        def found(value: str) -> list[int]:
            with Session(engine) as session:
                query = select(Customer.id).where(
                    Customer.iban_fingerprint == ibans.fingerprint(value)
                )
                return list(session.scalars(query))

        with Session(engine) as session, session.begin():
            session.add(Customer(id=1, iban=iban, payer=iban))
            session.add(Customer(id=2, iban="another", payer=None))
            session.add_all([Customer(id=3, iban=None), Customer(id=4)])
        assert (found(iban), found("another"), found(iban.lower())) == ([1], [2], [])

        # NULL stays NULL, two columns do not match, and no column shows the value.
        with engine.connect() as database:
            rows = database.execute(text("select * from customers order by id")).all()
        assert [row.iban_fingerprint is None for row in rows] == [False, False, True, True]
        assert rows[1].payer_fingerprint is None
        assert rows[0].iban_fingerprint != rows[0].payer_fingerprint
        assert not any(iban in str(value) for row in rows for value in row)

        # A value changed, a value read and written back, and a unique index.
        with Session(engine) as session, session.begin():
            changed = session.get_one(Customer, 2)
            changed.iban = "changed"
            session.get_one(Customer, 1).payer = "someone"
        assert (found("another"), found("changed"), found(iban)) == ([], [2], [1])
        with Session(engine) as session, pytest.raises(IntegrityError):
            session.add(Customer(id=5, iban=iban))
            session.commit()

        # Another key: both columns are written, then the old rows are walked.
        fingerprint_of(Customer.iban, Customer.iban_fingerprint_2, next_ibans)
        with Session(engine) as session, session.begin():
            session.add(Customer(id=6, iban="new"))
            for customer in session.scalars(select(Customer).where(Customer.iban.is_not(None))):
                customer.iban_fingerprint_2 = next_ibans.fingerprint(customer.iban)
        with Session(engine) as session:
            for value, expected in ((iban, 1), ("changed", 2), ("new", 6)):
                query = select(Customer.id).where(
                    Customer.iban_fingerprint_2 == next_ibans.fingerprint(value)
                )
                assert session.scalars(query).all() == [expected]
        engine.dispose()
        for each in (ibans, payers, next_ibans, envelope):
            each.close()

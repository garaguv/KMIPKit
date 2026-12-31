"""Encrypted columns through SQLAlchemy (docs/field-encryption.md), on
SQLite in memory."""

from __future__ import annotations

import base64
import importlib
import pickle
import sqlite3
import traceback
from typing import Any

import pytest

pytest.importorskip("sqlalchemy")

from sqlalchemy import (
    Column,
    Enum,
    Integer,
    MetaData,
    String,
    Table,
    bindparam,
    create_engine,
    select,
    text,
)
from sqlalchemy.engine.default import DefaultExecutionContext
from sqlalchemy.engine.interfaces import BindTyping
from sqlalchemy.exc import IntegrityError, OperationalError, StatementError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

import kmipkit.sqlalchemy
from kmipkit import (
    BlindIndex,
    ConnectionFailure,
    Envelope,
    Integrity,
    Pool,
    RevocationReason,
    ServerError,
)
from kmipkit.constants import RevocationReasonCode
from kmipkit.sqlalchemy import EncryptedBytes, EncryptedString, fingerprint_of

from .conftest import Servers
from .test_docs import environment, run
from .test_envelope import ACME, kms_key, options

IBAN = "ES91 2100 0418 4502 0005 1332"


def test_sealed_on_write_opened_on_read(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool:
        with pool.acquire() as client:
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
        with pool.acquire() as client:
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
                reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)
                with pool.acquire() as client:
                    client.retire(key, reason.to_item())
                assert connection.scalars(select(table.c.iban)).all() == [IBAN, "another"]
                envelope.clear_data_keys()
                with pytest.raises(ServerError):
                    connection.scalars(select(table.c.iban)).all()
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
    nowhere = options(servers)
    nowhere.port = 1  # Nobody listens there.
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


def test_an_error_of_another_column_does_not_show_the_values(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Pool(options(servers), 1) as pool:
        with pool.acquire() as client:
            key = kms_key(client)
        with Envelope(key) as envelope:
            table = Table(
                "customers",
                MetaData(),
                Column("id", Integer, primary_key=True),
                Column("iban", EncryptedString(envelope, pool, "customers.iban")),
                Column("photo", EncryptedBytes(envelope, pool, "customers.photo")),
                Column("kind", Enum("person", "company", validate_strings=True)),
            )
            engine = create_engine("sqlite://", poolclass=StaticPool)
            table.metadata.create_all(engine)
            row = {"id": 1, "iban": IBAN, "photo": b"ES91 in bytes", "kind": "person"}
            bad = row | {"kind": "neither"}
            by_iban = select(table).where(table.c.iban == IBAN)
            statements: list[tuple[Any, Any]] = [
                (table.insert(), bad),
                (table.insert(), [row, bad]),
                (table.insert().values([row, bad]), None),
                (table.update().where(table.c.id == 1), bad),
                (by_iban.where(table.c.kind == "neither"), None),
                # A parameter that is missing.
                (by_iban.where(table.c.id == bindparam("missing")), None),
            ]
            for statement, parameters in statements:
                with engine.connect() as connection, pytest.raises(StatementError) as raised:
                    connection.execute(statement, parameters)
                assert "ES91" not in shown(raised.value), statement
                said = str(raised.value)
                assert "customers" in said and "[parameters" not in said
                assert parameters is None or "without its parameters" in said

            # What the database refuses has them as they were sent.
            with engine.begin() as connection:
                connection.execute(table.insert(), row)
            several = table.insert().returning(table.c.id)
            for statement, parameters in ((table.insert(), row), (several, [row, row])):
                with engine.connect() as connection, pytest.raises(IntegrityError) as refused:
                    connection.execute(statement, parameters)
                assert "'person'" in str(refused.value) and "ES91" not in shown(refused.value)

            # A driver that is told the types first, and fails there.
            def lost(*_: object) -> None:
                raise sqlite3.OperationalError("not connected")

            monkeypatch.setattr(engine.dialect, "bind_typing", BindTyping.SETINPUTSIZES)
            monkeypatch.setattr(engine.dialect, "do_set_input_sizes", lost)
            monkeypatch.setattr(
                DefaultExecutionContext,
                "_prepare_set_input_sizes",
                lambda _: [("iban", None, None)],
            )
            with engine.connect() as connection, pytest.raises(OperationalError) as early:
                connection.execute(table.insert(), row)
            assert "ES91" not in shown(early.value)
            engine.dispose()

    # Another engine of the program is as always.
    other = create_engine("sqlite://", poolclass=StaticPool)
    plain = Table(
        "plain", MetaData(), Column("kind", Enum("person", "company", validate_strings=True))
    )
    with other.connect() as connection, pytest.raises(StatementError, match="parameters: "):
        connection.execute(plain.insert(), {"kind": "neither"})
    other.dispose()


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
        assert "position" not in shown(raised.value) and "d800" not in shown(raised.value)
        engine.dispose()


def test_a_value_is_never_written_in_the_text_of_a_statement(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool, Envelope("no-such-key") as envelope:
        table = Table(
            "customers",
            MetaData(),
            Column("iban", EncryptedString(envelope, pool, "customers.iban")),
            Column("photo", EncryptedBytes(envelope, pool, "customers.photo")),
        )
        for statement in (
            table.insert().values(iban=IBAN),
            table.insert().values(photo=IBAN.encode()),
            select(table).where(table.c.iban == IBAN),
        ):
            with pytest.raises(ValueError, match="literal_binds") as raised:
                statement.compile(compile_kwargs={"literal_binds": True})
            assert "ES91" not in shown(raised.value)
        # What has no value of the column is written as always.
        assert "NULL" in str(
            table.insert().values(iban=None).compile(compile_kwargs={"literal_binds": True})
        )


def test_the_module_can_be_loaded_again(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool:
        with pool.acquire() as client:
            key = kms_key(client)
        with Envelope(key) as envelope:
            table = Table(
                "customers",
                MetaData(),
                Column("iban", EncryptedString(envelope, pool, "customers.iban")),
                Column("kind", Enum("person", "company", validate_strings=True)),
            )
            engine = create_engine("sqlite://", poolclass=StaticPool)
            table.metadata.create_all(engine)
            with engine.begin() as connection:
                connection.execute(table.insert(), {"iban": IBAN, "kind": "person"})
            importlib.reload(kmipkit.sqlalchemy)
            # The statement is compiled already.
            with engine.connect() as connection, pytest.raises(StatementError) as raised:
                connection.execute(table.insert(), {"iban": IBAN, "kind": "neither"})
            assert "ES91" not in shown(raised.value)
            assert str(raised.value).count("without its parameters") == 1
            engine.dispose()


def test_what_was_opened_is_erased(servers: Servers) -> None:
    given: list[bytearray] = []

    class Kept(Envelope):
        def open(self, *arguments: Any) -> bytearray:
            given.append(super().open(*arguments))
            return given[-1]

    with Pool(options(servers), 1) as pool:
        with pool.acquire() as client:
            key = kms_key(client)
        with Kept(key) as envelope:
            text_type = EncryptedString(envelope, pool, "customers.iban")
            bytes_type = EncryptedBytes(envelope, pool, "customers.iban")
            dialect: Any = None
            sealed = bytes_type.process_bind_param(b"KEY=\xfe", dialect)
            assert sealed is not None
            assert bytes_type.process_result_value(sealed, dialect) == b"KEY=\xfe"
            with pytest.raises(ValueError, match="not valid Unicode") as raised:
                text_type.process_result_value(base64.b64encode(sealed).decode(), dialect)
            assert "xfe" not in shown(raised.value)
    assert [bytes(one) for one in given] == [bytes(5)] * 2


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
        with pool.acquire() as client:
            envelope = Envelope(kms_key(client))
            key, next_key = (BlindIndex.new_key_for_any_column(envelope, client) for _ in range(2))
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

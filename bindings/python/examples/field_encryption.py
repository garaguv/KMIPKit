"""A column of a database sealed on write and opened on read, through
SQLAlchemy, on SQLite in memory. It needs `kmipkit[sqlalchemy]`.

The type of the column holds the envelope, the pool and the context
"customers.iban", which binds each value to its column: copied to another
one it does not open. A second column, with a keyed fingerprint of the
value, finds the row: docs/blind-index.md says what it reveals.
docs/python/field-encryption.md says the rest.

    python field_encryption.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, options, report, retire, unique_name
from sqlalchemy import String, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from kmipkit import BlindIndex, Envelope, KmipError, Pool
from kmipkit.constants import CryptographicUsageMask
from kmipkit.sqlalchemy import EncryptedString, fingerprint_of


def normalised(iban: str) -> str:
    """One way to write an IBAN, to store it and to look for it."""
    return iban.replace(" ", "").upper()


def example(envelope: Envelope, pool: Pool) -> None:
    with pool.acquire() as client:
        # Once: a real program keeps it, sealed as it is, with its settings.
        sealed_key = BlindIndex.new_key(envelope, client, b"customers.iban")
        # When the program starts, for each column.
        ibans = BlindIndex.open_bound(envelope, client, sealed_key, b"customers.iban")

    class Base(DeclarativeBase):
        pass

    class Customer(Base):
        __tablename__ = "customers"
        id: Mapped[int] = mapped_column(primary_key=True)
        iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))
        iban_fingerprint: Mapped[str] = mapped_column(String(64), index=True)

    # Each time the IBAN of a customer is set, so is its fingerprint.
    fingerprint_of(Customer.iban, Customer.iban_fingerprint, ibans)

    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session, session.begin():
        session.add(Customer(id=1, iban=normalised("ES91 2100 0418 4502 0005 1332")))
    with Session(engine) as session:
        stored = session.scalars(text("select iban from customers")).one()
        print(f"stored: {stored[:20]}...")
        looked_for = ibans.fingerprint(normalised("es9121000418450200051332"))
        query = select(Customer).where(Customer.iban_fingerprint == looked_for)
        print(f"found: {session.scalars(query).one().iban}")
    engine.dispose()
    ibans.close()


def main() -> int:
    try:
        with Pool(options(), 2) as pool:
            with pool.acquire() as client:
                key = create_aes_key(
                    client,
                    unique_name("fields"),
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
                )
                client.activate(key)
            try:
                with Envelope(key) as envelope:
                    example(envelope, pool)
            finally:
                with pool.acquire() as client:
                    retire(client, key)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())

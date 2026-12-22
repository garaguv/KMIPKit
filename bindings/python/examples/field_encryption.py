"""A column of a database sealed on write and opened on read, through
SQLAlchemy, on SQLite in memory. It needs `kmipkit[sqlalchemy]`.

The type of the column holds the envelope, the pool and the context
"customers.iban", which binds each value to its column: copied to another
one it does not open. docs/python/field-encryption.md says the rest.

    python field_encryption.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, options, report, retire, unique_name
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

from kmipkit import Envelope, KmipError, Pool
from kmipkit.constants import CryptographicUsageMask
from kmipkit.sqlalchemy import EncryptedString


def example(envelope: Envelope, pool: Pool) -> None:
    class Base(DeclarativeBase):
        pass

    class Customer(Base):
        __tablename__ = "customers"
        id: Mapped[int] = mapped_column(primary_key=True)
        iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))

    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session, session.begin():
        session.add(Customer(id=1, iban="ES91 2100 0418 4502 0005 1332"))
    with Session(engine) as session:
        stored = session.scalars(text("select iban from customers")).one()
        print(f"stored: {stored[:20]}...")
        print(f"read: {session.scalars(select(Customer)).one().iban}")
    engine.dispose()


def main() -> int:
    try:
        with Pool(options(), 2) as pool:
            with pool.get() as client:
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
                with pool.get() as client:
                    retire(client, key)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Encrypted columns with SQLAlchemy

From 1.2.0 on. A column that SQLAlchemy seals on write and opens on read,
with the program's envelope. What is stored, what cannot be done with a
sealed column and how the context works are on the
[page for every language](../field-encryption.md): read it first.

The types are in `kmipkit.sqlalchemy`, for SQLAlchemy 2, an extra of the
package:

```bash
pip install "kmipkit[sqlalchemy]"
```

## Marking a column

`EncryptedString(envelope, pool, context)` is a text column, in base64;
`EncryptedBytes(envelope, pool, context)` a binary one. Each value takes a
client from the pool. Neither `Envelope` nor `Pool` connects when it is
made, so both can be made where the tables are declared.

<!-- python-example: bindings/python/examples/field_encryption.py -->
```python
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
```

They work in a `Table` of SQLAlchemy Core too. With `AsyncSession` the
conversion still is synchronous: the event loop waits for the KMS. Use the
settings below, or keep those queries out of the loop.

## Fewer calls to the KMS

Let the envelope reuse a data key and keep the opened ones
([what each setting costs](../envelope.md#reusing-a-data-key-and-caching-opened-ones)):

```python
from kmipkit import Envelope

envelope = Envelope(key).reuse_data_key(500, 300).cache_data_keys(1000, 300)
```

## After a rotation of the KMS key

Make the envelope with the new key and `accept` the old one, then move the
stored values with SQL, which does not go through the type
([why it is safe while the program runs](../field-encryption.md#rotating-the-kms-key)):

```python
from base64 import b64decode, b64encode

from sqlalchemy import Engine, text

from kmipkit import Client, Envelope


def rewrap_ibans(engine: Engine, envelope: Envelope, client: Client, new_key: str) -> None:
    select = text(
        "SELECT id, iban FROM customers WHERE id > :last AND iban IS NOT NULL "
        "ORDER BY id LIMIT 500"
    )
    update = text("UPDATE customers SET iban = :new WHERE id = :id AND iban = :old")
    last = 0
    while True:
        with engine.connect() as database:
            rows = database.execute(select, {"last": last}).all()
        if not rows:
            return
        for row in rows:
            sealed = b64decode(row.iban)
            if Envelope.info(sealed).key != new_key:
                moved = b64encode(envelope.rewrap(client, sealed, new_key)).decode()
                with engine.begin() as database:
                    database.execute(update, {"new": moved, "id": row.id, "old": row.iban})
        last = rows[-1].id
```

Each value is a transaction of its own, so none waits for the KMS.

## What can go wrong

No error of these types carries a clear value, in its text or in the errors
behind it. What SQLAlchemy writes itself is as always: an error of the
database, and the log of `echo=True`, show the parameters as they were sent,
which are the sealed values, while a parameter of a column that is not
encrypted is in clear. A statement with a value of these types cannot be
compiled with `literal_binds`, which would write the clear value in its text.

| What you see | Why |
|---|---|
| `Integrity` when a row is read | The value was changed, or belongs to another column. |
| `binascii.Error` when a row is read | The text column holds something that is not sealed, such as a value in clear. |
| `ConnectionFailure`, `ServerError`, `PoolTimeout`... when a row is written or a query is made | The KMS or the pool failed. The error is KMIPKit's own, not in a `StatementError`: SQLAlchemy would write the parameters, which are the clear values, in the text of that one. |
| `ValueError` when a row is written | The value is not text (or not bytes, for `EncryptedBytes`), or has half a surrogate pair, which is not valid Unicode. The error names the column, never the value. |
| `ValueError` that names `literal_binds` when a statement is compiled | See above: send the value as a parameter. |
| A query by the column finds nothing | [Sealed values cannot be compared](../field-encryption.md#no-search-no-order-no-unique). |

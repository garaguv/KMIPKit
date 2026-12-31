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
```

They work in a `Table` of SQLAlchemy Core too. With `AsyncSession` the
conversion still is synchronous: the event loop waits for the KMS. Use the
settings below, or keep those queries out of the loop.

## Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

The example above has it: a column of `String(64)`, and `fingerprint_of(column,
fingerprint, index)` once, after the class is declared. Each time the attribute of
an object is set, the fingerprint is set too, `None` for `None`. A query compares
the column with `index.fingerprint(value)`.

- The key of the fingerprints is made once, with `BlindIndex.new_key(envelope,
  client, context)` or [the command line](../blind-index.md#the-key), and kept with the
  settings of the program.
- `BlindIndex.open_bound(envelope, client, sealed_key, context)` asks the KMS, once.
  Make it when the program starts, not where the tables are declared. It takes only a
  key of that column; `BlindIndex(...)` takes one of any column too, as those of 1.5
  ([of one column, or of any](../blind-index.md#of-one-column-or-of-any)).
- Write the value in one way before it is set and before it is looked for, as
  `normalised` does.
- **A `Table` of SQLAlchemy Core, and an `insert()` or `update()` of many rows, do
  not set the attribute of an object**: give them both columns.

### Adding it to a column with data, or changing its key

[The steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key)
are the same for both. Another key is another column, with a second call of
`fingerprint_of`. The walk, with SQL, which does not go through the types:

```python
from base64 import b64decode

from sqlalchemy import Engine, text

from kmipkit import BlindIndex, Client, Envelope


def fill_fingerprints(engine: Engine, envelope: Envelope, client: Client, index: BlindIndex) -> None:
    select = text(
        "SELECT id, iban, iban_fingerprint_2 FROM customers "
        "WHERE id > :last AND iban IS NOT NULL ORDER BY id LIMIT 500"
    )
    update = text("UPDATE customers SET iban_fingerprint_2 = :new WHERE id = :id AND iban = :old")
    last = 0
    while True:
        # No transaction is open while the KMS answers: it would keep the rows locked.
        with engine.connect() as database:
            rows = database.execute(select, {"last": last}).all()
        if not rows:
            return
        for row in rows:
            iban = envelope.open(client, b64decode(row.iban), b"customers.iban")
            fingerprint = index.fingerprint(iban)
            if fingerprint != row.iban_fingerprint_2:
                with engine.begin() as database:
                    database.execute(
                        update, {"new": fingerprint, "id": row.id, "old": row.iban}
                    )
        last = rows[-1].id
```

The values here were normalised before they were sealed; if yours were not,
normalise each one before its fingerprint.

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
behind it. What SQLAlchemy writes itself:

- An error of the database, and the log of `echo=True`, show the parameters as
  they were sent, which are the sealed values, while a parameter of a column
  that is not encrypted is in clear. `create_engine(..., hide_parameters=True)`
  leaves out all of them.
- A `StatementError` that comes before the statement is sent, as when another
  column refuses its value or a parameter is missing, has no parameters, for
  they were not sealed yet: it says `without its parameters`, and its `params`
  is `None`. So it is, from 1.6.0 on, for every statement of an engine that has
  used a column of these types.

A listener of the program for `handle_error` still has them in the
`parameters` of its context: do not log those. A statement with a value of
these types cannot be compiled with `literal_binds`, which would write the
clear value in its text.

| What you see | Why |
|---|---|
| `Integrity` when a row is read | The value was changed, or belongs to another column. Or it was never sealed: the message then says `this is not sealed data`. |
| `binascii.Error` when a row is read | The text column holds something that is not base64, such as most values in clear. One that happens to be base64 is an `Integrity`. |
| `ConnectionFailure`, `ServerError`, `PoolTimeout`... when a row is written or a query is made | The KMS or the pool failed. The error is KMIPKit's own, not in a `StatementError`: SQLAlchemy would write the parameters, which are the clear values, in the text of that one. |
| `ValueError` when a row is written | The value is not text (or not bytes, for `EncryptedBytes`), or has half a surrogate pair, which is not valid Unicode. The error names the column, never the value. |
| `ValueError` that names `literal_binds` when a statement is compiled | See above: send the value as a parameter. |
| A query by the column finds nothing | [Sealed values cannot be compared](../field-encryption.md#no-search-no-order-no-unique): [compare its fingerprint](#finding-a-row-by-its-value). |
| A query by the fingerprint finds nothing | The value is written in another way, the key or the context is another, or the row was written [without its fingerprint](../blind-index.md#what-keeps-the-fingerprint-right). |

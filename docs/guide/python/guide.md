# Python Usage Guide

## Connecting & server profiles

Configure TLS, transport, encoding, and an optional server profile on `Options`:

```python
from kmipkit import Client, Encoding, Options, Profile

options = Options(
    host="kms.example.com",
    port=9998,
    ca_file="ca.pem",
    certificate_file="client.pem",
    key_file="client.key",
    https=True,
    encoding=Encoding.JSON,
    profile=Profile.find("Cosmian KMS", "5.30.0"),
    timeout_ms=15_000,
)
with Client(options) as client:
    print("KMIP version:", client.version)
```

Always use `with Client(options) as client:` (or call `client.close()`) so connections and native resources are released cleanly.

## Pools & `asyncio`

Use `Pool` for threads and `AsyncPool` for `asyncio` coroutines:

```python
from kmipkit import Pool

with Pool(options, max_size=8) as pool:
    with pool.get() as client:
        client.ping()
```

```python
from kmipkit import AsyncPool

async with AsyncPool(options, max_size=8) as pool:
    created = await pool.create_aes_key(256, name="async-key")
    await pool.destroy(created.unique_identifier)
```

## Common operations & batches

```python
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    RevocationReasonCode,
)

with Client(options) as client:
    # Create and activate an ECDSA key pair
    pair = client.create_key_pair(
        CryptographicAlgorithm.ECDSA,
        256,
        private_name="signing-priv",
        public_name="signing-pub",
        private_usage=CryptographicUsageMask.SIGN,
        public_usage=CryptographicUsageMask.VERIFY,
    )
    client.activate(pair.private_key_unique_identifier)
    client.activate(pair.public_key_unique_identifier)

    # Locate & retire
    found = client.locate(name="signing-priv")
    client.retire(pair.private_key_unique_identifier, RevocationReasonCode.CESSATION_OF_OPERATION)
```

Bundle multiple operations into one round trip with `client.batch()`:

```python
batch = client.batch()
created = batch.add(client.create_aes_key_request(256, name="temp"))
got = batch.add(client.get_request(""))  # uses ID Placeholder
results = batch.send()
key_id = results.get(created).unique_identifier
```

## Errors

Catch `KmipError` (or the more specific `KmipServerError` when the KMS refused the request):

```python
from kmipkit import KmipError, KmipServerError

try:
    client.get("missing-id")
except KmipServerError as err:
    print("KMS refused:", err.message, "reason:", err.reason)
except KmipError as err:
    print("Client error:", err.message, "kind:", err.status)
    if err.hint:
        print("Hint:", err.hint)
```

## Encrypted columns with SQLAlchemy

Install `pip install "kmipkit[sqlalchemy]"` to encrypt database columns transparently via envelope encryption:

```python
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from kmipkit import Envelope, Pool
from kmipkit.sqlalchemy import EncryptedString

pool = Pool(options, max_size=8)
envelope = Envelope(kms_key_id)

class Base(DeclarativeBase):
    pass

class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[int] = mapped_column(primary_key=True)
    iban: Mapped[str] = mapped_column(EncryptedString(envelope, pool, "customers.iban"))
```

See [Envelope & Field Encryption](../features/envelope-encryption.md) for key rotation (`rewrap`) and blind indexes.

## References

- **Type hints**: Full inline types (`py.typed`, checked with `mypy --strict`) — use IDE autocomplete to explore all 66 KMIP operations and request/response dataclasses.
- **Runnable examples**: [`bindings/python/examples/`](../../../bindings/python/examples/README.md)

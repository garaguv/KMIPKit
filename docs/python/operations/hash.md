# Hash (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

Computes a SHA-256 digest on the server.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import HashingAlgorithm

sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
answer = client.hash(cryptographic_parameters=sha256, data=b"order 1234")
print("digest:", (answer.data or b"").hex())
```

## Advanced example

Computes the digest of a file in parts. It is for a program that has to use
the cryptography of the server (a certified module, for example); if not,
`hashlib` does the same without sending the file.

```python
from pathlib import Path

from kmipkit import CryptographicParameters
from kmipkit.constants import HashingAlgorithm

PART = 1024 * 1024


def hash_file(path: Path) -> bytes:
    # Hash wants the parameters in every request, not only in the first.
    sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
    correlation_value = None
    with path.open("rb") as file:
        part, first = file.read(PART), True
        while True:
            following = file.read(PART)
            answer = client.hash(
                cryptographic_parameters=sha256,
                data=part,
                init_indicator=True if first else None,
                final_indicator=None if following else True,
                correlation_value=correlation_value,
            )
            if not following:
                break
            correlation_value = answer.correlation_value
            if correlation_value is None:
                raise ValueError("the server does not work in parts")
            part, first = following, False
    if answer.data is None:
        raise ValueError("the answer has no digest")
    return answer.data


print(hash_file(Path("release-1.4.tar.gz")).hex())
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `cryptographic_parameters` | `Item \| None` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* to hash. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `bytes \| None` | *Data*: the digest. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->

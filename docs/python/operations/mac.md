# MAC (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac` |
| Request | `MacRequest` |
| Response | `MacResponse` |

<!-- /generated -->

## Basic example

Computes an HMAC with SHA-256.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import CryptographicAlgorithm

hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)
answer = client.mac(key, b"order 1234", cryptographic_parameters=hmac)
print("code:", (answer.mac_data or b"").hex())
```

The key needs the usage *MAC Generate* and has to be Active.

## Advanced example

Authenticates data that arrives little by little (a log, an export), without
keeping it in memory. The first request has the parameters, and each answer
gives the *Correlation Value* for the next.

```python
from collections.abc import Iterable

from kmipkit import CryptographicParameters
from kmipkit.constants import CryptographicAlgorithm


def mac_stream(parts: Iterable[bytes]) -> bytes:
    hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)
    correlation_value = None
    for part in parts:
        answer = client.mac(
            key,
            part,
            cryptographic_parameters=hmac if correlation_value is None else None,
            init_indicator=True if correlation_value is None else None,
            correlation_value=correlation_value,
        )
        correlation_value = answer.correlation_value
        if correlation_value is None:
            raise ValueError("the server does not work in parts")
    if correlation_value is None:
        raise ValueError("there is no data")
    # The end, when it is known that nothing more comes: a request without data.
    last = client.mac(key, None, correlation_value=correlation_value, final_indicator=True)
    if not last.mac_data:
        raise ValueError("the answer has no code")
    return last.mac_data


with open("audit.log", "rb") as log:
    print(mac_stream(iter(lambda: log.read(64 * 1024), b"")).hex())
```

The result is the same as with all the data in one request.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* to authenticate. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `mac_data` | `bytes \| None` | *MAC Data*: the code. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->

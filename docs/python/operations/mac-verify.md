# MAC Verify (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac_verify` |
| Request | `MacVerifyRequest` |
| Response | `MacVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a code made with [*MAC*](mac.md). A wrong code is not an error: it is
in the *Validity Indicator*.

```python
from kmipkit import CryptographicParameters
from kmipkit.constants import CryptographicAlgorithm, ValidityIndicator


def is_authentic(data: bytes, code: bytes) -> bool:
    hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)
    verified = client.mac_verify(key, data, code, cryptographic_parameters=hmac)
    return verified.validity_indicator == ValidityIndicator.VALID
```

## Advanced example

Checks a token that arrives from outside: the data and its code in base64,
joined by a point. Whatever goes wrong (a token cut short, another code, a
server that does not answer), the token is not accepted.

```python
import base64
import binascii

from kmipkit import CryptographicParameters, KmipError
from kmipkit.constants import CryptographicAlgorithm, ValidityIndicator


def read_token(token: str) -> bytes | None:
    """The data of the token; None if it is not to be trusted."""
    try:
        data_text, code_text = token.split(".")
        data = base64.b64decode(data_text, validate=True)
        code = base64.b64decode(code_text, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(code) != 32:  # a whole HMAC-SHA256, not a piece of one
        return None

    hmac = CryptographicParameters(cryptographic_algorithm=CryptographicAlgorithm.HMAC_SHA256)
    try:
        verified = client.mac_verify(key, data, code, cryptographic_parameters=hmac)
    except KmipError as error:
        print("token not checked:", error.message)
        return None
    return data if verified.validity_indicator == ValidityIndicator.VALID else None
```

The data is returned only after the check, so the rest of the program cannot
use it by mistake before.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Item \| None` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Bytes \| DataSource \| None` | *Data* that was authenticated. |
| `mac_data` | `Bytes \| None` | *MAC Data*: the code to verify. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `bool \| None` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `bool \| None` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->

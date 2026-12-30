# PKCS#11 (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For programs that speak PKCS#11 to a module that is behind a KMIP
server. The request has the number of the function and its parameters as
bytes, encoded as the *PKCS#11 profile* of KMIP says; the answer, the
output as bytes and the return code. The library carries them and does
not read them.

The number of each function and of each return code is a constant of the
library. In JSON and XML both are written as that number, in hexadecimal,
and read by their name in PKCS#11 too: `C_Initialize`, `OK`.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.pkcs11` |
| Request | `Pkcs11Request` |
| Response | `Pkcs11Response` |

<!-- /generated -->

## Basic example

Calls `C_Initialize`, the first function of PKCS#11, and reads its return
code. A function is given by its number, which is its place in the list of
functions of PKCS#11: `Pkcs11Function` has them all.

```python
from kmipkit.constants import Pkcs11Function

CKR_OK = 0

answer = client.pkcs11(
    function=Pkcs11Function.C_INITIALIZE,
    input_parameters=b"\x01",  # the version of the encoding of the parameters
)
if answer.return_code == CKR_OK:
    print("ready")
else:
    print(f"PKCS#11 error {answer.return_code:#x}")
```

An error of PKCS#11 is in `return_code`; it does not raise an exception.

## Advanced example

Three calls in a row: initialize, ask who made the module, and finalize.
Each sends the *Correlation Value* the server last gave, which is how the
server knows that they belong together. The module is finalized at the end,
also when the call in between fails.

```python
from kmipkit.constants import Pkcs11Function

CKR_OK = 0


class Pkcs11Calls:
    def __init__(self) -> None:
        self.correlation_value: bytes | None = None

    def call(self, function: int, parameters: bytes | None = None) -> bytes:
        answer = client.pkcs11(
            function=function,
            correlation_value=self.correlation_value,
            input_parameters=parameters,
        )
        self.correlation_value = answer.correlation_value or self.correlation_value
        if answer.return_code != CKR_OK:
            raise RuntimeError(f"PKCS#11 function {function}: error {answer.return_code:#x}")
        return answer.output_parameters or b""


calls = Pkcs11Calls()
calls.call(Pkcs11Function.C_INITIALIZE, b"\x01")  # the version of the encoding of the parameters
try:
    info = calls.call(Pkcs11Function.C_GETINFO)
    # CK_INFO: the version of PKCS#11 in two bytes, then 32 of manufacturer.
    print(f"PKCS#11 {info[0]}.{info[1]}", info[2:34].decode().rstrip())
finally:
    calls.call(Pkcs11Function.C_FINALIZE)
```

How the parameters of each function are encoded is in the PKCS#11 profile of
KMIP.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface` | `str \| None` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `input_parameters` | `Bytes \| None` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface` | `str \| None` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `output_parameters` | `bytes \| None` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `return_code` | `int` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->

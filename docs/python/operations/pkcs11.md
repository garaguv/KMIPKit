# PKCS#11 (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For programs that speak PKCS#11 to a module that is behind a KMIP
server. The request has the number of the function and its parameters as
bytes, encoded as the *PKCS#11 profile* of KMIP says; the answer, the
output as bytes and the return code. The library carries them and does
not read them.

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

A whole session: initialize, ask who made the module, and finalize. The
server gives a *Correlation Value* in its first answer, and each call has to
send back the last one it gave.

```python
from kmipkit.constants import Pkcs11Function

CKR_OK = 0


class Pkcs11Session:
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


session = Pkcs11Session()
session.call(Pkcs11Function.C_INITIALIZE, b"\x01")  # the version of the encoding of the parameters
try:
    info = session.call(Pkcs11Function.C_GETINFO)
    # CK_INFO: the version of PKCS#11 in two bytes, then 32 of manufacturer.
    print(f"PKCS#11 {info[0]}.{info[1]}", info[2:34].decode().rstrip())
finally:
    session.call(Pkcs11Function.C_FINALIZE)
```

How the parameters of each function are encoded is in the PKCS#11 profile of
KMIP.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface` | `str \| None` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | **Required.** *PKCS#11 Function*: the function, numbered as in the PKCS#11 profile. |
| `correlation_value` | `Bytes \| None` | *Correlation Value*: ties together the calls of one PKCS#11 session; the server gives it in its first response. |
| `input_parameters` | `Bytes \| None` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface` | `str \| None` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | *PKCS#11 Function*: the function, numbered as in the PKCS#11 profile. |
| `correlation_value` | `bytes \| None` | *Correlation Value*: ties together the calls of one PKCS#11 session; the server gives it in its first response. |
| `output_parameters` | `bytes \| None` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `return_code` | `int` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **None of the servers tested carried it out**: Cosmian KMS 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 does not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->

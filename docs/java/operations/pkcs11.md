# PKCS#11 (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Calls `C_Initialize`, the first function of PKCS#11. Functions are numbered
by their place in the list of PKCS#11, from 1: `Pkcs11Function` has them all.

```java
Pkcs11Response initialized = client.pkcs11(new Pkcs11Request()
    .function(Pkcs11Function.C_INITIALIZE)
    .inputParameters(new byte[] {1}));            // version 1 of how parameters are written
if (initialized.returnCode() != 0) {              // 0 is CKR_OK
    System.out.printf("C_Initialize failed: 0x%08X%n", initialized.returnCode());
}
```

A function that fails is not an exception: read the *Return Code*.

## Advanced example

Three calls in a row: start, ask who made the module, and end. Each sends
the *Correlation Value* the server last gave, which is how the server knows
that they belong together. The module is finalized at the end, also when the
call in between fails.

```java
static String cryptokiLibrary(Client client) {
    Pkcs11Calls calls = new Pkcs11Calls(client);
    calls.call("C_Initialize", Pkcs11Function.C_INITIALIZE, new byte[] {1});
    try {
        byte[] info = calls.call("C_GetInfo", Pkcs11Function.C_GETINFO, null);
        // CK_INFO: the version in 2 bytes, then the maker in 32, with spaces.
        return "PKCS#11 " + info[0] + "." + info[1] + ", "
            + new String(info, 2, 32, StandardCharsets.UTF_8).strip();
    } finally {
        calls.call("C_Finalize", Pkcs11Function.C_FINALIZE, null);
    }
}

static final class Pkcs11Calls {
    private final Client client;
    private byte[] correlation;                   // what the server last gave

    Pkcs11Calls(Client client) {
        this.client = client;
    }

    byte[] call(String name, int function, byte[] input) {
        Pkcs11Response answer = client.pkcs11(new Pkcs11Request()
            .function(function)
            .correlationValue(correlation)
            .inputParameters(input));
        if (answer.correlationValue() != null) {
            correlation = answer.correlationValue();
        }
        if (answer.returnCode() != 0) {
            throw new IllegalStateException(String.format("%s: 0x%08X", name, answer.returnCode()));
        }
        return answer.outputParameters();
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface_` | `String` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlationValue` | `byte[]` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `inputParameters` | `byte[]` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface_` | `String` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlationValue` | `byte[]` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `outputParameters` | `byte[]` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `returnCode` | `int` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->

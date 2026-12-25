# PKCS#11 (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

A session of three calls: start, ask what the server is, and end. The first
answer has a *Correlation Value*, and the other calls give it back so that
the server knows they go together.

```java
static String cryptokiLibrary(Client client) {
    Pkcs11Response start = checked("C_Initialize", client.pkcs11(new Pkcs11Request()
        .function(Pkcs11Function.C_INITIALIZE)
        .inputParameters(new byte[] {1})));
    byte[] session = start.correlationValue();
    try {
        byte[] info = checked("C_GetInfo", client.pkcs11(new Pkcs11Request()
            .function(Pkcs11Function.C_GETINFO)
            .correlationValue(session))).outputParameters();
        // CK_INFO: the version in 2 bytes, then the maker in 32, with spaces.
        return "PKCS#11 " + info[0] + "." + info[1] + ", "
            + new String(info, 2, 32, StandardCharsets.UTF_8).strip();
    } finally {
        checked("C_Finalize", client.pkcs11(new Pkcs11Request()
            .function(Pkcs11Function.C_FINALIZE)
            .correlationValue(session)));
    }
}

static Pkcs11Response checked(String function, Pkcs11Response answer) {
    if (answer.returnCode() != 0) {
        throw new IllegalStateException(String.format("%s: 0x%08X", function, answer.returnCode()));
    }
    return answer;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface_` | `String` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | **Required.** *PKCS#11 Function*: the function, numbered as in the PKCS#11 profile. |
| `correlationValue` | `byte[]` | *Correlation Value*: ties together the calls of one PKCS#11 session; the server gives it in its first response. |
| `inputParameters` | `byte[]` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface_` | `String` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `int` | *PKCS#11 Function*: the function, numbered as in the PKCS#11 profile. |
| `correlationValue` | `byte[]` | *Correlation Value*: ties together the calls of one PKCS#11 session; the server gives it in its first response. |
| `outputParameters` | `byte[]` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `returnCode` | `int` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **None of the servers tested carried it out**: Cosmian KMS 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 does not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->

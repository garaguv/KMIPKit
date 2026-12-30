# PKCS#11 (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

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
| Call | `kmip_pkcs11` |
| Request | `kmip_pkcs11_request` |
| Response | `kmip_pkcs11_response` |

<!-- /generated -->

## Basic example

Calls `C_Initialize` through the server. The return code of the function is
in the answer, apart from the status of the call.

```c
static const uint8_t encoding = 1; /* the version of the encoding of the parameters */

kmip_pkcs11_request request = KMIP_PKCS11_REQUEST_INIT;
request.function = KMIP_PKCS_11_FUNCTION_C_INITIALIZE; /* its place in CK_FUNCTION_LIST_3_0 */
request.input_parameters.data = &encoding;
request.input_parameters.len = 1;
kmip_pkcs11_response answer = KMIP_PKCS11_RESPONSE_INIT;
if (kmip_pkcs11(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    printf("C_Initialize returned 0x%lx\n", (unsigned long)answer.return_code); /* 0: CKR_OK */
}
kmip_response_free(&answer);
```

## Advanced example

A whole session: it starts, asks for the information of the module, and ends.
An answer may bring a *Correlation Value*: it goes back in the next request,
so that the server knows the calls belong together.

```c
/* One call. KMIP_STATUS_OK says that it was made: look at `answer->return_code` too. */
static kmip_status call(kmip_client *client, uint32_t function, kmip_bytes session,
                        kmip_pkcs11_response *answer, kmip_error **error)
{
    static const uint8_t encoding = 1;
    kmip_pkcs11_request request = KMIP_PKCS11_REQUEST_INIT;
    request.function = function;
    if (function == KMIP_PKCS_11_FUNCTION_C_INITIALIZE) { /* it takes the version of the encoding */
        request.input_parameters.data = &encoding;
        request.input_parameters.len = 1;
    }
    request.correlation_value = session;
    return kmip_pkcs11(client, &request, answer, error);
}

static kmip_status module_information(kmip_client *client, kmip_error **error)
{
    const kmip_bytes none = {NULL, 0};
    kmip_pkcs11_response started = KMIP_PKCS11_RESPONSE_INIT;
    kmip_pkcs11_response information = KMIP_PKCS11_RESPONSE_INIT;
    kmip_pkcs11_response ended = KMIP_PKCS11_RESPONSE_INIT;
    kmip_status status = call(client, KMIP_PKCS_11_FUNCTION_C_INITIALIZE, none, &started, error);
    if (status == KMIP_STATUS_OK && started.return_code == 0) {
        kmip_bytes session = started.correlation_value; /* it lives in `started` */
        status = call(client, KMIP_PKCS_11_FUNCTION_C_GETINFO, session, &information, error);
        if (status == KMIP_STATUS_OK && information.return_code == 0) {
            /* CK_INFO, encoded as the profile says. */
            printf("%zu bytes of information\n", information.output_parameters.len);
        }
        /* Always, also if C_GetInfo failed; its error, if any, is the one that counts. */
        kmip_status end = call(client, KMIP_PKCS_11_FUNCTION_C_FINALIZE, session, &ended,
                               status == KMIP_STATUS_OK ? error : NULL);
        status = status == KMIP_STATUS_OK ? end : status;
    } else if (status == KMIP_STATUS_OK) {
        printf("C_Initialize returned 0x%lx\n", (unsigned long)started.return_code);
    }
    kmip_response_free(&ended);
    kmip_response_free(&information);
    kmip_response_free(&started);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface` | `const char *` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `uint32_t` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `input_parameters` | `kmip_bytes` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface` | `const char *` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `uint32_t` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `output_parameters` | `kmip_bytes` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `return_code` | `uint32_t` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->

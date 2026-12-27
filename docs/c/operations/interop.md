# Interop (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_interop` |
| Request | `kmip_interop_request` |
| Response | `kmip_interop_response` |

<!-- /generated -->

## Basic example

Tells the server that a test case begins, and that it ends.

```c
kmip_interop_request request = KMIP_INTEROP_REQUEST_INIT;
request.interop_function = KMIP_INTEROP_FUNCTION_BEGIN;
request.interop_identifier = "TC-MD-22-21";
kmip_interop_response begun = KMIP_INTEROP_RESPONSE_INIT;
kmip_interop_response ended = KMIP_INTEROP_RESPONSE_INIT;
if (kmip_interop(client, &request, &begun, &error) == KMIP_STATUS_OK) {
    /* ... the requests of the test case ... */
    request.interop_function = KMIP_INTEROP_FUNCTION_END;
    if (kmip_interop(client, &request, &ended, &error) == KMIP_STATUS_OK) {
        printf("%s is done\n", request.interop_identifier);
    }
}
kmip_response_free(&ended);
kmip_response_free(&begun);
```

## Advanced example

Runs several test cases one after another. Each starts from a clean server,
and *End* is sent also when the case fails, so that one failure does not
spoil the next case.

```c
struct test_case {
    const char *name;
    bool (*run)(kmip_client *client); /* sends its requests; true: what was expected */
};

static bool interop(kmip_client *client, uint32_t function, const char *name)
{
    kmip_interop_request request = KMIP_INTEROP_REQUEST_INIT;
    request.interop_function = function;
    request.interop_identifier = name;
    kmip_error *error = NULL;
    kmip_interop_response answer = KMIP_INTEROP_RESPONSE_INIT;
    bool done = kmip_interop(client, &request, &answer, &error) == KMIP_STATUS_OK;
    if (!done) {
        fprintf(stderr, "%s: %s\n", name, kmip_error_message(error));
    }
    kmip_error_free(error);
    kmip_response_free(&answer);
    return done;
}

/* Only for a test server: Reset may delete every object. Returns how many failed. */
static size_t run_cases(kmip_client *client, const struct test_case *cases, size_t count)
{
    size_t failed = 0;
    for (size_t i = 0; i < count; i++) {
        const char *name = cases[i].name;
        bool passed = false;
        if (interop(client, KMIP_INTEROP_FUNCTION_RESET, name) &&
            interop(client, KMIP_INTEROP_FUNCTION_BEGIN, name)) {
            passed = cases[i].run(client);
            passed = interop(client, KMIP_INTEROP_FUNCTION_END, name) && passed;
        }
        printf("%s: %s\n", name, passed ? "passed" : "FAILED");
        failed += passed ? 0 : 1;
    }
    return failed;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interop_function` | `uint32_t` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `interop_identifier` | `const char *` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->

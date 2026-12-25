# Ping (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_ping` |
| Request | `kmip_ping_request` |
| Response | `kmip_ping_response` |

<!-- /generated -->

## Basic example

Asks whether the server answers. There is nothing to read in the answer.

```c
kmip_ping_request request = KMIP_PING_REQUEST_INIT;
kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
if (kmip_ping(client, &request, &pong, &error) == KMIP_STATUS_OK) {
    printf("the server answers\n");
}
kmip_response_free(&pong);
```

## Advanced example

A check for a monitor, which must not wait long. The call has a time limit of
its own, so the check uses the program's connection. It tells a server that
does not answer from one that answers with an error.

```c
enum health { HEALTHY, ANSWERS_WITH_ERROR, NO_ANSWER };

static enum health check_health(kmip_client *client)
{
    kmip_call call = KMIP_CALL_INIT;
    call.exchange_timeout_ms = 2000; /* this call only */
    kmip_ping_request request = KMIP_PING_REQUEST_INIT;
    kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_send_with(client, KMIP_OPERATION_PING, &request, &call, &pong, &error);

    enum health health = HEALTHY;
    if (status != KMIP_STATUS_OK) {
        /* An error of the server is an answer: it is there. */
        health = kmip_error_origin(error) == KMIP_ORIGIN_SERVER ? ANSWERS_WITH_ERROR : NO_ANSWER;
        fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
        kmip_error_free(error);
    }
    kmip_response_free(&pong);
    return health;
}
```

The limit covers sending the request and reading the answer. If the
connection was lost, opening it again has the limits of the connection
(`connect_timeout_ms`). A *Ping* whose connection fails is not sent again,
unless the `also` of the connection's `retry` has it. A connection over a
transport of the program's own (`kmip_client_over`) limits one
exchange only if it has `limit_next_exchange`: without it the call fails before
anything is sent.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->

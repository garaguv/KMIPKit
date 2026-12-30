# Set Endpoint Role, sent by the server (C)

<!-- generated: about -->

Part of the [C guide](../../../c-abi.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 1.7.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `kmip_set_endpoint_role_request` |
| Response | `kmip_set_endpoint_role_response` |

<!-- /generated -->

## Basic example

Answers the server on the client's own connection until the server gives the
role back. The library answers this operation, and `kmip_client_serve`
returns: the next request is the client's.

```c
static kmip_status take_turns(kmip_client *client, const kmip_handler *handler,
                              kmip_error **error)
{
    uint32_t how = 0;
    kmip_status status = kmip_client_serve(client, handler, &how, error);
    if (status == KMIP_STATUS_OK && how == KMIP_SERVE_END_ROLES_RESTORED) {
        kmip_ping_request request = KMIP_PING_REQUEST_INIT; /* any request, as before */
        kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
        status = kmip_ping(client, &request, &pong, error);
        kmip_response_free(&pong);
    }
    return status;
}
```

## Advanced example

Handles the two endings. When the server gives the role back, the client does
its own work and offers its turn again. When the server closes, there is no
connection left, so a new one is opened.

```c
/* Yours: the requests of the program between two turns; false: it is time to stop. */
bool do_own_work(kmip_client *client);

static kmip_status keep_serving(const kmip_options *options, const kmip_handler *handler,
                                kmip_error **error)
{
    kmip_client *client = NULL;
    kmip_status status = kmip_connect(options, &client, error);
    while (status == KMIP_STATUS_OK) {
        uint32_t how = KMIP_SERVE_END_CLOSED;
        status = kmip_client_serve(client, handler, &how, error);
        if (status == KMIP_STATUS_OK && how == KMIP_SERVE_END_CLOSED) {
            kmip_client_free(client);
            client = NULL;
            status = kmip_connect(options, &client, error);
        }
        if (status == KMIP_STATUS_OK && !do_own_work(client)) {
            break;
        }
    }
    kmip_client_free(client);
    return status;
}
```

With `connect_retry` in the options, `kmip_connect` waits for a server that is
restarting ([connecting](../../connecting.md)).

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `uint32_t` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `uint32_t` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->

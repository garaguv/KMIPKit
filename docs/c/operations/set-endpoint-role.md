# Set Endpoint Role (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_set_endpoint_role` |
| Request | `kmip_set_endpoint_role_request` |
| Response | `kmip_set_endpoint_role_response` |

<!-- /generated -->

## Basic example

Exchanges the roles and answers what the server sends on this connection.
`kmip_client_serve` sends *Set Endpoint Role* and goes on to serve, until
the server gives the role back or closes.

```c
static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    const char *id = notification->unique_identifier.text; /* null if it is not a text */
    printf("%s changed\n", id != NULL ? id : "an object");
    return 0; /* accepted */
}

static kmip_status listen_for_changes(kmip_client *client, kmip_error **error)
{
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.on_notify = on_notify;
    uint32_t how = 0;
    kmip_status status = kmip_client_serve(client, &handler, &how, error);
    if (status == KMIP_STATUS_OK && how == KMIP_SERVE_END_ROLES_RESTORED) {
        printf("the client can send requests again\n");
    }
    return status;
}
```

Each wait for a request of the server ends with the `timeout_ms` of the
connection. `kmip_set_endpoint_role` sends the operation alone: after it the
library does not answer the server, so it is of use only for tests.

## Advanced example

Gives the server a connection of its own to send its news, so that the
program keeps sending requests on another one. It waits for as long as it
takes, and it tells a server without this operation from a failure: in that
case the program has to ask by itself from time to time.

```c
/* `usual` are the options the program connects with. `supported` is false if the
 * server does not exchange roles. Runs in a thread of its own: it returns only
 * when the server ends. */
static kmip_status serve_apart(const kmip_options *usual, const kmip_handler *handler,
                               bool *supported, kmip_error **error)
{
    kmip_options options = *usual;
    options.timeout_ms = -1;                        /* the next news may take days */
    options.connect_timeout_ms = 10000;             /* but not the connection */
    options.connection = KMIP_CONNECTION_PERSISTENT; /* it has to stay open */
    /* Straight over TLS: with `https` set, kmip_client_serve is refused. */

    *supported = true;
    kmip_client *client = NULL;
    kmip_error *failure = NULL;
    uint32_t how = KMIP_SERVE_END_CLOSED;
    kmip_status status = kmip_connect(&options, &client, &failure);
    if (status == KMIP_STATUS_OK) {
        status = kmip_client_serve(client, handler, &how, &failure);
    }
    if (status == KMIP_STATUS_OK) {
        printf("the server %s\n", how == KMIP_SERVE_END_ROLES_RESTORED ? "gave the role back"
                                                                       : "closed the connection");
    } else if (status == KMIP_STATUS_SERVER &&
               kmip_error_result_reason(failure) == KMIP_RESULT_REASON_OPERATION_NOT_SUPPORTED) {
        *supported = false;
        kmip_error_free(failure);
        failure = NULL;
        status = KMIP_STATUS_OK;
    }
    kmip_client_free(client);
    if (error != NULL) {
        *error = failure; /* null if it worked; the caller frees it */
    } else {
        kmip_error_free(failure);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `uint32_t` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `endpoint_role` | `uint32_t` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->

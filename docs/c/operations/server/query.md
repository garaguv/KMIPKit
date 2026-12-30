# Query, sent by the server (C)

<!-- generated: about -->

Part of the [C guide](../../../c-abi.md): [every operation](../../operations.md).

The library answers by itself, with the operations it accepts from a
server and the object types of the KMIP version. A program can change
the answer, for example to say its name.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `kmip_query_request` |
| Response | `kmip_query_response` |

<!-- /generated -->

## Basic example

There is nothing to write. A handler without `on_query` answers with what the
library does; here it listens for one connection.

```c
static kmip_status answer_one_server(const kmip_listener_options *options, kmip_error **error)
{
    kmip_handler handler = KMIP_HANDLER_INIT; /* with your on_put and on_notify */
    kmip_listener *listener = NULL;
    kmip_connection *connection = NULL;
    kmip_status status = kmip_listener_bind(options, &listener, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_listener_accept(listener, &connection, error);
    }
    if (status == KMIP_STATUS_OK) {
        uint32_t how = 0;
        status = kmip_connection_serve(connection, &handler, &how, error);
    }
    kmip_connection_free(connection);
    kmip_listener_free(listener);
    return status;
}
```

## Advanced example

Says who this client is, so that the administrator of the server can tell it
from others. `on_query` receives the answer of the library already filled,
and changes only what it wants.

```c
/* Made once, before listening: the library reads it after the function returns. */
static kmip_item *describe_this_client(void)
{
    kmip_item *information = kmip_item_structure(KMIP_TAG_SERVER_INFORMATION);
    kmip_item_add(information, kmip_item_text(KMIP_TAG_SERVER_NAME, "payments-1"));
    kmip_item_add(information, kmip_item_text(KMIP_TAG_SERVER_VERSION, "4.2"));
    return information;
}

static bool is_asked(const kmip_query_request *query, uint32_t function)
{
    for (size_t i = 0; i < query->query_functions.count; i++) {
        if (query->query_functions.items[i] == function) {
            return true;
        }
    }
    return false;
}

static uint32_t on_query(void *user, const kmip_query_request *query, uint32_t version,
                         kmip_query_response *response, kmip_refusal *refusal)
{
    (void)version;
    (void)refusal;
    if (is_asked(query, KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION)) {
        response->vendor_identification = "Example Payments";
        response->server_information = user;
    }
    return 0;
}

static kmip_status serve(kmip_connection *connection, kmip_error **error)
{
    kmip_item *information = describe_this_client();
    kmip_handler handler = KMIP_HANDLER_INIT; /* with your on_put and on_notify */
    handler.user = information;
    handler.on_query = on_query;
    uint32_t how = 0;
    kmip_status status = kmip_connection_serve(connection, &handler, &how, error);
    kmip_item_free(information); /* only now: nobody reads it any more */
    return status;
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `kmip_u32_list` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `const kmip_item *` | *Object Groups*: answer for the members of these groups only. An item with tag `KMIP_TAG_OBJECT_GROUPS`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `operations` | `kmip_u32_list` | *Operation*, once for each one supported. Values of `Operation`. |
| `object_types` | `kmip_u32_list` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendor_identification` | `const char *` | *Vendor Identification*: who made the server. |
| `server_information` | `const kmip_item *` | *Server Information*. An item with tag `KMIP_TAG_SERVER_INFORMATION`. |
| `application_namespaces` | `kmip_text_list` | *Application Namespace*, once for each one supported. |
| `extension_information` | `kmip_item_list` | *Extension Information*, once for each extension. Items with tag `KMIP_TAG_EXTENSION_INFORMATION`. |
| `attestation_types` | `kmip_u32_list` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rng_parameters` | `kmip_item_list` | *RNG Parameters*, once for each random number generator. Items with tag `KMIP_TAG_RNG_PARAMETERS`. |
| `profile_information` | `kmip_item_list` | *Profile Information*, once for each profile. Items with tag `KMIP_TAG_PROFILE_INFORMATION`. |
| `validation_information` | `kmip_item_list` | *Validation Information*, once for each validation. Items with tag `KMIP_TAG_VALIDATION_INFORMATION`. |
| `capability_information` | `kmip_item_list` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `KMIP_TAG_CAPABILITY_INFORMATION`. |
| `client_registration_methods` | `kmip_u32_list` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaults_information` | `const kmip_item *` | *Defaults Information*. An item with tag `KMIP_TAG_DEFAULTS_INFORMATION`. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks* the server supports. |
| `credential_information` | `const kmip_item *` | *Credential Information*. KMIP 3.0. An item with tag `KMIP_TAG_CREDENTIAL_INFORMATION`. |

## What can go wrong

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 1.7.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->

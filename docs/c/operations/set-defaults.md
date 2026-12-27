# Set Defaults (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

For example, a length of 256 for every AES key that is made without one.
The request has all of them, by object type; without any, there are no
defaults. *Query* reads them (*Query Defaults Information*). It is new
in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with *Query*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_set_defaults` |
| Request | `kmip_set_defaults_request` |
| Response | `kmip_set_defaults_response` |

<!-- /generated -->

## Basic example

A symmetric key that is made without a length is of 256 bits from now on.
This replaces every default there was.

```c
kmip_item *attributes = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
kmip_item_add(attributes, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
kmip_item *for_keys = kmip_item_structure(KMIP_TAG_OBJECT_DEFAULTS);
bool built = kmip_item_add(for_keys, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE,
                                                           KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
built &= kmip_item_add(for_keys, attributes);
kmip_item *defaults = kmip_item_structure(KMIP_TAG_DEFAULTS_INFORMATION);
built &= kmip_item_add(defaults, for_keys);

kmip_set_defaults_request request = KMIP_SET_DEFAULTS_REQUEST_INIT;
request.defaults_information = defaults;
kmip_set_defaults_response answer = KMIP_SET_DEFAULTS_RESPONSE_INIT;
if (built && kmip_set_defaults(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    printf("the default is set\n");
}
kmip_response_free(&answer);
kmip_item_free(defaults); /* with everything added to it */
```

## Advanced example

Adds the defaults of one more object type and keeps the others. There is no
operation to read them: *Query* does it, with *Query Defaults Information*.

```c
/* `added` is an Object Defaults structure of a type that has none yet; it stays the caller's. */
static kmip_status add_defaults(kmip_client *client, const kmip_item *added, kmip_error **error)
{
    static const uint32_t function = KMIP_QUERY_FUNCTION_QUERY_DEFAULTS_INFORMATION;
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = &function;
    query.query_functions.count = 1;
    kmip_query_response current = KMIP_QUERY_RESPONSE_INIT;
    kmip_status status = kmip_query(client, &query, &current, error);
    if (status != KMIP_STATUS_OK) {
        return status; /* do not write what was not read */
    }
    kmip_item *all = current.defaults_information != NULL
                         ? kmip_item_clone(current.defaults_information)
                         : kmip_item_structure(KMIP_TAG_DEFAULTS_INFORMATION);
    kmip_response_free(&current);
    printf("%zu object types had defaults\n", kmip_item_count(all));

    kmip_set_defaults_response answer = KMIP_SET_DEFAULTS_RESPONSE_INIT;
    status = KMIP_STATUS_INVALID_ARGUMENT;
    if (kmip_item_add(all, kmip_item_clone(added))) {
        kmip_set_defaults_request set = KMIP_SET_DEFAULTS_REQUEST_INIT;
        set.defaults_information = all;
        status = kmip_set_defaults(client, &set, &answer, error);
    }
    kmip_response_free(&answer);
    kmip_item_free(all);
    return status;
}
```

It replaces all the defaults there were. A request without
`defaults_information` removes them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `defaults_information` | `const kmip_item *` | *Defaults Information*: the new defaults. If absent, the server removes every default it had. An item with tag `KMIP_TAG_DEFAULTS_INFORMATION`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Set Constraints](set-constraints.md), [Query](query.md).

<!-- /generated -->

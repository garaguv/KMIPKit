# Notify, sent by the server (C)

<!-- generated: about -->

Part of the [C guide](../../../c-abi.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `kmip_notify_request` |
| Response | `kmip_notify_response` |

<!-- /generated -->

## Basic example

A function that prints what changed. It is given to the library as
`on_notify` of a `kmip_handler` ([how to listen](../../server-requests.md)).

```c
static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    const char *id = notification->unique_identifier.text; /* null if it is not a text */
    printf("%s changed:\n", id != NULL ? id : "an object");
    for (size_t i = 0; i < kmip_attributes_count(notification->attributes); i++) {
        char *text = kmip_item_describe(kmip_attributes_at(notification->attributes, i), NULL);
        printf("  %s\n", text != NULL ? text : "?");
        kmip_string_free(text);
    }
    printf("  and %zu attributes were deleted\n", notification->deleted_attributes.count);
    return 0; /* accepted */
}
```

## Advanced example

Keeps a local copy of some keys up to date. The notification does not bring
the object, so the function only forgets the copy. The next time the key is
needed, it is read again with *Get*, on the connection of the client.

```c
struct cached {
    const char *id;
    kmip_item *object; /* null: to be read */
};

struct cache {
    struct cached *keys;
    size_t count;
};

static uint32_t forget_changed(void *user, const kmip_notify_request *notification,
                               kmip_refusal *refusal)
{
    (void)refusal;
    struct cache *cache = user;
    const char *id = notification->unique_identifier.text;
    if (id == NULL) { /* not a text: an index, for example */
        return KMIP_RESULT_REASON_INVALID_FIELD;
    }
    for (size_t i = 0; i < cache->count; i++) {
        if (strcmp(cache->keys[i].id, id) == 0) {
            kmip_item_free(cache->keys[i].object);
            cache->keys[i].object = NULL;
        }
    }
    return 0; /* also for an object that is not here */
}

/* The object, from the copy or from the server. It belongs to the cache. */
static kmip_status cached_key(kmip_client *client, struct cached *key, const kmip_item **object,
                              kmip_error **error)
{
    kmip_status status = KMIP_STATUS_OK;
    if (key->object == NULL) {
        kmip_get_request request = KMIP_GET_REQUEST_INIT;
        request.unique_identifier.text = key->id;
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        status = kmip_get(client, &request, &got, error);
        if (status == KMIP_STATUS_OK) {
            key->object = kmip_item_clone(got.object);
        }
        kmip_response_free(&got);
    }
    *object = key->object;
    return status;
}
```

The function runs in the thread that listens. If another thread uses the
cache, protect both functions with a mutex, and keep it while the object is
in use.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `const kmip_attributes *` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deleted_attributes` | `kmip_item_list` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `KMIP_TAG_ATTRIBUTE_REFERENCE`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->

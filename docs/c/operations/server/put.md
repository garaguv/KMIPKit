# Put, sent by the server (C)

<!-- generated: about -->

Part of the [C guide](../../../c-abi.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `kmip_put_request` |
| Response | `kmip_put_response` |

<!-- /generated -->

## Basic example

A function that stores the key that the server sends. What it returns is the
answer: 0 accepts. It is given to the library as `on_put` of a
`kmip_handler` ([how to listen](../../server-requests.md)).

```c
/* Yours: stores the bytes of a key, and says whether it could. */
bool store_key(const char *id, kmip_bytes key);

static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    kmip_bytes key = kmip_item_get_bytes(kmip_item_find(put->object, KMIP_TAG_KEY_MATERIAL));
    if (put->unique_identifier.kind != KMIP_ID_TEXT) {
        return KMIP_RESULT_REASON_INVALID_FIELD; /* an index, for example: `text` is null */
    }
    if (key.data == NULL || !store_key(put->unique_identifier.text, key)) {
        return KMIP_RESULT_REASON_GENERAL_FAILURE; /* refused: the server still has it */
    }
    return 0;
}
```

## Advanced example

Takes only symmetric keys, and replaces the old key when the server says so.
The old one is removed only after the new one is stored, so the program is
never without a key.

```c
struct store {
    /* Yours: each says whether it could. */
    bool (*save)(const char *id, kmip_bytes key);
    bool (*has)(const char *id);
    bool (*erase)(const char *id);
};

static uint32_t replace_key(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    const struct store *store = user;
    const bool replaces = put->put_function == KMIP_PUT_FUNCTION_REPLACE;
    if (put->unique_identifier.kind != KMIP_ID_TEXT ||
        (replaces && put->replaced_unique_identifier.kind != KMIP_ID_TEXT)) {
        kmip_refusal_set_message(refusal, "an identifier is not a text");
        return KMIP_RESULT_REASON_INVALID_FIELD; /* its `text` is null */
    }
    const char *id = put->unique_identifier.text;
    if (kmip_item_tag(put->object) != KMIP_TAG_SYMMETRIC_KEY) {
        kmip_refusal_set_message(refusal, "only symmetric keys are accepted");
        return KMIP_RESULT_REASON_INVALID_OBJECT_TYPE;
    }
    kmip_bytes key = kmip_item_get_bytes(kmip_item_find(put->object, KMIP_TAG_KEY_MATERIAL));
    if (key.data == NULL) {
        kmip_refusal_set_message(refusal, "the key is wrapped, or has no bytes");
        return KMIP_RESULT_REASON_INVALID_FIELD;
    }
    if (!store->save(id, key)) {
        kmip_refusal_set_message(refusal, "the key could not be stored");
        return KMIP_RESULT_REASON_GENERAL_FAILURE;
    }

    const char *old = put->replaced_unique_identifier.text;
    if (replaces && old != NULL && strcmp(old, id) != 0 &&
        store->has(old)) { /* if it is not here, the new one is a new key */
        if (!store->erase(old)) {
            fprintf(stderr, "%s is replaced by %s but still stored\n", old, id);
        }
    }
    return 0; /* the new key is stored: now the server can count on it */
}

static kmip_handler handler_for(struct store *store)
{
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.user = store; /* the first argument of the function */
    handler.on_put = replace_key;
    return handler;
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the object. |
| `put_function` | `uint32_t` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `replaced_unique_identifier` | `kmip_id` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `const kmip_item *` | **Required.** The object. An item whose tag is the type of the object. |
| `attributes` | `const kmip_attributes *` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->

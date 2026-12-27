# Join Split Key (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_join_split_key` |
| Request | `kmip_join_split_key_request` |
| Response | `kmip_join_split_key_response` |

<!-- /generated -->

## Basic example

Rebuilds an AES key from its three parts.

```c
/* The identifiers that Create Split Key gave. */
const kmip_id parts[] = {{.text = "part-1"}, {.text = "part-2"}, {.text = "part-3"}};

kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_join_split_key_request request = KMIP_JOIN_SPLIT_KEY_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
request.unique_identifiers.items = parts;
request.unique_identifiers.count = sizeof parts / sizeof parts[0];
request.attributes = attributes;
kmip_join_split_key_response joined = KMIP_JOIN_SPLIT_KEY_RESPONSE_INIT;
if (kmip_join_split_key(client, &request, &joined, &error) == KMIP_STATUS_OK) {
    printf("the key is %s\n", joined.unique_identifier.text);
}
kmip_response_free(&joined);
kmip_attributes_free(attributes);
```

## Advanced example

Rebuilds a password, a *Secret Data*, from the parts that are at hand, gives
it a name, and takes the parts out of use. Do this when the secret is needed
whole again for good. If the parts go back to the people who hold them,
leave the loop out.

```c
/* `count` is at least the Split Key Threshold of the parts. */
static kmip_status join_secret(kmip_client *client, const kmip_id *parts, size_t count,
                               const char *name, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);

    kmip_join_split_key_request request = KMIP_JOIN_SPLIT_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SECRET_DATA;
    request.secret_data_type = KMIP_SECRET_DATA_TYPE_PASSWORD;
    request.unique_identifiers.items = parts;
    request.unique_identifiers.count = count;
    request.attributes = attributes;
    kmip_join_split_key_response joined = KMIP_JOIN_SPLIT_KEY_RESPONSE_INIT;
    kmip_status status = kmip_join_split_key(client, &request, &joined, error);
    if (status == KMIP_STATUS_OK) {
        printf("%s is %s\n", name, joined.unique_identifier.text);
    }
    kmip_response_free(&joined);
    kmip_attributes_free(attributes);

    /* Only now that the secret is stored whole: revoke what is Active, and destroy. */
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_SUPERSEDED, "joined again");
    for (size_t i = 0; status == KMIP_STATUS_OK && i < count; i++) {
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        status = kmip_retire(client, &parts[i], reason, 0, &destroyed, error);
        kmip_response_free(&destroyed);
    }
    kmip_item_free(reason);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `unique_identifiers` | `kmip_id_list` | *Unique Identifier* of each part to join; at least the threshold. |
| `secret_data_type` | `uint32_t` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the new object. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->

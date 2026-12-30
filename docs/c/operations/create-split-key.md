# Create Split Key (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_create_split_key` |
| Request | `kmip_create_split_key_request` |
| Response | `kmip_create_split_key_response` |

<!-- /generated -->

## Basic example

A new AES-256 key in 3 parts with XOR: all three are needed to rebuild it.

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_create_split_key_request request = KMIP_CREATE_SPLIT_KEY_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SPLIT_KEY;
request.split_key_parts = 3;
request.split_key_threshold = 3;
request.split_key_method = KMIP_SPLIT_KEY_METHOD_XOR;
request.attributes = attributes;
kmip_create_split_key_response split = KMIP_CREATE_SPLIT_KEY_RESPONSE_INIT;
if (kmip_create_split_key(client, &request, &split, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < split.unique_identifiers.count; i++) {
        printf("part %zu: %s\n", i + 1, split.unique_identifiers.items[i].text);
    }
}
kmip_response_free(&split);
kmip_attributes_free(attributes);
```

## Advanced example

Splits a key the server already has, so that any 2 of 3 people can rebuild
it. A lost part is then not a lost key. The *Contact Information* of each
part says who holds it.

```c
static kmip_status split_for(kmip_client *client, const char *key, const char *const holders[3],
                             kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

    kmip_create_split_key_request request = KMIP_CREATE_SPLIT_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SPLIT_KEY;
    request.unique_identifier.text = key; /* the key to split, instead of a new one */
    request.split_key_parts = 3;
    request.split_key_threshold = 2;
    request.split_key_method = KMIP_SPLIT_KEY_METHOD_POLYNOMIAL_SHARING_GF_2_8;
    request.attributes = attributes;
    kmip_create_split_key_response split = KMIP_CREATE_SPLIT_KEY_RESPONSE_INIT;
    kmip_status status = kmip_create_split_key(client, &request, &split, error);

    for (size_t i = 0; status == KMIP_STATUS_OK && i < split.unique_identifiers.count && i < 3;
         i++) {
        kmip_item *holder = kmip_item_text(KMIP_TAG_CONTACT_INFORMATION, holders[i]);
        kmip_set_attribute_request label = KMIP_SET_ATTRIBUTE_REQUEST_INIT;
        label.unique_identifier = split.unique_identifiers.items[i];
        label.new_attribute = holder;
        kmip_set_attribute_response labelled = KMIP_SET_ATTRIBUTE_RESPONSE_INIT;
        status = kmip_set_attribute(client, &label, &labelled, error);
        if (status == KMIP_STATUS_OK) {
            printf("%s holds %s\n", holders[i], split.unique_identifiers.items[i].text);
        }
        kmip_response_free(&labelled);
        kmip_item_free(holder);
    }
    kmip_response_free(&split);
    kmip_attributes_free(attributes);
    return status;
}
```

The whole key is still in the server. If nobody should be able to use it
alone, destroy it once the parts are safe ([Destroy](destroy.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `split_key_parts` | `int32_t` | **Required.** *Split Key Parts*: how many parts. |
| `split_key_threshold` | `int32_t` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `split_key_method` | `uint32_t` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `prime_field_size` | `kmip_bytes` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the parts. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifiers` | `kmip_id_list` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->

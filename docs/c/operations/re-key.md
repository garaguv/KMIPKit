# Re-key (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_re_key` |
| Request | `kmip_re_key_request` |
| Response | `kmip_re_key_response` |

<!-- /generated -->

## Basic example

Makes a new key that takes the place of this one, with its name and its
attributes.

```c
kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_re_key_response replaced = KMIP_RE_KEY_RESPONSE_INIT;
if (kmip_re_key(client, &request, &replaced, &error) == KMIP_STATUS_OK) {
    printf("%s is replaced by %s\n", key, replaced.unique_identifier.text);
}
kmip_response_free(&replaced);
```

Keep the old identifier with the data it encrypted: that data is decrypted
with the old key.

## Advanced example

Prepares the next key one week before it is used, so that every program has
time to read it. After that, anyone who only knows the old key finds the new
one by the *Link* between them.

```c
static kmip_status replace_in_a_week(kmip_client *client, const char *key, kmip_error **error)
{
    const uint32_t week = 7 * 24 * 60 * 60;
    kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.offset = &week; /* its Activation Date: a week after it is made */
    kmip_re_key_response replaced = KMIP_RE_KEY_RESPONSE_INIT;
    kmip_status status = kmip_re_key(client, &request, &replaced, error);
    if (status == KMIP_STATUS_OK) {
        printf("the next key is %s\n", replaced.unique_identifier.text);
    }
    kmip_response_free(&replaced);
    return status;
}

/* Prints the key that replaced `key`, if there is one. */
static kmip_status print_replacement(kmip_client *client, const char *key, kmip_error **error)
{
    /* Link in 2.x, Replacement Object Link in 3.0: the tag for this connection. */
    uint32_t tag = kmip_link_tag(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK,
                                 kmip_client_version(client));
    kmip_item *link = kmip_item_attribute_reference(tag);
    const kmip_item *const references[] = {link};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &request, &read, error);

    for (size_t i = 0; i < kmip_attributes_count(read.attributes); i++) {
        const kmip_item *one = kmip_attributes_at(read.attributes, i);
        if (kmip_item_link_type(one) != KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK) {
            continue; /* in 2.x, a link to something else */
        }
        char *to = kmip_item_copy_linked_object(one);
        printf("%s was replaced by %s\n", key, to != NULL ? to : "?");
        kmip_string_free(to);
    }
    kmip_response_free(&read);
    kmip_item_free(link);
    return status;
}
```

Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `const uint32_t *` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `attributes` | `const kmip_attributes *` | *Attributes* for the new key that differ from the old one. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->

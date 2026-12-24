# Export (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

As *Get*, plus every attribute of the object. What it returns is what
*Import* needs to store the object in another server as it was, with the
same identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_export` |
| Request | `kmip_export_request` |
| Response | `kmip_export_response` |

<!-- /generated -->

## Basic example

Reads an object with all its attributes, and prints its state and how many
attributes there are.

```c
kmip_export_request request = KMIP_EXPORT_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_export_response exported = KMIP_EXPORT_RESPONSE_INIT;
if (kmip_export(client, &request, &exported, &error) == KMIP_STATUS_OK) {
    uint32_t state = 0;
    if (kmip_item_get_enumeration(kmip_attributes_get(exported.attributes, KMIP_TAG_STATE),
                                  &state)) {
        const char *shown = kmip_value_name(KMIP_TAG_STATE, state);
        printf("state: %s\n", shown != NULL ? shown : "?");
    }
    char *name = kmip_attributes_copy_name(exported.attributes); /* null: it has none */
    printf("name: %s\n", name != NULL ? name : "none");
    kmip_string_free(name);
    printf("%zu attributes\n", kmip_attributes_count(exported.attributes));
}
kmip_response_free(&exported); /* erases the key in exported.object */
```

## Advanced example

Reads a key wrapped, with its attributes, and stores it in another server
that has the wrapping key. Use it to move keys between servers when nothing
in between may see them.

```c
static kmip_status move_wrapped(kmip_client *source, kmip_client *target, const char *key,
                                const char *wrapping_key, kmip_error **error)
{
    kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    kmip_item *information = kmip_item_structure(KMIP_TAG_ENCRYPTION_KEY_INFORMATION);
    bool built = kmip_item_add(
        information, kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, wrapping_key,
                                                 kmip_client_version(source)));
    built &= kmip_item_add(information, kmip_item_cryptographic_parameters(&key_wrap));
    kmip_item *wrapping = kmip_item_structure(KMIP_TAG_KEY_WRAPPING_SPECIFICATION);
    built &= kmip_item_add(wrapping, kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD,
                                                           KMIP_WRAPPING_METHOD_ENCRYPT));
    built &= kmip_item_add(wrapping, information);

    kmip_export_request export = KMIP_EXPORT_REQUEST_INIT;
    export.unique_identifier.text = key;
    export.key_wrapping_specification = wrapping;
    kmip_export_response exported = KMIP_EXPORT_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (built) {
        status = kmip_export(source, &export, &exported, error);
    }

    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        kmip_import_request import = KMIP_IMPORT_REQUEST_INIT;
        import.unique_identifier = exported.unique_identifier;
        import.object_type = exported.object_type;
        import.key_wrap_type = KMIP_KEY_WRAP_TYPE_NOT_WRAPPED; /* unwrap it, then store it */
        import.attributes = exported.attributes;
        import.object = exported.object;
        status = kmip_import(target, &import, &imported, error);
    }
    kmip_response_free(&imported);
    kmip_response_free(&exported);
    kmip_item_free(wrapping);
    return status;
}
```

The wrapped key says which key wrapped it by its identifier in the first
server, so the second one must have the wrapping key under the same
identifier. *Import* keeps it ([Import](import.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to export. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `uint32_t` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `uint32_t` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `uint32_t` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `const kmip_item *` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `KMIP_TAG_KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |
| `attributes` | `const kmip_attributes *` | *Attributes*: all those of the object. |
| `object` | `const kmip_item *` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: exporting is often a permission of its own, and a key that is not *Extractable* is never given.
- **The object is destroyed**: its attributes come back, its key does not.
- **Some attributes mean nothing elsewhere**: a *Link* names an object of the first server.

## Related

[Import](import.md), [Get](get.md), [Get Attributes](get-attributes.md).

<!-- /generated -->

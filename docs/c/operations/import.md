# Import (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

> [!WARNING]
> **With *Replace Existing* the object that was there is lost**, its key with it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_import` |
| Request | `kmip_import_request` |
| Response | `kmip_import_response` |

<!-- /generated -->

## Basic example

Copies an object from one server to another, under the same identifier.
*Export* reads it with its attributes, and *Import* stores all of it.

```c
static kmip_status copy_object(kmip_client *source, kmip_client *target, const char *id,
                               kmip_error **error)
{
    kmip_export_request export = KMIP_EXPORT_REQUEST_INIT;
    export.unique_identifier.text = id;
    kmip_export_response exported = KMIP_EXPORT_RESPONSE_INIT;
    kmip_status status = kmip_export(source, &export, &exported, error);

    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        kmip_import_request import = KMIP_IMPORT_REQUEST_INIT;
        import.unique_identifier = exported.unique_identifier;
        import.object_type = exported.object_type;
        import.attributes = exported.attributes;
        import.object = exported.object;
        status = kmip_import(target, &import, &imported, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s is in both servers\n", imported.unique_identifier.text);
    }
    kmip_response_free(&imported);
    kmip_response_free(&exported); /* after Import: the request points into it */
    return status;
}
```

If the second server refuses an attribute, for example a *Link* to an
object it does not have, send a list with only those it takes.

## Advanced example

Stores an object again when the server may already have it, for example when
a copy is repeated. The first request does not replace anything. Only if the
server says that the object exists, and the caller allows it, is it
replaced.

```c
/* `exported` is the answer of kmip_export in the other server. */
static kmip_status import_again(kmip_client *client, const kmip_export_response *exported,
                                bool may_replace, kmip_error **error)
{
    kmip_import_request request = KMIP_IMPORT_REQUEST_INIT;
    request.unique_identifier = exported->unique_identifier;
    request.object_type = exported->object_type;
    request.attributes = exported->attributes;
    request.object = exported->object;

    kmip_error *refused = NULL;
    kmip_import_response imported = KMIP_IMPORT_RESPONSE_INIT;
    kmip_status status = kmip_import(client, &request, &imported, &refused);
    if (status == KMIP_STATUS_SERVER &&
        kmip_error_result_reason(refused) == KMIP_RESULT_REASON_OBJECT_ALREADY_EXISTS &&
        may_replace) {
        kmip_error_free(refused);
        refused = NULL;
        const bool replace = true;
        request.replace_existing = &replace;
        status = kmip_import(client, &request, &imported, &refused);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s is stored\n", imported.unique_identifier.text);
    }
    kmip_response_free(&imported);
    if (error != NULL) {
        *error = refused; /* null if it worked; the caller frees it */
    } else {
        kmip_error_free(refused);
    }
    return status;
}
```

Replacing is final: the object that was there, with its key, is gone.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* the object must have. |
| `object_type` | `uint32_t` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `replace_existing` | `const bool *` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `key_wrap_type` | `uint32_t` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Required then, and refused with any other object, before anything is sent. Values of `KeyWrapType`; 0 if absent. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the object: all of them, as exported. |
| `object` | `const kmip_item *` | **Required.** The object. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->

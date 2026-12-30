# C Usage & Memory Ownership

## Memory: who frees what

KMIPKit's C ABI follows four strict ownership rules:

1. **Always initialize structs with `*_INIT`**, and **always free responses with `kmip_response_free(&response)`** — even if the call failed (it is a safe no-op on zeroed structs).
2. **Inputs are borrowed (or copied by setters).** Strings and byte buffers you pass inside request/options structs stay yours; you can free them right after the call returns. Functions that append values to `kmip_attributes` copy the input data.
3. **Tree items transfer ownership on `kmip_item_add`.** When you add a child `kmip_item *` to a structure with `kmip_item_add(parent, child)`, the parent owns `child` (and frees it even if `kmip_item_add` fails). Free only the root item with `kmip_item_free(root)`.
4. **Errors and opaque handles must be freed explicitly**: `kmip_error_free(error)`, `kmip_client_free(client)`, `kmip_pool_free(pool)`, `kmip_attributes_free(attrs)`, `kmip_profile_free(profile)`. Freeing `NULL` is always safe.

```c
kmip_attributes *attrs = kmip_attributes_new();
kmip_attributes_add_enumeration(attrs, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attrs, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_name(attrs, "payments", 0);

kmip_create_request req = KMIP_CREATE_REQUEST_INIT;
req.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
req.attributes = attrs;

kmip_create_response resp = KMIP_CREATE_RESPONSE_INIT;
kmip_status st = kmip_create(client, &req, &resp, &error);
if (st == KMIP_STATUS_OK) {
    printf("created: %s\n", resp.unique_identifier.text);
}

kmip_response_free(&resp);
kmip_attributes_free(attrs);
kmip_error_free(error);
```

> [!NOTE]
> Key material returned in responses is zeroized before being freed when you call `kmip_response_free`.

## Thread pools & errors

Share a `kmip_pool *` across threads (never share a single `kmip_client *` across threads concurrently). Borrow a client with `kmip_pool_get(pool, &client, &error)` and return it with `kmip_client_free(client)`:

```c
kmip_pool *pool = NULL;
if (kmip_pool_new(&options, 4, &pool, &error) == KMIP_STATUS_OK) {
    kmip_client *conn = NULL;
    if (kmip_pool_get(pool, &conn, &error) == KMIP_STATUS_OK) {
        /* use conn on this thread */
        kmip_client_free(conn); /* returns connection to the pool */
    }
    kmip_pool_free(pool);
}
```

Inspect errors with `kmip_status_name(status)`, `kmip_error_origin(error)` (`KMIP_ORIGIN_SERVER` vs `KMIP_ORIGIN_LIBRARY`), `kmip_error_message(error)`, and `kmip_error_hint(error)`.

## ABI compatibility

`KMIP_ABI_VERSION` (currently `2`) changes only on binary-incompatible changes; `kmip_abi_version()` lets loaders verify header/library compatibility at startup.

## References

- **Headers**: [`kmipkit.h`](../../../crates/kmipkit-ffi/include/kmipkit.h), [`kmipkit_operations.h`](../../../crates/kmipkit-ffi/include/kmipkit_operations.h), [`kmipkit_constants.h`](../../../crates/kmipkit-ffi/include/kmipkit_constants.h)
- **Crypto-agility C library**: [`crates/kmipkit-agility-ffi/`](../../../crates/kmipkit-agility-ffi/README.md)
- **Runnable examples**: [`crates/kmipkit-ffi/examples/`](../../../crates/kmipkit-ffi/examples/README.md)

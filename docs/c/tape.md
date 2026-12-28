# The keys of tapes, in C

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

There are three functions. They ask nothing of the KMS: two of them add attributes to a list of
yours, that of the request you send. To make the key:

```c
static kmip_status create_for_tape(kmip_client *client, const uint8_t *kad, size_t kad_len,
                                   const char *barcode, kmip_create_response *created,
                                   kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, error);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    if (status == KMIP_STATUS_OK) {
        /* In LTO-6, at most 32 bytes that the drive does not authenticate, and 60 that it
         * does. Here there are none of these. */
        status = kmip_tape_attributes_to_create(KMIP_TAPE_FORMAT_LTO6, kad, kad_len, NULL, 0,
                                                barcode, attributes, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &request, created, error);
    }
    kmip_attributes_free(attributes);
    return status;
}
```

When the tape is back in the drive, its KAD finds the key:

```c
static kmip_status locate_of_tape(kmip_client *client, const uint8_t *kad, size_t kad_len,
                                  kmip_locate_response *found, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_status status = kmip_tape_attributes_to_locate(KMIP_TAPE_FORMAT_LTO6, kad, kad_len, NULL,
                                                        0, attributes, error);
    if (status == KMIP_STATUS_OK) {
        kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
        request.attributes = attributes;
        /* Look at how many there are: more than one is a KAD that was repeated. */
        status = kmip_locate(client, &request, found, error);
    }
    kmip_attributes_free(attributes);
    return status;
}
```

**Look at the status before you send.** If one of the two functions fails, the list stays as it
was: a key made with it would have no barcode, and a *Locate* with no attributes finds every key.

| Function | What it gives |
|---|---|
| `kmip_tape_attributes_to_create` | Adds the *Alternative Name* and the *Application Specific Information* |
| `kmip_tape_attributes_to_locate` | Adds only the second |
| `kmip_tape_key_identifier` | The text that the second has, to free with `kmip_string_free`: for a log, or for the table of tapes of the program |

`format` is one of `KMIP_TAPE_FORMAT_LTO`, `KMIP_TAPE_FORMAT_LTO4`, `KMIP_TAPE_FORMAT_LTO5`,
`KMIP_TAPE_FORMAT_LTO6` and `KMIP_TAPE_FORMAT_LTO7` ([the formats](../tape.md#the-formats)).
There is no default: 0 is refused.

| Status | What happened |
|---|---|
| `KMIP_STATUS_INVALID_ARGUMENT` | A KAD is longer than its format allows, both are empty, the barcode is empty or null, or an argument is missing. The message says which. Nothing was sent |

[`tape.c`](../../crates/kmipkit-ffi/examples/tape.c) makes the key of a tape and finds it:

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples tape
crates/kmipkit-ffi/examples/tape
```

# Get (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server returns the object itself: for a key, its bytes. The request
can ask for another *Key Format Type* (PKCS#8, X.509...), and for the key
to be wrapped with another key of the server.

A program that uses the server's *Encrypt* or *Sign* does not need it.
Each *Get* is a copy of the key outside the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_get` |
| Request | `kmip_get_request` |
| Response | `kmip_get_response` |

<!-- /generated -->

## Basic example

Reads a symmetric key and takes its bytes out of the object.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
kmip_buffer bytes = KMIP_BUFFER_INIT;
if (kmip_get(client, &request, &got, &error) == KMIP_STATUS_OK &&
    kmip_object_key_bytes(got.object, kmip_client_version(client), &bytes, &error) ==
        KMIP_STATUS_OK) {
    printf("%zu bytes of key\n", bytes.len); /* they are in bytes.data */
}
kmip_buffer_free(&bytes); /* erased, then freed: as soon as the key is not needed */
kmip_response_free(&got); /* the copy in the response is erased too */
```

## Advanced example

Reads a key wrapped with another key of the server (AES Key Wrap). Use it to
hand a key to a device that has the wrapping key: the key is never in clear
in the network or in this program.

```c
kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
kmip_item *information = kmip_item_structure(KMIP_TAG_ENCRYPTION_KEY_INFORMATION);
bool built = kmip_item_add(information,
                           kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, wrapping_key,
                                                       kmip_client_version(client)));
built &= kmip_item_add(information, kmip_item_cryptographic_parameters(&key_wrap));

kmip_item *wrapping = kmip_item_structure(KMIP_TAG_KEY_WRAPPING_SPECIFICATION);
built &= kmip_item_add(wrapping, kmip_item_enumeration(KMIP_TAG_WRAPPING_METHOD,
                                                       KMIP_WRAPPING_METHOD_ENCRYPT));
built &= kmip_item_add(wrapping, information);
/* Wrap the bytes of the key alone, not the Key Value structure around them. */
built &= kmip_item_add(wrapping, kmip_item_enumeration(KMIP_TAG_ENCODING_OPTION,
                                                       KMIP_ENCODING_OPTION_NO_ENCODING));

kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
request.key_wrapping_specification = wrapping;
kmip_get_response wrapped = KMIP_GET_RESPONSE_INIT;
if (built && kmip_get(client, &request, &wrapped, &error) == KMIP_STATUS_OK) {
    /* The Key Value of a wrapped key is a Byte String. */
    const kmip_item *block = kmip_item_child(wrapped.object, KMIP_TAG_KEY_BLOCK);
    kmip_bytes value = kmip_item_get_bytes(kmip_item_child(block, KMIP_TAG_KEY_VALUE));
    printf("%zu bytes to send to the device\n", value.len);
}
kmip_response_free(&wrapped);
kmip_item_free(wrapping); /* with everything added to it */
```

An AES-256 key gives 40 bytes: the 32 of the key and 8 that AES Key Wrap
adds. The wrapping key has to be Active and have the usage *Wrap Key*.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to return. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `key_format_type` | `uint32_t` | *Key Format Type*: the format to return the key in. Values of `KeyFormatType`; 0 if absent. |
| `key_wrap_type` | `uint32_t` | *Key Wrap Type*: whether to return a wrapped key as it was registered or unwrapped. Values of `KeyWrapType`; 0 if absent. |
| `key_compression_type` | `uint32_t` | *Key Compression Type*, for elliptic curve public keys. Values of `KeyCompressionType`; 0 if absent. |
| `key_wrapping_specification` | `const kmip_item *` | *Key Wrapping Specification*: wrap the key before returning it. An item with tag `KMIP_TAG_KEY_WRAPPING_SPECIFICATION`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | *Object Type* of the object. Values of `ObjectType`. |
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |
| `object` | `const kmip_item *` | The object. An item whose tag is the type of the object. |

## What can go wrong

- **The server refuses**: the key is *Sensitive* or not *Extractable*, and is only given wrapped, or never.
- **The format is not supported**: a server has to return the format the key was registered in; any other conversion is optional.
- **The object is archived**: send *Recover* first. If it is destroyed, its key is gone.
- **The key is now in the program's memory.** What the library erases, and what it cannot, is in the guide of secrets.

## Related

[Export](export.md), [Get Attributes](get-attributes.md), [Locate](locate.md), [Create](create.md), [Encrypt](encrypt.md).

<!-- /generated -->

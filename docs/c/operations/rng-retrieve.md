# RNG Retrieve (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_rng_retrieve` |
| Request | `kmip_rng_retrieve_request` |
| Response | `kmip_rng_retrieve_response` |

<!-- /generated -->

## Basic example

Asks for 32 random bytes.

```c
kmip_rng_retrieve_request request = KMIP_RNG_RETRIEVE_REQUEST_INIT;
request.data_length = 32;
kmip_rng_retrieve_response random = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
if (kmip_rng_retrieve(client, &request, &random, &error) == KMIP_STATUS_OK) {
    printf("%zu random bytes\n", random.data.len); /* in random.data.data */
}
kmip_response_free(&random); /* erases them: copy before what is needed */
```

## Advanced example

Fills a buffer of any size, asking for at most 1024 bytes each time. A server
may return fewer bytes than it was asked for, so the loop counts what
arrives.

```c
static kmip_status fill_random(kmip_client *client, uint8_t *out, size_t size, kmip_error **error)
{
    enum { BLOCK = 1024 };
    size_t have = 0;
    while (have < size) {
        size_t wanted = size - have < BLOCK ? size - have : BLOCK;
        kmip_rng_retrieve_request request = KMIP_RNG_RETRIEVE_REQUEST_INIT;
        request.data_length = (int32_t)wanted;
        kmip_rng_retrieve_response random = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
        kmip_status status = kmip_rng_retrieve(client, &request, &random, error);
        size_t got = status == KMIP_STATUS_OK ? random.data.len : 0;
        if (got > wanted) {
            got = wanted;
        }
        if (got > 0) {
            memcpy(out + have, random.data.data, got);
            have += got;
        }
        kmip_response_free(&random);
        if (status != KMIP_STATUS_OK) {
            return status; /* what is in `out` so far is not enough: do not use it */
        }
        if (got == 0) {
            return KMIP_STATUS_INVALID_RESPONSE; /* a success without any byte */
        }
    }
    return KMIP_STATUS_OK;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data_length` | `int32_t` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `kmip_bytes` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->

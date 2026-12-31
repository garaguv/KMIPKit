# RNG Seed (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_rng_seed` |
| Request | `kmip_rng_seed_request` |
| Response | `kmip_rng_seed_response` |

<!-- /generated -->

## Basic example

Gives the server's generator some bytes to mix in, and prints how many it
used.

```c
uint8_t seed[32]; /* from a good source of the program: here, the generator of the machine */
FILE *source = fopen("/dev/urandom", "rb");
bool read = source != NULL && fread(seed, 1, sizeof seed, source) == sizeof seed;
if (source != NULL) {
    fclose(source);
}

kmip_rng_seed_request request = KMIP_RNG_SEED_REQUEST_INIT;
request.data.data = seed;
request.data.len = sizeof seed;
kmip_rng_seed_response seeded = KMIP_RNG_SEED_RESPONSE_INIT;
if (read && kmip_rng_seed(client, &request, &seeded, &error) == KMIP_STATUS_OK) {
    printf("%d of %zu bytes used\n", (int)seeded.data_length, sizeof seed);
}
kmip_response_free(&seeded);
```

## Advanced example

Gives a seed, for example from a hardware generator of the program, and then
asks for random bytes. The seed is a help and not a condition: a server that
uses none of it, or does not have the operation, still gives good random
bytes.

```c
static kmip_status seed_and_retrieve(kmip_client *client, kmip_bytes seed, uint8_t out[32],
                                     kmip_error **error)
{
    kmip_rng_seed_request give = KMIP_RNG_SEED_REQUEST_INIT;
    give.data = seed;
    kmip_error *refused = NULL;
    kmip_rng_seed_response seeded = KMIP_RNG_SEED_RESPONSE_INIT;
    kmip_status status = kmip_rng_seed(client, &give, &seeded, &refused);
    if (status == KMIP_STATUS_OK) {
        printf("%d bytes of the seed used\n", (int)seeded.data_length); /* 0 is an answer */
    } else if (status == KMIP_STATUS_SERVER) {
        printf("no seed: %s\n", kmip_error_message(refused)); /* go on without it */
    }
    kmip_error_free(refused);
    kmip_response_free(&seeded);

    kmip_rng_retrieve_request ask = KMIP_RNG_RETRIEVE_REQUEST_INIT;
    ask.data_length = 32;
    kmip_rng_retrieve_response random = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
    status = kmip_rng_retrieve(client, &ask, &random, error);
    if (status == KMIP_STATUS_OK && random.data.len != 32) {
        status = KMIP_STATUS_INVALID_RESPONSE;
    }
    if (status == KMIP_STATUS_OK) {
        memcpy(out, random.data.data, 32);
    }
    kmip_response_free(&random);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `kmip_bytes` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data_length` | `int32_t` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->

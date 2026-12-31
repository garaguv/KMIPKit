# Derive Key (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server computes a new key from one or more objects it holds, with a
*Derivation Method* (PBKDF2, HKDF, HMAC, a hash, encryption...), stores
it and answers with its identifier. Neither the base nor the result
leaves the server.

The same base and the same parameters give the same key, so the
parameters (salt, iterations, derivation data) are what to keep if it
has to be derived again.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_derive_key` |
| Request | `kmip_derive_key_request` |
| Response | `kmip_derive_key_response` |

<!-- /generated -->

## Basic example

An AES-256 key from a password, with PBKDF2. The password is already in the
server as a *Secret Data* that is Active and has the usage *Derive Key*;
`id` is its identifier.

```c
/* 16 random bytes, made once and kept: salt.data. */
kmip_rng_retrieve_request random = KMIP_RNG_RETRIEVE_REQUEST_INIT;
kmip_rng_retrieve_response salt = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
random.data_length = 16;
bool built = kmip_rng_retrieve(client, &random, &salt, &error) == KMIP_STATUS_OK;

kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
hmac.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
kmip_item *parameters = kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS);
built &= kmip_item_add(parameters, kmip_item_cryptographic_parameters(&hmac));
built &= kmip_item_add(parameters, kmip_item_bytes(KMIP_TAG_SALT, salt.data.data, salt.data.len));
built &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_ITERATION_COUNT, 600000));

kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

const kmip_id password = {.text = id};
kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
request.unique_identifiers.items = &password;
request.unique_identifiers.count = 1;
request.derivation_method = KMIP_DERIVATION_METHOD_PBKDF2;
request.derivation_parameters = parameters;
request.attributes = attributes;
kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
if (built && kmip_derive_key(client, &request, &derived, &error) == KMIP_STATUS_OK) {
    printf("derived %s\n", derived.unique_identifier.text);
}
kmip_response_free(&derived);
kmip_response_free(&salt);
kmip_attributes_free(attributes);
kmip_item_free(parameters);
```

[RNG Retrieve](rng-retrieve.md) gives the salt, and
[Register](register.md) stores the password: its object is
`kmip_item_secret_data(KMIP_SECRET_DATA_TYPE_PASSWORD, block)`.

## Advanced example

One key for each customer from a single master key, with HKDF. The
customer's name goes in the *Derivation Data*, so each customer has a
different key, and only the master key has to be backed up.

```c
static kmip_status derive_customer_key(kmip_client *client, const char *master,
                                       const char *customer, kmip_error **error)
{
    kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    hmac.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS);
    bool built = kmip_item_add(parameters, kmip_item_cryptographic_parameters(&hmac));
    built &= kmip_item_add(parameters,
                           kmip_item_bytes(KMIP_TAG_DERIVATION_DATA, (const uint8_t *)customer,
                                           strlen(customer)));

    kmip_attributes *attributes = kmip_attributes_new();
    built &= kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    built &= kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    built &= kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    built &= kmip_attributes_add_name(attributes, customer,
                                      KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);

    const kmip_id base = {.text = master}; /* Active, with the usage Derive Key */
    kmip_derive_key_request request = KMIP_DERIVE_KEY_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.unique_identifiers.items = &base;
    request.unique_identifiers.count = 1;
    request.derivation_method = KMIP_DERIVATION_METHOD_HKDF;
    request.derivation_parameters = parameters;
    request.attributes = attributes;

    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (built) {
        status = kmip_derive_key(client, &request, &derived, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("the key of %s is %s\n", customer, derived.unique_identifier.text);
    }
    kmip_response_free(&derived);
    kmip_attributes_free(attributes);
    kmip_item_free(parameters);
    return status;
}
```

A derived key that is lost is derived again from the same master key and
the same customer name.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | **Required.** *Object Type* to create: a symmetric key or secret data. Values of `ObjectType`. |
| `unique_identifiers` | `kmip_id_list` | *Unique Identifier* of each object to derive from; at least one. |
| `derivation_method` | `uint32_t` | **Required.** *Derivation Method*. Values of `DerivationMethod`. |
| `derivation_parameters` | `const kmip_item *` | **Required.** *Derivation Parameters*. An item with tag `KMIP_TAG_DERIVATION_PARAMETERS`. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the new object; its length must be among them. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The base object is refused**: its *Cryptographic Usage Mask* does not have *Derive Key*.
- **The length is missing**: the attributes of the new object have to give its *Cryptographic Length*, and its algorithm if it is a symmetric key.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 all have PBKDF2, HASH and HMAC; of the three, only Eviden KMS has HKDF.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Hash](hash.md), [MAC](mac.md).

<!-- /generated -->

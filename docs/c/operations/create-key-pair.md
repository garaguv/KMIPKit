# Create Key Pair (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server generates a key pair, stores both keys as two objects and
answers with both identifiers. Each key has a *Link* to the other.

Attributes are given for both at once (*Common Attributes*) or for each
one: the *Cryptographic Usage Mask* is usually different (*Sign* for the
private key, *Verify* for the public one), and what is given for one key
wins over what is common.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_create_key_pair` |
| Request | `kmip_create_key_pair_request` |
| Response | `kmip_create_key_pair_response` |

<!-- /generated -->

## Basic example

An RSA-3072 pair: the private key signs and the public key verifies. What
both keys share goes in the common attributes, and the usage of each one in
its own.

```c
kmip_attributes *common = kmip_attributes_new();
kmip_attributes *for_private = kmip_attributes_new();
kmip_attributes *for_public = kmip_attributes_new();
kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
kmip_status status = kmip_create_key_pair_request_set_algorithm(
    &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 3072, &error);
kmip_attributes_add_usage(for_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
kmip_attributes_add_usage(for_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
request.private_key_attributes = for_private;
request.public_key_attributes = for_public;

kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_create_key_pair(client, &request, &pair, &error) == KMIP_STATUS_OK) {
    printf("private %s, public %s\n", pair.private_key_unique_identifier.text,
           pair.public_key_unique_identifier.text);
}
kmip_response_free(&pair);
kmip_attributes_free(common);
kmip_attributes_free(for_private);
kmip_attributes_free(for_public);
```

`kmip_create_key_pair_request_set_ec` and others like it say the usage by what
the key is for, and `kmip_attributes_add_active` makes it *Active* in the same
request: [keys made for one thing](../keys.md#keys-made-for-one-thing).

## Advanced example

An elliptic curve pair on P-256, with a name for each key so that other
programs can find them with *Locate*. The curve goes in the *Cryptographic
Domain Parameters*.

```c
static kmip_status create_signing_pair(kmip_client *client, const char *private_name,
                                       const char *public_name, kmip_error **error)
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *for_private = kmip_attributes_new();
    kmip_attributes *for_public = kmip_attributes_new();

    kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    kmip_status status = kmip_create_key_pair_request_set_algorithm(
        &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, error);
    /* The list takes the item: there is nothing to free. */
    kmip_attributes_add_item(common, kmip_item_cryptographic_domain_parameters(
                                         KMIP_RECOMMENDED_CURVE_P_256, 0));

    kmip_attributes_add_name(for_private, private_name,
                             KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_attributes_add_usage(for_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
    kmip_attributes_add_name(for_public, public_name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_attributes_add_usage(for_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
    request.private_key_attributes = for_private;
    request.public_key_attributes = for_public;

    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create_key_pair(client, &request, &pair, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s is %s\n", private_name, pair.private_key_unique_identifier.text);
        printf("%s is %s\n", public_name, pair.public_key_unique_identifier.text);
    }
    kmip_response_free(&pair);
    kmip_attributes_free(common);
    kmip_attributes_free(for_private);
    kmip_attributes_free(for_public);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `common_attributes` | `const kmip_attributes *` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `const kmip_attributes *` | *Private Key Attributes*. |
| `public_key_attributes` | `const kmip_attributes *` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `kmip_u32_list` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `kmip_u32_list` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `kmip_u32_list` | *Public Protection Storage Masks*. |
| `seed` | `kmip_bytes` | *Seed* to generate the keys from, for algorithms that allow it. KMIP 3.0. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `kmip_id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `kmip_id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **A mask that asks too much**: a private key that signs and a public key that verifies each have their own *Cryptographic Usage Mask*: one mask for both asks each key for what the other does.
- **An elliptic curve is missing**: with EC keys, give the *Recommended Curve* in the *Cryptographic Domain Parameters*. Eviden KMS (formerly Cosmian KMS) 5.30.0 gives an X25519 key for EC with the length 256 and no curve.
- **Neither key can be used yet**: both are made Pre-Active, and each is activated on its own.

## Related

[Activate](activate.md), [Sign](sign.md), [Signature Verify](signature-verify.md), [Certify](certify.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->

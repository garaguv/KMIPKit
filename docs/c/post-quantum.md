# Post-quantum keys in C

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`kmip_create_key_pair_request_set_algorithm` is not used:

```c
kmip_attributes *common = kmip_attributes_new();
kmip_attributes *for_private = kmip_attributes_new();
kmip_attributes *for_public = kmip_attributes_new();
kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
request.common_attributes = common;
request.private_key_attributes = for_private;
request.public_key_attributes = for_public;
kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
if (kmip_attributes_add_enumeration(common, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_65) &&
    kmip_attributes_add_usage(for_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN) &&
    kmip_attributes_add_usage(for_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY) &&
    kmip_create_key_pair(client, &request, &pair, &error) == KMIP_STATUS_OK) {
    /* Activate pair.private_key_unique_identifier.text and
     * pair.public_key_unique_identifier.text. */
    printf("private key: %s\n", pair.private_key_unique_identifier.text);
}
kmip_response_free(&pair);
kmip_attributes_free(for_public);
kmip_attributes_free(for_private);
kmip_attributes_free(common);
```

Then activate both keys. For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```c
const char document[] = "pay 100 to Ana";
kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
sign.unique_identifier.text = private_key;
sign.data.data = (const uint8_t *)document;
sign.data.len = sizeof document - 1;
kmip_sign_response with = KMIP_SIGN_RESPONSE_INIT;
kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
if (kmip_sign(client, &sign, &with, &error) == KMIP_STATUS_OK) {
    kmip_signature_verify_request verify = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    verify.unique_identifier.text = public_key;
    verify.data = sign.data;
    verify.signature_data = with.signature_data;
    if (kmip_signature_verify(client, &verify, &verified, &error) == KMIP_STATUS_OK &&
        verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID) {
        printf("valid\n");
    }
}
kmip_response_free(&verified);
kmip_response_free(&with);
```

## Share a secret with ML-KEM

```c
kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
kmip_item *kem = kmip_item_cryptographic_parameters(&mlkem);
kmip_attributes *to_derive = kmip_attributes_new();
kmip_encapsulate_request encapsulate = KMIP_ENCAPSULATE_REQUEST_INIT;
encapsulate.unique_identifier.text = public_key;
encapsulate.cryptographic_parameters = kem;
encapsulate.attributes = to_derive;
kmip_encapsulate_response sent = KMIP_ENCAPSULATE_RESPONSE_INIT;
kmip_decapsulate_response received = KMIP_DECAPSULATE_RESPONSE_INIT;
if (kem != NULL &&
    kmip_attributes_add_usage(to_derive, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY) &&
    kmip_encapsulate(client, &encapsulate, &sent, &error) == KMIP_STATUS_OK) {
    /* sent.data goes to the receiver, who has the private key. */
    kmip_decapsulate_request decapsulate = KMIP_DECAPSULATE_REQUEST_INIT;
    decapsulate.unique_identifier.text = private_key;
    decapsulate.cryptographic_parameters = kem;
    decapsulate.data = sent.data;
    decapsulate.attributes = to_derive;
    if (kmip_decapsulate(client, &decapsulate, &received, &error) == KMIP_STATUS_OK) {
        /* Two objects with the same secret: activate each. */
        printf("%s and %s\n", sent.unique_identifier.text, received.unique_identifier.text);
    }
}
kmip_response_free(&received);
kmip_response_free(&sent);
kmip_attributes_free(to_derive);
kmip_item_free(kem);
```

Then each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

## The whole of it

[`post_quantum.c`](../../crates/kmipkit-ffi/examples/post_quantum.c) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../crates/kmipkit-ffi/examples/README.md).

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples && crates/kmipkit-ffi/examples/post_quantum
```

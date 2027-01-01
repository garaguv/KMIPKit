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

### An AES key in one call

`kmip_encapsulate_aes_key` and `kmip_decapsulate_aes_key` do all of that in one call: *Encapsulate*
or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `left` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: the argument `usage` says another, and 0 is one not given, which is those two.
- **It was only tried on test servers.**

```c
static const uint8_t orders[] = "orders, 2027";
kmip_id theirs = {0}, own = {0};
theirs.text = public_key;
own.text = private_key;
kmip_shared_key made = KMIP_SHARED_KEY_INIT, same = KMIP_SHARED_KEY_INIT;
if (kmip_encapsulate_aes_key(client, &theirs, 256, orders, sizeof orders - 1, 0, NULL, &made,
                             &error) == KMIP_STATUS_OK &&
    /* made.encapsulated goes to the receiver, who has the private key. */
    kmip_decapsulate_aes_key(client, &own, made.encapsulated.data, made.encapsulated.len, 256,
                             orders, sizeof orders - 1, 0, NULL, &same, &error) == KMIP_STATUS_OK) {
    printf("%s and %s are the same key\n", made.key.text, same.key.text);
}
kmip_response_free(&same);
kmip_response_free(&made);
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `interrupted` in `kmip_error_get_values`, and says in `left` what could not
  be destroyed. If only the secret stayed, the key is given, and its own `left` says it: destroy it,
  for whoever may use it can make the key again.
- A call without blocking that is cancelled leaves in the server what it had made: the secret, from
  which the key can be made again, and the key. The log says their names, which start with
  `kmipkit-kem-`: look for them with *Locate* and destroy them. The secret ends by itself in a day,
  if the server keeps its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`.
  `kmip_async_encapsulate_aes_key` and `kmip_async_decapsulate_aes_key` do it without blocking.
  `made.kem_key` is the key of the KEM that was used, by its identifier.

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | In C |
|---|---|
| A pair from its seed | `seed` of the `kmip_create_key_pair_request`, after `kmip_create_key_pair_request_set_algorithm_of` |
| A private key given as its seed | `kmip_register_request_set_private_key_seed`, `kmip_import_request_set_private_key_seed` |
| The seed of a key of the server | `kmip_get_request_set_private_key_seed`, and `kmip_object_private_key_seed` with the object of the answer |
| For how many years a key has to protect | `kmip_attributes_add_protection(attributes, years, KMIP_PROTECTION_LEVEL_HIGH, &error)` |
| What the server kept of it | `kmip_get_attributes`, and `kmip_attributes_get` with `KMIP_TAG_PROTECTION_PERIOD`, `KMIP_TAG_PROTECTION_LEVEL` and `KMIP_TAG_QUANTUM_SAFE`: null is that it did not |

## The whole of it

[`post_quantum.c`](../../crates/kmipkit-ffi/examples/post_quantum.c) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../crates/kmipkit-ffi/examples/README.md).

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples && crates/kmipkit-ffi/examples/post_quantum
```

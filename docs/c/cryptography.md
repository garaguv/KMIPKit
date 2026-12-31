# Cryptography on the server

Part of the [C guide](../c-abi.md). The program sends data and gets the
result back; the key never leaves the server.

Every operation on this page is a request to the server: the library only sends
it and reads the answer. To encrypt in the program with a key that the server
protects, see [envelope encryption](envelope.md). Which algorithms and modes
exist is the server's to say
([what the server supports](connecting.md#what-the-server-supports)).

In the fragments, `client` is a connection, `error` a `kmip_error *` that
starts null, and `key`, `private_key` and `public_key` identifiers of
objects that are active ([the life of a key](keys.md#the-life-of-a-key)).
Every fragment is compiled by the tests; the programs they come from were
run against a real server
([which, and when](../../crates/kmipkit-ffi/examples/README.md#tested-against)).
The test server of the repository is no stand-in here: its *Encrypt* and
*Decrypt* are the same XOR of the data with the key's bytes, which ignores
the *Cryptographic Parameters* and returns no IV or tag (enough for the
tests to see a round trip), and it has none of the other operations of
this page ([what it does](../testing.md#the-fake-server)).

## Encrypt and decrypt

The whole program is
[`encrypt.c`](../../crates/kmipkit-ffi/examples/encrypt.c). How to encrypt
is said in *Cryptographic Parameters*, an
[item](messages.md#items-any-structure-of-kmip) that
`kmip_item_cryptographic_parameters` makes from named fields
([structures from named fields](messages.md#structures-from-named-fields));
without it, the server uses what the key's own attributes say.

```c
/* AES-GCM. A field left at 0 (or null) is not sent. */
kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
const int32_t iv_length = 96; /* in bits */
const int32_t tag_length = 16; /* in bytes: GCM needs both */
gcm.iv_length = &iv_length;
gcm.tag_length = &tag_length;
const bool random_iv = true; /* the server makes the IV */
gcm.random_iv = &random_iv;
kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);
bool built = parameters != NULL;

const char plaintext[] = "the invoice of March";
const char context[] = "customer 42"; /* authenticated, not encrypted */

kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
encrypt.unique_identifier.text = key;
encrypt.cryptographic_parameters = parameters;
encrypt.data.data = (const uint8_t *)plaintext;
encrypt.data.len = sizeof plaintext - 1;
encrypt.authenticated_encryption_additional_data.data = (const uint8_t *)context;
encrypt.authenticated_encryption_additional_data.len = sizeof context - 1;

kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
if (built && kmip_encrypt(client, &encrypt, &encrypted, &error) == KMIP_STATUS_OK) {
    /*
     * Three things come back and all three are needed to decrypt: the
     * ciphertext, the IV the server made and the tag. None is secret.
     */
    kmip_decrypt_request decrypt = KMIP_DECRYPT_REQUEST_INIT;
    decrypt.unique_identifier.text = key;
    decrypt.cryptographic_parameters = parameters;
    decrypt.data.data = encrypted.data.data;
    decrypt.data.len = encrypted.data.len;
    decrypt.iv_counter_nonce = encrypted.iv_counter_nonce;
    decrypt.authenticated_encryption_tag = encrypted.authenticated_encryption_tag;
    decrypt.authenticated_encryption_additional_data =
        encrypt.authenticated_encryption_additional_data;

    if (kmip_decrypt(client, &decrypt, &decrypted, &error) == KMIP_STATUS_OK) {
        /* Bytes, not C text: there is no zero byte at the end. */
        printf("%.*s\n", (int)decrypted.data.len, (const char *)decrypted.data.data);
    }
}
kmip_response_free(&decrypted); /* the plaintext is erased here */
kmip_response_free(&encrypted);
kmip_item_free(parameters);
```

| | |
|---|---|
| The data of a request | A `kmip_data`: a pointer and a length. The request only points to it ([data](messages.md#data-kmip_data)). |
| The data of a response | A `kmip_bytes` that points into the response. A response's bytes can be given to the next request as they are, as above, while the response lives. |
| A field the server did not return | Its `.data` is null: check before using an IV or a tag. |
| The IV | `random_iv` asks the server to make it, and the response has it. Without that, and without `iv_counter_nonce` in the request, some servers choose one and others refuse (Utimaco ESKM 8.54.9 does). |
| Decrypting with other additional data, or a changed ciphertext | The server refuses: `KMIP_STATUS_SERVER`. It is how tampering shows. |
| The key | Needs `KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT` and `_DECRYPT` in its usage mask, and to be active. |

Both the plaintext and the ciphertext of a response are erased when the
response is freed: the library cannot tell which of the two a *Data*
field holds.

## Parameters ready to use

The functions `kmip_parameters_*` give the item of the parameters of the
algorithms used most, with every field that KMIP asks of each, and those whose
default in KMIP is not what a program expects: the mask of OAEP and PSS uses
SHA-1 if nobody says another. `kmip_cryptographic_parameters_from_item` reads
its fields, to change one and make another item. They send nothing.

```c
/* RSA-PSS with SHA-256: its mask too, and a salt as long as the hash. */
const char document[] = "pay 100 to Ana";
kmip_item *pss = NULL;
kmip_sign_response signed_with = KMIP_SIGN_RESPONSE_INIT;
if (kmip_parameters_rsa_pss(KMIP_HASHING_ALGORITHM_SHA_256, 32, &pss, &error) == KMIP_STATUS_OK) {
    kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
    sign.unique_identifier.text = private_key;
    sign.cryptographic_parameters = pss;
    sign.data.data = (const uint8_t *)document;
    sign.data.len = sizeof document - 1;
    kmip_sign(client, &sign, &signed_with, &error);
}
kmip_response_free(&signed_with);
kmip_item_free(pss);
```

| | |
|---|---|
| `kmip_parameters_aes_gcm(random_iv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `kmip_parameters_aes_ccm(data_length, iv_length, tag_length, random_iv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `iv_length` bits |
| `kmip_parameters_aes_cbc_pkcs5(random_iv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `kmip_parameters_aes_ctr(counter_length, initial_counter_value, random_iv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `kmip_parameters_aes_key_wrap(with_padding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `kmip_parameters_chacha20_poly1305(random_iv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `kmip_parameters_rsa_oaep(hashing_algorithm, mask_hashing_algorithm, p_source)` | RSA-OAEP, with the hash of its mask and its label |
| `kmip_parameters_rsa_pss(hashing_algorithm, salt_length)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `kmip_parameters_rsa_pkcs1_v15(hashing_algorithm)` | RSA PKCS#1 v1.5, to sign |
| `kmip_parameters_ecdsa(hashing_algorithm)` | ECDSA |
| `kmip_parameters_hmac(hashing_algorithm)` | HMAC |
| `kmip_parameters_cmac(algorithm)` | CMAC, with AES or Triple DES |
| `kmip_parameters_ml_dsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `kmip_parameters_hash_ml_dsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `kmip_parameters_slh_dsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `kmip_algorithm_ml_kem(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `kmip_algorithm_ml_dsa(category, pre_hash)` | The ML-DSA of one: 2, 3 or 5 |
| `kmip_algorithm_slh_dsa(category, shake, fast, pre_hash)` | The SLH-DSA of one: 1, 3 or 5 |

- `random_iv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `iv_length` and `counter_length` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initial_counter_value` is where the counter starts, or null if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is `KMIP_STATUS_INVALID_REQUEST`: a hash
  that KMIP has no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `kmip_item_cryptographic_parameters`
  sets it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode*
  of AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

The whole program is [`sign.c`](../../crates/kmipkit-ffi/examples/sign.c).

```c
/* RSASSA-PSS with SHA-256, with its mask and its salt. */
const int32_t salt = 32; /* that of the digest */
kmip_cryptographic_parameters pss = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
pss.padding_method = KMIP_PADDING_METHOD_PSS;
pss.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
pss.salt_length = &salt;
pss.mask_generator = KMIP_MASK_GENERATOR_MGF1;
pss.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
pss.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
kmip_item *parameters = kmip_item_cryptographic_parameters(&pss);
bool built = parameters != NULL;

const char document[] = "pay 100 to Ana";

kmip_sign_request sign = KMIP_SIGN_REQUEST_INIT;
sign.unique_identifier.text = private_key;
sign.cryptographic_parameters = parameters;
sign.data.data = (const uint8_t *)document;
sign.data.len = sizeof document - 1;
kmip_sign_response signature = KMIP_SIGN_RESPONSE_INIT;
kmip_signature_verify_response verified = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
if (built && kmip_sign(client, &sign, &signature, &error) == KMIP_STATUS_OK) {
    kmip_signature_verify_request verify = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    verify.unique_identifier.text = public_key;
    verify.cryptographic_parameters = parameters;
    verify.data = sign.data;
    verify.signature_data = signature.signature_data;
    if (kmip_signature_verify(client, &verify, &verified, &error) == KMIP_STATUS_OK) {
        bool valid = verified.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
        printf("valid = %s\n", valid ? "true" : "false");
    }
}
kmip_response_free(&verified);
kmip_response_free(&signature);
kmip_item_free(parameters);
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
A `kmip_signing_key` says them by itself
([keys of the platform](platform-keys.md)).

A signature that does not match is **not an error**: the call succeeds
and `validity_indicator` is `KMIP_VALIDITY_INDICATOR_INVALID`. Check it.
The private key needs `KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN` and the public
key `KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY`
([a key pair](keys.md#a-key-pair)). The public key can also be fetched
with `kmip_get` and used locally.

## MAC, hash and random bytes

```c
const char message[] = "a message";

/* A message authentication code, and its check. */
kmip_mac_request mac = KMIP_MAC_REQUEST_INIT;
mac.unique_identifier.text = key;
mac.data.data = (const uint8_t *)message;
mac.data.len = sizeof message - 1;
kmip_mac_response made = KMIP_MAC_RESPONSE_INIT;
kmip_mac_verify_response checked = KMIP_MAC_VERIFY_RESPONSE_INIT;
if (kmip_mac(client, &mac, &made, &error) == KMIP_STATUS_OK) {
    kmip_mac_verify_request verify = KMIP_MAC_VERIFY_REQUEST_INIT;
    verify.unique_identifier.text = key;
    verify.data = mac.data;
    verify.mac_data = made.mac_data;
    if (kmip_mac_verify(client, &verify, &checked, &error) == KMIP_STATUS_OK) {
        printf("%d\n", checked.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID);
    }
}
kmip_response_free(&checked);
kmip_response_free(&made);

/* A digest: no key, the algorithm in the parameters. */
kmip_cryptographic_parameters digest_of = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
digest_of.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
kmip_item *sha256 = kmip_item_cryptographic_parameters(&digest_of);
kmip_hash_request hash = KMIP_HASH_REQUEST_INIT;
hash.cryptographic_parameters = sha256;
hash.data = mac.data;
kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
if (kmip_hash(client, &hash, &digest, &error) == KMIP_STATUS_OK) {
    printf("%zu bytes of digest\n", digest.data.len);
}
kmip_response_free(&digest);
kmip_item_free(sha256);

/* Random bytes from the server's generator. */
kmip_rng_retrieve_request random = KMIP_RNG_RETRIEVE_REQUEST_INIT;
random.data_length = 32;
kmip_rng_retrieve_response bytes = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
if (kmip_rng_retrieve(client, &random, &bytes, &error) == KMIP_STATUS_OK) {
    printf("%zu random bytes\n", bytes.data.len);
}
kmip_response_free(&bytes);
```

`kmip_rng_seed` gives the server's generator more to work with. KMIP 3.0
adds key encapsulation: `kmip_encapsulate` and `kmip_decapsulate`.

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`kmip_encrypt_parts`, `kmip_decrypt_parts`, `kmip_sign_parts`, `kmip_signature_verify_parts`,
`kmip_mac_parts`, `kmip_mac_verify_parts` and `kmip_hash_parts` take what the operation needs, and
give where to add the data, in pieces of any length. From 2.0.0 on.

```c
kmip_item *sha256 = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
kmip_item_add(sha256, kmip_item_enumeration(KMIP_TAG_HASHING_ALGORITHM,
                                            KMIP_HASHING_ALGORITHM_SHA_256));
kmip_hash_request hash = KMIP_HASH_REQUEST_INIT;
hash.cryptographic_parameters = sha256;
kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
kmip_parts *parts = NULL;
if (kmip_hash_parts(client, &hash, NULL, &parts, &error) == KMIP_STATUS_OK &&
    kmip_parts_add(parts, (const uint8_t *)"part one, ", 10, NULL, &error) == KMIP_STATUS_OK &&
    kmip_parts_add(parts, (const uint8_t *)"part two", 8, NULL, &error) == KMIP_STATUS_OK &&
    kmip_hash_parts_finish(parts, &digest, &error) == KMIP_STATUS_OK) {
    printf("%zu bytes\n", digest.data.len);
}
kmip_parts_free(parts);
kmip_response_free(&digest);
kmip_item_free(sha256);
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `kmip_parts_add` of an *Encrypt* gives what the server had of the part before,
  often nothing; the rest comes with the end.
- **What a *Decrypt* gives before the end is not verified**: keep it apart until
  `kmip_decrypt_parts_finish` ends well, and delete all of it if it does not. Without a tag (CBC,
  CTR) nothing ever says that it is right: have the data authenticated in another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  part that is cancelled, at any moment; `kmip_parts_close` and `kmip_async_parts_close` close them
  for the program. No part is sent twice, whatever `retry` says.
- Meanwhile the client sends nothing else: it is a `KMIP_STATUS_INVALID_ARGUMENT`. The client and
  the parts are freed in any order.
- The pieces of a *Decrypt* are added with `kmip_decrypt_parts_add`. `kmip_parts_new` and
  `kmip_parts_finish` are those functions for any of the operations, by its number.
- `kmip_async_encrypt_parts` and the like do it without blocking, over a client of an asynchronous
  pool (`kmip_async_pool_acquire`): they give a `kmip_async_parts`, with `kmip_async_parts_add`,
  `kmip_async_decrypt_parts_add`, `kmip_async_parts_add_file`, `kmip_async_parts_finish` and
  `kmip_async_parts_free`, and are `kmip_async_parts_new` with the types of each. A part is added when
  the completion of the one before was called.
- `kmip_parts_add_file` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `KMIP_QUERY_FUNCTION_QUERY_CAPABILITIES` is
  where one says it. How much data it takes is its own limit too: one may keep all of it until the
  tag, and refuse it at the end.

To write each request by hand there are `init_indicator`, `correlation_value` and `final_indicator`:
the first and the last say so, and each after the first gives the *Correlation Value* of the answer
to the first (KMIP 2.1, section 6.1). The largest message the library reads is a setting, 16 MiB by
default ([options](options.md#what-is-accepted)).

## Chaining operations in a batch

In a batch, the data of a request can be what an earlier request of the
same batch produced, without the program sending it again: a
`kmip_data` whose kind is `KMIP_DATA_OUTPUT_OF`
([data](messages.md#data-kmip_data), [batches](batches.md)). To keep that
output on the server too, mark the earlier request ephemeral
([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

```c
/* Encrypt, then authenticate the ciphertext, in one message. */
kmip_mac_request mac = KMIP_MAC_REQUEST_INIT;
mac.unique_identifier.text = key;
mac.data.kind = KMIP_DATA_OUTPUT_OF;
mac.data.number = KMIP_DATA_ENCRYPT;   /* what the Encrypt before it in the batch returned */
```

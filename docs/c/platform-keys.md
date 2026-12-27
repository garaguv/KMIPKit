# A key of the KMS for a TLS library, in C

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## With OpenSSL

**Do not write code for it.** OpenSSL takes no callback for a key: it wants a *provider*,
and there is one that uses the PKCS#11 module of KMIPKit. Then `SSL_CTX_use_PrivateKey`
gets a key from an address:
[OpenSSL, and what uses it](../platform-keys.md#openssl-and-what-uses-it).

## With a library that signs with a callback

| Library | Where the callback goes | What it gives |
|---|---|---|
| GnuTLS | `gnutls_privkey_import_ext4` | The message or the digest, as its flags say |
| Mbed TLS 3 | `mbedtls_pk_setup_rsa_alt`, or the asynchronous private key of the TLS module | The digest |
| BoringSSL, AWS-LC | `SSL_PRIVATE_KEY_METHOD` | The message |
| s2n-tls | `s2n_config_set_async_pkey_callback` | The digest |

The callback is `kmip_signing_key_sign`, with a client of the pool. The key is read once,
when the program starts:

```c
kmip_signing_key *key = NULL;
if (kmip_signing_key_read(client, &(kmip_id){.text = private_key}, &(kmip_id){.text = public_key},
                          &key, &error) == KMIP_STATUS_OK) {
    size_t length = 0;
    /* A SubjectPublicKeyInfo, that lives as long as the key. */
    const uint8_t *der = kmip_signing_key_public_key(key, &length);
    printf("a public key of %zu bytes, from %p\n", length, (const void *)der);
    printf("the private key is %s\n", kmip_signing_key_private_key(key)->text); /* its identifier */
}
kmip_signing_key_free(key);
```

And for each signature:

```c
static kmip_status sign_with_pss(kmip_client *client, const kmip_signing_key *key,
                                 const uint8_t *message, size_t length,
                                 kmip_buffer *signature, kmip_error **error)
{
    /* RSA. An EC key has 0 for the padding, and Ed25519 also for the hash. */
    return kmip_signing_key_sign(key, client, KMIP_HASHING_ALGORITHM_SHA_256,
                                 KMIP_PADDING_METHOD_PSS, false, message, length, signature,
                                 error);
}
```

Give `true` in place of `false` if the library gives the digest. Free the signature with
`kmip_buffer_free`. Many threads use one `kmip_signing_key` at once, each with its own
client; it is freed once, when nobody uses it.

Besides the errors of any call, there are [two](../platform-keys.md#errors):
`KMIP_STATUS_CONFIGURATION` for a key, a hash or a padding that cannot be used
(nothing was sent) or a signature that OpenSSL could not check here, and
`KMIP_STATUS_INVALID_RESPONSE` for one that is not of the public key. Neither
signature is given.

## Decrypting

An RSA key also decrypts, from 1.4.0 on, with [OAEP only](../platform-keys.md#decrypting):

```c
static kmip_status data_key(kmip_client *client, const kmip_signing_key *key,
                            const uint8_t *ciphertext, size_t length,
                            kmip_buffer *plaintext, kmip_error **error)
{
    /* 0: the mask has the same hash. Another, if whoever encrypted used another. */
    return kmip_signing_key_decrypt(key, client, KMIP_HASHING_ALGORITHM_SHA_256, 0, ciphertext,
                                    length, plaintext, error);
}
```

`kmip_buffer_free` erases the plaintext and frees it.

## The example

[`signing_key.c`](../../crates/kmipkit-ffi/examples/signing_key.c) has the callback with
its pool, whole, and joined to no library: it prints a signature.

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples && crates/kmipkit-ffi/examples/signing_key
```

[`tls_key.c`](../../crates/kmipkit-ffi/examples/tls_key.c), from 1.4.0 on, is a TLS 1.3 and
1.2 server on it, with the `SSL_PRIVATE_KEY_METHOD` of BoringSSL and AWS-LC, for an EC or an
RSA key. It prints the line of [the page for every language](../platform-keys.md), and it is
run with BoringSSL on Windows and macOS in every change. The others of the table are not in
the tests of the project. How to build it is in the
[README of the examples](../../crates/kmipkit-ffi/examples/README.md#the-tls-server).

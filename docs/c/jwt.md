# Signing JSON Web Tokens in C

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `kmip_jws_key` is the public key, read once with one *Get* by
`kmip_jws_key_read`. `kmip_jws_key_algorithm`, `kmip_jws_key_kid` and
`kmip_jws_key_jwk` give the texts of the header and of the JWK, which live as long
as the key:

```c
kmip_jws_key *signer = NULL;
/* NULL: the algorithm of the key; RS256 for RSA. "PS256" and the others are for RSA. */
if (kmip_jws_key_read(client, &(kmip_id){.text = public_key}, NULL, &signer, &error) ==
    KMIP_STATUS_OK) {
    printf("{\"alg\":\"%s\",\"typ\":\"JWT\",\"kid\":\"%s\"}\n",
           kmip_jws_key_algorithm(signer), kmip_jws_key_kid(signer));
}
kmip_jws_key_free(signer);
```

A key does not change, and many threads use one at once, each with its own
client. `kmip_jws_key_free` is called once, when nobody uses it.

## Sign

`kmip_jws_key_sign` takes what JWS signs, `base64url(header) + "." +
base64url(claims)`, and the *Unique Identifier* of the private key. The answer is
the third part of the token, before base64url:

```c
static kmip_status sign_token(kmip_client *client, const kmip_jws_key *signer,
                              const char *private_key, const char *signing_input,
                              kmip_buffer *signature, kmip_error **error)
{
    return kmip_jws_key_sign(signer, client, &(kmip_id){.text = private_key},
                             (const uint8_t *)signing_input, strlen(signing_input), signature,
                             error);
}
```

Free the signature with `kmip_buffer_free`.

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published. `kmip_jws_jwk_set` takes them as an
array:

```c
static char *published(const kmip_jws_key *current, const kmip_jws_key *previous)
{
    const kmip_jws_key *keys[] = {current, previous};
    char *jwks = NULL;
    kmip_error *error = NULL;
    /* `previous` is NULL until the first change of key: a null key is refused. */
    if (kmip_jws_jwk_set(keys, previous != NULL ? 2 : 1, &jwks, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        kmip_error_free(error);
    }
    return jwks; /* to free with kmip_string_free; NULL if it failed */
}
```

## What can fail

| Status | What happened |
|---|---|
| `KMIP_STATUS_INVALID_ARGUMENT` | An argument is missing, or one of the keys of the set is null. Nothing was sent |
| `KMIP_STATUS_CONFIGURATION` | `kmip_jws_key_read`: it is not a public key, JOSE has no algorithm for it, it is not of the algorithm asked for, or it is an RSA key of less than 2048 bits. `kmip_jws_key_sign`: OpenSSL could not check the signature here, and it is not given |
| `KMIP_STATUS_INVALID_RESPONSE` | `kmip_jws_key_sign`: the signature is not right for this public key. The private key is of another pair, or the server signs in another way. It is not given |
| Another | The *Get* or the *Sign* failed ([errors](errors.md#every-status)) |

## The whole of it

[`jwt.c`](../../crates/kmipkit-ffi/examples/jwt.c) writes the tokens, with their
base64url, and changes the key.

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples && crates/kmipkit-ffi/examples/jwt
```

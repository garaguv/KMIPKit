# Encrypt (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_encrypt` |
| Request | `kmip_encrypt_request` |
| Response | `kmip_encrypt_response` |

<!-- /generated -->

## Basic example

Encrypts with AES-GCM. The server makes the IV (*Random IV*), and the program
keeps three things: the ciphertext, the IV and the tag. None of them is
secret.

```c
static const bool yes = true;
static const int32_t iv_length = 96; /* in bits */
static const int32_t tag_length = 16; /* in bytes: GCM needs both */
kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
gcm.iv_length = &iv_length;
gcm.tag_length = &tag_length;
gcm.random_iv = &yes;
kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);

const char plaintext[] = "the invoice of March";
kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
request.unique_identifier.text = key;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)plaintext;
request.data.len = sizeof plaintext - 1;
kmip_encrypt_response sealed = KMIP_ENCRYPT_RESPONSE_INIT;
if (parameters != NULL && kmip_encrypt(client, &request, &sealed, &error) == KMIP_STATUS_OK) {
    /* ... store the three of them together ... */
    printf("%zu bytes, IV of %zu, tag of %zu\n", sealed.data.len, sealed.iv_counter_nonce.len,
           sealed.authenticated_encryption_tag.len);
}
kmip_response_free(&sealed);
kmip_item_free(parameters);
```

## Advanced example

Encrypts a file that does not fit in one message, in parts. The first
request has the *Init Indicator*; its answer brings the *Correlation Value*
that the others give back; the last one has the *Final Indicator*, and its
answer brings the tag.

```c
/* What has to be kept next to the ciphertext. */
struct seal {
    uint8_t iv[16], tag[16];
    size_t iv_len, tag_len;
};

/* False if it does not fit. */
static bool keep(uint8_t *to, size_t *len, kmip_bytes from)
{
    if (from.len > 16) {
        return false;
    }
    if (from.len > 0) {
        memcpy(to, from.data, from.len);
        *len = from.len;
    }
    return true;
}

static kmip_status encrypt_file(kmip_client *client, const char *key, FILE *in, FILE *out,
                                struct seal *seal, kmip_error **error)
{
    static const bool yes = true;
    static const int32_t iv_length = 96; /* in bits */
    static const int32_t tag_length = 16; /* in bytes: GCM needs both */
    kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    gcm.iv_length = &iv_length;
    gcm.tag_length = &tag_length;
    gcm.random_iv = &yes;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);
    memset(seal, 0, sizeof *seal);

    uint8_t chunk[65536];
    kmip_encrypt_response before = KMIP_ENCRYPT_RESPONSE_INIT; /* it has the correlation value */
    kmip_status status = parameters != NULL ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT;
    bool begun = false, last = false;
    while (status == KMIP_STATUS_OK && !last) {
        size_t len = fread(chunk, 1, sizeof chunk, in);
        last = len < sizeof chunk; /* the last part may be empty */

        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        request.unique_identifier.text = key;
        request.cryptographic_parameters = parameters;
        request.data.data = chunk;
        request.data.len = len;
        request.correlation_value = before.correlation_value;
        request.init_indicator = begun ? NULL : &yes;
        request.final_indicator = last ? &yes : NULL;
        kmip_encrypt_response part = KMIP_ENCRYPT_RESPONSE_INIT;
        status = kmip_encrypt(client, &request, &part, error);
        if (status == KMIP_STATUS_OK) {
            if (!keep(seal->iv, &seal->iv_len, part.iv_counter_nonce) ||
                !keep(seal->tag, &seal->tag_len, part.authenticated_encryption_tag) ||
                (last && (seal->iv_len == 0 || seal->tag_len == 0))) {
                status = KMIP_STATUS_INVALID_RESPONSE; /* it could not be decrypted */
            }
            if (part.data.len > 0 && fwrite(part.data.data, 1, part.data.len, out) != part.data.len) {
                status = KMIP_STATUS_INTERNAL; /* the disk, not the server */
            }
            if (!last && part.correlation_value.data == NULL) {
                status = KMIP_STATUS_INVALID_RESPONSE; /* it does not work in parts */
            }
        }
        kmip_response_free(&before);
        before = part; /* each answer may bring another value, for the next part */
        begun = true;
    }
    if (status == KMIP_STATUS_OK && ferror(in)) {
        status = KMIP_STATUS_INTERNAL; /* the file was not read to its end */
    }
    kmip_response_free(&before);
    kmip_item_free(parameters);
    return status;
}
```

If it fails, throw away what was written. Not every server works in parts.
The shorter way for much data is a key of its own: encrypt the data in the
program with a new key, and only that key here.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* to encrypt. |
| `iv_counter_nonce` | `kmip_bytes` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `kmip_bytes` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `kmip_bytes` | *Data*: the ciphertext. |
| `iv_counter_nonce` | `kmip_bytes` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `authenticated_encryption_tag` | `kmip_bytes` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->

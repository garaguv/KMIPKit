# Taking a key of the KMS to a cloud, in C

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`kmip_byok_wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```c
static kmip_status wrap_for_aws(kmip_client *client, const char *key,
                                const uint8_t *wrapping_key, size_t length, FILE *file,
                                kmip_error **error)
{
    kmip_buffer wrapped = KMIP_BUFFER_INIT;
    kmip_status status = kmip_byok_wrap(client, &(kmip_id){.text = key}, KMIP_CLOUD_AWS,
                                        wrapping_key, length, NULL, &wrapped, error);
    if (status == KMIP_STATUS_OK &&
        (fwrite(wrapped.data, 1, wrapped.len, file) != wrapped.len || fflush(file) != 0)) {
        status = KMIP_STATUS_INTERNAL; /* the disk, not the KMS: the file is not whole */
    }
    kmip_buffer_free(&wrapped);
    return status;
}
```

| `cloud` | `kek_id` | What it gives |
|---|---|---|
| `KMIP_CLOUD_AWS` | `NULL` | The encrypted key material, for `aws kms import-key-material` |
| `KMIP_CLOUD_AZURE` | The `kid` of the key exchange key, with its version | The key transfer blob, for `az keyvault key import --byok-file` |
| `KMIP_CLOUD_GOOGLE` | `NULL` | The wrapped key, for `gcloud kms keys versions import` |

| Status | What happened |
|---|---|
| `KMIP_STATUS_INVALID_ARGUMENT` | An argument is missing, or `kek_id` does not go with the cloud. Nothing was sent |
| `KMIP_STATUS_CONFIGURATION` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `KMIP_STATUS_SERVER` | The KMS refused a step, which the message names. `kmip_error_hint` says what it lacks |
| `KMIP_STATUS_INVALID_RESPONSE` | The KMS did not wrap the key as it was asked. It is not given |

After an error, read its message: the KMS makes one or two objects to wrap with,
and if they could not be destroyed it names them
([errors](../byok.md#errors)).

[`byok.c`](../../crates/kmipkit-ffi/examples/byok.c) makes a key in the KMS and writes the file for AWS:

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples byok
WRAPPING_KEY=WrappingPublicKey.bin crates/kmipkit-ffi/examples/byok
```

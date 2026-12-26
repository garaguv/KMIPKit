# Taking a key of the KMS to a cloud, in C++

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`Byok::wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```cpp
std::vector<std::uint8_t> for_aws(kmipkit::Client& client, std::string_view key,
                                  const std::vector<std::uint8_t>& wrapping_key) {
    return kmipkit::Byok::wrap(client, key, kmipkit::Cloud::Aws, wrapping_key);
}
```

| `Cloud` | What it gives |
|---|---|
| `Aws` | The encrypted key material, for `aws kms import-key-material` |
| `Azure` | The key transfer blob, for `az keyvault key import --byok-file`. It needs `kek_id`, the `kid` of the key exchange key, with its version, as the fifth argument: `Byok::wrap(client, key, Cloud::Azure, wrapping_key, kek_id)` |
| `Google` | The wrapped key, for `gcloud kms keys versions import` |

| `Error::kind()` | What happened |
|---|---|
| `InvalidArgument` | `kek_id` is missing for Azure, or given for another. Nothing was sent |
| `Configuration` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `Server` | The KMS refused a step, which the message names. `hint()` says what it lacks |
| `InvalidResponse` | The KMS did not wrap the key as it was asked. It is not given |

An empty `kek_id` is none given. A `Client` is for one call at a time; in a program with a [pool](concurrency.md), use one
of it. [The example](../../bindings/cpp/examples/byok.cpp) makes a key in the KMS and
writes the file for AWS: `WRAPPING_KEY` names the file with the public key.

# Taking a key of the KMS to a cloud, in C#

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`Byok.Wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```csharp
byte[] wrappingKey = File.ReadAllBytes("WrappingPublicKey.bin");
byte[] wrapped = Byok.Wrap(client, "the-key-id", Cloud.Aws, wrappingKey);
File.WriteAllBytes("EncryptedKeyMaterial.bin", wrapped);
```

| `Cloud` | What it gives |
|---|---|
| `Aws` | The encrypted key material, for `aws kms import-key-material` |
| `Azure` | The key transfer blob, for `az keyvault key import --byok-file`. It needs one argument more, `kekId`, the `kid` of the key exchange key, with its version: `Byok.Wrap(client, key, Cloud.Azure, wrappingKey, kekId)` |
| `Google` | The wrapped key, for `gcloud kms keys versions import` |

| `KmipException.Kind` | What happened |
|---|---|
| `InvalidArgument` | `kekId` is missing for Azure, or given for another. Nothing was sent |
| `Configuration` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `Server` | The KMS refused a step, which the message names. `Hint` says what it lacks |
| `InvalidResponse` | The KMS did not wrap the key as it was asked. It is not given |

A `Client` is for one call at a time; in a program with a [pool](concurrency.md), use one
of it. [The example](../../bindings/csharp/examples/ByokExample.cs) makes a key in the KMS and
writes the file for AWS:

```sh
WRAPPING_KEY=WrappingPublicKey.bin dotnet run --project bindings/csharp/examples -- ByokExample
```

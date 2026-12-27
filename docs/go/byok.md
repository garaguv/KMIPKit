# Taking a key of the KMS to a cloud, in Go

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`BYOKWrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```go
func forAWS(client *kmipkit.Client, key string) error {
	wrappingKey, err := os.ReadFile("WrappingPublicKey.bin")
	if err != nil {
		return err
	}
	wrapped, err := kmipkit.BYOKWrap(client, kmipkit.TextID(key), kmipkit.CloudAWS, wrappingKey, "")
	if err != nil {
		return err
	}
	return os.WriteFile("EncryptedKeyMaterial.bin", wrapped, 0o600)
}
```

| `Cloud` | What it gives |
|---|---|
| `CloudAWS` | The encrypted key material, for `aws kms import-key-material` |
| `CloudAzure` | The key transfer blob, for `az keyvault key import --byok-file`. It needs `kekID`, the `kid` of the key exchange key, with its version |
| `CloudGoogle` | The wrapped key, for `gcloud kms keys versions import` |

| `Kind` of the error | What happened |
|---|---|
| `StatusInvalidArgument` | `kekID` is missing for Azure, or given for another. Nothing was sent |
| `StatusConfiguration` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `StatusServer` | The KMS refused a step, which the message names. `Hint` says what it lacks |
| `StatusInvalidResponse` | The KMS did not wrap the key as it was asked. It is not given |

`kekID` is empty for AWS and Google: here an empty one is none given. A `Client` is for one call at a time; in a program with
a [pool](concurrency.md), use one of it. [The example](../../bindings/go/examples/byok/main.go) makes a key
in the KMS and writes the file for AWS:

```sh
cd bindings/go && WRAPPING_KEY=WrappingPublicKey.bin go run ./examples/byok
```

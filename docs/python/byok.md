# Taking a key of the KMS to a cloud, in Python

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`byok.wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```python
from pathlib import Path

from kmipkit import Client, byok
from kmipkit.constants import Cloud


def for_aws(client: Client, key: str) -> None:
    wrapping_key = Path("WrappingPublicKey.bin").read_bytes()
    wrapped = byok.wrap(client, key, Cloud.AWS, wrapping_key)
    Path("EncryptedKeyMaterial.bin").write_bytes(wrapped)
```

| `Cloud` | What it gives |
|---|---|
| `AWS` | The encrypted key material, for `aws kms import-key-material` |
| `AZURE` | The key transfer blob, for `az keyvault key import --byok-file`. It needs `kek_id`, the `kid` of the key exchange key, with its version: `byok.wrap(client, key, Cloud.AZURE, wrapping_key, kek_id)` |
| `GOOGLE` | The wrapped key, for `gcloud kms keys versions import` |

| Exception | What happened |
|---|---|
| `InvalidArgument` | `kek_id` is missing for Azure, or given for another. Nothing was sent |
| `ConfigurationError` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `ServerError` | The KMS refused a step, which the message names. `hint` says what it lacks |
| `InvalidResponse` | The KMS did not wrap the key as it was asked. It is not given |
| `NotImplementedError` | The `kmipkit_c` library is older than 1.3.0 |

A `Client` is for one call at a time; in a program with a [pool](concurrency.md), use one
of it. [The example](../../bindings/python/examples/byok_wrap.py) makes a key in the KMS and
writes the file for AWS:

```sh
WRAPPING_KEY=WrappingPublicKey.bin python bindings/python/examples/byok_wrap.py
```

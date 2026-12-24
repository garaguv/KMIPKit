# Taking a key of the KMS to a cloud, in Java

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`Byok.wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```java
import io.github.kmipkit.Byok;
import io.github.kmipkit.Client;
import io.github.kmipkit.Cloud;
import java.nio.file.Files;
import java.nio.file.Path;

class ToAws {
    static void wrap(Client client, String key) throws java.io.IOException {
        byte[] wrappingKey = Files.readAllBytes(Path.of("WrappingPublicKey.bin"));
        byte[] wrapped = Byok.wrap(client, key, Cloud.AWS, wrappingKey);
        Files.write(Path.of("EncryptedKeyMaterial.bin"), wrapped);
    }
}
```

| `Cloud` | What it gives |
|---|---|
| `AWS` | The encrypted key material, for `aws kms import-key-material` |
| `AZURE` | The key transfer blob, for `az keyvault key import --byok-file`. It needs one argument more, `kekId`, the `kid` of the key exchange key, with its version: `Byok.wrap(client, key, Cloud.AZURE, wrappingKey, kekId)` |
| `GOOGLE` | The wrapped key, for `gcloud kms keys versions import` |

| `KmipException.kind()` | What happened |
|---|---|
| `INVALID_ARGUMENT` | The `kid` is missing for Azure, or given for another. Nothing was sent |
| `CONFIGURATION` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `SERVER` | The KMS refused a step, which the message names. `hint()` says what it lacks |
| `INVALID_RESPONSE` | The KMS did not wrap the key as it was asked. It is not given |

`Client` is of one call at a time; from a program with a [pool](concurrency.md), take one
of it. [The example](../../bindings/java/examples/ByokExample.java) makes a key in the
KMS and writes the file for AWS: `WRAPPING_KEY` names the file with the public key.

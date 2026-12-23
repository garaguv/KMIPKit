# Taking a key of the KMS to a cloud, in Node.js

From 1.3.0 on. What each cloud takes, its commands before and after, what a KMS has to
support and what does not work are on the [page for every language](../byok.md).

`byok.wrap` takes the identifier of the key in the KMS and the public key the cloud gave
(PEM or DER), and gives the bytes of the file the cloud imports:

```ts
import { readFile, writeFile } from 'node:fs/promises';

import { byok, Cloud } from 'kmipkit';

const fromAws = await readFile('WrappingPublicKey.bin');
const wrapped = await byok.wrap(client, key, Cloud.AWS, fromAws);
await writeFile('EncryptedKeyMaterial.bin', wrapped);
```

| `Cloud` | What it gives |
|---|---|
| `AWS` | The encrypted key material, for `aws kms import-key-material` |
| `AZURE` | The key transfer blob, for `az keyvault key import --byok-file`. It needs a fifth argument, `kekId`: the `kid` of the key exchange key, with its version |
| `GOOGLE` | The wrapped key, for `gcloud kms keys versions import` |

For Azure:

```ts
import { readFile, writeFile } from 'node:fs/promises';

import { byok, Cloud, ServerError } from 'kmipkit';

const kekId = 'https://VAULT.vault.azure.net/keys/KEKforBYOK/VERSION';
const kek = await readFile('KEKforBYOK.publickey.pem');
try {
  await writeFile('key.byok', await byok.wrap(client, key, Cloud.AZURE, kek, kekId));
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  // The message names the step, and the hint says what the KMS lacks.
  console.error(error.message, error.hint);
}
```

| Error | What happened |
|---|---|
| `InvalidArgument` | `kekId` is missing for Azure, or given for another. Nothing was sent |
| `ConfigurationError` | The cloud does not import that key, or the wrapping key is not one of it. Nothing was made in the KMS |
| `ServerError` | The KMS refused a step, which the message names. `hint` says what it lacks |
| `InvalidResponse` | The KMS did not wrap the key as it was asked. It is not given |

The client does nothing else until it ends; in a program with a [pool](concurrency.md), use one
of it. [The example](../../bindings/node/examples/byok.ts) makes a key in the KMS and
writes the file for AWS:

```sh
WRAPPING_KEY=WrappingPublicKey.bin node bindings/node/examples/byok.ts
```

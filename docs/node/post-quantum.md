# Post-quantum keys

Part of the [Node.js guide](../node.md). What ML-DSA and ML-KEM do, what a
server must have, and what to watch for are on the [page for every
language](../post-quantum.md). **It needs a KMIP 3.0 server**: with 2.0 or
2.1 the library refuses the request and sends nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length, and is written
with its fields:

```ts
import {
  Attributes,
  CreateKeyPairRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  Tag,
} from 'kmipkit';

const pair = await client.send(
  new CreateKeyPairRequest({
    commonAttributes: new Attributes().addEnumeration(
      Tag.CRYPTOGRAPHIC_ALGORITHM,
      CryptographicAlgorithm.ML_DSA_65,
    ),
    privateKeyAttributes: new Attributes().addUsage(CryptographicUsageMask.SIGN),
    publicKeyAttributes: new Attributes().addUsage(CryptographicUsageMask.VERIFY),
  }),
);
await client.activate(pair.privateKeyUniqueIdentifier);
await client.activate(pair.publicKeyUniqueIdentifier);
```

For ML-KEM, give `ML_KEM_768` and the usage `KEY_AGREEMENT` to both keys.

## Sign and verify with ML-DSA

```ts
import { ValidityIndicator } from 'kmipkit';

const { signatureData } = await client.sign(privateKey, data);
const { validityIndicator } = await client.signatureVerify(publicKey, data, signatureData);
if (validityIndicator !== ValidityIndicator.VALID) throw new Error('not signed with that key');
```

## Share a secret with ML-KEM

```ts
import {
  Attributes,
  cryptographicParameters,
  CryptographicUsageMask,
  KemAlgorithm,
  Tag,
} from 'kmipkit';

const how = {
  cryptographicParameters: cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM }),
  attributes: new Attributes()
    .addUsage(CryptographicUsageMask.DERIVE_KEY)
    // Active from now on: a key is derived only from an Active secret.
    .addDateTime(Tag.ACTIVATION_DATE, Math.floor(Date.now() / 1000)),
};
const sent = await client.encapsulate({ uniqueIdentifier: publicKey, ...how });
// sent.data goes to the receiver, who has the private key.
const received = await client.decapsulate({
  uniqueIdentifier: privateKey,
  data: sent.data,
  ...how,
});
```

Each side then derives a key from its secret (`uniqueIdentifier` of the
response) with [Derive Key](operations/derive-key.md), with the same method
and the same *Derivation Data*. Bytes altered on the way give another secret
and no error: use the key with AES-GCM or a MAC, which notice.

[`post-quantum.ts`](../../bindings/node/examples/post-quantum.ts) does all
this, up to a message that one side encrypts and the other decrypts.

The TLS of the connection may be post-quantum too, with any version of KMIP
([connecting](connecting.md#key-exchange-groups-and-post-quantum-tls)).

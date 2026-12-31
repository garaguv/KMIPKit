# Encapsulate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.encapsulate` |
| Request | `EncapsulateRequest` |
| Response | `EncapsulateResponse` |

<!-- /generated -->

## Basic example

Makes a secret for the owner of an ML-KEM key. `publicKey` is the public key
of the other side, registered on this server.

```ts
import { cryptographicParameters, KemAlgorithm } from 'kmipkit';

const kem = cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM });
const made = await client.encapsulate({
  uniqueIdentifier: publicKey,
  cryptographicParameters: kem,
});

console.log('stays here, the secret:', made.uniqueIdentifier);
console.log('send to the other side:', made.data.length, 'bytes');
```

What is sent is not a secret: only who has the private key can open it.

## Advanced example

The whole exchange between two sides, each with its own server. At the end
both have the same secret, and they prove it with an HMAC before they use it.

```ts
import { randomBytes, timingSafeEqual } from 'node:crypto';
import {
  Attributes,
  Client,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  type Identifier,
  KemAlgorithm,
} from 'kmipkit';

const KEM = cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM });
const HMAC = cryptographicParameters({
  cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
});

const secretAttributes = () =>
  new Attributes().addUsage(
    CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.DERIVE_KEY,
  );

async function code(
  side: Client,
  secret: Identifier,
  challenge: Buffer,
): Promise<Buffer> {
  await side.activate(secret);
  const { macData } = await side.mac(secret, challenge, {
    cryptographicParameters: HMAC,
  });
  if (macData === null) throw new Error('the answer has no code');
  return macData;
}

/** The identifier of the secret on each side. */
async function agree(
  sender: Client,
  receiver: Client,
  publicKey: Identifier,
  privateKey: Identifier,
): Promise<[Identifier, Identifier]> {
  const made = await sender.encapsulate({
    uniqueIdentifier: publicKey,
    cryptographicParameters: KEM,
    attributes: secretAttributes(),
  });
  // `made.data` is the only thing that travels.
  const recovered = await receiver.decapsulate({
    uniqueIdentifier: privateKey,
    data: made.data,
    cryptographicParameters: KEM,
    attributes: secretAttributes(),
  });

  const challenge = randomBytes(32);
  const one = await code(sender, made.uniqueIdentifier, challenge);
  const other = await code(receiver, recovered.uniqueIdentifier, challenge);
  if (one.length !== other.length || !timingSafeEqual(one, other)) {
    throw new Error('the two sides have different secrets');
  }
  return [made.uniqueIdentifier, recovered.uniqueIdentifier];
}
```

The check is needed because a wrong message does not give an error:
ML-KEM returns another secret. In a real program each side runs its half, and
the message and the codes go from one to the other.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `attributes` | `Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new secret data. |
| `data` | `Buffer` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->

# Decapsulate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.decapsulate` |
| Request | `DecapsulateRequest` |
| Response | `DecapsulateResponse` |

<!-- /generated -->

## Basic example

Recovers the secret that the other side made with
[*Encapsulate*](encapsulate.md). `data` is the message it sent.

```ts
import { cryptographicParameters, KemAlgorithm } from 'kmipkit';

const kem = cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM });
const recovered = await client.decapsulate({
  uniqueIdentifier: privateKey,
  data,
  cryptographicParameters: kem,
});
console.log('the shared secret is', recovered.uniqueIdentifier);
```

The secret stays on the server as an object: the answer has its identifier
and not its bytes.

## Advanced example

Uses the secret to get an AES key for the messages of a session. The secret
is made with the usage *Derive Key* from the start, and it is not needed
after that.

```ts
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  DerivationMethod,
  HashingAlgorithm,
  Item,
  KemAlgorithm,
  ObjectType,
  revocationReason,
  RevocationReasonCode,
  Tag,
} from 'kmipkit';

async function sessionKey(message: Buffer, session: string): Promise<string> {
  const kem = cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM });
  const secret = (
    await client.decapsulate({
      uniqueIdentifier: privateKey,
      data: message,
      cryptographicParameters: kem,
      attributes: new Attributes().addUsage(CryptographicUsageMask.DERIVE_KEY),
    })
  ).uniqueIdentifier;
  await client.activate(secret);

  const sha256 = cryptographicParameters({
    hashingAlgorithm: HashingAlgorithm.SHA_256,
  });
  const derived = (
    await client.deriveKey({
      objectType: ObjectType.SYMMETRIC_KEY,
      uniqueIdentifiers: [secret],
      derivationMethod: DerivationMethod.HKDF,
      derivationParameters: Item.structure(
        Tag.DERIVATION_PARAMETERS,
        sha256,
        Item.bytes(
          Tag.DERIVATION_DATA, // the same on both sides
          Buffer.from(session),
        ),
      ),
      attributes: new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT),
    })
  ).uniqueIdentifier;
  await client.activate(derived);

  const used = revocationReason(
    RevocationReasonCode.CESSATION_OF_OPERATION,
    'session key derived',
  );
  await client.retire(String(secret), used);
  return String(derived);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | **Required.** *Unique Identifier* of the private key. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `Attributes` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->

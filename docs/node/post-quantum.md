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

### An AES key in one call

`client.encapsulateAesKey` and `client.decapsulateAesKey` do all of that in one call: *Encapsulate*
or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `left` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: the `usage` of the options says another, and 0 is an error.
- **It was only tried on test servers.**

```ts
const orders = Buffer.from('orders, 2027');
const made = await client.encapsulateAesKey(publicKey, 256, orders);

// made.encapsulated goes to the receiver, who has the private key.
const same = await client.decapsulateAesKey(privateKey, made.encapsulated, 256, orders);
console.log(`${made.key} and ${same.key} are the same key`);
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `values.interrupted`, and says in `left` what could not be destroyed. If
  only the secret stayed, the key is given, and its own `left` says it: destroy it, for whoever may
  use it can make the key again.
- A call that its `signal` cancels leaves in the server what it had made: the secret, from which the
  key can be made again, and the key. The log says their names, which start with `kmipkit-kem-`:
  look for them with *Locate* and destroy them. The secret ends by itself in a day, if the server
  keeps its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. They give a
  `SharedKey` and take `SharedKeyOptions`; an asynchronous pool has both too.

[`post-quantum.ts`](../../bindings/node/examples/post-quantum.ts) does all
this, up to a message that one side encrypts and the other decrypts.

The TLS of the connection may be post-quantum too, with any version of KMIP
([connecting](connecting.md#key-exchange-groups-and-post-quantum-tls)).

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `createKeyPairOf(algorithm, { seed })` |
| A private key given as its seed | `registerPrivateKeySeed(algorithm, seed, usage)` |
| The same, with its identifier | `importPrivateKeySeed(newIdentifier, algorithm, seed, usage)` |
| The seed of a key of the server | `getPrivateKeySeed(key)`, null if the server gives none |
| For how many years a new key has to protect | `attributes: new Attributes().addProtection(years, ProtectionLevel.HIGH)` |
| What the server kept of it | `getProtection(uniqueIdentifier)`: a `Protection` (`period`, `level`, `quantumSafe`, `unread`) |

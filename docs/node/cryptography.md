# Cryptography on the server

Part of the [Node.js guide](../node.md). The server encrypts, decrypts, signs,
verifies, computes MACs and hashes and makes random bytes with keys that
never leave it. Nothing is computed in the program: it sends the data and
gets the result. To encrypt in the program, with a key that a key of the
server protects, use the [envelope](envelope.md). The programs are
[`encrypt.ts`](../../bindings/node/examples/encrypt.ts) and
[`sign.ts`](../../bindings/node/examples/sign.ts).

How to compute is a *Cryptographic Parameters* structure
([structures from named fields](requests.md#structures-from-named-fields)).
Saying it in every request, and not relying on the defaults of the key,
gives the same result on every server.

## Encrypt and decrypt

AES in GCM mode, which authenticates as well as encrypts:

```ts
import { BlockCipherMode, CryptographicAlgorithm, cryptographicParameters } from 'kmipkit';

const gcm = cryptographicParameters({
  blockCipherMode: BlockCipherMode.GCM,
  ivLength: 96, // in bits
  tagLength: 16, // in bytes: GCM needs both
  cryptographicAlgorithm: CryptographicAlgorithm.AES,
  randomIv: true, // the server makes the IV
});
const context = Buffer.from('customer 42'); // authenticated, not encrypted
const encrypted = await client.encrypt(key, Buffer.from('the invoice of March'), {
  cryptographicParameters: gcm,
  authenticatedEncryptionAdditionalData: context,
});
// All three are needed to decrypt: store them together. None is secret.
const { data: sealed, ivCounterNonce, authenticatedEncryptionTag } = encrypted;

const decrypted = await client.decrypt(key, sealed, {
  cryptographicParameters: gcm,
  ivCounterNonce,
  authenticatedEncryptionTag,
  authenticatedEncryptionAdditionalData: context,
});
console.log(decrypted.data?.toString()); // the invoice of March
```

- `randomIv: true` asks the server to make the IV, and the answer has it.
  Without that, and without an IV in the request, Utimaco ESKM 8.54.9
  refuses. A program that gives its own
  (`ivCounterNonce`) must never repeat it with the same key.
- Other modes are other fields: `BlockCipherMode.CBC` with
  `paddingMethod: PaddingMethod.PKCS5`; for RSA, `PaddingMethod.OAEP` with a
  `hashingAlgorithm`.
- The plaintext is a `Buffer` of the program: `fill(0)` erases it when it is
  no longer needed ([secrets](safety.md#secrets)).

## Parameters ready to use

`parameters` has functions that give the fields of the parameters of the
algorithms used most, with every field that KMIP asks of each, and those whose
default in KMIP is not what a program expects: the mask of OAEP and PSS uses
SHA-1 if nobody says another. `{ ...pss, saltLength: 20 }` changes any field.
They send nothing.

```ts
import { cryptographicParameters, HashingAlgorithm, parameters } from 'kmipkit';

// RSA-PSS with SHA-256: its mask too, and a salt as long as the hash.
const pss = parameters.rsaPss(HashingAlgorithm.SHA_256, 32);
const signed = await client.sign(privateKey, Buffer.from('pay 100 to Ana'), {
  cryptographicParameters: cryptographicParameters(pss),
});
```

| | |
|---|---|
| `parameters.aesGcm(randomIv)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `parameters.aesCcm(dataLength, ivLength, tagLength, randomIv)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `ivLength` bits |
| `parameters.aesCbcPkcs5(randomIv)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `parameters.aesCtr(counterLength, initialCounterValue, randomIv)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `parameters.aesKeyWrap(withPadding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `parameters.chacha20Poly1305(randomIv)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `parameters.rsaOaep(hashingAlgorithm, maskHashingAlgorithm, pSource)` | RSA-OAEP, with the hash of its mask and its label |
| `parameters.rsaPss(hashingAlgorithm, saltLength)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `parameters.rsaPkcs1V15(hashingAlgorithm)` | RSA PKCS#1 v1.5, to sign |
| `parameters.ecdsa(hashingAlgorithm)` | ECDSA |
| `parameters.hmac(hashingAlgorithm)` | HMAC |
| `parameters.cmac(algorithm)` | CMAC, with AES or Triple DES |
| `parameters.mlDsa(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `parameters.hashMlDsa(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `parameters.slhDsa(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `parameters.mlKemAlgorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `parameters.mlDsaAlgorithm(category, preHash)` | The ML-DSA of one: 2, 3 or 5 |
| `parameters.slhDsaAlgorithm(category, { shake, fast, preHash })` | The SLH-DSA of one: 1, 3 or 5 |

- `randomIv` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `ivLength` and `counterLength` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initialCounterValue` is where the counter starts, or `null` if the IV says
  it; 1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is an `InvalidRequest`: a hash that KMIP has
  no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `cryptographicParameters({ ... })`
  sets it: the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode*
  of AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

RSASSA-PSS with SHA-256, with a pair made by `createKeyPair`:

```ts
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  HashingAlgorithm,
  MaskGenerator,
  PaddingMethod,
  ValidityIndicator,
} from 'kmipkit';

const pss = cryptographicParameters({
  paddingMethod: PaddingMethod.PSS,
  hashingAlgorithm: HashingAlgorithm.SHA_256,
  saltLength: 32, // that of the digest
  maskGenerator: MaskGenerator.MGF1,
  maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
  cryptographicAlgorithm: CryptographicAlgorithm.RSA,
});
const signed = await client.sign(privateKey, data, { cryptographicParameters: pss });
const verified = await client.signatureVerify(publicKey, data, signed.signatureData, {
  cryptographicParameters: pss,
});
if (verified.validityIndicator !== ValidityIndicator.VALID) {
  throw new Error('the signature is not of this data');
}
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
A `KmipKey` says them by itself
([keys of the platform](platform-keys.md)).

**A signature that does not match is not an error**: the promise resolves,
and `validityIndicator` says `INVALID`. Always look at it. A digest computed
elsewhere goes in `digestedData`, with `null` in place of the data. ML-DSA
and SLH-DSA are in [post-quantum keys](post-quantum.md).

## MAC, hash and random bytes

```ts
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  HashingAlgorithm,
  ValidityIndicator,
} from 'kmipkit';

const hmac = cryptographicParameters({
  cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
});
const { macData } = await client.mac(key, data, { cryptographicParameters: hmac });
const checked = await client.macVerify(key, data, macData, { cryptographicParameters: hmac });
console.log(checked.validityIndicator === ValidityIndicator.VALID);

const sha256 = cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
const digest = (await client.hash({ cryptographicParameters: sha256, data })).data;
const random = (await client.rngRetrieve({ dataLength: 32 })).data;
```

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.encryptParts`, `decryptParts`, `signParts`, `signatureVerifyParts`, `macParts`,
`macVerifyParts` and `hashParts` take what the operation needs, and give where to add the data, in
pieces of any length. From 2.0.0 on.

```ts
import { HashingAlgorithm } from 'kmipkit';

const parts = await client.hashParts({ hashingAlgorithm: HashingAlgorithm.SHA_256 });
try {
  for (const block of [Buffer.from('one '), Buffer.from('two')]) await parts.add(block);
  const { data: digest } = await parts.finish();
  console.log(digest?.toString('hex'));
} finally {
  await parts.close();
}
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#large-data-and-files)**: the
  server sees 32 bytes of it, and the IV and the tag are not lost. This is for data that the server
  itself has to process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `finish`.
- **What a *Decrypt* gives before `finish` is not verified**: it is an `Unverified`
  (`unverifiedBytes`). Keep it apart until `finish` ends well, and delete all of it if it does not.
  Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated in
  another way.
- What could not be added, for any reason, closes the parts, and the data begins again. So does a
  `signal`, at any moment. No part is sent twice, whatever `retry` says.
- Meanwhile the client sends nothing else: it is an `InvalidArgument`. A client of an `AsyncPool`
  (`await pool.acquire()`) has them too. They are of the classes `Parts`, `EncryptParts` and
  `DecryptParts`.
- `file(path)` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunction.QUERY_CAPABILITIES` is where
  one says it. How much data it takes is its own limit too: one may keep all of it until the tag,
  and refuse it at the end.

To write each request by hand there are `initIndicator`, `correlationValue` and `finalIndicator`:
the first and the last say so, and each after the first gives the *Correlation Value* of the answer
to the first (KMIP 2.1, section 6.1).

## In a batch

In a batch, the data of a request can be what an earlier one produced, and
its key the object an earlier one made, so that neither leaves the server
([batches](batches.md#chaining-requests)).

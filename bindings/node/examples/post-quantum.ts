// Post-quantum keys that never leave the server: sign and verify with ML-DSA,
// and agree on an AES key with ML-KEM.
//
// It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
// *Encapsulate* and *Decapsulate*, and the library then refuses the first
// request without sending it.
//
//     node post-quantum.ts

import type { Client, Identifier } from 'kmipkit';
import {
  Attributes,
  BlockCipherMode,
  CreateKeyPairRequest,
  CryptographicAlgorithm,
  cryptographicParameters,
  CryptographicUsageMask,
  DerivationMethod,
  HashingAlgorithm,
  Item,
  KemAlgorithm,
  ObjectType,
  Tag,
  ValidityIndicator,
} from 'kmipkit';

import { retire, run } from './_common.ts';

const now = () => Math.floor(Date.now() / 1000);

/** A new key pair, Active: its private key and its public key.
 *
 * The algorithm says the parameter set, which fixes the sizes: there is no *Cryptographic Length* to
 * give, so the request is written with its fields, and not with the arguments of
 * `client.createKeyPair(algorithm, length, purpose)`. */
async function activePair(
  client: Client,
  algorithm: CryptographicAlgorithm,
  usage: [number, number],
  made: Identifier[],
): Promise<[Identifier, Identifier]> {
  const pair = await client.send(
    new CreateKeyPairRequest({
      commonAttributes: new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm),
      privateKeyAttributes: new Attributes().addUsage(usage[0]),
      publicKeyAttributes: new Attributes().addUsage(usage[1]),
    }),
  );
  const keys: [Identifier, Identifier] = [
    pair.privateKeyUniqueIdentifier,
    pair.publicKeyUniqueIdentifier,
  ];
  made.push(...keys);
  for (const key of keys) await client.activate(key);
  return keys;
}

/** ML-DSA (FIPS 204): the private key signs, the public key verifies. */
async function signatures(client: Client, made: Identifier[]): Promise<void> {
  const [privateKey, publicKey] = await activePair(
    client,
    CryptographicAlgorithm.ML_DSA_65,
    [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
    made,
  );
  const document = Buffer.from('pay 100 to Ana');
  const { signatureData } = await client.sign(privateKey, document);
  if (signatureData === null) throw new Error('the server did not return the signature');
  console.log(`ML-DSA-65: a signature of ${String(signatureData.length)} bytes`);

  for (const [what, data] of [
    ['the document', document],
    ['an altered document', Buffer.from('pay 900 to Ana')],
  ] as const) {
    const verified = await client.signatureVerify(publicKey, data, signatureData);
    const valid = verified.validityIndicator === ValidityIndicator.VALID;
    console.log(`${what}: valid = ${String(valid)}`);
  }
}

/** ML-KEM (FIPS 203): the sender, with the public key, and the receiver, with the private key, end with
 * the same secret, and an AES key from it. Here one program is both. */
async function keyAgreement(client: Client, made: Identifier[]): Promise<void> {
  const [privateKey, publicKey] = await activePair(
    client,
    CryptographicAlgorithm.ML_KEM_768,
    [CryptographicUsageMask.KEY_AGREEMENT, CryptographicUsageMask.KEY_AGREEMENT],
    made,
  );

  // The secret is a Secret Data object that other keys are derived from.
  const how = {
    cryptographicParameters: cryptographicParameters({ kemAlgorithm: KemAlgorithm.MLKEM }),
    attributes: new Attributes()
      .addUsage(CryptographicUsageMask.DERIVE_KEY)
      .addDateTime(Tag.ACTIVATION_DATE, now()),
  };
  const sent = await client.encapsulate({ uniqueIdentifier: publicKey, ...how });
  made.push(sent.uniqueIdentifier);
  console.log(`ML-KEM-768: ${String(sent.data.length)} bytes to send`);

  // Only `sent.data` travels from one to the other.
  const received = await client.decapsulate({
    uniqueIdentifier: privateKey,
    data: sent.data,
    ...how,
  });
  made.push(received.uniqueIdentifier);

  const senderKey = await aesKey(client, sent.uniqueIdentifier, made);
  const receiverKey = await aesKey(client, received.uniqueIdentifier, made);

  // AES-GCM decrypts only with the key it was encrypted with. That is also the
  // check that both have the same secret: ML-KEM gives no error, but another
  // secret, when what was sent arrives changed.
  const gcm = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
  });
  const encrypted = await client.encrypt(senderKey, Buffer.from('hello, receiver'), {
    cryptographicParameters: gcm,
  });
  const decrypted = await client.decrypt(receiverKey, encrypted.data, {
    cryptographicParameters: gcm,
    ivCounterNonce: encrypted.ivCounterNonce,
    authenticatedEncryptionTag: encrypted.authenticatedEncryptionTag,
  });
  console.log(`the receiver reads: ${decrypted.data?.toString() ?? 'nothing'}`);
}

/** How the AES key comes from the secret: HKDF (RFC 5869), as is usual with ML-KEM. For a server
 * without it, another that derives from a *Secret Data*, such as HMAC: both sides use the same one. */
const DERIVATION = DerivationMethod.HKDF;

/** An AES-256 key derived from a shared secret with `DERIVATION` and SHA-256. The same secret and the
 * same *Derivation Data* give the same key on both sides. */
async function aesKey(client: Client, secret: Identifier, made: Identifier[]): Promise<Identifier> {
  const { uniqueIdentifier } = await client.deriveKey({
    objectType: ObjectType.SYMMETRIC_KEY,
    uniqueIdentifiers: [secret],
    derivationMethod: DERIVATION,
    derivationParameters: Item.structure(
      Tag.DERIVATION_PARAMETERS,
      cryptographicParameters({ hashingAlgorithm: HashingAlgorithm.SHA_256 }),
      Item.bytes(Tag.DERIVATION_DATA, Buffer.from('kmipkit example, messages')),
    ),
    attributes: new Attributes()
      .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
      .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
      .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
      .addDateTime(Tag.ACTIVATION_DATE, now()),
  });
  made.push(uniqueIdentifier);
  return uniqueIdentifier;
}

await run(async (client) => {
  // What was made, to remove it at the end whatever happens.
  const made: Identifier[] = [];
  try {
    await signatures(client, made);
    await keyAgreement(client, made);
  } finally {
    for (const identifier of made.reverse()) await retire(client, identifier);
  }
});

// The policy changes, and the program follows it: a key of 128 bits is replaced
// by one of 256, what it encrypted is encrypted again, and a document gets two
// signatures, of two algorithms. It destroys at the end only the keys it made.
// The server is named as for every example (_common.ts).
//
//     node policy-migrate.ts

import type { Identifier } from 'kmipkit';
import {
  BlockCipherMode,
  Client,
  CryptographicAlgorithm,
  cryptographicParameters,
  HashingAlgorithm,
  Id,
  MaskGenerator,
  PaddingMethod,
} from 'kmipkit';
import type { SignatureCheck } from 'kmipkit-agility';
import {
  AgilityError,
  AgilityStatus,
  encryptedOf,
  Guard,
  Mode,
  Policy,
  SignatureState,
} from 'kmipkit-agility';

import { options, retire, uniqueName } from './_common.ts';

const ARCHIVE = `format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 128
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  archive-ed25519:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
`;

const guard = new Guard(Policy.fromYaml(ARCHIVE), Mode.ENFORCE);
const client = await Client.connect(options(guard.hook));
/** Each key made, to be destroyed at the end. */
const mine: Identifier[] = [];

/** An Active key, or a pair, by recipe. */
async function make(recipe: string, name: string): Promise<Identifier> {
  const { uniqueIdentifier, publicKey } = await guard.createKey(client, recipe, name);
  for (const key of publicKey === null ? [uniqueIdentifier] : [uniqueIdentifier, publicKey]) {
    mine.push(key);
    await client.activate(key);
  }
  return uniqueIdentifier;
}

async function data(name: string): Promise<void> {
  const old = await make('archive-dek', name);
  const letter = Buffer.from('letter 1: dear all');
  const shelf = Buffer.from('shelf 7');
  const parameters = {
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    cryptographicAlgorithm: CryptographicAlgorithm.AES,
  };
  const gcm = cryptographicParameters(parameters);
  // To encrypt, the server makes the IV, and returns it.
  const gcmRandomIv = cryptographicParameters({ ...parameters, randomIv: true });
  const answer = await client.encrypt(old, letter, {
    cryptographicParameters: gcmRandomIv,
    authenticatedEncryptionAdditionalData: shelf,
  });
  // What the program keeps: all that Decrypt needs.
  const kept = encryptedOf(answer, {
    authenticatedEncryptionAdditionalData: shelf,
    cryptographicParameters: gcm,
  });

  // The policy asks for 256 bits from now on.
  guard.setPolicy(Policy.fromYaml(ARCHIVE.replace('Length: 128', 'Length: 256')));
  // [migrate]
  const migrated = await guard.migrate(client, 'archive-dek', name);
  if (migrated !== null) {
    mine.push(migrated.created.uniqueIdentifier);
    // The new key was made all the same: with a problem that the name did not
    // move, migrate again goes on with it. JSON.stringify escapes the server's
    // text.
    console.log(`migrated, with ${String(migrated.problems.length)} problems`);
    for (const { kind, message } of migrated.problems) {
      console.log(`problem: ${kind}: ${JSON.stringify(message)}`);
    }
  }
  const again = await guard.migrate(client, 'archive-dek', name);
  console.log(`there is nothing more to migrate: ${String(again === null)}`);
  // [/migrate]

  // [reencrypt]
  // First without the plaintext leaving the server; if it cannot, this program
  // accepts that it comes and goes back.
  const how = { cryptographicParameters: gcmRandomIv };
  const moved = await guard
    .reencrypt(client, 'archive-dek', name, kept, how)
    .catch((why: unknown) => {
      if (!(why instanceof AgilityError) || why.status !== AgilityStatus.PLAINTEXT_NEEDED) {
        throw why;
      }
      console.log('the server needs the plaintext to come to the program');
      return guard.reencrypt(client, 'archive-dek', name, kept, {
        ...how,
        throughTheClient: true,
      });
    });
  if (moved !== null) {
    // Here a program stores all of `moved`, and only then drops `kept`.
    const { uniqueIdentifier } = moved;
    const key = moved.reference ? Id.reference(uniqueIdentifier) : uniqueIdentifier;
    const read = await client.decrypt(key, moved.data, {
      cryptographicParameters: gcm,
      ivCounterNonce: moved.ivCounterNonce,
      authenticatedEncryptionTag: moved.authenticatedEncryptionTag,
      authenticatedEncryptionAdditionalData: moved.authenticatedEncryptionAdditionalData,
    });
    console.log(`the letter is read with the new key: ${String(read.data?.equals(letter))}`);
  }
  // [/reencrypt]
}

const STATES = new Map<number, string>(
  Object.entries(SignatureState).map(([name, value]) => [value, name.toLowerCase()]),
);

const shown = (checks: readonly SignatureCheck[]): string =>
  checks.map(({ state }) => STATES.get(state) ?? '?').join(', ');

async function signatures(rsa: string, ed25519: string): Promise<void> {
  // [sign]
  const contract = Buffer.from('contract 1');
  // An RSA key has to be told how it signs; Ed25519 has one way.
  const pss = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.RSA,
    paddingMethod: PaddingMethod.PSS,
    hashingAlgorithm: HashingAlgorithm.SHA_256,
    saltLength: 32, // that of the digest
    maskGenerator: MaskGenerator.MGF1,
    maskGeneratorHashingAlgorithm: HashingAlgorithm.SHA_256,
  });
  const signed = await guard.signDual(
    client,
    [
      { recipe: 'archive-rsa', name: rsa, cryptographicParameters: pss },
      { recipe: 'archive-ed25519', name: ed25519 },
    ],
    contract,
  );
  // It returns only if both are good.
  const checks = await guard.verifyDual(client, contract, signed);
  console.log(`the two signatures: ${shown(checks)}`);
  // [/sign]

  // [altered]
  // One that is not right is enough to refuse both, by default.
  const wrong = Buffer.from(signed[0].signature);
  wrong.writeUInt8(wrong.readUInt8(0) ^ 1, 0);
  const altered = [{ ...signed[0], signature: wrong }, signed[1]] as const;
  try {
    await guard.verifyDual(client, contract, altered);
  } catch (why) {
    if (!(why instanceof AgilityError) || why.checks === null) throw why;
    console.log(`with one altered, refused: ${shown(why.checks)}`);
  }
  const one = await guard.verifyDual(client, contract, altered, { oneIsEnough: true });
  console.log(`if one is enough: ${shown(one)}`);
  // [/altered]
}

try {
  await data(uniqueName('archive'));
  const [rsa, ed25519] = [uniqueName('rsa'), uniqueName('ed25519')];
  await make('archive-rsa', rsa);
  await make('archive-ed25519', ed25519);
  await signatures(rsa, ed25519);
} finally {
  for (const key of mine) await retire(client, key);
  await client.close();
}

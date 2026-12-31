# Crypto-agility in Node.js

The package `kmipkit-agility` brings [crypto-agility](../agility.md) to
Node.js: policies kept outside the program, applied to every request of a
client, keys made by recipe, rotated and migrated, and policies kept up to date
from a folder, a KMS or a [central server](../agility/central-server.md). A
program that does not use it does not install it.

It has what the C library of crypto-agility has
([its guide](../c/agility.md)).

What crypto-agility does not do in any language:
[what it is not](../agility.md#what-it-is-not).

## Installing

```bash
npm install kmipkit kmipkit-agility
```

The [files of the release](install.md#from-npm) can be installed instead. For
a commit that is not released, build it from the repository, as the
[README](../../bindings/node-agility/README.md) says.

- `kmipkit` is a peer dependency, of the same minor version: the package
  reaches its own C library, `kmipkit_agility_c`, through the addon of
  `kmipkit`, and has none of its own.
- The library is inside the package, for the platforms of `kmipkit`
  ([which](install.md)), and chosen as that one is: `KMIPKIT_OPENSSL` says
  which OpenSSL, `KMIPKIT_AGILITY_LIBRARY` names a file of yours, and
  `loadLibrary(path)` of this package loads it.

## What there is

| Name | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.fromYaml(text)`, `fromFile(path)`, `fromSignedYaml(text, keys)`; its `name`, `version`, `serial`, `deprecated` and `recipes`. `recipe(name)` is what a recipe says, a `Recipe`: `makes`, the request that makes the key, and `rotateEverySeconds`. `under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.4.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`; `signWith(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or `null` for a key that signs the text itself, from 1.4.0 on), and a public key they are checked with; from PEM: give a private one as a `Buffer`, and erase it. |
| `Guard` | Policies applied to every request: `new Guard(policy, mode)` or `await store.guard(mode)`; `hook` for the client, `createKey`, `keyRequest`, `onFinding`, `setPolicy`, `mode`, `tag`, `policies()`, `decide(message)`, and what the next sections have. |
| `Mode` | `OFF`, `WARN` (only report), `ENFORCE`. A guard always asks for it: there is no mode by default. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `APPLICATION_SPECIFIC_INFORMATION` (the default), `VENDOR_ATTRIBUTE`, `DESCRIPTION`, `OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)). |
| `Finding`, `FindingKind` | What a rule did or found: `policy`, `rule`, `kind` (`REFUSED`, `WARNED`, `FILLED`, `UNAVAILABLE`, `NOT_MARKED`), `operation`, `message`, `enforced`. |
| `Created` | The key `createKey` made: `uniqueIdentifier` and, of a pair, `publicKey`. Each identifier that these results have (also those below) is an `Identifier`: the text or, if a server of KMIP 3.0 names its keys with a *Reference*, an `Id.reference` (from 1.5.0 on). A request takes it as it is; `String(identifier)` is its text. |
| `Source`, `Connection`, `OptionsConnection`, `Store`, `StoreOptions`, `Change`, `ChangeKind`, `Stored`, `Unavailable` | [Policies kept outside the program](#policies-kept-outside-the-program-the-store). |
| `certificates`, `renewCertificate` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal). |
| `inventory`, `Inventory` | The keys a client sees, [without policies](#what-is-in-the-kms-without-policies) (from 1.4.0 on) or [against those of a guard](#keys-by-name-rotation-and-the-inventory). |
| `CentralServer`, `ClientReport`, `Delivery`, `DeliveryAnswer`, `CentralOptions`, `validate`, `deprecate`, `restore`, `checkWithServer` | [The central server](#a-central-server), and its commands. |
| `loadProfile(path)`, `loadProfileText(text)` | Load a [server profile](../profiles/format.md) for the `profile` of a `Connection`. From 1.6.0 on one loaded with the core's `Profile.load` is there too, and needs no call of this. |
| `AgilityError`, `AgilityStatus` | What went wrong: `status`, the same as text in `code` (`KMIP_AGILITY_INVALID_POLICY`), and for a policy that cannot be read, its `line`, `column` and `key` (`AgilityErrorFields`). What the server or the connection says is a `KmipError` of the core. |

Of the statuses, `CONFIGURATION` is a setting that cannot be used,
`INVALID_REQUEST` a recipe that the KMIP version cannot say, `INVALID_POLICY`
a policy that is not valid or not signed as asked, `IO` a file that cannot be
read, `SIGNATURE` a key that cannot be, `UNAVAILABLE` a source that cannot
give its policies, `FAILED` a command that could not do its work,
`INVALID_ARGUMENT` and `INTERNAL` what they say; the others are in the
sections below.

**What waits, and what does not.** What asks a server or reads a folder gives a
promise and runs off the event loop. The policies themselves are evaluated on
it: `decide`, `keyRequest`, `Policy.fromYaml`, `fromFile` and `loadProfile`
(which read one file, as `readFileSync`) are synchronous, and so is the hook of
each request.

**Closing.** `Policy`, `Guard` and the keys are memory: `dispose()`, or
`using`. `Store` and `CentralServer` have a thread and connections:
`await close()`, or `await using`. A guard that was disposed of refuses every
request. A guard of a store keeps the store alive; a store that is closed
leaves its guards with the policies they have.

**Listeners** (`onFinding`, `onChange`) are told a moment after, on the event
loop, and nothing waits for them: one may use its guard or its store. What it
throws is a warning of the process.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `Refused`
([`policy.ts`](../../bindings/node-agility/examples/policy.ts)):

<!-- node-example: bindings/node-agility/examples/policy.ts#guard -->
```ts
const policy = Policy.fromFile(process.argv[2] ?? 'docs/agility/samples/payments.yaml');
const guard = new Guard(policy, Mode.ENFORCE);
// The guard is the hook of the client: every request goes through it.
const client = await Client.connect(options(guard.hook));
try {
  await example(client, guard);
} finally {
  await client.close();
}
```

<!-- node-example: bindings/node-agility/examples/policy.ts#example -->
```ts
async function example(client: Client, guard: Guard): Promise<void> {
  // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to encrypt
  //    and decrypt. The program names no algorithm.
  const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  console.log(`made ${String(key.uniqueIdentifier)} as the recipe payments-dek says`);
  try {
    // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
    const made = await client.send(symmetricKey(CryptographicAlgorithm.DES, 64));
    await retire(client, made.uniqueIdentifier);
    throw new Error('the policy did not refuse a DES key');
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`refused, as the policy says: ${error.message}`);
  } finally {
    await retire(client, key.uniqueIdentifier);
  }
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityError` with `REFUSED`, before anything is sent. To send the request
another way (in a batch, with other options), `keyRequest` gives it:

```ts
import { CreateRequest } from 'kmipkit';
import type { Guard } from 'kmipkit-agility';

async function makeOrders(guard: Guard) {
  const request = guard.keyRequest('payments-dek', 'orders', client.version);
  if (!(request instanceof CreateRequest)) throw new Error('the recipe is of a pair');
  return await pool.use((client) => client.send(request));
}
```

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

| Item | What it is |
|---|---|
| `guard.key(client, name)` | The identifier of the *Active* key named `name`. |
| `guard.keyOrCreate(client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `createKey`. A `KeyInUse`: `key`, `created` (whether this call made it) and `left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.rotate(client, recipe, name, offset?)` | Gives it new material. `offset` is the seconds until the new key is *Active*. Gives a `Rotated`. |
| `guard.rotateIfDue(client, recipe, name, offset?)` | The same if the key is older than the `rotate_every` of its recipe; if not, `null`. |
| `guard.inventory(client, pageSize?, options?)` | Every key the client sees: an `Inventory`. `pageSize` is the *Maximum Items* of each *Locate* (500). `InventoryOptions` has the `timeLimitMs`, from 1.6.0 on: how long it may take in all ([how long it may take](../agility.md#the-inventory)), an hour without it, and with 0; negative, for as long as it takes; and the [`signal`](#with-an-asyncpool-and-stopping-a-task). |
| `Rotated` | `created` and `replaced`, a `Created` each; `state`, `publicState`, `replacedState` and `replacedPublicState`, read afterwards (`null` if one could not be); and `problems`. |
| `RotationProblem`, `RotationProblemKind` | The `message`, with the identifier of the key, and the `kind`: `'name not moved'`, `'not active'`, `'dates'`, `'replaced not active'`, `'not marked'`, `'unread'`, `'not as recipe'` ([what to do with each](../agility.md#rotating-a-key)); `'other'`, one of a later library. |
| `Inventory`, `InventoryKey` | The `keys`, and whether they are `complete`; `csv()` and `cbom()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory)): the `keys` there are, so `new Inventory(some, complete)` writes only those, or as the program changed them (from 1.4.0 on; before, what the server had said). Of each: `uniqueIdentifier`, `objectType`, `names`, `state`, `algorithm`, `length`, `quantumSafe`, `madeUnder`, `policies` and `recipe` (those its mark names), `today`, `due` and `error`, why it could not be read. What is not known is `null`. |
| `MadeUnder` | `'in force'`, `'other'`, `'unmarked'`, `'unknown'`; `'not asked'`, [without policies](#what-is-in-the-kms-without-policies). |
| `RulesToday` | Whether the rules would allow the key today: `rules` (`'allowed'`, `'refused'`, `'unknown'`; `'not asked'`, [without policies](#what-is-in-the-kms-without-policies)), the `policy` and the `rule` that refuse it, and `why`. |
| `MarkedPolicy` | The `name`, `version` and `serial` (a `bigint`) of a policy in a mark. |

What fails is an `AgilityError` whose `status` is `NOT_FOUND` (no *Active* key
has the name; if a *Pre-Active* one has, the message has its identifier),
`SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN` (the server did not say something that
has to be known), `EXPIRED` (the new key could not protect data) or `REFUSED`;
or what the request failed with, as it is: the core's `KmipError`.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)). Once the server has made the new
key, a rotation does not fail, whatever the requests that follow do: **look at
`problems`**. A rotation is not cancelled once begun: a program that ends
awaits it first.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does with `JSON.stringify`
([`policy-rotate.ts`](../../bindings/node-agility/examples/policy-rotate.ts)):

<!-- node-example: bindings/node-agility/examples/policy-rotate.ts#rotate -->
```ts
// A key is made Pre-Active: the program activates it, once.
const made = await guard.createKey(client, 'orders-dek', name);
mine.push(made.uniqueIdentifier);
await client.activate(made.uniqueIdentifier);

// The key in use, by its name. What is kept is the identifier of the key with
// the data, not the name: the name will lead to another key.
const key = await guard.key(client, name);
const order = Buffer.from('order 1: 3 pens');
const gcm = {
  blockCipherMode: BlockCipherMode.GCM,
  ivLength: 96, // in bits
  tagLength: 16, // in bytes: GCM needs both
  cryptographicAlgorithm: CryptographicAlgorithm.AES,
};
// To encrypt, the server makes the IV, and returns it.
const encrypted = await client.encrypt(key, order, {
  cryptographicParameters: cryptographicParameters({ ...gcm, randomIv: true }),
});

// Just made, it is not due: nothing happens.
const due = await guard.rotateIfDue(client, 'orders-dek', name);
console.log(`rotated because it was due: ${String(due !== null)}`);
if (due !== null) mine.push(due.created.uniqueIdentifier);

// New material now, whatever its age.
const rotated = await guard.rotate(client, 'orders-dek', name);
mine.push(rotated.created.uniqueIdentifier);
console.log(
  `rotated: the new key is ${shown(rotated.state)}, ` +
    `the old one ${shown(rotated.replacedState)}`,
);
// The new key was made all the same: whether the program can go on with it
// depends on the kind of each problem. JSON.stringify escapes the server's text.
for (const { kind, message } of rotated.problems) {
  console.log(`problem: ${kind}: ${JSON.stringify(message)}`);
}
const inUse = (await guard.key(client, name)) === rotated.created.uniqueIdentifier;
console.log(`the name leads to the new key: ${String(inUse)}`);

// With the identifier kept, what the old key encrypted is still read.
const read = await client.decrypt(key, encrypted.data, {
  cryptographicParameters: cryptographicParameters(gcm),
  ivCounterNonce: encrypted.ivCounterNonce,
  authenticatedEncryptionTag: encrypted.authenticatedEncryptionTag,
});
console.log(`the old order is read: ${String(read.data?.equals(order))}`);
```

The inventory:

<!-- node-example: bindings/node-agility/examples/policy-rotate.ts#inventory -->
```ts
// Every key this client can see; shown, only those of this example.
const inventory = await guard.inventory(client);
console.log(`every page was read: ${String(inventory.complete)}`);
for (const found of inventory.keys) {
  if (!mine.some((key) => String(key) === String(found.uniqueIdentifier))) continue;
  const { rules, rule, why } = found.today;
  console.log(
    `${found.names.length > 0 ? 'the new key' : 'the old key'}, ${shown(found.state)}: ` +
      `made under "${found.madeUnder}", ` +
      `${rules === 'allowed' ? 'allowed today' : `${rule ?? rules}: ${JSON.stringify(why)}`}, ` +
      `due: ${String(found.due)}`,
  );
}
// The same inventory as a CycloneDX CBOM, for tools that read one.
const cyclonedx16 = inventory.cbom().includes('"specVersion": "1.6"');
console.log(`the CBOM is CycloneDX 1.6: ${String(cyclonedx16)}`);
```

### With an AsyncPool, and stopping a task

These methods and `createKey`, [`inventory`](#what-is-in-the-kms-without-policies)
without policies, [`certificates` and `renewCertificate`](#certificates-that-expire-and-their-renewal)
and [`policy.check`](#whether-a-kms-can-make-the-keys) take a `Client`, one that a
`Pool` lends or, from 1.4.0 on, an `AsyncPool`, in the same argument. They give,
and fail with, the same. Through an `AsyncPool` a task keeps no thread while it
waits, its requests take whichever connection is free, one after the other, and
the hook of the pool sees each.

From 1.4.0 on, all of them take the `signal` of an `AbortController`, which stops
them: in their options, or in an object as last argument.

```ts
import type { AsyncPool, Identifier } from 'kmipkit';
import type { Guard } from 'kmipkit-agility';

async function rotateOver(pool: AsyncPool, guard: Guard): Promise<Identifier> {
  const signal = AbortSignal.timeout(30_000);
  const rotated = await guard.rotate(pool, 'orders-dek', 'orders', null, { signal });
  for (const { kind, message } of rotated.problems) console.warn(kind, message);
  return rotated.created.uniqueIdentifier;
}
```

Once it is aborted nothing more is sent, and the task fails with the
[`CancelledError`](concurrency.md#cancelling-a-request) of the core, whose `cause`
is the `reason` of the signal. Its `nothingWasSent` is true if the task had sent
none of its requests. What only reads, encrypts, signs or verifies does not wait for the
request under way in an `AsyncPool`; with a `Client`, which nothing interrupts, it
does. `createKey`, `rotate`, `rotateIfDue`, `migrate` and `renewCertificate` wait
for it with both, within its [time limit](settings.md): its answer may be the identifier of a new
key. If the server had made the key, or the certificate, they do not fail: they
give it, with what was left to do in its `problems`. If it is that request that
fails, they fail with its error: the server may have made it.

### A request at a time

From 1.6.0 on, each task has another pair, with `Steps` at the end, which takes the version of KMIP in place of the
client and gives a `Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).

| With a `Client` or an `AsyncPool` | A request at a time |
|---|---|
| `guard.key`, `guard.rotate`, `guard.rotateIfDue` | `guard.keySteps`, `guard.rotateSteps`, `guard.rotateIfDueSteps` |
| `guard.inventory`, `guard.migrate`, `guard.reencrypt` | `guard.inventorySteps`, `guard.migrateSteps`, `guard.reencryptSteps` |
| `guard.planMigration` | `guard.planMigrationSteps` |
| `guard.signDual`, `guard.verifyDual` | `guard.signDualSteps`, `guard.verifyDualSteps` |
| `inventory`, `certificates`, `renewCertificate` | `inventorySteps`, `certificatesSteps`, `renewCertificateSteps` |

```ts
import type { Client } from 'kmipkit';
import type { Guard, Rotated } from 'kmipkit-agility';

async function rotateByHand(client: Client, guard: Guard): Promise<Rotated> {
  const steps = guard.rotateSteps(client.version, 'orders-dek', 'orders');
  for (let asked = await steps.next(); asked.length > 0; asked = await steps.next()) {
    try {
      steps.answer(await client.sendRaw(asked[0]!.request));
    } catch (error) {
      steps.fail(error);
    }
  }
  return await steps.result();
}
```

Of these tasks only `reencryptSteps` gives several `Step` at once. Send them in one batch, in their
order, with `batch.ephemeral` on those that are `ephemeral`, and call `steps.answer` with what
`results.get` gives for each, or `steps.fail` once if the batch fails. `next` fails with an `Error`, and
changes nothing, if an answer is missing. `close` before the end stops the task: `result` gives the new key if
there is one, and otherwise fails with a `CancelledError`.

## Certificates that expire, and their renewal

What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `certificates(client, withinMs, options?)` | The certificates the client sees: a `CertificateInventory`. `withinMs` is in milliseconds; `CertificatesOptions` has the `pageSize`, the *Maximum Items* of each *Locate* (500), the `timeLimitMs` of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory), and the [`signal`](#with-an-asyncpool-and-stopping-a-task). |
| `renewCertificate(client, certificate, options?)` | Has the server issue it again: a `Renewed`. `certificate` and the `publicKey` may be an `Id.reference`, a *Reference* of KMIP 3.0 (from 1.4.0 on). `RenewalOptions`, all of which may be left out: `offset`, in seconds; `publicKey`, that of a new pair of the server; `certificateRequest`, a PKCS#10 one, DER or PEM; the `attributes` of the request, an array of `Item`; and the [`signal`](#with-an-asyncpool-and-stopping-a-task). A new certificate made by a *Certify* is named with `RENEWING_SUFFIX` until it takes the name. |
| `CertificateInventory`, `InventoryCertificate` | The `certificates`, and whether they are `complete`. Of each: `uniqueIdentifier`, `names`, `state`, `subject`, `alternativeNames`, `issuer`, `serialNumber`, `notBefore`, `notAfter`, `publicKey`, `replacedBy`, `expiring` and `error`; from 1.4.0 on, `signatureAlgorithm` (its name in OpenSSL), `keyAlgorithm` (that of its public key, its name in KMIP) and `keyLength` (of an RSA, a DSA or an EC key). What is not known is `null`. |
| `Renewed` | `created` and `replaced`, an `InventoryCertificate` each, read afterwards; and the `problems`, each a `RotationProblem`. `'not as replaced'` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known (`expiring` is `null`) is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `AgilityError` whose `status` is `NOT_KNOWN` (the certificate or its *State* cannot be read),
`SEVERAL` (it is not known which one renews it) or `REFUSED` (what is asked cannot be done);
or what the request failed with, as it is.
Once there is one it does not fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `inspect` of `node:util`
([`certificate-expiry.ts`](../../bindings/node-agility/examples/certificate-expiry.ts)). Without
an argument it lists, and with an identifier it renews that certificate:

<!-- node-example: bindings/node-agility/examples/certificate-expiry.ts#expiring -->
```ts
async function expiring(client: Client): Promise<void> {
  const month = 30 * 24 * 60 * 60 * 1000;
  const found = await certificates(client, month);
  if (!found.complete) console.log('the server did not give every certificate it says it has');
  for (const one of found.certificates) {
    // `inspect` escapes the server's text.
    const [id, subject] = [inspect(one.uniqueIdentifier), inspect(one.subject)];
    if (one.expiring === null) {
      // Not a no: somebody has to look at it.
      console.log(`not known: ${id}: ${inspect(one.error)}`);
    } else if (one.expiring) {
      console.log(`expires: ${id}, ${subject}, at ${one.notAfter!.toISOString()}`);
    }
  }
}
```

<!-- node-example: bindings/node-agility/examples/certificate-expiry.ts#renew -->
```ts
async function renew(client: Client, identifier: Identifier): Promise<void> {
  // Of a new key: with its publicKey, or a certificateRequest.
  const { created, problems } = await renewCertificate(client, identifier);
  console.log(`renewed: ${inspect(created.uniqueIdentifier)} replaces ${inspect(identifier)}`);
  for (const { kind, message } of problems) {
    console.log(`look at it before you install it: ${kind}: ${inspect(message)}`);
  }
  // The old one is still in the server, and Active: revoke it once the new one
  // is installed everywhere.
}
```

## What is in the KMS, without policies

From 1.4.0 on. For a program that has no policies and wants to know what is in
the KMS: a client is enough, with no guard. What the CBOM says of a certificate,
and what an inventory without policies leaves out: [the certificates in the
CBOM](../agility.md#the-certificates-in-the-cbom) and [without
policies](../agility.md#without-policies).

| Item | What it is |
|---|---|
| `inventory(client, pageSize?, options?)` | Every key the client sees, compared with nothing: a promise of an `Inventory`, as that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `madeUnder` and `today.rules` are `'not asked'`, `policies` is empty, and `recipe` and `due` are `null`. `error` also says which attribute the server gave and cannot be read. |
| `inventory.cbom(certificates)` | The CBOM with the `CertificateInventory` that `certificates` gave, of this inventory or of a guard's. `inventory.cbom()` has the keys only. No request is sent. It writes the keys and the certificates there are now, also those of a copy that your program changed. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`kms-cbom.ts`](../../bindings/node-agility/examples/kms-cbom.ts) prints the
CBOM of a KMS and changes nothing:

<!-- node-example: bindings/node-agility/examples/kms-cbom.ts#cbom -->
```ts
async function cbom(client: Client): Promise<string> {
  const keys = await inventory(client);
  for (const { uniqueIdentifier, error } of keys.keys) {
    // `inspect` escapes the server's text.
    if (error !== null) console.error(`not read: ${inspect(uniqueIdentifier)}: ${inspect(error)}`);
  }
  // The time is for `expiring`, which a CBOM does not say.
  return keys.cbom(await certificates(client, 0));
}
```

## Migration, re-encryption and two signatures

> [!WARNING]
> **The old key has the data.** Nothing here destroys a key: keep the old one while anything
> is under it, and store what was encrypted again whole before you let go of what it replaces.

What each does, and what to be careful with, in every language:
[another algorithm: migration](../agility.md#another-algorithm-migration).

| Item | What it is |
|---|---|
| `guard.migrate(client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `Rotated`, or `null` if there was nothing to do. The new key is named with `MIGRATING_SUFFIX` until it gets the name. |
| `guard.migrate(client, recipe, name, { trial: false })` | The same, with `MigrateOptions`: without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.planMigration(client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `MigrationPlan`, with a `PlannedKey` for each key, whose `text` says it all, or `null` if there is nothing to do. From 2.0.0 on. |
| `guard.reencrypt(client, recipe, name, data, options?)` | Encrypts under the key in use what an old key encrypted: an `Encrypted`, or `null` if that key had encrypted it already. `ReencryptOptions`: `cryptographicParameters`, those of the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*), `throughTheClient`, and `oldKeys`. |
| `guard.signDual(client, keys, data)` | Two signatures of `data`, with the keys of two `SignWith`: two `KeySignature`, in the same order. |
| `guard.verifyDual(client, data, signatures, options?)` | Gives what each is, two `SignatureCheck`, only if the two are what was asked for. `VerifyDualOptions`: `oneIsEnough`, `acceptDenied`, `withoutPrivateKey`. |
| `Encrypted`, `EncryptedFields` | All that *Decrypt* needs: `uniqueIdentifier` of the key, `data`, `ivCounterNonce`, `authenticatedEncryptionTag`, `authenticatedEncryptionAdditionalData`, `cryptographicParameters` (an `Item`) and `reference` (as in `KeySignature`). `encryptedOf(answer, more?)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference* (from 1.5.0 on). Store all of it, and the old one until then. |
| `OldKey` | What the program knows of an old key, for `oldKeys` (from 1.6.0 on): its `uniqueIdentifier`, the `cryptographicParameters` the data under it has to say, or `null`, and `reference`. The key and the parameters of the data have to be those of one of them; other data is `REFUSED`, and is not decrypted. Without `oldKeys`, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `SignWith` | A `recipe`, a `name`, and `cryptographicParameters` if needed. |
| `KeySignature` | `publicKey`, `signature`, `cryptographicParameters` and `reference`: whether the public key is a *Reference* of KMIP 3.0, also in what `signDual` gives from a server that names its keys so; not there if it is not one (from 1.4.0 on). Keep it with the rest; in a request of your own, such a key is `Id.reference(publicKey)`. |
| `SignatureCheck`, `SignatureState` | The `state` (`VALID`, `INVALID`, `DENIED`, `UNKNOWN`) and, of the last two, `why`. |

By default each is as safe as it can be. `throughTheClient` lets the plaintext
come to this program and go back: it is never given nor logged, and the package
and the library erase the memory it was in. `oneIsEnough` accepts one valid
signature; `acceptDenied`, one whose key or parameters the policies in force
refuse, or when none is in force; `withoutPrivateKey`, one whose private key
the server does not say.

They fail as a rotation does, and with four statuses more:

| `status` | What it is |
|---|---|
| `UNFINISHED` | Of a migration: there are keys of an earlier one it does not go on with. `error.unfinished` is an `Unfinished`: the key `named`, or `null`; those `replaced`, **which have the data: do not destroy them**; and the new ones, `waiting`. The message says what to do. Of `keyOrCreate` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PLAINTEXT_NEEDED` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `WRONG_DATA` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `NOT_VERIFIED` | The signatures are not what was asked for. `error.checks` is what each is; `null` if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `INTERRUPTED` | `keyOrCreate` stopped after its *Create*, which was done or may have been. `error.left` is what is in the server, `error.during` what did not go well, `error.mayRepeat` whether to call again, and `error.cause` the error of the request. From 2.0.0 on. |

A migration may have four more kinds of problem, `'not linked'`,
`'other names'` and, from 2.0.0 on, `'not tried'` and `'wrong answer'`
([what to do with each](../agility.md#replacing-a-key)). With
`'name not moved'` it stopped before its end: call it again. If the request
that makes the key fails without an answer, the server may have made it: the
next call finds it and says so.

[`policy-migrate.ts`](../../bindings/node-agility/examples/policy-migrate.ts)
does it all, in a policy that asks for 256 bits where it asked for 128. The
migration:

<!-- node-example: bindings/node-agility/examples/policy-migrate.ts#migrate -->
```ts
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
```

What the old key encrypted, `kept`, under the new one:

<!-- node-example: bindings/node-agility/examples/policy-migrate.ts#reencrypt -->
```ts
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
```

Two signatures, and whether both are good:

<!-- node-example: bindings/node-agility/examples/policy-migrate.ts#sign -->
```ts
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
```

One that is not:

<!-- node-example: bindings/node-agility/examples/policy-migrate.ts#altered -->
```ts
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
```

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes out,
and what the policy would refuse is told to a listener. Then it is enforced
(`guard.mode`), and the same request is refused. A policy can also be replaced
while the program runs (`setPolicy`), as a store does at each new version
([`policy-rollout.ts`](../../bindings/node-agility/examples/policy-rollout.ts)):

<!-- node-example: bindings/node-agility/examples/policy-rollout.ts#rollout -->
```ts
// 1. Warn mode: the key is made, and the finding says what would be refused.
guard.onFinding(report);
const first = await shortKey(client);
console.log(`warn mode: made ${String(first)}`);
await retire(client, first);

// 2. Enforced: the same request is refused, and nothing is sent.
guard.mode = Mode.ENFORCE;
try {
  await retire(client, await shortKey(client));
  throw new Error('the enforced policy did not refuse a 128-bit key');
} catch (error) {
  if (!(error instanceof Refused)) throw error;
  console.log(`enforced: refused: ${error.message}`);
}

// 3. A new policy, put in force while the program runs: the requests sent
//    from now on follow it.
guard.setPolicy(Policy.fromYaml(RELAXED));
const last = await shortKey(client);
console.log(`policy relaxed: made ${String(last)}`);
await retire(client, last);
```

The listener, which says of each finding whether it was applied:

<!-- node-example: bindings/node-agility/examples/policy-rollout.ts#report -->
```ts
const KINDS = new Map<number, string>([
  [FindingKind.REFUSED, 'refused'],
  [FindingKind.WARNED, 'warned'],
  [FindingKind.FILLED, 'filled in'],
]);

/** What the policy found, told on the event loop a moment after. */
function report({ policy, rule, kind, enforced, message }: Finding): void {
  const applied = enforced ? '' : ' (would be, once enforced)';
  console.log(
    `policy ${policy}, rule ${rule}: ${KINDS.get(kind) ?? 'found'}${applied}: ${message}`,
  );
}
```

Warn mode is the program's own setting. A rule that says `warn` in the policy
reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).
`onFinding(null)` stops the listener, once it was told of what the guard had
already found; so does disposing of the guard.

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `TAG_NAMESPACE`
([the mark](../agility.md#which-policies-each-object-was-made-under)); as a
vendor attribute, with `TAG_VENDOR` and `TAG_ATTRIBUTE`. The program reads it
back with *Get Attributes*, and a *Locate* by the same text finds every key
made under the same versions, by the same recipe
([`policy-tag.ts`](../../bindings/node-agility/examples/policy-tag.ts)).
Reading the mark:

<!-- node-example: bindings/node-agility/examples/policy-tag.ts#read -->
```ts
/** The mark of a key, as the server keeps it; null if it has none. A key may have several Application
 * Specific Information, each of a namespace: the guard's is one. */
async function markOf(client: Client, key: Identifier): Promise<string | null> {
  const { attributes } = await client.getAttributes(key, {
    attributeReferences: [Tag.APPLICATION_SPECIFIC_INFORMATION],
  });
  for (const information of [...(attributes ?? new Attributes())]) {
    if (information.child(Tag.APPLICATION_NAMESPACE)?.getText() === TAG_NAMESPACE) {
      return information.child(Tag.APPLICATION_DATA)?.getText() ?? null;
    }
  }
  return null;
}
```

Looking for it:

<!-- node-example: bindings/node-agility/examples/policy-tag.ts#locate -->
```ts
// Every key made under the same versions, by recipe.
const information = Item.structure(
  Tag.APPLICATION_SPECIFIC_INFORMATION,
  Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
  Item.text(Tag.APPLICATION_DATA, mark),
);
const located = await client.locate({ attributes: new Attributes(information) });
const found = (located.uniqueIdentifiers ?? []).map(String);
console.log(
  `a Locate by it finds ${String(found.length)} key(s), ` +
    `${String(key)} among them: ${String(found.includes(String(key)))}`,
);
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributes.KEEP`), so that another attribute of the answer does
not hide the mark. What it prints against the test server:

<!-- node-output: policy-tag -->
```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under {"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}
a Locate by it finds 1 key(s), fake-1 among them: true
```

The public key of a pair is named as the private one, with `PUBLIC_SUFFIX`
after it.

## With an asynchronous pool

`createKey` takes an `AsyncPool` as it takes a client, and so do
[the other tasks](#with-an-asyncpool-and-stopping-a-task). The hook is in the
options of the pool: every connection asks the same guard
([`policy-async.ts`](../../bindings/node-agility/examples/policy-async.ts)):

<!-- node-example: bindings/node-agility/examples/policy-async.ts#pool -->
```ts
// Every connection the pool opens asks this guard.
const guard = new Guard(Policy.fromFile(SAMPLE), Mode.ENFORCE);
const pool = await AsyncPool.connect(options(guard.hook), 2);
try {
  await example(pool, guard);
} finally {
  await pool.close();
}
```

<!-- node-example: bindings/node-agility/examples/policy-async.ts#async -->
```ts
async function example(pool: AsyncPool, guard: Guard): Promise<void> {
  const { uniqueIdentifier: key } = await guard.createKey(
    pool,
    'payments-dek',
    uniqueName('async-dek'),
  );
  console.log(`made ${String(key)} as the recipe payments-dek says`);
  try {
    // Another request, on any connection of the pool: the same policy refuses a
    // DES key, and nothing is sent.
    const made = await pool.send(symmetricKey(CryptographicAlgorithm.DES, 64));
    throw new Error(`the policy did not refuse ${String(made.uniqueIdentifier)}`);
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log(`refused: ${error.message}`);
  } finally {
    await pool.retire(key, reason());
  }
}
```

What it prints against the test server:

<!-- node-output: policy-async -->
```text
made fake-2 as the recipe payments-dek says
refused: KMIPKit: the request was refused before it was sent: policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

## Policies kept outside the program: the store

A `Store` reads its policies from a `Source`, puts them in force in the
guards it gives, and keeps them up to date:

| Source | What it reads |
|---|---|
| `Source.folder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `Source.kmip(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `Source.central(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`new Store(source, options)` (`StoreOptions`): `everyMs` (a thread of the
store's own; without it, the program calls `refresh()`), `floor` (what no
version may be weaker than), `signedBy`, `reconnectMs: [shortest, longest]`,
`rememberSerials` and `whenUnavailable` (`Unavailable.KEEP_LAST` or `REFUSE`).
Nothing is read until the first `guard()`, which fails with `UNAVAILABLE` if
the source cannot give its policies. `policies()` gives each with its
fingerprint (`Stored`). Keep the store while you want it to read and to tell
(`onChange`): a guard keeps the store that made it, and a store that nothing
refers to is closed when it is collected.

A `Connection` is the store's own, apart from the program's clients: `host`,
`certificateFile` and `keyFile` (required: mutual TLS), `port`, `caFile`,
`version`, `profile` (`[product, version]`) and `timeoutMs`.

Instead of a `Connection`, an `OptionsConnection`, `{ options }`, takes the
`Options` of the core, and nothing else beside it: the whole of a
connection, over HTTPS, in JSON or XML, with a certificate from memory or in
PKCS#12, credentials, a profile. The store reads the policies with it, and
`store.checkWith` checks a KMS with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server speaks TTLV over TLS only. From 1.4.0 on.

```ts
import { Encoding } from 'kmipkit';
import { Source, Store } from 'kmipkit-agility';

const kms = {
  options: {
    host: 'kms.example.com',
    port: 9998,
    https: true,
    encoding: Encoding.JSON,
    caFile: 'ca.pem',
    certificateFile: 'client.pem',
    keyFile: 'client.key',
  },
};
const store = new Store(Source.kmip(kms, ['payments']));
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function (`ConnectionFunction`) that returns the
`Connection` or the `OptionsConnection`, or a promise of one. `Source.kmip`,
`Source.central` and `store.checkWith` take it (`AnyConnection` is the type of
the three). The store calls it for each connection it opens. From 1.5.0 on.

```ts
import { readFile } from 'node:fs/promises';
import { Source, Store } from 'kmipkit-agility';
import type { ConnectionFunction } from 'kmipkit-agility';

// The password that is in the file when the store connects.
const ofNow: ConnectionFunction = async () => ({
  options: {
    host: 'kms.example.com',
    caFile: 'ca.pem',
    certificateFile: 'client.pem',
    keyFile: 'client.key',
    username: 'payments',
    password: (await readFile('/run/secrets/kms-password', 'utf8')).trim(),
  },
});
const store = new Store(Source.kmip(ofNow, ['payments']));
```

- **It is not called when the source is made**, but by the first `guard()`,
  and then whenever the store needs another connection. An open one is used
  while it works.
- **It runs on the event loop**, and the thread that connects waits for its
  answer, so a loop that is busy for long makes the store wait. Two calls may
  be in progress at once.
- **If it throws or rejects**, or gives something else, it is as if the server
  could not be reached: the first `guard()` fails with `UNAVAILABLE`, and later
  `whenUnavailable` says what happens. The text of the error is in that error
  and in the logs, so it must have no password. A central server is never told
  it.
- **It has to answer.** The store waits for it, and so do `refresh()`,
  `close()` and the `checkWith` that replaces it. The `timeoutMs` of the
  connection does not count it: give a limit to what it waits for. Once
  `close()` began it is not called any more.
- **It cannot use its store**: inside it, `refresh()`, `guard()`, `checkWith()`,
  `onChange()` and `close()` fail with `ERR_KMIP_REENTRANT`.
- The copies the library makes of a password are wiped. A text of JavaScript
  cannot be ([secrets](../secrets.md)).

#### A client of the program

A `ClientConnection`, `{ client }`, from that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`Client.over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```ts
import { Client } from 'kmipkit';
import { Source, Store } from 'kmipkit-agility';

// A client of the program, with its trace, for each connection of the store.
const withATrace = async () => ({
  client: await Client.connect({
    host: 'policies.example.com',
    caFile: 'ca.pem',
    certificateFile: 'client.pem',
    keyFile: 'client.key',
    trace: ({ text }) => {
      console.log(text);
    },
  }),
});
const store = new Store(Source.central(withATrace));
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client.serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions run on the event loop, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`store.ts`](../../bindings/node-agility/examples/store.ts)):

<!-- node-example: bindings/node-agility/examples/store.ts#store -->
```ts
// 1. A store of the folder, and a guard that applies every policy in it.
//    Without `everyMs` it reads when the program calls refresh. The first
//    guard reads every policy, and fails if one is invalid.
const store = new Store(Source.folder(folder));
store.onChange(told);
const guard = await store.guard(Mode.ENFORCE);
const client = await Client.connect(options(guard.hook));
```

<!-- node-example: bindings/node-agility/examples/store.ts#told -->
```ts
/** What the store tells, on the event loop. */
function told({ kind, policy, message }: Change): void {
  if (kind === ChangeKind.APPLIED) {
    console.log(`the store put a new version of ${policy} in force`);
  } else {
    console.log(`the store says of ${policy}: ${message}`);
  }
}
```

The `kind` of a `Change` is a `ChangeKind`: `APPLIED`, `INVALID` (the version
in force stays), `UNAVAILABLE`, `AVAILABLE`, `DEPRECATED`, `WITHDRAWN` or
`KEPT`.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`policy-from-kmip.ts`](../../bindings/node-agility/examples/policy-from-kmip.ts)).
The store reads it with a connection of its own, and again when the program
calls `refresh()`, or every `everyMs`:

<!-- node-example: bindings/node-agility/examples/policy-from-kmip.ts#store -->
```ts
/** A store that reads the policy `name` from the server, with a connection of its own. Without
 * `everyMs`, the program says when to refresh. */
function openStore(name: string): Store {
  const server = {
    host: variable('KMIP_HOST') ?? 'localhost',
    port: Number(variable('KMIP_PORT') ?? 5696),
    caFile: variable('KMIP_CA'),
    certificateFile: required('KMIP_CERT'),
    keyFile: required('KMIP_KEY'),
  };
  return new Store(Source.kmip(server, [name]));
}
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- node-example: bindings/node-agility/examples/policy-from-kmip.ts#publish -->
```ts
/** Keeps `text` on the server as an Opaque Object named `name`. */
async function publish(admin: Client, name: string, text: string): Promise<Identifier> {
  const policy = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, Buffer.from(text)),
  );
  return (await admin.register(policy, { name })).uniqueIdentifier;
}

/** Removes the object, once its Get Attributes says it is named `name`: never an object of someone
 * else's. */
async function retirePolicy(admin: Client, identifier: Identifier, name: string): Promise<void> {
  const answer = await admin.getAttributes(identifier, { attributeReferences: [Tag.NAME] });
  if (answer.attributes?.name === name) await retire(admin, identifier);
  else console.error(`${String(identifier)} is not named ${name}: left as it is`);
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- node-example: bindings/node-agility/examples/policy-from-kmip.ts#replace -->
```ts
// The new version, which also refuses ChaCha20. Names are unique on a
// server, so the old object is removed first, then the new one added. A
// refresh in between finds no policy, and keeps the version in force (or
// refuses, with Unavailable.REFUSE) until the next.
const second = first.replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
await retirePolicy(admin, kept.pop()!, name);
kept.push(await publish(admin, name, second));
for (const { kind } of await store.refresh()) {
  console.log(`the store says of the policy: ${kindName(kind)}`);
}
try {
  const made = await client.send(symmetricKey(CryptographicAlgorithm.CHACHA20, 256));
  await retire(client, made.uniqueIdentifier);
  throw new Error('the new version did not refuse ChaCha20');
} catch (error) {
  if (!(error instanceof Refused)) throw error;
  console.log(`refused, as the new version says: ${error.message}`);
}
```

What it prints against the test server (the name changes with each run):

<!-- node-output: policy-from-kmip -->
```text
the store read the policy from the object fake-3
made fake-4 as the recipe payments-dek says
the store says of the policy: APPLIED
refused, as the new version says: KMIPKit: the request was refused before it was sent: policy "kmipkit-example-policy-792622", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
```

## Signed policies

A store given trusted keys (`signedBy`) takes only policies signed with one of
their private keys, and a new version only if its `serial` is higher than the
one in force
([signed policies](../agility/policy-format.md#signed-policies)).
If they are not given no signature is asked for; an empty array is a
`RangeError`, as in a central server and in `validate`.
The example signs the sample policy, sees a change made without the key refused, a later
signed version put in force, and the first version, put back with its good
signature, refused for its serial
([`policy-signed.ts`](../../bindings/node-agility/examples/policy-signed.ts)):

<!-- node-example: bindings/node-agility/examples/policy-signed.ts#signed -->
```ts
// 1. The policy, signed: its last line is the signature.
await write(folder, signing.sign(first));

// 2. A store that takes only what the trusted key signed.
const store = new Store(Source.folder(folder), { signedBy: [trusted] });
let client: Client | undefined;
try {
  const guard = await store.guard(Mode.ENFORCE);
  client = await Client.connect(options(guard.hook));
  const key = await guard.createKey(client, 'payments-dek', uniqueName('dek'));
  console.log(`made ${String(key.uniqueIdentifier)} as the signed recipe says`);
  await retire(client, key.uniqueIdentifier);

  // 3. Someone changes the file without the private key, to let 128-bit AES
  //    keys in: refused, and the signed version stays.
  const signed = readFileSync(join(folder, 'payments.yaml'), 'utf8');
  await write(folder, signed.replace('at_least: 256', 'at_least: 128'));
  const [change] = await store.refresh();
  if (change?.kind !== ChangeKind.INVALID) throw new Error('an unsigned change is in force');
  console.log(`the store says: ${change.message}`);
  try {
    const made = await client.send(symmetricKey(CryptographicAlgorithm.AES, 128));
    await retire(client, made.uniqueIdentifier);
    throw new Error('an unsigned change is in force');
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    console.log('AES-128 is still refused');
  }

  // 4. A new version, with a higher serial, signed with the private key: put
  //    in force. A signed version is replaced only by a later one.
  const following = first
    .replace('serial: 1', 'serial: 2')
    .replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
  await write(folder, signing.sign(following));
  for (const { kind } of await store.refresh()) {
    console.log(`the store says of the new signed version: ${kindName(kind)}`);
  }

  // 5. The first version again, as whoever took the folder over would put it
  //    back: its signature is good, its serial is not higher. Refused.
  await write(folder, signing.sign(first));
  for (const { message } of await store.refresh()) {
    console.log(`the store says of the older signed version: ${message}`);
  }
} finally {
  await client?.close();
  await store.close();
}
```

What it prints against the test server:

<!-- node-output: policy-signed -->
```text
made fake-6 as the signed recipe says
the store says: not a valid policy: the signature is not one of a trusted key, or the policy changed after it was signed; the previous one stays in force
AES-128 is still refused
the store says of the new signed version: APPLIED
the store says of the older signed version: not a valid policy: serial: serial 1 is not above 2, the serial of the version in force: a signed policy is replaced only by a later one; the previous one stays in force
```

The keys are two PEM files, made as
[the page of the format](../agility/policy-format.md#signed-policies) says.
After a restart the store takes the signed version it finds, unless it keeps
its serials in a file (`rememberSerials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of its
folder to the programs `clients.yaml` names, and pushes each new version.
`CentralServer.start(options)` fails if the folder or `clients.yaml` cannot be
published. It **keeps the process running** until `close()`; one started in a
worker (`node:worker_threads`) ends with it, once no call of that server is in progress;
other calls of the worker, as a `Listener.accept` without a limit, do not keep it. It has `address`,
`port`, which a closed one still says, `refresh()` (the names of the policies with a new version), `policies()`
(a `PublishedPolicy` for each it gives, its `name` and the `uniqueIdentifier` of
its version; from 1.4.0 on), `status()`
(the JSON of its `status.json`) and `check` ([below](#whether-a-kms-can-make-the-keys)).
`CentralStatus.of(json)` reads it, or the text of a `status.json`: its `policies`
(a `PolicyStatus` each), its `clients` (a `ClientStatus`, with a `PolicyStanding`
and its `StandingState` for each policy), the `problems`, and `hasTrouble`, whether something needs a
person: a problem, a program that no line of `clients.yaml` names (its `line` is
`null`), a policy that a program refused (from 1.5.0 on) or, from 1.6.0 on, a status
`written` over 60 seconds ago: the server writes its file every 10, so it does not run, or
cannot write. `JSON.parse` would
round a `serial` over 2^53: there it is a `bigint`.
`validate(folder, options)` (`ValidateOptions`), `deprecate` and `restore` are
its commands.

| `CentralOptions` | Default | What it is |
|---|---|---|
| `folder` | Required | The policies |
| Its certificate, and the authorities of the programs' certificates | Required | Below |
| `address` | `0.0.0.0:5696` | Where it listens; port 0 is any free port |
| `everyMs`, `pingEveryMs` | 1 s, 10 s | How often it reads the folder, and asks each program whether it is there |
| `signedBy` | None: no signature is asked for | The keys every policy must be signed by |
| `clients`, `state` | `clients.yaml` and `.state`, in the folder | The assignments; where it keeps the serials it published |
| `handshakes`, `handshakeTimeoutMs`, `maxConnections` | `[64, 8]`, 5 s, 2048 | TLS handshakes at once in all and from one address, how long one may take, and connections open |
| `timeoutMs` | 30 s | How long to wait for each read and write, and so for a program's next request; negative, for ever. From 1.4.0 on, as the two rows below |
| `acceptTimeoutMs` | 5 min | How long each wait for a connection lasts before the server waits again; negative, for as long as it takes |
| `maxMessageSize` | 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `maxDepth` | 64 | The deepest nesting accepted, at most 128 |
| `maxConnectionsPerClient` | 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `crlFile`, `crlFiles`, `crlPem` | none: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `serverNames` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `allowCommonName` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `maxMessageItems` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `messageTimeoutMs` | 120 s, or `timeoutMs` if that is longer or for ever | How long a whole message may take, however its bytes are spread; negative, no limit but `timeoutMs` (from 1.4.0 on) |
| `minimumTlsVersion` | TLS 1.2 | The oldest TLS accepted |
| `cipherList`, `cipherSuites` | Mozilla's "intermediate" list for servers; the three suites of TLS 1.3 | The TLS 1.2 ciphers accepted and the TLS 1.3 ones, in OpenSSL's syntax. KMIP Profiles 2.1 (3.1.2) requires `'AES256-SHA256:AES128-SHA256'` of TLS 1.2, which the default leaves out. |

The defaults have names, from 1.6.0 on. Those of a central server: `DEFAULT_EVERY_MS`,
`DEFAULT_PING_MS`, `DEFAULT_HANDSHAKES`, `DEFAULT_HANDSHAKES_PER_ADDRESS`,
`DEFAULT_HANDSHAKE_TIMEOUT_MS`, `DEFAULT_MAX_CONNECTIONS`, `DEFAULT_MAX_CONNECTIONS_PER_CLIENT`,
`DEFAULT_MAX_MESSAGE_SIZE`, `CLIENTS_FILE`, `STATE_FOLDER` and `STATUS_FILE`. Those of a store:
`DEFAULT_RECONNECT_MS` and `SHORTEST_INTERVAL_MS`, the last one for both.

Zero is the default of each.

The certificate of the server is given in one of three ways; the authorities of
the clients, in one of two or in both:

| Fields | What they are |
|---|---|
| `certificateFile`, `keyFile` | The certificate, and the chain after it, and its key: PEM files. |
| `certificatePem`, `keyPem` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.4.0 on, as the rows below. |
| `pkcs12`, `pkcs12Password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (not given: an empty one). |
| `keyPassphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `caFile`, `caFiles`, `caPem` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

`central.clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `number`, `identity` (the subject of its
certificate), `address` (from where it connected), `connected`, `listening`,
`policies` (null if no line of `clients.yaml` matches it) and `deliveries`. A
`Delivery` is the last version of a policy sent to it: `policy`, `object` (its
*Unique Identifier*), `answer` (a `DeliveryAnswer`: `'applied'`, `'refused'`, `'failed'` or `'kept'`) and `why`.
From 1.4.0 on. `identity` and `why`, here and in the status, are text that a program
chose: take it as untrusted, and escape its control characters before a terminal or a log
sees it.

A central server and a program of the same process that listens to it
([`central.ts`](../../bindings/node-agility/examples/central.ts)):

<!-- node-example: bindings/node-agility/examples/central.ts#server -->
```ts
// 1. The central server: its certificate, the authority the programs'
//    certificates are signed by, and its folder. Port 0 is any free port.
const central = await CentralServer.start({
  folder,
  certificateFile: required('CENTRAL_CERT'),
  keyFile: required('CENTRAL_KEY'),
  caFile: required('KMIP_CA'),
  address: '127.0.0.1:0',
});
// 2. The program: a store of the central server, which reads each policy from
//    it and listens to what it pushes, on a connection of its own.
const store = new Store(
  Source.central({
    host: 'localhost',
    port: central.port,
    caFile: required('KMIP_CA'),
    certificateFile: required('KMIP_CERT'),
    keyFile: required('KMIP_KEY'),
  }),
);
let client: Client | undefined;
try {
  const guard = await store.guard(Mode.ENFORCE);
  client = await Client.connect(options(guard.hook));
  console.log(`the central server listens on ${central.address}`);
```

A new version, pushed:

<!-- node-example: bindings/node-agility/examples/central.ts#push -->
```ts
// 3. Whoever administers the policies writes a new version, which also
//    refuses ChaCha20, in the server's folder. The server reads it within a
//    second and pushes it; here it is asked to now.
const following = readFileSync(join(folder, 'payments.yaml'), 'utf8')
  .replace('serial: 1', 'serial: 2')
  .replace('[DES, 3DES, RC4]', '[DES, 3DES, RC4, ChaCha20]');
await write(folder, following);
console.log(`the server pushed ${String((await central.refresh()).length)} new version(s)`);
// The program takes it as it arrives; a refresh makes sure it has.
await store.refresh();
```

### Which policies each program is given

The server's `clients.yaml` says it ([its format](../agility/clients-format.md)),
by the Common Name of each program's certificate. The example
([`policy-targeting.ts`](../../bindings/node-agility/examples/policy-targeting.ts))
writes the assignments:

<!-- node-example: bindings/node-agility/examples/policy-targeting.ts#assign -->
```ts
/** The assignments: the programs whose Common Name starts with `pay-` are given `pay`; every other
 * program, `others`. The first line that matches decides. */
async function assign(folder: string, pay: string, others: string): Promise<void> {
  const text = `format: 1
clients:
  - cn: pay-*
    policies: [${pay}]
  - cn: "*"
    policies: [${others}]
`;
  await write(folder, text, 'clients.yaml');
}
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- node-example: bindings/node-agility/examples/policy-targeting.ts#targeting -->
```ts
// The program: its certificate is that of KMIP_CERT, whose Common Name does
// not start with pay-: it is given payments only.
const changes: Change[] = [];
const central = await centralServer(folder);
const store = new Store(centralSource(central));
try {
  const guard = await store.guard(Mode.ENFORCE);
  store.onChange((change) => changes.push(change));
  given(guard);
  await waitListening(central);

  // Every program is given orders too: the server sends it.
  await assign(folder, 'payments, orders', 'payments, orders');
  told(await expect(changes, ChangeKind.APPLIED));
  given(guard);

  // And then no longer: the server tells the program, which reads its set
  // again, and stops applying it.
  await assign(folder, 'payments, orders', 'payments');
  told(await expect(changes, ChangeKind.WITHDRAWN));
  given(guard);
} finally {
  await store.close();
  await central.close();
}
```

What it prints:

<!-- node-output: policy-targeting -->
```text
given: payments
the store: orders APPLIED: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: orders, payments
the store: orders WITHDRAWN: no longer given; no longer applied
given: payments
```

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`deprecate` writes a new version of the policy's file, with `deprecated: true`
and its serial raised by one; its rules and recipes stay in it, and `restore`
takes it back. A signed one is signed again, with the `SigningKey` of the third
argument. A program that listens stops applying the policy, and the server's
status says so
([`policy-deprecate.ts`](../../bindings/node-agility/examples/policy-deprecate.ts)):

<!-- node-example: bindings/node-agility/examples/policy-deprecate.ts#deprecate -->
```ts
// Deprecated: a new version of the file, serial raised, with deprecated:
// true; its rules and recipes stay in it.
console.log(`${await deprecate(folder, 'payments')}: deprecated`);
told(await expect(changes, ChangeKind.DEPRECATED));
try {
  await make(client, guard);
  throw new Error('a recipe of a deprecated policy was used');
} catch (error) {
  if (!(error instanceof AgilityError) || error.status !== AgilityStatus.REFUSED) throw error;
  console.log(`refused: ${error.message}`);
}
// Where the program stands, once its answer is there.
await setTimeout(500);
console.log('what the server knows:');
process.stdout.write(await central.status());

// Restored: the next version, as it was.
await restore(folder, 'payments');
told(await expect(changes, ChangeKind.APPLIED));
console.log(`made ${String(await make(client, guard))} again`);
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys of
its recipes, and why ([what each means](../agility.md#can-the-kms-do-it)). Only
a *Query* is sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.check(client, call?)` | Checks the server of `client`, a `Client` or, from 1.4.0 on, an `AsyncPool`: a `KmsReport`. The *Query* passes its hook, as any other request, and is sent with what `call` (a `Call` of the core) says; its `signal` is looked at before it is sent, and cancels it in a pool (from 1.4.0 on). |
| `policy.checkAnswer(answer, version)` | The same report from the answer to a *Query* of `Policy.CHECK_ASKS` that the program sent itself: nothing is sent. `answer` is its payload, as `sendRaw` gives it, and `version` the version of KMIP it was asked over. An `AgilityError` if it cannot be read. |
| `store.checkWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, waitMs)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `waitMs` (an hour at most; 0 does not wait). A `CheckAnswer` for each, and for each program it knows that is not connected. |
| `checkWithServer(state, policy, cn, waitMs)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do). `FAILED`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendorIdentification`, `serverName`, `productName`, `serverVersion`), the `version` of KMIP, `measured` (the `product` and `version` whose verification it was compared with, or `null`) and `recipes`. |
| `RecipeCheck`, `Capability` | `recipe` (its name), `can` (`'yes'`, `'no'` or `'unknown'`) and `why`. |
| `CheckAnswer` | `cn`, `connection` (its number in the server's status, or `null`), `outcome` and `hasTrouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `CheckState`, `KmsCheck` | `state` (`'checked'`, `'no connections'`, `'invalid'`, `'unsupported'`, `'not connected'`, `'no answer'`, `'failed'`; `'other'`, one of a later library), `connections` (with `'checked'`, a `KmsCheck` for each: its `name`, and its `report` or the `error`) and `why` (with `'invalid'` and `'failed'`). |

The names, `why` and the `error` of a KMS come from the programs and their
KMSs: take that text as untrusted, and escape it before it goes to a terminal
or a log, as the example does.

The example checks its own KMS, and then has a central server ask
([`policy-check.ts`](../../bindings/node-agility/examples/policy-check.ts)):

<!-- node-example: bindings/node-agility/examples/policy-check.ts#alone -->
```ts
const client = await Client.connect(core);
try {
  show('', await Policy.fromYaml(NEXT).check(client));
} finally {
  await client.close();
}
```

and the server:

<!-- node-example: bindings/node-agility/examples/policy-check.ts#ask -->
```ts
// The program says which of its KMSs may be checked: here two names for one
// KMS.
for (const name of ['main', 'backup']) await store.checkWith(name, kms);
const guard = await store.guard(Mode.ENFORCE);
// The server asks every program, for 30 seconds at most. Just started, the
// program may not listen yet: asked again, for 10 seconds.
let answers: CheckAnswer[] = [];
for (let tries = 0; tries < 100; tries += 1) {
  answers = await central.check(NEXT, '*', 30_000);
  if (answers.some(({ outcome }) => outcome.state !== 'not connected')) break;
  await setTimeout(100);
}
for (const { cn, outcome } of answers) {
  console.log(`${quoted(cn)}: ${outcome.state}`);
  for (const { name, report, error } of outcome.connections) {
    if (report === null) console.log(`  ${quoted(name)}: not checked: ${quoted(error)}`);
    else {
      // 0x201 is KMIP 2.1.
      const [major, minor] = [report.version >> 8, report.version & 0xff];
      console.log(`  ${quoted(name)}: KMIP ${String(major)}.${String(minor)}`);
      show('    ', report);
    }
  }
}
guard.dispose();
```

The `json` of a `KmsReport`, of a `CheckAnswer` and of a `ClientReport` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

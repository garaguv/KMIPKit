# Crypto-agility in Java

The package `io.github.kmipkit:kmipkit-agility` (Java package
`io.github.kmipkit.agility`) brings [crypto-agility](../agility.md) to Java:
policies kept outside the program, applied to every request of a client,
keys made by recipe, and policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it does not load it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), next to the core's `kmipkit_c`, as the core
jar runs on `kmipkit_c`: the two libraries pass each other only messages, in
TTLV, and what the policies say of them. It has what the C library has:
policies, signatures, the guard, keys by recipe, keys by name with their
rotation and the inventory, the store, and the central server with its
commands.

It also has migration, re-encryption, two signatures and the check of what
a KMS can make.

What crypto-agility does not do, in any language (it reads no
calendar, rotates nothing by itself, destroys no key):
[what it is not](../agility.md#what-it-is-not).

## Installing

The package is on Maven Central from 1.0.0 on, and brings the core's jar:

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit-agility</artifactId>
  <version>1.6.1</version>
</dependency>
```

From 1.1.0 on, each jar carries its C library, `kmipkit_c` and
`kmipkit_agility_c`, for every platform of a release: nothing else to
install, and the program is started with `--enable-native-access=ALL-UNNAMED`.
The library of crypto-agility is taken with the OpenSSL the core's took
([the library inside the jar](install.md#the-library-inside-the-jar)). Up to
1.0.0 neither jar held one: they came as archives, one per platform,
`kmipkit_c` and `kmipkit_agility_c`, and the program names the two files as below (as it still can, to use
libraries of its own).

## Building and running

From the root of the repository (Rust, Java 25 or later, Maven 3.9 or
later):

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
mvn -q -f bindings/java/pom.xml install -DskipTests
mvn -q -f bindings/java-agility/pom.xml install
```

A program names both libraries (a released jar has its own):

```sh
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
     -Dkmipkit.agility.library.path=target/debug/libkmipkit_agility_c.so \
     -cp bindings/java/target/kmipkit-1.6.1.jar:bindings/java-agility/target/kmipkit-agility-1.6.1.jar:. \
     Program
```

`-Dkmipkit.agility.library.path` (or the environment variable
`KMIPKIT_AGILITY_LIBRARY`) names the file of `kmipkit_agility_c`, as
`-Dkmipkit.library.path` names the core's
([installation](install.md#finding-the-native-library)). Without it, the library is the one inside the
jar (from 1.1.0 on), or else one installed on the system, where the core's is
looked for.

## The pieces

| Class | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.fromYaml(text)`, `fromFile(path)`, `fromSignedYaml(text, keys)`; its `name()`, `version()`, `serial()`, `deprecated()` and `recipes()`. `recipe(name)` is what a recipe says, a `Recipe`: `makes()`, the request that makes the key (a `KeyRequest`), and `rotateEvery()`. `under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.4.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`; `signWith(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or null for a key that signs the text itself, from 1.4.0 on), and a public key signed policies are checked with; both from PEM, of any algorithm. |
| `Guard` | Policies applied to every request: `Guard.of(policy, mode)` or `store.guard(mode)`; `hook()` for the client (`decide(message)` is what it answers for one request message, a `Verdict`), `createKey`, `keyRequest`, [`key`, `rotate`, `rotateIfDue`, `inventory`](#keys-by-name-rotation-and-the-inventory), `onFinding`, `setPolicy`, `setMode`, `setTag`, `policies()`. Its methods may be called from any thread; closed, it refuses every request a client still sends through it. A guard of a store keeps the store alive. |
| `Mode` | `OFF`, `WARN` (only report), `ENFORCE`; `OTHER`, one of a later library this package does not know (a guard refuses it). |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `APPLICATION_SPECIFIC_INFORMATION` (the default; its namespace is `Guard.TAG_NAMESPACE`), `VENDOR_ATTRIBUTE` (of the vendor `Guard.TAG_VENDOR`, named `Guard.TAG_ATTRIBUTE`), `DESCRIPTION`, `OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)); `OTHER`, as for `Mode`. |
| `Finding` | What a rule did or found: the policy, the rule, its kind (`REFUSED`, `WARNED`, `FILLED`, `UNAVAILABLE`, `NOT_MARKED`: the program wrote the attribute the mark goes in, and the object was sent unmarked; `OTHER`, a kind of a later library), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `createKey` made; the request it sends, a `KeyRequest.Key` or a `KeyRequest.Pair`, to send another way. Each identifier that these results have (also those below) is an `Id` from 1.5.0 on: the text, or an `Id.reference` if a server of KMIP 3.0 names its keys with a *Reference*. A request takes it as it is; `text()` is its text. To compare one with a text, compare `id.text()`: `id.equals("...")` compiles, and is always false. The name of the public key of a pair is that of the private one and `Guard.PUBLIC_SUFFIX`. |
| `Rotated`, `Inventory` | What a [rotation](#keys-by-name-rotation-and-the-inventory) did, and the keys a client sees, also [without policies](#what-is-in-the-kms-without-policies) (from 1.4.0 on). |
| `Certificates`, `CertificateInventory`, `Renewed` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal) (from 1.3.0 on). |
| `Source`, `Connection`, `Store`, `Change` (its kind; `OTHER` for one of a later library), `Stored` | Policies kept outside the program, kept up to date. |
| `Profiles` | `load(path)` and `loadText(text)`: a [server profile](../profiles/format.md) loaded into the agility library, for `Connection.profile`. From 1.6.0 on one loaded with the core's `Profile.load` is there too, and needs no call of this. |
| `CentralServer`, `ClientReport`, `Delivery`, `Admin` | The central server, and the commands validate, deprecate, restore and check. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `AgilityException` | What went wrong: its `status()` (`CONFIGURATION`, `INVALID_POLICY`, `IO`, `SIGNATURE`, `UNAVAILABLE`, `FAILED`, `REFUSED`, `INVALID_ARGUMENT`, `INVALID_REQUEST`, `INTERNAL`, [those of a rotation](#keys-by-name-rotation-and-the-inventory), [those of a migration](#migration-re-encryption-and-two-signatures)), and for a policy that cannot be read, its `line()`, `column()` and `key()`. What the server or the connection says is the core's `KmipException`. |

Each class that holds something of the library (`Policy`, `Guard`,
`Store`...) is `AutoCloseable`: close it when done, or the library frees it
once it is no longer reachable. Closed while a call with it runs on another
thread, it takes no new call, and is freed when that one ends. A closed
guard refuses every request, so close its clients first. A guard of a store
keeps the store alive, so that it keeps following it.

What C cannot be given is refused before anything is called: a text with
a zero byte (C would cut it short there) or half of a surrogate pair, a port out of 0-65535, a
negative duration or cap (`IllegalArgumentException`; a duration under a
millisecond is one), a `Connection` without `identityFiles`
(`IllegalStateException`). A verdict, or a kind of key request, of a
later library that this package does not know is a refusal
(`AgilityException.INTERNAL` for the key request), never a request sent
as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `ErrorKind.REFUSED`
([`PolicyExample.java`](../../bindings/java-agility/examples/PolicyExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyExample.java#guard -->
```java
Path path = Path.of(args.length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
int outcome;
try (Policy policy = Policy.fromFile(path);
     Guard guard = Guard.of(policy, Mode.ENFORCE);
     // The guard is the hook of the client: every request goes through it.
     Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
    outcome = example(client, guard);
}
```

<!-- java-example: bindings/java-agility/examples/PolicyExample.java#example -->
```java
static int example(Client client, Guard guard) {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. The program names no algorithm.
    Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
    System.out.println("made " + key.uniqueIdentifier() + " as the recipe payments-dek says");
    try {
        // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.DES, 64))
            .uniqueIdentifier();
        System.err.println("the policy did not refuse a DES key");
        Common.retire(client, made);
        return 1;
    } catch (KmipException refused) {
        if (refused.kind() != ErrorKind.REFUSED) {
            throw refused;
        }
        System.out.println("refused, as the policy says: " + refused.getMessage());
        return 0;
    } finally {
        Common.retire(client, key.uniqueIdentifier());
    }
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityException` of status `REFUSED`, before anything is sent. To send the
request another way (in a batch, through a pool), `keyRequest` gives it:

```java
KeyRequest request = guard.keyRequest("payments-dek", "orders", client.version());
if (request instanceof KeyRequest.Key key) {
    client.send(key.create());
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
| `guard.rotate(client, recipe, name)`, `rotate(client, recipe, name, offset)` | Gives it new material. `offset` is a `Duration`, in whole seconds, until the new key is *Active*. Returns a `Rotated`. |
| `guard.rotateIfDue(client, recipe, name)`, with an `offset` too | The same if the key is older than the `rotate_every` of its recipe; if not, null. |
| `guard.inventory(client)`, `inventory(client, pageSize)`, `inventory(client, pageSize, timeLimit)` | Every key the client sees: an `Inventory`. `pageSize` is the *Maximum Items* of each *Locate*; 500 without it, and with 0. `timeLimit`, from 1.6.0 on, is how long it may take in all, a `Duration` ([how long it may take](../agility.md#the-inventory)): an hour without it, and with null or zero; negative, for as long as it takes. |
| `Rotated` | `created()` and `replaced()`, a `Created` each; `state()`, `publicState()`, `replacedState()` and `replacedPublicState()`, read afterwards (null if one could not be read, or there is no public key); and `problems()`. |
| `RotationProblem` | The `message()`, with the identifier of the key, and the `kind()`: `NAME_NOT_MOVED`, `NOT_ACTIVE`, `DATES`, `REPLACED_NOT_ACTIVE`, `NOT_MARKED`, `UNREAD`, `NOT_AS_RECIPE` ([what to do with each](../agility.md#rotating-a-key)); `OTHER`, one of a later library. |
| `Inventory`, `InventoryKey` | The `keys()`, and whether they are `complete()`; `csv()` and `cbom()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory); from 1.2.0 on): the `keys()` there are, so `new Inventory(some, complete)` writes only those, or as the program changed them (from 1.4.0 on; before, what the server had said). Of each: `uniqueIdentifier()`, `objectType()`, `names()`, `state()`, `algorithm()`, `length()`, `quantumSafe()` (whether it resists a quantum computer; null if it is not known; from 1.2.0 on), `madeUnder()` (`IN_FORCE`, `OTHER`, `UNMARKED`, `UNKNOWN`; `NOT_ASKED`, [without policies](#what-is-in-the-kms-without-policies)), `policies()` and `recipe()` (those its mark names), `today()`, `due()` (null if it is not known) and `error()`, why it could not be read. |
| `RulesToday` | Whether the rules would allow the key today: `answer()` (`ALLOWED`, `REFUSED`, `UNKNOWN`; `NOT_ASKED`, [without policies](#what-is-in-the-kms-without-policies)), the `policy()` and the `rule()` that refuse it, and `why()`. |
| `MarkedPolicy` | The `name()`, `version()` and `serial()` (unsigned) of a policy in a mark. |

What fails is an `AgilityException` whose `status()` is `NOT_FOUND` (no
*Active* key has the name; if a *Pre-Active* one has, the message has its
identifier), `SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN` (the server did not say
something that has to be known), `EXPIRED` (the new key could not protect
data) or `REFUSED` (no policy in force has the recipe); or what the request
threw, as it is: the core's `KmipException`.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation does not throw, whatever
the requests that follow do, not even for an `Error`: look at `problems()`.
Before it, and in the other methods, an `Error` is thrown as it is.
`Thread.interrupt()` stops none of them: the client's timeouts bound each
request.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does
([`PolicyRotateExample.java`](../../bindings/java-agility/examples/PolicyRotateExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyRotateExample.java#rotate -->
```java
// A key is made Pre-Active: the program activates it, once.
mine.add(guard.createKey(client, "orders-dek", name).uniqueIdentifier());
client.activate(mine.get(0)).send();

// The key in use, by its name. What is kept is the identifier of the
// key with the data, not the name: the name will lead to another key.
Id key = guard.key(client, name);
byte[] order = "order 1: 3 pens".getBytes(StandardCharsets.UTF_8);
Item gcm = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .ivLength(96) // in bits
    .tagLength(16) // in bytes: GCM needs both
    .cryptographicAlgorithm(CryptographicAlgorithm.AES)
    .item();
// To encrypt, the server makes the IV, and returns it.
Item gcmRandomIv = new CryptographicParameters()
    .blockCipherMode(BlockCipherMode.GCM)
    .ivLength(96) // in bits
    .tagLength(16) // in bytes: GCM needs both
    .cryptographicAlgorithm(CryptographicAlgorithm.AES)
    .randomIv(true)
    .item();
EncryptResponse encrypted = client.encrypt(key, order).parameters(gcmRandomIv).send();

// Just made, it is not due: nothing happens.
Rotated due = guard.rotateIfDue(client, "orders-dek", name);
System.out.println("rotated because it was due: " + (due != null));
if (due != null) {
    mine.add(due.created().uniqueIdentifier());
}

// New material now, whatever its age.
Rotated rotated = guard.rotate(client, "orders-dek", name);
Id made = rotated.created().uniqueIdentifier();
mine.add(made);
System.out.println("rotated: the new key is " + shown(rotated.state())
    + ", the old one " + shown(rotated.replacedState()));
// The new key was made all the same: whether the program can go on
// with it depends on the kind of each problem.
for (RotationProblem problem : rotated.problems()) {
    System.out.println("problem: " + problem.kind() + ": " + Common.escaped(problem.message()));
}
System.out.println("the name leads to the new key: " + guard.key(client, name).equals(made));

// With the identifier kept, what the old key encrypted is still read.
DecryptCall<DecryptResponse> decrypt = client.decrypt(key, encrypted.data()).parameters(gcm);
if (encrypted.ivCounterNonce() != null) {
    decrypt.iv(encrypted.ivCounterNonce()).tag(encrypted.authenticatedEncryptionTag());
}
System.out.println("the old order is read: " + Arrays.equals(decrypt.send().data(), order));
```

The inventory:

<!-- java-example: bindings/java-agility/examples/PolicyRotateExample.java#inventory -->
```java
// Every key this client can see; shown, only those of this example.
Inventory inventory = guard.inventory(client);
System.out.println("every page was read: " + inventory.complete());
for (InventoryKey found : inventory.keys()) {
    if (!mine.contains(found.uniqueIdentifier())) {
        continue;
    }
    RulesToday today = found.today();
    String rules = today.answer() == RulesToday.Answer.ALLOWED
        ? "allowed today" : today.rule() + ": " + Common.escaped(today.why());
    System.out.println((found.names().isEmpty() ? "the old key, " : "the new key, ") + shown(found.state())
        + ": made under " + found.madeUnder() + ", " + rules + ", due: " + found.due());
}
// The same inventory as a CycloneDX CBOM, for tools that read one.
String cbom = inventory.cbom();
System.out.println("the CBOM is CycloneDX 1.6: " + cbom.contains("\"specVersion\": \"1.6\""));
```

What it prints against Eviden KMS (formerly Cosmian KMS) 5.30.0, which deactivates the key it
replaces (the order of the last two lines is the server's):

```text
rotated because it was due: false
rotated: the new key is Active, the old one Deactivated
the name leads to the new key: true
the old order is read: true
every page was read: true
the new key, Active: made under IN_FORCE, allowed today, due: false
the old key, Deactivated: made under IN_FORCE, allowed today, due: false
the CBOM is CycloneDX 1.6: true
```

These methods, like `createKey`, take a `Client`, and wait. A client lent by
a `Pool` is one.

### Without blocking a thread

From 1.4.0 on, each has its pair with the same name and `Async` at the end,
which takes an `AsyncPool` where the other takes the client, and every
argument: null for no `offset`, 0 for the usual page and `new ...Options()` for
no options. It returns a `CompletableFuture` that gives, or fails with, the
same. The hook of the pool sees each request.

| With a `Client` | With an `AsyncPool` |
|---|---|
| `guard.createKey`, `guard.key` | `guard.createKeyAsync`, `guard.keyAsync` |
| `guard.rotate`, `guard.rotateIfDue` | `guard.rotateAsync`, `guard.rotateIfDueAsync` |
| `guard.migrate`, `guard.reencrypt` | `guard.migrateAsync`, `guard.reencryptAsync` |
| `guard.planMigration` | `guard.planMigrationAsync` |
| `guard.signDual`, `guard.verifyDual` | `guard.signDualAsync`, `guard.verifyDualAsync` |
| `guard.inventory`, [`Inventory.read`](#what-is-in-the-kms-without-policies) | `guard.inventoryAsync`, `Inventory.readAsync` |
| [`Certificates.list`, `Certificates.renew`](#certificates-that-expire-and-their-renewal) | `Certificates.listAsync`, `Certificates.renewAsync` |
| [`policy.check`](#whether-a-kms-can-make-the-keys) | `policy.checkAsync` |

```java
guard.rotateAsync(pool, "orders-dek", "orders", null).thenAccept(rotated ->
    System.out.println("the new key is " + rotated.created().uniqueIdentifier()));
```

What follows runs on the thread of the pool, which must not wait there.
To cancel the future stops the task: it sends nothing more, and fails with a
`CancellationException`. What only reads, encrypts, signs or verifies cancels the
request under way too, and `cancel` returns `true`. `createKeyAsync`,
`rotateAsync`, `rotateIfDueAsync`, `migrateAsync` and `renewAsync` wait for it,
because its answer may name a new key, and `cancel` returns `false` until they
have ended. If there is a new key, or a new certificate, the future does not fail:
it gives the result, with what was not done in its `problems()`. If it is that
request that fails, the future fails with its error: the server may have made
it. An `orTimeout` does not stop the task and loses its result: to give up
waiting, do it on a `copy()` of the future and keep the first.

### A request at a time

From 1.6.0 on, each task has another pair, with `Steps` at the end, which takes the version of KMIP in place of the
client and gives a `Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).

| With a `Client` | A request at a time |
|---|---|
| `guard.key`, `guard.rotate`, `guard.rotateIfDue` | `guard.keySteps`, `guard.rotateSteps`, `guard.rotateIfDueSteps` |
| `guard.inventory`, `guard.migrate`, `guard.reencrypt` | `guard.inventorySteps`, `guard.migrateSteps`, `guard.reencryptSteps` |
| `guard.planMigration` | `guard.planMigrationSteps` |
| `guard.signDual`, `guard.verifyDual` | `guard.signDualSteps`, `guard.verifyDualSteps` |
| `Inventory.read`, `Certificates.list`, `Certificates.renew` | `Inventory.readSteps`, `Certificates.listSteps`, `Certificates.renewSteps` |

```java
try (Steps<Rotated> steps = guard.rotateSteps(client.version(), "orders-dek", "orders", null)) {
    for (List<Steps.Step> asked = steps.next(); !asked.isEmpty(); asked = steps.next()) {
        try {
            steps.answer(client.sendRaw(asked.get(0).request()));
        } catch (KmipException why) {
            steps.fail(why);
        }
    }
    System.out.println("the new key is " + steps.result().created().uniqueIdentifier());
}
```

Of these tasks only `reencryptSteps` gives several `Steps.Step` at once. Send them in one `Batch`, in
their order, with `batch.ephemeral` on those that are `ephemeral()`, and call `steps.answer` with
the `DecryptResponse` or the `EncryptResponse` of each, or `steps.fail` once if the batch fails.
`next` throws an `IllegalStateException`, and changes nothing, if an answer is missing. `close` before the
end stops the task: `result` gives the new key if there is one, and otherwise throws a
`CancellationException`.

## Certificates that expire, and their renewal

From 1.3.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `Certificates.list(client, within)`, `list(client, within, pageSize)`, `list(client, within, pageSize, timeLimit)` | The certificates the client sees: a `CertificateInventory`. `within` is a `Duration`; `pageSize`, the *Maximum Items* of each *Locate*; 500 without it. `timeLimit` is that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). |
| `Certificates.renew(client, id)`, `renew(client, id, options)` | Has the server issue it again: a `Renewed`. `id` is an `Id`, as `list` gives it, or a text. A new certificate made by a *Certify* is named with `Certificates.RENEWING_SUFFIX` until it takes the name. |
| `RenewOptions` | `offset`, a `Duration`; `publicKey`, that of a new pair of the server; `certificateRequest`, a PKCS#10 one, DER or PEM; and the `attributes` of the request. The certificate and the `publicKey` may be an `Id.reference`, a *Reference* of KMIP 3.0 (from 1.4.0 on). |
| `CertificateInventory`, `InventoryCertificate` | The `certificates()`, and whether they are `complete()`. Of each: `uniqueIdentifier()`, `names()`, `state()`, `subject()`, `alternativeNames()`, `issuer()`, `serialNumber()`, `notBefore()`, `notAfter()`, `publicKey()`, `replacedBy()`, `expiring()` (null if it is not known) and `error()`; from 1.4.0 on, `signatureAlgorithm()` (its name in OpenSSL), `keyAlgorithm()` (that of its public key, its name in KMIP) and `keyLength()` (of an RSA, a DSA or an EC key). |
| `Renewed` | `created()` and `replaced()`, an `InventoryCertificate` each, read afterwards; and the `problems()`, each a `RotationProblem`. `NOT_AS_REPLACED` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `AgilityException` whose `status()` is `NOT_KNOWN` (the certificate or its *State* cannot be read),
`SEVERAL` (it is not known which one renews it) or `REFUSED` (what is asked cannot be done);
or what the request threw, as it is. Once there is one it does not fail: look at
the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `Common.escaped` ([`CertificateExpiryExample.java`](../../bindings/java-agility/examples/CertificateExpiryExample.java)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- java-example: bindings/java-agility/examples/CertificateExpiryExample.java#expiring -->
```java
private static void expiring(Client client) {
    CertificateInventory found = Certificates.list(client, Duration.ofDays(30));
    if (!found.complete()) {
        System.out.println("the server did not give every certificate it says it has");
    }
    for (InventoryCertificate one : found.certificates()) {
        String id = Common.escaped(one.uniqueIdentifier().toString());
        if (one.expiring() == null) {
            // Not a no: somebody has to look at it.
            System.out.println("not known: " + id + ": " + Common.escaped(String.valueOf(one.error())));
        } else if (one.expiring()) {
            System.out.println("expires: " + id + ", " + Common.escaped(String.valueOf(one.subject()))
                + ", at " + one.notAfter());
        }
    }
}
```

<!-- java-example: bindings/java-agility/examples/CertificateExpiryExample.java#renew -->
```java
private static void renew(Client client, String id) {
    // Of a new key: new RenewOptions().publicKey(...), or .certificateRequest(...).
    Renewed renewed = Certificates.renew(client, id);
    System.out.println("renewed: " + Common.escaped(renewed.created().uniqueIdentifier().toString()) + " replaces " + id);
    for (RotationProblem problem : renewed.problems()) {
        System.out.println("look at it before you install it: " + problem.kind() + ": "
            + Common.escaped(problem.message()));
    }
    // The old one is still in the server, and Active: revoke it once the
    // new one is installed everywhere.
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
| `Inventory.read(client)`, `read(client, pageSize)`, `read(client, pageSize, timeLimit)` | Every key the client sees, compared with nothing: an `Inventory`, as that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `madeUnder()` is `MadeUnder.NOT_ASKED`, `today().answer()` is `Answer.NOT_ASKED`, `policies()` is empty, and `recipe()` and `due()` are null. `error()` also says which attribute the server gave and cannot be read. |
| `inventory.cbom(certificates)` | The CBOM with the `CertificateInventory` that `Certificates.list` gave, of this inventory or of a guard's. `inventory.cbom()` has the keys only. No request is sent. `IllegalStateException` if your program made one of the two without its `json()`. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`KmsCbomExample.java`](../../bindings/java-agility/examples/KmsCbomExample.java)
prints the CBOM of a KMS and changes nothing:

<!-- java-example: bindings/java-agility/examples/KmsCbomExample.java#cbom -->
```java
private static String cbom(Client client) {
    Inventory keys = Inventory.read(client);
    for (InventoryKey key : keys.keys()) {
        if (key.error() != null) {
            System.err.println("not read: " + Common.escaped(key.uniqueIdentifier().toString()) + ": "
                + Common.escaped(key.error()));
        }
    }
    // The time is for expiring(), which a CBOM does not say.
    return keys.cbom(Certificates.list(client, Duration.ZERO));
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
| `guard.migrate(client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `Rotated`, as a rotation, or null if there was nothing to do. The new key is named with `Guard.MIGRATING_SUFFIX` until it gets the name. |
| `guard.migrate(client, recipe, name, new MigrateOptions(false))` | The same, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.planMigration(client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `MigrationPlan`, with a `PlannedKey` for each key, whose text says it all, or null if there is nothing to do. From 2.0.0 on. |
| `guard.reencrypt(client, recipe, name, data)`, with a `ReencryptOptions` too | Encrypts under the key in use what an old key encrypted: an `Encrypted`, or null if that key had encrypted it already. |
| `guard.signDual(client, keys, data)` | Two signatures of `data`, with the keys of a list of two `SignWith`: two `KeySignature`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). `data` may be empty, and not null. |
| `guard.verifyDual(client, data, signatures)`, with a `VerifyOptions` too | Returns if the two are what was asked for, and only then, what each is: two `SignatureCheck`. |
| `Encrypted` | All that *Decrypt* needs: `uniqueIdentifier()` of the key, `data()`, `ivCounterNonce()`, `authenticatedEncryptionTag()`, `authenticatedEncryptionAdditionalData()` and `cryptographicParameters()` (an `Item`). `Encrypted.of(answer, additionalData, parameters)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference* (from 1.5.0 on). Store all of it, and the old one until then. |
| `SignWith` | A `recipe()`, a `name()`, and `cryptographicParameters()` if needed. |
| `KeySignature` | `publicKey()`, `signature()` and `cryptographicParameters()`. From 1.4.0 on, a server of KMIP 3.0 may name its keys with a *Reference*: `reference()` says so, `id()` is the key as a request takes it, and `new KeySignature(Id.reference(key), signature, parameters)` makes one. An `Encrypted` has the same three. |
| `SignatureCheck` | The `state()` (`VALID`, `INVALID`, `DENIED`, `UNKNOWN`) and, of the last two, `why()`. What a later library says and this package does not know is `UNKNOWN`. |

Without options each is as safe as it can be:

| Option | What it is |
|---|---|
| `new ReencryptOptions().throughTheClient(true)` | Lets the plaintext come to this program and go back. It is never given nor logged, and the memory of the C libraries is wiped, but **not every `byte[]` it was in**: the core's package makes some, and the garbage collector may have copied any. They stay in the heap until it is used again. |
| `.cryptographicParameters(item)` | Those of the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*); without them, the key's own. |
| `.oldKeys(keys)` | From 1.6.0 on. The old keys whose data is encrypted again, a list of `new OldKey(id, parameters)` with the parameters the data has to say, or null. The key and the parameters of the data have to be those of one of them; other data is `REFUSED`, and is not decrypted. Without them, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `new VerifyOptions().oneIsEnough(true)` | Accepts one valid signature. |
| `.acceptDenied(true)` | Accepts one whose key or parameters the policies in force refuse, or when none is in force. |
| `.withoutPrivateKey(true)` | Accepts one whose private key the server does not say. |

They fail as a rotation does, and with four statuses more of
`AgilityException`:

| `status()` | What it is |
|---|---|
| `UNFINISHED` | Of a migration: there are keys of an earlier one it does not go on with. `unfinished()` is an `Unfinished`: the key `named()`, or null; those `replaced()`, **which have the data: do not destroy them**; and the new ones, `waiting()`. The message says what to do. Of `keyOrCreate` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PLAINTEXT_NEEDED` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `WRONG_DATA` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `NOT_VERIFIED` | The signatures are not what was asked for. `checks()` is what each is; null if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `INTERRUPTED` | `keyOrCreate` stopped after its *Create*, which was done or may have been. `left()` is what is in the server, `during()` what did not go well, `mayRepeat()` whether to call again, and the cause is the exception of the request. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation, `NOT_LINKED`,
`OTHER_NAMES` and, from 2.0.0 on, `NOT_TRIED` and `WRONG_ANSWER`; both have `NOT_AS_RECIPE`, a new key that is not what was asked for ([what to do with each](../agility.md#replacing-a-key)).
With `NAME_NOT_MOVED` it stopped before its end: call it again. If the request
that makes the key fails without an answer, the server may have made it: the
next call finds it and says so. After it made the key, a migration does not
throw, not even for an `Error`. A re-encryption and a verification change
nothing on the server, and throw it as it is.

[`PolicyMigrateExample.java`](../../bindings/java-agility/examples/PolicyMigrateExample.java)
does it all, in a policy that asks for 256 bits where it asked for 128.

The migration:

<!-- java-example: bindings/java-agility/examples/PolicyMigrateExample.java#migrate -->
```java
Rotated migrated = guard.migrate(client, "archive-dek", name);
if (migrated != null) {
    mine.add(migrated.created().uniqueIdentifier());
    // The new key was made all the same: with a problem that the name
    // did not move, migrate again goes on with it.
    System.out.println("migrated, with " + migrated.problems().size() + " problems");
    for (RotationProblem problem : migrated.problems()) {
        System.out.println("problem: " + problem.kind() + ": " + Common.escaped(problem.message()));
    }
}
Rotated again = guard.migrate(client, "archive-dek", name);
System.out.println("there is nothing more to migrate: " + (again == null));
```

What the old key encrypted, `kept`, under the new one:

<!-- java-example: bindings/java-agility/examples/PolicyMigrateExample.java#reencrypt -->
```java
// First without the plaintext leaving the server; if it cannot, this
// program accepts that it comes and goes back.
ReencryptOptions options = new ReencryptOptions().cryptographicParameters(gcmRandomIv);
Encrypted moved;
try {
    moved = guard.reencrypt(client, "archive-dek", name, kept, options);
} catch (AgilityException why) {
    if (why.status() != AgilityException.PLAINTEXT_NEEDED) {
        throw why;
    }
    System.out.println("the server needs the plaintext to come to the program");
    moved = guard.reencrypt(client, "archive-dek", name, kept, options.throughTheClient(true));
}
if (moved != null) {
    // Here a program stores all of `moved`, and only then drops `kept`.
    byte[] read = client.send(new DecryptRequest()
        .uniqueIdentifier(moved.id())
        .data(moved.data())
        .cryptographicParameters(gcm)
        .ivCounterNonce(moved.ivCounterNonce())
        .authenticatedEncryptionTag(moved.authenticatedEncryptionTag())
        .authenticatedEncryptionAdditionalData(moved.authenticatedEncryptionAdditionalData())).data();
    System.out.println("the letter is read with the new key: " + Arrays.equals(read, letter));
}
```

Two signatures, and whether both are good:

<!-- java-example: bindings/java-agility/examples/PolicyMigrateExample.java#sign -->
```java
byte[] contract = bytes("contract 1");
// An RSA key has to be told how it signs; Ed25519 has one way.
Item pss = new CryptographicParameters()
    .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
    .paddingMethod(PaddingMethod.PSS)
    .hashingAlgorithm(HashingAlgorithm.SHA_256)
    .saltLength(32) // that of the digest
    .maskGenerator(MaskGenerator.MGF1)
    .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
    .item();
List<SignWith> keys = List.of(
    new SignWith("archive-rsa", rsa, pss), new SignWith("archive-ed25519", ed25519));
List<KeySignature> signed = guard.signDual(client, keys, contract);
// It returns only if both are good.
List<SignatureCheck> checks = guard.verifyDual(client, contract, signed);
System.out.println("the two signatures: " + shown(checks));
```

One that is not:

<!-- java-example: bindings/java-agility/examples/PolicyMigrateExample.java#altered -->
```java
// One that is not right is enough to refuse both, by default.
KeySignature first = signed.get(0);
byte[] wrong = first.signature().clone();
wrong[0] ^= 1;
List<KeySignature> altered = List.of(
    new KeySignature(first.id(), wrong, first.cryptographicParameters()), signed.get(1));
try {
    guard.verifyDual(client, contract, altered);
} catch (AgilityException why) {
    if (why.checks() == null) {
        throw why;
    }
    System.out.println("with one altered, refused: " + shown(why.checks()));
}
checks = guard.verifyDual(client, contract, altered, new VerifyOptions().oneIsEnough(true));
System.out.println("if one is enough: " + shown(checks));
```

What it prints against Eviden KMS 5.30.0, which does not keep the plaintext
between two requests of a message:

```text
migrated, with 0 problems
there is nothing more to migrate: true
the server needs the plaintext to come to the program
the letter is read with the new key: true
the two signatures: VALID, VALID
with one altered, refused: INVALID, VALID
if one is enough: INVALID, VALID
```

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes
out, and what the policy would refuse is told to a listener. Then it is
enforced (`setMode`), and the same request is refused. A policy can also be
replaced while the program runs (`setPolicy`), as a store does at each new
version ([`PolicyRolloutExample.java`](../../bindings/java-agility/examples/PolicyRolloutExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyRolloutExample.java#rollout -->
```java
// 1. Warn mode: the key is made, and the finding says what would be
//    refused.
guard.onFinding(PolicyRolloutExample::report);
Id first = shortKey(client);
System.out.println("warn mode: made " + first);
Common.retire(client, first);

// 2. Enforced: the same request is refused, and nothing is sent.
guard.setMode(Mode.ENFORCE);
try {
    Id made = shortKey(client);
    System.err.println("the enforced policy did not refuse a 128-bit key");
    Common.retire(client, made);
    return 1;
} catch (KmipException refused) {
    if (refused.kind() != ErrorKind.REFUSED) {
        throw refused;
    }
    System.out.println("enforced: refused: " + refused.getMessage());
}

// 3. A new policy, put in force while the program runs: the requests
//    sent from now on follow it.
try (Policy relaxed = Policy.fromYaml(RELAXED)) {
    guard.setPolicy(relaxed);
}
Id last = shortKey(client);
System.out.println("policy relaxed: made " + last);
Common.retire(client, last);
return 0;
```

The listener, which says of each finding whether it was applied:

<!-- java-example: bindings/java-agility/examples/PolicyRolloutExample.java#report -->
```java
/** What the policy found: on the thread that sends the request. */
static void report(Finding finding) {
    String what = switch (finding.kind()) {
        case REFUSED -> "refused";
        case WARNED -> "warned";
        case FILLED -> "filled in";
        default -> "found";
    };
    String applied = finding.enforced() ? "" : " (would be, once enforced)";
    System.out.println("policy " + finding.policy() + ", rule " + finding.rule() + ": " + what + applied
        + ": " + finding.message());
}
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```java
guard.onFinding(finding -> System.err.println(
    finding.policy() + "/" + finding.rule() + ": " + finding.message()
        + (finding.enforced() ? "" : " (only reported)")));
guard.setMode(Mode.WARN);
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it throws is logged (`io.github.kmipkit.agility`), and the request
goes on. `onFinding(null)` stops it: once that
returns, or once the guard is freed, it is called no more. It may use its
guard (a request of its own is decided, and its findings told, on the same
thread), but not change any listener (`AgilityException` of status
`INVALID_ARGUMENT`) nor close its guard (`IllegalStateException`).

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `Guard.TAG_NAMESPACE` ([the
mark](../agility.md#which-policies-each-object-was-made-under)). The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`PolicyTagExample.java`](../../bindings/java-agility/examples/PolicyTagExample.java)).
Reading the mark:

<!-- java-example: bindings/java-agility/examples/PolicyTagExample.java#read -->
```java
/** The mark of a key, as the server keeps it; null if it has none. */
static String mark(Client client, Id key) {
    // A key may have several, each of a namespace: the guard's is one.
    for (Item information : client.getAttributes(key).attribute(Tag.APPLICATION_SPECIFIC_INFORMATION)
            .send().attributes().all(Tag.APPLICATION_SPECIFIC_INFORMATION)) {
        Item namespace = information.child(Tag.APPLICATION_NAMESPACE);
        Item data = information.child(Tag.APPLICATION_DATA);
        if (namespace != null && data != null && Guard.TAG_NAMESPACE.equals(namespace.textValue())) {
            return data.textValue();
        }
    }
    return null;
}
```

Looking for it:

<!-- java-example: bindings/java-agility/examples/PolicyTagExample.java#locate -->
```java
// Every key made under the same versions, by recipe.
LocateResponse found = client.locate()
    .attribute(Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, Guard.TAG_NAMESPACE),
        Item.text(Tag.APPLICATION_DATA, mark)))
    .send();
System.out.println("a Locate by it finds " + found.uniqueIdentifiers().size() + " key(s), " + key
    + " among them: " + found.uniqueIdentifiers().contains(key));
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributes.KEEP`), so that another attribute of the answer does
not hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under {"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}
a Locate by it finds 1 key(s), fake-1 among them: true
```

## With an asynchronous pool

[`createKeyAsync`](#without-blocking-a-thread) makes a key over an `AsyncPool`.
To send the request itself, or with an older version, the program asks the
guard for it (`keyRequest`) and gives it to the pool, whose answer is a
`CompletableFuture`. The hook is in the options of the pool: every
connection asks the same guard, on the thread of the pool
([`PolicyAsyncExample.java`](../../bindings/java-agility/examples/PolicyAsyncExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyAsyncExample.java#pool -->
```java
// Every connection the pool opens asks this guard.
try (Policy policy = Policy.fromFile(Path.of("docs/agility/samples/payments.yaml"));
     Guard guard = Guard.of(policy, Mode.ENFORCE);
     AsyncPool pool = AsyncPool.open(Common.options().requestHook(guard.hook()), 2)) {
    example(pool, guard);
}
```

<!-- java-example: bindings/java-agility/examples/PolicyAsyncExample.java#create -->
```java
/**
 * Asks the pool for the key the recipe says, which the guard writes: the
 * request createKey sends on a client, here without waiting. The future
 * is of the identifier of the key.
 */
static CompletableFuture<Id> createKey(AsyncPool pool, Guard guard, String recipe, String name) {
    if (guard.keyRequest(recipe, name, pool.version()) instanceof KeyRequest.Key key) {
        return pool.send(key.create()).thenApply(CreateResponse::uniqueIdentifier);
    }
    throw new IllegalArgumentException(recipe + " is the recipe of a pair");
}
```

<!-- java-example: bindings/java-agility/examples/PolicyAsyncExample.java#async -->
```java
// join() waits for an answer: this program has nothing else to do.
Id key = createKey(pool, guard, "payments-dek", Common.uniqueName("async-dek")).join();
System.out.println("made " + key + " as the recipe payments-dek says");
try {
    // Another request, on any connection of the pool: the same
    // policy refuses a DES key, and nothing is sent.
    Id made = pool.createSymmetricKey(CryptographicAlgorithm.DES, 64, KeyPurpose.ENCRYPT).send()
        .join().uniqueIdentifier();
    throw new IllegalStateException("the policy did not refuse " + made);
} catch (CompletionException failed) {
    // A future that failed gives its error wrapped.
    if (!(failed.getCause() instanceof KmipException refused) || refused.kind() != ErrorKind.REFUSED) {
        throw failed;
    }
    System.out.println("refused: " + refused.getMessage());
} finally {
    pool.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, null))
        .send().join();
}
```

What it prints against the fake server of the tests:

```text
made fake-1 as the recipe payments-dek says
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

`Store.builder(source)` sets how: `every(duration)` (a thread of the
store's own; without it, the program calls `refresh()`), `floor(policy)`,
`signedBy(keys)`, `reconnect(shortest, longest)`, `rememberSerials(file)`,
`whenUnavailable(KEEP_LAST | REFUSE)`. A `Connection` is the store's own,
apart from the program's clients: host, port, `caFile`, `identityFiles`
(required: mutual TLS), `version`, `profile`, `timeout`.

`new Connection(options)` takes the `ClientOptions` of the core, and nothing
else beside it: the whole of a connection, over HTTPS, in JSON or XML, with
a certificate from memory or in PKCS#12, credentials, a profile. The store
reads the policies with it, and `store.checkWith` checks a KMS with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server speaks TTLV over
TLS only. From 1.4.0 on.

```java
ClientOptions kms = new ClientOptions().host("kms.example.com").port(9998)
    .https(true).encoding(Encoding.JSON).caFile(Path.of("ca.pem"))
    .certificateFile(Path.of("client.pem")).keyFile(Path.of("client.key"));
try (Store store = Store.of(Source.kmip(new Connection(kms), List.of("payments")))) {
    System.out.println(store.guard(Mode.ENFORCE).policies());
}
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function (a `Callable<Connection>`) that returns
the `Connection`. `Source.kmip`, `Source.central` and `store.checkWith` take
it. The store calls it for each connection it opens. From 1.5.0 on.

```java
// The password that is in the file when the store connects.
Store store = Store.of(Source.kmip(
    () -> new Connection(new ClientOptions().host("kms.example.com")
        .caFile(Path.of("ca.pem")).certificateFile(Path.of("client.pem")).keyFile(Path.of("client.key"))
        .credential("payments", java.nio.file.Files.readString(Path.of("/run/secrets/kms-password")).strip())),
    List.of("payments")));
```

- **It is not called when the source is made**, but by the first `guard()`,
  and then whenever the store needs another connection. An open one is used
  while it works.
- **The thread** is the one that opens the connection: the program's, or one of
  the library's. Two may call it at once.
- **If it throws**, or returns null, it is as if the server could not be
  reached: the first `guard()` throws `AgilityException` with `UNAVAILABLE`,
  and later `whenUnavailable` says what happens. The message of the exception
  is in that error and in the logs, so it must have no password. A central
  server is never told it.
- **It has to return.** The store waits for it, and so do `refresh()`,
  `close()` and the `checkWith` that replaces it. The `timeout` of the
  connection does not count it: give a limit to what it waits for.
- **It cannot use its store**: inside it, `refresh()`, `guard()` and
  `checkWith()` throw `AgilityException` with `INVALID_ARGUMENT`, and `close()`
  throws `IllegalStateException`.
- The copies the library makes of a password are wiped. A `String` of Java
  cannot be ([secrets](../secrets.md)).

#### A client of the program

`new Connection(client)`, in that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`Client.over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```java
// A client of the program, with its trace, for each connection of the store.
Store store = Store.of(Source.central(() -> new Connection(Client.connect(
    new ClientOptions().host("policies.example.com")
        .caFile(Path.of("ca.pem")).certificateFile(Path.of("client.pem")).keyFile(Path.of("client.key"))
        .trace(event -> System.out.println(event.text()))))));
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client.serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`StoreExample.java`](../../bindings/java-agility/examples/StoreExample.java)):

<!-- java-example: bindings/java-agility/examples/StoreExample.java#store -->
```java
// 1. A store of the folder, and a guard that applies every policy in
//    it. Without .every(...), no thread of its own: the program calls
//    refresh. The first guard reads every policy, and fails if one is
//    invalid.
try (Store store = Store.of(Source.folder(folder))) {
    store.onChange(StoreExample::told);
    try (Guard guard = store.guard(Mode.ENFORCE);
         Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
```

<!-- java-example: bindings/java-agility/examples/StoreExample.java#told -->
```java
/** What the store tells: on the thread that read the policy. */
static void told(Change change) {
    if (change.kind() == Change.Kind.APPLIED) {
        System.out.println("the store put a new version of " + change.policy() + " in force");
    } else {
        System.out.println("the store says of " + change.policy() + ": " + change.message());
    }
}
```

A `Change` has the `policy()` (its name; empty for a file of the folder that
does not say it), the `kind()` and a `message()`. The kind is a
`Change.Kind`: `APPLIED`, `INVALID` (the version in force stays),
`UNAVAILABLE`, `AVAILABLE` (it can be had again, unchanged), `DEPRECATED`,
`WITHDRAWN` (the source no longer gives it, and it is no longer applied) or
`KEPT` (the source no longer gives it, and it stays in force). A `Stored`
has the `policy()` and the `fingerprint()` of the text it was read from.

The listener of `onChange` is called on the thread that read the policy:
the store's, the program's (`refresh`, the first `guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread) and, from 1.5.0 on, close it,
but not change any listener (`INVALID_ARGUMENT`). Closing the store stops its
thread; its guards keep the policies they have. Until then the store goes on,
while the program has one of its guards.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`PolicyFromKmipExample.java`](../../bindings/java-agility/examples/PolicyFromKmipExample.java)).
The store reads it with a connection of its own (`Source.kmip`), and again
when the program calls `refresh()`, or every so often with `every(duration)`:

<!-- java-example: bindings/java-agility/examples/PolicyFromKmipExample.java#store -->
```java
/**
 * A store that reads the policy {@code name} from the server, with a
 * connection of its own. Without {@code every}, the program says when to
 * refresh.
 */
static Store store(String name) {
    String host = Common.variable("KMIP_HOST");
    String port = Common.variable("KMIP_PORT");
    return Store.of(Source.kmip(new Connection(host != null ? host : "localhost")
        .port(port != null ? Integer.parseInt(port) : 0)
        .caFile(Common.required("KMIP_CA"))
        .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY")), List.of(name)));
}
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- java-example: bindings/java-agility/examples/PolicyFromKmipExample.java#publish -->
```java
/** Keeps {@code text} on the server as an <em>Opaque Object</em> named {@code name}. */
static Id publish(Client admin, String name, String text) {
    return admin.register(Item.structure(Tag.OPAQUE_OBJECT,
            Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, text.getBytes(StandardCharsets.UTF_8))))
        .name(name).send().uniqueIdentifier();
}

/**
 * Removes the object {@code id}, once its <em>Get Attributes</em> says it
 * is named {@code name}: never an object of someone else's.
 */
static void retirePolicy(Client admin, Id id, String name) {
    if (name.equals(admin.getAttributes(id).attribute(Tag.NAME).send().attributes().name())) {
        Common.retire(admin, id);
    } else {
        System.err.println(id + " is not named \"" + name + "\": left as it is");
    }
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- java-example: bindings/java-agility/examples/PolicyFromKmipExample.java#replace -->
```java
// The new version, which also refuses ChaCha20. Names are unique
// on a server, so the old object is removed first, then the new
// one added. A refresh in between finds no policy, and keeps the
// version in force (or refuses, with Store.Unavailable.REFUSE)
// until the next.
String second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
Id old = kept;
kept = null;
retirePolicy(admin, old, name);
kept = publish(admin, name, second);
for (Change change : store.refresh()) {
    System.out.println("the store says of the policy: " + change.kind());
}
try {
    Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.CHACHA20, 256))
        .uniqueIdentifier();
    Common.retire(client, made);
    throw new IllegalStateException("the new version did not refuse ChaCha20");
} catch (KmipException refused) {
    if (refused.kind() != ErrorKind.REFUSED) {
        throw refused;
    }
    System.out.println("refused, as the new version says: " + refused.getMessage());
}
```

What it prints against the fake server of the tests (the name changes with
each run):

```text
the store read the policy from the object fake-1
made fake-2 as the recipe payments-dek says
the store says of the policy: APPLIED
refused, as the new version says: KMIPKit: the request was refused before it was sent: policy "kmipkit-example-policy-563288", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
```

## Signed policies

A store given trusted keys (`signedBy`) takes only policies signed with one of
their private keys, and a new version only if its `serial` is higher than
the one in force
([signed policies](../agility/policy-format.md#signed-policies)).
If it is not called no signature is asked for; an empty list is an
`IllegalArgumentException`, as in a central server and in `Admin.validate`,
which takes null for none.
The example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`PolicySignedExample.java`](../../bindings/java-agility/examples/PolicySignedExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicySignedExample.java#signed -->
```java
// 1. The policy, signed: its last line is the signature.
String signed = signing.sign(first);
Common.write(folder, "payments.yaml", signed);

// 2. A store that takes only what the trusted key signed.
try (Store store = Store.builder(Source.folder(folder)).signedBy(List.of(trusted)).build();
     Guard guard = store.guard(Mode.ENFORCE);
     Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
    Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
    System.out.println("made " + key.uniqueIdentifier() + " as the signed recipe says");
    Common.retire(client, key.uniqueIdentifier());

    // 3. Someone changes the file without the private key, to let
    //    128-bit AES keys in: refused, and the signed version stays.
    Common.write(folder, "payments.yaml", signed.replace("at_least: 256", "at_least: 128"));
    List<Change> changes = store.refresh();
    if (changes.size() != 1 || changes.get(0).kind() != Change.Kind.INVALID) {
        System.err.println("an unsigned change was put in force");
        return 1;
    }
    System.out.println("the store says: " + changes.get(0).message());
    try {
        Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.AES, 128))
            .uniqueIdentifier();
        System.err.println("an unsigned change was put in force");
        Common.retire(client, made);
        return 1;
    } catch (KmipException refused) {
        if (refused.kind() != ErrorKind.REFUSED) {
            throw refused;
        }
        System.out.println("AES-128 is still refused");
    }

    // 4. A new version, with a higher serial, signed with the
    //    private key: put in force. A signed version is replaced
    //    only by a later one.
    Common.write(folder, "payments.yaml", signing.sign(first.replace("serial: 1", "serial: 2")
        .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")));
    for (Change change : store.refresh()) {
        System.out.println("the store says of the new signed version: " + change.kind());
    }

    // 5. The first version again, as whoever took the folder over
    //    would put it back: its signature is good, its serial is
    //    not higher. Refused.
    Common.write(folder, "payments.yaml", signed);
    for (Change change : store.refresh()) {
        System.out.println("the store says of the older signed version: " + change.message());
    }
    return 0;
}
```

What it prints against the fake server of the tests:

```text
made fake-1 as the signed recipe says
the store says: not a valid policy: the signature is not one of a trusted key, or the policy changed after it was signed; the previous one stays in force
AES-128 is still refused
the store says of the new signed version: APPLIED
the store says of the older signed version: not a valid policy: serial: serial 1 is not above 2, the serial of the version in force: a signed policy is replaced only by a later one; the previous one stays in force
```

The keys are two PEM files, made as
[the page of the format](../agility/policy-format.md#signed-policies) says.
After a restart the store takes the signed version it finds, unless it
keeps its serials in a file (`rememberSerials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer.builder(folder, certificate, key, caFile)` sets
`address`, `every`, `pingEvery`, `signedBy`, `clients`, `state`,
`handshakes`, `handshakeTimeout` and `maxConnections`; `start()` fails if
the folder or `clients.yaml` cannot be published. It has `address()`,
`port()`, `refresh()` (the names of the policies with a new version),
`policies()` (a `PublishedPolicy` for each it gives, its `name()` and the
`uniqueIdentifier()` of its version; from 1.4.0 on) and `status()` (the JSON of its `status.json`).
`CentralStatus.of(json)` reads it, or the text of a `status.json`: its
`policies()`, its `clients()`, the `problems()`, and `hasTrouble()`, whether
something needs a person: a problem, a program that no line of `clients.yaml`
names (its `line()` is null), a policy that a program refused (from 1.4.0
on) or, from 1.6.0 on, a status `written()` over 60 seconds ago: the server writes its
file every 10, so it does not run, or cannot write. A server that was closed still says its `address()` and its `port()`. `Admin.validate`,
`Admin.deprecate` and `Admin.restore` are its commands, and need no server:
`Admin.validate(folder, clients, keys, state)` gives a line for each mistake
of the folder, none if it can be published (`clients`, `keys` and `state` may be
null); `Admin.deprecate(folder, name, signing)` and `Admin.restore` give the
file they wrote, signed again with `signing` if the policy is signed (null
if it is not).

`central.clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `number()`, `identity()` (the subject of its
certificate), `address()` (from where it connected), `connected()`, `listening()`,
`policies()` (null if no line of `clients.yaml` matches it) and `deliveries()`. A
`Delivery` is the last version of a policy sent to it: `policy()`, `object()` (its
*Unique Identifier*), `answer()` (`APPLIED`, `REFUSED`, `FAILED` or `KEPT`; `OTHER`, one of a later library) and `why()`.
From 1.4.0 on. `identity()` and `why()`, here and in the status, are text that a program
chose: take it as untrusted, and escape its control characters before a terminal or a log
sees it.

`CentralServer.builder(folder)` is given what the other `builder` takes as files:
the certificate of the server in one of three ways, and the authorities of the
clients:

| Setting | What they are |
|---|---|
| `certificateFile`, `keyFile` | The certificate, and the chain after it, and its key: PEM files. |
| `certificatePem`, `keyPem` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.4.0 on, as the rows below. |
| `pkcs12(archive, password)` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (null: an empty one). |
| `keyPassphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `caFile`, `caFiles(Path...)`, `caPem` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

The other options are those of [a listener](server-requests.md): which
TLS it accepts (unset, TLS 1.2 or later with the default cipher suites),
and the limits of a message. Zero is the default of each, and of the durations
and numbers above:

| Setting | Default | What it does |
|---|---|---|
| `minimumTlsVersion(TlsVersion)` | null: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion.TLS_1_3`, one that offers only TLS 1.2 fails the handshake. From 1.2.0 on. |
| `cipherList(String)`, `cipherSuites(String)` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is `CONFIGURATION` from `start()`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `timeout(Duration)` | null: 30 seconds | How long to wait for each read and write, and so for a program's next request. Negative: for ever. From 1.4.0 on, as the three rows below. |
| `acceptTimeout(Duration)` | null: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `maxMessageSize(long)` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `maxDepth(long)` | 0: 64 | The deepest nesting accepted, at most 128. |
| `maxConnectionsPerClient(long)` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `crlFile(Path)`, `crlFiles(Path...)`, `crlPem(byte[])` | none: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `serverNames(List)` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `allowCommonName(boolean)` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `maxMessageItems(long)` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `messageTimeout(Duration)` | null: 120 seconds, or `timeout` if that is longer or for ever | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `timeout` (from 1.4.0 on). From 1.2.0 on. |

The defaults have names, from 1.6.0 on. Those of a central server: `CentralServer.DEFAULT_EVERY`,
`CentralServer.DEFAULT_PING`, `CentralServer.DEFAULT_HANDSHAKES`,
`CentralServer.DEFAULT_HANDSHAKES_PER_ADDRESS`, `CentralServer.DEFAULT_HANDSHAKE_TIMEOUT`,
`CentralServer.DEFAULT_MAX_CONNECTIONS`, `CentralServer.DEFAULT_MAX_CONNECTIONS_PER_CLIENT`,
`CentralServer.DEFAULT_MAX_MESSAGE_SIZE`, `CentralServer.CLIENTS_FILE`, `CentralServer.STATE_FOLDER`
and `CentralServer.STATUS_FILE`. Those of a store: `Store.DEFAULT_RECONNECT_SHORTEST`,
`Store.DEFAULT_RECONNECT_LONGEST` and `Store.SHORTEST_INTERVAL`, the last one for both.

A central server and a program of the same process that listens to it
([`CentralExample.java`](../../bindings/java-agility/examples/CentralExample.java)):

<!-- java-example: bindings/java-agility/examples/CentralExample.java#server -->
```java
// 1. The central server: its certificate, the authority the
//    programs' certificates are signed by, and its folder. Port 0 is
//    any free port.
try (CentralServer central = CentralServer.builder(folder, Common.required("CENTRAL_CERT"),
         Common.required("CENTRAL_KEY"), Common.required("KMIP_CA"))
         .address("127.0.0.1:0").start();
     // 2. The program: a store of the central server, which reads
     //    each policy from it and listens to what it pushes, on a
     //    connection of its own.
     Store store = Store.of(Source.central(new Connection("localhost").port(central.port())
         .caFile(Common.required("KMIP_CA"))
         .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY"))));
     Guard guard = store.guard(Mode.ENFORCE);
     Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
    System.out.println("the central server listens on " + central.address());
```

A new version, pushed:

<!-- java-example: bindings/java-agility/examples/CentralExample.java#push -->
```java
// 3. Whoever administers the policies writes a new version, which
//    also refuses ChaCha20, in the server's folder. The server
//    reads it within a second and pushes it; here it is asked to now.
String next = Files.readString(folder.resolve("payments.yaml")).replace("serial: 1", "serial: 2")
    .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
// Written apart and renamed over the old one, so that nobody reads half of it.
Common.write(folder, "payments.yaml", next);
System.out.println("the server pushed " + central.refresh().size() + " new version(s)");
// The program takes it as it arrives; a refresh makes sure it has.
store.refresh();
```

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`PolicyTargetingExample.java`](../../bindings/java-agility/examples/PolicyTargetingExample.java))
writes the assignments:

<!-- java-example: bindings/java-agility/examples/PolicyTargetingExample.java#assign -->
```java
/**
 * The assignments: the programs whose Common Name starts with
 * {@code pay-} are given {@code pay}; every other program,
 * {@code others}. The first line that matches decides.
 */
static void assign(Path folder, String pay, String others) throws IOException, InterruptedException {
    Common.write(folder, "clients.yaml", """
        format: 1
        clients:
          - cn: pay-*
            policies: [%s]
          - cn: "*"
            policies: [%s]
        """.formatted(pay, others));
}
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- java-example: bindings/java-agility/examples/PolicyTargetingExample.java#targeting -->
```java
// The program: its certificate is that of KMIP_CERT, whose Common
// Name does not start with pay-: it is given payments only.
BlockingQueue<Change> changes = new LinkedBlockingQueue<>();
try (CentralServer central = Common.central(folder);
     Store store = Store.of(Common.source(central));
     Guard guard = store.guard(Mode.ENFORCE)) {
    store.onChange(changes::add);
    System.out.println("given: " + names(guard));
    Common.waitListening(central);

    // Every program is given orders too: the server sends it.
    assign(folder, "payments, orders", "payments, orders");
    told(Common.expect(changes, Change.Kind.APPLIED));
    System.out.println("given: " + names(guard));

    // And then no longer: the server tells the program, which reads
    // its set again, and stops applying it.
    assign(folder, "payments, orders", "payments");
    told(Common.expect(changes, Change.Kind.WITHDRAWN));
    System.out.println("given: " + names(guard));
}
```

What it prints:

```text
given: [payments]
the store: orders APPLIED: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: [orders, payments]
the store: orders WITHDRAWN: no longer given; no longer applied
given: [payments]
```

The variables are those of the example above. The folder of the server is one
of its own, removed at the end.

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`Admin.deprecate` writes a new version of the policy's file, with `deprecated:
true` and its serial raised by one; its rules and recipes stay in it, and
`Admin.restore` takes it back. The command `kmipkit-agility-server deprecate`
[does the same](../agility/central-server.md). A program that listens stops
applying the policy, and the server's status says so
([`PolicyDeprecateExample.java`](../../bindings/java-agility/examples/PolicyDeprecateExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyDeprecateExample.java#deprecate -->
```java
// Deprecated: a new version of the file, serial raised, with
// deprecated: true; its rules and recipes stay in it. The file is
// not signed, so no key to sign it again with.
System.out.println(Admin.deprecate(folder, "payments", null) + ": deprecated");
told(Common.expect(changes, Change.Kind.DEPRECATED));
try {
    make(client, guard);
    throw new IllegalStateException("a recipe of a deprecated policy was used");
} catch (AgilityException refused) {
    if (refused.status() != AgilityException.REFUSED) {
        throw refused;
    }
    System.out.println("refused: " + refused.getMessage());
}
// Where the program stands, once its answer is there.
Thread.sleep(500);
System.out.print("what the server knows:\n" + central.status());

// Restored: the next version, as it was.
Admin.restore(folder, "payments", null);
told(Common.expect(changes, Change.Kind.APPLIED));
System.out.println("made " + make(client, guard) + " again");
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
/tmp/kmipkit-example-deprecate4811/payments.yaml: deprecated
the store: payments DEPRECATED
refused: KMIPKit: the request was refused before it was sent: the recipe "payments-dek" is of the policy "payments", which is deprecated: it is no longer applied
what the server knows:
...
the store: payments APPLIED
made fake-2 again
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.check(client)` | Checks the server of `client`. Returns a `KmsReport`. The *Query* passes the client's hook, as any other request. If it fails, the client's own exception; if its answer cannot be read, `AgilityException`. |
| `policy.checkAsync(pool)` | The same over an `AsyncPool`, as a `CompletableFuture`. From 1.4.0 on. |
| `policy.checkAnswer(answer, version)` | The same report from the answer to a *Query* of `Policy.CHECK_ASKS` that the program sent itself: nothing is sent. `answer` is its payload, as `sendRaw` gives it, and `version` the version of KMIP it was asked over. An `AgilityException` if it cannot be read. From 1.3.0 on. |
| `store.checkWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `INVALID_POLICY` if the text `policy` is not valid. |
| `Admin.checkWithServer(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `FAILED`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendorIdentification()`, `serverName()`, `productName()`, `serverVersion()`, null for what it does not say), the `version()` of KMIP, `measured()` (`MeasuredOn`: the product and the version whose verification it was compared with, or null) and `recipes()`, in the policy's order. |
| `RecipeCheck`, `Capability` | `recipe()` (its name), `can()` (`YES`, `NO` or `UNKNOWN`; an answer of a later library is `UNKNOWN`) and `why()`. |
| `CheckAnswer` | `cn()`, `connection()` (its number in the server's status, or null), `outcome()` and `hasTrouble()`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `KmsCheck` | `state()` (`CHECKED`, `NO_CONNECTIONS`, `INVALID`, `UNSUPPORTED`, `NOT_CONNECTED`, `NO_ANSWER`, `FAILED`; `OTHER`, one of a later library), `connections()` (with `CHECKED`, a `KmsCheck` for each: its `name()`, and its `report()` or the `error()` that says why there is none) and `why()` (with `INVALID` and `FAILED`). |

The names, `why()` and the `error()` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does, with a helper
of its own.
The `error()` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `can()`
the server does not know is `UNKNOWN`, a state `FAILED`, and a report it
cannot read an `error()` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`PolicyCheckExample.java`](../../bindings/java-agility/examples/PolicyCheckExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyCheckExample.java#alone -->
```java
try (Client client = Client.connect(Common.options()); Policy policy = Policy.fromYaml(NEXT)) {
    show("", policy.check(client));
}
```

and the server:

<!-- java-example: bindings/java-agility/examples/PolicyCheckExample.java#ask -->
```java
// The program says which of its KMSs may be checked: here two names
// for one KMS.
store.checkWith("main", kms);
store.checkWith("backup", kms);
List<CheckAnswer> answers = List.of();
try (Guard guard = store.guard(Mode.ENFORCE)) {
    System.err.println("the program applies its policies: " + guard.mode());
    // The server asks every program, for 30 seconds at most. Just
    // started, the program may not listen yet: asked again, for 10
    // seconds.
    for (int tries = 0; tries < 100; tries++) {
        answers = central.check(NEXT, "*", Duration.ofSeconds(30));
        if (answers.stream().anyMatch(answer -> answer.outcome().state() == CheckOutcome.State.CHECKED)) {
            break;
        }
        Thread.sleep(100);
    }
}
for (CheckAnswer answer : answers) {
    System.out.println(Common.escaped(answer.cn()) + ": " + answer.outcome().state());
    for (KmsCheck checked : answer.outcome().connections()) {
        if (checked.report() == null) {
            System.out.println("  " + Common.escaped(checked.name()) + ": not checked: "
                + Common.escaped(checked.error()));
        } else {
            System.out.println("  " + Common.escaped(checked.name()) + ": KMIP " + checked.report().version());
            show("    ", checked.report());
        }
    }
}
```

`KmsReport.json()`, `CheckAnswer.json()`, `ClientReport.json()` give the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
cd bindings/java-agility
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -Dkmipkit.agility.library.path=../../target/debug/libkmipkit_agility_c.so \
     -cp ../java/target/kmipkit-1.6.1.jar:target/kmipkit-agility-1.6.1.jar \
     examples/PolicyExample.java ../../docs/agility/samples/payments.yaml
```

`CentralExample.java`, `PolicyCheckExample.java`,
`PolicyTargetingExample.java` and `PolicyDeprecateExample.java` also need
`CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
`localhost` and its key, signed by the authority of `KMIP_CA`; the first two,
the server's folder as their argument.

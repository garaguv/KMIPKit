# Crypto-agility in C#

The package `KmipKit.Agility` (assembly, NuGet id and namespace) brings
[crypto-agility](../agility.md) to C#: policies kept outside the program,
applied to every request of a client, keys made by recipe, and policies kept
up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it does not load it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), next to the core's `kmipkit_c`, as `KmipKit`
runs on `kmipkit_c`: the two libraries pass each other only messages, in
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

The package is on NuGet from 1.0.0 on, and brings `KmipKit`:

```sh
dotnet add package KmipKit.Agility
```

From 1.1.0 on, each package carries its C library, `kmipkit_c` and
`kmipkit_agility_c`, for every platform of a release: nothing else to
install. The library of crypto-agility is taken with the OpenSSL the core's
took ([the library inside the package](install.md#the-library-inside-the-package)).
Up to 1.0.0 neither held one: they came as archives, one per platform,
`kmipkit_c` and `kmipkit_agility_c`, named by the two variables below (as they still
can be, to use libraries of their own).

## Building and running

From the root of the repository (Rust, .NET SDK 8 or later):

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
dotnet build bindings/csharp-agility/KmipKit.Agility.sln
```

To use a commit that is not released, a program refers to the project,
`bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj`, which
brings the core's. The two native libraries are named by two variables, and
the example needs a KMS, named by its own
([running the examples](#running-the-examples)):

```sh
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so
dotnet run --project bindings/csharp-agility/examples -- PolicyExample
```

Without `KMIPKIT_AGILITY_LIBRARY`, `kmipkit_agility_c` is looked for as the
core's library is ([installation](install.md#finding-the-native-library)): beside the program, in its
`runtimes/<system>/native`, then (from 1.1.0 on) inside the package, and last
installed on the system. A program that decides the file itself
sets the variable, with `Environment.SetEnvironmentVariable`, before the first
use of the package.

`KmipKit.Agility` uses internals of `KmipKit`, so the NuGet package asks for
exactly the version of it that it was built with. **Upgrade both together**:
to take a newer `KmipKit`, take the `KmipKit.Agility` released with it. NuGet
refuses, or warns of, a program that asks for another `KmipKit`.

## The pieces

| Class | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.FromYaml(text)`, `FromFile(path)`, `FromSignedYaml(text, keys)`; its `Name`, `Version`, `Serial`, `Deprecated` and `Recipes`. `Recipe(name)` is what a recipe says: `Makes`, the request that makes the key (a `KeyRequest`), and `RotateEvery` (one that does not fit in a `TimeSpan` is an `InvalidPolicy`). `Under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.4.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`Sign(text)`; `SignWith(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or null for a key that signs the text itself, from 1.4.0 on), and a public key signed policies are checked with; both `FromPem`, of any algorithm. |
| `Guard` | Policies applied to every request: `new Guard(policy, mode)` or `store.Guard(mode)`; `Hook` for a `Client`, a `Pool` or an `AsyncPool` (`Decide(message)` is what it answers for one request message, a `Verdict`), `CreateKey`, `KeyRequest`, [`Key`, `Rotate`, `RotateIfDue`, `Inventory`](#keys-by-name-rotation-and-the-inventory), `OnFinding`, `SetPolicy`, `Mode`, `Tag`, `Policies()`. Disposed, it refuses every request. A guard of a store keeps the store alive. |
| `Mode` | `Off`, `Warn` (only report), `Enforce`; `Other`, one of a later library this package does not know (a guard refuses it). |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `ApplicationSpecificInformation` (the default; its namespace is `Guard.TagNamespace`), `VendorAttribute` (of the vendor `Guard.TagVendor`, named `Guard.TagAttribute`), `Description`, `Off` ([the mark](../agility.md#which-policies-each-object-was-made-under)); `Other`, as for `Mode`. |
| `Finding` | What a rule did or found: the policy, the rule, its `FindingKind` (`Refused`, `Warned`, `Filled`, `Unavailable`, `NotMarked`: the program wrote the attribute the mark goes in, and the object was sent unmarked; `Other`, a kind of a later library), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `CreateKey` made; the request it sends, a `KeyRequest.Key` or a `KeyRequest.Pair`, to send another way. Each identifier that these results have (also those below) is an `Id` from 1.5.0 on: the text, or an `Id.Reference` if a server of KMIP 3.0 names its keys with a *Reference*. A request takes it as it is; `Text` is its text. The name of the public key of a pair is that of the private one and `Guard.PublicSuffix`. |
| `Rotated`, `Inventory` | What a [rotation](#keys-by-name-rotation-and-the-inventory) did, and the keys a client sees, also [without policies](#what-is-in-the-kms-without-policies) (from 1.4.0 on). |
| `Certificates`, `CertificateInventory`, `Renewed` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal) (from 1.3.0 on). |
| `Source`, `ServerConnection`, `Store`, `StoreOptions`, `Change` (its `ChangeKind`; `Other` for one of a later library), `Stored` | Policies kept outside the program, kept up to date. |
| `Profiles` | `Load(path)` and `LoadText(text)`: a [server profile](../profiles/format.md) loaded into the agility library, for `ServerConnection.ProfileProduct`. From 1.6.0 on one loaded with the core's `Profile.Load` is there too, and needs no call of this. |
| `CentralServer`, `ClientReport`, `Delivery`, `DeliveryAnswer`, `CentralOptions`, `Admin` | The central server, and the commands validate, deprecate, restore and check. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `AgilityException` | What went wrong: its `Status`, an `AgilityStatus` (`InvalidPolicy`, `Io`, `Signature`, `Unavailable`, `Failed`, `Refused`, `InvalidArgument`, `InvalidRequest`, `Configuration`, `Internal`, [those of a rotation](#keys-by-name-rotation-and-the-inventory), [those of a migration](#migration-re-encryption-and-two-signatures)), and for a policy that cannot be read, its `Line`, `Column` and `Key`. What the server or the connection says to the program's client is the core's `KmipException`. |

Each class that holds something of the library (`Policy`, `Guard`,
`Store`...) is `IDisposable`: dispose it when done, or the library frees it
once it is no longer reachable. Disposed while a call with it runs on another
thread, it takes no new call, and is freed when that one ends. A disposed
guard refuses every request of its clients; any other use of what was
disposed is an `ObjectDisposedException`.

What C cannot be given is refused before anything is called: a text with
a zero byte (C would cut it short there) is a `KmipException` of kind
`InvalidArgument`, as in the core; a negative duration or cap, an
`ArgumentOutOfRangeException` (a duration under a millisecond is one); a
`ServerConnection` without `CertificateFile` and `KeyFile`, an
`InvalidOperationException`. A verdict, or a kind of key request, of a
later library that this package does not know is a refusal
(`AgilityStatus.Internal` for the key request), never a request sent
as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `ErrorKind.Refused` and a message
that names the rule and says why
([`PolicyExample.cs`](../../bindings/csharp-agility/examples/PolicyExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyExample.cs#guard -->
```csharp
using Policy policy = Policy.FromFile(args.Length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
using var guard = new Guard(policy, Mode.Enforce);
// The guard is the hook of the client: every request goes through it.
using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
return Example(client, guard);
```

<!-- csharp-example: bindings/csharp-agility/examples/PolicyExample.cs#example -->
```csharp
private static int Example(Client client, Guard guard)
{
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. The program names no algorithm.
    Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
    Console.WriteLine($"made {key.UniqueIdentifier} as the recipe payments-dek says");
    try
    {
        // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.Des, 64));
        Console.Error.WriteLine("the policy did not refuse a DES key");
        Common.Retire(client, made.UniqueIdentifier!);
        return 1;
    }
    catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
    {
        Console.WriteLine($"refused, as the policy says: {refused.Message}");
        return 0;
    }
    finally
    {
        Common.Retire(client, key.UniqueIdentifier);
    }
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityException` of status `Refused`, before anything is sent. To send the
request another way (in a batch, through a pool), `KeyRequest` gives it:

```csharp
KeyRequest request = guard.KeyRequest("payments-dek", "orders", client.Version);
if (request is KeyRequest.Key key)
{
    client.Send(key.Create);
}
```

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

| Item | What it is |
|---|---|
| `guard.Key(client, name)` | The identifier of the *Active* key named `name`. |
| `guard.KeyOrCreate(client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `CreateKey`. A `KeyInUse`: `Key`, `Created` (whether this call made it) and `Left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.Rotate(client, recipe, name, offset)` | Gives it new material. `offset`, which may be left out, is a `TimeSpan`, in whole seconds, until the new key is *Active*. Returns a `Rotated`. |
| `guard.RotateIfDue(client, recipe, name, offset)` | The same if the key is older than the `rotate_every` of its recipe; if not, null. |
| `guard.Inventory(client, pageSize)`, `Inventory(client, pageSize, timeLimit)` | Every key the client sees: an `Inventory`. `pageSize` is the *Maximum Items* of each *Locate*; 500 without it, and with 0. `timeLimit`, from 1.6.0 on, is how long it may take in all, a `TimeSpan` ([how long it may take](../agility.md#the-inventory)): an hour without it, and with zero; negative, for as long as it takes. |
| `Rotated` | `Created` and `Replaced`, a `Created` each; `State`, `PublicState`, `ReplacedState` and `ReplacedPublicState`, read afterwards (null if one could not be read, or there is no public key); and `Problems`. |
| `RotationProblem` | The `Message`, with the identifier of the key, and the `Kind`: `NameNotMoved`, `NotActive`, `Dates`, `ReplacedNotActive`, `NotMarked`, `Unread`, `NotAsRecipe` ([what to do with each](../agility.md#rotating-a-key)); `Other`, one of a later library. |
| `Inventory`, `InventoryKey` | The `Keys`, and whether they are `Complete`; `Csv()` and `Cbom()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory); from 1.2.0 on): the `Keys` there are, so `inventory with { Keys = some }` writes only those, or as the program changed them (from 1.4.0 on; before, what the server had said). Of each: `UniqueIdentifier`, `ObjectType`, `Names`, `State`, `Algorithm`, `Length`, `QuantumSafe` (whether it resists a quantum computer; null if it is not known; from 1.2.0 on), `MadeUnder` (`InForce`, `Other`, `Unmarked`, `Unknown`; `NotAsked`, [without policies](#what-is-in-the-kms-without-policies)), `Policies` and `Recipe` (those its mark names), `Today`, `Due` (null if it is not known) and `Error`, why it could not be read. |
| `RulesToday` | Whether the rules would allow the key today: `Answer` (`Allowed`, `Refused`, `Unknown`; `NotAsked`, [without policies](#what-is-in-the-kms-without-policies)), the `Policy` and the `Rule` that refuse it, and `Why`. |
| `MarkedPolicy` | The `Name`, `Version` and `Serial` of a policy in a mark. |

What fails is an `AgilityException` whose `Status` is `NotFound` (no
*Active* key has the name; if a *Pre-Active* one has, the message has its
identifier), `Several`, `NotAsRecipe`, `NotKnown` (the server did not say
something that has to be known), `Expired` (the new key could not protect
data) or `Refused` (no policy in force has the recipe); or what the request
threw, as it is: the core's `KmipException`.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation does not throw, whatever
the requests that follow do, not even for what is not of the client, as an
`OutOfMemoryException`: look at `Problems`. Before it, and in the other
methods, that is thrown as it is. None of them takes a `CancellationToken`:
the client's timeouts bound each request.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does
([`PolicyRotateExample.cs`](../../bindings/csharp-agility/examples/PolicyRotateExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyRotateExample.cs#rotate -->
```csharp
// A key is made Pre-Active: the program activates it, once.
mine.Add(guard.CreateKey(client, "orders-dek", name).UniqueIdentifier);
client.Activate(mine[0]).Send();

// The key in use, by its name. What is kept is the identifier of the
// key with the data, not the name: the name will lead to another key.
Id key = guard.Key(client, name);
byte[] order = "order 1: 3 pens"u8.ToArray();
CryptographicParameters gcm = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96) // in bits
    .WithTagLength(16) // in bytes: GCM needs both
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes);
// To encrypt, the server makes the IV, and returns it.
CryptographicParameters gcmRandomIv = new CryptographicParameters()
    .WithBlockCipherMode(BlockCipherMode.Gcm)
    .WithIvLength(96) // in bits
    .WithTagLength(16) // in bytes: GCM needs both
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
    .WithRandomIv(true);
EncryptResponse encrypted = client.Encrypt(key, order).WithParameters(gcmRandomIv).Send();

// Just made, it is not due: nothing happens.
Rotated? due = guard.RotateIfDue(client, "orders-dek", name);
Console.WriteLine($"rotated because it was due: {Word(due is not null)}");
if (due is not null)
{
    mine.Add(due.Created.UniqueIdentifier);
}

// New material now, whatever its age.
Rotated rotated = guard.Rotate(client, "orders-dek", name);
Id made = rotated.Created.UniqueIdentifier;
mine.Add(made);
Console.WriteLine($"rotated: the new key is {Shown(rotated.State)}, the old one {Shown(rotated.ReplacedState)}");
// The new key was made all the same: whether the program can go on
// with it depends on the kind of each problem.
foreach (RotationProblem problem in rotated.Problems)
{
    Console.WriteLine($"problem: {problem.Kind}: {Common.Escaped(problem.Message)}");
}
Console.WriteLine($"the name leads to the new key: {Word(guard.Key(client, name) == made)}");

// With the identifier kept, what the old key encrypted is still read.
var decrypt = client.Decrypt(key, encrypted.Data!).WithParameters(gcm);
if (encrypted.IvCounterNonce is not null)
{
    decrypt.WithIv(encrypted.IvCounterNonce).WithTag(encrypted.AuthenticatedEncryptionTag!);
}
Console.WriteLine($"the old order is read: {Word(order.SequenceEqual(decrypt.Send().Data!))}");
```

The inventory:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyRotateExample.cs#inventory -->
```csharp
// Every key this client can see; shown, only those of this example.
Inventory inventory = guard.Inventory(client);
Console.WriteLine($"every page was read: {Word(inventory.Complete)}");
foreach (InventoryKey found in inventory.Keys.Where(found => mine.Contains(found.UniqueIdentifier)))
{
    RulesToday today = found.Today;
    string rules = today.Answer == RulesAnswer.Allowed
        ? "allowed today" : $"{today.Rule}: {Common.Escaped(today.Why)}";
    Console.WriteLine($"{(found.Names.Count == 0 ? "the old key" : "the new key")}, {Shown(found.State)}: "
        + $"made under {found.MadeUnder}, {rules}, due: {(found.Due is { } isDue ? Word(isDue) : "not known")}");
}
// The same inventory as a CycloneDX CBOM, for tools that read one.
string cbom = inventory.Cbom();
Console.WriteLine($"the CBOM is CycloneDX 1.6: {Word(cbom.Contains("\"specVersion\": \"1.6\"", StringComparison.Ordinal))}");
```

What it prints against the repository's test server. Eviden KMS (formerly Cosmian KMS) 5.30.0
deactivates the key it replaces, so there the old one is *Deactivated*; the
order of the last two lines is the server's:

```text
rotated because it was due: false
rotated: the new key is Active, the old one Active
the name leads to the new key: true
the old order is read: true
every page was read: true
the new key, Active: made under InForce, allowed today, due: false
the old key, Active: made under InForce, allowed today, due: false
the CBOM is CycloneDX 1.6: true
```

These methods, like `CreateKey`, take a `Client`, and wait. A client lent by
a `Pool` is one.

### Without blocking a thread

From 1.4.0 on, each has its pair with the same name and `Async` at the end,
which takes an `AsyncPool` where the other takes the client, and a
`CancellationToken` at the end, which may be left out. Its `Task` gives, or
throws, the same. The hook of the pool sees each request.

| With a `Client` | With an `AsyncPool` |
|---|---|
| `guard.CreateKey`, `guard.Key` | `guard.CreateKeyAsync`, `guard.KeyAsync` |
| `guard.Rotate`, `guard.RotateIfDue` | `guard.RotateAsync`, `guard.RotateIfDueAsync` |
| `guard.Migrate`, `guard.Reencrypt` | `guard.MigrateAsync`, `guard.ReencryptAsync` |
| `guard.PlanMigration` | `guard.PlanMigrationAsync` |
| `guard.SignDual`, `guard.VerifyDual` | `guard.SignDualAsync`, `guard.VerifyDualAsync` |
| `guard.Inventory`, [`Inventory.Read`](#what-is-in-the-kms-without-policies) | `guard.InventoryAsync`, `Inventory.ReadAsync` |
| [`Certificates.List`, `Certificates.Renew`](#certificates-that-expire-and-their-renewal) | `Certificates.ListAsync`, `Certificates.RenewAsync` |
| [`policy.Check`](#whether-a-kms-can-make-the-keys) | `policy.CheckAsync` |

A cancelled one sends nothing more and throws `OperationCanceledException`.
Those that make a key or a certificate wait first for the request under way,
within the [timeouts](settings.md#timeouts) of the pool: if the server had
already made it they do not throw, and give it, with what was left to do in
its `Problems`. If it is that request that fails, they throw its error: the
server may have made it.

```csharp
Rotated rotated = await guard.RotateAsync(pool, "orders-dek", "orders", cancellationToken: cancelled);
Console.WriteLine($"the new key is {rotated.Created.UniqueIdentifier}");
```

### A request at a time

From 1.6.0 on, each task has another pair, with `Steps` at the end, which takes the version of KMIP in place of the
client and gives a `Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).

| With a `Client` | A request at a time |
|---|---|
| `guard.Key`, `guard.Rotate`, `guard.RotateIfDue` | `guard.KeySteps`, `guard.RotateSteps`, `guard.RotateIfDueSteps` |
| `guard.Inventory`, `guard.Migrate`, `guard.Reencrypt` | `guard.InventorySteps`, `guard.MigrateSteps`, `guard.ReencryptSteps` |
| `guard.PlanMigration` | `guard.PlanMigrationSteps` |
| `guard.SignDual`, `guard.VerifyDual` | `guard.SignDualSteps`, `guard.VerifyDualSteps` |
| `Inventory.Read`, `Certificates.List`, `Certificates.Renew` | `Inventory.ReadSteps`, `Certificates.ListSteps`, `Certificates.RenewSteps` |

```csharp
using Steps<Rotated> steps = guard.RotateSteps(client.Version, "orders-dek", "orders");
for (IReadOnlyList<Step> asked = steps.Next(); asked.Count > 0; asked = steps.Next())
{
    try
    {
        steps.Answer(client.SendRaw(asked[0].Request));
    }
    catch (KmipException why)
    {
        steps.Fail(why);
    }
}
Console.WriteLine($"the new key is {steps.Result().Created.UniqueIdentifier}");
```

Of these tasks only `ReencryptSteps` gives several `Step` at once. Send them in one `Batch`, in their
order, with `batch.Ephemeral` on those that are `Ephemeral`, and call `steps.Answer` with the
`DecryptResponse` or the `EncryptResponse` of each, or `steps.Fail` once if the batch fails. `Next`
throws an `InvalidOperationException`, and changes nothing, if an answer is missing. `Dispose` before the
end stops the task: `Result` gives the new key if there is one, and otherwise throws an
`OperationCanceledException`.

## Certificates that expire, and their renewal

From 1.3.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `Certificates.List(client, within, pageSize)`, `List(client, within, pageSize, timeLimit)` | The certificates the client sees: a `CertificateInventory`. `within` is a `TimeSpan`; `pageSize`, the *Maximum Items* of each *Locate*; 500 without it. `timeLimit` is that of [`guard.Inventory`](#keys-by-name-rotation-and-the-inventory). |
| `Certificates.Renew(client, id, options)` | Has the server issue it again: a `Renewed`. `options` may be left out. A new certificate made by a *Certify* is named with `Certificates.RenewingSuffix` until it takes the name. |
| `RenewOptions` | `Offset`, a `TimeSpan`; `PublicKey`, that of a new pair of the server; `CertificateRequest`, a PKCS#10 one, DER or PEM; and the `Attributes` of the request. The certificate and the public key may be an `Id.Reference`, a *Reference* of KMIP 3.0 (`PublicKeyId` instead of `PublicKey`; from 1.4.0 on). |
| `CertificateInventory`, `InventoryCertificate` | The `Certificates`, and whether they are `Complete`. Of each: `UniqueIdentifier`, `Names`, `State`, `Subject`, `AlternativeNames`, `Issuer`, `SerialNumber`, `NotBefore`, `NotAfter`, `PublicKey`, `ReplacedBy`, `Expiring` (null if it is not known) and `Error`; from 1.4.0 on, `SignatureAlgorithm` (its name in OpenSSL), `KeyAlgorithm` (that of its public key, its name in KMIP) and `KeyLength` (of an RSA, a DSA or an EC key). |
| `Renewed` | `Created` and `Replaced`, an `InventoryCertificate` each, read afterwards; and the `Problems`, each a `RotationProblem`. `NotAsReplaced` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `AgilityException` whose `Status` is `NotKnown` (the certificate or its *State* cannot be read),
`Several` (it is not known which one renews it) or `Refused` (what is asked cannot be done);
or what the request threw, as it is. Once there is one it does not fail: look at
the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `Common.Escaped` ([`CertificateExpiryExample.cs`](../../bindings/csharp-agility/examples/CertificateExpiryExample.cs)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- csharp-example: bindings/csharp-agility/examples/CertificateExpiryExample.cs#expiring -->
```csharp
private static void Expiring(Client client)
{
    CertificateInventory found = Certificates.List(client, TimeSpan.FromDays(30));
    if (!found.Complete)
    {
        Console.WriteLine("the server did not give every certificate it says it has");
    }
    foreach (InventoryCertificate one in found.Certificates)
    {
        string id = Common.Escaped(one.UniqueIdentifier.ToString());
        if (one.Expiring is null)
        {
            // Not a no: somebody has to look at it.
            Console.WriteLine($"not known: {id}: {Common.Escaped(one.Error)}");
        }
        else if (one.Expiring == true)
        {
            Console.WriteLine($"expires: {id}, {Common.Escaped(one.Subject)}, at {one.NotAfter:u}");
        }
    }
}
```

<!-- csharp-example: bindings/csharp-agility/examples/CertificateExpiryExample.cs#renew -->
```csharp
private static void Renew(Client client, string id)
{
    // Of a new key: new RenewOptions { PublicKey = ... }, or CertificateRequest.
    Renewed renewed = Certificates.Renew(client, id);
    Console.WriteLine($"renewed: {Common.Escaped(renewed.Created.UniqueIdentifier.ToString())} replaces {id}");
    foreach (RotationProblem problem in renewed.Problems)
    {
        Console.WriteLine($"look at it before you install it: {problem.Kind}: {Common.Escaped(problem.Message)}");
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
| `Inventory.Read(client, pageSize)`, `Read(client, pageSize, timeLimit)` | Every key the client sees, compared with nothing: an `Inventory`, as that of [`guard.Inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `MadeUnder` is `MadeUnder.NotAsked`, `Today.Answer` is `RulesAnswer.NotAsked`, `Policies` is empty, and `Recipe` and `Due` are null. `Error` also says which attribute the server gave and cannot be read. |
| `inventory.Cbom(certificates)` | The CBOM with the `CertificateInventory` that `Certificates.List` gave, of this inventory or of a guard's. `inventory.Cbom()` has the keys only. No request is sent. `InvalidOperationException` if your program made one of the two without its `Json`. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`KmsCbomExample.cs`](../../bindings/csharp-agility/examples/KmsCbomExample.cs)
prints the CBOM of a KMS and changes nothing:

<!-- csharp-example: bindings/csharp-agility/examples/KmsCbomExample.cs#cbom -->
```csharp
private static string Cbom(Client client)
{
    Inventory keys = Inventory.Read(client);
    foreach (InventoryKey key in keys.Keys)
    {
        if (key.Error is not null)
        {
            Console.Error.WriteLine($"not read: {Common.Escaped(key.UniqueIdentifier.ToString())}: {Common.Escaped(key.Error)}");
        }
    }
    // The time is for Expiring, which a CBOM does not say.
    return keys.Cbom(Certificates.List(client, TimeSpan.Zero));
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
| `guard.Migrate(client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `Rotated`, as a rotation, or null if there was nothing to do. The new key is named with `Guard.MigratingSuffix` until it gets the name. |
| `guard.Migrate(client, recipe, name, new MigrateOptions { Trial = false })` | The same, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.PlanMigration(client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `MigrationPlan`, with a `PlannedKey` for each key, whose text says it all, or null if there is nothing to do. From 2.0.0 on. |
| `guard.Reencrypt(client, recipe, name, data, options)` | Encrypts under the key in use what an old key encrypted: an `Encrypted`, or null if that key had encrypted it already. |
| `guard.SignDual(client, keys, data)` | Two signatures of `data`, with the keys of a list of two `SignWith`: two `KeySignature`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). `data` may be empty, and not null. |
| `guard.VerifyDual(client, data, signatures, options)` | Returns if the two are what was asked for, and only then, what each is: two `SignatureCheck`. |
| `Encrypted` | All that *Decrypt* needs: `UniqueIdentifier` of the key, `Data`, `IvCounterNonce`, `AuthenticatedEncryptionTag`, `AuthenticatedEncryptionAdditionalData` and `CryptographicParameters` (an `Item`). `Encrypted.Of(answer, additionalData, parameters)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference* (from 1.5.0 on). Store all of it, and the old one until then. |
| `SignWith` | A `Recipe`, a `Name`, and `CryptographicParameters` if needed. |
| `KeySignature` | `PublicKey`, `Signature` and `CryptographicParameters`. From 1.4.0 on, a server of KMIP 3.0 may name its keys with a *Reference*: `Reference` says so, `Id` is the key as a request takes it, and `new KeySignature(Id.Reference(key), signature, parameters)` makes one. An `Encrypted` has the same three. |
| `SignatureCheck` | The `State` (`Valid`, `Invalid`, `Denied`, `Unknown`) and, of the last two, `Why`. What a later library says and this package does not know is `Unknown`. |

Without options each is as safe as it can be:

| Option | What it is |
|---|---|
| `new ReencryptOptions { ThroughTheClient = true }` | Lets the plaintext come to this program and go back. It is never given nor logged, and the memory of the C libraries is wiped, but **not every `byte[]` it was in**: the core's package makes some, and the garbage collector may have copied any. They stay in the heap until it is used again. |
| `CryptographicParameters = item` | Those of the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*); without them, the key's own. |
| `OldKeys = [new OldKey(id, parameters)]` | From 1.6.0 on. The old keys whose data is encrypted again, each with the parameters the data has to say, or null. The key and the parameters of the data have to be those of one of them; other data is `Refused`, and is not decrypted. Without them, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `new VerifyOptions { OneIsEnough = true }` | Accepts one valid signature. |
| `AcceptDenied = true` | Accepts one whose key or parameters the policies in force refuse, or when none is in force. |
| `WithoutPrivateKey = true` | Accepts one whose private key the server does not say. |

They fail as a rotation does, and with four statuses more of
`AgilityException`:

| `Status` | What it is |
|---|---|
| `Unfinished` | Of a migration: there are keys of an earlier one it does not go on with. The property `Unfinished` has the key `Named`, or null; those `Replaced`, **which have the data: do not destroy them**; and the new ones, `Waiting`. The message says what to do. Of `KeyOrCreate` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PlaintextNeeded` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `WrongData` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `NotVerified` | The signatures are not what was asked for. `Checks` is what each is; null if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `Interrupted` | `KeyOrCreate` stopped after its *Create*, which was done or may have been. `Left` is what is in the server, `During` what did not go well, `MayRepeat` whether to call again, and `InnerException` that of the request. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation, `NotLinked`,
`OtherNames` and, from 2.0.0 on, `NotTried` and `WrongAnswer`; both have `NotAsRecipe`, a new key that is not what was asked for ([what to do with each](../agility.md#replacing-a-key)).
With `NameNotMoved` it stopped before its end: call it again. If the request
that makes the key fails without an answer, the server may have made it: the
next call finds it and says so. After it made the key, a migration does not
throw, as a rotation. A re-encryption and a verification change nothing on
the server, and throw whatever is not of the client as it is.

[`PolicyMigrateExample.cs`](../../bindings/csharp-agility/examples/PolicyMigrateExample.cs)
does it all, in a policy that asks for 256 bits where it asked for 128.

The migration:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyMigrateExample.cs#migrate -->
```csharp
Rotated? migrated = guard.Migrate(client, "archive-dek", name);
if (migrated is not null)
{
    mine.Add(migrated.Created.UniqueIdentifier);
    // The new key was made all the same: with a problem that the name
    // did not move, Migrate again goes on with it.
    Console.WriteLine($"migrated, with {migrated.Problems.Count} problems");
    foreach (RotationProblem problem in migrated.Problems)
    {
        Console.WriteLine($"problem: {problem.Kind}: {Common.Escaped(problem.Message)}");
    }
}
Rotated? again = guard.Migrate(client, "archive-dek", name);
Console.WriteLine($"there is nothing more to migrate: {(again is null ? "true" : "false")}");
```

What the old key encrypted, `kept`, under the new one:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyMigrateExample.cs#reencrypt -->
```csharp
// First without the plaintext leaving the server; if it cannot, this
// program accepts that it comes and goes back.
var options = new ReencryptOptions { CryptographicParameters = gcmRandomIv };
Encrypted? moved;
try
{
    moved = guard.Reencrypt(client, "archive-dek", name, kept, options);
}
catch (AgilityException why) when (why.Status == AgilityStatus.PlaintextNeeded)
{
    Console.WriteLine("the server needs the plaintext to come to the program");
    moved = guard.Reencrypt(client, "archive-dek", name, kept, options with { ThroughTheClient = true });
}
if (moved is not null)
{
    // Here a program stores all of `moved`, and only then drops `kept`.
    byte[]? read = client.Send(new DecryptRequest
    {
        UniqueIdentifier = moved.Id,
        Data = moved.Data,
        CryptographicParameters = gcm,
        IvCounterNonce = moved.IvCounterNonce,
        AuthenticatedEncryptionTag = moved.AuthenticatedEncryptionTag,
        AuthenticatedEncryptionAdditionalData = moved.AuthenticatedEncryptionAdditionalData,
    }).Data;
    Console.WriteLine($"the letter is read with the new key: {(letter.SequenceEqual(read!) ? "true" : "false")}");
}
```

Two signatures, and whether both are good:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyMigrateExample.cs#sign -->
```csharp
byte[] contract = "contract 1"u8.ToArray();
// An RSA key has to be told how it signs; Ed25519 has one way.
Item pss = new CryptographicParameters()
    .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
    .WithPaddingMethod(PaddingMethod.Pss)
    .WithHashingAlgorithm(HashingAlgorithm.Sha256)
    .WithSaltLength(32) // that of the digest
    .WithMaskGenerator(MaskGenerator.Mgf1)
    .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
    .ToItem();
SignWith[] keys = [new("archive-rsa", rsa, pss), new("archive-ed25519", ed25519)];
IReadOnlyList<KeySignature> signed = guard.SignDual(client, keys, contract);
// It returns only if both are good.
IReadOnlyList<SignatureCheck> checks = guard.VerifyDual(client, contract, signed);
Console.WriteLine($"the two signatures: {Shown(checks)}");
```

One that is not:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyMigrateExample.cs#altered -->
```csharp
// One that is not right is enough to refuse both, by default.
byte[] wrong = [.. signed[0].Signature];
wrong[0] ^= 1;
KeySignature[] altered = [signed[0] with { Signature = wrong }, signed[1]];
try
{
    guard.VerifyDual(client, contract, altered);
}
catch (AgilityException why) when (why.Checks is not null)
{
    Console.WriteLine($"with one altered, refused: {Shown(why.Checks)}");
}
checks = guard.VerifyDual(client, contract, altered, new VerifyOptions { OneIsEnough = true });
Console.WriteLine($"if one is enough: {Shown(checks)}");
```

What it prints against a server that does not keep the plaintext between two
requests of a message, as Eviden KMS 5.30.0 (here, the repository's test
server told to be one):

```text
migrated, with 0 problems
there is nothing more to migrate: true
the server needs the plaintext to come to the program
the letter is read with the new key: true
the two signatures: Valid, Valid
with one altered, refused: Invalid, Valid
if one is enough: Invalid, Valid
```

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes
out, and what the policy would refuse is told to a listener. Then it is
enforced (`Mode`), and the same request is refused. A policy can also be
replaced while the program runs (`SetPolicy`), as a store does at each new
version ([`PolicyRolloutExample.cs`](../../bindings/csharp-agility/examples/PolicyRolloutExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyRolloutExample.cs#rollout -->
```csharp
// 1. Warn mode: the key is made, and the finding says what would be
//    refused.
guard.OnFinding(Report);
Id first = ShortKey(client);
Console.WriteLine($"warn mode: made {first}");
Common.Retire(client, first);

// 2. Enforced: the same request is refused, and nothing is sent.
guard.Mode = Mode.Enforce;
try
{
    Id made = ShortKey(client);
    Console.Error.WriteLine("the enforced policy did not refuse a 128-bit key");
    Common.Retire(client, made);
    return 1;
}
catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
{
    Console.WriteLine($"enforced: refused: {refused.Message}");
}

// 3. A new policy, put in force while the program runs: the requests
//    sent from now on follow it.
using (Policy relaxed = Policy.FromYaml(Relaxed))
{
    guard.SetPolicy(relaxed);
}
Id last = ShortKey(client);
Console.WriteLine($"policy relaxed: made {last}");
Common.Retire(client, last);
return 0;
```

The listener, which says of each finding whether it was applied:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyRolloutExample.cs#report -->
```csharp
/// <summary>What the policy found: on the thread that sends the request.</summary>
private static void Report(Finding finding)
{
    string what = finding.Kind switch
    {
        FindingKind.Refused => "refused",
        FindingKind.Warned => "warned",
        FindingKind.Filled => "filled in",
        _ => "found",
    };
    string applied = finding.Enforced ? string.Empty : " (would be, once enforced)";
    Console.WriteLine($"policy {finding.Policy}, rule {finding.Rule}: {what}{applied}: {finding.Message}");
}
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```csharp
guard.OnFinding(finding => Console.Error.WriteLine(
    $"{finding.Policy}/{finding.Rule}: {finding.Message}{(finding.Enforced ? "" : " (only reported)")}"));
guard.Mode = Mode.Warn;
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it throws is traced (`System.Diagnostics.Trace`), and the request
goes on. `OnFinding(null)` stops it: once that
returns, or once the guard is freed, it is called no more. It may use its
guard (a request of its own is decided, and its findings told, on the same
thread), but not change any listener (`AgilityException` of status
`InvalidArgument`) nor dispose its guard (`InvalidOperationException`).

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `Guard.TagNamespace` ([the
mark](../agility.md#which-policies-each-object-was-made-under)). The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`PolicyTagExample.cs`](../../bindings/csharp-agility/examples/PolicyTagExample.cs)).
Reading the mark:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyTagExample.cs#read -->
```csharp
/// <summary>
/// The mark of a key, as the server keeps it; null if it has none. A key may have several <em>Application Specific
/// Information</em>, each of a namespace: the guard's is one.
/// </summary>
private static string? Mark(Client client, Id key) =>
    client.GetAttributes(key).WithAttribute(Tag.ApplicationSpecificInformation).Send()
        .Attributes!.All(Tag.ApplicationSpecificInformation)
        .FirstOrDefault(information =>
            information.Child(Tag.ApplicationNamespace)?.TextValue == Guard.TagNamespace)
        ?.Child(Tag.ApplicationData)?.TextValue;
```

Looking for it:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyTagExample.cs#locate -->
```csharp
// Every key made under the same versions, by recipe.
LocateResponse found = client.Locate()
    .WithAttribute(Item.Structure(
        Tag.ApplicationSpecificInformation,
        Item.Text(Tag.ApplicationNamespace, Guard.TagNamespace),
        Item.Text(Tag.ApplicationData, mark)))
    .Send();
Id[] keys = [.. found.UniqueIdentifiers ?? []];
string among = keys.Contains(key) ? "true" : "false";
Console.WriteLine($"a Locate by it finds {keys.Length} key(s), {key} among them: {among}");
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributes.Keep`), so that another attribute of the answer does
not hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under {"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}
a Locate by it finds 1 key(s), fake-1 among them: true
```

## With an asynchronous pool

[`CreateKeyAsync`](#without-blocking-a-thread) makes a key over an `AsyncPool`.
To send the request itself, or with an older version, the program asks the
guard for it (`KeyRequest`) and gives it to `SendAsync`. The hook
is in the options of the pool: every connection asks the same guard, on the
thread of the pool
([`PolicyAsyncExample.cs`](../../bindings/csharp-agility/examples/PolicyAsyncExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyAsyncExample.cs#pool -->
```csharp
// Every connection the pool opens asks this guard.
using Policy policy = Policy.FromFile("docs/agility/samples/payments.yaml");
using var guard = new Guard(policy, Mode.Enforce);
await using AsyncPool pool = await AsyncPool.OpenAsync(Common.Options().WithRequestHook(guard.Hook), 2);
```

<!-- csharp-example: bindings/csharp-agility/examples/PolicyAsyncExample.cs#create -->
```csharp
/// <summary>
/// Asks the pool for the key the recipe says, which the guard writes: the request CreateKey sends on a client, here
/// without blocking. Returns the identifier of the key.
/// </summary>
private static async Task<Id> CreateKeyAsync(AsyncPool pool, Guard guard, string recipe, string name)
{
    if (guard.KeyRequest(recipe, name, pool.Version) is not KeyRequest.Key key)
    {
        throw new ArgumentException($"{recipe} is the recipe of a pair", nameof(recipe));
    }
    CreateResponse created = await pool.SendAsync(key.Create);
    return created.UniqueIdentifier!;
}
```

<!-- csharp-example: bindings/csharp-agility/examples/PolicyAsyncExample.cs#async -->
```csharp
Id key = await CreateKeyAsync(pool, guard, "payments-dek", Common.UniqueName("async-dek"));
Console.WriteLine($"made {key} as the recipe payments-dek says");
try
{
    // Another request, on any connection of the pool: the same policy
    // refuses a DES key, and nothing is sent.
    CreateResponse made = await pool.CreateSymmetricKey(CryptographicAlgorithm.Des, 64, KeyPurpose.Encrypt).Send();
    Console.Error.WriteLine($"the policy did not refuse {made.UniqueIdentifier}");
    return 1;
}
catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
{
    Console.WriteLine($"refused: {refused.Message}");
    return 0;
}
finally
{
    await pool.Retire(key, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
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
| `Source.Folder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `Source.Kmip(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `Source.Central(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`new Store(source, options)` takes the source, and a `StoreOptions` that says
how: `Every` (a thread of the store's own; without it, the program calls
`Refresh()`), `Floor`, `SignedBy`, `ReconnectShortest` and
`ReconnectLongest`, `RememberSerials`, `WhenUnavailable` (`KeepLast` or
`Refuse`). A `ServerConnection` is the store's own, apart from the program's
clients: the host, `Port`, `CaFile`, `CertificateFile` and `KeyFile`
(required: mutual TLS), `Version`, `ProfileProduct` and `ProfileVersion`,
`Timeout`:

```csharp
var connection = new ServerConnection("kms.example.com")
{
    CaFile = "ca.pem",
    CertificateFile = "client.pem",
    KeyFile = "client.key",
};
using var store = new Store(
    Source.Kmip(connection, ["payments"]), new StoreOptions { Every = TimeSpan.FromMinutes(1) });
```

`new ServerConnection(options)` takes the `ClientOptions` of the core, and
nothing else beside it: the whole of a connection, over HTTPS, in JSON or
XML, with a certificate from memory or in PKCS#12, credentials, a profile.
The store reads the policies with it, and `Store.CheckWith` checks a KMS
with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server
speaks TTLV over TLS only. From 1.4.0 on.

```csharp
var kms = new ServerConnection(new ClientOptions
{
    Host = "kms.example.com",
    Port = 9998,
    Https = true,
    Encoding = Encoding.Json,
    CaFile = "ca.pem",
    CertificateFile = "client.pem",
    KeyFile = "client.key",
});
using var store = new Store(Source.Kmip(kms, ["payments"]));
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function (a `Func<ServerConnection>`) that
returns the `ServerConnection`. `Source.Kmip`, `Source.Central` and
`Store.CheckWith` take it. The store calls it for each connection it opens.
From 1.5.0 on.

```csharp
// The password that is in the file when the store connects.
using var store = new Store(Source.Kmip(
    () => new ServerConnection(new ClientOptions
    {
        Host = "kms.example.com",
        CaFile = "ca.pem",
        CertificateFile = "client.pem",
        KeyFile = "client.key",
        Username = "payments",
        Password = System.IO.File.ReadAllText("/run/secrets/kms-password").Trim(),
    }),
    ["payments"]));
```

- **It is not called when the source is made**, but by the first `Guard()`,
  and then whenever the store needs another connection. An open one is used
  while it works.
- **The thread** is the one that opens the connection: the program's, or one of
  the library's. Two may call it at once.
- **If it throws**, or returns null, it is as if the server could not be
  reached: the first `Guard()` throws `AgilityException` with `Unavailable`,
  and later `WhenUnavailable` says what happens. The message of the exception
  is in that error and in the logs, so it must have no password. A central
  server is never told it.
- **It has to return.** The store waits for it, and so do `Refresh()`,
  `Dispose()` and the `CheckWith` that replaces it. The `Timeout` of the
  connection does not count it: give a limit to what it waits for.
- **It cannot use its store**: inside it, `Refresh()`, `Guard()` and
  `CheckWith()` throw `AgilityException` with `InvalidArgument`, and
  `Dispose()` throws `InvalidOperationException`.
- The copies the library makes of a password are wiped. A `string` of .NET
  cannot be ([secrets](../secrets.md)).

#### A client of the program

`new ServerConnection(client)`, in that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`Client.Over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```csharp
// A client of the program, with its trace, for each connection of the store.
using var store = new Store(Source.Central(() => new ServerConnection(Client.Connect(new ClientOptions
{
    Host = "policies.example.com",
    CaFile = "ca.pem",
    CertificateFile = "client.pem",
    KeyFile = "client.key",
    Trace = told => Console.WriteLine(told.Text),
}))));
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client.Serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`StoreExample.cs`](../../bindings/csharp-agility/examples/StoreExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/StoreExample.cs#store -->
```csharp
// 1. A store of the folder, and a guard that applies every policy in
//    it. Without Every, no thread of its own: the program calls
//    Refresh. The first guard reads every policy, and fails if one is
//    invalid.
using var store = new Store(Source.Folder(folder));
store.OnChange(Told);
using Guard guard = store.Guard(Mode.Enforce);
using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
```

<!-- csharp-example: bindings/csharp-agility/examples/StoreExample.cs#told -->
```csharp
/// <summary>What the store tells: on the thread that read the policy.</summary>
private static void Told(Change change) => Console.WriteLine(change.Kind == ChangeKind.Applied
    ? $"the store put a new version of {change.Policy} in force"
    : $"the store says of {change.Policy}: {change.Message}");
```

A `Change` has the `Policy` (its name; empty for a file of the folder that
does not say it), the `Kind` and a `Message`. The kind is a `ChangeKind`:
`Applied`, `Invalid` (the version in force stays), `Unavailable`,
`Available` (it can be had again, unchanged), `Deprecated`, `Withdrawn` (the
source no longer gives it, and it is no longer applied) or `Kept` (the source
no longer gives it, and it stays in force). A `Stored` has the `Policy` and
the `Fingerprint` of the text it was read from.

The listener of `OnChange` is called on the thread that read the policy:
the store's, the program's (`Refresh`, the first `Guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread) and, from 1.5.0 on, dispose it,
but not change any listener (`InvalidArgument`). Disposing the store stops its
thread; its guards keep the policies they have. Until then the store goes on,
while the program has one of its guards.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`PolicyFromKmipExample.cs`](../../bindings/csharp-agility/examples/PolicyFromKmipExample.cs)).
The store reads it with a connection of its own (`Source.Kmip`), and again
when the program calls `Refresh()`, or every so often with `Every` of its
`StoreOptions`:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyFromKmipExample.cs#store -->
```csharp
/// <summary>
/// A store that reads the policy <paramref name="name"/> from the server, with a connection of its own. Without
/// <c>Every</c>, the program says when to refresh.
/// </summary>
private static Store Open(string name) => new(Source.Kmip(
    new ServerConnection(Common.Variable("KMIP_HOST") ?? "localhost")
    {
        Port = Common.Port(),
        CaFile = Common.Required("KMIP_CA"),
        CertificateFile = Common.Required("KMIP_CERT"),
        KeyFile = Common.Required("KMIP_KEY"),
    },
    [name]));
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyFromKmipExample.cs#publish -->
```csharp
/// <summary>Keeps <paramref name="text"/> on the server as an <em>Opaque Object</em> named <paramref name="name"/>.</summary>
private static Id Publish(Client admin, string name, string text) =>
    admin.Register(Item.Structure(
            Tag.OpaqueObject,
            Item.Enumeration(Tag.OpaqueDataType, PolicyDataType),
            Item.Bytes(Tag.OpaqueDataValue, System.Text.Encoding.UTF8.GetBytes(text))))
        .WithName(name).Send().UniqueIdentifier!;

/// <summary>
/// Removes the object <paramref name="id"/>, once its <em>Get Attributes</em> says it is named <paramref name="name"/>:
/// never an object of someone else's.
/// </summary>
private static void RetirePolicy(Client admin, Id id, string name)
{
    if (admin.GetAttributes(id).WithAttribute(Tag.Name).Send().Attributes!.Name() == name)
    {
        Common.Retire(admin, id);
    }
    else
    {
        Console.Error.WriteLine($"{id} is not named \"{name}\": left as it is");
    }
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyFromKmipExample.cs#replace -->
```csharp
// The new version, which also refuses ChaCha20. Names are unique on a
// server, so the old object is removed first, then the new one added.
// A refresh in between finds no policy, and keeps the version in force
// (or refuses, with WhenUnavailable.Refuse) until the next.
string second = first.Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
Id old = kept;
kept = null;
RetirePolicy(admin, old, name);
kept = Publish(admin, name, second);
foreach (Change change in store.Refresh())
{
    Console.WriteLine($"the store says of the policy: {change.Kind}");
}
try
{
    CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.ChaCha20, 256));
    Console.Error.WriteLine("the new version did not refuse ChaCha20");
    Common.Retire(client, made.UniqueIdentifier!);
    return 1;
}
catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
{
    Console.WriteLine($"refused, as the new version says: {refused.Message}");
    return 0;
}
```

What it prints against the fake server of the tests (the name changes with
each run):

```text
the store read the policy from the object fake-1
made fake-2 as the recipe payments-dek says
the store says of the policy: Applied
refused, as the new version says: KMIPKit: the request was refused before it was sent: policy "kmipkit-example-policy-563288", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
```

## Signed policies

A store given trusted keys (`SignedBy`) takes only policies signed with one of
their private keys, and a new version only if its `serial` is higher than
the one in force
([signed policies](../agility/policy-format.md#signed-policies)).
With null, the default, no signature is asked for; an empty list is an
`ArgumentException`, as in a central server and in `Admin.Validate`.
The example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`PolicySignedExample.cs`](../../bindings/csharp-agility/examples/PolicySignedExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicySignedExample.cs#signed -->
```csharp
// 1. The policy, signed: its last line is the signature.
string signed = signing.Sign(first);
Common.Write(folder, signed);

// 2. A store that takes only what the trusted key signed.
using var store = new Store(Source.Folder(folder), new StoreOptions { SignedBy = [trusted] });
using Guard guard = store.Guard(Mode.Enforce);
using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
Created key = guard.CreateKey(client, "payments-dek", Common.UniqueName("dek"));
Console.WriteLine($"made {key.UniqueIdentifier} as the signed recipe says");
Common.Retire(client, key.UniqueIdentifier);

// 3. Someone changes the file without the private key, to let
//    128-bit AES keys in: refused, and the signed version stays.
Common.Write(folder, signed.Replace("at_least: 256", "at_least: 128"));
IReadOnlyList<Change> changes = store.Refresh();
if (changes.Count != 1 || changes[0].Kind != ChangeKind.Invalid)
{
    Console.Error.WriteLine("an unsigned change was put in force");
    return 1;
}
Console.WriteLine($"the store says: {changes[0].Message}");
try
{
    CreateResponse made = client.Send(Common.SymmetricKey(CryptographicAlgorithm.Aes, 128));
    Console.Error.WriteLine("an unsigned change was put in force");
    Common.Retire(client, made.UniqueIdentifier!);
    return 1;
}
catch (KmipException refused) when (refused.Kind == ErrorKind.Refused)
{
    Console.WriteLine("AES-128 is still refused");
}

// 4. A new version, with a higher serial, signed with the private
//    key: put in force. A signed version is replaced only by a
//    later one.
Common.Write(folder, signing.Sign(first.Replace("serial: 1", "serial: 2")
    .Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")));
foreach (Change change in store.Refresh())
{
    Console.WriteLine($"the store says of the new signed version: {change.Kind}");
}

// 5. The first version again, as whoever took the folder over would
//    put it back: its signature is good, its serial is not higher.
//    Refused.
Common.Write(folder, signed);
foreach (Change change in store.Refresh())
{
    Console.WriteLine($"the store says of the older signed version: {change.Message}");
}
return 0;
```

What it prints against the fake server of the tests:

```text
made fake-1 as the signed recipe says
the store says: not a valid policy: the signature is not one of a trusted key, or the policy changed after it was signed; the previous one stays in force
AES-128 is still refused
the store says of the new signed version: Applied
the store says of the older signed version: not a valid policy: serial: serial 1 is not above 2, the serial of the version in force: a signed policy is replaced only by a later one; the previous one stays in force
```

The keys are two PEM files, made as
[the page of the format](../agility/policy-format.md#signed-policies) says.
After a restart the store takes the signed version it finds, unless it
keeps its serials in a file (`RememberSerials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer.Start(options)` fails if the folder or `clients.yaml`
cannot be published. A `CentralOptions` has the folder, the certificate, its
key and the authority of the clients' certificates, and may set `Address`,
`Every`, `PingEvery`, `SignedBy`, `Clients`, `State`, `Handshakes`,
`HandshakesPerAddress`, `HandshakeTimeout` and `MaxConnections`. The server
has an `Address`, a `Port`, `Refresh()` (the names of the policies with a new
version), `Policies()` (a `PublishedPolicy` for each it gives, its `Name` and the
`UniqueIdentifier` of its version; from 1.4.0 on) and `Status()` (the JSON of its `status.json`).
`CentralStatus.Of(json)` reads it, or the text of a `status.json`: its
`Policies` (a `PolicyStatus` each), its `Clients` (a `ClientStatus`, with a
`PolicyStanding` for each policy), the `Problems`, and `HasTrouble`, whether
something needs a person: a problem, a program that no line of `clients.yaml`
names (its `Line` is null), a policy that a program refused (from 1.4.0
on) or, from 1.6.0 on, a status `Written` over 60 seconds ago: the server writes its
file every 10, so it does not run, or cannot write. A server that was disposed of still says its `Address` and its `Port`. `Admin.Validate`,
`Admin.Deprecate` and `Admin.Restore` are its commands, and need no server:
`Admin.Validate(folder, clients, keys, state)` gives a line for each mistake
of the folder, none if it can be published (all but the folder may be left
out); `Admin.Deprecate(folder, name, signing)` and `Admin.Restore` give the
file they wrote, signed again with `signing` if the policy is signed.

`central.Clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `Number`, `Identity` (the subject of its
certificate), `Address` (from where it connected), `Connected`, `Listening`,
`Policies` (null if no line of `clients.yaml` matches it) and `Deliveries`. A
`Delivery` is the last version of a policy sent to it: `Policy`, `Object` (its
*Unique Identifier*), `Answer` (a `DeliveryAnswer`: `Applied`, `Refused`, `Failed` or `Kept`; `Other`, one of a later library) and `Why`.
From 1.4.0 on. `Identity` and `Why`, here and in the status, are text that a program
chose: take it as untrusted, and escape its control characters before a terminal or a log
sees it.

`new CentralOptions(folder)` is given what the other constructor takes as files:
the certificate of the server in one of three ways, and the authorities of the
clients:

| Properties | What they are |
|---|---|
| `CertificateFile`, `KeyFile` | The certificate, and the chain after it, and its key: PEM files. |
| `CertificatePem`, `KeyPem` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.4.0 on, as the rows below. |
| `Pkcs12`, `Pkcs12Password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (null: an empty one). |
| `KeyPassphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `CaFile`, `CaFiles`, `CaPem` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

The other options are those of [a listener](server-requests.md): which
TLS it accepts (unset, TLS 1.2 or later with the default cipher suites),
and the limits of a message. Zero is the default of each, and of the durations
and numbers above:

| Property | Default | What it does |
|---|---|---|
| `MinimumTlsVersion` | null: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion.Tls1_3`, one that offers only TLS 1.2 fails the handshake. From 1.2.0 on. |
| `CipherList`, `CipherSuites` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is `AgilityStatus.Configuration` from `CentralServer.Start`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `Timeout` | null: 30 seconds | How long to wait for each read and write, and so for a program's next request. Negative: for ever. From 1.4.0 on, as the three rows below. |
| `AcceptTimeout` | null: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `MaxMessageSize` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `MaxDepth` | 0: 64 | The deepest nesting accepted, at most 128. |
| `MaxConnectionsPerClient` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `CrlFile`, `CrlFiles`, `CrlPem` | null: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `ServerNames` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `AllowCommonName` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `MaxMessageItems` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `MessageTimeout` | null: 120 seconds, or `Timeout` if that is longer or for ever | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `Timeout` (from 1.4.0 on). From 1.2.0 on. |

The defaults have names, from 1.6.0 on. Those of a central server: `CentralOptions.DefaultEvery`,
`CentralOptions.DefaultPing`, `CentralOptions.DefaultHandshakes`,
`CentralOptions.DefaultHandshakesPerAddress`, `CentralOptions.DefaultHandshakeTimeout`,
`CentralOptions.DefaultMaxConnections`, `CentralOptions.DefaultMaxConnectionsPerClient`,
`CentralOptions.DefaultMaxMessageSize`, `CentralOptions.ClientsFile`, `CentralOptions.StateFolder`
and `CentralOptions.StatusFile`. Those of a store: `StoreOptions.DefaultReconnectShortest`,
`StoreOptions.DefaultReconnectLongest` and `StoreOptions.ShortestInterval`, the last one for both.

A central server and a program of the same process that listens to it
([`CentralExample.cs`](../../bindings/csharp-agility/examples/CentralExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/CentralExample.cs#server -->
```csharp
// 1. The central server: its folder, its certificate, and the
//    authority the programs' certificates are signed by. Port 0 is any
//    free port.
using CentralServer central = CentralServer.Start(new CentralOptions(
    folder, Common.Required("CENTRAL_CERT"), Common.Required("CENTRAL_KEY"), Common.Required("KMIP_CA"))
{
    Address = "127.0.0.1:0",
});
// 2. The program: a store of the central server, which reads each
//    policy from it and listens to what it pushes, on a connection of
//    its own.
using var store = new Store(Source.Central(new ServerConnection("localhost")
{
    Port = central.Port,
    CaFile = Common.Required("KMIP_CA"),
    CertificateFile = Common.Required("KMIP_CERT"),
    KeyFile = Common.Required("KMIP_KEY"),
}));
using Guard guard = store.Guard(Mode.Enforce);
using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
Console.WriteLine($"the central server listens on {central.Address}");
```

A new version, pushed:

<!-- csharp-example: bindings/csharp-agility/examples/CentralExample.cs#push -->
```csharp
// 3. Whoever administers the policies writes a new version, which also
//    refuses ChaCha20, in the server's folder. The server reads it
//    within a second and pushes it; here it is asked to now.
string next = File.ReadAllText(Path.Combine(folder, "payments.yaml")).Replace("serial: 1", "serial: 2")
    .Replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
// Written apart and renamed over the old one, so that nobody reads half of it.
Common.Write(folder, next);
Console.WriteLine($"the server pushed {central.Refresh().Count} new version(s)");
// The program takes it as it arrives; a refresh makes sure it has.
store.Refresh();
```

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`PolicyTargetingExample.cs`](../../bindings/csharp-agility/examples/PolicyTargetingExample.cs))
writes the assignments:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyTargetingExample.cs#assign -->
```csharp
/// <summary>
/// The assignments: the programs whose Common Name starts with <c>pay-</c> are given <paramref name="pay"/>; every
/// other program, <paramref name="others"/>. The first line that matches decides.
/// </summary>
private static void Assign(string folder, string pay, string others) => Common.Write(
    folder,
    $"""
    format: 1
    clients:
      - cn: pay-*
        policies: [{pay}]
      - cn: "*"
        policies: [{others}]

    """,
    "clients.yaml");
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyTargetingExample.cs#targeting -->
```csharp
// The program: its certificate is that of KMIP_CERT, whose Common Name
// does not start with pay-: it is given payments only.
using var changes = new BlockingCollection<Change>();
using CentralServer central = Common.Central(folder);
using var store = new Store(Common.CentralSource(central));
using Guard guard = store.Guard(Mode.Enforce);
store.OnChange(changes.Add);
Given(guard);
Common.WaitListening(central);

// Every program is given orders too: the server sends it.
Assign(folder, "payments, orders", "payments, orders");
Told(Common.Expect(changes, ChangeKind.Applied));
Given(guard);

// And then no longer: the server tells the program, which reads its
// set again, and stops applying it.
Assign(folder, "payments, orders", "payments");
Told(Common.Expect(changes, ChangeKind.Withdrawn));
Given(guard);
```

What it prints:

```text
given: [payments]
the store: orders Applied: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: [orders, payments]
the store: orders Withdrawn: no longer given; no longer applied
given: [payments]
```

The variables are those of the example above. The folder of the server is one
of its own, removed at the end.

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`Admin.Deprecate` writes a new version of the policy's file, with `deprecated:
true` and its serial raised by one; its rules and recipes stay in it, and
`Admin.Restore` takes it back. The command `kmipkit-agility-server deprecate`
[does the same](../agility/central-server.md). A program that listens stops
applying the policy, and the server's status says so
([`PolicyDeprecateExample.cs`](../../bindings/csharp-agility/examples/PolicyDeprecateExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyDeprecateExample.cs#deprecate -->
```csharp
// Deprecated: a new version of the file, serial raised, with
// deprecated: true; its rules and recipes stay in it.
Console.WriteLine($"{Admin.Deprecate(folder, "payments")}: deprecated");
Told(Common.Expect(changes, ChangeKind.Deprecated));
try
{
    Make(client, guard);
    Console.Error.WriteLine("a recipe of a deprecated policy was used");
    return 1;
}
catch (AgilityException refused) when (refused.Status == AgilityStatus.Refused)
{
    Console.WriteLine($"refused: {refused.Message}");
}
// Where the program stands, once its answer is there.
Thread.Sleep(500);
Console.Write("what the server knows:\n" + central.Status());

// Restored: the next version, as it was.
Admin.Restore(folder, "payments");
Told(Common.Expect(changes, ChangeKind.Applied));
Console.WriteLine($"made {Make(client, guard)} again");
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
/tmp/kmipkit-example-deprecate4x9Kq2/payments.yaml: deprecated
the store: payments Deprecated
refused: KMIPKit: the request was refused before it was sent: the recipe "payments-dek" is of the policy "payments", which is deprecated: it is no longer applied
what the server knows:
...
the store: payments Applied
made fake-2 again
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.Check(client)` | Checks the server of `client`. Returns a `KmsReport`. The *Query* passes the client's hook, as any other request. If it fails, the client's own exception; if its answer cannot be read, `AgilityException`. |
| `policy.CheckAsync(pool, cancellation)` | The same over an `AsyncPool`, as a `Task`. From 1.4.0 on. |
| `policy.CheckAnswer(answer, version)` | The same report from the answer to a *Query* of `Policy.CheckAsks` that the program sent itself: nothing is sent. `answer` is its payload, as `SendRawAsync` gives it, and `version` the version of KMIP it was asked over. An `AgilityException` if it cannot be read. From 1.3.0 on. |
| `store.CheckWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.Check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `InvalidPolicy` if the text `policy` is not valid. |
| `Admin.CheckWithServer(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `Failed`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion`, null for what it does not say), the `Version` of KMIP, `Measured` (`MeasuredOn`: the product and the version whose verification it was compared with, or null) and `Recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `Recipe` (its name), `Can` (`Yes`, `No` or `Unknown`; an answer of a later library is `Unknown`) and `Why`. |
| `CheckAnswer` | `Cn`, `Connection` (its number in the server's status, or null), `Outcome` and `HasTrouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `KmsCheck` | `State` (`Checked`, `NoConnections`, `Invalid`, `Unsupported`, `NotConnected`, `NoAnswer`, `Failed`; `Other`, one of a later library), `Connections` (with `Checked`, a `KmsCheck` for each: its `Name`, and its `Report` or the `Error` that says why there is none) and `Why` (with `Invalid` and `Failed`). |

The names, `Why` and the `Error` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does, with a helper
of its own.
The `Error` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `Can`
the server does not know is `Unknown`, a state `Failed`, and a report it
cannot read an `Error` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`PolicyCheckExample.cs`](../../bindings/csharp-agility/examples/PolicyCheckExample.cs)):

<!-- csharp-example: bindings/csharp-agility/examples/PolicyCheckExample.cs#alone -->
```csharp
using (Client client = Client.Connect(Common.Options()))
using (Policy policy = Policy.FromYaml(Next))
{
    Show("", policy.Check(client));
}
```

and the server:

<!-- csharp-example: bindings/csharp-agility/examples/PolicyCheckExample.cs#ask -->
```csharp
// The program says which of its KMSs may be checked: here two names
// for one KMS.
store.CheckWith("main", kms);
store.CheckWith("backup", kms);
IReadOnlyList<CheckAnswer> answers = [];
bool isChecked = false;
using (Guard guard = store.Guard(Mode.Enforce))
{
    Console.Error.WriteLine($"the program applies its policies: {guard.Mode}");
    // The server asks every program, for 30 seconds at most. Just
    // started, the program may not listen yet: asked again, for 10
    // seconds.
    for (int tries = 0; tries < 100 && !isChecked; tries++)
    {
        if (tries > 0)
        {
            Thread.Sleep(100);
        }
        answers = central.Check(Next, "*", TimeSpan.FromSeconds(30));
        isChecked = answers.Any(answer => answer.Outcome.State == CheckState.Checked);
    }
}
foreach (CheckAnswer answer in answers)
{
    Console.WriteLine($"{Common.Escaped(answer.Cn)}: {answer.Outcome.State}");
    foreach (KmsCheck found in answer.Outcome.Connections)
    {
        if (found.Report is null)
        {
            Console.WriteLine($"  {Common.Escaped(found.Name)}: not checked: {Common.Escaped(found.Error)}");
        }
        else
        {
            Console.WriteLine($"  {Common.Escaped(found.Name)}: KMIP {found.Report.Version?.Label()}");
            Show("    ", found.Report);
        }
    }
}
```

The `Json` of a `KmsReport`, of a `CheckAnswer` and of a `ClientReport` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
dotnet run --project bindings/csharp-agility/examples -- PolicyExample docs/agility/samples/payments.yaml
```

`CentralExample`, `PolicyCheckExample`, `PolicyTargetingExample` and
`PolicyDeprecateExample` also need `CENTRAL_CERT` and `CENTRAL_KEY`, the
central server's certificate for `localhost` and its key, signed by the
authority of `KMIP_CA`; the first two, the server's folder as their
argument.

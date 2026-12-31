# Crypto-agility in Go

The module `github.com/garaguv/KMIPKit/bindings/go-agility` (package
`agility`) brings [crypto-agility](../agility.md) to Go: policies kept
outside the program, applied to every request of a client, keys made by
recipe, and policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is a module of its own:
a program that does not use it neither builds nor links it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), through cgo, next to the core's
`kmipkit_c`, as the core's module runs on `kmipkit_c`: the two libraries
pass each other only messages, in TTLV, and what the policies say of them.
It has what the C library has: policies, signatures, the guard, keys by
recipe, keys by name with their rotation and the inventory, the store, and
the central server with its commands.

It also has migration, re-encryption, two signatures and the check of what
a KMS can make.

What crypto-agility does not do, in any language (it reads no
calendar, rotates nothing by itself, destroys no key):
[what it is not](../agility.md#what-it-is-not).

## Installing

```sh
go get github.com/garaguv/KMIPKit/bindings/go-agility@latest
```

The module has releases from 1.0.0 on, and brings the core's; its version is
`ModuleVersion`. `go get` fetches Go code only. The two C libraries come as
archives, one per platform, of [the GitHub release](../releases.md#one-release-for-every-package):
`kmipkit_c` ([installation](install.md)) and `kmipkit_agility_c`. From 1.1.0 on the core's module
fetches both, checked against their checksums, and prints what to set
([the command kmipkit-library](install.md#with-the-command-kmipkit-library)):

```sh
eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.6.1 -agility)"
```

By hand, cgo finds both with pkg-config, wherever they are unpacked:

```sh
export PKG_CONFIG_PATH=<the agility archive>/lib/pkgconfig:<the core's>/lib/pkgconfig
export CGO_LDFLAGS="-Wl,-rpath,<the agility archive>/lib -Wl,-rpath,<the core's>/lib"
```

## Building and running

From `bindings/go-agility` (Rust, Go 1.24 or later, a C compiler,
pkg-config):

```sh
make
make test
```

`make` builds both libraries with cargo and writes, next to the core's
`kmipkit.pc` ([installation](install.md)), a `kmipkit_agility.pc` in
`bindings/go/.pkgconfig` that names the headers of both libraries and the
agility library, and remembers where it is. A program's build finds it
through `PKG_CONFIG_PATH`; on Windows, the tag `kmipkit_manual` and
`CGO_CFLAGS` and `CGO_LDFLAGS` say where the headers and the DLL are, as
for the core. For a commit that is not released, a module of the program takes
both modules from a clone (`go mod tidy` then raises the first version to the
one the second asks for):

```text
require (
	github.com/garaguv/KMIPKit/bindings/go v0.0.0
	github.com/garaguv/KMIPKit/bindings/go-agility v0.0.0
)

replace github.com/garaguv/KMIPKit/bindings/go => ../KMIPKit/bindings/go

replace github.com/garaguv/KMIPKit/bindings/go-agility => ../KMIPKit/bindings/go-agility
```

## The pieces

| Name | What it is |
|---|---|
| `Policy` | A policy, read and checked: `PolicyFromYAML(text)`, `PolicyFromFile(path)`, `PolicyFromSignedYAML(text, keys)`; its `Name()`, `Version()`, `Serial()`, `Deprecated()` and `Recipes()`. `Recipe(name)` is what a recipe says: `Makes`, the request that makes the key (a `KeyRequest`), and `RotateEvery`. `Under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.3.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`Sign(text)`; `SignWith(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or `""` for a key that signs the text itself, from 1.3.0 on), and a public key signed policies are checked with: `SigningKeyFromPEM`, `TrustedKeyFromPEM`, of any algorithm. |
| `Guard` | Policies applied to every request: `NewGuard(policy, mode)` or `store.Guard(mode)`; `Hook()` for the client, `Decide`, `CreateKey`, `KeyRequest`, [`Key`, `Rotate`, `RotateIfDue`, `Inventory`](#keys-by-name-rotation-and-the-inventory), `OnFinding`, `SetPolicy`, `SetMode`, `Mode`, `SetTag`, `Tag`, `Policies()`. Its methods may be called from any goroutine. |
| `Mode` | `ModeOff`, `ModeWarn` (only report), `ModeEnforce`. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `TagApplicationSpecificInformation` (the default), `TagVendorAttribute`, `TagDescription`, `TagOff` ([the mark](../agility.md#which-policies-each-object-was-made-under)); `TagNamespace`, `TagVendor`, `TagAttribute` and `PublicSuffix` name it. |
| `Finding`, `FindingKind` | What a rule did or found: the policy, the rule, its kind (`FindingRefused`, `FindingWarned`, `FindingFilled`, `FindingUnavailable`, `FindingNotMarked`: the program wrote the attribute the mark goes in, and the object was sent unmarked; 0 or another number is a kind of a later library), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `CreateKey` made; the request it sends (a core `CreateRequest` or `CreateKeyPairRequest`), to send another way. Each identifier that these results have (also those below) is a `kmipkit.ID`: a `TextID`, or a `ReferenceID` if a server of KMIP 3.0 names its keys with a *Reference*; the zero `ID` if there is none. A request takes it as it is; `Text` is its text. |
| `Rotated`, `Inventory` | What a [rotation](#keys-by-name-rotation-and-the-inventory) did, and the keys a client sees, also [without policies](#what-is-in-the-kms-without-policies) (from 1.3.0 on). |
| `Certificates`, `RenewCertificate` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal) (from 1.2.0 on). |
| `Source` (`SourceFolder`, `SourceKMIP`, `SourceCentral`), `Connection`, `NewStore`, `Store`, `StoreOptions`, `Unavailable` (`KeepLast`, `RefuseAll`), `Change`, `ChangeKind` (`ChangeApplied`, `ChangeInvalid`, `ChangeUnavailable`, `ChangeAvailable`, `ChangeDeprecated`, `ChangeWithdrawn`, `ChangeKept`), `Stored` | Policies kept outside the program, kept up to date. |
| `StartCentral`, `CentralServer`, `ClientReport`, `Delivery`, `DeliveryAnswer`, `CentralOptions`, `Validate`, `Deprecate`, `Restore`, `CheckWithServer` | The central server, and its commands. |
| `KMSReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `LoadProfileFile`, `LoadProfileText` | Load a [server profile](../profiles/format.md) into the agility library, for `Connection.ProfileProduct`. From 1.6.0 on one loaded with the core's `kmipkit.LoadProfileFile` is there too, and needs no call of this. |
| `Error`, `Status`, `ErrClosed` | What went wrong: its `Kind` (`StatusInvalidPolicy`, `StatusIO`, `StatusSignature`, `StatusUnavailable`, `StatusFailed`, `StatusRefused`, `StatusConfiguration`, `StatusInvalidArgument`, `StatusInvalidRequest`, `StatusInternal`, [those of a rotation](#keys-by-name-rotation-and-the-inventory), [those of a migration](#migration-re-encryption-and-two-signatures)), and for a policy that cannot be read, its `Line`, `Column` and `Key`; `ErrClosed`, an object used after `Close`. What the server or the connection says is the core's `*kmipkit.Error`. |

Each value that holds something of the library (`Policy`, `Guard`,
`Store`...) has a `Close`: call it when done, or the library frees it once
the value is no longer reachable, its listener too. A guard or a store whose
listener uses it (captures it) stays reachable through it: close that one,
since nothing else will. `Close` may be called
from any goroutine, and waits for the calls in progress on the same value;
from inside the own listener of a guard it is an `*Error` of
`StatusInvalidArgument`, and closes nothing. A copy of one of these structs, which `go vet` reports, is
the same object. A closed guard refuses every request; its `Mode` and its
`Tag`, and the `Address` and the `Port` of a closed central server, are those
it had. A guard of a store keeps the store alive, so that it keeps following
it.

What C cannot be given is an `*Error` of `StatusInvalidArgument`, before
anything is called: a text with a zero byte (C would cut it short there),
a nil argument, a negative cap, duration or wait, a `Connection`
without `CertificateFile` and `KeyFile`. A verdict, or a kind of key
request, of a later library that this package does not know is a
refusal, never a request sent as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `kmipkit.StatusRefused`
([`examples/policy`](../../bindings/go-agility/examples/policy/main.go)):

<!-- go-example: bindings/go-agility/examples/policy/main.go#guard -->
```go
path := "docs/agility/samples/payments.yaml"
if len(os.Args) > 1 {
	path = os.Args[1]
}
policy, err := agility.PolicyFromFile(path)
common.Exit(err)
defer policy.Close()
guard, err := agility.NewGuard(policy, agility.ModeEnforce)
common.Exit(err)
defer guard.Close()
// The guard is the hook of the client: every request goes through it.
client, err := kmipkit.Connect(common.Options(guard.Hook()))
common.Exit(err)
defer client.Close()
common.Exit(example(ctx, client, guard))
```

<!-- go-example: bindings/go-agility/examples/policy/main.go#example -->
```go
func example(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	// 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
	//    encrypt and decrypt. The program names no algorithm.
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe payments-dek says")
	defer common.Retire(ctx, client, key.UniqueIdentifier)

	// 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmDES, 64), &made)
	if refused := common.Refused(err); refused != "" {
		fmt.Println("refused, as the policy says:", refused)
		return nil
	}
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier)
		return fmt.Errorf("the policy did not refuse a DES key")
	}
	return err
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`*agility.Error` of kind `StatusRefused`, before anything is sent. To send
the request another way (in a batch, through a pool), `KeyRequest` gives
it:

```go
func sendAnotherWay(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	request, err := guard.KeyRequest("payments-dek", "orders", client.Version())
	if err != nil {
		return err
	}
	if request.Create != nil {
		return client.Send(ctx, request.Create, &kmipkit.CreateResponse{})
	}
	return client.Send(ctx, request.CreateKeyPair, &kmipkit.CreateKeyPairResponse{})
}
```

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

| Item | What it is |
|---|---|
| `guard.Key(ctx, client, name)` | The identifier of the *Active* key named `name`. |
| `guard.KeyOrCreate(ctx, client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `CreateKey`. A `KeyInUse`: `Key`, `Created` (whether this call made it) and `Left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.Rotate(ctx, client, recipe, name, options)` | Gives it new material. `options`, which may be nil, is a `RotateOptions`: its `Offset` is how long until the new key is *Active*, in whole seconds (nil: at once). Returns a `*Rotated`. |
| `guard.RotateIfDue(ctx, client, recipe, name, options)` | The same if the key is older than the `rotate_every` of its recipe; if not, nil without an error. |
| `guard.Inventory(ctx, client, options)` | Every key the client sees: an `*Inventory`. `options`, which may be nil, is an `InventoryOptions`: its `PageSize` is the *Maximum Items* of each *Locate* (0: 500), and its `TimeLimit`, from 1.6.0 on, how long it may take in all ([how long it may take](../agility.md#the-inventory)) (0: an hour; negative: for as long as it takes). |
| `Rotated`, `RotatedKey` | `Created` and `Replaced`: of each, its `UniqueIdentifier` and, of a pair, its `PublicKey`, and the `State` and `PublicState` read afterwards (nil if one could not be read, or there is no public key); and the `Problems`. |
| `RotationProblem`, `RotationProblemKind` | The `Message`, with the identifier of the key, and the `Kind`: `ProblemNameNotMoved`, `ProblemNotActive`, `ProblemDates`, `ProblemReplacedNotActive`, `ProblemNotMarked`, `ProblemUnread`, `ProblemNotAsRecipe` ([what to do with each](../agility.md#rotating-a-key)); `ProblemOther`, one of a later library. |
| `Inventory`, `InventoryKey` | The `Keys`, and whether they are `Complete`; `CSV()` and `CBOM()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory); from 1.1.0 on): the `Keys` there are, those a program left out or changed too (from 1.3.0 on; before, what the server had said). Of each: `UniqueIdentifier`, `ObjectType`, `Names`, `State`, `Algorithm`, `Length`, `QuantumSafe` (whether it resists a quantum computer; nil if it is not known; from 1.1.0 on), `MadeUnder`, `Policies` and `Recipe` (those its mark names), `Today`, `Due` (nil if it is not known) and `Failure`, why it could not be read. |
| `MadeUnder` | `MadeUnderInForce`, `MadeUnderOther`, `MadeUnderUnmarked`, `MadeUnderUnknown`; `MadeUnderNotAsked`, [without policies](#what-is-in-the-kms-without-policies). |
| `RulesToday`, `Rules` | Whether the rules would allow the key today: `Rules` (`RulesAllowed`, `RulesRefused`, `RulesUnknown`; `RulesNotAsked`, [without policies](#what-is-in-the-kms-without-policies)), the `Policy` and the `Rule` that refuse it, and `Why`. |
| `MarkedPolicy` | The `Name`, `Version` and `Serial` of a policy in a mark. |

What fails is an `*agility.Error` whose `Kind` is `StatusNotFound` (no
*Active* key has the name; if a *Pre-Active* one has, the message has its
identifier), `StatusSeveral`, `StatusNotAsRecipe`, `StatusNotKnown` (the
server did not say something that has to be known), `StatusExpired` (the new
key could not protect data) or `StatusRefused` (no policy in force has the
recipe); or the error of the request, as it is: the core's `*kmipkit.Error`,
or that of `ctx`.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation gives no error, whatever
happens to the requests that follow, `ctx` done too: look at `Problems`. In
any other case, once `ctx` is done the error is that of `ctx`, and nothing
more is sent: there is no half of an inventory. If it is the request under way
that fails in a task that makes a key, the error is that of the request, as
above.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does with `%q`
([`examples/policy_rotate`](../../bindings/go-agility/examples/policy_rotate/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_rotate/main.go#rotate -->
```go
// A key is made Pre-Active: the program activates it, once.
first, err := guard.CreateKey(ctx, client, "orders-dek", name)
if err != nil {
	return err
}
*mine = append(*mine, first.UniqueIdentifier)
activate := &kmipkit.ActivateRequest{UniqueIdentifier: first.UniqueIdentifier}
if _, err := client.Activate(ctx, activate); err != nil {
	return err
}

// The key in use, by its name. What is kept is the identifier of the
// key with the data, not the name: the name will lead to another key.
key, err := guard.Key(ctx, client, name)
if err != nil {
	return err
}
order := []byte("order 1: 3 pens")
encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, order, gcmRandomIV))
if err != nil {
	return err
}

// Just made, it is not due: nothing happens.
due, err := guard.RotateIfDue(ctx, client, "orders-dek", name, nil)
if err != nil {
	return err
}
fmt.Println("rotated because it was due:", due != nil)
if due != nil {
	*mine = append(*mine, due.Created.UniqueIdentifier)
}

// New material now, whatever its age.
rotated, err := guard.Rotate(ctx, client, "orders-dek", name, nil)
if err != nil {
	return err
}
*mine = append(*mine, rotated.Created.UniqueIdentifier)
fmt.Printf("rotated: the new key is %s, the old one %s\n", shown(rotated.Created.State), shown(rotated.Replaced.State))
// The new key was made all the same: whether the program can go on
// with it depends on the kind of each problem. %q escapes the server's
// text.
for _, problem := range rotated.Problems {
	fmt.Printf("problem: %s: %q\n", problem.Kind, problem.Message)
}
now, err := guard.Key(ctx, client, name)
if err != nil {
	return err
}
fmt.Println("the name leads to the new key:", now == rotated.Created.UniqueIdentifier)

// With the identifier kept, what the old key encrypted is still read.
read, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, encrypted.Data, gcm,
	kmipkit.WithIV(encrypted.IVCounterNonce), kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag)))
if err != nil {
	return err
}
defer read.Wipe()
fmt.Println("the old order is read:", bytes.Equal(read.Data, order))
```

The inventory:

<!-- go-example: bindings/go-agility/examples/policy_rotate/main.go#inventory -->
```go
// Every key this client can see; shown, only those of this example.
inventory, err := guard.Inventory(ctx, client, nil)
if err != nil {
	return err
}
fmt.Println("every page was read:", inventory.Complete)
for _, key := range inventory.Keys {
	if !slices.Contains(mine, key.UniqueIdentifier) {
		continue
	}
	which, rules, due := "the new key", "allowed today", "not known"
	if len(key.Names) == 0 {
		which = "the old key"
	}
	if key.Today.Rules != agility.RulesAllowed {
		rules = fmt.Sprintf("%s: %q", key.Today.Rule, key.Today.Why)
	}
	if key.Due != nil {
		due = fmt.Sprint(*key.Due)
	}
	fmt.Printf("%s, %s: made under %q, %s, due: %s\n", which, shown(key.State), key.MadeUnder, rules, due)
}
// The same inventory as a CycloneDX CBOM, for tools that read one.
cbom, err := inventory.CBOM()
if err != nil {
	return err
}
fmt.Println("the CBOM is CycloneDX 1.6:", strings.Contains(cbom, `"specVersion": "1.6"`))
```

What it prints against Eviden KMS (formerly Cosmian KMS) 5.30.0, which deactivates the key it
replaces (the order of the last two lines is the server's):

```text
rotated because it was due: false
rotated: the new key is Active, the old one Deactivated
the name leads to the new key: true
the old order is read: true
every page was read: true
the new key, Active: made under "in force", allowed today, due: false
the old key, Deactivated: made under "in force", allowed today, due: false
the CBOM is CycloneDX 1.6: true
```

These methods, like `CreateKey`, take a `*kmipkit.Client`, and wait. A client
lent by a `Pool` (`Acquire`) is one; a `Pool` itself is not.

### Without blocking a thread

From 1.3.0 on, each has its pair with the same name and `Async` at the end,
which takes a `*kmipkit.AsyncPool` where the other takes the client, and gives
the same. The goroutine waits for the end, and no thread of the system waits
with it, so thousands of them may be under way. The hook of the pool sees each
request.

| With a `Client` | With an `AsyncPool` |
|---|---|
| `guard.CreateKey`, `guard.Key` | `guard.CreateKeyAsync`, `guard.KeyAsync` |
| `guard.Rotate`, `guard.RotateIfDue` | `guard.RotateAsync`, `guard.RotateIfDueAsync` |
| `guard.Migrate`, `guard.Reencrypt` | `guard.MigrateAsync`, `guard.ReencryptAsync` |
| `guard.MigrateWith`, `guard.PlanMigration` | `guard.MigrateWithAsync`, `guard.PlanMigrationAsync` |
| `guard.SignDual`, `guard.VerifyDual` | `guard.SignDualAsync`, `guard.VerifyDualAsync` |
| `guard.Inventory`, [`agility.ReadInventory`](#what-is-in-the-kms-without-policies) | `guard.InventoryAsync`, `agility.ReadInventoryAsync` |
| [`agility.Certificates`, `agility.RenewCertificate`](#certificates-that-expire-and-their-renewal) | `agility.CertificatesAsync`, `agility.RenewCertificateAsync` |
| [`policy.Check`](#whether-a-kms-can-make-the-keys) | `policy.CheckAsync` |

With both, `ctx`, or that of `WithContext` if it is `nil`, is looked at before
each request. With a pool, what only reads, encrypts, signs or verifies does not
wait for the request under way once it ends. With a client, and in
`CreateKeyAsync`, `RotateAsync`, `RotateIfDueAsync`, `MigrateAsync` and
`RenewCertificateAsync`, that request is waited for, within the
[timeouts](settings.md#timeouts-and-retries), because its answer
may be the identifier of a new key. If the server had already made it, or the
new certificate, the call gives it, with a nil error and what was left to do in
its `Problems`; if not, the error is that of `ctx`, or that of the request if it
is the one that failed.

```go
func rotateOver(ctx context.Context, pool *kmipkit.AsyncPool, guard *agility.Guard) (kmipkit.ID, error) {
	rotated, err := guard.RotateAsync(ctx, pool, "orders-dek", "orders", nil)
	if err != nil {
		return kmipkit.ID{}, err
	}
	return rotated.Created.UniqueIdentifier, nil
}
```

### A request at a time

From 1.6.0 on, each task has another pair, with `Steps` at the end, which takes the version of KMIP in place of the
client and gives a `*Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).
It takes what it is given at that moment: the guard may be closed after it. If something is wrong in it, the first
`Next` gives no request, and `Result` has the error.

| With a `Client` | A request at a time |
|---|---|
| `guard.Key`, `guard.Rotate`, `guard.RotateIfDue` | `guard.KeySteps`, `guard.RotateSteps`, `guard.RotateIfDueSteps` |
| `guard.Inventory`, `guard.Migrate`, `guard.Reencrypt` | `guard.InventorySteps`, `guard.MigrateSteps`, `guard.ReencryptSteps` |
| `guard.MigrateWith`, `guard.PlanMigration` | `guard.MigrateWithSteps`, `guard.PlanMigrationSteps` |
| `guard.SignDual`, `guard.VerifyDual` | `guard.SignDualSteps`, `guard.VerifyDualSteps` |
| `agility.ReadInventory`, `agility.Certificates`, `agility.RenewCertificate` | `agility.ReadInventorySteps`, `agility.CertificatesSteps`, `agility.RenewCertificateSteps` |

```go
func rotateSlowly(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) (*agility.Rotated, error) {
	steps := guard.RotateSteps(client.Version(), "orders-dek", "orders", nil)
	defer steps.Close()
	for {
		asked, err := steps.Next()
		if err != nil {
			return nil, err
		}
		if len(asked) == 0 {
			return steps.Result()
		}
		payload, err := client.SendRaw(ctx, asked[0].Request, nil)
		if err != nil {
			err = steps.Fail(err)
		} else {
			err = steps.Answer(payload)
		}
		if err != nil {
			return nil, err
		}
	}
}
```

Of these tasks only `ReencryptSteps` gives several `Step` at once. Send them in one batch, in their
order, with `batch.Ephemeral` on those that are `Ephemeral`, and call `steps.AnswerWith` with the
`*kmipkit.DecryptResponse` or the `*kmipkit.EncryptResponse` of each, or `steps.Fail` once if the batch
fails. The error of `Next` says that an answer is missing, and nothing changes. `Close` before the end
stops the task: `Result` gives the new key if there is one, and otherwise `context.Canceled`. Without
`Close`, a goroutine waits for ever.

## Certificates that expire, and their renewal

From 1.2.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `agility.Certificates(ctx, client, within, options)` | The certificates the client sees: a `*CertificateInventory`. `within` is a `time.Duration`; `options`, which may be nil, an `InventoryOptions`: its `PageSize` is the *Maximum Items* of each *Locate* (0: 500), and its `TimeLimit` is that of [`guard.Inventory`](#keys-by-name-rotation-and-the-inventory). |
| `agility.RenewCertificate(ctx, client, id, options)` | Has the server issue it again: a `*Renewed`. `id` is a `kmipkit.ID`, as `Certificates` gives it: a `TextID` or a `ReferenceID`. `options` may be nil. A new certificate made by a *Certify* is named with `agility.RenewingSuffix` until it takes the name. |
| `RenewOptions` | `Offset`; `PublicKey`, that of a new pair of the server, a `kmipkit.ID` too; `CertificateRequest`, a PKCS#10 one, DER or PEM; and the `Attributes` of the request. |
| `CertificateInventory`, `InventoryCertificate` | The `Certificates`, and whether they are `Complete`. Of each: `UniqueIdentifier`, `Names`, `State`, `Subject`, `AlternativeNames`, `Issuer`, `SerialNumber`, `NotBefore`, `NotAfter`, `PublicKey`, `ReplacedBy`, `Expiring` (nil if it is not known) and `Failure`; from 1.3.0 on, `SignatureAlgorithm` (its name in OpenSSL), `KeyAlgorithm` (that of its public key, its name in KMIP) and `KeyLength` (of an RSA, a DSA or an EC key). |
| `Renewed` | `Created` and `Replaced`, an `InventoryCertificate` each, read afterwards; and the `Problems`, each a `RotationProblem`. `ProblemNotAsReplaced` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `*agility.Error` whose `Kind` is `StatusNotKnown` (the certificate or its *State* cannot be read),
`StatusSeveral` (it is not known which one renews it) or `StatusRefused` (what is asked cannot
be done); or the error of the request, as it is. Once there is one it does not
fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `%q` ([`examples/certificate_expiry`](../../bindings/go-agility/examples/certificate_expiry/main.go)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- go-example: bindings/go-agility/examples/certificate_expiry/main.go#expiring -->
```go
found, err := agility.Certificates(ctx, client, 30*24*time.Hour, nil)
if err != nil {
	return err
}
if !found.Complete {
	fmt.Println("the server did not give every certificate it says it has")
}
for _, one := range found.Certificates {
	if one.Expiring == nil {
		// Not a no: somebody has to look at it.
		fmt.Printf("not known: %q: %q\n", one.UniqueIdentifier, one.Failure)
	} else if *one.Expiring {
		fmt.Printf("expires: %q, %q, at %s\n", one.UniqueIdentifier, one.Subject, one.NotAfter.Format(time.DateOnly))
	}
}
```

<!-- go-example: bindings/go-agility/examples/certificate_expiry/main.go#renew -->
```go
// Of a new key: the PublicKey or the CertificateRequest of its options.
renewed, err := agility.RenewCertificate(ctx, client, id, nil)
if err != nil {
	return err
}
fmt.Printf("renewed: %q replaces %q\n", renewed.Created.UniqueIdentifier, id)
for _, problem := range renewed.Problems {
	fmt.Printf("look at it before you install it: %s: %q\n", problem.Kind, problem.Message)
}
// The old one is still in the server, and Active: revoke it once the
// new one is installed everywhere.
```

## What is in the KMS, without policies

From 1.3.0 on. For a program that has no policies and wants to know what is in
the KMS: a client is enough, with no guard. What the CBOM says of a certificate,
and what an inventory without policies leaves out: [the certificates in the
CBOM](../agility.md#the-certificates-in-the-cbom) and [without
policies](../agility.md#without-policies).

| Item | What it is |
|---|---|
| `agility.ReadInventory(ctx, client, options)` | Every key the client sees, compared with nothing: an `*Inventory`, as that of [`guard.Inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `MadeUnder` is `MadeUnderNotAsked`, `Today.Rules` is `RulesNotAsked`, `Policies` and `Recipe` are empty, and `Due` is nil. `Failure` also says which attribute the server gave and cannot be read. |
| `inventory.CBOMWith(certificates)` | The CBOM with the `*CertificateInventory` that `agility.Certificates` gave, of this inventory or of a guard's. `inventory.CBOM()` has the keys only. No request is sent. As with `CSV()`, those there are. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`examples/kms_cbom`](../../bindings/go-agility/examples/kms_cbom/main.go)
prints the CBOM of a KMS and changes nothing:

<!-- go-example: bindings/go-agility/examples/kms_cbom/main.go#cbom -->
```go
keys, err := agility.ReadInventory(ctx, client, nil)
if err != nil {
	return "", err
}
for _, key := range keys.Keys {
	if key.Failure != "" {
		fmt.Fprintf(os.Stderr, "not read: %q: %q\n", key.UniqueIdentifier, key.Failure)
	}
}
// The time is for Expiring, which a CBOM does not say.
certificates, err := agility.Certificates(ctx, client, 0, nil)
if err != nil {
	return "", err
}
return keys.CBOMWith(certificates)
```

## Migration, re-encryption and two signatures

> [!WARNING]
> **The old key has the data.** Nothing here destroys a key: keep the old one while anything
> is under it, and store what was encrypted again whole before you let go of what it replaces.

What each does, and what to be careful with, in every language:
[another algorithm: migration](../agility.md#another-algorithm-migration).

| Item | What it is |
|---|---|
| `guard.Migrate(ctx, client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `*Rotated`, as a rotation, or nil without an error if there was nothing to do. The new key is named with `MigratingSuffix` until it gets the name. |
| `guard.MigrateWith(ctx, client, recipe, name, &agility.MigrateOptions{WithoutTrial: true})` | The same, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.PlanMigration(ctx, client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `*MigrationPlan`, with a `PlannedKey` for each key, whose `String` says it all, or nil without an error if there is nothing to do. From 2.0.0 on. |
| `guard.Reencrypt(ctx, client, recipe, name, data, options)` | Encrypts under the key in use what an old key encrypted: an `*Encrypted`, or nil without an error if that key had encrypted it already. |
| `guard.SignDual(ctx, client, keys, data)` | Two signatures of `data`, with the keys of two `SignWith`: two `KeySignature`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). A nil `data` is signed as no bytes, so look first at the error of what gave it; nil `Data` in an `Encrypted` is an error. |
| `guard.VerifyDual(ctx, client, data, signatures, options)` | No error if the two are what was asked for, and only then, with what each is: two `SignatureCheck`. With an error, both it returns are `SignatureUnknown`. |
| `Encrypted` | All that *Decrypt* needs: `UniqueIdentifier` of the key, `Data`, `IVCounterNonce`, `AuthenticatedEncryptionTag`, `AuthenticatedEncryptionAdditionalData` and `CryptographicParameters` (an `*Item`). `EncryptedOf(answer)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference*. Store all of it, and the old one until then. |
| `SignWith` | A `Recipe`, a `Name`, and `CryptographicParameters` if needed. |
| `KeySignature` | `PublicKey`, `Signature` and `CryptographicParameters`. From 1.3.0 on, a server of KMIP 3.0 may name its keys with a *Reference*: `Reference` says so, and `ID()` is the key as a request takes it. An `Encrypted` has the same two. |
| `SignatureCheck`, `SignatureState` | The `State` (`SignatureValid`, `SignatureInvalid`, `SignatureDenied`, `SignatureUnknown`) and, of the last two, `Why`. The zero value, and what a later library says and this module does not know, is `SignatureUnknown`. |

`options` may be nil, and then each is as safe as it can be:

| Option | What it is |
|---|---|
| `ReencryptOptions.ThroughTheClient` | Lets the plaintext come to this program and go back. It is never given nor logged, and the memory of the C libraries and the slices of this module are wiped; but **those of the core's module, and what the Go runtime copied, are not**: they stay in the memory of the process until it is used again. |
| `ReencryptOptions.CryptographicParameters` | Those of the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*); nil for the key's own. |
| `ReencryptOptions.OldKeys` | From 1.6.0 on. The old keys whose data is encrypted again, each an `OldKey` with its `UniqueIdentifier` and the `CryptographicParameters` the data has to say, or nil. The key and the parameters of the data have to be those of one of them; other data is `StatusRefused`, and is not decrypted. Without them, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `VerifyOptions.OneIsEnough` | Accepts one valid signature. |
| `VerifyOptions.AcceptDenied` | Accepts one whose key or parameters the policies in force refuse, or when none is in force. |
| `VerifyOptions.WithoutPrivateKey` | Accepts one whose private key the server does not say. |

They fail as a rotation does, and with four more kinds of `*agility.Error`:

| `Kind` | What it is |
|---|---|
| `StatusUnfinished` | Of a migration: there are keys of an earlier one it does not go on with. The field `Unfinished` has them: the key `Named`, or the zero `ID`; those `Replaced`, **which have the data: do not destroy them**; and the new ones, `Waiting`. The message says what to do. Of `KeyOrCreate` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `StatusPlaintextNeeded` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `StatusWrongData` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `StatusNotVerified` | The signatures are not what was asked for. The field `Checks` is what each is; nil if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `StatusInterrupted` | `KeyOrCreate` stopped after its *Create*, which was done or may have been. `Left` is what is in the server, `During` what did not go well and `MayRepeat` whether to call again; it wraps the error of the request. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation,
`ProblemNotLinked`, `ProblemOtherNames` and, from 2.0.0 on, `ProblemNotTried` and
`ProblemWrongAnswer`; both have `ProblemNotAsRecipe`, a
new key that is not what was asked for
([what to do with each](../agility.md#replacing-a-key)). With
`ProblemNameNotMoved` it stopped before its end, as when `ctx` is done: call
it again. If the request that makes the key fails without an answer, the
server may have made it: the next call finds it and says so. A re-encryption
and a verification change nothing on the server, and end with `ctx`.

[`examples/policy_migrate`](../../bindings/go-agility/examples/policy_migrate/main.go)
does it all, in a policy that asks for 256 bits where it asked for 128.

The migration:

<!-- go-example: bindings/go-agility/examples/policy_migrate/main.go#migrate -->
```go
migrated, err := guard.Migrate(ctx, client, "archive-dek", name)
if err != nil {
	return err
}
if migrated != nil {
	*mine = append(*mine, migrated.Created.UniqueIdentifier)
	// The new key was made all the same: with a problem that the name
	// did not move, Migrate again goes on with it. %q escapes the
	// server's text.
	fmt.Printf("migrated, with %d problems\n", len(migrated.Problems))
	for _, problem := range migrated.Problems {
		fmt.Printf("problem: %s: %q\n", problem.Kind, problem.Message)
	}
}
again, err := guard.Migrate(ctx, client, "archive-dek", name)
if err != nil {
	return err
}
fmt.Println("there is nothing more to migrate:", again == nil)
```

What the old key encrypted, `kept`, under the new one:

<!-- go-example: bindings/go-agility/examples/policy_migrate/main.go#reencrypt -->
```go
// First without the plaintext leaving the server; if it cannot, this
// program accepts that it comes and goes back.
options := &agility.ReencryptOptions{CryptographicParameters: gcmRandomIV}
moved, err := guard.Reencrypt(ctx, client, "archive-dek", name, kept, options)
var why *agility.Error
if errors.As(err, &why) && why.Kind == agility.StatusPlaintextNeeded {
	fmt.Println("the server needs the plaintext to come to the program")
	options.ThroughTheClient = true
	moved, err = guard.Reencrypt(ctx, client, "archive-dek", name, kept, options)
}
if err != nil {
	return err
}
if moved != nil {
	// Here a program stores all of moved, and only then drops kept.
	decrypt := kmipkit.NewDecryptRequest(moved.ID(), moved.Data,
		kmipkit.WithParameters(gcm),
		kmipkit.WithIV(moved.IVCounterNonce), kmipkit.WithTag(moved.AuthenticatedEncryptionTag))
	decrypt.AuthenticatedEncryptionAdditionalData = moved.AuthenticatedEncryptionAdditionalData
	read, err := client.Decrypt(ctx, decrypt)
	if err != nil {
		return err
	}
	defer read.Wipe()
	fmt.Println("the letter is read with the new key:", bytes.Equal(read.Data, letter))
}
```

Two signatures, and whether both are good:

<!-- go-example: bindings/go-agility/examples/policy_migrate/main.go#sign -->
```go
contract := []byte("contract 1")
// An RSA key has to be told how it signs; Ed25519 has one way.
saltLength := int32(32) // that of the digest
pss, err := kmipkit.CryptographicParameters{
	CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
	PaddingMethod:                 kmipkit.PaddingMethodPSS,
	HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
	SaltLength:                    &saltLength,
	MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
	MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
}.ToItem()
if err != nil {
	return err
}
keys := [2]agility.SignWith{
	{Recipe: "archive-rsa", Name: rsa, CryptographicParameters: pss},
	{Recipe: "archive-ed25519", Name: ed25519},
}
signed, err := guard.SignDual(ctx, client, keys, contract)
if err != nil {
	return err
}
// Without an error, and only then, both are good.
checks, err := guard.VerifyDual(ctx, client, contract, signed, nil)
if err != nil {
	return err
}
fmt.Printf("the two signatures: %s, %s\n", checks[0].State, checks[1].State)
```

One that is not:

<!-- go-example: bindings/go-agility/examples/policy_migrate/main.go#altered -->
```go
// One that is not right is enough to refuse both, by default.
altered := signed
altered[0].Signature = bytes.Clone(signed[0].Signature)
altered[0].Signature[0] ^= 1
_, err = guard.VerifyDual(ctx, client, contract, altered, nil)
var why *agility.Error
if !errors.As(err, &why) || why.Checks == nil {
	return fmt.Errorf("the altered signature was not refused: %w", err)
}
fmt.Printf("with one altered, refused: %s, %s\n", why.Checks[0].State, why.Checks[1].State)
checks, err = guard.VerifyDual(ctx, client, contract, altered, &agility.VerifyOptions{OneIsEnough: true})
if err != nil {
	return err
}
fmt.Printf("if one is enough: %s, %s\n", checks[0].State, checks[1].State)
```

What it prints against Eviden KMS 5.30.0, which does not keep the plaintext
between two requests of a message:

```text
migrated, with 0 problems
there is nothing more to migrate: true
the server needs the plaintext to come to the program
the letter is read with the new key: true
the two signatures: valid, valid
with one altered, refused: invalid, valid
if one is enough: invalid, valid
```

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes
out, and what the policy would refuse is told to a listener. Then it is
enforced (`SetMode`), and the same request is refused. A policy can also be
replaced while the program runs (`SetPolicy`), as a store does at each new
version ([`policy_rollout`](../../bindings/go-agility/examples/policy_rollout/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_rollout/main.go#rollout -->
```go
// 1. Warn mode: the key is made, and the finding says what would be
//    refused.
if err := guard.OnFinding(report); err != nil {
	return err
}
first, err := shortKey(ctx, client)
if err != nil {
	return err
}
fmt.Println("warn mode: made", first)
common.Retire(ctx, client, first)

// 2. Enforced: the same request is refused, and nothing is sent.
if err := guard.SetMode(agility.ModeEnforce); err != nil {
	return err
}
made, err := shortKey(ctx, client)
if err == nil {
	common.Retire(ctx, client, made)
	return fmt.Errorf("the enforced policy did not refuse a 128-bit key")
}
refused := common.Refused(err)
if refused == "" {
	return err
}
fmt.Println("enforced: refused:", refused)

// 3. A new policy, put in force while the program runs: the requests
//    sent from now on follow it.
next, err := agility.PolicyFromYAML(relaxed)
if err != nil {
	return err
}
defer next.Close()
if err := guard.SetPolicy(next); err != nil {
	return err
}
last, err := shortKey(ctx, client)
if err != nil {
	return err
}
fmt.Println("policy relaxed: made", last)
common.Retire(ctx, client, last)
return nil
```

The listener, which says of each finding whether it was applied:

<!-- go-example: bindings/go-agility/examples/policy_rollout/main.go#report -->
```go
// report prints what the policy found: on the goroutine that sends the
// request.
func report(finding agility.Finding) {
	what := "found"
	switch finding.Kind {
	case agility.FindingRefused:
		what = "refused"
	case agility.FindingWarned:
		what = "warned"
	case agility.FindingFilled:
		what = "filled in"
	}
	applied := ""
	if !finding.Enforced {
		applied = " (would be, once enforced)"
	}
	fmt.Printf("policy %s, rule %s: %s%s: %s\n", finding.Policy, finding.Rule, what, applied, finding.Message)
}
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```go
func report(guard *agility.Guard) error {
	if err := guard.OnFinding(func(finding agility.Finding) {
		applied := ""
		if !finding.Enforced {
			applied = " (only reported)"
		}
		fmt.Fprintf(os.Stderr, "%s/%s: %s%s\n", finding.Policy, finding.Rule, finding.Message, applied)
	}); err != nil {
		return err
	}
	return guard.SetMode(agility.ModeWarn)
}
```

It is called on the goroutine that sends the request, maybe several at
once: it must be quick, must not block, and must be safe to call from
several goroutines. A panic of it is logged (`log/slog`), and the request goes
on. `OnFinding(nil)` stops it:
once that returns, or once the guard is closed, it is called no more. It
may use its guard (a request of its own is decided, and its findings
told, on the same goroutine), but not change any listener nor close
its guard (an `*Error` of `StatusInvalidArgument`).

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `TagNamespace` ([the
mark](../agility.md#which-policies-each-object-was-made-under)). The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`examples/policy_tag`](../../bindings/go-agility/examples/policy_tag/main.go)).
Reading the mark:

<!-- go-example: bindings/go-agility/examples/policy_tag/main.go#read -->
```go
// mark is the mark of a key, as the server keeps it; "" if it has none. A
// key may have several Application Specific Information, each of a
// namespace: the guard's is one.
func mark(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (string, error) {
	answer, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagApplicationSpecificInformation)))
	if err != nil {
		return "", err
	}
	for _, information := range answer.Attributes.All(kmipkit.TagApplicationSpecificInformation) {
		namespace, _ := information.Child(kmipkit.TagApplicationNamespace).AsText()
		if namespace == agility.TagNamespace {
			data, _ := information.Child(kmipkit.TagApplicationData).AsText()
			return data, nil
		}
	}
	return "", nil
}
```

Looking for it:

<!-- go-example: bindings/go-agility/examples/policy_tag/main.go#locate -->
```go
// Every key made under the same versions, by recipe.
information := kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
	kmipkit.Text(kmipkit.TagApplicationNamespace, agility.TagNamespace),
	kmipkit.Text(kmipkit.TagApplicationData, found))
located, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithAttribute(information)))
if err != nil {
	return err
}
among := slices.Contains(located.UniqueIdentifiers, key)
fmt.Printf("a Locate by it finds %d key(s), %s among them: %t\n", len(located.UniqueIdentifiers), key, among)
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributesKeep`), so that another attribute of the answer does not
hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under `{"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}`
a Locate by it finds 1 key(s), fake-1 among them: true
```

## With an asynchronous pool

[`CreateKeyAsync`](#without-blocking-a-thread) makes a key over an `AsyncPool`.
To send the request itself, or with an older version, the program asks the
guard for it (`KeyRequest`) and gives it to `Go`, whose answer arrives on a
channel. The hook is in the options of the pool: every connection
asks the same guard, on the thread of the pool
([`examples/policy_async`](../../bindings/go-agility/examples/policy_async/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_async/main.go#pool -->
```go
// Every connection the pool opens asks this guard.
policy, err := agility.PolicyFromFile(common.Sample())
if err != nil {
	return err
}
defer policy.Close()
guard, err := agility.NewGuard(policy, agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
pool, err := kmipkit.NewAsyncPool(common.Options(guard.Hook()), 2)
if err != nil {
	return err
}
defer pool.Close()
```

<!-- go-example: bindings/go-agility/examples/policy_async/main.go#create -->
```go
// createKey asks the pool for the key the recipe says, with the request the
// guard writes: what guard.CreateKey sends on a client. It returns at once;
// the answer arrives on Done, and response is filled then.
func createKey(pool *kmipkit.AsyncPool, guard *agility.Guard, recipe, name string, response *kmipkit.CreateResponse) (*kmipkit.Pending, error) {
	request, err := guard.KeyRequest(recipe, name, pool.Version())
	if err != nil {
		return nil, err
	}
	if request.Create == nil {
		return nil, fmt.Errorf("%s is the recipe of a pair", recipe)
	}
	return pool.Go(request.Create, response, nil, nil)
}
```

<!-- go-example: bindings/go-agility/examples/policy_async/main.go#async -->
```go
var created kmipkit.CreateResponse
creating, err := createKey(pool, guard, "payments-dek", common.UniqueName("async-dek"), &created)
if err != nil {
	return err
}
// The goroutine is free until it reads the answer.
if pending := <-creating.Done; pending.Err != nil {
	return pending.Err
}
key := created.UniqueIdentifier
fmt.Println("made", key.Text, "as the recipe payments-dek says")

// Another request, on any connection of the pool: the same policy
// refuses a DES key, and nothing is sent. Send waits for the answer.
var made kmipkit.CreateResponse
failure := pool.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmDES, 64), &made)

reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
if _, err := pool.Retire(ctx, key, reason); err != nil {
	return err
}
if failure == nil {
	return fmt.Errorf("the policy did not refuse %s", made.UniqueIdentifier.Text)
}
refused := common.Refused(failure)
if refused == "" {
	return failure
}
fmt.Println("refused:", refused)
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
| `SourceFolder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `SourceKMIP(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `SourceCentral(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`NewStore(source, options)` takes the source, and `StoreOptions` says how:
`Every` (a goroutine of the store's own; without it, the program calls
`Refresh()`), `Floor`, `SignedBy`, `ReconnectShortest` and
`ReconnectLongest`, `RememberSerials`, `WhenUnavailable`. A `Connection` is
the store's own, apart from the program's clients: `Host`, `Port`,
`CAFile`, `CertificateFile` and `KeyFile` (both required: mutual TLS),
`Version`, `ProfileProduct` and `ProfileVersion`, `Timeout`.

`Connection.Options` takes the `Options` of the core, and nothing else
beside it: the whole of a connection, over HTTPS, in JSON or XML, with a
certificate from memory or in PKCS#12, credentials, a profile. The store
reads the policies with it, and `Store.CheckWith` checks a KMS with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server speaks TTLV over
TLS only. From 1.3.0 on.

```go
func overHTTPS() (*agility.Store, error) {
	source, err := agility.SourceKMIP(agility.Connection{Options: &kmipkit.Options{
		Host: "kms.example.com", Port: 9998, HTTPS: true, Encoding: kmipkit.EncodingJSON,
		CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
	}}, []string{"payments"})
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function that returns the `Connection`.
`SourceKMIPFunc`, `SourceCentralFunc` and `Store.CheckWithFunc` take it, where
`SourceKMIP`, `SourceCentral` and `Store.CheckWith` take the `Connection`. The
store calls it for each connection it opens. From 1.5.0 on.

```go
// The password that is in the file, and nothing else, when the store connects.
func ofNow() (agility.Connection, error) {
	password, err := os.ReadFile("/run/secrets/kms-password")
	if err != nil {
		return agility.Connection{}, err
	}
	return agility.Connection{Options: &kmipkit.Options{
		Host: "kms.example.com", CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
		Username: "payments", Password: kmipkit.SecretText(password),
	}}, nil
}

func whosePasswordChanges() (*agility.Store, error) {
	source, err := agility.SourceKMIPFunc(ofNow, []string{"payments"})
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}
```

- **It is not called when the source is made**, but by the first `Guard`, and
  then whenever the store needs another connection. An open one is used while
  it works.
- **The goroutine** is the one that opens the connection: the program's, or one
  of a thread of the library. Two may call it at once.
- **If it fails or panics**, it is as if the server could not be reached: the
  first `Guard` is an `*Error` of `StatusUnavailable`, and later
  `WhenUnavailable` says what happens. The text of the error is in that one and
  in the logs, so it must have no password. A central server is never told it.
- **It has to return.** The store waits for it, and so do `Refresh`, `Close`
  and the `CheckWith` or `CheckWithFunc` that replaces it. The `Timeout` of the
  connection does not count it: give a limit to what it waits for.
- **It cannot use its store**: inside it, `Refresh`, `Guard`, `CheckWith` and
  `Close` are an `*Error` of `StatusInvalidArgument`. From another goroutine
  they wait for it, so it must not wait for them.
- The copies the library makes of a password are wiped. A string of Go cannot
  be ([secrets](../secrets.md)).

#### A client of the program

`Connection.Client`, in that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`kmipkit.ClientOver`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```go
// A client of the program, with its trace, for each connection of the store.
func withATrace() (agility.Connection, error) {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host: "policies.example.com", CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
		Trace: func(event kmipkit.Event) { fmt.Println(event.Text) },
	})
	return agility.Connection{Client: client}, err
}

func traced() (*agility.Store, error) {
	source, err := agility.SourceCentralFunc(withATrace)
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client.Serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`examples/store`](../../bindings/go-agility/examples/store/main.go)):

<!-- go-example: bindings/go-agility/examples/store/main.go#store -->
```go
// 1. A store of the folder, and a guard that applies every policy in
//    it. Without Every, no goroutine of its own: the program calls
//    Refresh. The first guard reads every policy, and fails if one is
//    invalid.
source, err := agility.SourceFolder(folder)
if err != nil {
	return err
}
store, err := agility.NewStore(source, nil)
if err != nil {
	return err
}
defer store.Close()
if err := store.OnChange(told); err != nil {
	return err
}
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
client, err := kmipkit.Connect(common.Options(guard.Hook()))
if err != nil {
	return err
}
defer client.Close()
```

<!-- go-example: bindings/go-agility/examples/store/main.go#told -->
```go
// told is what the store tells: on the goroutine that read the policy.
func told(change agility.Change) {
	if change.Kind == agility.ChangeApplied {
		fmt.Println("the store put a new version of", change.Policy, "in force")
	} else {
		fmt.Printf("the store says of %s: %s\n", change.Policy, change.Message)
	}
}
```

The listener of `OnChange` is called on the goroutine that read the
policy: the store's, the program's (`Refresh`, the first `Guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same goroutine) and, from 1.5.0 on, close
it, which waits for nothing there, but not change any listener (an `*Error` of
`StatusInvalidArgument`). Closing the store stops its goroutine; its guards keep
the policies they have. Until then the store goes on, while the program has one
of its guards.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`examples/policy_from_kmip`](../../bindings/go-agility/examples/policy_from_kmip/main.go)).
The store reads it with a connection of its own (`SourceKMIP`), and again when
the program calls `Refresh`, or every so often with `Every` of its
`StoreOptions`:

<!-- go-example: bindings/go-agility/examples/policy_from_kmip/main.go#store -->
```go
// open is a store that reads the policy from the server by its name, with a
// connection of its own. Without Every, the program says when to refresh.
func open(name string) (*agility.Store, error) {
	server := common.Options(nil)
	source, err := agility.SourceKMIP(agility.Connection{
		Host:            server.Host,
		Port:            server.Port,
		CAFile:          server.CAFile,
		CertificateFile: common.Required("KMIP_CERT"),
		KeyFile:         common.Required("KMIP_KEY"),
	}, []string{name})
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- go-example: bindings/go-agility/examples/policy_from_kmip/main.go#publish -->
```go
// publish keeps the text on the server as an Opaque Object with that name.
func publish(ctx context.Context, admin *kmipkit.Client, name, text string) (kmipkit.ID, error) {
	policy := kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, policyDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, []byte(text)))
	kept, err := admin.Register(ctx, kmipkit.NewRegisterRequest(policy, kmipkit.WithName(name)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return kept.UniqueIdentifier, nil
}

// retirePolicy removes the object, once its Get Attributes says it has that
// name: never an object of someone else's.
func retirePolicy(ctx context.Context, admin *kmipkit.Client, id kmipkit.ID, name string) error {
	answer, err := admin.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagName)))
	if err != nil {
		return err
	}
	if found, _ := answer.Attributes.Name(); found != name {
		return fmt.Errorf("%s is not named %q: left as it is", id, name)
	}
	common.Retire(ctx, admin, id)
	return nil
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- go-example: bindings/go-agility/examples/policy_from_kmip/main.go#replace -->
```go
// The new version, which also refuses ChaCha20. Names are unique on a
// server, so the old object is removed first, then the new one added. A
// Refresh in between finds no policy, and keeps the version in force (or
// refuses, with RefuseAll) until the next.
second := strings.Replace(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
old := kept
kept = kmipkit.ID{}
if err := retirePolicy(ctx, admin, old, name); err != nil {
	return err
}
if kept, err = publish(ctx, admin, name, second); err != nil {
	return err
}
changes, err := store.Refresh()
if err != nil {
	return err
}
for _, change := range changes {
	fmt.Println("the store says of the policy:", common.ChangeName(change.Kind))
}
var made kmipkit.CreateResponse
err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmChaCha20, 256), &made)
if err == nil {
	common.Retire(ctx, client, made.UniqueIdentifier)
	return fmt.Errorf("the new version did not refuse ChaCha20")
}
refused := common.Refused(err)
if refused == "" {
	return err
}
fmt.Println("refused, as the new version says:", refused)
```

What it prints against the fake server of the tests (the name changes with
each run):

```text
the store read the policy from the object fake-1
made fake-2 as the recipe payments-dek says
the store says of the policy: applied
refused, as the new version says: KMIPKit: the request was refused before it was sent: policy "kmipkit-example-policy-563288", rule "no-des": Cryptographic Algorithm ChaCha20 is denied: broken algorithms are not used for new keys
```

## Signed policies

A store given trusted keys (`SignedBy`) takes only policies signed with one of
their private keys, and a new version only if its `serial` is higher than
the one in force
([signed policies](../agility/policy-format.md#signed-policies)).
With nil no signature is asked for; an empty list that is not nil is an error,
as in a central server and in `Validate`. A list that nothing was appended to is
nil: a program that reads its keys from somewhere has to look at its length.
The example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`examples/policy_signed`](../../bindings/go-agility/examples/policy_signed/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_signed/main.go#signed -->
```go
// 1. The policy, signed: its last line is the signature.
signed, err := publish(folder, signing, first)
if err != nil {
	return err
}

// 2. A store that takes only what the trusted key signed.
source, err := agility.SourceFolder(folder)
if err != nil {
	return err
}
store, err := agility.NewStore(source, &agility.StoreOptions{SignedBy: []*agility.TrustedKey{trusted}})
if err != nil {
	return err
}
defer store.Close()
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
client, err := kmipkit.Connect(common.Options(guard.Hook()))
if err != nil {
	return err
}
defer client.Close()
key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
if err != nil {
	return err
}
fmt.Println("made", key.UniqueIdentifier, "as the signed recipe says")
common.Retire(ctx, client, key.UniqueIdentifier)

// 3. Someone changes the file without the private key, to let 128-bit
//    AES keys in: refused, and the signed version stays.
if err := write(folder, strings.Replace(signed, "at_least: 256", "at_least: 128", 1)); err != nil {
	return err
}
changes, err := store.Refresh()
if err != nil {
	return err
}
if len(changes) != 1 || changes[0].Kind != agility.ChangeInvalid {
	return fmt.Errorf("an unsigned change was put in force")
}
fmt.Println("the store says:", changes[0].Message)
var made kmipkit.CreateResponse
err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmAES, 128), &made)
if err == nil {
	common.Retire(ctx, client, made.UniqueIdentifier)
	return fmt.Errorf("an unsigned change was put in force")
}
if common.Refused(err) == "" {
	return err
}
fmt.Println("AES-128 is still refused")

// 4. A new version, with a higher serial, signed with the private key:
//    put in force. A signed version is replaced only by a later one.
following := strings.Replace(first, "serial: 1", "serial: 2", 1)
following = strings.Replace(following, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
if _, err := publish(folder, signing, following); err != nil {
	return err
}
if changes, err = store.Refresh(); err != nil {
	return err
}
for _, change := range changes {
	if change.Kind == agility.ChangeApplied {
		fmt.Println("the store put the new signed version in force")
	}
}

// 5. The first version again, as whoever took the folder over would
//    put it back: its signature is good, its serial is not higher.
//    Refused.
if _, err := publish(folder, signing, first); err != nil {
	return err
}
if changes, err = store.Refresh(); err != nil {
	return err
}
for _, change := range changes {
	fmt.Println("the store says of the older signed version:", change.Message)
}
```

What it prints against the fake server of the tests:

```text
made fake-1 as the signed recipe says
the store says: not a valid policy: the signature is not one of a trusted key, or the policy changed after it was signed; the previous one stays in force
AES-128 is still refused
the store put the new signed version in force
the store says of the older signed version: not a valid policy: serial: serial 1 is not above 2, the serial of the version in force: a signed policy is replaced only by a later one; the previous one stays in force
```

The keys are two PEM files, made as
[the page of the format](../agility/policy-format.md#signed-policies) says.
After a restart the store takes the signed version it finds, unless it
keeps its serials in a file (`RememberSerials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `StartCentral(options)` takes `CentralOptions`: the `Folder`,
the certificate and the authorities (below), and `Address`, `Every`,
`PingEvery`, `SignedBy`, `Clients`, `State`, `Handshakes`,
`HandshakesPerAddress`, `HandshakeTimeout` and `MaxConnections`; it fails
if the folder or `clients.yaml` cannot be published. The server has
`Address()`, `Port()`, `Refresh()` (the names of the policies with a new
version), `Policies()` (a `PublishedPolicy` for each it gives, its `Name` and the
`UniqueIdentifier` of its version; from 1.3.0 on) and `Status()` (the JSON of its
`status.json`). `CentralStatusOf(json)` reads it, or the text of a
`status.json`: its `Policies` (a `PolicyStatus` each), its `Clients` (a
`ClientStatus`, with a `PolicyStanding` for each policy, whose `State` is a
`StandingState`: `StandingApplied`, `StandingDeprecated`, `StandingRefused`,
`StandingKept` or `StandingPending`), the `Problems`, and
`HasTrouble`, whether something needs a person: a problem, a program that no
line of `clients.yaml` names (its `Line` is 0), a policy that a program
refused (from 1.3.0 on) or, from 1.6.0 on, a status `Written` over 60 seconds ago: the
server writes its file every 10, so it does not run, or cannot write. `Validate`,
`Deprecate` and `Restore` are its commands.

`central.Clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `Number`, `Identity` (the subject of its
certificate), `Address` (from where it connected), `Connected`, `Listening`,
`Policies` (nil if no line of `clients.yaml` matches it) and `Deliveries`. A
`Delivery` is the last version of a policy sent to it: `Policy`, `Object` (its
*Unique Identifier*), `Answer` (a `DeliveryAnswer`: `DeliveryApplied`, `DeliveryRefused`, `DeliveryFailed` or `DeliveryKept`) and `Why`.
From 1.3.0 on. `Identity` and `Why`, here and in the status, are text that a program
chose: take it as untrusted, and escape it (`%q`) before a terminal or a log
sees it.

The certificate of the server is given in one of three ways; the authorities of
the clients, in one of two or in both:

| Fields | What they are |
|---|---|
| `CertificateFile`, `KeyFile` | The certificate, and the chain after it, and its key: PEM files. |
| `CertificatePEM`, `KeyPEM` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.3.0 on, as the rows below. |
| `PKCS12`, `PKCS12Password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (`""`: an empty one). |
| `KeyPassphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `CAFile`, `CAFiles`, `CAPEM` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

The other options are those of [a listener](server-requests.md): which
TLS it accepts (unset, TLS 1.2 or later with the default cipher suites),
and the limits of a message. Zero is the default of each, and of the durations
and numbers above:

| Field | Default | What it does |
|---|---|---|
| `MinimumTLSVersion` | 0: TLS 1.2 | The oldest TLS accepted from whoever connects. With `kmipkit.TLS13`, one that offers only TLS 1.2 fails the handshake. From 1.1.0 on. |
| `CipherList`, `CipherSuites` | "": Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is `StatusConfiguration` from `StartCentral`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.1.0 on. |
| `Timeout` | 0: 30 seconds | How long to wait for each read and write, and so for a program's next request. Negative: for ever. From 1.3.0 on, as the three rows below. |
| `AcceptTimeout` | 0: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `MaxMessageSize` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `MaxDepth` | 0: 64 | The deepest nesting accepted, at most 128. |
| `MaxConnectionsPerClient` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `CRLFile`, `CRLFiles`, `CRLPEM` | none: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `ServerNames` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `AllowCommonName` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `MaxMessageItems` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `MessageTimeout` | 0: 120 seconds, or `Timeout` if that is longer or for ever | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `Timeout` (from 1.3.0 on). From 1.1.0 on. |

The defaults have names, from 1.6.0 on. Those of a central server: `DefaultEvery`, `DefaultPing`,
`DefaultHandshakes`, `DefaultHandshakesPerAddress`, `DefaultHandshakeTimeout`,
`DefaultMaxConnections`, `DefaultMaxConnectionsPerClient`, `DefaultMaxMessageSize`, `ClientsFile`,
`StateFolder` and `StatusFile`. Those of a store: `DefaultReconnectShortest`,
`DefaultReconnectLongest` and `ShortestInterval`, the last one for both.

A central server and a program of the same process that listens to it
([`examples/central`](../../bindings/go-agility/examples/central/main.go)):

<!-- go-example: bindings/go-agility/examples/central/main.go#server -->
```go
// 1. The central server: its certificate, the authority the programs'
//    certificates are signed by, and its folder. Port 0 is any free port.
central, err := agility.StartCentral(&agility.CentralOptions{
	Folder:          folder,
	CertificateFile: common.Required("CENTRAL_CERT"),
	KeyFile:         common.Required("CENTRAL_KEY"),
	CAFile:          common.Required("KMIP_CA"),
	Address:         "127.0.0.1:0",
})
if err != nil {
	return err
}
defer central.Close()
// 2. The program: a store of the central server, which reads each
//    policy from it and listens to what it pushes, on a connection of
//    its own.
source, err := agility.SourceCentral(agility.Connection{
	Host:            "localhost",
	Port:            central.Port(),
	CAFile:          common.Required("KMIP_CA"),
	CertificateFile: common.Required("KMIP_CERT"),
	KeyFile:         common.Required("KMIP_KEY"),
})
if err != nil {
	return err
}
store, err := agility.NewStore(source, nil)
if err != nil {
	return err
}
defer store.Close()
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
client, err := kmipkit.Connect(common.Options(guard.Hook()))
if err != nil {
	return err
}
defer client.Close()
fmt.Println("the central server listens on", central.Address())
```

A new version, pushed. `common.Write` puts it
[whole](../agility/central-server.md#writing-policies), from
[`common.go`](../../bindings/go-agility/examples/internal/common/common.go):

<!-- go-example: bindings/go-agility/examples/central/main.go#push -->
```go
// 3. Whoever administers the policies writes a new version, which also
//    refuses ChaCha20, in the server's folder. The server reads it
//    within a second and pushes it; here it is asked to now.
text, err := os.ReadFile(filepath.Join(folder, "payments.yaml"))
if err != nil {
	return err
}
next := strings.Replace(string(text), "serial: 1", "serial: 2", 1)
next = strings.Replace(next, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
if err := common.Write(folder, "payments.yaml", next); err != nil {
	return err
}
pushed, err := central.Refresh()
if err != nil {
	return err
}
fmt.Printf("the server pushed %d new version(s)\n", len(pushed))
// The program takes it as it arrives; a refresh makes sure it has.
if _, err := store.Refresh(); err != nil {
	return err
}
```

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`examples/policy_targeting`](../../bindings/go-agility/examples/policy_targeting/main.go))
writes the assignments:

<!-- go-example: bindings/go-agility/examples/policy_targeting/main.go#assign -->
```go
// assign writes the assignments: the programs whose Common Name starts with
// pay- are given pay; every other program, others. The first line that
// matches decides.
func assign(folder, pay, others string) error {
	return common.Write(folder, "clients.yaml", fmt.Sprintf(`format: 1
clients:
  - cn: pay-*
    policies: [%s]
  - cn: "*"
    policies: [%s]
`, pay, others))
}
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- go-example: bindings/go-agility/examples/policy_targeting/main.go#targeting -->
```go
// The program: its certificate is that of KMIP_CERT, whose Common Name
// does not start with pay-: it is given payments only.
central, err := common.Central(folder)
if err != nil {
	return err
}
defer central.Close()
store, err := common.CentralStore(central)
if err != nil {
	return err
}
defer store.Close()
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
changes := make(chan agility.Change, 16)
if err := store.OnChange(func(change agility.Change) { changes <- change }); err != nil {
	return err
}
if err := given(guard); err != nil {
	return err
}
if err := common.WaitListening(central); err != nil {
	return err
}

// Every program is given orders too: the server sends it.
if err := assign(folder, "payments, orders", "payments, orders"); err != nil {
	return err
}
if err := told(changes, agility.ChangeApplied); err != nil {
	return err
}
if err := given(guard); err != nil {
	return err
}

// And then no longer: the server tells the program, which reads its set
// again, and stops applying it.
if err := assign(folder, "payments, orders", "payments"); err != nil {
	return err
}
if err := told(changes, agility.ChangeWithdrawn); err != nil {
	return err
}
return given(guard)
```

What it prints:

```text
given: ["payments"]
the store: "orders" applied: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: ["orders" "payments"]
the store: "orders" withdrawn: no longer given; no longer applied
given: ["payments"]
```

The variables are those of the example above. The folder of the server is one
of its own, removed at the end.

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`agility.Deprecate` writes a new version of the policy's file, with
`deprecated: true` and its serial raised by one; its rules and recipes stay in
it, and `agility.Restore` takes it back. The command `kmipkit-agility-server
deprecate` [does the same](../agility/central-server.md). A program that
listens stops applying the policy, and the server's status says so
([`examples/policy_deprecate`](../../bindings/go-agility/examples/policy_deprecate/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_deprecate/main.go#deprecate -->
```go
// Deprecated: a new version of the file, serial raised, with deprecated:
// true; its rules and recipes stay in it.
path, err := agility.Deprecate(folder, "payments", nil)
if err != nil {
	return err
}
fmt.Println(path + ": deprecated")
if err := told(changes, agility.ChangeDeprecated); err != nil {
	return err
}
_, err = makeKey(ctx, client, guard)
if err == nil {
	return errors.New("a recipe of a deprecated policy was used")
}
var refused *agility.Error
if !errors.As(err, &refused) || refused.Kind != agility.StatusRefused {
	return err
}
fmt.Println("refused:", refused.Message)
// Where the program stands, once its answer is there.
time.Sleep(500 * time.Millisecond)
status, err := central.Status()
if err != nil {
	return err
}
fmt.Print("what the server knows:\n", status)

// Restored: the next version, as it was.
if _, err := agility.Restore(folder, "payments", nil); err != nil {
	return err
}
if err := told(changes, agility.ChangeApplied); err != nil {
	return err
}
if key, err = makeKey(ctx, client, guard); err != nil {
	return err
}
fmt.Println("made", key, "again")
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
/tmp/kmipkit-example-deprecate1893047611/payments.yaml: deprecated
the store: "payments" deprecated
refused: KMIPKit: the request was refused before it was sent: the recipe "payments-dek" is of the policy "payments", which is deprecated: it is no longer applied
what the server knows:
...
the store: "payments" applied
made fake-2 again
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.Check(ctx, client)` | Checks the server of `client`. Returns a `*KMSReport`. The *Query* passes the client's hook, as any other request. If it fails, the client's own error; if its answer cannot be read, an `*Error`. |
| `policy.CheckAsync(ctx, pool)` | The same over an `AsyncPool`. From 1.3.0 on. |
| `policy.CheckAnswer(answer, version)` | The same report from the answer to a *Query* of `agility.CheckAsks()` that the program sent itself: nothing is sent. `answer` is its payload, as `SendRaw` gives it, and `version` the version of KMIP it was asked over. An `*Error` if it cannot be read. From 1.2.0 on. |
| `store.CheckWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.Check(policy, cn, atMost)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `atMost` (an hour at most; 0 does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `StatusInvalidPolicy` if the text `policy` is not valid. |
| `CheckWithServer(state, policy, cn, atMost)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `StatusFailed`, and why, if the policy is not valid or no server answers. |
| `KMSReport` | What the server says it is (`VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion`, "" for what it does not say), the `Version` of KMIP, `Measured` (`MeasuredOn`: the `Product` and the `Version` whose verification it was compared with, or nil) and `Recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `Recipe` (its name), `Can` (`CapabilityYes`, `CapabilityNo` or `CapabilityUnknown`; an answer of a later library is `CapabilityUnknown`) and `Why`. |
| `CheckAnswer` | `CN`, `Connection` (its number in the server's status, or 0), `Outcome` and `HasTrouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `CheckState`, `KMSCheck` | `State` (`CheckDone`, `CheckNoConnections`, `CheckInvalid`, `CheckUnsupported`, `CheckNotConnected`, `CheckNoAnswer`, `CheckFailed`; `CheckOther`, one of a later library), `Connections` (with `CheckDone`, a `KMSCheck` for each: its `Name`, and its `Report` or the `Failure` that says why there is none) and `Why` (with `CheckInvalid` and `CheckFailed`). |

The names, `Why` and the `Failure` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does with `%q`.
The `Failure` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `Can`
the server does not know is `CapabilityUnknown`, a state `CheckFailed`, and
a report it cannot read a `Failure` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`examples/policy_check`](../../bindings/go-agility/examples/policy_check/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_check/main.go#alone -->
```go
client, err := kmipkit.Connect(options)
if err != nil {
	return err
}
defer client.Close()
policy, err := agility.PolicyFromYAML(next)
if err != nil {
	return err
}
defer policy.Close()
report, err := policy.Check(ctx, client)
if err != nil {
	return err
}
show("", report)
```

and the server:

<!-- go-example: bindings/go-agility/examples/policy_check/main.go#ask -->
```go
// The program says which of its KMSs may be checked: here two names for
// one KMS.
for _, name := range []string{"main", "backup"} {
	if err := store.CheckWith(name, kms); err != nil {
		return err
	}
}
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
// The server asks every program, for 30 seconds at most. Just started,
// the program may not listen yet: asked again, for 10 seconds.
for range 100 {
	answers, err := central.Check(next, "*", 30*time.Second)
	if err != nil {
		return err
	}
	if len(answers) == 0 || answers[0].Outcome.State == agility.CheckNotConnected {
		time.Sleep(100 * time.Millisecond)
		continue
	}
	for _, answer := range answers {
		fmt.Printf("%q: %s\n", answer.CN, answer.Outcome.State)
		for _, checked := range answer.Outcome.Connections {
			if checked.Report == nil {
				fmt.Printf("  %q: not checked: %q\n", checked.Name, checked.Failure)
				continue
			}
			fmt.Printf("  %q: KMIP %s\n", checked.Name, checked.Report.Version)
			show("    ", checked.Report)
		}
	}
	return nil
}
```

The `JSON` of a `KMSReport`, of a `CheckAnswer` and of a `ClientReport` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

## Running the examples

From `bindings/go-agility`, after `make`, against any KMS named as for the
core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`, `KMIP_CERT`,
`KMIP_KEY`):

```sh
export PKG_CONFIG_PATH=$PWD/../go/.pkgconfig
go run ./examples/policy ../../docs/agility/samples/payments.yaml
```

`examples/central`, `examples/policy_check`, `examples/policy_targeting` and
`examples/policy_deprecate` also need `CENTRAL_CERT` and `CENTRAL_KEY`, the
central server's certificate for `localhost` and its key, signed by the
authority of `KMIP_CA`; the first two, the server's folder as their argument.

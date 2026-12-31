# Crypto-agility in Python

The package `kmipkit-agility` (module `kmipkit_agility`) brings
[crypto-agility](../agility.md) to Python: policies kept outside the
program, applied to every request of a client, keys made by recipe, and
policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it does not load it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), through `ctypes`, next to the core's
`kmipkit_c`, as `kmipkit` runs on `kmipkit_c`: the two libraries pass each
other only messages, in TTLV, and what the policies say of them.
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
pip install kmipkit-agility
```

It is on PyPI from 1.0.0 on, and brings `kmipkit`. There is a wheel for each
platform of the core's ([which](install.md#wheels)), with `kmipkit_agility_c`
inside it, in `kmipkit_agility/_lib/`, and OpenSSL built into that: nothing
else to install. Elsewhere pip takes the sdist, and the library is built as
below.

## Building and running

From the root of the repository (Rust, Python 3.10 or later):

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
pip install -e bindings/python -e bindings/python-agility
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so
```

Install both packages from the same checkout: what is not released yet of
this one may use what is not released yet of `kmipkit`.

`KMIPKIT_AGILITY_LIBRARY` names the file of `kmipkit_agility_c`, as
`KMIPKIT_LIBRARY` names the core's ([installation](install.md));
`kmipkit_agility.load_library(path)`, called first, does the same. Without
either, it is the one inside the package, if the package came as a wheel;
then one installed on the system, where the core's is looked for.

## The pieces

| Name | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.from_yaml(text)`, `from_file(path)`, `from_signed_yaml(text, keys)`; its `name`, `version`, `serial`, `deprecated` and `recipes`. `recipe(name)` is what a recipe says, a `Recipe` (None if the policy has no such recipe): `makes`, the request that makes the key, and `rotate_every`, a `timedelta` (one that does not fit in it is `INVALID_POLICY`). `under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.4.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`; `sign_with(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or None for a key that signs the text itself, from 1.4.0 on), and a public key signed policies are checked with; both from PEM (`bytes`, or a `bytearray` the program wipes after), of any algorithm. |
| `Guard` | Policies applied to every request: `Guard(policy, mode)` or `store.guard(mode)`; `hook` for the client, `create_key`, `key_request`, [`key`, `rotate`, `rotate_if_due`, `inventory`](#keys-by-name-rotation-and-the-inventory), `on_finding`, `set_policy`, `mode`, `tag`, `policies()`, and `decide(message)`, which says what the policies do with a message (an `Item`) and is what `hook` gives the client. Its methods may be called from any thread. |
| `Mode` | `OFF`, `WARN` (only report), `ENFORCE`. A guard always asks for it: there is no mode by default. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `APPLICATION_SPECIFIC_INFORMATION` (the default), `VENDOR_ATTRIBUTE`, `DESCRIPTION`, `OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)). |
| `Finding` | What a rule did or found: the policy, the rule, its kind (a `FindingKind`: `REFUSED`, `WARNED`, `FILLED`, `UNAVAILABLE`, `NOT_MARKED`: the program wrote the attribute the mark goes in, and the object was sent unmarked; a plain number for a kind of a later library), the operation, a message, and whether it was applied. |
| `Created` | The key `create_key` made; `key_request` gives the request it sends (a core `CreateRequest` or `CreateKeyPairRequest`), to send another way. Each identifier that these results have (also those below) is the text or, if a server of KMIP 3.0 names its keys with a *Reference*, an `Id.reference` (from 1.5.0 on). A request takes it as it is; `str(identifier)` is for a person to read. |
| `Rotated`, `Inventory` | What a [rotation](#keys-by-name-rotation-and-the-inventory) did, and the keys a client sees, also [without policies](#what-is-in-the-kms-without-policies) (from 1.4.0 on). |
| `certificates`, `renew_certificate` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal) (from 1.3.0 on). |
| `Source`, `Connection`, `Store`, `Change` (its `ChangeKind`), `Stored`, `Unavailable` | Policies kept outside the program, kept up to date. |
| `CentralServer`, `ClientReport`, `Delivery`, `DeliveryAnswer`, `validate`, `deprecate`, `restore`, `check_with_server` | The central server, and its commands. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `load_profile(path)`, `load_profile_text(text)` | Load a [server profile](../profiles/format.md) into the agility library, for `profile` of `Connection`. From 1.6.0 on one loaded with the core's `Profile.load` is there too, and needs no call of this. |
| `AgilityError` | What went wrong: its `status` (`CONFIGURATION`, `INVALID_POLICY`, `IO`, `SIGNATURE`, `UNAVAILABLE`, `FAILED`, `REFUSED`, `INVALID_ARGUMENT`, `INVALID_REQUEST`, `INTERNAL`, [those of a rotation](#keys-by-name-rotation-and-the-inventory), [those of a migration](#migration-re-encryption-and-two-signatures)), and for a policy that cannot be read, its `line`, `column` and `key`. What the server or the connection says is the core's `KmipError`. |

Each object that holds something of the library (`Policy`, `Guard`,
`Store`...) is a context manager: close it when done (`close()` or the end
of a `with`), or it is freed once it is no longer reachable. `close()` may
be called from any thread, also by several at once, and waits for the calls
in progress on the same object; from inside the own listener of a guard it is an
`AgilityError` of status `INVALID_ARGUMENT`, and closes nothing. A closed guard refuses every
request. A guard of a store keeps the store alive, so that it keeps
following it; a store whose listener refers to it, not closed, lasts until
Python's garbage collector finds them.

What C cannot be given is refused before anything is called, with a
`ValueError`: a text with a zero byte (C would cut it short there), a port
out of 0-65535, a negative cap of `CentralServer`, a negative duration or wait, a `Connection` whose
`certificate_file` or `key_file` is None, a mode or a tag that is not a number of 32
bits. An object of another class (a `Source` for a `Policy`) is a
`TypeError`, and so is an option that is not a boolean. A verdict, or a kind of key request, of
a later library that this package does not know is a refusal
(`AgilityError` of status `INTERNAL` for the key request), never a request
sent as written.

## Making keys by recipe, and a refusal

The examples of this page are parts of the programs of
[`bindings/python-agility/examples`](../../bindings/python-agility/examples).
What a part uses and does not make (`options`, `unique_name`, `symmetric_key`,
`retire`, `central_server`...) is in their
[`_common.py`](../../bindings/python-agility/examples/_common.py) or in the rest
of the program.

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `Refused`
([`policy.py`](../../bindings/python-agility/examples/policy.py)):

<!-- python-example: bindings/python-agility/examples/policy.py#guard -->
```python
path = sys.argv[1] if len(sys.argv) > 1 else "docs/agility/samples/payments.yaml"
with (
    Policy.from_file(path) as policy,
    Guard(policy, Mode.ENFORCE) as guard,
    # The guard is the hook of the client: every request goes through it.
    Client(options(guard.hook)) as client,
):
    return example(client, guard)
```

<!-- python-example: bindings/python-agility/examples/policy.py#example -->
```python
def example(client: Client, guard: Guard) -> int:
    # 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    #    encrypt and decrypt. The program names no algorithm.
    key = guard.create_key(client, "payments-dek", unique_name("dek"))
    print(f"made {key.unique_identifier} as the recipe payments-dek says")
    try:
        # 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        made = client.send(symmetric_key(CryptographicAlgorithm.DES, 64)).unique_identifier
        print("the policy did not refuse a DES key", file=sys.stderr)
        retire(client, made)
        return 1
    except Refused as refused:
        print(f"refused, as the policy says: {refused.message}")
        return 0
    finally:
        retire(client, key.unique_identifier)
```

The public key of a pair is named as the private one, with `PUBLIC_SUFFIX`
(`-public`) at the end.

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityError` of status `REFUSED`, before anything is sent. To send the
request another way (in a batch, through a pool), `key_request` gives it:

```python
request = guard.key_request("payments-dek", "orders", client.version)
client.send(request)
```

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

| Item | What it is |
|---|---|
| `guard.key(client, name)` | The identifier of the *Active* key named `name`. |
| `guard.key_or_create(client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `create_key`. A `KeyInUse`: `key`, `created` (whether this call made it) and `left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.rotate(client, recipe, name, offset=None)` | Gives it new material. `offset` is the seconds until the new key is *Active*. Returns a `Rotated`. |
| `guard.rotate_if_due(client, recipe, name, offset=None)` | The same if the key is older than the `rotate_every` of its recipe; if not, None. |
| `guard.inventory(client, page_size=500, *, time_limit=None)` | Every key the client sees: an `Inventory`. `page_size` is the *Maximum Items* of each *Locate*. `time_limit`, from 1.6.0 on, is how long it may take in all, a `timedelta` ([how long it may take](../agility.md#the-inventory)): an hour with None, and with zero; negative, for as long as it takes. |
| `Rotated` | `created` and `replaced`, a `Created` each; `state`, `public_state`, `replaced_state` and `replaced_public_state`, read afterwards (None if one could not be read, or there is no public key); and `problems`. |
| `RotationProblem`, `RotationProblemKind` | The `message`, with the identifier of the key, and the `kind`: `NAME_NOT_MOVED`, `NOT_ACTIVE`, `DATES`, `REPLACED_NOT_ACTIVE`, `NOT_MARKED`, `UNREAD`, `NOT_AS_RECIPE` ([what to do with each](../agility.md#rotating-a-key)); `OTHER`, one of a later library. |
| `Inventory`, `InventoryKey` | The `keys`, and whether they are `complete`; `csv()` and `cbom()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory); from 1.2.0 on): the `keys` there are when they are called, so `dataclasses.replace(inventory, keys=[...])` writes only some, or as the program changed them (from 1.4.0 on; before, what the server had said). Of each: `unique_identifier`, `object_type`, `names`, `state`, `algorithm`, `length`, `quantum_safe` (whether it resists a quantum computer; None if it is not known; from 1.2.0 on), `made_under`, `policies` and `recipe` (those its mark names), `today`, `due` (None if it is not known) and `error`, why it could not be read. |
| `MadeUnder` | `IN_FORCE`, `OTHER`, `UNMARKED`, `UNKNOWN`; `NOT_ASKED`, [without policies](#what-is-in-the-kms-without-policies). |
| `RulesToday`, `Rules` | Whether the rules would allow the key today: `rules` (`ALLOWED`, `REFUSED`, `UNKNOWN`; `NOT_ASKED`, [without policies](#what-is-in-the-kms-without-policies)), the `policy` and the `rule` that refuse it, and `why`. |
| `MarkedPolicy` | The `name`, `version` and `serial` of a policy in a mark. |

What fails is an `AgilityError` whose `status` is `NOT_FOUND` (no *Active* key
has the name; if a *Pre-Active* one has, the message has its identifier),
`SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN` (the server did not say something
that has to be known), `EXPIRED` (the new key could not protect data) or
`REFUSED` (no policy in force has the recipe); or what the request raised, as
it is: the core's `KmipError` or `Refused`.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation does not raise, whatever
the requests that follow do: look at `problems`. Only what a signal raises,
as Ctrl+C does, is always raised: once the request under way is answered or
fails, so within the [timeouts](settings.md#timeouts) of the client, however
many times it is pressed. Nothing is sent after it. If the server had made
the new key, the attribute `rotated` of the exception has the `Rotated`; if
it was the *Re-key* that failed, that error is its `__cause__`.

While they run, the handler of each signal runs as ever, and only what it
raises waits.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does with `!r`
([`policy_rotate.py`](../../bindings/python-agility/examples/policy_rotate.py)):

<!-- python-example: bindings/python-agility/examples/policy_rotate.py#rotate -->
```python
# A key is made Pre-Active: the program activates it, once.
mine.append(guard.create_key(client, "orders-dek", name).unique_identifier)
client.activate(mine[0])

# The key in use, by its name. What is kept is the identifier of the key
# with the data, not the name: the name will lead to another key.
key = guard.key(client, name)
order = b"order 1: 3 pens"
gcm = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    cryptographic_algorithm=CryptographicAlgorithm.AES,
).to_item()
# To encrypt, the server makes the IV, and returns it.
gcm_random_iv = CryptographicParameters(
    block_cipher_mode=BlockCipherMode.GCM,
    iv_length=96,  # in bits
    tag_length=16,  # in bytes: GCM needs both
    cryptographic_algorithm=CryptographicAlgorithm.AES,
    random_iv=True,
).to_item()
encrypted = client.encrypt(key, order, cryptographic_parameters=gcm_random_iv)

# Just made, it is not due: nothing happens.
due = guard.rotate_if_due(client, "orders-dek", name)
print(f"rotated because it was due: {due is not None}")
if due is not None:
    mine.append(due.created.unique_identifier)

# New material now, whatever its age.
rotated = guard.rotate(client, "orders-dek", name)
mine.append(rotated.created.unique_identifier)
print(
    f"rotated: the new key is {shown(rotated.state)}, "
    f"the old one {shown(rotated.replaced_state)}"
)
# The new key was made all the same: whether the program can go on with
# it depends on the kind of each problem. !r escapes the server's text.
for problem in rotated.problems:
    print(f"problem: {problem.kind.value}: {problem.message!r}")
in_use = guard.key(client, name) == rotated.created.unique_identifier
print(f"the name leads to the new key: {in_use}")

# With the identifier kept, what the old key encrypted is still read.
read = client.decrypt(
    key,
    encrypted.data,
    cryptographic_parameters=gcm,
    iv_counter_nonce=encrypted.iv_counter_nonce,
    authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
)
print(f"the old order is read: {read.data == order}")
```

The inventory:

<!-- python-example: bindings/python-agility/examples/policy_rotate.py#inventory -->
```python
# Every key this client can see; shown, only those of this example.
inventory = guard.inventory(client)
print(f"every page was read: {inventory.complete}")
for found in inventory.keys:
    if found.unique_identifier not in mine:
        continue
    today = found.today
    rules = "allowed today" if today.rules is Rules.ALLOWED else f"{today.rule}: {today.why!r}"
    print(
        f"{'the new key' if found.names else 'the old key'}, {shown(found.state)}: "
        f"made under {found.made_under.value!r}, {rules}, due: {found.due}"
    )
# The same inventory as a CycloneDX CBOM, for tools that read one.
cyclonedx_16 = '"specVersion": "1.6"' in inventory.cbom()
print(f"the CBOM is CycloneDX 1.6: {cyclonedx_16}")
```

What it prints against Eviden KMS (formerly Cosmian KMS) 5.30.0, which deactivates the key it
replaces (the order of the last two lines is the server's):

```text
rotated because it was due: False
rotated: the new key is ACTIVE, the old one DEACTIVATED
the name leads to the new key: True
the old order is read: True
every page was read: True
the new key, ACTIVE: made under 'in force', allowed today, due: False
the old key, DEACTIVATED: made under 'in force', allowed today, due: False
the CBOM is CycloneDX 1.6: True
```

These methods, like `create_key`, take a synchronous `Client`, and wait. A
client lent by a `Pool` is one.

### Without blocking the event loop

From 1.4.0 on, each has its coroutine, with the same name and `_async` at the
end, which takes an `AsyncPool` where the other takes the client, and gives and
raises the same. The hook of the pool sees each request.

| With a `Client` | With an `AsyncPool` |
|---|---|
| `guard.create_key`, `guard.key` | `guard.create_key_async`, `guard.key_async` |
| `guard.rotate`, `guard.rotate_if_due` | `guard.rotate_async`, `guard.rotate_if_due_async` |
| `guard.migrate`, `guard.reencrypt` | `guard.migrate_async`, `guard.reencrypt_async` |
| `guard.plan_migration` | `guard.plan_migration_async` |
| `guard.sign_dual`, `guard.verify_dual` | `guard.sign_dual_async`, `guard.verify_dual_async` |
| `guard.inventory`, [`inventory`](#what-is-in-the-kms-without-policies) | `guard.inventory_async`, `inventory_async` |
| [`certificates`, `renew_certificate`](#certificates-that-expire-and-their-renewal) | `certificates_async`, `renew_certificate_async` |
| [`policy.check`](#whether-a-kms-can-make-the-keys) | `policy.check_async` |

A task of asyncio that is cancelled meanwhile sends nothing more. What only
reads, encrypts, signs or verifies ends at once. `create_key_async`,
`rotate_async`, `rotate_if_due_async`, `migrate_async` and
`renew_certificate_async` end once the request under way is answered or fails,
because its answer may name a new key. If the server had made the
new key, or the new certificate, the `asyncio.CancelledError` has it in its
attribute `rotated`, or `renewed`; of `create_key_async`, in `created`. With `asyncio.timeout` that error is the
`__cause__` of the `TimeoutError`. Do not use `asyncio.wait_for` before Python
3.12: if the program cancels it, it raises an error of its own, without them.
With Python 3.10, who awaits a task that was cancelled gets another
`asyncio.CancelledError`, whose `__context__` is the one with the attribute.

```python
async def rotate_whole(pool: AsyncPool, guard: Guard) -> Rotated:
    try:
        return await guard.rotate_async(pool, "orders-dek", "orders")
    except asyncio.CancelledError as cancelled:
        rotated = getattr(cancelled, "rotated", None)
        if rotated is not None:
            print(f"cancelled, and the new key is {rotated.created.unique_identifier}")
        raise
```

### A request at a time

From 1.6.0 on, each task has another pair, with `_steps` at the end, which takes the version of KMIP in place of the
client and gives a `Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).
It takes what it is given at that moment, and raises what is wrong in it: the guard may be closed after it.

| With a `Client` | A request at a time |
|---|---|
| `guard.key`, `guard.rotate`, `guard.rotate_if_due` | `guard.key_steps`, `guard.rotate_steps`, `guard.rotate_if_due_steps` |
| `guard.inventory`, `guard.migrate`, `guard.reencrypt` | `guard.inventory_steps`, `guard.migrate_steps`, `guard.reencrypt_steps` |
| `guard.plan_migration` | `guard.plan_migration_steps` |
| `guard.sign_dual`, `guard.verify_dual` | `guard.sign_dual_steps`, `guard.verify_dual_steps` |
| `inventory`, `certificates`, `renew_certificate` | `inventory_steps`, `certificates_steps`, `renew_certificate_steps` |

```python
def rotate_slowly(client: Client, guard: Guard) -> Rotated:
    with guard.rotate_steps(client.version, "orders-dek", "orders") as steps:
        while asked := steps.next():
            try:
                steps.answer(client.send_raw(asked[0].request))
            except KmipError as why:
                steps.fail(why)
            time.sleep(1)
        return steps.result()
```

Of these tasks only `reencrypt_steps` gives several `Step` at once. Send them in one batch, in their
order, with `batch.ephemeral` on those that are `ephemeral`, and call `steps.answer` with what
`results.get` gives for each, or `steps.fail` once if the batch fails. `next` raises a `ValueError`, and
changes nothing, if an answer is missing. `close`, or the end of the `with`, stops the task before its end:
`result` then raises an `asyncio.CancelledError`, which has the new key in its attribute `rotated` or
`renewed` if there is one. No event loop is needed.

## Certificates that expire, and their renewal

From 1.3.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `certificates(client, within, page_size=500, *, time_limit=None)` | The certificates the client sees: a `CertificateInventory`. `within` is a `timedelta`; `page_size`, the *Maximum Items* of each *Locate*. `time_limit` is that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). |
| `renew_certificate(client, certificate, *, offset, public_key, certificate_request, attributes)` | Has the server issue it again: a `Renewed`. All that is named may be left out: `offset`, in seconds; `public_key`, that of a new pair of the server; `certificate_request`, a PKCS#10 one, DER or PEM; and the `attributes` of the request. `certificate` and `public_key` may be an `Id.reference`, a *Reference* of KMIP 3.0 (from 1.4.0 on). A new certificate made by a *Certify* is named with `RENEWING_SUFFIX` until it takes the name. |
| `CertificateInventory`, `InventoryCertificate` | The `certificates`, and whether they are `complete`. Of each: `unique_identifier`, `names`, `state`, `subject`, `alternative_names`, `issuer`, `serial_number`, `not_before`, `not_after`, `public_key`, `replaced_by`, `expiring` (None if it is not known) and `error`; from 1.4.0 on, `signature_algorithm` (its name in OpenSSL), `key_algorithm` (that of its public key, its name in KMIP) and `key_length` (of an RSA, a DSA or an EC key). |
| `Renewed` | `created` and `replaced`, an `InventoryCertificate` each, read afterwards; and the `problems`, each a `RotationProblem`. `NOT_AS_REPLACED` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `AgilityError` whose `status` is `NOT_KNOWN` (the certificate or its *State* cannot be read),
`SEVERAL` (it is not known which one renews it) or `REFUSED` (what is asked cannot be done);
or what the request raised, as it is. What Ctrl+C raises once the certificate was made has
the `Renewed` in its attribute `renewed`, as a rotation does. Once there is one
it does not fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `!r` ([`certificate_expiry.py`](../../bindings/python-agility/examples/certificate_expiry.py)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- python-example: bindings/python-agility/examples/certificate_expiry.py#expiring -->
```python
def expiring(client: Client) -> None:
    found = certificates(client, timedelta(days=30))
    if not found.complete:
        print("the server did not give every certificate it says it has")
    for one in found.certificates:
        # !r escapes the server's text.
        if one.expiring is None:
            # Not a no: somebody has to look at it.
            print(f"not known: {one.unique_identifier!r}: {one.error!r}")
        elif one.expiring:
            print(f"expires: {one.unique_identifier!r}, {one.subject!r}, at {one.not_after}")
```

<!-- python-example: bindings/python-agility/examples/certificate_expiry.py#renew -->
```python
def renew(client: Client, identifier: str | Id) -> None:
    # Of a new key: with its public_key, or a certificate_request.
    renewed = renew_certificate(client, identifier)
    print(f"renewed: {renewed.created.unique_identifier!r} replaces {identifier!r}")
    for problem in renewed.problems:
        print(f"look at it before you install it: {problem.kind.value}: {problem.message!r}")
    # The old one is still in the server, and Active: revoke it once the new
    # one is installed everywhere.
```

## What is in the KMS, without policies

From 1.4.0 on. For a program that has no policies and wants to know what is in
the KMS: a client is enough, with no guard. What the CBOM says of a certificate,
and what an inventory without policies leaves out: [the certificates in the
CBOM](../agility.md#the-certificates-in-the-cbom) and [without
policies](../agility.md#without-policies).

| Item | What it is |
|---|---|
| `inventory(client, page_size=500, *, time_limit=None)` | Every key the client sees, compared with nothing: an `Inventory`, as that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `made_under` is `MadeUnder.NOT_ASKED`, `today.rules` is `Rules.NOT_ASKED`, `policies` is empty, and `recipe` and `due` are None. `error` also says which attribute the server gave and cannot be read. |
| `inventory.cbom(certificates)` | The CBOM with the `CertificateInventory` that `certificates` gave, of this inventory or of a guard's. `inventory.cbom()` has the keys only. No request is sent. `ValueError` if your program made one of the two without its `json`. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`kms_cbom.py`](../../bindings/python-agility/examples/kms_cbom.py) prints the
CBOM of a KMS and changes nothing:

<!-- python-example: bindings/python-agility/examples/kms_cbom.py#cbom -->
```python
def cbom(client: Client) -> str:
    keys = inventory(client)
    for key in keys.keys:
        if key.error is not None:
            # !r escapes the server's text.
            print(f"not read: {key.unique_identifier!r}: {key.error!r}", file=sys.stderr)
    # The time is for `expiring`, which a CBOM does not say.
    return keys.cbom(certificates(client, timedelta()))
```

## Migration, re-encryption and two signatures

> [!WARNING]
> **The old key has the data.** Nothing here destroys a key: keep the old one while anything
> is under it, and store what was encrypted again whole before you let go of what it replaces.

What each does, and what to be careful with, in every language:
[another algorithm: migration](../agility.md#another-algorithm-migration).

| Item | What it is |
|---|---|
| `guard.migrate(client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `Rotated`, as a rotation, or None if there was nothing to do. The new key is named with `MIGRATING_SUFFIX` until it gets the name. |
| `guard.migrate(client, recipe, name, trial=False)` | The same, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.plan_migration(client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `MigrationPlan`, with a `PlannedKey` for each key, whose text (`str`) says it all, or None if there is nothing to do. From 2.0.0 on. |
| `guard.reencrypt(client, recipe, name, data, *, cryptographic_parameters=None, through_the_client=False, old_keys=())` | Encrypts under the key in use what an old key encrypted: an `Encrypted`, or None if that key had encrypted it already. The parameters are for the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*); None for the key's own. `old_keys` as below. |
| `guard.sign_dual(client, keys, data)` | Two signatures of `data`, with the keys of two `SignWith`: two `KeySignature`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). |
| `guard.verify_dual(client, data, signatures, *, one_is_enough=False, accept_denied=False, without_private_key=False)` | Returns if the two are what was asked for, and only then, what each is: two `SignatureCheck`. |
| `Encrypted` | All that *Decrypt* needs: `unique_identifier` of the key, `data`, `iv_counter_nonce`, `authenticated_encryption_tag`, `authenticated_encryption_additional_data`, `cryptographic_parameters` (an `Item`) and `reference` (as in `KeySignature`). `Encrypted.of(answer)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference* (from 1.5.0 on). Store all of it, and the old one until then. |
| `OldKey` | What the program knows of an old key, for `old_keys` (from 1.6.0 on): its `unique_identifier`, the `cryptographic_parameters` the data under it has to say, or None, and `reference`. The key and the parameters of the data have to be those of one of them; other data is `REFUSED`, and is not decrypted. Without `old_keys`, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `SignWith` | A `recipe`, a `name`, and `cryptographic_parameters` if needed. |
| `KeySignature` | `public_key`, `signature`, `cryptographic_parameters` and `reference`: whether the public key is a *Reference* of KMIP 3.0, also in what `sign_dual` gives from a server that names its keys so; `False` by default (from 1.4.0 on). Keep it with the rest; in a request of your own, such a key is `Id.reference(public_key)`. |
| `SignatureCheck`, `SignatureState` | The `state` (`VALID`, `INVALID`, `DENIED`, `UNKNOWN`) and, of the last two, `why`. What a later library says and this package does not know is `UNKNOWN`. |

By default each is as safe as it can be. `through_the_client` lets the
plaintext come to this program and go back: it is never given nor logged, and
the memory of the C libraries is wiped, but **Python cannot wipe the `bytes`
it was in**, which stay in the memory of the process until it is used again.
`one_is_enough` accepts one valid signature; `accept_denied`, one whose key or
parameters the policies in force refuse, or when none is in force;
`without_private_key`, one whose private key the server does not say.

They fail as a rotation does, and with four statuses more of `AgilityError`:

| `status` | What it is |
|---|---|
| `UNFINISHED` | Of a migration: there are keys of an earlier one it does not go on with. The attribute `unfinished` is an `Unfinished`: the key `named`, or None; those `replaced`, **which have the data: do not destroy them**; and the new ones, `waiting`. The message says what to do. Of `key_or_create` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PLAINTEXT_NEEDED` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `WRONG_DATA` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `NOT_VERIFIED` | The signatures are not what was asked for. The attribute `checks` is what each is; None if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `INTERRUPTED` | `key_or_create` stopped after its *Create*, which was done or may have been. The attribute `left` is what is in the server, `during` what did not go well, `may_repeat` whether to call again, and `__cause__` the exception of the request. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation, `NOT_LINKED`,
`OTHER_NAMES` and, from 2.0.0 on, `NOT_TRIED` and `WRONG_ANSWER`; both have `NOT_AS_RECIPE`, a new key that is not what was asked for ([what to do with each](../agility.md#replacing-a-key)).
With `NAME_NOT_MOVED` it stopped before its end: call it again. If the request
that makes the key fails without an answer, the server may have made it: the
next call finds it and says so. What a signal raises waits as in a rotation,
and after a migration its attribute `rotated` has the new key. A re-encryption
and a verification change nothing on the server, and end with it.

[`policy_migrate.py`](../../bindings/python-agility/examples/policy_migrate.py)
does it all, in a policy that asks for 256 bits where it asked for 128.

The migration:

<!-- python-example: bindings/python-agility/examples/policy_migrate.py#migrate -->
```python
migrated = guard.migrate(client, "archive-dek", name)
if migrated is not None:
    mine.append(migrated.created.unique_identifier)
    # The new key was made all the same: with a problem that the name did
    # not move, migrate again goes on with it. !r escapes the server's text.
    print(f"migrated, with {len(migrated.problems)} problems")
    for problem in migrated.problems:
        print(f"problem: {problem.kind.value}: {problem.message!r}")
again = guard.migrate(client, "archive-dek", name)
print(f"there is nothing more to migrate: {again is None}")
```

What the old key encrypted, `kept`, under the new one:

<!-- python-example: bindings/python-agility/examples/policy_migrate.py#reencrypt -->
```python
# First without the plaintext leaving the server; if it cannot, this
# program accepts that it comes and goes back.
try:
    moved = guard.reencrypt(
        client, "archive-dek", name, kept, cryptographic_parameters=gcm_random_iv
    )
except AgilityError as why:
    if why.status != PLAINTEXT_NEEDED:
        raise
    print("the server needs the plaintext to come to the program")
    moved = guard.reencrypt(
        client,
        "archive-dek",
        name,
        kept,
        cryptographic_parameters=gcm_random_iv,
        through_the_client=True,
    )
if moved is not None:
    # Here a program stores all of `moved`, and only then drops `kept`.
    read = client.decrypt(
        Id.reference(moved.unique_identifier) if moved.reference else moved.unique_identifier,
        moved.data,
        cryptographic_parameters=gcm,
        iv_counter_nonce=moved.iv_counter_nonce,
        authenticated_encryption_tag=moved.authenticated_encryption_tag,
        authenticated_encryption_additional_data=moved.authenticated_encryption_additional_data,
    )
    print(f"the letter is read with the new key: {read.data == letter}")
```

Two signatures, and whether both are good:

<!-- python-example: bindings/python-agility/examples/policy_migrate.py#sign -->
```python
contract = b"contract 1"
# An RSA key has to be told how it signs; Ed25519 has one way.
pss = CryptographicParameters(
    cryptographic_algorithm=CryptographicAlgorithm.RSA,
    padding_method=PaddingMethod.PSS,
    hashing_algorithm=HashingAlgorithm.SHA_256,
    salt_length=32,  # that of the digest
    mask_generator=MaskGenerator.MGF1,
    mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
).to_item()
keys = (SignWith("archive-rsa", rsa, pss), SignWith("archive-ed25519", ed25519))
signed = guard.sign_dual(client, keys, contract)
# It returns only if both are good.
checks = guard.verify_dual(client, contract, signed)
print(f"the two signatures: {shown(checks)}")
```

One that is not:

<!-- python-example: bindings/python-agility/examples/policy_migrate.py#altered -->
```python
# One that is not right is enough to refuse both, by default.
wrong = bytes([signed[0].signature[0] ^ 1]) + signed[0].signature[1:]
altered = (replace(signed[0], signature=wrong), signed[1])
try:
    guard.verify_dual(client, contract, altered)
except AgilityError as why:
    if why.status != NOT_VERIFIED or why.checks is None:
        raise
    print(f"with one altered, refused: {shown(why.checks)}")
checks = guard.verify_dual(client, contract, altered, one_is_enough=True)
print(f"if one is enough: {shown(checks)}")
```

What it prints against Eviden KMS 5.30.0, which does not keep the plaintext
between two requests of a message:

```text
migrated, with 0 problems
there is nothing more to migrate: True
the server needs the plaintext to come to the program
the letter is read with the new key: True
the two signatures: valid, valid
with one altered, refused: invalid, valid
if one is enough: invalid, valid
```

With an `AsyncPool`, or in a task that may be cancelled, what
[a rotation needs](#keys-by-name-rotation-and-the-inventory) a migration needs
too.

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes
out, and what the policy would refuse is told to a listener. Then it is
enforced (`mode`), and the same request is refused. A policy can also be
replaced while the program runs (`set_policy`), as a store does at each new
version ([`policy_rollout.py`](../../bindings/python-agility/examples/policy_rollout.py)):

<!-- python-example: bindings/python-agility/examples/policy_rollout.py#rollout -->
```python
# 1. Warn mode: the key is made, and the finding says what would be
#    refused.
guard.on_finding(report)
first = short_key(client)
print(f"warn mode: made {first}")
retire(client, first)

# 2. Enforced: the same request is refused, and nothing is sent.
guard.mode = Mode.ENFORCE
try:
    made = short_key(client)
    print("the enforced policy did not refuse a 128-bit key", file=sys.stderr)
    retire(client, made)
    return 1
except Refused as refused:
    print(f"enforced: refused: {refused.message}")

# 3. A new policy, put in force while the program runs: the requests
#    sent from now on follow it.
with Policy.from_yaml(RELAXED) as relaxed:
    guard.set_policy(relaxed)
last = short_key(client)
print(f"policy relaxed: made {last}")
retire(client, last)
return 0
```

The listener, which says of each finding whether it was applied:

<!-- python-example: bindings/python-agility/examples/policy_rollout.py#report -->
```python
def report(finding: Finding) -> None:
    """What the policy found: on the thread that sends the request."""
    kinds: dict[int, str] = {
        FindingKind.REFUSED: "refused",
        FindingKind.WARNED: "warned",
        FindingKind.FILLED: "filled in",
    }
    what = kinds.get(finding.kind, "found")
    applied = "" if finding.enforced else " (would be, once enforced)"
    print(f"policy {finding.policy}, rule {finding.rule}: {what}{applied}: {finding.message}")
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```python
def report(finding: Finding) -> None:
    applied = "" if finding.enforced else " (only reported)"
    print(f"{finding.policy}/{finding.rule}: {finding.message}{applied}", file=sys.stderr)


guard.on_finding(report)
guard.mode = Mode.WARN
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it raises is logged (`kmipkit_agility`), and the request goes on.
`on_finding(None)` stops it: once that
returns, or once the guard is closed, it is called no more. It may use its
guard (a request of its own is decided, and its findings told, on the same
thread), but not change any listener nor close its guard
(`AgilityError` of status `INVALID_ARGUMENT`).

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `TAG_NAMESPACE` ([the
mark](../agility.md#which-policies-each-object-was-made-under)); with
`PolicyTag.VENDOR_ATTRIBUTE`, in the attribute `TAG_ATTRIBUTE` of the vendor
`TAG_VENDOR`. The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`policy_tag.py`](../../bindings/python-agility/examples/policy_tag.py)).
Reading the mark:

<!-- python-example: bindings/python-agility/examples/policy_tag.py#read -->
```python
def mark(client: Client, key: str | Id) -> str | None:
    """The mark of a key, as the server keeps it; None if it has none. A key
    may have several Application Specific Information, each of a namespace:
    the guard's is one."""
    answer = client.get_attributes(key, attribute_references=[Tag.APPLICATION_SPECIFIC_INFORMATION])
    assert answer.attributes is not None
    for information in answer.attributes.get_all(Tag.APPLICATION_SPECIFIC_INFORMATION):
        namespace = information.child(Tag.APPLICATION_NAMESPACE)
        data = information.child(Tag.APPLICATION_DATA)
        if namespace is not None and namespace.get_text() == TAG_NAMESPACE and data is not None:
            return data.get_text()
    return None
```

Looking for it:

<!-- python-example: bindings/python-agility/examples/policy_tag.py#locate -->
```python
# Every key made under the same versions, by recipe.
information = Item.structure(
    Tag.APPLICATION_SPECIFIC_INFORMATION,
    Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
    Item.text(Tag.APPLICATION_DATA, found_mark),
)
located = client.locate(attributes=Attributes().add_item(information))
found = list(located.unique_identifiers or ())
print(f"a Locate by it finds {len(found)} key(s), {key} among them: {key in found}")
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributes.KEEP`), so that another attribute of the answer does
not hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under '{"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}'
a Locate by it finds 1 key(s), fake-1 among them: True
```

## With an asynchronous pool

[`create_key_async`](#without-blocking-the-event-loop) makes a key over an
`AsyncPool`. To send the request itself, or with an older version, the program
asks the guard for it (`key_request`) and awaits the pool's `send`.
The hook is in the options of the pool: every connection asks the same guard,
on the thread of the pool
([`policy_async.py`](../../bindings/python-agility/examples/policy_async.py)):

<!-- python-example: bindings/python-agility/examples/policy_async.py#pool -->
```python
# Every connection the pool opens asks this guard.
with Policy.from_file(SAMPLE) as policy, Guard(policy, Mode.ENFORCE) as guard:
    async with await AsyncPool.connect(options(guard.hook), 2) as pool:
        return await example(pool, guard)
```

<!-- python-example: bindings/python-agility/examples/policy_async.py#create -->
```python
async def create_key(pool: AsyncPool, guard: Guard, recipe: str, name: str) -> str | Id:
    """Makes the key the recipe says, with the request the guard writes: what
    `guard.create_key` does on a client, without blocking."""
    request = guard.key_request(recipe, name, pool.version)
    if not isinstance(request, CreateRequest):
        raise ValueError(f"{recipe} is the recipe of a pair")
    created = await pool.send(request)
    return created.unique_identifier
```

<!-- python-example: bindings/python-agility/examples/policy_async.py#async -->
```python
async def example(pool: AsyncPool, guard: Guard) -> int:
    key = await create_key(pool, guard, "payments-dek", unique_name("async-dek"))
    print(f"made {key} as the recipe payments-dek says")
    try:
        # Another request, on any connection of the pool: the same policy
        # refuses a DES key, and nothing is sent.
        made = await pool.send(symmetric_key(CryptographicAlgorithm.DES, 64))
        print(f"the policy did not refuse {made.unique_identifier}", file=sys.stderr)
        return 1
    except Refused as refused:
        print(f"refused: {refused.message}")
        return 0
    finally:
        reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, None).to_item()
        await pool.retire(key, reason)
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

`Store(source, ...)` takes how as keywords: `every` (a thread of the
store's own; without it, the program calls `refresh()`), `floor`,
`signed_by`, `reconnect=(shortest, longest)` (1 second and 5 minutes by
default), `remember_serials`,
`when_unavailable` (`Unavailable.KEEP_LAST` or `REFUSE`). `store.policies()`
gives a `Stored` for each policy it holds. A `Connection` is
the store's own, apart from the program's clients: `host`, and as keywords
`certificate_file` and `key_file` (required: mutual TLS), `port`, `ca_file`, `version`
(a `kmipkit.constants.Version`), `profile` and `timeout` (30 seconds by default). `profile` is the
product and its version, `("Cosmian KMS", "5.30.0")` (None for the version if
the profile has none), and not a `kmipkit.Profile`.

Every duration of this package is a `timedelta`, here and in a central server;
only the `offset` of a rotation or a renewal is a number of seconds.

Instead of a `Connection`, the `Options` of the core can be given, and
nothing else beside it: the whole of a connection, over HTTPS, in JSON or
XML, with a certificate from memory or in PKCS#12, credentials, a profile.
The store reads the policies with it, and `store.check_with` checks a KMS
with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server
speaks TTLV over TLS only. From 1.4.0 on.

```python
kms = Options(
    host="kms.example.com",
    port=9998,
    https=True,
    encoding=Encoding.JSON,
    ca_file="ca.pem",
    certificate_file="client.pem",
    key_file="client.key",
)
store = Store(Source.kmip(kms, ["payments"]))
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function that returns the `Connection` or the
`Options`. `Source.kmip`, `Source.central` and `store.check_with` take it. The
store calls it for each connection it opens. From 1.5.0 on.

```python
def of_now() -> Options:
    return dataclasses.replace(kms, username="payments", password=vault.read("kms-password"))


store = Store(Source.kmip(of_now, ["payments"]))
```

- **It is not called when the source is made**, but by the first `guard()`,
  and then whenever the store needs another connection. An open one is used
  while it works.
- **The thread** is the one that opens the connection: the program's, or one of
  the library's. Two may call it at once.
- **If it raises**, or gives something else, it is as if the server could not
  be reached: the first `guard()` raises `AgilityError` with `UNAVAILABLE`, and
  later `when_unavailable` says what happens. The text of the exception is in
  that error and in the logs, so it must have no password. A central server is
  never told it.
- **It has to return.** The store waits for it, and so do `refresh()`,
  `close()` and the `check_with` that replaces it. The `timeout` of the
  connection does not count it: give a limit to what it waits for.
- **It cannot use its store**: inside it, `refresh()`, `guard()`, `check_with()`
  and `close()` raise `AgilityError` with `INVALID_ARGUMENT`.
- The copies the library makes of a password are wiped. The text of Python is
  not: it cannot be ([secrets](../secrets.md)).

#### A client of the program

A `Client`, from that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`Client.over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```python
def with_a_trace() -> Client:
    return Client(dataclasses.replace(kms, trace=print))


store = Store(Source.kmip(with_a_trace, ["payments"]))
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client.serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`store.py`](../../bindings/python-agility/examples/store.py)):

<!-- python-example: bindings/python-agility/examples/store.py#store -->
```python
# 1. A store of the folder, and a guard that applies every policy in it.
#    Without every=..., no thread of its own: the program calls refresh.
#    The first guard reads every policy, and fails if one is invalid.
with Store(Source.folder(folder)) as store:
    store.on_change(told)
    with store.guard(Mode.ENFORCE) as guard, Client(options(guard.hook)) as client:
```

<!-- python-example: bindings/python-agility/examples/store.py#told -->
```python
def told(change: Change) -> None:
    """What the store tells: on the thread that read the policy."""
    if change.kind == ChangeKind.APPLIED:
        print(f"the store put a new version of {change.policy} in force")
    else:
        print(f"the store says of {change.policy}: {change.message}")
```

A `Change` has the `policy` (its name; empty for a file of the folder that
does not say it), the `kind` and a `message`. The kind is a `ChangeKind`:
`APPLIED`, `INVALID` (the version in force stays), `UNAVAILABLE`,
`AVAILABLE` (it can be had again, unchanged), `DEPRECATED`, `WITHDRAWN` (the
source no longer gives it, and it is no longer applied) or `KEPT` (the source
no longer gives it, and it stays in force); a plain number for a kind of a
later library. A `Stored` has the `policy` and the `fingerprint` of the text
it was read from.

The listener of `on_change` is called on the thread that read the policy:
the store's, the program's (`refresh`, the first `guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread) and, from 1.5.0 on, close it,
which waits for nothing there, but not change any listener (`INVALID_ARGUMENT`).
Closing the store stops its thread; its guards keep the policies they have.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`policy_from_kmip.py`](../../bindings/python-agility/examples/policy_from_kmip.py)).
The store reads it with a connection of its own (`Source.kmip`), and again
when the program calls `refresh()`, or every so often with `every=` of the
`Store`:

<!-- python-example: bindings/python-agility/examples/policy_from_kmip.py#store -->
```python
def open_store(name: str) -> Store:
    """A store that reads the policy `name` from the server, with a
    connection of its own. Without every=..., the program says when to
    refresh."""
    server = Connection(
        variable("KMIP_HOST") or "localhost",
        port=int(variable("KMIP_PORT") or 5696),
        ca_file=variable("KMIP_CA"),
        certificate_file=required("KMIP_CERT"),
        key_file=required("KMIP_KEY"),
    )
    return Store(Source.kmip(server, [name]))
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- python-example: bindings/python-agility/examples/policy_from_kmip.py#publish -->
```python
def publish(admin: Client, name: str, text: str) -> str | Id:
    """Keeps `text` on the server as an Opaque Object named `name`."""
    policy = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, text.encode()),
    )
    return admin.register(policy, name=name).unique_identifier


def retire_policy(admin: Client, identifier: str | Id, name: str) -> None:
    """Removes the object, once its Get Attributes says it is named `name`:
    never an object of someone else's."""
    answer = admin.get_attributes(identifier, attribute_references=[Tag.NAME])
    if answer.attributes is not None and answer.attributes.name == name:
        retire(admin, identifier)
    else:
        print(f"{identifier} is not named {name!r}: left as it is", file=sys.stderr)
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- python-example: bindings/python-agility/examples/policy_from_kmip.py#replace -->
```python
# The new version, which also refuses ChaCha20. Names are unique on a
# server, so the old object is removed first, then the new one added.
# A refresh in between finds no policy, and keeps the version in force
# (or refuses, with Unavailable.REFUSE) until the next.
second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")
retire_policy(admin, kept.pop(), name)
kept.append(publish(admin, name, second))
for change in store.refresh():
    print(f"the store says of the policy: {ChangeKind(change.kind).name}")
try:
    made = client.send(symmetric_key(CryptographicAlgorithm.CHACHA20, 256))
    print("the new version did not refuse ChaCha20", file=sys.stderr)
    retire(client, made.unique_identifier)
    return 1
except Refused as refused:
    print(f"refused, as the new version says: {refused.message}")
    return 0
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

A store given trusted keys (`signed_by`) takes only policies signed with
one of their private keys, and a new version only if its `serial` is
higher than the one in force
([signed policies](../agility/policy-format.md#signed-policies)).
With None, the default, no signature is asked for; an empty list is a
`ValueError`, as in a central server and in `validate`.
The example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`policy_signed.py`](../../bindings/python-agility/examples/policy_signed.py)):

<!-- python-example: bindings/python-agility/examples/policy_signed.py#signed -->
```python
# 1. The policy, signed: its last line is the signature.
write(folder, signing.sign(first))

# 2. A store that takes only what the trusted key signed.
with (
    Store(Source.folder(folder), signed_by=[trusted]) as store,
    store.guard(Mode.ENFORCE) as guard,
    Client(options(guard.hook)) as client,
):
    key = guard.create_key(client, "payments-dek", unique_name("dek"))
    print(f"made {key.unique_identifier} as the signed recipe says")
    retire(client, key.unique_identifier)

    # 3. Someone changes the file without the private key, to let
    #    128-bit AES keys in: refused, and the signed version stays.
    signed = (folder / "payments.yaml").read_bytes().decode()
    write(folder, signed.replace("at_least: 256", "at_least: 128"))
    changes = store.refresh()
    if [change.kind for change in changes] != [ChangeKind.INVALID]:
        print("an unsigned change was put in force", file=sys.stderr)
        return 1
    print(f"the store says: {changes[0].message}")
    try:
        made = client.send(symmetric_key(CryptographicAlgorithm.AES, 128))
        print("an unsigned change was put in force", file=sys.stderr)
        retire(client, made.unique_identifier)
        return 1
    except Refused:
        print("AES-128 is still refused")

    # 4. A new version, with a higher serial, signed with the private
    #    key: put in force. A signed version is replaced only by a
    #    later one.
    following = first.replace("serial: 1", "serial: 2").replace(
        "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"
    )
    write(folder, signing.sign(following))
    for change in store.refresh():
        print(f"the store says of the new signed version: {ChangeKind(change.kind).name}")

    # 5. The first version again, as whoever took the folder over
    #    would put it back: its signature is good, its serial is not
    #    higher. Refused.
    write(folder, signing.sign(first))
    for change in store.refresh():
        print(f"the store says of the older signed version: {change.message}")
    return 0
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
keeps its serials in a file (`remember_serials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer(folder, certificate_file, key_file, ca_file, ...)`
takes as keywords `address`, `every`, `ping_every`, `signed_by`, `clients`,
`state`, `handshakes`, `handshake_timeout` and `max_connections`, and fails
if the folder or `clients.yaml` cannot be published. `every` (how often it reads
the folder: 1 second by default), `ping_every` (10 seconds) and
`handshake_timeout` (5 seconds) are `timedelta`; `handshakes` is two numbers, the
most at once in all and from one address, `(64, 8)` by default; and
`max_connections` is 2048 by default. Zero is the default of each. It has `address`
and `port`, which a closed one still says, `refresh()` (the names of the policies with a new version),
`policies()` (a `PublishedPolicy` for each it gives, its `name` and the
`unique_identifier` of its version; from 1.4.0 on) and `status()` (the JSON of its `status.json`).
`CentralStatus.of(text)` reads it, or the text of a `status.json`: its `policies`
(a `PolicyStatus` each), its `clients` (a `ClientStatus`, with a `PolicyStanding`
and its `StandingState` for each policy), the `problems`, and `has_trouble`, whether something needs a
person: a problem, a program that no line of `clients.yaml` names (its `line` is
`None`), a policy that a program refused (from 1.5.0 on) or, from 1.6.0 on, a status
`written` over 60 seconds ago: the server writes its file every 10, so it does not run, or
cannot write. `validate`, `deprecate` and
`restore` are its commands, and need no server: `validate(folder,
clients=None, keys=None, state=None)` gives a line for each mistake of the
folder, none if it can be published; `deprecate(folder, name, signing=None)`
and `restore` give the file they wrote, signed again with `signing` if the
policy is signed.

`central.clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `number`, `identity` (the subject of its
certificate), `address` (from where it connected), `connected`, `listening`,
`policies` (None if no line of `clients.yaml` matches it) and `deliveries`. A
`Delivery` is the last version of a policy sent to it: `policy`, `object` (its
*Unique Identifier*), `answer` (a `DeliveryAnswer`: `APPLIED`, `REFUSED`, `FAILED` or `KEPT`; `OTHER`, one of a later library) and `why`.
From 1.4.0 on. `identity` and `why`, here and in the status, are text that a program
chose: take it as untrusted, and escape it (`!r`) before a terminal or a log
sees it.

The certificate of the server is given in one of three ways; the authorities of
the clients, in one of two or in both:

| Arguments | What they are |
|---|---|
| `certificate_file`, `key_file` | The certificate, and the chain after it, and its key: PEM files. |
| `certificate_pem`, `key_pem` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.4.0 on, as the rows below. |
| `pkcs12`, `pkcs12_password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (None: an empty one). |
| `key_passphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `ca_file`, `ca_files`, `ca_pem` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

Four more options are those of [a listener](server-requests.md): which
TLS it accepts (unset, TLS 1.2 or later with the default cipher suites),
and how long a whole message may take:

| Keyword | Default | What it does |
|---|---|---|
| `minimum_tls_version` | `0`: TLS 1.2 | The oldest TLS accepted from whoever connects. With `kmipkit.constants.TlsVersion.TLS_1_3`, one that offers only TLS 1.2 fails the handshake. From 1.2.0 on. |
| `cipher_list`, `cipher_suites` | unset: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is an `AgilityError` with `CONFIGURATION`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `timeout` | unset: 30 seconds | A `timedelta`: how long to wait for each read and write, and so for a program's next request. Negative: for ever. From 1.4.0 on, as the three rows below. |
| `accept_timeout` | unset: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `max_message_size` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `max_depth` | 0: 64 | The deepest nesting accepted, at most 128. |
| `max_connections_per_client` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `crl_file`, `crl_files`, `crl_pem` | None: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `server_names` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `allow_common_name` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `max_message_items` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `message_timeout` | unset: 120 seconds, or `timeout` if that is longer or for ever | A `timedelta`: how long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `timeout` (from 1.4.0 on). From 1.2.0 on. |

The defaults have names, from 1.6.0 on. Those of a central server: `DEFAULT_EVERY`, `DEFAULT_PING`,
`DEFAULT_HANDSHAKES`, `DEFAULT_HANDSHAKES_PER_ADDRESS`, `DEFAULT_HANDSHAKE_TIMEOUT`,
`DEFAULT_MAX_CONNECTIONS`, `DEFAULT_MAX_CONNECTIONS_PER_CLIENT`, `DEFAULT_MAX_MESSAGE_SIZE`,
`CLIENTS_FILE`, `STATE_FOLDER` and `STATUS_FILE`. Those of a store: `DEFAULT_RECONNECT` and
`SHORTEST_INTERVAL`, the last one for both.

A central server and a program of the same process that listens to it
([`central.py`](../../bindings/python-agility/examples/central.py)):

<!-- python-example: bindings/python-agility/examples/central.py#server -->
```python
# 1. The central server: its certificate, the authority the programs'
#    certificates are signed by, and its folder. Port 0 is any free port.
with (
    CentralServer(
        folder,
        required("CENTRAL_CERT"),
        required("CENTRAL_KEY"),
        required("KMIP_CA"),
        address="127.0.0.1:0",
    ) as central,
    # 2. The program: a store of the central server, which reads each
    #    policy from it and listens to what it pushes, on a connection of
    #    its own.
    Store(
        Source.central(
            Connection(
                "localhost",
                port=central.port,
                ca_file=required("KMIP_CA"),
                certificate_file=required("KMIP_CERT"),
                key_file=required("KMIP_KEY"),
            )
        )
    ) as store,
    store.guard(Mode.ENFORCE) as guard,
    Client(options(guard.hook)) as client,
):
    print(f"the central server listens on {central.address}")
```

A new version, pushed. `write` puts it [whole](../agility/central-server.md#writing-policies), from
[`_common.py`](../../bindings/python-agility/examples/_common.py):

<!-- python-example: bindings/python-agility/examples/central.py#push -->
```python
# 3. Whoever administers the policies writes a new version, which
#    also refuses ChaCha20, in the server's folder. The server reads
#    it within a second and pushes it; here it is asked to now.
following = (
    (folder / "payments.yaml")
    .read_text()
    .replace("serial: 1", "serial: 2")
    .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")
)
write(folder, following)
print(f"the server pushed {len(central.refresh())} new version(s)")
# The program takes it as it arrives; a refresh makes sure it has.
store.refresh()
```

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`policy_targeting.py`](../../bindings/python-agility/examples/policy_targeting.py))
writes the assignments:

<!-- python-example: bindings/python-agility/examples/policy_targeting.py#assign -->
```python
def assign(folder: Path, pay: str, others: str) -> None:
    """The assignments: the programs whose Common Name starts with `pay-` are
    given `pay`; every other program, `others`. The first line that matches
    decides."""
    text = f"""format: 1
clients:
  - cn: pay-*
    policies: [{pay}]
  - cn: "*"
    policies: [{others}]
"""
    write(folder, text, "clients.yaml")
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- python-example: bindings/python-agility/examples/policy_targeting.py#targeting -->
```python
# The program: its certificate is that of KMIP_CERT, whose Common Name
# does not start with pay-: it is given payments only.
changes: Queue[Change] = Queue()
with (
    central_server(folder) as central,
    Store(central_source(central)) as store,
    store.guard(Mode.ENFORCE) as guard,
):
    store.on_change(changes.put)
    given(guard)
    wait_listening(central)

    # Every program is given orders too: the server sends it.
    assign(folder, "payments, orders", "payments, orders")
    told(expect(changes, ChangeKind.APPLIED))
    given(guard)

    # And then no longer: the server tells the program, which reads its
    # set again, and stops applying it.
    assign(folder, "payments, orders", "payments")
    told(expect(changes, ChangeKind.WITHDRAWN))
    given(guard)
```

What it prints:

```text
given: ['payments']
the store: orders APPLIED: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: ['orders', 'payments']
the store: orders WITHDRAWN: no longer given; no longer applied
given: ['payments']
```

The variables are those of the example above. The folder of the server is one
of its own, removed at the end.

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`deprecate` writes a new version of the policy's file, with `deprecated: true`
and its serial raised by one; its rules and recipes stay in it, and `restore`
takes it back. The command `kmipkit-agility-server deprecate` [does the
same](../agility/central-server.md). A program that listens stops applying the
policy, and the server's status says so
([`policy_deprecate.py`](../../bindings/python-agility/examples/policy_deprecate.py)):

<!-- python-example: bindings/python-agility/examples/policy_deprecate.py#deprecate -->
```python
# Deprecated: a new version of the file, serial raised, with
# deprecated: true; its rules and recipes stay in it.
print(f"{deprecate(folder, 'payments')}: deprecated")
told(expect(changes, ChangeKind.DEPRECATED))
try:
    make(client, guard)
    print("a recipe of a deprecated policy was used", file=sys.stderr)
    return 1
except AgilityError as refused:
    if refused.status != REFUSED:
        raise
    print(f"refused: {refused}")
# Where the program stands, once its answer is there.
time.sleep(0.5)
print("what the server knows:")
print(central.status(), end="")

# Restored: the next version, as it was.
restore(folder, "payments")
told(expect(changes, ChangeKind.APPLIED))
print(f"made {make(client, guard)} again")
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
/tmp/kmipkit-example-deprecatep3ca8eqt/payments.yaml: deprecated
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
| `policy.check(client)` | Checks the server of `client`. Returns a `KmsReport`. The *Query* passes the client's hook, as any other request. If it fails, the client's own exception; if its answer cannot be read, `AgilityError`. |
| `await policy.check_async(pool)` | The same over an `AsyncPool`. From 1.4.0 on. |
| `policy.check_answer(answer, version)` | The same report from the answer to a *Query* of `Policy.CHECK_ASKS` that the program sent itself: nothing is sent. `answer` is its payload, as `send_raw` gives it, and `version` the version of KMIP it was asked over. An `AgilityError` if it cannot be read. From 1.3.0 on. |
| `store.check_with(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait`, a `timedelta` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `INVALID_POLICY` if the text `policy` is not valid. |
| `check_with_server(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `FAILED`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendor_identification`, `server_name`, `product_name`, `server_version`, None for what it does not say), the `version` of KMIP, `measured` (`MeasuredOn`: the `product` and the `version` whose verification it was compared with, or None) and `recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `recipe` (its name), `can` (`YES`, `NO` or `UNKNOWN`; an answer of a later library is `UNKNOWN`) and `why`. |
| `CheckAnswer` | `cn`, `connection` (its number in the server's status, or None), `outcome` and `has_trouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `CheckState`, `KmsCheck` | `state` (`CHECKED`, `NO_CONNECTIONS`, `INVALID`, `UNSUPPORTED`, `NOT_CONNECTED`, `NO_ANSWER`, `FAILED`; `OTHER`, one of a later library), `connections` (with `CHECKED`, a `KmsCheck` for each: its `name`, and its `report` or the `error` that says why there is none) and `why` (with `INVALID` and `FAILED`). |

The names, `why` and the `error` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does with `!r`.
The `error` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `can`
the server does not know is `UNKNOWN`, a state `FAILED`, and a report it
cannot read an `error` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`policy_check.py`](../../bindings/python-agility/examples/policy_check.py)):

<!-- python-example: bindings/python-agility/examples/policy_check.py#alone -->
```python
with Client(core) as client, Policy.from_yaml(NEXT) as policy:
    show("", policy.check(client))
```

and the server:

<!-- python-example: bindings/python-agility/examples/policy_check.py#ask -->
```python
# The program says which of its KMSs may be checked: here two names
# for one KMS.
for name in ("main", "backup"):
    store.check_with(name, kms)
with store.guard(Mode.ENFORCE):
    # The server asks every program, for 30 seconds at most. Just
    # started, the program may not listen yet: asked again, for 10
    # seconds.
    for _ in range(100):
        answers = central.check(NEXT, "*", timedelta(seconds=30))
        if answers and answers[0].outcome.state is not CheckState.NOT_CONNECTED:
            break
        time.sleep(0.1)
    else:
        print("error: the program does not listen to the server", file=sys.stderr)
        return 1
for answer in answers:
    print(f"{answer.cn!r}: {answer.outcome.state.value}")
    for checked in answer.outcome.connections:
        if checked.report is None:
            print(f"  {checked.name!r}: not checked: {checked.error!r}")
        else:
            print(f"  {checked.name!r}: KMIP {checked.report.version}")
            show("    ", checked.report)
```

The `json` of a `KmsReport`, of a `CheckAnswer` and of a `ClientReport` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
python bindings/python-agility/examples/policy.py docs/agility/samples/payments.yaml
```

`central.py`, `policy_check.py`, `policy_targeting.py` and
`policy_deprecate.py` also need `CENTRAL_CERT` and `CENTRAL_KEY`, the central
server's certificate for `localhost` and its key, signed by the authority of
`KMIP_CA`. They make the server's folder themselves.

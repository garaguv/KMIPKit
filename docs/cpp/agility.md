# Crypto-agility in C++

The package `kmipkit-agility-cpp` (`bindings/cpp-agility`, CMake target
`kmipkit::agility_cpp`, namespace `kmipkit::agility`) brings
[crypto-agility](../agility.md) to C++: policies kept outside the program,
applied to every request of a client, keys made by recipe, and policies kept
up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it neither builds nor links it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), next to the core's `kmipkit_c`, as
`kmipkit::cpp` runs on `kmipkit_c`: the two libraries pass each other only
messages, in TTLV, and what the policies say of them. It has what the C
library has: policies, signatures, the guard, keys by recipe, keys by name
with their rotation and the inventory, the store, and the central server with
its commands.

It also has migration, re-encryption, two signatures and the check of what
a KMS can make.

What crypto-agility does not do, in any language (it reads no
calendar, rotates nothing by itself, destroys no key):
[what it is not](../agility.md#what-it-is-not).

## From a release archive

Every version from 1.0.0 on, tagged `cpp-agility-vX.Y.Z`, has the source
archive `kmipkit-agility-cpp-X.Y.Z.tar.gz`. Install the core's binding first
([how](install.md#from-a-release-archive)), then this one, against the
archives of the two C libraries, `A.B.C` and `D.E.F` below, which are in
[the same release](../releases.md#one-release-for-every-package):

```bash
core=$PWD/kmipkit_c-A.B.C-linux-x86_64
agility=$PWD/kmipkit_agility_c-D.E.F-linux-x86_64
cmake -S kmipkit-agility-cpp-X.Y.Z -B build-agility \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH=/usr/local \
    -DKMIPKIT_C_INCLUDE_DIR=$core/include \
    -DKMIPKIT_C_LIBRARY=$core/lib/libkmipkit_c.so \
    -DKMIPKIT_AGILITY_C_INCLUDE_DIR=$agility/include \
    -DKMIPKIT_AGILITY_C_LIBRARY=$agility/lib/libkmipkit_agility_c.so
cmake --build build-agility --parallel 4
cmake --install build-agility --prefix /usr/local
```

## Building and running

From the root of the repository (Rust, a C++20 compiler, CMake 3.21 or
later). It builds the core's binding too, and the tests and the examples:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi -p kmipkit-test-server
cmake -S bindings/cpp-agility -B bindings/cpp-agility/build
cmake --build bindings/cpp-agility/build --parallel 4
ctest --test-dir bindings/cpp-agility/build --output-on-failure
cmake --install bindings/cpp-agility/build --prefix /usr/local
```

A program finds it installed, with the core's binding, which comes with it.
Neither C library is installed with them: copy both to the `lib` folder of the
prefix, or name them with `-DKMIPKIT_C_LIBRARY` and
`-DKMIPKIT_AGILITY_C_LIBRARY`:

```cmake
find_package(kmipkit-agility-cpp CONFIG REQUIRED)
target_link_libraries(my_program PRIVATE kmipkit::agility_cpp)
```

or with `pkg-config --cflags --libs kmipkit-agility-cpp`, or takes
`bindings/cpp-agility` with `add_subdirectory`. One header has it all:

```cpp
#include <kmipkit/agility/agility.hpp>
```

| CMake option | Default | What it is |
|---|---|---|
| `KMIPKIT_AGILITY_C_INCLUDE_DIR`, `KMIPKIT_AGILITY_C_LIBRARY` | those of the repository, then those of the system | The folder of `kmipkit_agility.h`, and the library `kmipkit_agility_c` (on Windows, `kmipkit_agility_c.dll.lib`). |
| `KMIPKIT_C_INCLUDE_DIR`, `KMIPKIT_C_LIBRARY` | the same | Those of the core ([installation](install.md)). |
| `KMIPKIT_AGILITY_CPP_FETCH_C` | `OFF` | From 1.1.0 on: when `kmipkit_agility_c` is not found, download the archive of its release, checked against its `SHA256SUMS`, and in a clone the core's library the same way ([as the core's option](install.md#fetching-the-c-library-with-cmake)). From the source archive the core's binding is the installed one: give `KMIPKIT_C_INCLUDE_DIR` and `KMIPKIT_C_LIBRARY`. |
| `KMIPKIT_AGILITY_CPP_BUILD_TESTS`, `KMIPKIT_AGILITY_CPP_BUILD_EXAMPLES` | `ON` when top-level | The tests and the examples. |
| `KMIPKIT_AGILITY_CPP_WARNINGS_AS_ERRORS` | `ON` | `-Werror` or `/WX`. |

When the program runs, the system must find both C libraries, as it finds the
core's ([where](install.md#runtime-library-path)).

## The pieces

| Type | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy::from_yaml(text)`, `from_file(path)`, `from_signed_yaml(text, keys)`; its `name()`, `version()`, `serial()`, `deprecated()` and `recipes()`. It does not change, and copies share it. `recipe(name)` is what a recipe says, a `Recipe`: `makes`, the request that makes the key (a `KeyRequest`), and `rotate_every`. `under(floor)` is the policy limited by another, whose rules come first, are always applied and are named `floor/<rule>` (both from 1.4.0 on). |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`; `sign_with(text, digest)` for another digest than SHA-256, [which ones](../agility/policy-format.md#signed-policies), or none for a key that signs the text itself, from 1.4.0 on), and a public key signed policies are checked with; both `from_pem`, of any algorithm. The program wipes the text of a private key (`kmipkit::secure_erase`). |
| `Guard` | Policies applied to every request: `Guard(policy, mode)` or `store.guard(mode)`; `hook()` for the client, `create_key`, `key_request`, [`key`, `rotate`, `rotate_if_due`, `inventory`](#keys-by-name-rotation-and-the-inventory), `on_finding`, `decide`, `set_policy`, `set_mode` and `mode()`, `set_tag` and `tag()`, `policies()`. Of a pair, `create_key` names the private key `name` and the public one `name` + `Guard::kPublicSuffix` (`-public`). It moves and is not copied. |
| `Mode` | `Off`, `Warn` (only report), `Enforce`. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `ApplicationSpecificInformation` (the default, with the namespace `Guard::kTagNamespace`), `VendorAttribute` (`Guard::kTagVendor`, `Guard::kTagAttribute`), `Description`, `Off` ([the mark](../agility.md#which-policies-each-object-was-made-under)). |
| `Finding` | What a rule did or found: the policy, the rule, its kind (`Refused`, `Warned`, `Filled`, `Unavailable`, `NotMarked`: the program wrote the attribute the mark goes in, and the object was sent unmarked), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `create_key` made; the request it sends, to send another way. Each identifier that these results have (also those below) is an `Id` from 1.5.0 on: the text, or an `Id::reference` if a server of KMIP 3.0 names its keys with a *Reference*. A request takes it as it is; `text` is its text. |
| `Rotated`, `Inventory` | What a [rotation](#keys-by-name-rotation-and-the-inventory) did, and the keys a client sees, also [without policies](#what-is-in-the-kms-without-policies) (from 1.4.0 on). |
| `certificates`, `renew_certificate` | [Which certificates of the server end soon, and their renewal](#certificates-that-expire-and-their-renewal) (from 1.3.0 on). |
| `Source`, `Connection`, `Store`, `StoreOptions`, `Change`, `Stored` | Policies kept outside the program, kept up to date. |
| `load_profile(path)`, `load_profile_text(text)` | A [server profile](../profiles/format.md) loaded into the agility library, for `Connection::profile_product`. From 1.6.0 on one loaded with the core's `Profile::load` is there too, and needs no call of this. |
| `CentralServer`, `ClientReport`, `Delivery`, `CentralOptions`, `validate`, `deprecate`, `restore`, `check_with_server` | The central server and its commands. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `AgilityError` | What went wrong. It derives from `std::runtime_error`, not from `kmipkit::Error`: its `status()` (`Status::InvalidPolicy`, `Io`, `Signature`, `Unavailable`, `Failed`, `Refused`, `Configuration`, `InvalidArgument`, `InvalidRequest`, `Internal`, [those of a rotation](#keys-by-name-rotation-and-the-inventory), [those of a migration](#migration-re-encryption-and-two-signatures)), and for a policy that cannot be read, its `line()`, `column()` and `key()`. What the server or the connection says is one of the core's errors. |

The samples of this page have `using namespace kmipkit;` before them, so they
write `agility::Guard`. One that is not a whole function takes as given `client`,
a connected `Client`, and `guard`, an `agility::Guard`.

Both namespaces have a `Connection`: a program that uses both writes
`agility::Connection`.

Each object frees what it holds when it is destroyed. `close()` of a `Guard`,
a `Store` or a `CentralServer` does it before, and then every other method is
an `AgilityError` of status `InvalidArgument`, except `hook()`, which gives one
that refuses everything. Closing is safe while another thread is in a call:
that call ends first as it began. Destroying, moving or assigning the object
itself is as with any other object of C++: no other thread may be using it. A
moved object is as a closed one: as a policy floor or a signing key it is
refused, not taken as none.

- **A guard closed or destroyed refuses**: a client that still has its
  `hook()` sends nothing (`RefusedError`), never a request no policy looked
  at.
- **A guard of a store keeps the store running**, so that it keeps following
  it, until the store is closed with `close()`; then it keeps the policies it
  has. Destroying the `Store` only takes its listener away.

What C cannot be given is refused before anything is called, with
`InvalidArgument`: a text with a zero byte (C would cut it short there), a
negative duration, a `Connection` without `certificate_file` and `key_file`. A
verdict, or a kind of key request, of a later library that this package does
not know is a refusal, never a request sent as written. A `Mode`, a
`PolicyTag` or a kind of a later library is its number; a word of one, the
`Other` or `Unknown` of its type.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `RefusedError`, whose message has
the rule and the reason ([`policy.cpp`](../../bindings/cpp-agility/examples/policy.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy.cpp#guard -->
```cpp
const std::string path = argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml";
const auto policy = agility::Policy::from_file(path);
const agility::Guard guard(policy, agility::Mode::Enforce);
// The guard is the hook of the client: every request goes through it.
auto options = examples::options();
options.request_hook = guard.hook();
auto client = Client::connect(options);
return example(client, guard);
```

<!-- cpp-example: bindings/cpp-agility/examples/policy.cpp#example -->
```cpp
static int example(Client& client, const agility::Guard& guard) {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to encrypt and decrypt. The
    //    program names no algorithm.
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text)
              << " as the recipe payments-dek says\n";
    int outcome = 1;
    try {
        // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::DES, 64));
        std::cerr << "the policy did not refuse a DES key\n";
        examples::retire(client, made.unique_identifier);
    } catch (const RefusedError& refused) {
        std::cout << "refused, as the policy says: " << refused.what() << '\n';
        outcome = 0;
    }
    examples::retire(client, key.unique_identifier);
    return outcome;
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityError` of status `Refused`, before anything is sent. To send the
request another way (in a batch, through a pool), `key_request` gives it:

```cpp
const agility::KeyRequest request =
    guard.key_request("payments-dek", "orders", client.version());
if (const auto* key = std::get_if<CreateRequest>(&request)) {
    std::cout << client.send(*key).unique_identifier.text << '\n';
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
| `guard.key_or_create(client, recipe, name)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `create_key`. A `KeyInUse`: `key`, `created` (whether this call made it) and `left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `guard.rotate(client, recipe, name, offset)` | Gives it new material. `offset`, if given, is the seconds until the new key is *Active*. Returns a `Rotated`. |
| `guard.rotate_if_due(client, recipe, name, offset)` | The same if the key is older than the `rotate_every` of its recipe; if not, `std::nullopt`. |
| `guard.inventory(client, page_size, time_limit)` | Every key the client sees: an `Inventory`. `page_size` is the *Maximum Items* of each *Locate*; 500 without it. `time_limit`, from 1.6.0 on, is how long it may take in all, in milliseconds ([how long it may take](../agility.md#the-inventory)): an hour without it; negative, for as long as it takes. |
| `Rotated` | `created` and `replaced`, a `Created` each; `state`, `public_state`, `replaced_state` and `replaced_public_state`, read afterwards (none if one could not be read, or there is no public key); and `problems`. |
| `RotationProblem` | The `message`, with the identifier of the key, and the `kind`: `NameNotMoved`, `NotActive`, `Dates`, `ReplacedNotActive`, `NotMarked`, `Unread`, `NotAsRecipe` ([what to do with each](../agility.md#rotating-a-key)); `Other`, one of a later library. |
| `Inventory`, `InventoryKey` | The `keys`, and whether they are `complete`; `csv()` and `cbom()` write it as CSV and as a CycloneDX 1.6 CBOM ([the formats](../agility.md#the-inventory); from 1.2.0 on). Of each: `unique_identifier`, `object_type`, `names`, `state`, `algorithm`, `length`, `quantum_safe` (whether it resists a quantum computer; none if it is not known; from 1.2.0 on), `made_under` (`InForce`, `Other`, `Unmarked`, `Unknown`; `NotAsked`, [without policies](#what-is-in-the-kms-without-policies)), `policies` and `recipe` (those its mark names), `today`, `due` (none if it is not known) and `error`, why it could not be read. |
| `RulesToday` | Whether the rules would allow the key today: `answer` (`Allowed`, `Refused`, `Unknown`; `NotAsked`, [without policies](#what-is-in-the-kms-without-policies)), the `policy` and the `rule` that refuse it, and `why`. |
| `MarkedPolicy` | The `name`, `version` and `serial` of a policy in a mark. |

What fails is an `AgilityError` whose `status()` is `NotFound` (no *Active*
key has the name; if a *Pre-Active* one has, the message has its identifier),
`Several`, `NotAsRecipe`, `NotKnown` (the server did not say something that
has to be known), `Expired` (the new key could not protect data) or `Refused`
(no policy in force has the recipe); or what the request threw, as it is: the
core's errors.

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation does not throw for what the
requests that follow do, whatever it is: look at `problems`. Before it, and in
the other methods, what a request threw is thrown as it is, also what is not a
`std::exception`. Nothing stops them midway: the client's timeouts bound each
request.

The texts of the problems and of the inventory come from the server: escape
them before they go to a terminal, as the example does
([`policy_rotate.cpp`](../../bindings/cpp-agility/examples/policy_rotate.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_rotate.cpp#rotate -->
```cpp
// A key is made Pre-Active: the program activates it, once.
mine.push_back(guard.create_key(client, "orders-dek", name).unique_identifier);
client.activate(mine.front()).send();

// The key in use, by its name. What is kept is the identifier of the key with the data, not
// the name: the name will lead to another key.
const Id key = guard.key(client, name);
const Secret order("order 1: 3 pens");
CryptographicParameters gcm{};
gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
gcm.iv_length = 96; // in bits
gcm.tag_length = 16; // in bytes: GCM needs both
gcm.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
// To encrypt, the server makes the IV, and returns it.
auto gcm_random_iv = gcm;
gcm_random_iv.random_iv = true;
const auto encrypted =
    client.encrypt(key, order.span()).cryptographic_parameters(gcm_random_iv).send();

// Just made, it is not due: nothing happens.
const auto due = guard.rotate_if_due(client, "orders-dek", name);
std::cout << "rotated because it was due: " << due.has_value() << '\n';
if (due) {
    mine.push_back(due->created.unique_identifier);
}

// New material now, whatever its age.
const auto rotated = guard.rotate(client, "orders-dek", name);
const Id& made = rotated.created.unique_identifier;
mine.push_back(made);
std::cout << "rotated: the new key is " << shown(rotated.state) << ", the old one "
          << shown(rotated.replaced_state) << '\n';
// The new key was made all the same: whether the program can go on with it depends on the kind
// of each problem.
for (const auto& problem : rotated.problems) {
    std::cout << "problem: " << to_string(problem.kind) << ": "
              << examples::escaped(problem.message) << '\n';
}
std::cout << "the name leads to the new key: " << (guard.key(client, name) == made) << '\n';

// With the identifier kept, what the old key encrypted is still read.
auto decrypt = client.decrypt(key, encrypted.data.value().span());
decrypt.cryptographic_parameters(gcm);
if (encrypted.iv_counter_nonce) {
    decrypt.iv(*encrypted.iv_counter_nonce);
}
if (encrypted.authenticated_encryption_tag) {
    decrypt.authenticated_encryption_tag(*encrypted.authenticated_encryption_tag);
}
std::cout << "the old order is read: " << (decrypt.send().data == order) << '\n';
```

The inventory:

<!-- cpp-example: bindings/cpp-agility/examples/policy_rotate.cpp#inventory -->
```cpp
// Every key this client can see; shown, only those of this example.
const auto inventory = guard.inventory(client);
std::cout << "every page was read: " << inventory.complete << '\n';
for (const auto& found : inventory.keys) {
    if (std::find(mine.begin(), mine.end(), found.unique_identifier) == mine.end()) {
        continue;
    }
    const auto& today = found.today;
    const std::string rules = today.answer == agility::RulesToday::Answer::Allowed
        ? "allowed today"
        : today.rule.value_or("") + ": " + examples::escaped(today.why.value_or(""));
    std::cout << (found.names.empty() ? "the old key, " : "the new key, ")
              << shown(found.state) << ": made under " << to_string(found.made_under) << ", "
              << rules << ", due: " << shown(found.due) << '\n';
}
// The same inventory as a CycloneDX CBOM, for tools that read one.
const std::string cbom = inventory.cbom();
std::cout << "the CBOM is CycloneDX 1.6: "
          << (cbom.find("\"specVersion\": \"1.6\"") != std::string::npos) << '\n';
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

These methods, like `create_key`, take a `Client`, and wait. A client lent by
a `Pool` is one.

### Without blocking a thread

From 1.4.0 on, each has its pair with the same name and `_async` at the end,
which takes an `AsyncPool` where the other takes the client, and a
`std::stop_token` at the end, which may be left out. It returns a `std::future`
that gives, or throws, the same. What it is given is copied before it returns.
The hook of the pool sees each request.

| With a `Client` | With an `AsyncPool` |
|---|---|
| `guard.create_key`, `guard.key` | `guard.create_key_async`, `guard.key_async` |
| `guard.rotate`, `guard.rotate_if_due` | `guard.rotate_async`, `guard.rotate_if_due_async` |
| `guard.migrate`, `guard.reencrypt` | `guard.migrate_async`, `guard.reencrypt_async` |
| `guard.plan_migration` | `guard.plan_migration_async` |
| `guard.sign_dual`, `guard.verify_dual` | `guard.sign_dual_async`, `guard.verify_dual_async` |
| `guard.inventory`, [`agility::inventory`](#what-is-in-the-kms-without-policies) | `guard.inventory_async`, `agility::inventory_async` |
| [`agility::certificates`, `agility::renew_certificate`](#certificates-that-expire-and-their-renewal) | `agility::certificates_async`, `agility::renew_certificate_async` |
| [`policy.check`](#whether-a-kms-can-make-the-keys) | `policy.check_async` |

```cpp
std::future<agility::Rotated> rotation = guard.rotate_async(pool, "orders-dek", "orders");
// The program does something else, and asks for the result when it needs it.
std::cout << "the new key is " << rotation.get().created.unique_identifier.text << "\n";
```

Once it is asked to stop, a task sends nothing more, and its future throws a
`CancelledError`. What only reads, encrypts, signs or verifies
does not wait for the request under way. `create_key_async`, `rotate_async`,
`rotate_if_due_async`, `migrate_async` and `renew_certificate_async` wait for it: if
the server had already made the new key, or the new certificate, the future does
not throw, and gives it, with what was left to do in its `problems`. If it is that
request that fails, the future throws its error: the server may have made it.

### A request at a time

From 1.6.0 on, each task has another pair, with `_steps` at the end, which takes the version of KMIP in place of the
client and gives a `Steps`. It sends nothing: the program does, [its own way](../agility.md#a-task-a-request-at-a-time).

| With a `Client` | A request at a time |
|---|---|
| `guard.key`, `guard.rotate`, `guard.rotate_if_due` | `guard.key_steps`, `guard.rotate_steps`, `guard.rotate_if_due_steps` |
| `guard.inventory`, `guard.migrate`, `guard.reencrypt` | `guard.inventory_steps`, `guard.migrate_steps`, `guard.reencrypt_steps` |
| `guard.plan_migration` | `guard.plan_migration_steps` |
| `guard.sign_dual`, `guard.verify_dual` | `guard.sign_dual_steps`, `guard.verify_dual_steps` |
| `agility::inventory`, `agility::certificates`, `agility::renew_certificate` | `agility::inventory_steps`, `agility::certificates_steps`, `agility::renew_certificate_steps` |

```cpp
agility::Steps<agility::Rotated> steps = guard.rotate_steps(client.version(), "orders-dek", "orders");
for (std::vector<agility::Step> asked = steps.next(); !asked.empty(); asked = steps.next()) {
    try {
        steps.answer(std::visit(
            [&](const auto& request) { return client.send_raw(request); }, asked.front().request));
    } catch (const kmipkit::Error&) {
        steps.fail(); // With the exception being handled.
    }
}
std::cout << "the new key is " << steps.result().created.unique_identifier.text << "\n";
```

The `request` of a `Step` is an `AnyRequest`, a `std::variant` of all there may be. Of these tasks only
`reencrypt_steps` gives several at once. Send them in one `Batch`, in their order, with
`batch.ephemeral` on those that are `ephemeral`, and call `steps.answer` with the `DecryptResponse` or the
`EncryptResponse` of each, or `steps.fail` once if the batch fails. `next` throws
`Status::InvalidArgument`, and changes nothing, if an answer is missing. `close`, or the destructor, stops
the task before its end: `result` gives the new key if there is one, and otherwise throws a
`CancelledError`.

## Certificates that expire, and their renewal

From 1.3.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `agility::certificates(client, within, page_size, time_limit)` | The certificates the client sees: a `CertificateInventory`. `within` is a `std::chrono` duration; `page_size`, the *Maximum Items* of each *Locate*; 500 without it. `time_limit` is that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). |
| `agility::renew_certificate(client, id, options)` | Has the server issue it again: a `Renewed`. `options` may be left out. A new certificate made by a *Certify* is named with `kRenewingSuffix` until it takes the name. |
| `RenewOptions` | `offset`, in seconds; `public_key`, that of a new pair of the server; `certificate_request`, a PKCS#10 one, DER or PEM; and the `attributes` of the request. The certificate may be an `Id::reference`, a *Reference* of KMIP 3.0, and `public_key_reference` says that the public key is one (from 1.4.0 on). |
| `CertificateInventory`, `InventoryCertificate` | The `certificates`, and whether they are `complete`. Of each: `unique_identifier`, `names`, `state`, `subject`, `alternative_names`, `issuer`, `serial_number`, `not_before` and `not_after` (`std::chrono::sys_seconds`), `public_key`, `replaced_by`, `expiring` (none if it is not known) and `error`; from 1.4.0 on, `signature_algorithm` (its name in OpenSSL), `key_algorithm` (that of its public key, its name in KMIP) and `key_length` (of an RSA, a DSA or an EC key). |
| `Renewed` | `created` and `replaced`, an `InventoryCertificate` each, read afterwards; and the `problems`, each a `RotationProblem`. `NotAsReplaced` is only of a renewal. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
an `AgilityError` whose `status()` is `NotKnown` (the certificate or its *State* cannot be read),
`Several` (it is not known which one renews it) or `Refused` (what is asked cannot be done);
or what the request threw, as it is.
Once there is one it does not fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `examples::escaped` ([`certificate_expiry.cpp`](../../bindings/cpp-agility/examples/certificate_expiry.cpp)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- cpp-example: bindings/cpp-agility/examples/certificate_expiry.cpp#expiring -->
```cpp
void expiring(Client& client) {
    const auto found = agility::certificates(client, std::chrono::days(30));
    if (!found.complete) {
        std::cout << "the server did not give every certificate it says it has\n";
    }
    for (const auto& one : found.certificates) {
        const std::string id = examples::escaped(one.unique_identifier.text);
        if (!one.expiring) {
            // Not a no: somebody has to look at it.
            std::cout << "not known: " << id << ": " << examples::escaped(one.error.value_or(""))
                      << '\n';
        } else if (*one.expiring) {
            std::cout << "expires: " << id << ", " << examples::escaped(one.subject.value_or(""))
                      << ", at " << day(one.not_after.value()) << '\n';
        }
    }
}
```

<!-- cpp-example: bindings/cpp-agility/examples/certificate_expiry.cpp#renew -->
```cpp
void renew(Client& client, const Id& id) {
    // Of a new key: the `public_key` or the `certificate_request` of its options.
    const auto renewed = agility::renew_certificate(client, id);
    std::cout << "renewed: " << examples::escaped(renewed.created.unique_identifier.text)
              << " replaces " << examples::escaped(id.text) << '\n';
    for (const auto& problem : renewed.problems) {
        std::cout << "look at it before you install it: " << to_string(problem.kind) << ": "
                  << examples::escaped(problem.message) << '\n';
    }
    // The old one is still in the server, and Active: revoke it once the new
    // one is installed everywhere.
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
| `agility::inventory(client, page_size, time_limit)` | Every key the client sees, compared with nothing: an `Inventory`, as that of [`guard.inventory`](#keys-by-name-rotation-and-the-inventory). Of each key, `made_under` is `MadeUnder::NotAsked`, `today.answer` is `Answer::NotAsked`, `policies` is empty, and `recipe` and `due` are none. `error` also says which attribute the server gave and cannot be read. |
| `inventory.cbom(certificates)` | The CBOM with the `CertificateInventory` that `agility::certificates` gave, of this inventory or of a guard's. `inventory.cbom()` has the keys only. No request is sent. As with `csv()`, those there are. |

The texts of the inventory come from the server: escape them before they go to a
terminal. The CBOM is JSON, and has them escaped as JSON does.
[`kms_cbom.cpp`](../../bindings/cpp-agility/examples/kms_cbom.cpp) prints the
CBOM of a KMS and changes nothing:

<!-- cpp-example: bindings/cpp-agility/examples/kms_cbom.cpp#cbom -->
```cpp
std::string cbom(Client& client) {
    const auto keys = agility::inventory(client);
    for (const auto& key : keys.keys) {
        if (key.error) {
            std::cerr << "not read: " << examples::escaped(key.unique_identifier.text) << ": "
                      << examples::escaped(*key.error) << '\n';
        }
    }
    // The time is for `expiring`, which a CBOM does not say.
    return keys.cbom(agility::certificates(client, std::chrono::seconds(0)));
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
| `guard.migrate(client, recipe, name)` | Replaces the key `name` if it is not what the recipe says now: a `Rotated`, as a rotation, or `std::nullopt` if there was nothing to do. The new key is named with `Guard::kMigratingSuffix` until it gets the name. |
| `guard.migrate(client, recipe, name, {.trial = false})` | The same, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `guard.plan_migration(client, recipe, name)` | [what it would do](../agility.md#what-it-would-do), without doing it: a `MigrationPlan`, with a `PlannedKey` for each key, whose `text` says it all, or `std::nullopt` if there is nothing to do. From 2.0.0 on. |
| `guard.reencrypt(client, recipe, name, data, options)` | Encrypts under the key in use what an old key encrypted: an `Encrypted`, or `std::nullopt` if that key had encrypted it already. |
| `guard.sign_dual(client, keys, data)` | Two signatures of `data`, with the keys of two `SignWith`: two `KeySignature`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). |
| `guard.verify_dual(client, data, signatures, options)` | Returns if the two are what was asked for, and only then, what each is: two `SignatureCheck`. |
| `Encrypted` | All that *Decrypt* needs: `unique_identifier` of the key, `data`, `iv_counter_nonce`, `authenticated_encryption_tag`, `authenticated_encryption_additional_data` and `cryptographic_parameters` (an `Item`). `Encrypted::of(answer, additional_data, parameters)` takes those an *Encrypt* answered, also of a key that the server named with a *Reference* (from 1.5.0 on). Store all of it, and the old one until then. |
| `SignWith` | A `recipe`, a `name`, and `cryptographic_parameters` if needed. |
| `KeySignature` | `public_key`, `signature` and `cryptographic_parameters`. From 1.4.0 on, a server of KMIP 3.0 may name its keys with a *Reference*: `reference` says so, and `id()` is the key as a request takes it. An `Encrypted` has the same two. |
| `SignatureCheck` | The `state` (`Valid`, `Invalid`, `Denied`, `Unknown`) and, of the last two, `why`. What a later library says and this package does not know is `Unknown`. |

Without options each is as safe as it can be:

| Option | What it is |
|---|---|
| `ReencryptOptions::through_the_client` | Lets the plaintext come to this program and go back. It is never given nor logged, and the memory of the C libraries and of this package is wiped, but **not every copy the core's binding makes** of a message on its way. |
| `ReencryptOptions::cryptographic_parameters` | Those of the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*); without them, the key's own. |
| `ReencryptOptions::old_keys` | From 1.6.0 on. The old keys whose data is encrypted again, each an `OldKey` with its `unique_identifier` and the `cryptographic_parameters` the data has to say, if any. The key and the parameters of the data have to be those of one of them; other data is `Refused`, and is not decrypted. Without them, the key in use and those it replaced, by the server's links, and data with a tag ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). |
| `VerifyOptions::one_is_enough` | Accepts one valid signature. |
| `VerifyOptions::accept_denied` | Accepts one whose key or parameters the policies in force refuse, or when none is in force. |
| `VerifyOptions::without_private_key` | Accepts one whose private key the server does not say. |

They fail as a rotation does, and with four statuses more of `AgilityError`:

| `status()` | What it is |
|---|---|
| `Unfinished` | Of a migration: there are keys of an earlier one it does not go on with. `unfinished()` is an `Unfinished`: the key `named`, if there is one; those `replaced`, **which have the data: do not destroy them**; and the new ones, `waiting`. The message says what to do. Of `key_or_create` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `PlaintextNeeded` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `WrongData` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `NotVerified` | The signatures are not what was asked for. `checks()` is what each is; none if they were not looked at, being one key or one signature twice, or two keys of the same algorithm and length. |
| `Interrupted` | `key_or_create` stopped after its *Create*, which was done or may have been. `left()` is what is in the server, `during()` what did not go well, `may_repeat()` whether to call again, and `cause()` what the request threw. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation, `NotLinked`,
`OtherNames` and, from 2.0.0 on, `NotTried` and `WrongAnswer`; both have `NotAsRecipe`, a new key that is not what was asked for ([what to do with each](../agility.md#replacing-a-key)). With
`NameNotMoved` it stopped before its end: call it again. If the request that
makes the key fails without an answer, the server may have made it: the next
call finds it and says so. After it made the key, a migration does not throw
for what a request does. A re-encryption and a verification change nothing on
the server, and throw it as it is.

[`policy_migrate.cpp`](../../bindings/cpp-agility/examples/policy_migrate.cpp)
does it all, in a policy that asks for 256 bits where it asked for 128.

The migration:

<!-- cpp-example: bindings/cpp-agility/examples/policy_migrate.cpp#migrate -->
```cpp
if (const auto migrated = guard.migrate(client, "archive-dek", name)) {
    mine.push_back(migrated->created.unique_identifier);
    // The new key was made all the same: with a problem that the name did not move, migrate
    // again goes on with it.
    std::cout << "migrated, with " << migrated->problems.size() << " problems\n";
    for (const auto& problem : migrated->problems) {
        std::cout << "problem: " << to_string(problem.kind) << ": "
                  << examples::escaped(problem.message) << '\n';
    }
}
const auto again = guard.migrate(client, "archive-dek", name);
std::cout << "there is nothing more to migrate: " << !again.has_value() << '\n';
```

What the old key encrypted, `kept`, under the new one:

<!-- cpp-example: bindings/cpp-agility/examples/policy_migrate.cpp#reencrypt -->
```cpp
// First without the plaintext leaving the server; if it cannot, this program accepts that it
// comes and goes back.
agility::ReencryptOptions options{.cryptographic_parameters = gcm_random_iv};
std::optional<agility::Encrypted> moved;
try {
    moved = guard.reencrypt(client, "archive-dek", name, kept, options);
} catch (const agility::AgilityError& why) {
    if (why.status() != agility::Status::PlaintextNeeded) {
        throw;
    }
    std::cout << "the server needs the plaintext to come to the program\n";
    options.through_the_client = true;
    moved = guard.reencrypt(client, "archive-dek", name, kept, options);
}
if (moved) {
    // Here a program stores all of `moved`, and only then drops `kept`.
    DecryptRequest decrypt{};
    decrypt.unique_identifier = moved->id();
    decrypt.data = OperationData::of(moved->data);
    decrypt.cryptographic_parameters = gcm;
    decrypt.iv_counter_nonce = moved->iv_counter_nonce;
    decrypt.authenticated_encryption_tag = moved->authenticated_encryption_tag;
    decrypt.authenticated_encryption_additional_data =
        moved->authenticated_encryption_additional_data;
    std::cout << "the letter is read with the new key: "
              << (client.send(decrypt).data == letter) << '\n';
}
```

Two signatures, and whether both are good:

<!-- cpp-example: bindings/cpp-agility/examples/policy_migrate.cpp#sign -->
```cpp
const std::vector<std::uint8_t> contract{'c', 'o', 'n', 't', 'r', 'a', 'c', 't', ' ', '1'};
// An RSA key has to be told how it signs; Ed25519 has one way.
CryptographicParameters pss{};
pss.cryptographic_algorithm = spec::CryptographicAlgorithm::RSA;
pss.padding_method = spec::PaddingMethod::PSS;
pss.hashing_algorithm = spec::HashingAlgorithm::SHA256;
pss.salt_length = 32; // that of the digest
pss.mask_generator = spec::MaskGenerator::MGF1;
pss.mask_generator_hashing_algorithm = spec::HashingAlgorithm::SHA256;
const std::array<agility::SignWith, 2> keys{
    agility::SignWith{
        .recipe = "archive-rsa", .name = rsa, .cryptographic_parameters = pss.to_item()},
    agility::SignWith{.recipe = "archive-ed25519", .name = ed25519},
};
const auto signed_by_both = guard.sign_dual(client, keys, contract);
// It returns only if both are good.
auto checks = guard.verify_dual(client, contract, signed_by_both);
std::cout << "the two signatures: " << shown(checks) << '\n';
```

One that is not:

<!-- cpp-example: bindings/cpp-agility/examples/policy_migrate.cpp#altered -->
```cpp
// One that is not right is enough to refuse both, by default.
auto altered = signed_by_both;
altered[0].signature.at(0) ^= 1;
try {
    guard.verify_dual(client, contract, altered);
} catch (const agility::AgilityError& why) {
    if (!why.checks()) {
        throw;
    }
    std::cout << "with one altered, refused: " << shown(*why.checks()) << '\n';
}
checks = guard.verify_dual(client, contract, altered, {.one_is_enough = true});
std::cout << "if one is enough: " << shown(checks) << '\n';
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
enforced (`set_mode`), and the same request is refused. A policy can also be
replaced while the program runs (`set_policy`), as a store does at each new
version ([`policy_rollout.cpp`](../../bindings/cpp-agility/examples/policy_rollout.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_rollout.cpp#rollout -->
```cpp
// 1. Warn mode: the key is made, and the finding says what would be refused.
guard.on_finding(report);
const auto first = short_key(client);
std::cout << "warn mode: made " << examples::escaped(first.text) << '\n';
examples::retire(client, first);

// 2. Enforced: the same request is refused, and nothing is sent.
guard.set_mode(agility::Mode::Enforce);
try {
    const auto made = short_key(client);
    std::cerr << "the enforced policy did not refuse a 128-bit key\n";
    examples::retire(client, made);
    return 1;
} catch (const RefusedError& refused) {
    std::cout << "enforced: refused: " << refused.what() << '\n';
}

// 3. A new policy, put in force while the program runs: the requests sent from now on follow
//    it.
guard.set_policy(agility::Policy::from_yaml(relaxed));
const auto last = short_key(client);
std::cout << "policy relaxed: made " << examples::escaped(last.text) << '\n';
examples::retire(client, last);
return 0;
```

The listener, which says of each finding whether it was applied:

<!-- cpp-example: bindings/cpp-agility/examples/policy_rollout.cpp#report -->
```cpp
// What the policy found: on the thread that sends the request.
static void report(const agility::Finding& finding) {
    using Kind = agility::Finding::Kind;
    const char* what = finding.kind == Kind::Refused  ? "refused"
                       : finding.kind == Kind::Warned ? "warned"
                       : finding.kind == Kind::Filled ? "filled in"
                                                      : "found";
    std::cout << "policy " << finding.policy << ", rule " << finding.rule << ": " << what
              << (finding.enforced ? "" : " (would be, once enforced)") << ": " << finding.message
              << '\n';
}
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in `Enforce` mode and in `Warn` mode, where
nothing is refused and the program can see what would be:

```cpp
guard.on_finding([](const agility::Finding& finding) {
    std::cerr << finding.policy << '/' << finding.rule << ": " << finding.message
              << (finding.enforced ? "\n" : " (only reported)\n");
});
guard.set_mode(agility::Mode::Warn);
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it throws goes to the logger, and the request goes on.
`on_finding({})` stops it: once that
returns, or once the guard is closed, it is called no more, so what it refers
to may go then; only from inside a listener, of any guard or store, do these
not wait for the calls in progress on other threads. It may use its guard (a request of its own is decided, and its
findings told, on the same thread), and close it, but not change its own
listener (`AgilityError` of status `InvalidArgument`).

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `Guard::kTagNamespace` ([the
mark](../agility.md#which-policies-each-object-was-made-under)). The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`policy_tag.cpp`](../../bindings/cpp-agility/examples/policy_tag.cpp)).
Reading the mark:

<!-- cpp-example: bindings/cpp-agility/examples/policy_tag.cpp#read -->
```cpp
/// The mark of a key, as the server keeps it; none if it has none. A key may have several
/// Application Specific Information, each of a namespace: the guard's is one.
static std::optional<std::string> mark(Client& client, const Id& key) {
    const auto answer =
        client.get_attributes(key).attribute(Tag::ApplicationSpecificInformation).send();
    for (const Item* information : answer.attributes.all(Tag::ApplicationSpecificInformation)) {
        const Item* const space = information->child(Tag::ApplicationNamespace);
        const Item* const data = information->child(Tag::ApplicationData);
        if (space != nullptr && data != nullptr && data->as_text() &&
            space->as_text() == agility::Guard::kTagNamespace) {
            return std::string(*data->as_text());
        }
    }
    return std::nullopt;
}
```

Looking for it:

<!-- cpp-example: bindings/cpp-agility/examples/policy_tag.cpp#locate -->
```cpp
// Every key made under the same versions, by recipe.
const auto found =
    client.locate()
        .attribute(Item::structure(
            Tag::ApplicationSpecificInformation,
            {Item::text(Tag::ApplicationNamespace, std::string(agility::Guard::kTagNamespace)),
             Item::text(Tag::ApplicationData, *found_mark)}))
        .send()
        .unique_identifiers;
const bool among =
    std::find(found.begin(), found.end(), key) != found.end();
std::cout << "a Locate by it finds " << found.size() << " key(s), " << examples::escaped(key.text)
          << " among them: " << (among ? "true" : "false") << '\n';
```

The client keeps apart the attributes it cannot read
(`UnreadableAttributes::Keep`), so that another attribute of the answer does
not hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under {"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}
a Locate by it finds 1 key(s), fake-1 among them: true
```

## With an asynchronous pool

[`create_key_async`](#without-blocking-a-thread) makes a key over an
`AsyncPool`. To send the request itself, or with an older version, the program
asks the guard for it (`key_request`) and gives it to the pool, whose answer is
a `std::future`. The hook is in the options of the pool: every
connection asks the same guard, on the thread of the pool
([`policy_async.cpp`](../../bindings/cpp-agility/examples/policy_async.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_async.cpp#pool -->
```cpp
// Every connection the pool opens asks this guard.
const auto policy = agility::Policy::from_file("docs/agility/samples/payments.yaml");
const agility::Guard guard(policy, agility::Mode::Enforce);
auto options = examples::options();
options.request_hook = guard.hook();
auto pool = AsyncPool::open(options, 2);
```

<!-- cpp-example: bindings/cpp-agility/examples/policy_async.cpp#create -->
```cpp
/// Asks the pool for the key the recipe says, which the guard writes: the request create_key sends
/// on a client, here without blocking.
static std::future<CreateResponse> create_key_async(
    AsyncPool& pool, const agility::Guard& guard, const std::string& recipe,
    const std::string& name) {
    const auto request = guard.key_request(recipe, name, pool.version());
    const auto* const key = std::get_if<CreateRequest>(&request);
    if (key == nullptr) {
        throw std::invalid_argument(recipe + " is the recipe of a pair");
    }
    return pool.send(*key);
}
```

<!-- cpp-example: bindings/cpp-agility/examples/policy_async.cpp#async -->
```cpp
auto creating = create_key_async(pool, guard, "payments-dek", examples::unique_name("async-dek"));
// The thread is free until the answer is asked for.
const Id key = creating.get().unique_identifier;
std::cout << "made " << examples::escaped(key.text) << " as the recipe payments-dek says\n";
int outcome = 1;
try {
    // Another request, on any connection of the pool: the same policy refuses a DES key, and
    // nothing is sent.
    const auto made =
        pool.create_symmetric_key(spec::CryptographicAlgorithm::DES, 64, kmipkit::KeyPurpose::Encrypt).send().get();
    std::cerr << "the policy did not refuse " << examples::escaped(made.unique_identifier.text)
              << '\n';
} catch (const RefusedError& refused) {
    std::cout << "refused: " << examples::escaped(refused.what()) << '\n';
    outcome = 0;
}
pool.retire(key, Structures::revocation_reason(
                     spec::RevocationReasonCode::CessationOfOperation)).get();
return outcome;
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
| `Source::folder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `Source::kmip(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `Source::central(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`Store(source, options)`, whose `StoreOptions` say how: `every` (a thread of
the store's own; without it, the program calls `refresh()`), `floor`,
`signed_by`, `reconnect_shortest` and `reconnect_longest`, `remember_serials`,
`when_unavailable` (`KeepLast` or `Refuse`). A `Connection` is the store's
own, apart from the program's clients: `host`, `port`, `ca_file`,
`certificate_file` and `key_file` (required: mutual TLS), `version`,
`profile_product` and `profile_version`, `timeout`.

```cpp
using namespace std::chrono_literals;
const agility::Store store(
    agility::Source::kmip(
        {
            .host = "kms.example.com",
            .ca_file = "ca.pem",
            .certificate_file = "client.pem",
            .key_file = "client.key",
        },
        {"payments"}),
    {.every = 60s, .when_unavailable = agility::StoreOptions::Unavailable::Refuse});
client.set_request_hook(store.guard(agility::Mode::Enforce).hook());
```

`Connection::options` takes the `ClientOptions` of the core, and nothing
else beside it: the whole of a connection, over HTTPS, in JSON or XML, with
a certificate from memory or in PKCS#12, credentials, a profile. The store
reads the policies with it, and `Store::check_with` checks a KMS with it. It may
have a trace and a request hook, from 1.6.0 on: the store makes
[a client](#a-client-of-the-program) of it each time. A profile and a vendor are
ones that the crypto-agility library knows. A central server speaks TTLV over
TLS only. From 1.4.0 on.

```cpp
agility::Connection kms;
kms.options.emplace();
kms.options->host = "kms.example.com";
kms.options->port = std::uint16_t{9998};
kms.options->https = true;
kms.options->encoding = Encoding::Json;
kms.options->ca_file = "ca.pem";
kms.options->certificate_file = "client.pem";
kms.options->key_file = "client.key";
const agility::Store store(agility::Source::kmip(kms, {"payments"}));
```

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give a function (`ConnectionFunction`) that returns the
`Connection`. `Source::kmip`, `Source::central` and `Store::check_with` take
it. The store calls it for each connection it opens. From 1.5.0 on.

```cpp
#include <fstream>

// The password that is in the file when the store connects.
const auto of_now = [] {
    std::ifstream file("/run/secrets/kms-password");
    std::string password;
    std::getline(file, password);
    agility::Connection kms;
    kms.options.emplace();
    kms.options->host = "kms.example.com";
    kms.options->ca_file = "ca.pem";
    kms.options->certificate_file = "client.pem";
    kms.options->key_file = "client.key";
    kms.options->username = "payments";
    kms.options->password = Secret(std::move(password));
    return kms;
};
const agility::Store store(agility::Source::kmip(of_now, {"payments"}));
```

- **It is not called when the source is made**, but by the first `guard()`,
  and then whenever the store needs another connection. An open one is used
  while it works.
- **The thread** is the one that opens the connection: the program's, or one of
  the library's. Two may call it at once.
- **If it throws**, it is as if the server could not be reached: the first
  `guard()` throws `Status::Unavailable`, and later `when_unavailable` says
  what happens. The `what()` of the exception is in that error and in the logs,
  so it must have no password. A central server is never told it.
- **It has to return.** The store waits for it, and so do `refresh()`,
  `close()` and the `check_with` that replaces it. The `timeout` of the
  connection does not count it: give a limit to what it waits for.
- **It cannot use its store**: inside it, `refresh()`, `guard()` and
  `check_with()` throw `Status::InvalidArgument`. `close()` closes it, without
  waiting for the call that closes it.
- **It is destroyed** once the store is freed, or by the `check_with` that
  replaces it. What it refers to has to live until then.
- The copies the library makes of a password are wiped, and a `Secret` wipes
  itself ([secrets](../secrets.md)).

#### A client of the program

`Connection::client`, in that function, makes the store use a client of the
core, connected already: any, also one over a transport of the program
(`Client::over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```cpp
// A client of the program, with its trace, for each connection of the store.
const auto with_a_trace = [] {
    ClientOptions server;
    server.host = "policies.example.com";
    server.ca_file = "ca.pem";
    server.certificate_file = "client.pem";
    server.key_file = "client.key";
    server.trace = [](const TraceEvent& event) { std::cout << event.text << '\n'; };
    agility::Connection made;
    made.client = std::make_shared<Client>(Client::connect(server));
    return made;
};
const agility::Store store(agility::Source::central(with_a_trace));
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is closed from then on.
- **For a central server** it is one that `Client::serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.

A folder, changed while the program runs
([`store.cpp`](../../bindings/cpp-agility/examples/store.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/store.cpp#store -->
```cpp
// 1. A store of the folder, and a guard that applies every policy in it. Without `every`, no
//    thread of its own: the program calls refresh. The first guard reads every policy, and
//    fails if one is invalid.
agility::Store store(agility::Source::folder(folder));
store.on_change(told);
const auto guard = store.guard(agility::Mode::Enforce);
auto options = examples::options();
options.request_hook = guard.hook();
auto client = Client::connect(options);
```

<!-- cpp-example: bindings/cpp-agility/examples/store.cpp#told -->
```cpp
/// What the store tells: on the thread that read the policy.
static void told(const agility::Change& change) {
    if (change.kind == agility::Change::Kind::Applied) {
        std::cout << "the store put a new version of " << examples::escaped(change.policy)
                  << " in force\n";
    } else {
        std::cout << "the store says of " << examples::escaped(change.policy) << ": "
                  << examples::escaped(change.message) << '\n';
    }
}
```

`store.refresh()` returns what happened, a `Change` for each policy that
changed, and `on_change` tells a listener the same: the `policy`, a `message`
and the `kind`, which is `Applied`, `Invalid` (the previous version stays),
`Unavailable`, `Available`, `Deprecated`, `Withdrawn` (the source no longer
gives it) or `Kept` (it no longer gives it, and it stays in force).
`store.policies()` is every policy the store holds, deprecated ones too, each
a `Stored`: the `policy` and its `fingerprint`.

The listener of `on_change` is called on the thread that read the policy:
the store's, the program's (`refresh`, the first `guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread), and close it, but not change
its own listener (`InvalidArgument`). To stop it, `on_change({})`, as that of a
guard. Closing the store stops its thread; its
guards keep the policies they have.

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`policy_from_kmip.cpp`](../../bindings/cpp-agility/examples/policy_from_kmip.cpp)).
The store reads it with a connection of its own (`Source::kmip`), and again
when the program calls `refresh()`, or every so often with `every` of its
`StoreOptions`:

<!-- cpp-example: bindings/cpp-agility/examples/policy_from_kmip.cpp#store -->
```cpp
/// A store that reads the policy `name` from the server, with a connection of its own. Without
/// `every`, the program says when to refresh.
static agility::Store open(const std::string& name) {
    const agility::Connection server{
        .host = examples::variable("KMIP_HOST").value_or("localhost"),
        .port = examples::port(5696),
        .ca_file = examples::variable("KMIP_CA"),
        .certificate_file = examples::required("KMIP_CERT"),
        .key_file = examples::required("KMIP_KEY"),
    };
    return agility::Store(agility::Source::kmip(server, {name}));
}
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- cpp-example: bindings/cpp-agility/examples/policy_from_kmip.cpp#publish -->
```cpp
/// Keeps `text` on the server as an Opaque Object named `name`: its identifier.
static Id publish(Client& admin, const std::string& name, const std::string& text) {
    return admin
        .register_object(Item::structure(
            Tag::OpaqueObject,
            {Item::enumeration(Tag::OpaqueDataType, kPolicyDataType),
             Item::bytes(
                 Tag::OpaqueDataValue, std::vector<std::uint8_t>(text.begin(), text.end()))}))
        .name(name)
        .send()
        .unique_identifier;
}

/// Removes the object `id`, once its Get Attributes says it is named `name`: never an object of
/// someone else's.
static void retire_policy(Client& admin, const Id& id, const std::string& name) {
    if (admin.get_attributes(id).attribute(Tag::Name).send().attributes.name() == name) {
        examples::retire(admin, id);
    } else {
        std::cerr << examples::escaped(id.text) << " is not named \"" << name << "\": left as it is\n";
    }
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- cpp-example: bindings/cpp-agility/examples/policy_from_kmip.cpp#replace -->
```cpp
// The new version, which also refuses ChaCha20. Names are unique on a server, so the old
// object is removed first, then the new one added. A refresh in between finds no policy, and
// keeps the version in force (or refuses, with Unavailable::Refuse) until the next.
const std::string second =
    examples::replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
retire_policy(admin, std::exchange(kept, {}), name);
kept = publish(admin, name, second);
for (const auto& change : store.refresh()) {
    std::cout << "the store says of the policy: " << examples::change_name(change.kind) << '\n';
}
try {
    const auto made =
        client.send(examples::symmetric_key(spec::CryptographicAlgorithm::ChaCha20, 256));
    std::cerr << "the new version did not refuse ChaCha20\n";
    examples::retire(client, made.unique_identifier);
    return 1;
} catch (const RefusedError& refused) {
    std::cout << "refused, as the new version says: " << examples::escaped(refused.what())
              << '\n';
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

A store given trusted keys (`signed_by`) takes only policies signed with one of
their private keys, and a new version only if its `serial` is higher than
the one in force
([signed policies](../agility/policy-format.md#signed-policies)).
An empty list asks for no signature, in a store, in a central server and in
`validate`: a program that reads its keys from somewhere has to look at whether
it has any.
The example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`policy_signed.cpp`](../../bindings/cpp-agility/examples/policy_signed.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_signed.cpp#signed -->
```cpp
// 1. The policy, signed: its last line is the signature.
const std::string signed_policy = signing.sign(first);
examples::write_policy(folder, signed_policy);

// 2. A store that takes only what the trusted key signed.
agility::StoreOptions how;
how.signed_by = {trusted};
const agility::Store store(agility::Source::folder(folder), how);
const auto guard = store.guard(agility::Mode::Enforce);
auto options = examples::options();
options.request_hook = guard.hook();
auto client = Client::connect(options);
const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
std::cout << "made " << examples::escaped(key.unique_identifier.text)
          << " as the signed recipe says\n";
examples::retire(client, key.unique_identifier);

// 3. Someone changes the file without the private key, to let 128-bit AES keys in: refused,
//    and the signed version stays.
examples::write_policy(
    folder, examples::replaced(signed_policy, "at_least: 256", "at_least: 128"));
const auto changes = store.refresh();
if (changes.size() != 1 || changes[0].kind != agility::Change::Kind::Invalid) {
    std::cerr << "an unsigned change was put in force\n";
    return 1;
}
std::cout << "the store says: " << examples::escaped(changes[0].message) << '\n';
try {
    const auto made =
        client.send(examples::symmetric_key(spec::CryptographicAlgorithm::AES, 128));
    std::cerr << "an unsigned change was put in force\n";
    examples::retire(client, made.unique_identifier);
    return 1;
} catch (const RefusedError&) {
    std::cout << "AES-128 is still refused\n";
}

// 4. A new version, with a higher serial, signed with the private key: put in force. A signed
//    version is replaced only by a later one.
examples::write_policy(
    folder,
    signing.sign(examples::replaced(
        examples::replaced(first, "serial: 1", "serial: 2"), "[DES, 3DES, RC4]",
        "[DES, 3DES, RC4, ChaCha20]")));
for (const auto& change : store.refresh()) {
    if (change.kind == agility::Change::Kind::Applied) {
        std::cout << "the store put the new signed version in force\n";
    }
}

// 5. The first version again, as whoever took the folder over would put it back: its
//    signature is good, its serial is not higher. Refused.
examples::write_policy(folder, signed_policy);
for (const auto& change : store.refresh()) {
    std::cout << "the store says of the older signed version: "
              << examples::escaped(change.message) << '\n';
}
return 0;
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
keeps its serials in a file (`remember_serials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer::start(options)` fails if the folder or `clients.yaml`
cannot be published. Its `CentralOptions` are `folder`, the certificate and
the authorities (below), required, and `address`, `every`, `ping_every`,
`signed_by`, `clients_file`, `state_folder`, `handshakes`,
`handshakes_per_address`, `handshake_timeout` and `max_connections`. It has
`address()`, `port()`, `refresh()` (the names of the policies with a new
version), `policies()` (a `PublishedPolicy` for each it gives, its `name` and the
`unique_identifier` of its version; from 1.4.0 on) and `status()` (the JSON of its `status.json`).
`CentralStatus::of(json)` reads it, or the text of a `status.json`: its
`policies` (a `PolicyStatus` each), its `clients` (a `ClientStatus`, with a
`PolicyStanding` for each policy), the `problems`, and `has_trouble`, whether
something needs a person: a problem, a program that no line of `clients.yaml`
names (its `line` is none), a policy that a program refused (from 1.4.0
on) or, from 1.6.0 on, a status `written` over 60 seconds ago: the server writes its
file every 10, so it does not run, or cannot write. A server that was closed still says its `address()` and its `port()`. The functions
`agility::validate`, `agility::deprecate` and `agility::restore` are its
commands.

`central.clients()` gives what it knows of each connection, those open and the last
256 that ended, a `ClientReport` for each: `number`, `identity` (the subject of its
certificate), `address` (from where it connected), `connected`, `listening`,
`policies` (none if no line of `clients.yaml` matches it) and `deliveries`. A
`Delivery` is the last version of a policy sent to it: `policy`, `object` (its
*Unique Identifier*), `answer` (`Delivery::Answer::Applied`, `Refused`, `Failed` or `Kept`) and `why`.
From 1.4.0 on. `identity` and `why`, here and in the status, are text that a program
chose: take it as untrusted, and escape its control characters before a terminal or a log
sees it.

The certificate of the server is given in one of three ways; the authorities of
the clients, in one of two or in both:

| Fields | What they are |
|---|---|
| `certificate_file`, `key_file` | The certificate, and the chain after it, and its key: PEM files. |
| `certificate_pem`, `key_pem` | The same, in memory, for a key that a secrets manager gives and no file has. From 1.4.0 on, as the rows below. |
| `pkcs12`, `pkcs12_password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (none: an empty one). |
| `key_passphrase` | The passphrase of the key, if it is encrypted. An encrypted key without it is an error: nothing asks for it on the terminal. |
| `ca_file`, `ca_files`, `ca_pem` | The authorities of the clients' certificates: a PEM file, more files (from 1.6.0 on), PEM in memory, or several of these: all count. |

The other options are those of [a listener](server-requests.md): which
TLS it accepts (unset, TLS 1.2 or later with the default cipher suites),
and the limits of a message. Zero is the default of each, and of the durations
and numbers above:

| Field | Default | What it does |
|---|---|---|
| `minimum_tls_version` | none: TLS 1.2 | The oldest TLS accepted from whoever connects. With `TlsVersion::Tls1_3`, one that offers only TLS 1.2 fails the handshake. From 1.2.0 on. |
| `cipher_list`, `cipher_suites` | none: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is `Status::Configuration` from `CentralServer::start`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `timeout` | 0: 30 seconds | How long to wait for each read and write, and so for a program's next request. Negative: for ever. From 1.4.0 on, as the three rows below. |
| `accept_timeout` | 0: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `max_message_size` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `max_depth` | 0: 64 | The deepest nesting accepted, at most 128. |
| `max_connections_per_client` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `crl_file`, `crl_files`, `crl_pem` | none: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `server_names` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `allow_common_name` | false: it does not count | Looks for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `max_message_items` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |
| `message_timeout` | 0: 120 seconds, or `timeout` if that is longer or for ever | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `timeout` (from 1.4.0 on; before, `Status::InvalidArgument`). From 1.2.0 on. |

The defaults have names, from 1.6.0 on. Those of a central server: `kDefaultEvery`, `kDefaultPing`,
`kDefaultHandshakes`, `kDefaultHandshakesPerAddress`, `kDefaultHandshakeTimeout`,
`kDefaultMaxConnections`, `kDefaultMaxConnectionsPerClient`, `kDefaultMaxMessageSize`,
`kClientsFile`, `kStateFolder` and `kStatusFile`. Those of a store: `kDefaultReconnectShortest`,
`kDefaultReconnectLongest` and `kShortestInterval`, the last one for both.

A central server and a program of the same process that listens to it
([`central.cpp`](../../bindings/cpp-agility/examples/central.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/central.cpp#server -->
```cpp
// 1. The central server: its certificate, the authority the programs' certificates are signed
//    by, and its folder. Port 0 is any free port.
const auto central = agility::CentralServer::start({
    .folder = folder,
    .certificate_file = examples::required("CENTRAL_CERT"),
    .key_file = examples::required("CENTRAL_KEY"),
    .ca_file = examples::required("KMIP_CA"),
    .address = "127.0.0.1:0",
});
std::cout << "the central server listens on " << central.address() << '\n';

// 2. The program: a store of the central server, which reads each policy from it and listens
//    to what it pushes, on a connection of its own.
const agility::Store store(agility::Source::central({
    .host = "localhost",
    .port = central.port(),
    .ca_file = examples::required("KMIP_CA"),
    .certificate_file = examples::required("KMIP_CERT"),
    .key_file = examples::required("KMIP_KEY"),
}));
const auto guard = store.guard(agility::Mode::Enforce);
auto options = examples::options();
options.request_hook = guard.hook();
auto client = Client::connect(options);
```

A new version, pushed:

<!-- cpp-example: bindings/cpp-agility/examples/central.cpp#push -->
```cpp
// 3. Whoever administers the policies writes a new version, which also refuses ChaCha20, in
//    the server's folder. The server reads it within a second and pushes it; here it is asked
//    to now, which counts none if it was first.
std::string next = examples::read_file(folder + "/payments.yaml");
next = examples::replaced(next, "serial: 1", "serial: 2");
next = examples::replaced(next, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
examples::write_policy(folder, next);
std::cout << "the server pushed " << central.refresh().size() << " new version(s)\n";
// The program takes it as it arrives; a refresh makes sure it has.
store.refresh();
```

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`policy_targeting.cpp`](../../bindings/cpp-agility/examples/policy_targeting.cpp))
writes the assignments:

<!-- cpp-example: bindings/cpp-agility/examples/policy_targeting.cpp#assign -->
```cpp
/// The assignments: the programs whose Common Name starts with `pay-` are given `pay`; every other
/// program, `others`. The first line that matches decides.
static void assign(
    const std::string& folder, const std::string& pay, const std::string& others) {
    examples::write_policy(
        folder,
        "format: 1\nclients:\n"
        "  - cn: pay-*\n    policies: [" + pay + "]\n"
        "  - cn: \"*\"\n    policies: [" + others + "]\n",
        "clients.yaml");
}
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- cpp-example: bindings/cpp-agility/examples/policy_targeting.cpp#targeting -->
```cpp
// The program: its certificate is that of KMIP_CERT, whose Common Name does not start with
// pay-: it is given payments only.
examples::Changes changes;
const auto central = examples::central(folder);
agility::Store store(examples::source(central));
const auto guard = store.guard(agility::Mode::Enforce);
store.on_change([&changes](const agility::Change& change) { changes.add(change); });
given(guard);
examples::wait_listening(central);

// Every program is given orders too: the server sends it.
assign(folder, "payments, orders", "payments, orders");
told(changes.expect(Kind::Applied));
given(guard);

// And then no longer: the server tells the program, which reads its set again, and stops
// applying it.
assign(folder, "payments, orders", "payments");
told(changes.expect(Kind::Withdrawn));
given(guard);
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

`agility::deprecate` writes a new version of the policy's file, with
`deprecated: true` and its serial raised by one; its rules and recipes stay in
it, and `agility::restore` takes it back. The command `kmipkit-agility-server
deprecate` [does the same](../agility/central-server.md). A program that
listens stops applying the policy, and the server's status says so
([`policy_deprecate.cpp`](../../bindings/cpp-agility/examples/policy_deprecate.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_deprecate.cpp#deprecate -->
```cpp
// Deprecated: a new version of the file, serial raised, with deprecated: true; its rules and
// recipes stay in it.
std::cout << agility::deprecate(folder, "payments") << ": deprecated\n";
told(changes.expect(Kind::Deprecated));
try {
    make(client, guard);
    std::cerr << "a recipe of a deprecated policy was used\n";
    return 1;
} catch (const agility::AgilityError& refused) {
    if (refused.status() != agility::Status::Refused) {
        throw;
    }
    std::cout << "refused: " << examples::escaped(refused.what()) << '\n';
}
// Where the program stands, once its answer is there.
std::this_thread::sleep_for(std::chrono::milliseconds(500));
std::cout << "what the server knows:\n" << central.status();

// Restored: the next version, as it was.
agility::restore(folder, "payments");
told(changes.expect(Kind::Applied));
std::cout << "made " << make(client, guard) << " again\n";
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
/tmp/kmipkit-example-deprecate-4811/payments.yaml: deprecated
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
| `policy.check(client)` | Checks the server of `client`. Returns a `KmsReport`. The *Query* passes the client's hook, as any other request. If it fails, the client's own error; if its answer cannot be read, `AgilityError`. |
| `policy.check_async(pool)` | The same over an `AsyncPool`, as a `std::future`. From 1.4.0 on. |
| `policy.check_answer(answer, version)` | The same report from the answer to a *Query* of `Policy::kCheckAsks` that the program sent itself: nothing is sent. `answer` is its payload, as `send_raw` gives it, and `version` the version of KMIP it was asked over. An `AgilityError` if it cannot be read. From 1.3.0 on. |
| `store.check_with(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `InvalidPolicy` if the text `policy` is not valid. |
| `agility::check_with_server(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `Failed`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendor_identification`, `server_name`, `product_name`, `server_version`, none for what it does not say), the `version` of KMIP, `measured` (`MeasuredOn`: the product and the version whose verification it was compared with) and `recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `recipe` (its name), `can` (`Yes`, `No` or `Unknown`; an answer of a later library is `Unknown`) and `why`. |
| `CheckAnswer` | `cn`, `connection` (its number in the server's status), `outcome` and `has_trouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `KmsCheck` | `state` (`Checked`, `NoConnections`, `Invalid`, `Unsupported`, `NotConnected`, `NoAnswer`, `Failed`; `Other`, one of a later library), `connections` (with `Checked`, a `KmsCheck` for each: its `name`, and its `report` or the `error` that says why there is none) and `why` (with `Invalid` and `Failed`). |

The names, `why` and the `error` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does, with a helper
of its own.
The `error` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `can`
the server does not know is `Unknown`, a state `Failed`, and a report it
cannot read an `error` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`policy_check.cpp`](../../bindings/cpp-agility/examples/policy_check.cpp)):

<!-- cpp-example: bindings/cpp-agility/examples/policy_check.cpp#alone -->
```cpp
auto client = Client::connect(examples::options());
const auto policy = agility::Policy::from_yaml(kNext);
show("", policy.check(client));
```

and the server:

<!-- cpp-example: bindings/cpp-agility/examples/policy_check.cpp#ask -->
```cpp
// The program says which of its KMSs may be checked: here two names for one KMS.
store.check_with("main", kms);
store.check_with("backup", kms);
const auto guard = store.guard(agility::Mode::Enforce);

// The server asks every program, for 10 seconds at most. Just started, the program may not
// listen yet: asked again, for 10 seconds.
const auto until = std::chrono::steady_clock::now() + 10s;
auto answers = central.check(kNext, "*", 10s);
while (!checked(answers) && std::chrono::steady_clock::now() < until) {
    std::this_thread::sleep_for(100ms);
    answers = central.check(kNext, "*", 10s);
}
for (const auto& answer : answers) {
    std::cout << examples::escaped(answer.cn) << ": " << to_string(answer.outcome.state)
              << '\n';
    for (const auto& kms_check : answer.outcome.connections) {
        std::cout << "  " << examples::escaped(kms_check.name) << ": ";
        if (!kms_check.report) {
            std::cout << "not checked: " << examples::escaped(*kms_check.error) << '\n';
            continue;
        }
        const auto version = kms_check.report->version;
        std::cout << "KMIP " << (version ? to_string(*version) : "not known") << '\n';
        show("    ", *kms_check.report);
    }
}
```

The `json` of a `KmsReport`, of a `CheckAnswer` and of a `ClientReport` is the document that [every language gives](../agility.md#the-reports-as-json)
(from 1.6.0 on).

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
bindings/cpp-agility/build/examples/agility_example_policy docs/agility/samples/payments.yaml
```

`agility_example_central`, `agility_example_policy_check`,
`agility_example_policy_targeting` and `agility_example_policy_deprecate` also
need `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
`localhost` and its key, signed by the authority of `KMIP_CA`; the first two,
the server's folder as their argument.

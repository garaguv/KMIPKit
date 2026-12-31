# Crypto-agility in C

Part of the [C guide](../c-abi.md). The library `kmipkit_agility_c` applies
a policy kept outside the program to every request a client sends, and
makes keys as the policy's recipes say. What a policy says and how it is
applied, in every language: [Crypto-agility](../agility.md). The format of
a policy: [its reference](../agility/policy-format.md).

It is a library of its own, next to the core's `kmipkit_c`, and a program
links both. What passes between them is TTLV and values of C, never a type
of either
([decision 0036](../decisions/0036-crypto-agility-a-package-of-its-own.md)).
The functions that join them, `kmip_agility_hook` and those that take a
`kmip_client`, are `static inline` in the header `kmipkit_agility.h`,
written with the functions of `kmipkit.h`.

It has what a program uses of the Rust crate: policies, signatures, the
guard, keys by recipe, keys by name with their rotation and the inventory,
migration, re-encryption and two signatures, the store, the central server with its commands, and whether a KMS can make
the keys.

What crypto-agility does not do, in any language (it reads no calendar,
rotates nothing by itself, destroys no key):
[what it is not](../agility.md#what-it-is-not).

## From a release archive

Every version from 1.0.0 on, tagged `c-agility-vX.Y.Z`, has an archive for
each platform of the core's ([the list](../releases.md#what-a-release-contains)):
the header, the shared and the static library and, on Linux and macOS, a
`kmipkit_agility.pc`. It needs the core's archive, of the version its
`README.txt` names or a newer one of the same ABI. Both can be unpacked
anywhere (below, `X.Y.Z` is the version of one and `A.B.C` of the other):

```sh
agility=$PWD/kmipkit_agility_c-X.Y.Z-linux-x86_64
core=$PWD/kmipkit_c-A.B.C-linux-x86_64
export PKG_CONFIG_PATH=$agility/lib/pkgconfig:$core/lib/pkgconfig
cc program.c $(pkg-config --cflags --libs kmipkit_agility) \
   -Wl,-rpath,$agility/lib -Wl,-rpath,$core/lib
```

### The ABI

The library has the version of its binary interface, apart from the core's and
by the same rule ([releases](../releases.md#the-abi-of-the-c-library)):
`KMIP_AGILITY_ABI_VERSION` in the header, `3` from 2.0.0 on, and
`kmip_agility_abi_version()` in the library that runs. A program built for one
number runs with the release its header came from, or a newer one of the same
number, and can check it before anything else:

```c
if (kmip_agility_abi_version() != KMIP_AGILITY_ABI_VERSION) {
    fprintf(stderr, "kmipkit_agility_c has ABI %u, this program was built for %u\n",
            (unsigned)kmip_agility_abi_version(), (unsigned)KMIP_AGILITY_ABI_VERSION);
    exit(1);
}
```

In an archive the shared library is named for it, which is also its soname:
`libkmipkit_agility_c.so.3` (macOS: `libkmipkit_agility_c.3.dylib`), with the
link `libkmipkit_agility_c.so` (`.dylib`) to build with.

## Building and linking

From the root of the repository:

```sh
cargo build --release -p kmipkit-ffi -p kmipkit-agility-ffi
cc -std=c11 -Icrates/kmipkit-ffi/include -Icrates/kmipkit-agility-ffi/include \
   program.c -Ltarget/release -lkmipkit_agility_c -lkmipkit_c -lpthread \
   -Wl,-rpath,$PWD/target/release -o program
```

`-Wl,-rpath` is where the program looks for the shared libraries when it starts;
without it, it does not find them there
([from the repository](building.md#from-the-repository-without-installing)).

The shared libraries and the static ones (`libkmipkit_agility_c.a` with
`libkmipkit_c.a`, `-lssl -lcrypto -lpthread -ldl -lm`) both link into one
program; each static one carries its own copy of Rust's standard library,
and the linker takes one. Both ways are tested on Linux with GCC
(`crates/kmipkit-agility-ffi/tests/c.rs`). On macOS and Windows the release
tries the shared library of each archive, and not the static one.
`make -C crates/kmipkit-agility-ffi dist DISTDIR=<directory>` makes the tree
of a release archive, on Linux and macOS.

## The pieces

| Function | What it does |
|---|---|
| `kmip_agility_policy_from_file(path, &policy, &error)`, `kmip_agility_policy_from_yaml(text, ...)` | Reads a policy and checks it whole. Fails with `KMIP_AGILITY_STATUS_IO` if the file cannot be read, and `KMIP_AGILITY_STATUS_INVALID_POLICY` if it is not a valid policy: `kmip_agility_error_line`, `_column` and `_key` say where, `kmip_agility_error_message` why. |
| `kmip_agility_policy_name`, `_version`, `_serial`, `_deprecated`, `_recipe_count`, `_recipe_name` | What a policy says. The version is the first 16 hexadecimal digits of the SHA-256 of its text, signature included. |
| `kmip_agility_policy_recipe(policy, recipe, &request, &rotate_every, &error)` | What the recipe says: what it makes and the attributes it sets, in a `kmip_agility_key_request` (each list in TTLV, for `kmip_item_decode`), and its `rotate_every` in seconds, 0 if it has none. As written: with no name and no mark. Freed with `kmip_agility_key_request_free`. From 1.3.0 on, as the next. |
| `kmip_agility_policy_under(policy, floor, &limited, &error)` | A new policy: `policy` limited by `floor`, whose rules come first, are always applied, and are named `floor/<rule>`. Its recipes are not used. `KMIP_AGILITY_STATUS_INVALID_POLICY` if a recipe of `policy` breaks one. |
| `kmip_agility_guard_new(policy, mode, &guard, &error)` | A guard with a copy of `policy`, in `KMIP_AGILITY_MODE_ENFORCE`, `_WARN` (every rule is reported, past a refusal) or `_OFF`. Its functions may be called from any thread. |
| `kmip_agility_hook`, with the guard as its `user` | The request hook to give to `kmip_client_set_request_hook`, or in `kmip_options` (`request_hook`, `request_hook_user`) for a pool: every request of the client goes through the policy. A message the guard cannot read is refused, not sent. |
| `kmip_agility_guard_set_policy`, `_set_mode`, `_mode`, `_policy_count`, `_policy` | Another policy, another mode, for the requests from now on; the policies in force. |
| `kmip_agility_guard_policies(guard, &stored, &error)` | The policies in force taken at once, in a list that does not change (`kmip_agility_stored_count`, `_policy`, freed with `kmip_agility_stored_free`; no fingerprint). With a store, or another thread that sets the policy, they may change between `_policy_count` and `_policy`. |
| `kmip_agility_guard_on_finding(guard, listener, user, &error)` | Calls `listener` with each `kmip_agility_finding`: the policy, the rule, `KMIP_AGILITY_FINDING_REFUSED`, `_WARNED`, `_FILLED`, `_UNAVAILABLE` or `_NOT_MARKED` (the program wrote the attribute the mark goes in: sent unmarked), the operation (`KMIP_OPERATION_*`), a message, and whether it was applied; 0 is a kind of a later library. On the thread that sends the request, maybe several at once; it must be quick and safe to call from several threads. Once `on_finding` with null, or `kmip_agility_guard_free`, returns, it is called no more: `user` may be freed. The listener may use its guard (a request of its own is decided, and told, on the same thread), but not free it, nor change any listener, its own or another's (`KMIP_STATUS_INVALID_ARGUMENT`). Two listeners must not each free the other's guard or store: they would wait for each other for ever. |
| `kmip_agility_guard_set_tag(guard, tag, &error)`, `_tag` | Where the guard writes which policies each object was made under: `KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION` (the default), `_VENDOR_ATTRIBUTE` (of the vendor `KMIP_AGILITY_TAG_VENDOR`, named `KMIP_AGILITY_TAG_ATTRIBUTE`), `_DESCRIPTION` or `_OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)). |
| `kmip_agility_create_key(client, guard, recipe, name, &created, &agility_error, &error)` | Makes the key the recipe says, named `name` (a pair: the private key `name`, the public key `name` + `KMIP_AGILITY_PUBLIC_SUFFIX`), and gives its identifiers in a `kmip_agility_created`, freed with `kmip_agility_created_free`. Each is a `kmip_id`: pass it whole to the next request, since a server of KMIP 3.0 may name its keys with a *Reference*; its text is `.text`. On failure `agility_error` is set if the guard refused before anything was sent (no such recipe, or its policy deprecated: `KMIP_STATUS_REFUSED`), `error` if sending failed. |
| `kmip_agility_guard_key_request(guard, recipe, name, version, &request, &error)` | The request `kmip_agility_create_key` sends, with the mark: its `kind`, `KMIP_AGILITY_KEY_OBJECT` (a *Create*) or `KMIP_AGILITY_KEY_PAIR`, and each list of attributes in TTLV, for a batch or a pool. Freed with `kmip_agility_key_request_free`. |
| `kmip_agility_guard_decide(guard, message, len, &decision, &error)` | What the policies say of a request message, however large: what the hook answers. For a binding that writes its own hook. `decision` is emptied first, without freeing what it pointed to; a verdict the library does not know is `KMIP_AGILITY_VERDICT_REFUSE`, and the hook sends a message only on `KMIP_AGILITY_VERDICT_SEND` or `_FILL`. `kmip_agility_decision_free` wipes the message to send, which may hold a key. |
| `kmip_agility_signing_key_from_pem`, `kmip_agility_signing_key_sign` | Signs a policy: its text with the signature as the last line ([signed policies](../agility/policy-format.md#signed-policies)), with SHA-256 if its key signs a digest. `KMIP_AGILITY_STATUS_SIGNATURE` if a key cannot be read, or the signature made. |
| `kmip_agility_signing_key_sign_with(key, text, digest, &signed_text, &error)` | The same with another digest, `"sha384"` for example ([which ones](../agility/policy-format.md#signed-policies)); null for a key that signs the text itself. From 1.3.0 on. |
| `kmip_agility_trusted_key_from_pem`, `kmip_agility_policy_from_signed_yaml(text, keys, count, ...)` | Reads a policy that must be signed by one of `keys`. |

Every object is freed by its `_free` function; text the library returns
as `char *` by `kmip_agility_string_free`; an error by
`kmip_agility_error_free`. A refusal of the policy is a failure of the
core's call, `KMIP_STATUS_REFUSED`, with the rule in its message.

The library's logs are turned on as the core's are, by `KMIPKIT_LOG` and
`KMIPKIT_LOG_FILE`
([the library's logs](../diagnostics.md#the-librarys-logs)), read when it
is first used, or by the program, with `kmip_agility_log_set(level, function,
context)`, from 1.6.0 on: the levels, the function and the rules are those of the
core's `kmip_log_set`, which does not reach them. `kmip_agility_log_level()` is the
level they are at.

The files of vendors and of server profiles that a program loads into the core serve a store too, once the
program has joined the two, from 1.6.0 on. The other languages do it by themselves:

```c
kmip_loaded_also(kmip_agility_loaded);
```

`kmip_loaded_function`, the type of that function, and `KMIP_LOADED_PROFILE` and `KMIP_LOADED_VENDOR`, what it is
told that a text is, are between the two libraries: a program uses none.

## Making keys by recipe, and a refusal

The program asks for a `payments-dek` and names no algorithm; a DES key is
refused before the request leaves
([`policy.c`](../../crates/kmipkit-agility-ffi/examples/policy.c), with the
policy [`payments.yaml`](../agility/samples/payments.yaml)). The guard is
given to the connection:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy.c#guard -->
```c
const char *path = argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml";
kmip_agility_policy *policy = NULL;
kmip_agility_error *problem = NULL;
if (kmip_agility_policy_from_file(path, &policy, &problem) != KMIP_STATUS_OK) {
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    return EXIT_FAILURE;
}
kmip_agility_guard *guard = NULL;
kmip_status made = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
kmip_agility_policy_free(policy); /* the guard has its own copy */
if (made != KMIP_STATUS_OK) {
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    return EXIT_FAILURE;
}

/* Every request of this client goes through the policy. */
kmip_options options = common_options();
options.request_hook = kmip_agility_hook;
options.request_hook_user = guard;
```

and the program uses it:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy.c#example -->
```c
static int example(kmip_client *client, const kmip_agility_guard *guard)
{
    kmip_error *error = NULL;
    kmip_agility_error *refused = NULL;

    /* 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
     *    encrypt and decrypt. The program names no algorithm. */
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &refused, &error);
    if (status != KMIP_STATUS_OK) {
        if (refused != NULL) {
            fprintf(stderr, "error: %s\n", kmip_agility_error_message(refused));
            kmip_agility_error_free(refused);
            return EXIT_FAILURE;
        }
        return common_report(status, error);
    }
    printf("made %s as the recipe payments-dek says\n", key.unique_identifier.text);

    /* 2. A DES key: the rule "no-des" refuses it, and nothing is sent. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request legacy = KMIP_CREATE_REQUEST_INIT;
    status = kmip_create_request_set_symmetric_key(&legacy, attributes,
                                                   KMIP_CRYPTOGRAPHIC_ALGORITHM_DES, 64, &error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &legacy, &created, &error);
    }
    int outcome = EXIT_SUCCESS;
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused, as the policy says: %s\n", kmip_error_message(error));
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the policy did not refuse a DES key\n");
        common_retire(client, created.unique_identifier);
        outcome = EXIT_FAILURE;
    } else {
        common_print_error(status, error);
        outcome = EXIT_FAILURE;
    }
    kmip_error_free(error);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);

    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return outcome;
}
```

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
make -C crates/kmipkit-agility-ffi/examples
crates/kmipkit-agility-ffi/examples/policy
```

The server is named as for every C example (`KMIP_HOST`, `KMIP_PORT`,
`KMIP_CA`, `KMIP_CERT`, `KMIP_KEY`: [`common.h`](../../crates/kmipkit-ffi/examples/common.h)).

## Keys by name, rotation and the inventory

What each does, and what to be careful with, in every language:
[keys by name, rotation and the inventory](../agility.md#keys-by-name-rotation-and-the-inventory).
Two things the program does itself: it activates a key it has just made, and
it keeps the identifier of the key with the data it encrypts.

| Function | What it does |
|---|---|
| `kmip_agility_key(client, guard, name, &found, &agility_error, &error)` | Finds the *Active* key named `name`. `found` is a `kmip_agility_step` from `KMIP_AGILITY_STEP_INIT`, freed with `kmip_agility_step_free`: its `unique_identifier` is the key. |
| `kmip_agility_key_or_create(client, guard, recipe, name, &found, &agility_error, &error)` | The *Active* key named `name`, compared with the recipe (its type, algorithm, length, usage mask, *Sensitive*, *Extractable*, *Protection Storage Mask*, *NIST Key Type* and the mark; nothing else, as its *Object Group*), or a new one if nobody has the name: *Active* too, unlike that of `kmip_agility_create_key`. `created` of `found` says whether this call made it, and `left`, what else it may have made. Symmetric keys. On a server that repeats names (Eviden KMS does), two programs at once may make two: make its keys from one place. From 2.0.0 on. |
| `kmip_agility_rotate(client, guard, recipe, name, offset, &rotated, &agility_error, &error)` | Gives it new material. `offset` is null, or the seconds until the new key is *Active*. `rotated` is a `kmip_agility_step` from `KMIP_AGILITY_STEP_INIT`, freed with `kmip_agility_step_free`: the `unique_identifier` of the new key and, for a pair, its `public_key`, each a `kmip_id`; the `problems`; and the `json`, with the key replaced and the states. |
| `kmip_agility_rotate_if_due(...)`, with the same arguments | The same if the key is older than the `rotate_every` of its recipe. If not, `KMIP_STATUS_OK` and `rotated.unique_identifier.text` is null. |
| `kmip_agility_inventory(client, guard, page_size, &json, &agility_error, &error)` | Every key the client sees, as JSON, freed with `kmip_agility_string_free`. Next to each identifier the JSON has its kind, `unique_identifier_kind` for example, as a number of `KMIP_ID_*` (from 1.5.0 on); so has that of a rotation, a migration, the certificates and a renewal. `page_size` is the *Maximum Items* of each *Locate*; 0 is 500. |
| `kmip_agility_inventory_with(client, guard, &options, &json, &agility_error, &error)` | The same with a `kmip_agility_inventory_options` (from `KMIP_AGILITY_INVENTORY_OPTIONS_INIT`; null is the defaults): `page_size`, and `time_limit_ms`, how long it may take in all ([how long it may take](../agility.md#the-inventory)): 0, an hour; negative, for as long as it takes. With a null `guard` it is [the one without policies](#what-is-in-the-kms-without-policies). From 1.6.0 on. |
| `kmip_agility_inventory_export(json, format, &out, &agility_error)` | That JSON written as CSV (`KMIP_AGILITY_EXPORT_CSV`) or as a CycloneDX 1.6 CBOM (`KMIP_AGILITY_EXPORT_CBOM`), freed with `kmip_agility_string_free` ([the formats](../agility.md#the-inventory)). No request is sent. `KMIP_STATUS_INVALID_ARGUMENT` if `json` is not JSON or `format` is another number. The JSON is the program's: what it takes out of `keys`, or changes, is what is written. From 1.1.0 on. |

They send with the program's client, so each request goes through its hook
once. One of the two errors is set when they fail: `error` if sending failed,
with its status, and `agility_error` otherwise:

| Status | What it is |
|---|---|
| `KMIP_AGILITY_STATUS_NOT_FOUND` | No *Active* key has the name. If a *Pre-Active* one has, the message has its identifier. |
| `KMIP_AGILITY_STATUS_SEVERAL` | More than one has it. |
| `KMIP_AGILITY_STATUS_NOT_AS_RECIPE` | The key is not what the recipe says (from 1.6.0 on, *Sensitive* and not *Extractable* too), or its mark names another recipe. |
| `KMIP_AGILITY_STATUS_NOT_KNOWN` | The server did not say something that has to be known, or says what cannot be. |
| `KMIP_AGILITY_STATUS_EXPIRED` | The new key could not protect data, for the dates of the old one. |
| `KMIP_STATUS_REFUSED` | No policy in force has the recipe, or the policies refuse the request (`error`). |

If it was the *Re-key* that failed, and not because the server or the hook
refused it, the server may have made the key: before trying again, ask for it
by name ([why](../agility.md#rotating-a-key)).

Once the server has made the new key, a rotation succeeds whatever fails
afterwards, and `problems` says it, a bit for each kind:
`KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED`, `_NOT_ACTIVE`, `_DATES`,
`_REPLACED_NOT_ACTIVE`, `_NOT_MARKED`, `_UNREAD`, `_NOT_AS_RECIPE`
([what to do with each](../agility.md#rotating-a-key)). Any other bit is a
kind of a later library. The same in words is in the JSON:

```json
{
  "created": {"unique_identifier": "e1aa5671", "public_key": null, "state": 2, "public_state": null},
  "replaced": {"unique_identifier": "39c237f5", "public_key": null, "state": 3, "public_state": null},
  "problems": [{"kind": "not marked", "message": "why, with the identifier of the key"}]
}
```

The inventory:

```json
{
  "complete": true,
  "keys": [
    {
      "unique_identifier": "e1aa5671",
      "object_type": 2,
      "names": ["orders"],
      "state": 2,
      "algorithm": 3,
      "length": 256,
      "quantum_safe": true,
      "made_under": "in force",
      "policies": [{"name": "orders", "version": "4f0c9a1e22b7d310", "serial": 1}],
      "recipe": "orders-dek",
      "today": {"rules": "allowed"},
      "due": false,
      "error": null
    }
  ]
}
```

| Key | What it is |
|---|---|
| `complete` | `false` if the server did not give every key it says it has |
| `state`, `object_type`, `algorithm` | The numbers of KMIP (`KMIP_STATE_*`, `KMIP_OBJECT_TYPE_*`, `KMIP_CRYPTOGRAPHIC_ALGORITHM_*`); `null` if the server does not say it |
| `quantum_safe` | Whether it resists a quantum computer, from its algorithm and length; `null` if it is not known (from 1.1.0 on) |
| `made_under` | `in force`, `other`, `unmarked` or `unknown` |
| `policies`, `recipe` | What its mark says |
| `today.rules` | `allowed`, `refused` (with `policy`, `rule` and `why`) or `unknown` (with `why`) |
| `due` | Whether it is time to rotate it; `null` if it is not known |
| `error` | Why the key could not be read, or `null` |

[Without policies](#what-is-in-the-kms-without-policies), `made_under`, `policies`, `recipe`,
`today` and `due` are not there. A later library may add a key or a word. The texts come from the server:
escape them before printing them.

[`policy_rotate.c`](../../crates/kmipkit-agility-ffi/examples/policy_rotate.c)
does it all: it makes a key, encrypts, rotates it, reads what the old key
encrypted and looks at the inventory. The rotation:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_rotate.c#rotate -->
```c
/* Just made, it is not due: nothing happens. */
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_rotate_if_due(client, guard, "orders-dek", name, NULL, rotated,
                                        refused, error);
}
if (status == KMIP_STATUS_OK) {
    const bool due = rotated->unique_identifier.text != NULL;
    printf("rotated because it was due: %s\n", due ? "yes" : "no");
    /* New material now, whatever its age. */
    if (!due) {
        status = kmip_agility_rotate(client, guard, "orders-dek", name, NULL, rotated,
                                     refused, error);
    }
}
if (status == KMIP_STATUS_OK) {
    /* The new key was made all the same: whether the program can go on
     * with it depends on the kind of each problem, a bit. */
    printf("rotated, with problems: %s\n", rotated->problems != 0 ? "yes" : "no");
    if ((rotated->problems & KMIP_AGILITY_PROBLEM_NOT_ACTIVE) != 0) {
        printf("the program has to activate the new key\n");
    }
    printf("the states of both keys, and the problems in words: ");
    print_escaped(rotated->json);
}
```

The inventory:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_rotate.c#inventory -->
```c
/* Every key this client can see: a program reads it with a JSON
 * library. */
char *inventory = NULL;
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_inventory(client, guard, 0, &inventory, refused, error);
}
if (status == KMIP_STATUS_OK) {
    printf("every page was read: %s\n",
           strstr(inventory, "\"complete\":true") != NULL ? "yes" : "no");
    printf("both keys are in the inventory: %s\n",
           listed(inventory, old.unique_identifier.text) &&
                   listed(inventory, in_use.unique_identifier.text)
               ? "yes"
               : "no");
    /* The same inventory as a CycloneDX CBOM, for tools that read one. */
    char *cbom = NULL;
    status = kmip_agility_inventory_export(inventory, KMIP_AGILITY_EXPORT_CBOM, &cbom,
                                           refused);
    if (status == KMIP_STATUS_OK) {
        printf("the CBOM is CycloneDX 1.6: %s\n",
               strstr(cbom, "\"specVersion\": \"1.6\"") != NULL ? "yes" : "no");
    }
    kmip_agility_string_free(cbom);
}
kmip_agility_string_free(inventory);
```

What it prints against Eviden KMS (formerly Cosmian KMS) 5.30.0, which deactivates the key it
replaces (state 3):

```text
rotated because it was due: no
rotated, with problems: no
the states of both keys, and the problems in words: {"created":{"public_key":null,"public_state":null,"state":2,"unique_identifier":"217ee926-78f1-4091-b770-522709346e0b"},"problems":[],"replaced":{"public_key":null,"public_state":null,"state":3,"unique_identifier":"a17884e1-283b-4e83-bc1c-497160fde8c7"}}
the name leads to the new key: yes
the old order is read: yes
every page was read: yes
both keys are in the inventory: yes
the CBOM is CycloneDX 1.6: yes
```

These functions, and those of the next section, use one client, and wait. Over an
asynchronous pool, one call does each without waiting
([with an asynchronous pool](#with-an-asynchronous-pool)).

To send the requests your own way (a client of your own, a queue, one now and the
next tomorrow), drive the procedure yourself, as the header's `kmip_agility_run` does: `kmip_agility_guard_start`
begins a `kmip_agility_task` (from `KMIP_AGILITY_TASK_INIT`; its `kind` is a
`KMIP_AGILITY_TASK_*`), `kmip_agility_steps_next` gives a request, and
`kmip_agility_steps_answer` takes its answer, or why there is none, until the
`operation` of a step is 0. If a step has `next`, it and those after it go in
one message (a batch), with *Ephemeral* on the ones that say so, and each has
its answer. The object of a request is its `unique_identifier`, a `kmip_id` to
pass as it is. The `fields` of a request may have a plaintext: do not log them.
Give it every failure: once the server made a key it does not end the
procedure, and the identifier of the new key is not lost. Before that, a
request with no answer ends it: `kmip_agility_steps_next` fails with
`KMIP_AGILITY_STATUS_SENDING`, and the error is the one the program has. If the task had sent others
before, `kmip_error_set_later_request` makes it say so (from 1.6.0 on).

To cancel the procedure, give the steps a failure in place of the next answer: with no new key,
the procedure ends there; with one, go on until the last step, whose result has its identifier.

## Certificates that expire, and their renewal

From 1.2.0 on. What each does, what the server is asked and what to do with each
problem, in every language: [Certificates](../certificates.md). Neither needs a
policy nor a guard: a client is enough.

| Item | What it is |
|---|---|
| `kmip_agility_certificates(client, within_seconds, page_size, &json, &agility_error, &error)` | The certificates the client sees, as JSON, freed with `kmip_agility_string_free`. `page_size` is the *Maximum Items* of each *Locate*; 0 is 500. |
| `kmip_agility_certificates_with(client, within_seconds, &options, &json, &agility_error, &error)` | The same with the options of [`kmip_agility_inventory_with`](#keys-by-name-rotation-and-the-inventory): the size of the pages, and how long it may take in all. From 1.6.0 on. |
| `kmip_agility_renew_certificate(client, &renewal, &renewed, &agility_error, &error)` | Has the server issue one again. `renewed` is a `kmip_agility_step` from `KMIP_AGILITY_STEP_INIT`, freed with `kmip_agility_step_free`: the `unique_identifier` of the new certificate, the `problems` (a bit for each kind, `KMIP_AGILITY_PROBLEM_*`; `KMIP_AGILITY_PROBLEM_NOT_AS_REPLACED` is only of a renewal) and the `json`. A new certificate made by a *Certify* is named with `KMIP_AGILITY_RENEWING_SUFFIX` until it takes the name. |
| `kmip_agility_renewal` | From `KMIP_AGILITY_RENEWAL_INIT`: the `certificate`, and if you want them the `offset`, in seconds; the `public_key`, that of a new pair of the server (both a `kmip_id`, a text or a *Reference* of KMIP 3.0); the `certificate_request`, a PKCS#10 one, DER or PEM; and the `attributes`, an *Attributes* structure in TTLV. |
| `kmip_agility_certificates_start`, `kmip_agility_renewal_start` | The same a request at a time, for another client: go on with `kmip_agility_steps_next`. |

The list fails only if the certificates cannot be listed. One whose dates are not
known is not one that lasts: tell somebody of it too.

What a renewal fails with, before there is a new certificate, is
`KMIP_AGILITY_STATUS_NOT_KNOWN` if the certificate or its *State* cannot be read,
`KMIP_AGILITY_STATUS_SEVERAL` if it is not known which one renews it and
`KMIP_STATUS_REFUSED` if what is asked cannot be done; or `error`, with that of the request.
The header has the format of the JSON.
Once there is one it does not fail: look at the problems before you install it.

The texts come from the server: escape them before they go to a terminal, as the
example does with `print_escaped` ([`certificate_expiry.c`](../../crates/kmipkit-agility-ffi/examples/certificate_expiry.c)). Without an argument it lists, and
with an identifier it renews that certificate:

<!-- c-example: crates/kmipkit-agility-ffi/examples/certificate_expiry.c#expiring -->
```c
/* Prints the certificates, those that expire marked in the JSON. */
static kmip_status expiring(kmip_client *client, kmip_agility_error **refused, kmip_error **error)
{
    const uint64_t within = 30 * 86400;
    char *json = NULL;
    kmip_status status = kmip_agility_certificates(client, within, 0, &json, refused, error);
    if (status == KMIP_STATUS_OK) {
        /* "expiring":true, or null: not known, which is not a no. */
        puts(json);
    }
    kmip_agility_string_free(json);
    return status;
}
```

<!-- c-example: crates/kmipkit-agility-ffi/examples/certificate_expiry.c#renew -->
```c
static kmip_status renew(kmip_client *client, const char *id, kmip_agility_error **refused,
                         kmip_error **error)
{
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate.text = id;
    /* Of a new key: renewal.public_key, or renewal.certificate_request. */
    kmip_agility_step renewed = KMIP_AGILITY_STEP_INIT;
    kmip_status status =
        kmip_agility_renew_certificate(client, &renewal, &renewed, refused, error);
    if (status == KMIP_STATUS_OK) {
        printf("renewed, with problems: %s\n", renewed.problems != 0 ? "yes" : "no");
        /* The new one, the old one and the problems: look at them before
         * you install it. The old one is still Active in the server. */
        puts(renewed.json);
    }
    kmip_agility_step_free(&renewed);
    return status;
}
```

## What is in the KMS, without policies

From 1.3.0 on. For a program that has no policies and wants to know what is
in the KMS: a client is enough, with no guard. What the CBOM says of a certificate, and what an
inventory without policies leaves out:
[the certificates in the CBOM](../agility.md#the-certificates-in-the-cbom) and
[without policies](../agility.md#without-policies).

| Item | What it is |
|---|---|
| `kmip_agility_inventory_without_policies(client, page_size, &json, &agility_error, &error)` | Every key the client sees, compared with nothing: the JSON of [`kmip_agility_inventory`](#keys-by-name-rotation-and-the-inventory) without `made_under`, `policies`, `recipe`, `today` and `due`, which are not there. `error` also says which attribute the server gave and cannot be read. `page_size` is the *Maximum Items* of each *Locate*; 0 is 500. |
| `kmip_agility_inventory_cbom(json, certificates, &out, &agility_error)` | The CBOM of the JSON of an inventory, with or without policies, and of the JSON `kmip_agility_certificates` gave; freed with `kmip_agility_string_free`. `kmip_agility_inventory_export` writes the keys only. No request is sent. `KMIP_STATUS_INVALID_ARGUMENT` if one of the two is not that JSON. |
| `kmip_agility_inventory_start` | The inventory a request at a time, for another client: go on with `kmip_agility_steps_next`. |

The texts of the inventory come from the server: escape them before they go to a terminal.
The CBOM is JSON, and has them escaped as JSON does.
[`kms_cbom.c`](../../crates/kmipkit-agility-ffi/examples/kms_cbom.c) prints the CBOM of a KMS and changes nothing:

<!-- c-example: crates/kmipkit-agility-ffi/examples/kms_cbom.c#cbom -->
```c
static kmip_status cbom(kmip_client *client, kmip_agility_error **refused, kmip_error **error)
{
    char *keys = NULL;
    char *certificates = NULL;
    char *written = NULL;
    kmip_status status =
        kmip_agility_inventory_without_policies(client, 0, &keys, refused, error);
    if (status == KMIP_STATUS_OK) {
        /* The time is for "expiring", which a CBOM does not say. */
        status = kmip_agility_certificates(client, 0, 0, &certificates, refused, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_inventory_cbom(keys, certificates, &written, refused);
    }
    if (status == KMIP_STATUS_OK) {
        /* What could not be read is there, in a property "kmipkit:error". */
        puts(written);
    }
    kmip_agility_string_free(written);
    kmip_agility_string_free(certificates);
    kmip_agility_string_free(keys);
    return status;
}
```

## Migration, re-encryption and two signatures

> [!WARNING]
> **The old key has the data.** Nothing here destroys a key: keep the old one while anything
> is under it, and store what was encrypted again whole before you let go of what it replaces.

What each does, and what to be careful with, in every language:
[another algorithm: migration](../agility.md#another-algorithm-migration).

| Function | What it does |
|---|---|
| `kmip_agility_migrate(client, guard, recipe, name, &migrated, &agility_error, &error)` | Replaces the key `name` if it is not what the recipe says now. `migrated` is as `rotated` above; `unique_identifier.text` is null if there was nothing to do. The new key is named with `KMIP_AGILITY_MIGRATING_SUFFIX` until it gets the name. |
| `kmip_agility_migrate_with(client, guard, recipe, name, options, &migrated, &agility_error, &error)` | The same with `options`: with `KMIP_AGILITY_OPTION_WITHOUT_TRIAL`, without the [trial of a new pair](../agility.md#the-trial-of-a-new-pair), for a program that may not sign. From 2.0.0 on. |
| `kmip_agility_plan_migration(client, guard, recipe, name, &plan, &agility_error, &error)` | [what it would do](../agility.md#what-it-would-do), without doing it: the `json` of `plan`, whose `text` says it all; null if there is nothing to do. From 2.0.0 on. |
| `kmip_agility_reencrypt(client, guard, recipe, name, &encrypted, parameters, options, &reencrypted, &agility_error, &error)` | Encrypts under the key in use what an old key encrypted. `parameters` is a `kmip_item` with the *Cryptographic Parameters* for the new data (with GCM, CCM, CTR, OFB, CFB or ChaCha20, with *Random IV*), or null for the key's own. `reencrypted.encrypted` is the new data, null if that key had encrypted it already. The key of `encrypted` has to be the one in use or one it replaced, by the server's links, and the data has to have a tag: other data is `KMIP_STATUS_REFUSED`, and is not decrypted (from 1.6.0 on). |
| `kmip_agility_reencrypt_with_old_keys(client, guard, recipe, name, &encrypted, parameters, options, old_keys, old_keys_count, &reencrypted, &agility_error, &error)` | The same, with the old keys whose data is encrypted again: an array of pointers to `kmip_agility_old_key`. The key and the parameters of `encrypted` have to be those of one of them ([why](../agility.md#re-encrypting-what-the-old-key-encrypted)). From 1.6.0 on; `kmip_agility_task` has them too. |
| `kmip_agility_sign_dual(client, guard, &one, &other, data, &signed_, &agility_error, &error)` | Two signatures of `data`, with the keys of two `kmip_agility_sign_with` (a recipe, a name, and parameters if needed): `signed_.signatures`, in the same order. With a rule on the hash, write it in the parameters of an RSA or ECDSA key ([how the rules are applied](../agility.md#two-signatures)). `data` may be empty, and not null. |
| `kmip_agility_verify_dual(client, guard, data, one, other, options, &checked, &agility_error, &error)` | `KMIP_STATUS_OK` if the two are what `options` asks for, and only then. `checked.checks` says what each is. |

Each result is a `kmip_agility_step`, from `KMIP_AGILITY_STEP_INIT`, freed with
`kmip_agility_step_free`, and what it points to belongs to it. Three more
structures go in or out, each from its `_INIT` macro:

| Structure | What it has |
|---|---|
| `kmip_agility_encrypted` | All that *Decrypt* needs: `unique_identifier` of the key, a `kmip_id` (keep its `kind` too), `data`, `iv_counter_nonce`, `authenticated_encryption_tag`, `authenticated_encryption_additional_data` and `cryptographic_parameters`. Store all of it, and the old one until then. |
| `kmip_agility_old_key` | What the program knows of an old key: `unique_identifier`, a `kmip_id`, and the `cryptographic_parameters` the data under it has to say, all of them; null if it has to say none. |
| `kmip_agility_signature` | `public_key`, a `kmip_id` (keep its `kind` too), `signature` and `cryptographic_parameters`. |

Their parameters are a structure in TTLV, from `kmip_item_encode`: bytes to
store as they are. Bytes that are null are not there.

With `options` 0 each is as safe as it can be:

| Option | What it accepts |
|---|---|
| `KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT`, of `reencrypt` | The plaintext comes to this program and goes back. It is never given nor logged, and the two libraries wipe the memory it was in. |
| `KMIP_AGILITY_OPTION_ONE_IS_ENOUGH`, of `verify_dual` | One valid signature. |
| `KMIP_AGILITY_OPTION_ACCEPT_DENIED`, of `verify_dual` | A signature whose key or parameters the policies in force refuse, or when none is in force. |
| `KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY`, of `verify_dual` | One whose private key the server does not say, as of a public key imported alone. |

They fail as a rotation does, and with four statuses more. The functions read
the data of the error, which belongs to it:

| Status | What it is |
|---|---|
| `KMIP_AGILITY_STATUS_UNFINISHED` | Of a migration: there are keys of an earlier one it does not go on with. `kmip_agility_error_named(error)` is the key with the name, or null; `kmip_agility_error_replaced(error, index)` the old keys, from 0 to the first null: **the data is under them, do not destroy them**; `kmip_agility_error_waiting(error, index)` the new ones. Each is a `const kmip_id *`, which belongs to the error. The message says what to do. Of `kmip_agility_key_or_create` (from 2.0.0 on): a key waits for the name; the same migration, called again, ends that. |
| `KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED` | The server cannot re-encrypt without giving the plaintext, and the program did not allow it. |
| `KMIP_AGILITY_STATUS_WRONG_DATA` | What the server encrypted is not the same data, or has no tag: keep the old. |
| `KMIP_AGILITY_STATUS_NOT_VERIFIED` | The signatures are not what was asked for. `kmip_agility_error_check(error, index)` is what each is (`KMIP_AGILITY_CHECK_VALID`, `_INVALID`, `_DENIED`, `_UNKNOWN`; 0 if it was not looked at, being one key or one signature twice, or two keys of the same algorithm and length), and `kmip_agility_error_check_why` why. Take any other number as not known. |
| `KMIP_AGILITY_STATUS_INTERRUPTED` | `kmip_agility_key_or_create` stopped after its *Create*, which was done or may have been. `kmip_agility_error_left(error, index)` is what is in the server, `kmip_agility_error_during` what did not go well and `kmip_agility_error_may_repeat` whether to call again. From 2.0.0 on. |

A migration has four kinds of problem more than a rotation,
`KMIP_AGILITY_PROBLEM_NOT_LINKED`, `_OTHER_NAMES` and, from 2.0.0 on, `_NOT_TRIED` and
`_WRONG_ANSWER`; both have
`KMIP_AGILITY_PROBLEM_NOT_AS_RECIPE`, a new key that is not what was asked for
([what to do with each](../agility.md#replacing-a-key)). With
`KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED` it stopped before its end: call it
again. If the request that makes the key fails without an answer, the server
may have made it: the next call finds it and says so. A re-encryption and a
verification change nothing on the server.

[`policy_migrate.c`](../../crates/kmipkit-agility-ffi/examples/policy_migrate.c)
does it all, in a policy that asks for 256 bits where it asked for 128. The
migration:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_migrate.c#migrate -->
```c
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_migrate(client, guard, "archive-dek", name, migrated, refused, error);
}
if (status == KMIP_STATUS_OK) {
    /* The new key was made all the same: with a problem that the name
     * did not move, migrate again goes on with it. */
    printf("migrated: %s, with problems: %s\n",
           migrated->unique_identifier.text != NULL ? "yes" : "no",
           migrated->problems != 0 ? "yes" : "no");
    kmip_agility_step again = KMIP_AGILITY_STEP_INIT;
    status = kmip_agility_migrate(client, guard, "archive-dek", name, &again, refused, error);
    printf("there is nothing more to migrate: %s\n",
           status == KMIP_STATUS_OK && again.unique_identifier.text == NULL ? "yes" : "no");
    kmip_agility_step_free(&again);
}
```

What the old key encrypted, `kept`, under the new one:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_migrate.c#reencrypt -->
```c
/* First without the plaintext leaving the server; if it cannot, this
 * program accepts that it comes and goes back. */
kmip_agility_step moved = KMIP_AGILITY_STEP_INIT;
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_reencrypt(client, guard, "archive-dek", name, &kept, gcm_random, 0,
                                    &moved, refused, error);
}
if (status == KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED) {
    printf("the server needs the plaintext to come to the program\n");
    kmip_agility_error_free(*refused);
    *refused = NULL;
    status = kmip_agility_reencrypt(client, guard, "archive-dek", name, &kept, gcm_random,
                                    KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT, &moved, refused,
                                    error);
}
if (status == KMIP_STATUS_OK && moved.encrypted != NULL) {
    /* Here a program stores all of `moved.encrypted`, and only then
     * drops `kept`. */
    status = read_letter(client, moved.encrypted, gcm, error);
}
kmip_agility_step_free(&moved);
```

Two signatures, and whether both are good:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_migrate.c#sign -->
```c
kmip_agility_sign_with one = KMIP_AGILITY_SIGN_WITH_INIT;
one.recipe = "archive-rsa";
one.name = rsa;
/* An RSA key has to be told how it signs; Ed25519 has one way. */
const int32_t salt = 32; /* that of the digest */
kmip_cryptographic_parameters fields = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
fields.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
fields.padding_method = KMIP_PADDING_METHOD_PSS;
fields.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
fields.salt_length = &salt;
fields.mask_generator = KMIP_MASK_GENERATOR_MGF1;
fields.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
kmip_item *pss = kmip_item_cryptographic_parameters(&fields);
kmip_buffer parameters = KMIP_BUFFER_INIT;
kmip_status status = kmip_item_encode(pss, KMIP_ENCODING_TTLV, NULL, &parameters, error);
kmip_item_free(pss);
one.cryptographic_parameters = (kmip_bytes){parameters.data, parameters.len};
kmip_agility_sign_with other = KMIP_AGILITY_SIGN_WITH_INIT;
other.recipe = "archive-ed25519";
other.name = ed25519;
const kmip_bytes contract = bytes_of("contract 1");
kmip_agility_step dual = KMIP_AGILITY_STEP_INIT;
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_sign_dual(client, guard, &one, &other, contract, &dual, refused,
                                    error);
}
kmip_buffer_free(&parameters);
if (status != KMIP_STATUS_OK) {
    return status;
}
kmip_agility_step checked = KMIP_AGILITY_STEP_INIT;
status = kmip_agility_verify_dual(client, guard, contract, dual.signatures[0],
                                  dual.signatures[1], 0, &checked, refused, error);
/* Only KMIP_STATUS_OK means that both are good. */
if (status == KMIP_STATUS_OK) {
    printf("the two signatures: %s, %s\n", check(checked.checks[0]), check(checked.checks[1]));
}
kmip_agility_step_free(&checked);
```

What it prints against Eviden KMS 5.30.0, which does not keep the plaintext
between two requests of a message:

```text
migrated: yes, with problems: no
there is nothing more to migrate: yes
the server needs the plaintext to come to the program
the letter is read with the new key: yes
the two signatures: valid, valid
with one altered, refused: not valid, valid
if one is enough: not valid, valid
```

## Rolling out a stricter policy

A stricter policy is first tried in Warn mode: every request still goes
out, and what the policy would refuse is told to a listener. Then it is
enforced (`kmip_agility_guard_set_mode`), and the same request is refused. A policy can also be
replaced while the program runs (`kmip_agility_guard_set_policy`), as a store does at each new
version ([`policy_rollout.c`](../../crates/kmipkit-agility-ffi/examples/policy_rollout.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_rollout.c#rollout -->
```c
/* 1. Warn mode: the key is made, and the finding says what would be
 *    refused. */
if (kmip_agility_guard_on_finding(guard, report, NULL, &problem) != KMIP_STATUS_OK) {
    return failed(problem);
}
kmip_status status = short_key(client, "warn mode", &error);
if (status != KMIP_STATUS_OK) {
    return common_report(status, error);
}

/* 2. Enforced: the same request is refused, and nothing is sent. */
if (kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_ENFORCE, &problem) != KMIP_STATUS_OK) {
    return failed(problem);
}
status = short_key(client, "the enforced policy did not refuse a 128-bit key", &error);
if (status != KMIP_STATUS_REFUSED) {
    return status == KMIP_STATUS_OK ? EXIT_FAILURE : common_report(status, error);
}
printf("enforced: refused: %s\n", kmip_error_message(error));
kmip_error_free(error);
error = NULL;

/* 3. A new policy, put in force while the program runs: the requests
 *    sent from now on follow it. */
kmip_agility_policy *relaxed = NULL;
if (kmip_agility_policy_from_yaml(RELAXED, &relaxed, &problem) != KMIP_STATUS_OK) {
    return failed(problem);
}
status = kmip_agility_guard_set_policy(guard, relaxed, &problem);
kmip_agility_policy_free(relaxed); /* the guard has its own copy */
if (status != KMIP_STATUS_OK) {
    return failed(problem);
}
status = short_key(client, "policy relaxed", &error);
```

The listener, which says of each finding whether it was applied:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_rollout.c#report -->
```c
/* What the policy found: on the thread that sends the request. */
static void report(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    const char *what = finding->kind == KMIP_AGILITY_FINDING_REFUSED  ? "refused"
                       : finding->kind == KMIP_AGILITY_FINDING_WARNED ? "warned"
                       : finding->kind == KMIP_AGILITY_FINDING_FILLED ? "filled in"
                                                                       : "found";
    printf("policy %s, rule %s: %s%s: %s\n", finding->policy, finding->rule, what,
           finding->enforced ? "" : " (would be, once enforced)", finding->message);
}
```

Warn mode is the program's own setting. A rule that says `warn` in the
policy reports in every program that has it
([the two ways, as samples](../agility/samples/rollout/1-warn.yaml)).

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program learns what a stricter policy would do:

```c
static void report(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    fprintf(stderr, "policy %s, rule %s: %s%s\n", finding->policy, finding->rule,
            finding->message, finding->enforced ? "" : " (only reported)");
}
```

```c
kmip_agility_guard *guard = NULL;
kmip_agility_policy *policy = NULL;
kmip_agility_error *problem = NULL;
kmip_status status = kmip_agility_policy_from_file("payments.yaml", &policy, &problem);
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_WARN, &guard, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_guard_on_finding(guard, report, NULL, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_client_set_request_hook(client, kmip_agility_hook, guard, &error);
} else {
    fprintf(stderr, "%s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
}
kmip_agility_policy_free(policy);
```

**A hook without a guard refuses every request, in any mode**: do not set
`kmip_agility_hook` with a null guard, which is what a policy that could not be
read leaves.

## Which policies a key was made under

The guard writes them in the key, in an *Application Specific Information* of
the namespace `KMIP_AGILITY_TAG_NAMESPACE` ([the
mark](../agility.md#which-policies-each-object-was-made-under)). The program
reads it back with *Get Attributes*, and a *Locate* by the same text finds
every key made under the same versions, by the same recipe
([`policy_tag.c`](../../crates/kmipkit-agility-ffi/examples/policy_tag.c)).
Reading the mark:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_tag.c#read -->
```c
/* The mark of the key `id`, as the server keeps it, for the caller to free
 * with kmip_string_free; null if it has none. */
static kmip_status read_mark(kmip_client *client, kmip_id id, char **mark, kmip_error **error)
{
    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier = id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &request, &read, error);
    /* A key may have several, each of a namespace: the guard's is one. */
    for (size_t index = 0; *mark == NULL && index < kmip_attributes_count(read.attributes); index++) {
        const kmip_item *attribute = kmip_attributes_at(read.attributes, index);
        if (kmip_item_tag(attribute) != KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION) {
            continue;
        }
        char *space = kmip_item_copy_text(kmip_item_child(attribute, KMIP_TAG_APPLICATION_NAMESPACE));
        if (space != NULL && strcmp(space, KMIP_AGILITY_TAG_NAMESPACE) == 0) {
            *mark = kmip_item_copy_text(kmip_item_child(attribute, KMIP_TAG_APPLICATION_DATA));
        }
        kmip_string_free(space);
    }
    kmip_response_free(&read);
    kmip_item_free(wanted);
    return status;
}
```

Looking for it:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_tag.c#locate -->
```c
/* Every key made under the same versions, by recipe: those with the same
 * mark. */
static kmip_status find(kmip_client *client, const char *mark, kmip_id id, kmip_error **error)
{
    kmip_item *information = kmip_item_structure(KMIP_TAG_APPLICATION_SPECIFIC_INFORMATION);
    bool built = kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_NAMESPACE,
                                                           KMIP_AGILITY_TAG_NAMESPACE));
    built &= kmip_item_add(information, kmip_item_text(KMIP_TAG_APPLICATION_DATA, mark));
    kmip_attributes *attributes = kmip_attributes_new();
    built &= kmip_attributes_add_item(attributes, information);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = attributes;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    /* Without the whole mark, it would find other keys, or every object. */
    kmip_status status =
        built ? kmip_locate(client, &request, &found, error) : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        bool among = false;
        for (size_t index = 0; index < found.unique_identifiers.count; index++) {
            const char *one = found.unique_identifiers.items[index].text;
            among = among || (one != NULL && strcmp(one, id.text) == 0);
        }
        printf("a Locate by it finds %zu key(s), %s among them: %s\n", found.unique_identifiers.count,
               id.text, among ? "true" : "false");
    }
    kmip_response_free(&found);
    kmip_attributes_free(attributes);
    return status;
}
```

The client keeps apart the attributes it cannot read
(`KMIP_UNREADABLE_ATTRIBUTES_KEEP`), so that another attribute of the answer
does not hide the mark. What it prints against the fake server of the tests:

```text
policy "payments", version 2d44d300b9854cc3, serial 1
fake-1 was made under {"policies":[{"name":"payments","version":"2d44d300b9854cc3","serial":1}],"recipe":"payments-dek"}
a Locate by it finds 1 key(s), fake-1 among them: true
```

## Policies kept outside the program: the store

A **store** reads every policy of a **source**, keeps them up to date, and
puts each new version in force in the guards it gives
([the store, in every language](../agility.md#where-policies-are-kept-the-store)).

| Function | What it does |
|---|---|
| `kmip_agility_source_folder(path, &source, &error)` | Every policy in a folder: each `*.yaml` and `*.yml` file, the one that says its `name:`. |
| `kmip_agility_source_kmip(&connection, names, count, &source, &error)` | The policies `names` of a KMIP server, each the *Opaque Object* whose *Name* it is. With no names, the first guard fails with `KMIP_AGILITY_STATUS_UNAVAILABLE` and nothing is read. |
| `kmip_agility_source_central(&connection, &source, &error)` | A [central server](../agility/central-server.md): every policy it gives this program, and each new version it sends. |
| `kmip_agility_connection` | How the store connects: `host`, `port`, `ca_file`, `certificate_file` and `key_file` (both required: the store shows a client certificate, mutual TLS), `version`, a profile (`profile_product`, `profile_version`), `timeout_ms` (how long a whole request may take, and each wait to connect; 0: 30 seconds). Or, from 1.3.0 on and in place of all of these, `options` (the `kmip_options` of the core), with their `credentials` in TTLV. The store opens a connection of its own: the program's clients belong to the core's library. Starts as `KMIP_AGILITY_CONNECTION_INIT`. |
| `kmip_agility_profile_load_file(path, &error)`, `kmip_agility_profile_load_text(text, &error)` | Loads a [server profile](../profiles/format.md) into this library, for `profile_product`. Each library has its own: `kmip_agility_loaded` is how a program loads one for both. |
| `kmip_agility_vendor_load_file(path, &error)`, `kmip_agility_vendor_load_text(text, &error)` | Loads the [file of a vendor](../../vendors/README.md) into this library, for the `vendors` of `options`. From 1.6.0 on. |
| `kmip_agility_loaded` | What the program gives to the core once, `kmip_loaded_also(kmip_agility_loaded)`, so that each profile and each file of a vendor that it loads there, before or after, is loaded here too. From 1.6.0 on. |
| `kmip_agility_store_new(source, &options, &store, &error)` | A store that takes `source`. `kmip_agility_store_options` (from `KMIP_AGILITY_STORE_OPTIONS_INIT`; null is the defaults): `every_ms` (a thread that refreshes; 0, none), `floor`, `signed_by` and `signed_by_count` (null: no signature is asked for; not null with a count of 0 is `KMIP_STATUS_INVALID_ARGUMENT`, from 1.6.0 on), `reconnect_shortest_ms` and `reconnect_longest_ms`, `remember_serials` (the processes of one program may share the file, from 1.6.0 on; two programs need two), `when_unavailable` (`KMIP_AGILITY_UNAVAILABLE_KEEP_LAST` or `_REFUSE`). |
| `kmip_agility_store_guard(store, mode, &guard, &error)` | A guard of every policy of the store, kept up to date. The first reads every policy, and fails with `KMIP_AGILITY_STATUS_UNAVAILABLE` if one cannot be had, `KMIP_AGILITY_STATUS_INVALID_POLICY` if one cannot be put in force. |
| `kmip_agility_store_refresh(store, &changes, &error)` | Reads the source again; `kmip_agility_changes_count` and `kmip_agility_changes_at` say what changed. |
| `kmip_agility_store_on_change(store, listener, user, &error)` | Calls `listener` with each `kmip_agility_change`: the policy, `KMIP_AGILITY_CHANGE_APPLIED`, `_INVALID`, `_UNAVAILABLE`, `_AVAILABLE`, `_DEPRECATED`, `_WITHDRAWN` or `_KEPT`, and a message. On the thread that read the policy (the store's, the program's, or the connection to a central server), maybe two at once. Once `on_change` with null, or `kmip_agility_store_free`, returns, it is called no more: `user` may be freed. A listener may use its store (a refresh tells its changes on the same thread) and, from 1.5.0 on, free it, but not change any listener (`KMIP_STATUS_INVALID_ARGUMENT`), nor may two listeners each free the other's guard or store. |
| `kmip_agility_store_policies(store, &stored, &error)` | Every policy it holds, with its fingerprint (`kmip_agility_stored_count`, `_policy`, `_fingerprint`). A policy is lent for as long as the list; `kmip_agility_policy_clone` keeps a copy. |
| `kmip_agility_store_free(store)` | Stops its thread; its guards keep the policies they have. Until then the store goes on, whoever has its guards. Its own listener may call it (from 1.5.0 on): nothing is waited for there, so `user` has to live until that call, and one in progress on another thread, return. |

`kmip_agility_connection.options` takes the `kmip_options` of
`kmip_connect`, and nothing else beside it: the whole of a connection, over
HTTPS, in JSON or XML, with a certificate from memory or in PKCS#12,
credentials, a profile. The store reads the policies with it, and
`kmip_agility_store_check_with` checks a KMS with it. It has neither a trace nor a
request hook: [a client](#a-client-of-the-program) has them. A profile and a vendor
are ones that the crypto-agility library knows. A central server speaks TTLV over TLS only.
From 1.3.0 on.

```c
kmip_options kms = KMIP_OPTIONS_INIT;
kms.host = "kms.example.com";
kms.port = 9998;
kms.https = true;
kms.encoding = KMIP_ENCODING_JSON;
kms.ca_file = "ca.pem";
kms.certificate_file = "client.pem";
kms.key_file = "client.key";
kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
connection.options = &kms; /* copied by the call that takes the connection */
```

A credential other than a user name (`kmip_options.credentials`) is an item of
the other library: it goes in `connection.credentials`, an *Authentication*
structure in TTLV with a *Credential* for each, as `kmip_item_encode` writes it.

#### A password or a certificate that changes

The files a connection names are read again each time the store connects. A
password, a certificate in memory or a host are not: for one that changes
while the store lives, give in `connect` a function that says the connection,
and nothing else beside it but `connect_user`. The store calls it for each
connection it opens, and so does each check of
`kmip_agility_store_check_with`. From 1.5.0 on.

```c
/* The program's own; erase is explicit_bzero, or SecureZeroMemory on Windows. */
bool vault_read(void *vault, const char *name, char *text, size_t len);
void erase(void *memory, size_t len);

static void from_the_vault(void *user, kmip_agility_connecting *connecting)
{
    char password[128];
    if (!vault_read(user, "kms-password", password, sizeof password)) {
        kmip_agility_connecting_fail(connecting, "the vault does not answer", NULL);
        return;
    }
    kmip_options kms = KMIP_OPTIONS_INIT;
    kms.host = "kms.example.com";
    kms.ca_file = "ca.pem";
    kms.certificate_file = "client.pem";
    kms.key_file = "client.key";
    kms.username = "payments";
    kms.password = password;
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.options = &kms;
    kmip_agility_connecting_use(connecting, &connection, NULL); /* copied here */
    erase(password, sizeof password);
}
```

```c
void *vault = NULL; /* what vault_read takes */
kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
connection.connect = from_the_vault;
connection.connect_user = vault;
```

- **It is not called when the source is made**, but by the first guard, and
  then whenever the store needs another connection. An open one is used while
  it works.
- **The thread** is the one that opens the connection: the program's, or one of
  the library's. Two may call it at once.
- **If it fails**, or says nothing, it is as if the server could not be
  reached: the first guard fails with the reason, and later
  `when_unavailable` says what happens. The reason also goes to the logs, so
  it has no secret. A central server is never told it. Of several answers,
  the last one counts.
- **It has to return.** The store waits for it, and so do a refresh and
  `kmip_agility_store_free`. The time limits of the connection do not count
  it: give one to what it waits for.
- **It cannot wait for itself**: in it, a refresh or a guard of its store, and
  `kmip_agility_store_check_with`, are `KMIP_STATUS_INVALID_ARGUMENT`. Nor may it free the store.
- **`connect_user` lives** until `kmip_agility_store_free` returns
  (`kmip_agility_source_free`, if no store took the source). That of a check,
  also until `kmip_agility_store_check_with` returns for the same name. From
  then on the function is called no more, on any thread.

#### A client of the program

`kmip_agility_connecting_client(connecting, client, &error)`, in the function of
`connect`, makes the store use a client of the core, connected already: any, also one over a transport of the program
(`kmip_client_over`), with its trace, its request hook, its credentials and its
retries. The requests of the store are requests of that client. From 1.6.0 on.

```c
/* The program's own. */
void on_event(void *user, const kmip_event *event);

static void with_a_trace(void *user, kmip_agility_connecting *connecting)
{
    kmip_options kms = KMIP_OPTIONS_INIT;
    kms.host = "kms.example.com";
    kms.ca_file = "ca.pem";
    kms.certificate_file = "client.pem";
    kms.key_file = "client.key";
    kms.trace = on_event;
    kms.trace_user = user;
    kmip_client *client = NULL;
    if (kmip_connect(&kms, &client, NULL) != KMIP_STATUS_OK) {
        kmip_agility_connecting_fail(connecting, "the KMS cannot be reached", NULL);
        return;
    }
    kmip_agility_connecting_client(connecting, client, NULL); /* it is the library's now */
}
```

- **The client is the store's**, which closes it: give a new one each time. To the
  program it is freed from then on, also if the call fails.
- **For a central server** it is one that `kmip_client_serve` would take: not over HTTPS,
  nor with a connection for each request.
- Its functions are called on the thread that uses the connection, the program's or
  one of the library's, and maybe a moment after the store is closed.
- **What its trace, its hook and its transport use must live until the client is
  freed**, which for a central server may be after `kmip_agility_store_free`: the
  client may be waiting for the server then, and is freed when the server says
  something or the client's timeout ends. A program with something to free then
  fills a `kmip_relay` with `kmip_client_relay`, puts its own function in `close` and
  what it is called with in `close_user`, frees the client there first, with
  `kmip_client_free`, and gives the relay to `kmip_agility_connecting_relay`. The rest
  of `kmip_relay`, `kmip_relay_give` and `KMIP_RELAY_MESSAGE`, `KMIP_RELAY_CLOSED` and
  `KMIP_RELAY_FAILED` are what the two libraries tell each other: a program uses none.

A policy kept in a folder and changed while the program runs
([`store.c`](../../crates/kmipkit-agility-ffi/examples/store.c)). The store
and its guard:

<!-- c-example: crates/kmipkit-agility-ffi/examples/store.c#store -->
```c
/* 1. A store of the folder, and a guard that applies every policy in it. */
kmip_agility_source *source = NULL;
kmip_agility_store *store = NULL;
kmip_agility_guard *guard = NULL;
kmip_agility_error *problem = NULL;
kmip_status status = kmip_agility_source_folder(folder, &source, &problem);
if (status == KMIP_STATUS_OK) {
    /* The store takes the source. Options null: no thread of its own,
     * the program calls kmip_agility_store_refresh. */
    status = kmip_agility_store_new(source, NULL, &store, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_on_change(store, told, NULL, &problem);
}
if (status == KMIP_STATUS_OK) {
    /* The first guard reads every policy, and fails if one is invalid. */
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
}
if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    kmip_agility_store_free(store);
    return EXIT_FAILURE;
}
```

What it tells, as it reads:

<!-- c-example: crates/kmipkit-agility-ffi/examples/store.c#told -->
```c
/* What the store does: a real program logs it. */
static void told(void *user, const kmip_agility_change *change)
{
    (void)user;
    if (change->kind == KMIP_AGILITY_CHANGE_APPLIED) {
        printf("the store put a new version of %s in force\n", change->policy);
    } else {
        printf("the store says of %s: %s\n", change->policy, change->message);
    }
}
```

The example then makes a key, writes a version that also refuses ChaCha20
(in force at the next refresh: a ChaCha20 key is refused), and a version
with a mistake (reported; the previous one stays, and a key is still made).
Each version is written to another file of the folder and renamed over the
old one, so that the store never reads half a policy: `agility_write`, in
[`agility_common.h`](../../crates/kmipkit-agility-ffi/examples/agility_common.h),
which the examples share.

From a KMIP server, with a connection of the store's own:

```c
kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
connection.host = "kms.example.com";
connection.ca_file = "ca.pem";
connection.certificate_file = "client.pem";
connection.key_file = "client.key";
const char *names[] = {"payments"};
kmip_agility_source *source = NULL;
kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
options.every_ms = 60000; /* once a minute */
kmip_agility_store *store = NULL;
if (kmip_agility_source_kmip(&connection, names, 1, &source, NULL) == KMIP_STATUS_OK
    && kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK) {
    /* kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, ...) */
}
kmip_agility_store_free(store);
```

### From a KMIP server, and replacing it

The policy is an *Opaque Object* whose *Name* is the policy's, on the server
the keys are made in
([`policy_from_kmip.c`](../../crates/kmipkit-agility-ffi/examples/policy_from_kmip.c)).
The store reads it with a connection of its own (`kmip_agility_source_kmip`),
and again when the program calls `kmip_agility_store_refresh`, or every so
often with `every_ms`:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_from_kmip.c#store -->
```c
/* A store that reads the policy `name` from the server, with a connection
 * of its own; and a guard of it. Without every_ms, the program says when to
 * refresh. */
static kmip_status open_store(const char *name, kmip_agility_store **store,
                              kmip_agility_guard **guard, kmip_agility_error **problem)
{
    const kmip_options server = common_options();
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = server.host;
    connection.port = server.port;
    connection.ca_file = server.ca_file;
    connection.certificate_file = server.certificate_file;
    connection.key_file = server.key_file;
    connection.profile_product = server.profile_product;
    connection.profile_version = server.profile_version;
    kmip_agility_source *source = NULL;
    kmip_status status = kmip_agility_source_kmip(&connection, &name, 1, &source, problem);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, NULL, store, problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(*store, KMIP_AGILITY_MODE_ENFORCE, guard, problem);
    }
    return status;
}
```

Whoever administers the policies registers it. Before an object is removed,
its *Name* is read back, so that nothing of someone else's is removed:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_from_kmip.c#publish -->
```c
/* Keeps `text` on the server as an Opaque Object named `name`; `id`
 * receives its identifier, for the caller to free with common_free_id(). */
static kmip_status publish(kmip_client *admin, const char *name, const char *text, kmip_id *id,
                           kmip_error **error)
{
    kmip_item *object = kmip_item_structure(KMIP_TAG_OPAQUE_OBJECT);
    kmip_item_add(object, kmip_item_enumeration(KMIP_TAG_OPAQUE_DATA_TYPE, POLICY_DATA_TYPE));
    kmip_item_add(object,
                  kmip_item_bytes(KMIP_TAG_OPAQUE_DATA_VALUE, (const uint8_t *)text, strlen(text)));
    kmip_attributes *attributes = kmip_attributes_new();
    bool named = kmip_attributes_add_name(attributes, name, 0);
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    /* Without its name, nobody would find the policy again, nor remove it. */
    kmip_status status = named
                             ? kmip_register_request_set_object(&request, attributes, object, error)
                             : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_register(admin, &request, &registered, error);
    }
    if (status == KMIP_STATUS_OK) {
        *id = common_copy_id(registered.unique_identifier);
    }
    kmip_response_free(&registered);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
    return status;
}

/* Removes the object `*id`, once its Get Attributes says it is named
 * `name`: never an object of someone else's. One without text is accepted,
 * and left there. */
static void retire_policy(kmip_client *admin, kmip_id *id, const char *name)
{
    if (id->text == NULL) {
        return;
    }
    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_NAME);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier = *id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_error *error = NULL;
    if (kmip_get_attributes(admin, &request, &read, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "could not read the name of %s: %s\n", id->text, kmip_error_message(error));
    } else {
        char *named = kmip_attributes_copy_name(read.attributes);
        if (named != NULL && strcmp(named, name) == 0) {
            common_retire(admin, *id);
        } else {
            fprintf(stderr, "%s is not named \"%s\": left as it is\n", id->text, name);
        }
        kmip_string_free(named);
    }
    kmip_error_free(error);
    kmip_response_free(&read);
    kmip_item_free(wanted);
    common_free_id(*id);
    *id = (kmip_id){0};
}
```

To replace it, the old object is removed and then the new one added, since
names are unique on a server:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_from_kmip.c#replace -->
```c
/* The new version, which also refuses ChaCha20. Names are unique on a
 * server, so the old object is removed first, then the new one added. A
 * refresh in between finds no policy, and keeps the version in force (or
 * refuses, with KMIP_AGILITY_UNAVAILABLE_REFUSE) until the next. */
retire_policy(admin, id, name);
status = publish(admin, name, second, id, &error);
if (status != KMIP_STATUS_OK) {
    common_report(status, error);
    goto done;
}
kmip_agility_changes *changes = NULL;
if (kmip_agility_store_refresh(store, &changes, &problem) != KMIP_STATUS_OK) {
    agility_failed(problem);
    goto done;
}
for (size_t index = 0; index < kmip_agility_changes_count(changes); index++) {
    printf("the store says of the policy: %s\n",
           agility_change_name(kmip_agility_changes_at(changes, index)->kind));
}
kmip_agility_changes_free(changes);
outcome = refused(client);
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

A store given trusted keys (`signed_by` and `signed_by_count` of its
options) takes only policies signed with one of their private keys, and a
new version only if its `serial` is higher than the one in force
([signed policies](../agility/policy-format.md#signed-policies)). The
example signs the sample policy, sees a change made without the key
refused, a later signed version put in force, and the first version, put
back with its good signature, refused for its serial
([`policy_signed.c`](../../crates/kmipkit-agility-ffi/examples/policy_signed.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_signed.c#signed -->
```c
/* 1. The policy, signed: its last line is the signature. */
kmip_status status = publish(signing, folder, first);

/* 2. A store that takes only what the trusted key signed. */
kmip_agility_source *source = NULL;
kmip_agility_store *store = NULL;
kmip_agility_guard *guard = NULL;
kmip_agility_error *problem = NULL;
kmip_agility_store_options how = KMIP_AGILITY_STORE_OPTIONS_INIT;
how.signed_by = &trusted;
how.signed_by_count = 1;
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_source_folder(folder, &source, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_new(source, &how, &store, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
}
if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "error: %s\n",
            problem != NULL ? kmip_agility_error_message(problem) : "the policy cannot be signed or written");
    kmip_agility_error_free(problem);
    kmip_agility_store_free(store);
    return EXIT_FAILURE;
}
kmip_options options = common_options();
options.request_hook = kmip_agility_hook;
options.request_hook_user = guard;
kmip_client *client = NULL;
kmip_error *error = NULL;
status = kmip_connect(&options, &client, &error);
if (status == KMIP_STATUS_OK) {
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    status = kmip_agility_create_key(client, guard, "payments-dek", name, &key, &problem, &error);
    if (status == KMIP_STATUS_OK) {
        printf("made %s as the signed recipe says\n", key.unique_identifier.text);
        common_retire(client, key.unique_identifier);
    }
    kmip_agility_created_free(&key);
}

/* 3. Someone changes the file without the private key, to let 128-bit
 *    AES keys in: refused, and the signed version stays. */
char *signed_text = agility_read(path);
char *weaker = agility_replaced(signed_text, "at_least: 256", "at_least: 128");
if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", weaker)) {
    status = KMIP_STATUS_INTERNAL;
}
if (status == KMIP_STATUS_OK
    && refresh(store, "the store says") != KMIP_AGILITY_CHANGE_INVALID) {
    fprintf(stderr, "an unsigned change was put in force\n");
    status = KMIP_STATUS_INTERNAL;
}
if (status == KMIP_STATUS_OK) {
    status = short_key(client, &error);
    if (status == KMIP_STATUS_REFUSED) {
        printf("AES-128 is still refused\n");
        kmip_error_free(error);
        error = NULL;
        status = KMIP_STATUS_OK;
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "an unsigned change was put in force\n");
        status = KMIP_STATUS_INTERNAL;
    }
}

/* 4. A new version, with a higher serial, signed with the private key:
 *    put in force. A signed version is replaced only by a later one. */
char *second = agility_replaced(first, "serial: 1", "serial: 2");
char *following = agility_replaced(second, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
if (status == KMIP_STATUS_OK) {
    status = publish(signing, folder, following);
}
if (status == KMIP_STATUS_OK) {
    refresh(store, "the store says of the new signed version");
}

/* 5. The first version again, as whoever took the folder over would
 *    put it back: its signature is good, its serial is not higher.
 *    Refused. */
if (status == KMIP_STATUS_OK && !agility_write(folder, "payments.yaml", signed_text)) {
    status = KMIP_STATUS_INTERNAL;
}
if (status == KMIP_STATUS_OK) {
    refresh(store, "the store says of the older signed version");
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
keeps its serials in a file (`remember_serials`).

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the stores of the programs `clients.yaml` names, by the
Common Name of their certificates, and pushes each new version.

| Function | What it does |
|---|---|
| `kmip_agility_central_start(&options, &central, &error)` | Starts it: `kmip_agility_central_options` (from `KMIP_AGILITY_CENTRAL_OPTIONS_INIT`) has `folder`, its certificate and the authorities of the clients (required, below: every client shows a certificate), `address` (null: `0.0.0.0:5696`), `every_ms`, `ping_ms`, `signed_by` and `signed_by_count`, `clients_file`, `state_folder`, the caps on handshakes and connections, and which TLS it accepts (below). Fails if the folder or `clients.yaml` cannot be published, or if it cannot listen. |
| `kmip_agility_central_address`, `kmip_agility_central_port` | Where it listens: with port 0 asked for, the port given. |
| `kmip_agility_central_refresh(central, &names, &error)` | Reads the folder now, as it does every `every_ms`, and pushes what changed; `names` (a `kmip_agility_strings`) are the policies with a new version. |
| `kmip_agility_central_policies(central, &names, &identifiers, &error)` | The policies it gives, by name, and in the same places of the other `kmip_agility_strings` the *Unique Identifier* of the version of each. From 1.3.0 on. |
| `kmip_agility_central_status(central, &json, &error)` | What it knows, in the JSON of its `status.json`: the policies and their state, each program and the state of each of its policies there. The header says its keys. |
| `kmip_agility_status_has_trouble(json, &trouble, &error)` | Whether something in that JSON, or in the text of a `status.json`, needs a person: a problem, a program that no line of `clients.yaml` names, a policy that a program refused or, from 1.6.0 on, a `written` of over 60 seconds ago: the server writes its file every 10, so it does not run, or cannot write. `KMIP_STATUS_INVALID_ARGUMENT` if `json` is not a status. From 1.3.0 on. |
| `kmip_agility_central_clients(central, &json, &error)` | What it knows of each connection, those open and the last 256 that ended, a JSON array: `number`, `identity` (the subject of its certificate), `address` (from where it connected), `connected`, `listening`, `policies` (null if no line of `clients.yaml` matches it) and `deliveries`, the last version of each policy sent: `policy`, `object` (its *Unique Identifier*), `answer` (`applied`, `refused`, `failed` or `kept`) and `why`. `identity` and `why` are texts of that client, not of the server: do not trust them, and escape their control characters before a terminal or a log sees them. So are `identity`, `cn` and `why` in the status. From 1.3.0 on. |
| `kmip_agility_central_free(central)` | Stops it: the port is released, the connections that listen are closed. It does not wait for the threads of the other connections, which end at their next request or when their wait ends. |
| `kmip_agility_validate(folder, clients_file, keys, count, state_folder, &mistakes, &error)` | Checks a folder as the server would publish it, without starting anything: one line per mistake, as a compiler writes them. |
| `kmip_agility_deprecate(folder, name, signing, &written, &error)`, `kmip_agility_restore(...)` | A new version of the policy's file, deprecated or restored, its serial raised by one; signed again with `signing` if the file is signed. `KMIP_AGILITY_STATUS_FAILED` if it cannot be written. |

The certificate of the server is given in one of three ways; two of them at
once, or none, are `KMIP_STATUS_INVALID_ARGUMENT`:

| Fields | What they are |
|---|---|
| `certificate_file`, `key_file` | The certificate, and the chain after it, and its key: PEM files. |
| `certificate_pem`, `key_pem` | The same, in memory (`kmip_bytes`), for a key that a secrets manager gives and no file has. From 1.3.0 on, as the rows below. |
| `pkcs12`, `pkcs12_password` | A PKCS#12 archive in memory, with the certificate, its chain and its key, and its password (null: an empty one). |
| `key_passphrase` | The passphrase of `key_file` or `key_pem`, if the key is encrypted. An encrypted key without it fails: nothing asks for it on the terminal. |
| `ca_file`, `ca_files`, `ca_pem` | The authorities of the clients' certificates: a PEM file, more files (`ca_files_count` of them; from 1.6.0 on), PEM in memory, or several of these: all count. |

The library copies what it is given, and erases its copies of a key. One older
than 1.3.0 refuses what is not a file (`KMIP_STATUS_INVALID_ARGUMENT`).

The others are those of [a listener](server-requests.md): which TLS it
accepts (unset, TLS 1.2 or later with the default cipher suites), how long it
waits, and how large a message may be:

| Field | Default | What it does |
|---|---|---|
| `minimum_tls_version` | 0: TLS 1.2 | The oldest TLS accepted from whoever connects. With `KMIP_TLS_1_3`, one that offers only TLS 1.2 fails the handshake. From 1.1.0 on. |
| `cipher_list`, `cipher_suites` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. Whoever shares none fails the handshake; a list OpenSSL does not accept is `KMIP_STATUS_CONFIGURATION` from `kmip_agility_central_start`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.1.0 on. |
| `message_timeout_ms` | 0: 120 seconds, or `timeout_ms` if that is longer or for ever | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: past it the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative, `(uint64_t)-1`, is no bound beyond `timeout_ms` for each read and write: from 1.3.0 on. The field is from 1.1.0 on. |
| `timeout_ms` | 0: 30 seconds | How long to wait for each read and write on a connection, and so for a program's next request. Negative: for ever. From 1.3.0 on, as the rows below. |
| `accept_timeout_ms` | 0: 5 minutes | How long each wait for a connection lasts before the server waits again. Negative: for as long as it takes. |
| `max_message_size` | 0: 2 MiB | The largest answer of a program to a [check](#whether-a-kms-can-make-the-keys) that is read, in bytes. Anything else that a program sends has 64 KiB at most, whatever this says (from 1.6.0 on). |
| `max_depth` | 0: 64 | The deepest nesting accepted, at most 128. |
| `max_connections_per_client` | 0: 256 | How many connections may be open at once with one Common Name. Past it, a new one is closed. The copies of a program that share a certificate are one client: with more than some 200, give a larger number. From 1.6.0 on. |
| `crl_file`, `crl_files`, `crl_pem` | null: nothing is looked for | The certificate revocation lists (CRL), PEM, in a file, in more files (`crl_files_count` of them) or in memory (all count), in which the certificate of each client and those of its chain are looked for: a revoked one is not let in. A file is read again for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is let in ([revoked certificates](../tls-recipes.md#revoked-certificates)). A connection already open goes on. From 1.6.0 on, as the two rows below. |
| `server_names`, with `server_names_count` | none: any certificate of the authorities | Lets in only the clients whose certificate is for one of these names, a host name or an IP address. |
| `max_message_items` | 0: 16,384 | The most items of a message of a client, counting each structure and each field. |

The defaults have names, from 1.6.0 on. Those of a central server: `KMIP_AGILITY_DEFAULT_EVERY_MS`,
`KMIP_AGILITY_DEFAULT_PING_MS`, `KMIP_AGILITY_DEFAULT_HANDSHAKES`,
`KMIP_AGILITY_DEFAULT_HANDSHAKES_PER_ADDRESS`, `KMIP_AGILITY_DEFAULT_HANDSHAKE_TIMEOUT_MS`,
`KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS`, `KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS_PER_CLIENT`,
`KMIP_AGILITY_DEFAULT_MAX_MESSAGE_SIZE`, `KMIP_AGILITY_CLIENTS_FILE`, `KMIP_AGILITY_STATE_FOLDER`
and `KMIP_AGILITY_STATUS_FILE`. Those of a store: `KMIP_AGILITY_DEFAULT_RECONNECT_SHORTEST_MS`,
`KMIP_AGILITY_DEFAULT_RECONNECT_LONGEST_MS` and `KMIP_AGILITY_SHORTEST_INTERVAL_MS`, the last one
for both.

A central server and a program of the same process that listens to it
([`central.c`](../../crates/kmipkit-agility-ffi/examples/central.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/central.c#server -->
```c
/* 1. The central server: its certificate, the authority the programs'
 *    certificates are signed by, and its folder. Port 0 is any free port. */
kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
options.folder = folder;
options.certificate_file = agility_required("CENTRAL_CERT");
options.key_file = agility_required("CENTRAL_KEY");
options.ca_file = agility_required("KMIP_CA");
options.address = "127.0.0.1:0";
kmip_agility_central *central = NULL;
kmip_agility_error *problem = NULL;
if (kmip_agility_central_start(&options, &central, &problem) != KMIP_STATUS_OK) {
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    return EXIT_FAILURE;
}
printf("the central server listens on %s\n", kmip_agility_central_address(central));

/* 2. The program: a store of the central server, which reads each
 *    policy from it and listens to what it pushes, on a connection of
 *    its own. */
kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
connection.host = "localhost";
connection.port = kmip_agility_central_port(central);
connection.ca_file = agility_required("KMIP_CA");
connection.certificate_file = agility_required("KMIP_CERT");
connection.key_file = agility_required("KMIP_KEY");
kmip_agility_source *source = NULL;
kmip_agility_store *store = NULL;
kmip_agility_guard *guard = NULL;
kmip_status status = kmip_agility_source_central(&connection, &source, &problem);
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_new(source, NULL, &store, &problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
}
```

A new version, pushed:

<!-- c-example: crates/kmipkit-agility-ffi/examples/central.c#push -->
```c
/* 3. Whoever administers the policies writes a new version, which also
 *    refuses ChaCha20, in the server's folder. The server reads it
 *    within a second and pushes it; here it is asked to now. */
char *first = agility_read(path);
char *second = agility_replaced(first, "serial: 1", "serial: 2");
char *next = agility_replaced(second, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
bool written = agility_write(folder, "payments.yaml", next);
free(first);
free(second);
free(next);
if (!written) {
    fprintf(stderr, "error: the new version of %s was not written\n", path);
    return KMIP_STATUS_INTERNAL;
}
kmip_agility_strings *pushed = NULL;
kmip_agility_error *problem = NULL;
if (kmip_agility_central_refresh(central, &pushed, &problem) == KMIP_STATUS_OK) {
    printf("the server pushed %zu new version(s)\n", kmip_agility_strings_count(pushed));
    kmip_agility_strings_free(pushed);
    /* The program takes it as it arrives; a refresh makes sure it has. */
    kmip_agility_changes *changes = NULL;
    if (kmip_agility_store_refresh(store, &changes, &problem) == KMIP_STATUS_OK) {
        kmip_agility_changes_free(changes);
    }
}
if (problem != NULL) {
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    return KMIP_STATUS_INTERNAL;
}
```

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
make -C crates/kmipkit-agility-ffi/examples
mkdir central && cp docs/agility/samples/payments.yaml central/
printf 'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n' > central/clients.yaml
CENTRAL_CERT=server.pem CENTRAL_KEY=server.key crates/kmipkit-agility-ffi/examples/central central
```

`CENTRAL_CERT` and `CENTRAL_KEY` are the server's certificate for
`localhost` and its key, signed by the authority of `KMIP_CA`, which also
signed the program's certificate (`KMIP_CERT`).

### Which policies each program is given

The server's `clients.yaml` says it ([its
format](../agility/clients-format.md)), by the Common Name of each program's
certificate. The example
([`policy_targeting.c`](../../crates/kmipkit-agility-ffi/examples/policy_targeting.c))
writes the assignments:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_targeting.c#assign -->
```c
/* The assignments: the programs whose Common Name starts with "pay-" are
 * given `pay`; every other program, `others`. The first line that matches
 * decides. */
static bool assign(const char *folder, const char *pay, const char *others)
{
    char text[512];
    snprintf(text, sizeof text,
             "format: 1\n"
             "clients:\n"
             "  - cn: pay-*\n"
             "    policies: [%s]\n"
             "  - cn: \"*\"\n"
             "    policies: [%s]\n",
             pay, others);
    return agility_write(folder, "clients.yaml", text);
}
```

and gives every program `payments`, then also `orders`, then `payments` alone
again. The second policy is sent to the store (*Put*), and then taken away
(*Notify*, and the store reads its set again):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_targeting.c#targeting -->
```c
/* The program: its certificate is that of KMIP_CERT, whose Common Name
 * does not start with "pay-": it is given payments only. */
given(service->guard);

/* Every program is given orders too: the server sends it. */
if (!assign(folder, "payments, orders", "payments, orders")
    || !expect(service, KMIP_AGILITY_CHANGE_APPLIED)) {
    return false;
}
given(service->guard);

/* And then no longer: the server tells the program, which reads its set
 * again, and stops applying it. */
if (!assign(folder, "payments, orders", "payments")
    || !expect(service, KMIP_AGILITY_CHANGE_WITHDRAWN)) {
    return false;
}
given(service->guard);
```

What it prints:

```text
given: ["payments"]
the store: "orders" Applied: fingerprint orders-202dd4c5e458f456 digest 202dd4c5e458f4566e709c4602eb147387e1cdcbc8f82405ca8a4151d68d2dd2
given: ["orders", "payments"]
the store: "orders" Withdrawn: no longer given; no longer applied
given: ["payments"]
```

The variables are those of the example above. The argument is a folder that
does not exist yet: the program makes it and leaves it.

### Deprecating a policy, and restoring it

> [!WARNING]
> **It is for every program that has the policy**: each one that listens stops applying it, and
> then nothing it refused is refused.

`kmip_agility_deprecate` writes a new version of the policy's file, with
`deprecated: true` and its serial raised by one; its rules and recipes stay in
it, and `kmip_agility_restore` takes it back. The command
`kmipkit-agility-server deprecate` [does the
same](../agility/central-server.md). A program that listens stops applying the
policy, and the server's status says so
([`policy_deprecate.c`](../../crates/kmipkit-agility-ffi/examples/policy_deprecate.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_deprecate.c#deprecate -->
```c
/* Deprecated: a new version of the file, serial raised, with
 * deprecated: true; its rules and recipes stay in it. The file is not
 * signed, so no key to sign it again with. */
char *written = NULL;
if (kmip_agility_deprecate(folder, "payments", NULL, &written, &problem) != KMIP_STATUS_OK) {
    agility_failed(problem);
    return false;
}
printf("%s: deprecated\n", written);
kmip_agility_string_free(written);
if (!expect(service, KMIP_AGILITY_CHANGE_DEPRECATED)) {
    return false;
}
if (make(client, service->guard, "of a deprecated policy", &problem)) {
    fprintf(stderr, "error: a recipe of a deprecated policy was used\n");
    return false;
}
if (problem == NULL) {
    return false;
}
printf("refused: %s\n", kmip_agility_error_message(problem));
kmip_agility_error_free(problem);
problem = NULL;
/* Where the program stands, once its answer is there. */
portable_sleep(500);
char *json = NULL;
if (kmip_agility_central_status(service->central, &json, NULL) == KMIP_STATUS_OK) {
    printf("what the server knows:\n%s", json);
    kmip_agility_string_free(json);
}

/* Restored: the next version, as it was. */
if (kmip_agility_restore(folder, "payments", NULL, NULL, &problem) != KMIP_STATUS_OK) {
    agility_failed(problem);
    return false;
}
if (!expect(service, KMIP_AGILITY_CHANGE_APPLIED)) {
    return false;
}
if (!make(client, service->guard, "again", &problem)) {
    if (problem != NULL) {
        agility_failed(problem);
    }
    return false;
}
```

What it prints, the status cut short:

```text
made fake-1 as the recipe payments-dek says
deprecate/payments.yaml: deprecated
the store: "payments" Deprecated
refused: KMIPKit: the request was refused before it was sent: the recipe "payments-dek" is of the policy "payments", which is deprecated: it is no longer applied
what the server knows:
...
the store: "payments" Applied
made fake-2 again
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Function | What it does |
|---|---|
| `kmip_agility_policy_check(client, policy, &json, &agility_error, &error)` | Checks the server of `client`: `json` is a report. The *Query* passes the client's hook, as any other request. If it fails, its status and `error`. |
| `kmip_agility_policy_report(policy, version, payload, len, &json, &error)` | The same from the *Response Payload*, in TTLV, of a *Query* of the operations, the objects and the server information that the program sent itself, with an asynchronous pool for example. |
| `kmip_agility_store_check_with(store, name, &connection, &error)` | Lets a central server check the KMS of `connection` (copied), under `name`. The same name again replaces it. The store connects for each check, on a thread of its own. A program that registers none answers that it has none. |
| `kmip_agility_central_check(central, policy, cn, wait_ms, &json, &error)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait_ms` (an hour at most; 0 does not wait): `json` is an array of answers, one for each, and one for each program it knows that is not connected. `policy` is a text; if it is not valid, `KMIP_AGILITY_STATUS_INVALID_POLICY`. |
| `kmip_agility_check_with_server(state_folder, policy, cn, wait_ms, &json, &error)` | Has the server that runs with that state folder do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `KMIP_AGILITY_STATUS_FAILED`, and why, if the policy is not valid or no server answers. |

Free `json` with `kmip_agility_string_free`. A report:

```json
{
  "vendor": "cosmian",
  "server": "Cosmian KMS",
  "product": null,
  "server_version": "5.31.0",
  "kmip": "2.1",
  "measured": {"product": "Cosmian KMS", "version": "5.31.0"},
  "recipes": [
    {"recipe": "next-dek", "can": "yes", "why": "verified on Cosmian KMS 5.31.0 over KMIP 2.1"}
  ]
}
```

| Key | What it is |
|---|---|
| `vendor`, `server`, `product`, `server_version` | What the server says it is; `null` for what it does not say |
| `kmip` | The version of KMIP of the connection |
| `measured` | The product and the version whose verification it was compared with, or `null` |
| `recipes` | Each recipe, in the policy's order: `can` is `yes`, `no` or `unknown` |

The answers of the programs:

```json
[
  {
    "cn": "pay-01",
    "connection": 2,
    "trouble": true,
    "outcome": {
      "state": "checked",
      "connections": [{"name": "main", "error": "why it could not be asked"}]
    }
  },
  {"cn": "pay-07", "connection": null, "trouble": true, "outcome": {"state": "not connected"}}
]
```

| Key | What it is |
|---|---|
| `cn`, `connection` | The program's Common Name, and the number of its connection in the server's status; `null` if it is not connected |
| `trouble` | `true` if it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe |
| `outcome.state` | `checked`, `no connections` (it registered none), `invalid` (it cannot read the policy), `unsupported` (it does not know how to check), `not connected`, `no answer` (not in time) or `failed` (it refused, its answer cannot be read, or it has no line in `clients.yaml` any more and was not asked) |
| `outcome.connections` | With `checked`: for each KMS, its `name` and the keys of a report, or its `name` and the `error` |
| `outcome.why` | With `invalid` and `failed` |

The keys come in any order. A later version may add a key, or a value of
`can` or `state`: ignore a key you do not know, and take such a value as
not known.

The texts come from the programs and their KMSs: take them as untrusted.
JSON escapes the control characters below U+0020, and not the others
(U+007F to U+009F, and those that change the direction of the text): once
read, escape them before they go to a terminal or a log. `error` says only
the kind of failure: the whole one is in the log of the program that
checked. If that program's library is later than the server's, a `can` the
server does not know is `unknown`, a state `failed`, and a report it cannot
read an `error` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`policy_check.c`](../../crates/kmipkit-agility-ffi/examples/policy_check.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_check.c#alone -->
```c
kmip_agility_policy *policy = NULL;
char *report = NULL;
kmip_status status = kmip_agility_policy_from_yaml(NEXT, &policy, problem);
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_policy_check(client, policy, &report, problem, error);
}
if (status == KMIP_STATUS_OK) {
    printf("this program's KMS: %s\n", report);
}
kmip_agility_string_free(report);
kmip_agility_policy_free(policy);
```

and the server:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_check.c#ask -->
```c
/* The program says which of its KMSs may be checked: here two names for
 * one KMS. */
const kmip_agility_connection kms = connection_to(NULL, 0);
const char *names[] = {"main", "backup"};
for (size_t index = 0; index < 2 && status == KMIP_STATUS_OK; index++) {
    status = kmip_agility_store_check_with(*store, names[index], &kms, problem);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_agility_store_guard(*store, KMIP_AGILITY_MODE_ENFORCE, guard, problem);
}
/* The server asks every program, for 30 seconds at most. Just started,
 * the program may not listen yet: asked again, for 10 seconds. */
char *answers = NULL;
for (int tries = 0; tries < 100 && status == KMIP_STATUS_OK; tries++) {
    kmip_agility_string_free(answers);
    answers = NULL;
    status = kmip_agility_central_check(central, NEXT, "*", 30000, &answers, problem);
    if (answers != NULL && strstr(answers, "\"checked\"") != NULL) {
        break;
    }
    const struct timespec pause = {0, 100000000L};
    nanosleep(&pause, NULL);
}
if (status == KMIP_STATUS_OK && strstr(answers, "\"checked\"") == NULL) {
    status = KMIP_STATUS_TIMEOUT;
}
if (status == KMIP_STATUS_OK) {
    printf("the programs' KMSs: %s\n", answers);
    printf("trouble: %s\n", strstr(answers, "\"trouble\":true") != NULL ? "yes" : "no");
}
kmip_agility_string_free(answers);
```

It takes the folder and the variables of `central.c`.

## A key in a batch, or through a pool

`kmip_agility_create_key` sends on one client. For anything else, the
request is the guard's and the sending is the program's: each list of
attributes is an *Attributes* structure in TTLV, read with
`kmip_item_decode` and added with `kmip_attributes_add_item`, as
`kmip_agility_create_key` does in the header.

```c
static void receipts_key(const kmip_agility_guard *guard)
{
    kmip_agility_key_request made = KMIP_AGILITY_KEY_REQUEST_INIT;
    kmip_agility_error *refused = NULL;
    if (kmip_agility_guard_key_request(guard, "payments-signing", "receipts",
                                       KMIP_VERSION_2_1, &made, &refused) == KMIP_STATUS_OK) {
        /* made.kind is KMIP_AGILITY_KEY_PAIR: made.attributes are the common
         * attributes, made.private_key_attributes and made.public_key_attributes
         * those of each key. */
        kmip_agility_key_request_free(&made);
    }
    kmip_agility_error_free(refused);
}
```

### With an asynchronous pool

`kmip_agility_create_key` takes a client and waits, so with a
`kmip_async_pool` the program asks the guard for the request
(`kmip_agility_guard_key_request`) and gives it to `kmip_async_create`. The
hook is in the options of the pool: every connection asks the same guard, on
the thread of the pool
([`policy_async.c`](../../crates/kmipkit-agility-ffi/examples/policy_async.c)):

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_async.c#pool -->
```c
/* Every connection the pool opens asks this guard. */
kmip_options options = common_options();
options.request_hook = kmip_agility_hook;
options.request_hook_user = guard;
kmip_async_pool *pool = NULL;
kmip_error *error = NULL;
kmip_status status = kmip_async_pool_new(&options, 2, NULL, &pool, &error);
```

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_async.c#create -->
```c
/* Asks the pool for the key the recipe says, which the guard writes: the
 * request kmip_agility_create_key sends on a client, here without waiting. */
static kmip_status create_by_recipe(const kmip_async_pool *pool, const kmip_agility_guard *guard,
                                    const char *recipe, const char *name, struct answer *answer,
                                    kmip_error **error)
{
    kmip_agility_key_request made = KMIP_AGILITY_KEY_REQUEST_INIT;
    kmip_agility_error *problem = NULL;
    kmip_status status = kmip_agility_guard_key_request(
        guard, recipe, name, kmip_async_pool_version(pool), &made, &problem);
    if (status != KMIP_STATUS_OK) {
        agility_failed(problem);
        return status;
    }
    /* The recipe is of one object, so `attributes` is the whole list: an
     * Attributes structure in TTLV. */
    kmip_item *structure = NULL;
    status = kmip_item_decode(KMIP_ENCODING_TTLV, made.attributes, made.attributes_len, NULL,
                              &structure, error);
    kmip_attributes *attributes = kmip_attributes_new();
    for (size_t index = 0; index < kmip_item_count(structure); index++) {
        if (!kmip_attributes_add_item(attributes, kmip_item_clone(kmip_item_at(structure, index)))) {
            status = KMIP_STATUS_INTERNAL; /* never a key without all the recipe says */
        }
    }
    if (status == KMIP_STATUS_OK) {
        kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
        request.object_type = made.object_type;
        request.attributes = attributes;
        /* Read before the call returns: all of it can go. */
        status = kmip_async_create(pool, &request, on_created, answer, error);
    }
    kmip_attributes_free(attributes);
    kmip_item_free(structure);
    kmip_agility_key_request_free(&made);
    return status;
}
```

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_async.c#async -->
```c
char name[96];
common_unique_name(name, sizeof name, "async-dek");
kmip_id key = {0};
kmip_status status = create_by_recipe(pool, guard, "payments-dek", name, answer, error);
status = wait_for(answer, status, &key, error);
if (status != KMIP_STATUS_OK) {
    return status;
}
printf("made %s as the recipe payments-dek says\n", key.text);

/* Another request, on any connection of the pool: the same policy
 * refuses a DES key, and nothing is sent. */
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request legacy = KMIP_CREATE_REQUEST_INIT;
status = kmip_create_request_set_symmetric_key(&legacy, attributes,
                                               KMIP_CRYPTOGRAPHIC_ALGORITHM_DES, 64, error);
if (status == KMIP_STATUS_OK) {
    status = kmip_async_create(pool, &legacy, on_created, answer, error);
}
kmip_id made = {0};
status = wait_for(answer, status, &made, error);
if (status == KMIP_STATUS_REFUSED) {
    printf("refused: %s\n", kmip_error_message(*error));
    kmip_error_free(*error);
    *error = NULL;
    status = KMIP_STATUS_OK;
} else if (status == KMIP_STATUS_OK) {
    fprintf(stderr, "the policy did not refuse %s\n", made.text);
    status = KMIP_STATUS_INTERNAL;
}
```

The tasks (a rotation, the inventory, the certificates and the rest) have one call each, from 1.6.0
on. It returns at once, and a function of the program is told how the task ended:

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_async.c#rotated -->
```c
/* The end of the rotation, on the thread of the pool: the new key, or why there is none. */
static void on_rotated(void *user, kmip_status status, kmip_agility_step *done,
                       const kmip_agility_error *agility_error, const kmip_error *error)
{
    if (agility_error != NULL) {
        fprintf(stderr, "%s\n", kmip_agility_error_message(agility_error));
    }
    if (done->problems != 0) {
        fprintf(stderr, "the new key has problems: %s\n", done->json);
    }
    arrived(user, status, done->unique_identifier, error);
}
```

<!-- c-example: crates/kmipkit-agility-ffi/examples/policy_async.c#rotate -->
```c
/* The key gets new material, and the new one its name: several
 * requests, and none of them has this thread waiting. */
kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
task.kind = KMIP_AGILITY_TASK_ROTATE;
task.recipe = "payments-dek";
task.name = name;
/* It stays where it is until on_rotated is called. */
kmip_agility_async rotation = {.completion = on_rotated, .user = answer};
kmip_agility_error *problem = NULL;
status = kmip_agility_run_async(pool, guard, &task, &rotation, &problem);
if (problem != NULL) {
    agility_failed(problem);
}
status = wait_for(answer, status, &newer, error);
```

| Function | What it does |
|---|---|
| `kmip_agility_run_async(pool, guard, &task, &async, &agility_error)` | Any task of a `kmip_agility_task`, by its `kind`: `KMIP_AGILITY_TASK_KEY`, `_ROTATE`, `_ROTATE_IF_DUE`, `_INVENTORY`, `_MIGRATE`, `_PLAN_MIGRATION`, `_REENCRYPT`, `_SIGN_DUAL` and `_VERIFY_DUAL` |
| `kmip_agility_inventory_async(pool, guard, &options, &async, &agility_error)` | `kmip_agility_inventory_with`; with a null `guard`, without policies |
| `kmip_agility_certificates_async(pool, within_seconds, &options, &async, &agility_error)` | `kmip_agility_certificates_with` |
| `kmip_agility_renew_certificate_async(pool, &renewal, &async, &agility_error)` | `kmip_agility_renew_certificate` |

`async` is a `kmip_agility_async`, zeroed, with these three fields set. The program keeps it where
it is until its `completion` is called, once: on the thread of the pool, or before the function
returns if the task ended without an answer to wait for. If the function does not return
`KMIP_STATUS_OK`, it is never called.

| Field | |
|---|---|
| `completion` | Required. It gets the status, the last step, and the error of the library or of the request. They live only during the call: to keep the step, copy the structure and leave a `KMIP_AGILITY_STEP_INIT` in its place |
| `user` | What both functions are called with |
| `stopped` | Null, or a function that says whether the task has to stop. It is asked before each request |

A task that is stopped sends nothing more. If it makes nothing it ends with `KMIP_STATUS_CANCELLED`, and
`kmip_async_pool_cancel(pool, &async)` ends the request under way too. **Do not cancel the requests of a
rotation, a migration or a renewal**: the answer that is lost may be the one that names the new key. Say
so with `stopped`, and wait: with a new key made, the task ends well, with its identifier and with what
was left to do in its `problems`.

What it prints against the fake server of the tests:

```text
made fake-1 as the recipe payments-dek says
refused: KMIPKit: the request was refused before it was sent: policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
the name leads to another key: yes
```

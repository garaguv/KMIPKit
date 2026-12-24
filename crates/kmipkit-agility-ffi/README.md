# kmipkit-agility-ffi

The C library of [crypto-agility](../../docs/agility.md): policies kept
outside the program, applied to every request a client sends, and keys made
as their recipes say, found by name, rotated and migrated, behind the header
[`include/kmipkit_agility.h`](include/kmipkit_agility.h).

It is a library of its own, `kmipkit_agility_c`, next to the core's
`kmipkit_c` ([`crates/kmipkit-ffi`](../kmipkit-ffi/README.md)); a program
links both. What passes between them is TTLV and values of C, never a type
of either.

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
make -C crates/kmipkit-agility-ffi/examples
crates/kmipkit-agility-ffi/examples/policy
```

The guide: [Crypto-agility in C](../../docs/c/agility.md). The examples:
[`examples/policy.c`](examples/policy.c) (a policy, keys by recipe),
[`examples/policy_rollout.c`](examples/policy_rollout.c) (a stricter policy tried in warn mode, then enforced),
[`examples/policy_signed.c`](examples/policy_signed.c) (only signed policies, and no older version),
[`examples/policy_tag.c`](examples/policy_tag.c) (which policies a key was made under),
[`examples/policy_async.c`](examples/policy_async.c) (one guard for an asynchronous pool),
[`examples/store.c`](examples/store.c) (a store of a folder, changed while
the program runs), [`examples/policy_from_kmip.c`](examples/policy_from_kmip.c)
(a policy kept on the KMS, and replaced),
[`examples/central.c`](examples/central.c) (a central
server, and a program that listens to it),
[`examples/policy_targeting.c`](examples/policy_targeting.c) (which policies each program is given),
[`examples/policy_deprecate.c`](examples/policy_deprecate.c) (a policy deprecated, and restored),
[`examples/policy_check.c`](examples/policy_check.c) (whether the KMSs can
make the keys of a policy),
[`examples/policy_rotate.c`](examples/policy_rotate.c) (a key by its name,
rotated, and the inventory),
[`examples/policy_migrate.c`](examples/policy_migrate.c) (a key and its data
moved to what the policy says now, and two signatures),
[`examples/certificate_expiry.c`](examples/certificate_expiry.c) (the
certificates that expire soon, and their renewal) and
[`examples/kms_cbom.c`](examples/kms_cbom.c) (the keys and the certificates of
the KMS in a CBOM, without policies). The tests
([`tests/c.rs`](tests/c.rs)) build a C program with both libraries, shared
and static, under the sanitizers, and run it against the fake server of the
core's tests. Changes: [CHANGELOG.md](CHANGELOG.md).

Released as an archive per platform, `kmipkit_agility_c-X.Y.Z-<platform>`,
tagged `c-agility-vX.Y.Z`
([how to use it](../../docs/c/agility.md#from-a-release-archive)).

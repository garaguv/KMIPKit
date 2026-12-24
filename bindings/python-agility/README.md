# kmipkit-agility for Python

[Crypto-agility](https://github.com/garaguv/KMIPKit/blob/main/docs/agility.md)
in Python: policies kept outside the program, applied to every request a
client sends, keys made as their recipes say, rotated, migrated and listed,
and policies kept up to date from a folder, a KMS or a
[central server](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/central-server.md).
The distribution `kmipkit-agility`, the module `kmipkit_agility`.

It is a package of its own, next to the core's
([`kmipkit`](https://github.com/garaguv/KMIPKit/blob/main/bindings/python/README.md)),
which a program that does not use crypto-agility does not need. It runs on
the C library of crypto-agility, `kmipkit_agility_c`
([`crates/kmipkit-agility-ffi`](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility-ffi/README.md)),
through `ctypes`, as `kmipkit` runs on `kmipkit_c`. The wheels, for Linux,
macOS and Windows, carry it:

```sh
pip install kmipkit-agility
```

From a clone of the repository, or with a library of your own, the
environment variable `KMIPKIT_AGILITY_LIBRARY` names its file:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
pip install -e bindings/python -e bindings/python-agility
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so
```

Both packages from the same checkout: what is not released yet of this one
may use what is not released yet of the other.

The guide:
[Crypto-agility in Python](https://github.com/garaguv/KMIPKit/blob/main/docs/python/agility.md).
The examples, in [`examples/`](https://github.com/garaguv/KMIPKit/tree/main/bindings/python-agility/examples):
`policy.py` (a policy, keys by recipe), `policy_rollout.py` (a stricter policy tried in warn mode, then enforced),
`policy_signed.py` (only signed policies, and no older version),
`policy_tag.py` (which policies a key was made under), `policy_async.py` (one
guard for an asynchronous pool), `store.py` (a store of a folder,
changed while the program runs), `policy_from_kmip.py` (a policy kept on the
KMS, and replaced), `central.py` (a central server, and a
program that listens to it), `policy_targeting.py` (which policies each
program is given), `policy_deprecate.py` (a policy deprecated, and restored),
`policy_check.py` (whether the KMSs can make
the keys of a policy), `policy_rotate.py` (a key by its name, its rotation
and the inventory), `policy_migrate.py` (a key of another length, its
data encrypted again, and two signatures), `certificate_expiry.py` (the
certificates that expire soon, and their renewal) and `kms_cbom.py` (the keys and
the certificates of the KMS in a CBOM, without policies). The tests run the package and the examples
against the fake server of the core's tests, and check that the guide
shows what the package has. Changes:
[CHANGELOG.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/python-agility/CHANGELOG.md).

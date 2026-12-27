# kmipkit-agility for C++

[Crypto-agility](../../docs/agility.md) in C++: policies kept outside the
program, applied to every request a client sends, keys made as their
recipes say, rotated, migrated and listed, and policies kept up to date from
a folder, a KMS or a
[central server](../../docs/agility/central-server.md). CMake package and
pkg-config name `kmipkit-agility-cpp`, target `kmipkit::agility_cpp`,
namespace `kmipkit::agility`.

It is a package of its own, next to the core's binding
([`bindings/cpp`](../cpp/README.md)), which a program that does not use
crypto-agility does not need. It runs on the C library of crypto-agility,
`kmipkit_agility_c` ([`crates/kmipkit-agility-ffi`](../../crates/kmipkit-agility-ffi/README.md)),
as the core's binding runs on `kmipkit_c`. From 1.1.0 on CMake fetches
its release archive with `-DKMIPKIT_AGILITY_CPP_FETCH_C=ON` when it is not
installed, and in a clone the core's too ([how](../../docs/cpp/agility.md)).

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi -p kmipkit-test-server
cmake -S bindings/cpp-agility -B bindings/cpp-agility/build
cmake --build bindings/cpp-agility/build --parallel 4
ctest --test-dir bindings/cpp-agility/build --output-on-failure
```

```cpp
#include <kmipkit/agility/agility.hpp>

namespace agility = kmipkit::agility;

// `client` is a connected kmipkit::Client.
const agility::Guard enforced(
    agility::Policy::from_file("payments.yaml"), agility::Mode::Enforce);
client.set_request_hook(enforced.hook());
const auto key = enforced.create_key(client, "payments-dek", "orders");
```

The guide: [Crypto-agility in C++](../../docs/cpp/agility.md). The examples:
[`examples/policy.cpp`](examples/policy.cpp) (a policy, keys by recipe),
[`examples/policy_rollout.cpp`](examples/policy_rollout.cpp) (a stricter policy tried in warn mode, then enforced),
[`examples/policy_signed.cpp`](examples/policy_signed.cpp) (only signed policies, and no older version),
[`examples/policy_tag.cpp`](examples/policy_tag.cpp) (which policies a key was made under),
[`examples/policy_async.cpp`](examples/policy_async.cpp) (one guard for an asynchronous pool),
[`examples/store.cpp`](examples/store.cpp) (a store of a folder, changed while
the program runs),
[`examples/policy_from_kmip.cpp`](examples/policy_from_kmip.cpp) (a policy kept on the KMS, and replaced),
[`examples/central.cpp`](examples/central.cpp) (a central
server, and a program that listens to it),
[`examples/policy_targeting.cpp`](examples/policy_targeting.cpp) (which policies each program is given),
[`examples/policy_deprecate.cpp`](examples/policy_deprecate.cpp) (a policy deprecated, and restored),
[`examples/policy_check.cpp`](examples/policy_check.cpp) (whether the KMSs can
make the keys of a policy),
[`examples/policy_rotate.cpp`](examples/policy_rotate.cpp) (a key by its name,
its rotation and the inventory),
[`examples/policy_migrate.cpp`](examples/policy_migrate.cpp) (a key of another
length, its data encrypted again, and two signatures),
[`examples/certificate_expiry.cpp`](examples/certificate_expiry.cpp) (the
certificates that expire soon, and their renewal) and
[`examples/kms_cbom.cpp`](examples/kms_cbom.cpp) (the keys and the certificates
of the KMS in a CBOM, without policies). The tests run the
package and the examples against the fake server of the core's tests, and
check that the guide shows what the package has. Changes:
[CHANGELOG.md](CHANGELOG.md).

Released as the source archive `kmipkit-agility-cpp-X.Y.Z.tar.gz`, tagged
`cpp-agility-vX.Y.Z`
([how to build it](../../docs/cpp/agility.md#from-a-release-archive)); the
commands above are for a clone of the repository.

## Licence

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).

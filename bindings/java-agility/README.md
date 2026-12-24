# kmipkit-agility for Java

[Crypto-agility](../../docs/agility.md) in Java: policies kept outside the
program, applied to every request a client sends, keys made as their
recipes say, rotated, migrated and listed, and policies kept up to date from
a folder, a KMS or a
[central server](../../docs/agility/central-server.md). Maven coordinates
`io.github.kmipkit:kmipkit-agility`, package `io.github.kmipkit.agility`.

It is a package of its own, next to the core's jar
([`bindings/java`](../java/README.md)), which a program that does not use
crypto-agility does not need. It runs on the C library of crypto-agility,
`kmipkit_agility_c` ([`crates/kmipkit-agility-ffi`](../../crates/kmipkit-agility-ffi/README.md)),
as the core's jar runs on `kmipkit_c`. From 1.1.0 on each jar carries its
library for the five platforms of a release (up to 1.0.0 both came as
archives of the releases `c-vX.Y.Z` and `c-agility-vX.Y.Z`); the jar is on
Maven Central ([how to use it](../../docs/java/agility.md#installing)).

From a clone of the repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
mvn -q -f bindings/java/pom.xml install -DskipTests
mvn -f bindings/java-agility/pom.xml install
```

The guide: [Crypto-agility in Java](../../docs/java/agility.md). The
examples: [`examples/PolicyExample.java`](examples/PolicyExample.java) (a
policy, keys by recipe),
[`examples/PolicyRolloutExample.java`](examples/PolicyRolloutExample.java) (a
stricter policy tried in warn mode, then enforced),
[`examples/PolicySignedExample.java`](examples/PolicySignedExample.java)
(only signed policies, and no older version),
[`examples/PolicyTagExample.java`](examples/PolicyTagExample.java) (which
policies a key was made under),
[`examples/PolicyAsyncExample.java`](examples/PolicyAsyncExample.java) (one
guard for an asynchronous pool),
[`examples/StoreExample.java`](examples/StoreExample.java)
(a store of a folder, changed while the program runs),
[`examples/PolicyFromKmipExample.java`](examples/PolicyFromKmipExample.java)
(a policy kept on the KMS, and replaced),
[`examples/CentralExample.java`](examples/CentralExample.java) (a central
server, and a program that listens to it),
[`examples/PolicyTargetingExample.java`](examples/PolicyTargetingExample.java)
(which policies each program is given),
[`examples/PolicyDeprecateExample.java`](examples/PolicyDeprecateExample.java)
(a policy deprecated, and restored),
[`examples/PolicyCheckExample.java`](examples/PolicyCheckExample.java)
(whether the KMSs can make the keys of a policy),
[`examples/PolicyRotateExample.java`](examples/PolicyRotateExample.java) (a
key by its name, its rotation and the inventory),
[`examples/PolicyMigrateExample.java`](examples/PolicyMigrateExample.java) (a
key of another length, its data encrypted again, and two signatures),
[`examples/CertificateExpiryExample.java`](examples/CertificateExpiryExample.java)
(the certificates that expire soon, and their renewal) and
[`examples/KmsCbomExample.java`](examples/KmsCbomExample.java) (the keys and the
certificates of the KMS in a CBOM, without policies). The tests run the package and
the examples against the fake server of the core's tests, and check that
the guide shows what the package has. Changes: [CHANGELOG.md](CHANGELOG.md).

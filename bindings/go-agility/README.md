# kmipkit-agility for Go

[Crypto-agility](../../docs/agility.md) in Go: policies kept outside the
program, applied to every request a client sends, keys made as their
recipes say, rotated, migrated and listed, and policies kept up to date from
a folder, a KMS or a
[central server](../../docs/agility/central-server.md). The module
`github.com/garaguv/KMIPKit/bindings/go-agility`, package `agility`.

It is a module of its own, next to the core's
([`bindings/go`](../go/README.md)), which a program that does not use
crypto-agility neither builds nor links. It runs on the C library of
crypto-agility, `kmipkit_agility_c`
([`crates/kmipkit-agility-ffi`](../../crates/kmipkit-agility-ffi/README.md)),
through cgo, as the core runs on `kmipkit_c`. Both come as archives, one per
platform, of the releases `c-vX.Y.Z` and `c-agility-vX.Y.Z`, which, from
1.1.0 on, `go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@vX.Y.Z -agility`
fetches.

```sh
go get github.com/garaguv/KMIPKit/bindings/go-agility@latest
```

From a clone of the repository:

```sh
make -C bindings/go-agility
make -C bindings/go-agility test
```

The guide: [Crypto-agility in Go](../../docs/go/agility.md). The examples:
[`examples/policy`](examples/policy/main.go) (a policy, keys by recipe),
[`examples/policy_rollout`](examples/policy_rollout/main.go) (a stricter policy tried in warn mode, then enforced),
[`examples/policy_signed`](examples/policy_signed/main.go) (only signed policies, and no older version),
[`examples/policy_tag`](examples/policy_tag/main.go) (which policies a key was made under),
[`examples/policy_async`](examples/policy_async/main.go) (one guard for an asynchronous pool),
[`examples/store`](examples/store/main.go) (a store of a folder, changed
while the program runs),
[`examples/policy_from_kmip`](examples/policy_from_kmip/main.go) (a policy kept on the KMS, and replaced),
[`examples/central`](examples/central/main.go)
(a central server, and a program that listens to it),
[`examples/policy_targeting`](examples/policy_targeting/main.go) (which policies each program is given),
[`examples/policy_deprecate`](examples/policy_deprecate/main.go) (a policy deprecated, and restored),
[`examples/policy_check`](examples/policy_check/main.go) (whether the KMSs
can make the keys of a policy),
[`examples/policy_rotate`](examples/policy_rotate/main.go) (a key by its
name, its rotation and the inventory),
[`examples/policy_migrate`](examples/policy_migrate/main.go) (a key of
another length, its data encrypted again, and two signatures),
[`examples/certificate_expiry`](examples/certificate_expiry/main.go) (the
certificates that expire soon, and their renewal) and
[`examples/kms_cbom`](examples/kms_cbom/main.go) (the keys and the certificates
of the KMS in a CBOM, without policies). The tests run the
package and the examples against the fake server of the core's tests, and
check that the guide shows what the package has. Changes:
[CHANGELOG.md](CHANGELOG.md).

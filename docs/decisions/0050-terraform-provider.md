# 0050. A Terraform provider over the Go binding

**Status:** Accepted · 2026-12-22. Adds to
[0025](0025-publishing-to-registries.md) (a twenty-first package) and
[0045](0045-integrations-with-frameworks.md) (an integration is a package of
its own, thin, over the binding of its language)

## Context

Teams that keep their infrastructure in Terraform want the keys of their KMS
there too: made, reviewed and retired as the rest. KMIP is the same on every
server, and KMIPKit already speaks it.
Terraform providers are Go programs, and the Terraform Registry reads them from
a repository named `terraform-provider-<name>` with signed releases.

## Decision

1. **Where**: `bindings/go-terraform`, next to the other packages written over a
   binding, with its version, tag (`terraform-vX.Y.Z`), changelog and release;
   first 1.3.0. The provider is `kmipkit/kmip`. The repository the registry
   wants, `KMIPKit/terraform-provider-kmip`, holds no source: the release
   workflow puts there the pages, the examples and the signed files. A second
   repository of code would be tested against a KMIPKit of another day.
2. **terraform-plugin-framework**, protocol 6, and nothing else. The names of
   algorithms, curves, usages, types and states are those of the generated
   code of the binding, read when the provider starts.
3. **One file per platform.** The Go binding needs the C library, and a provider
   is one program: the library is linked statically, with OpenSSL built in, and
   without the asynchronous pool and the probe. On Linux with musl, whole: the
   official image of Terraform is Alpine, where a glibc program does not start.
   musl gives threads 128 KB of stack and the library needs 320
   ([measured](../evaluating/stack.md)), so the program asks for 8 MB in its
   header. On Windows with MinGW, which is cgo's compiler.
4. **Three resources and a data source**: a symmetric key, a key pair, secret
   data, and an object found by name or identifier. Not in the first version,
   because nobody asked yet: certificates, registering keys made elsewhere,
   dates, `Sensitive` and `Extractable`, custom attributes that are not text,
   secrets that are not text, the public key as an output.
5. **The settings are the command line's** (0044): the same names and the same
   environment variables, with `profile`, `profile_file` and `vendors` for a
   server with habits of its own. Nothing connects until an object needs it.
6. **`activate`, true by default.** A key nobody can use is a surprise. The
   provider asks for the state and activates only what is *Pre-Active*, since
   some servers activate by themselves. With `false` it leaves the state alone.
7. **What KMIP changes in place is changed in place**: name, custom attributes,
   activation. The rest replaces the object, the usage too: the specification
   does not let a client modify the Cryptographic Usage Mask. An argument an
   import left empty, because the server does not say it, replaces nothing.
8. **`destroy` revokes and destroys**, which is what the word says, and what
   leaves no key forgotten on a server. As it cannot be undone, the plan warns
   with the identifier of each object, for a replacement too, and
   `skip_destroy = true` only forgets the object. We did not make forgetting the
   default: `destroy` would say done, and the keys would still be there.
   `prevent_destroy` is Terraform's, and the example of the key that encrypts
   data has it. That of a secret cannot: a new value replaces the object.
9. **No secret in the state.** The provider never asks for a key. The value of
   secret data is a write-only argument with a version next to it, and there is
   no other way to give it: an ordinary sensitive argument is in the state in
   the clear. The price is Terraform or OpenTofu 1.11.1.
10. **Drift**: Get Attributes of the attributes the resource has. An object that
    is destroyed or not found leaves the state. One that was revoked stays, with
    a warning: replacing it by itself would destroy what may still be needed.
11. **Import** by Unique Identifier or `name=NAME`, checking the type of the
    object. A name that several objects have is an error that lists them.
12. **A custom attribute without a vendor is of the vendor `x`**, the one KMIP
    keeps for the attributes a client makes.

## Consequences

- One more package to release, and a registry the maintainer sets up once
  ([releases.md](../releases.md#the-first-release-of-the-terraform-provider)):
  a repository, a signing key of its own and a token.
- A fix of the library, or of OpenSSL, reaches the users of the provider only
  with a release of the provider, as with the Python wheels.
- The settings must be known when Terraform plans: the server cannot be made by
  the same `apply`.
- The program is about 34 MB, 12 MB in its zip (measured on Linux x86-64 with
  glibc).
- HashiCorp's framework brings two dozen Go modules (gRPC among them) into this
  program, and into no other package.

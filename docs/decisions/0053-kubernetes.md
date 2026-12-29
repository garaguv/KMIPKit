# 0053. Kubernetes: an operator and a CSI provider in one Rust program

**Status:** Accepted · 2026-12-22. Adds to
[0025](0025-publishing-to-registries.md) (a twenty-second package, and a
registry of containers) and [0043](0043-envelope-encryption.md), which stays the
way for a program that encrypts data itself

## Context

Pods get their secrets as files or as Secrets of Kubernetes, and teams declare
what they need as objects of the cluster. A KMS with KMIP was out of that:
someone copied its values by hand. The two usual bridges are an operator and a
provider of the Secrets Store CSI Driver.

Both hold the credentials of a KMS inside a cluster, so what they may read
matters more than what they can do.

## Decision

1. **Rust, with `kube` and the crate `kmipkit`.** One static program, no C
   library and no second language between the KMS and the cluster, and memory the
   library erases. Go is the usual language of operators, but there it would
   be cgo over the C ABI, linked as the [Terraform provider](0050-terraform-provider.md)
   is, and a secret in the memory of Go cannot be erased for sure.
2. **A project of its own**, `crates/kmipkit-kubernetes`, with its own
   `Cargo.lock` and Rust 1.95: `kube` and `tonic` bring some two hundred crates,
   and the library's workspace has 1.94 and few. OpenSSL is the version of the
   library's lock, so that there is one to follow: `cargo xtask check` compares
   them.
3. **One program and one image**, with a word that says which of the two it is.
   They share the connection, the way to find an object and the release. An image
   `FROM scratch`: nothing else to patch.
4. **The group is `kmipkit.github.io`**, a domain of the project, `v1alpha1`.
   Three kinds, `KmipConnection`, `KmipObject` and `KmipSyncedSecret`, all of a
   namespace. The names of KMIP in the CRDs come from the generated tables.
5. **A reference has a name and no namespace.** Nobody can use the connection of
   another namespace, because it cannot be written. A connection for the whole
   cluster would need rules of who may use it: not until somebody needs it.
6. **The operator starts without any Secret.** The role that reads and writes
   them is bound in each namespace by who runs it. Many operators ask for every
   Secret of the cluster. It never watches Secrets, since watching is reading
   all: it sees a Secret that was changed at the next look, not at once.
7. **The provider reads no Secret at all.** The driver sends the client's
   certificate with each call (`nodePublishSecretRef`). The price is a line more
   in each pod. A node that is taken gives only the secrets of its own pods.
8. **The KMS object is kept** when its resource is deleted. `Destroy` is
   written by hand, waits for the KMS, and touches nothing if the operator never
   saw the object as declared. This is not what [Terraform](0050-terraform-provider.md)
   does, where `destroy` is a command with a plan that warns: here a resource
   goes with its namespace, or because a file left a repository. A namespace
   that is deleted takes the connection, its Secret and the permission with it,
   so a `Destroy` left in it is never done and holds the namespace: the guide
   says to delete those resources first. A finalizer on the connection would not
   be enough, since the Secret and the RoleBinding would go all the same.
9. **An object that vanished is not made again.** A new key does not open what
   the old one encrypted, and making it would hide the loss.
10. **What is there is found, compared and never changed**, except to activate
    it. KMIP lets nobody change a key.
11. **By name, and by polling.** KMIP can tell a client that a key was rotated (*Notify*),
    but it is optional, and the server must reach the client. A look is one connection,
    opened and closed: there is nothing to keep, and one an hour is little.
12. **Plain YAML, not a Helm chart.** Three files that `kubectl`, Kustomize, Argo
    CD and Flux take as they are, tested as they are. A chart is a second
    language and another thing to publish, for the few values anyone would change.
13. **The image is a file of the GitHub release**, and the job that publishes it
    copies that file to `ghcr.io`. So the manifests of the release have its
    digest, what was tried in the cluster is what is served, and a cluster without
    Internet has the same.

14. **What a namespace may take of the program is said by whoever runs it**
    (added 2026-12-28, 1.6.0). One operator, and one provider in each node, serve every
    namespace, and each namespace names its own KMS. So a look at a KMS has a longest time and
    a most bytes, and there are so many at once, fewer of them of one namespace. They are
    variables of the environment of the program and not fields of a `KmipConnection`: who is
    limited cannot be who sets the limit.

Not in it, because nobody asked: what
[the guide](../kubernetes.md#what-it-does-not-have) lists.

## Consequences

- One more package to release, and an environment and a public package the
  maintainer sets up once
  ([releases.md](../releases.md#the-first-release-of-the-image-for-kubernetes)).
- A fix of the library or of OpenSSL reaches a cluster only with a new image.
- One replica: two at once could make a key twice, as KMIP does not refuse a
  second object with a name. Leader election would need another permission. A
  restart stops no pod.
- Who may declare these resources in a namespace can use what the operator reads
  in it. The guide says so.
- While the resources are `v1alpha1` they may change in a MINOR.

# kmipkit-kubernetes

Keys and secrets of any KMIP 2.0, 2.1 or 3.0 server for the pods of a
cluster, without code of their own. One image,
`ghcr.io/garaguv/kmipkit-kubernetes`, with two uses:

- **an operator**: a team declares the keys its KMS must have (`KmipObject`)
  and the Secrets to keep in step with it (`KmipSyncedSecret`);
- **a provider of the [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/)**:
  a pod mounts objects of the KMS as files, and no Secret has them.

```yaml
apiVersion: kmipkit.github.io/v1alpha1
kind: KmipSyncedSecret
metadata:
  name: database
spec:
  connection: kms
  secretName: database
  data:
    - key: password
      name: database-password
```

The guide, with how to install it and what it may read:
[docs/kubernetes.md](../../docs/kubernetes.md). Examples to copy:
[`examples/`](examples). Why it is as it is:
[decision 0051](../../docs/decisions/0051-kubernetes.md). The changes:
[CHANGELOG.md](CHANGELOG.md). Licence: Apache-2.0.

It is a project of its own, with its own `Cargo.lock`: from a clone,

```sh
cd crates/kmipkit-kubernetes
cargo test           # without a cluster
cargo run -- crds    # manifests/crds.yaml, after a change of src/api.rs
```

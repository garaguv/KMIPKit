# Kubernetes (Operator & CSI Provider)

KMIPKit ships a single container image (`ghcr.io/garaguv/kmipkit-kubernetes`, Linux `amd64`/`arm64`, Kubernetes 1.33+) that provides two deployment modes — install either or both:

| Component | What it does | Best for |
|---|---|---|
| **Operator** | Reconciles `KmipConnection` and key CRDs against your KMS and syncs Kubernetes `Secret`s | GitOps key declarations, workloads reading Secrets/env vars/Ingress certs |
| **CSI Provider** | Mounts KMS objects directly into pods as tmpfs files via the [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/) | Workloads reading secret files with **nothing stored in etcd** |

> [!NOTE]
> Applications that perform server-side encryption/signing (where the key never leaves the KMS) should use the KMIPKit client library directly rather than mounting keys into pods. CRDs are currently `v1alpha1`.

## Install

```bash
BASE=https://github.com/garaguv/KMIPKit/releases/download/v1.6.0/kmipkit-kubernetes-1.6.0
kubectl apply -f $BASE-crds.yaml
kubectl apply -f $BASE-operator.yaml       # namespace: kmipkit-system
kubectl apply -f $BASE-csi-provider.yaml   # namespace: kmipkit-csi
```

Grant the operator access **only** to the namespaces that should use it (never create a cluster-wide `ClusterRoleBinding`):

```bash
kubectl create rolebinding kmipkit --namespace team \
  --clusterrole=kmipkit-secrets --serviceaccount=kmipkit-system:kmipkit-operator
```

## Connecting a namespace to a KMS

Store the team's mTLS credentials in a standard TLS Secret (compatible with `cert-manager` rotation):

```bash
kubectl create secret generic kms-client --namespace team \
  --from-file=tls.crt=client.pem --from-file=tls.key=client.key --from-file=ca.crt=ca.pem
```

Create a `KmipConnection`:

```yaml
apiVersion: kmipkit.github.io/v1alpha1
kind: KmipConnection
metadata:
  name: kms
  namespace: team
spec:
  host: kms.example.com
  secretName: kms-client
```

Check status with `kubectl get kmipconnections -n team` (`Connected` verifies mTLS and runs a KMIP *Query*).

## Mounting KMS secrets without etcd (CSI)

With the Secrets Store CSI Driver installed, declare a `SecretProviderClass` with `provider: kmipkit` naming the `KmipConnection` and objects to mount, then reference it in your pod's `volumes` (`csi.driver: secrets-store.csi.k8s.io`).

Full manifest templates and CRD schemas live in [`crates/kmipkit-kubernetes/manifests/`](../../../crates/kmipkit-kubernetes/manifests).

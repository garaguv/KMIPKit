# Kubernetes

From 1.3.0 on. Pods get keys and secrets from a KMS without code of their own,
and a team declares its keys as Kubernetes objects, on any server of KMIP 2.0,
2.1 or 3.0. It is one image, `ghcr.io/garaguv/kmipkit-kubernetes`, with two
uses. Install one or both:

| | What it does | Use it when |
|---|---|---|
| [The operator](#declare-keys) | Makes the keys you declare be in the KMS, and keeps [Secrets](#a-secret-kept-in-step) in step with it | The program reads a Secret (environment variables, an Ingress, a chart you do not control), or you want keys declared and reviewed as the rest |
| [The CSI provider](#files-in-a-pod) | Mounts objects of the KMS as files of a pod, through the [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/) | The program reads a file. The value is in no Secret, so not in etcd either |

A program that uses a key without taking it out of the KMS (to encrypt, to
sign) needs neither: it needs [the library](../README.md). Why this is as
it is: [decision 0053](decisions/0053-kubernetes.md).

The resources are `v1alpha1`: until they are `v1`, a MINOR may change them, and
its [changelog](../crates/kmipkit-kubernetes/CHANGELOG.md) says how to go on.

## Install

Kubernetes 1.33 or later, on Linux nodes (amd64 or arm64):

```sh
files=https://github.com/garaguv/KMIPKit/releases/download/v1.6.1/kmipkit-kubernetes-1.6.1
kubectl apply -f $files-crds.yaml
kubectl apply -f $files-operator.yaml       # the operator, in kmipkit-system
kubectl apply -f $files-csi-provider.yaml   # the provider, in kmipkit-csi
```

They are plain files, for `kubectl`, Kustomize, Argo CD or Flux. Those of a
release name the image by its digest. The image of a release is on `ghcr.io` a
little after its files; while pulling it answers `denied`, copy
`kmipkit-kubernetes-1.6.1-image.tar` of the release to a registry of yours, and
name it there in the `image:` of the last two. Those of the repository
([`manifests/`](../crates/kmipkit-kubernetes/manifests)) name it by its version.

### Let it into a namespace

The operator starts without access to any Secret. In each namespace that is to
use it, an administrator says so:

```sh
kubectl create rolebinding kmipkit --namespace team \
  --clusterrole=kmipkit-secrets --serviceaccount=kmipkit-system:kmipkit-operator
```

Until then the resources of that namespace say `Forbidden`. Never bind
`kmipkit-secrets` with a ClusterRoleBinding: it would open every Secret of the
cluster. The CSI provider needs nothing of this.

## Connect

The KMS knows each team by a certificate. Put it in a Secret of the team's
namespace, and name it in a `KmipConnection`:

```sh
kubectl create secret generic kms-client --namespace team \
  --from-file=tls.crt=client.pem --from-file=tls.key=client.key --from-file=ca.crt=ca.pem
```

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

`kubectl get kmipconnections` says whether the KMS answers this client: the operator connects and sends a
*Query* with the credential, every `refreshSeconds` (3600) and when the connection changes.

| Reason | Ready | |
|---|---|---|
| `Connected` | True | The server took the client. If it does not have *Query*, or denies it to this client, the message says so: what the client may do with each object is seen only when it is used |
| `AuthenticationFailed` | False | The server refused the certificate, or the user name, the password or the device of the Secret |
| `InvalidSpec`, `InvalidSecret`, `SecretNotFound`, `Forbidden` | False | Something is wrong or missing in the namespace. The message says what |
| `Kmip...` | False | The server or the connection failed. The message is the library's ([diagnosing](diagnostics.md)). Of a refusal it has the operation, the *Result Reason* and what may fix it, and, from 1.6.0 on, not what the server says in words of its own: for those, ask it the same with the [command line](cli.md) |

The keys of the Secret
are those cert-manager writes, so a `Certificate` can keep it renewed: each look
at the KMS reads the Secret again.

| Key of the Secret | |
|---|---|
| `tls.crt`, `tls.key` | The certificate of the client and its private key, in PEM, without a passphrase |
| `ca.crt` | The authority that signed the certificate of the server. `spec.ca` can have it instead. One of the two is needed: the image trusts no authority by itself |
| `ca.crl` | Optional, from 1.5.0 on: the [revocation lists](tls-recipes.md#revoked-certificates) that the certificate of the server and its chain are looked for in, in PEM. `spec.crl` can have them instead. Without either, nothing is checked |
| `username`, `password` | Optional, for a server that asks for them |
| `device-serial-number`, `device-password`, `device-identifier`, `network-identifier`, `machine-identifier`, `media-identifier` | Optional, from 1.5.0 on: the fields of the *Device* credential, for a server that knows its clients by it. One of them, but the password alone, is enough to send it |

A new list is used from the next look on, as a new certificate is.

The rest of a connection, each with the default of the library
([configuration](configuration.md)): `port`, `transport` (`ttlv-tls`,
`ttlv-https`, `json-https`, `xml-https`), `serverName`, `kmipVersion`, `vendors`,
and `profile` for a server with habits of its own, as in
`profile: Cosmian KMS 5.30.0` ([profiles](profiles.md)). From 1.5.0 on, those of TLS for who has [a list to follow](tls-recipes.md):
`minimumTlsVersion`, `maximumTlsVersion`, `cipherList`, `cipherSuites`, `groups` and `signatureAlgorithms`. From 1.6.0 on, `disableTlsSessionReuse: true` makes a whole
TLS handshake for every connection ([sessions](tls-recipes.md#reusing-sessions)), and `allowCommonName: true` takes the name
of the server from the *Common Name* of a certificate that has no other ([where it is looked for](tls-recipes.md#the-name-of-the-server)). And these:

| | Default | |
|---|---|---|
| `httpsPath` | `/kmip` | The path of the requests over HTTPS |
| `timeoutSeconds` | 30 | The longest that connecting, a read or a write may take |
| `connectTimeoutSeconds` | `timeoutSeconds` | The longest that connecting may take |
| `exchangeTimeoutSeconds` | 120 | The longest that a request and its whole answer may take |
| `connection` | `persistent` | `per-request` for a server that closes the connection after its answer |

From 1.6.0 on, a look at the KMS as a whole has a limit too, which none of those passes: two minutes, unless
[whoever runs the program](#what-one-namespace-may-take) says another. A volume has less: the kubelet gives two minutes to mount it. The provider
gives up at nine tenths of the time that the driver tells it, with `KmipTimeout` in the events of the pod. With
the defaults, a KMS that is not there or says nothing is known before; one that answers very slowly is not:
to be told which request it was, set `exchangeTimeoutSeconds` to less than 100.

`kubectl explain kmipconnection.spec` describes each, as for every resource here.

A connection serves its own namespace and no other. No resource can name one of
another namespace: there is no field for it.

## Declare keys

```yaml
apiVersion: kmipkit.github.io/v1alpha1
kind: KmipObject
metadata:
  name: payments
  namespace: team
spec:
  connection: kms
  name: payments              # its Name in the KMS
  symmetricKey:
    algorithm: AES
    length: 256
    usage: [Encrypt, Decrypt]
```

The operator looks for an object with that name and makes it if there is none.
One that is there is compared with the declaration and taken: KMIP does not say
who made it, so give the team names that no other client of that KMS can give
to an object. In place of `symmetricKey`:

| | What | Example |
|---|---|---|
| `keyPair` | A private key, with the name `spec.name`, and its public key | [key-pair.yaml](../crates/kmipkit-kubernetes/examples/key-pair.yaml) |
| `secretData` | A secret of yours, read once from a Secret and registered. That Secret can be deleted when the resource is Ready. If the KMS has one of that name already, it must be of the same type and have the same value (from 1.6.0 on) | [secret-data.yaml](../crates/kmipkit-kubernetes/examples/secret-data.yaml) |

Algorithms, curves, usages and types have the names of KMIP. The API server
refuses any other.

- `activate`, true by default, activates an object that is *Pre-Active*. With
  `false` it is left as the server made it.
- KMIP lets nobody change a key, so the API server refuses a change of what
  `spec` says of it. Declare another.

### When the resource is deleted

| `deletionPolicy` | |
|---|---|
| `Retain`, the default | The object stays in the KMS as it is |
| `Destroy` | The object is revoked if it is Active and destroyed, **for ever**: what it encrypted can never be opened again |

> [!WARNING]
> **`Destroy` deletes the key with the resource**, and with its namespace: what it encrypted is
> lost. Leave `Retain` for every key that protects data.

With `Destroy`, the resource stays until the KMS has destroyed the object. If
the KMS is gone for good, set `Retain` and the resource goes, once the attempt that
is under way ends: about 30 seconds, if the KMS does not answer. What is destroyed
is the object in the status, or, if it was rotated since the last look, the one
object that has the name now and is as declared. The ones before it, which lost
the name, stay. If neither is found by the name and the object in the status is
still in the KMS, the resource stays too and says `Renamed` (from 1.6.0 on): destroy
the object in the KMS, give it its name back, or set `Retain`. If the operator never had the object as declared, nothing is
destroyed, and nothing holds the resource.

> [!WARNING]
> **Before you delete a namespace, delete its resources with `Destroy`**, and
> wait for them to go: `kubectl delete kmipobjects --all --namespace team`.
> Kubernetes deletes the contents of a namespace in no order, so the
> `KmipConnection`, its Secret and the RoleBinding are usually gone before the
> operator has used them, and nothing can be created again in a namespace that
> is being deleted. The object is then not destroyed, and the namespace stays in
> `Terminating` until each of those resources is set to `Retain`, which leaves
> the object in the KMS for you to destroy there.

### What it says

`kubectl get kmipobjects` shows the condition `Ready` and its reason. The
operator looks every `refreshSeconds` (3600; at least 10), when the resource or
its connection changes, and, when something fails, sooner. To make it look now,
change any annotation: `kubectl annotate kmipobject payments look=1`.

| Reason | Ready | |
|---|---|---|
| `Created`, `Found` | True | It was made, or it was there. Of a `secretData` that was there, the message says so if the Secret with its value is not, and then nobody compared them |
| `AsDeclared` | True | It is as declared again, after a failure |
| `Rotated` | True | The name leads to another object: the status has the new identifier |
| `Mismatch` | False | The object with that name is not as declared: another algorithm, length, usage; or, for a `secretData` seen for the first time, another type or value. Nothing is changed |
| `Revoked`, `Missing` | False | Somebody revoked it, or it is no longer there. No other is made: it would not open what the first one encrypted. To have a new one, delete the resource and declare it again. First, what still has the name (the revoked object, or the half of a pair that is left) must be destroyed in the KMS or lose the name |
| `Ambiguous` | False | Several objects have that name. Take the name from the others |
| `Renamed` | False | The resource is being deleted with `Destroy`, and its object is in the KMS without its name: [when the resource is deleted](#when-the-resource-is-deleted) |
| `Incomplete`, `TooMany` | False | The search for the name did not give every object: the KMS says that it has more than it gives; or, asked for the next ones, it gives the same again and does not say how many there are; or it gives more than 100,000, or 4 MiB of identifiers. No object is made or used, since another with that name may be among those it did not give |
| `Forbidden`, `SecretNotFound`, `ConnectionNotFound`, `InvalidSecret` | False | Something is missing in the namespace. The message says what. A Secret that is there without the key of `valueFrom`, or with it empty, is `InvalidSecret` (from 1.6.0 on), and no object is made nor taken |
| `AuthenticationFailed` | False | The server refused who the client is: see [the connection](#connect) |
| `KmipTimeout` | False | The KMS did not answer in time, or [the look](#what-one-namespace-may-take) had no time left |
| `Kmip...` | False | The server or the connection failed: as in [the connection](#connect) |

A message has 1024 characters at most, and so has an identifier that the KMS
gives: a longer one is refused. What the object may do beyond what was declared is in `status.extraUsage`; it is
not an error.

## A Secret kept in step

```yaml
apiVersion: kmipkit.github.io/v1alpha1
kind: KmipSyncedSecret
metadata:
  name: database
  namespace: team
spec:
  connection: kms
  secretName: database
  data:
    - key: password            # the key of the Secret
      name: database-password  # the object in the KMS
  refreshSeconds: 300
```

The operator makes the Secret `database` and keeps in it what the KMS has: secret
data, or a key the server lets out (its *Extractable* attribute, and permission
for this client). The Secret belongs to the resource and goes with it. One that
exists already and is not its own is not touched (`SecretNotOurs`).

- **Rotation**: `name` leads to the object in use, so the Secret changes when
  the name moves to another object: at the next look, or at once if a
  `KmipObject` of the namespace declares that name and saw it first.
  `uniqueIdentifier`, in place of `name`, is always the same object. A KMS of KMIP 3.0 that names its objects by
  a *Reference* (`status.uniqueIdentifierType` of a `KmipObject` says so) may not take what is written here, which is
  sent as an *Identifier*: use `name`.
- **Drift**: a Secret somebody changed or deleted is put back at the next look,
  and the status says `Restored` and when.
- **If the KMS does not answer**, or the object that has the `name` was revoked, the
  Secret stays as it was and the status says why.
- **An object named by `uniqueIdentifier` is given also when it was revoked**, and,
  from 1.6.0 on, the resource says so: it is Ready with the reason `Revoked`, and the message says
  which key of the Secret it is, whether it is *Deactivated* or *Compromised*, and whether the Secret was put back too. If the
  KMS does not let this client read the *State* of the object, nothing is said.
- **What it says**: `Synced`, `Restored`, `Revoked`, or `AsDeclared` after a failure;
  `NotFound` if no object has the name; and `TooLarge` if the objects have more bytes
  than a Secret holds ([how many](#what-one-namespace-may-take)). The others are those of
  [a declared key](#what-it-says).
- An object that is not active yet (*Pre-Active*) is given: KMIP limits what a key
  does in that state, not reading it.

The bytes are the ones the server gives: a password as it is, a symmetric key as
raw bytes, a certificate in DER.

A pod that has the Secret as a volume sees the change in about a minute. One
that has it in environment variables sees it when it restarts.

## Files in a pod

Install the
[driver](https://secrets-store-csi-driver.sigs.k8s.io/getting-started/installation),
1.6 or later, and `csi-provider.yaml`. A `SecretProviderClass` says which
objects, and the pod mounts it:

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: database
  namespace: team
spec:
  provider: kmipkit
  parameters:
    connection: kms            # a KmipConnection of this namespace
    objects: |
      - path: password         # the file
        name: database-password
---
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: team
spec:
  # The files need no token of Kubernetes in the pod.
  automountServiceAccountToken: false
  containers:
    - name: web
      image: busybox:1.37
      command: [sleep, infinity]
      resources:
        limits:
          memory: 32Mi
      volumeMounts:
        - name: secrets
          mountPath: /secrets
          readOnly: true
  volumes:
    - name: secrets
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes:
          secretProviderClass: database
        nodePublishSecretRef:
          name: kms-client     # the Secret of the KmipConnection
```

`nodePublishSecretRef` is needed: the kubelet gives that Secret to the driver
with each call, so the provider has no permission to read Secrets on any node.
As in the operator, an object is given by `name` or by `uniqueIdentifier`; one
given by its identifier that was revoked is a line in the log of the provider. A
volume has 64 files at most, and none of them may be the folder of another.
`objects` has 256 KiB at most, also once its aliases (`*name`) are put in their place.

The driver's own features work as its documentation says:

- [rotation](https://secrets-store-csi-driver.sigs.k8s.io/topics/secret-auto-rotation)
  (`enableSecretRotation=true` in its chart): the files change when the name
  leads to another object. The version of each file, in the
  `SecretProviderClassPodStatus`, is the Unique Identifier;
- [a Secret besides the files](https://secrets-store-csi-driver.sigs.k8s.io/topics/sync-as-kubernetes-secret)
  (`syncSecret.enabled=true`, and `secretObjects` in the class), while a pod
  mounts them.

A pod that cannot mount says why in its events: `kubectl describe pod web`. `Busy`
says that other volumes of the namespace wait for the KMS: the kubelet asks again.

## What one namespace may take

From 1.6.0 on. One operator, and one provider in each node, serve every
namespace, and each namespace names its own KMS. So that one that is slow, or
gives too much, costs the others nothing, each look at a KMS has a limit. Whoever
runs the program sets them, in its environment; nothing in a namespace changes them:

| Variable | Default | |
|---|---|---|
| `KMIPKIT_LOOK_SECONDS` | 120 | The longest a look at a KMS may take: all the requests for one resource, or for one volume. After it nothing more is asked, and the reason is `KmipTimeout`. The request that is under way ends by the limits of [its connection](#connect), none of which is longer than this |
| `KMIPKIT_LOOK_BYTES` | 1048576 | The most bytes that the objects of one Secret or of one volume may have, all together: `TooLarge`. The default is what a Secret of Kubernetes holds. An answer of the KMS may have twice as many and 64 KiB more, and 32,768 items, counting each structure and each field: one with more is not read, and the reason is `KmipInvalidResponse` |
| `KMIPKIT_LOOKS` | 8 | How many looks there may be at once: in the operator, of each of the three kinds of resource; in the provider, of volumes |
| `KMIPKIT_LOOKS_PER_NAMESPACE` | 2 | How many of those may be of one namespace. The rest of its resources wait, and those of another namespace do not wait for them |

```sh
kubectl set env deployment/kmipkit-operator --namespace kmipkit-system KMIPKIT_LOOK_SECONDS=600
kubectl set env daemonset/kmipkit-csi-provider --namespace kmipkit-csi KMIPKIT_LOOK_BYTES=4194304
```

A value that is not a number from 1 on ends the program, which says which. The
defaults fit in the 128 MiB of memory that the manifests give: with more bytes or
more looks, give more memory too. In the provider, 16 volumes of a namespace may
wait for their turn, and another is told `Busy`.

## What it may do

| Who | Verbs | On | Why |
|---|---|---|---|
| Operator, the whole cluster | `list`, `watch` | `kmipconnections`, `kmipobjects`, `kmipsyncedsecrets` | To see what is declared |
| | `get` | `kmipconnections` | The connection a resource names |
| | `patch` | The `status` of the three | To say what it did |
| | `patch` | `kmipobjects` | The finalizer of `deletionPolicy: Destroy`. Kubernetes has no narrower verb |
| Operator, only the namespaces that [let it in](#let-it-into-a-namespace) | `get` | `secrets` | That of a connection, the value of a `secretData`, and the one it keeps in step |
| | `create`, `update` | `secrets` | The one it keeps in step |
| CSI provider, the whole cluster | `get` | `kmipconnections` | The connection a volume names. There is no secret in it |

It never lists nor watches Secrets, nor deletes them: the garbage collector of
Kubernetes does. The operator runs as an ordinary user. The provider runs as
root, without any capability, because the directory of the driver's sockets
belongs to root. Both have a read-only file system.

**Who may write these resources may use what the operator reads.** With
`create` on `kmipobjects` and `kmipconnections` of a namespace, somebody can have
the operator send a value of any Secret of *that* namespace to a server of
theirs. Give those permissions only to who may read its Secrets, as with pods,
which can mount them. No role of Kubernetes (`edit`, `admin`) gets them by
itself. A connection also makes the operator connect to the host it names: a
NetworkPolicy that lets it out only to your KMS closes that.

**Secrets in memory.** The operator keeps none between two looks: it opens a
connection, does what is needed, closes it, and erases the keys and values it
held. The buffers of the HTTP and gRPC libraries that Kubernetes is spoken with
are freed and not erased. No key, value or hash of one is in a status, an event
or a log. `KMIPKIT_LOG` ([logs](diagnostics.md#the-librarys-logs)) in the Deployment turns on the
library's lines, which have none either.

## Check the image

```sh
gh attestation verify oci://ghcr.io/garaguv/kmipkit-kubernetes:1.6.1 --repo garaguv/KMIPKit
```

The [release](releases.md#checking-a-download) has the SBOM and the image as a
file, `kmipkit-kubernetes-1.6.1-image.tar`, for a cluster without Internet. The
image has one program, linked whole, with OpenSSL inside, and its licences: no
shell and no package. A fix of OpenSSL comes with a new version of the image
([releases](releases.md#openssl-in-the-prebuilt-libraries)).

## What it does not have

A Helm chart, certificates issued by the KMS, keys made elsewhere (other than
`secretData`), rotation started by the operator, a connection for several
namespaces, conversion of formats (DER to PEM), a private key of the client with
a passphrase, metrics, and more than one replica of the operator: while it
restarts, nothing changes in the Secrets that are there. If you need one, open
an [issue](https://github.com/garaguv/KMIPKit/issues).

## Build and test it

```sh
cd crates/kmipkit-kubernetes
cargo test
cargo run -- crds   # manifests/crds.yaml, after a change of src/api.rs
```

It is a project of its own, with its own `Cargo.lock`
([why](evaluating/supply-chain.md#what-runs-in-kubernetes)), and needs Rust 1.95
and OpenSSL 3. The tests run the operator against a false API server, which
refuses what the manifests do not allow, and the provider through its gRPC
interface, both with the fake KMIP server of the repository.

One test needs a cluster and is ignored without one: `tests/e2e.rs` applies the
manifests and the [examples](../crates/kmipkit-kubernetes/examples) as they are.
The workflow
[`kubernetes-build.yml`](../.github/workflows/kubernetes-build.yml) builds the
image as it is released and runs it in a cluster made with kind, with the driver
installed.

On 2026-12-24 the files of the release 1.3.0, with the image from `ghcr.io`, were
tried in a cluster of Kubernetes 1.37.0 made with kind, with the driver 1.6.2, against
Eviden KMS (formerly Cosmian KMS) 5.30.0, over KMIP 2.1. All that was tried works, without a
profile:

- the connection, and also over `json-https` with `profile: Cosmian KMS 5.30.0`;
- a key, a pair and a `secretData`, and what the operator says when one is changed,
  revoked, destroyed, rotated, or has its name twice;
- `Retain` and `Destroy`, also with the KMS stopped;
- a Secret kept in step, with a password and with an AES key, changed and deleted by
  hand, and through a rotation;
- the files of a pod, by name and by identifier, their rotation (within 40 seconds, with
  the driver looking every 10), and the driver's Secret besides them;
- the KMS stopped, and one that takes the connection and does not answer: the Secrets
  and the files stay, the status and the events say why, and all goes on by
  itself when it is back;
- the operator without the RoleBinding: `Forbidden`.

The pod of the example ran with another image than `busybox`. Certificates in a Secret
or a file, a `username` and arm64 have not been tried against a real KMS.

The same day the same image was tried against Utimaco ESKM 8.54.9, over KMIP 3.0 and 2.1, without a
profile and **without a cluster**: the operator ran as a container, with the
permissions of the manifests, against the API server of Kubernetes 1.37.0 alone, and the CSI
provider was called through its socket as the driver does. What the operator says and does
in the list above works there, with a KMS that could not be reached in place of a stopped one. (That
server has no KMIP over HTTPS, and gives a name to one object only.) The provider gives the files by
name and by identifier. But:

- **`deletionPolicy: Destroy` needs `kmipVersion: "2.1"`** in the `KmipConnection`. Over KMIP 3.0,
  which is what the two agree on, that server lets nobody deactivate
  ([E10](interop/utimaco-eskm-8.54.9.md#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)):
  the `KmipObject` stays, not Ready, and the message says it. With the version changed, the
  operator destroys the object by itself.
- It makes no EC pairs ([E6](interop/utimaco-eskm-8.54.9.md#e6-no-ec-key-pair-can-be-created)); RSA works.

Not tried with that server: the files mounted in a pod, their rotation there, and the driver's own Secret.

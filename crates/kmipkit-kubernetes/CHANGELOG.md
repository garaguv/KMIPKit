# Changelog: `kmipkit-kubernetes`

All notable changes to what KMIPKit runs in Kubernetes
(`crates/kmipkit-kubernetes`: the image, its manifests and its resources) are
written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility, with one exception while the resources are `v1alpha1`: a MINOR
may change them, and says how to go on.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The connections to a KMS after the first offer the server the TLS session of an earlier one, and the
  handshake is shorter. `disableTlsSessionReuse: true` in a `KmipConnection` makes a whole handshake for
  every connection ([what is kept](../../docs/tls-recipes.md#reusing-sessions)).
- Apply `crds.yaml` again: `KmipConnection` has a new field.

## [1.5.1] - 2026-12-28

### Changed

- The OpenSSL inside the image is 4.0.4. It was 3.6.3, whose line has
  no support since November 2026 ([what a program may notice](../../docs/upgrading-to-1.5.1.md)).
- A list of key exchange groups with one that the OpenSSL inside does not have is
  refused with the name of that group, and not with the whole list.

## [1.5.0] - 2026-12-27

### Added

- Envelope encryption tells the server the *Tag Length* and the *IV Length* of
  AES-GCM each time it wraps or unwraps a data key, as KMIP 2.1 §4.16 says. A server that
  held to it refused the request. What was sealed before opens as before.
- What TLS offers and accepts can be set in a `KmipConnection`: `minimumTlsVersion`,
  `maximumTlsVersion`, `cipherList`, `cipherSuites`, `groups`, `signatureAlgorithms`, and `crl`, the
  revocation lists of the server's certificate, or `ca.crl` in the Secret (docs/kubernetes.md).
  A suite of TLS 1.3 that this OpenSSL does not have is refused by its name.
- A `KmipConnection` has the path of HTTPS (`httpsPath`), the time limits (`timeoutSeconds`,
  `connectTimeoutSeconds`, `exchangeTimeoutSeconds`) and `connection: per-request`; and its Secret can have the
  *Device* credential (`device-serial-number`, `device-password`...).

### Changed

- Breaking: `port` of a connection over HTTPS is 5696 if it is not said. It was 9998: write 9998 for
  Cosmian KMS.
  KMIP's *Profiles* say 5696 for both, and 9998 is where Cosmian KMS has it.
- Apply `crds.yaml` and the two manifests again: `KmipConnection` has new fields.
- Breaking: a `KmipConnection` is Ready when the KMS answers a *Query* sent with the credential of this
  client. Before, with `kmipVersion` it was enough that TLS connected, and without it that the server said its
  versions, which some servers say to anybody: a wrong password was seen only when an object was used. One
  that was Ready with a credential that the server refuses is not any more: write the right one in its
  Secret.
- Breaking: when the server refuses who the client is, the reason is `AuthenticationFailed`, in the
  resources and in the events of a volume, and no longer `KmipServer`: change it in what looks for that word.
- The YAML of `parameters.objects` is read with `serde-saphyr` 3.1. Only a value with a YAML tag
  may be read otherwise: `!binary aGk=` is now that text, and it was `hi` (`!!binary`, the tag of
  the standard, decodes as before).

### Fixed

- The provider of volumes answers before the time of the driver ends: the events of the pod said only
  that a deadline had passed when the KMS did not answer in time.

## [1.3.1] - 2026-12-27

### Changed

- The manifests are, in a release of GitHub, `kmipkit-kubernetes-X.Y.Z-crds.yaml`,
  `-operator.yaml` and `-csi-provider.yaml`: from KMIPKit 1.4.0 on there is
  [one release for every package](../../docs/releases.md#one-release-for-every-package).

### Fixed

- `kubectl apply -f crds.yaml` no longer warns of `unrecognized format "uint16"` and
  `"uint32"`, which Kubernetes does not know. What the resources take is the same.
- When a server denies the destruction of an object over KMIP 3.0, the condition says to try
  `kmipVersion: "2.1"` in the connection: Utimaco ESKM 8.54.9 lets nobody deactivate over 3.0.

## [1.3.0] - 2026-12-24

The first release.

### Added

- The operator and the provider of the Secrets Store CSI Driver
  (docs/kubernetes.md), one image for Linux on amd64 and arm64, for servers of
  KMIP 2.0, 2.1 and 3.0. Resources of `kmipkit.github.io/v1alpha1`:
  `KmipConnection`; `KmipObject`, a symmetric key, a key pair or a secret that
  must be in the KMS, which stays there when the resource is deleted unless
  `deletionPolicy: Destroy` says otherwise; and `KmipSyncedSecret`, a Secret kept
  in step with the KMS. With `provider: kmipkit`, a pod mounts objects of the
  KMS as files. The operator reads no Secret until it is let into a namespace,
  and no key or secret is in a status, an event or a log.

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/kubernetes-v1.5.1...HEAD
[1.5.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.1
[1.5.0]: https://github.com/garaguv/KMIPKit/releases/tag/v1.5.0
[1.3.1]: https://github.com/garaguv/KMIPKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/garaguv/KMIPKit/releases/tag/kubernetes-v1.3.0

---
page_title: "kmip_key_pair Resource - KMIP"
description: |-
  A private key and its public key, made by the server.
---

# kmip_key_pair (Resource)

A private key and its public key, made by the server. The private key never
leaves it, and neither key is in the state.

`id` and `state` are those of the private key; `activate`, `custom_attributes`
and `skip_destroy` are for both keys.

~> Destroying this resource, or changing its algorithm, length, curve or
usages, destroys both keys on the server **for ever**. See
[Destroying](../index.md#destroying).

## Example

<!-- begin: examples/resources/kmip_key_pair/resource.tf -->
```terraform
resource "kmip_key_pair" "signing" {
  private_key_name  = "signing"
  public_key_name   = "signing-public"
  algorithm         = "EC"
  recommended_curve = "P-256"
  private_key_usage = ["Sign"]
  public_key_usage  = ["Verify"]
}

output "signing_public_key" {
  value = kmip_key_pair.signing.public_key_id
}
```
<!-- end -->

## Arguments and attributes

<!-- begin: arguments -->
### Required

- `algorithm` (text) The *Cryptographic Algorithm* as KMIP names it, such as `RSA`, `EC`, `ML-DSA-65`. Changing it replaces the pair.
- `private_key_name` (text) The *Name* of the private key. Changed in place.
- `private_key_usage` (set of texts) What the private key may do, its *Cryptographic Usage Mask*, such as `Sign`. Changing it replaces the pair.
- `public_key_name` (text) The *Name* of the public key: another one, since KMIP wants names to be unique. Changed in place.
- `public_key_usage` (set of texts) What the public key may do, such as `Verify`. Changing it replaces the pair.

### Optional

- `activate` (true or false) Make the object *Active*, so that it can be used. With `false` Terraform leaves its state alone: a new object is *Pre-Active* unless the server says otherwise. An object that is Active stays so when this changes to `false`: KMIP has no way back. Default: `true`.
- `custom_attributes` (map of texts) Attributes of your own, text by name. The key `name` is the attribute of the client's vendor `x`, as KMIP keeps for custom attributes; `vendor:name` is that of another vendor. Those the object has and this does not name are left alone.
- `length` (number) The length in bits, such as `3072`. Leave it out where the algorithm or the curve already says it. Changing it replaces the pair.
- `recommended_curve` (text) The *Recommended Curve* of an elliptic curve pair as KMIP names it, such as `P-256`. Changing it replaces the pair.
- `skip_destroy` (true or false) Leave the object on the server when Terraform destroys or replaces the resource, and only forget it. Apply it before the destroy: what counts is the value in the state. Default: `false`: the object is revoked and destroyed, **which cannot be undone**.

### Read-only

- `id` (text) The *Unique Identifier* the server gave the object. Of a key pair, that of the private key.
- `public_key_id` (text) The *Unique Identifier* of the public key.
- `public_key_state` (text) The *State* of the public key.
- `state` (text) The *State* of the object as KMIP names it: `Active`, `Pre-Active`, `Deactivated`, `Compromised`.
<!-- end -->

## When one of the two is gone

If the private key is destroyed outside Terraform, the pair leaves the state,
with a warning that names the public key left on the server. If only the public
key is, the pair stays, with `public_key_state` as `Destroyed`: the private key
still works, and Terraform does not replace it by itself.

## Import

<!-- begin: examples/resources/kmip_key_pair/import.sh -->
```shell
# By the name of the private key; the server says which its public key is:
terraform import kmip_key_pair.signing name=signing

# By the Unique Identifier of the private key:
terraform import kmip_key_pair.signing 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11

# By both, if the server does not link them:
terraform import kmip_key_pair.signing 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11,0b6f5b1e-52d7-4f0c-8a35-1f0a3f7d2c44
```
<!-- end -->

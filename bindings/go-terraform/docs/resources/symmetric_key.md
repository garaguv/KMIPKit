---
page_title: "kmip_symmetric_key Resource - KMIP"
description: |-
  A symmetric key the server makes.
---

# kmip_symmetric_key (Resource)

A symmetric key the server makes. The key itself never leaves the server, and
is not in the state.

~> Destroying this resource, or changing its algorithm, length or usage,
destroys the key on the server **for ever**. See
[Destroying](../index.md#destroying).

## Example

<!-- begin: examples/resources/kmip_symmetric_key/resource.tf -->
```terraform
resource "kmip_symmetric_key" "payments" {
  name      = "payments"
  algorithm = "AES"
  length    = 256
  usage     = ["Encrypt", "Decrypt"]

  custom_attributes = {
    team = "payments"
  }

  # Destroying a key makes what it encrypted unreadable, for ever: Terraform
  # refuses every plan that would, until this line is taken away.
  lifecycle {
    prevent_destroy = true
  }
}
```
<!-- end -->

## Arguments and attributes

<!-- begin: arguments -->
### Required

- `algorithm` (text) Its *Cryptographic Algorithm* as KMIP names it, such as `AES`. Changing it replaces the key.
- `length` (number) Its length in bits, such as `256`. Changing it replaces the key.
- `name` (text) Its *Name*. Changed in place.
- `usage` (set of texts) What the key may do, its *Cryptographic Usage Mask*: names as KMIP writes them, such as `Encrypt`, `Decrypt`, `Wrap Key`, `Unwrap Key`. Changing it replaces the key: KMIP does not let a client change it.

### Optional

- `activate` (true or false) Make the object *Active*, so that it can be used. With `false` Terraform leaves its state alone: a new object is *Pre-Active* unless the server says otherwise. An object that is Active stays so when this changes to `false`: KMIP has no way back. Default: `true`.
- `custom_attributes` (map of texts) Attributes of your own, text by name. The key `name` is the attribute of the client's vendor `x`, as KMIP keeps for custom attributes; `vendor:name` is that of another vendor. Those the object has and this does not name are left alone.
- `skip_destroy` (true or false) Leave the object on the server when Terraform destroys or replaces the resource, and only forget it. Apply it before the destroy: what counts is the value in the state. Default: `false`: the object is revoked and destroyed, **which cannot be undone**.

### Read-only

- `id` (text) The *Unique Identifier* the server gave the object. Of a key pair, that of the private key.
- `state` (text) The *State* of the object as KMIP names it: `Active`, `Pre-Active`, `Deactivated`, `Compromised`.
<!-- end -->

## Import

<!-- begin: examples/resources/kmip_symmetric_key/import.sh -->
```shell
# By its name, if only one symmetric key has it:
terraform import kmip_symmetric_key.payments name=payments

# By its Unique Identifier:
terraform import kmip_symmetric_key.payments 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11
```
<!-- end -->

The custom attributes the key has are not brought by the import: the plan after
it shows those of the configuration as new, and applying it writes them.

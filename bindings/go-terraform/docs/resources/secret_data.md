---
page_title: "kmip_secret_data Resource - KMIP"
description: |-
  A secret of yours kept on the server, such as a password.
---

# kmip_secret_data (Resource)

A secret of yours kept on the server, such as a password: *Secret Data* in
KMIP. The value goes to the server and nowhere else: `value_wo` is a write-only
argument, which Terraform writes neither in the plan nor in the state.

Terraform therefore cannot see that the value changed. Change
`value_wo_version` with it: the secret is then replaced by one with the new
value and **another identifier**. Programs that find it by its name see the
new one.

~> Destroying this resource, or changing its version, type or usage, destroys
the secret on the server **for ever**. See
[Destroying](../index.md#destroying).

## Example

<!-- begin: examples/resources/kmip_secret_data/resource.tf -->
```terraform
# Ephemeral: Terraform does not write it in the plan or in the state either.
variable "database_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "kmip_secret_data" "database" {
  name             = "database-password"
  value_wo         = var.database_password
  value_wo_version = 1 # one more each time the password changes
}
```
<!-- end -->

A value written in the `.tf` file itself is in the repository of the
configuration for ever: use an ephemeral variable, as here, or an ephemeral
resource of another provider.

## Arguments and attributes

<!-- begin: arguments -->
### Required

- `name` (text) Its *Name*. Changed in place.
- `value_wo` (text, sensitive, write-only) The secret, as text. Write-only: Terraform keeps it nowhere, and so cannot see that it changed: say it with `value_wo_version`.
- `value_wo_version` (number) A number of yours for the value: change it when `value_wo` changes, and the object is replaced by one with the new value.

### Optional

- `activate` (true or false) Make the object *Active*, so that it can be used. With `false` Terraform leaves its state alone: a new object is *Pre-Active* unless the server says otherwise. An object that is Active stays so when this changes to `false`: KMIP has no way back. Default: `true`.
- `custom_attributes` (map of texts) Attributes of your own, text by name. The key `name` is the attribute of the client's vendor `x`, as KMIP keeps for custom attributes; `vendor:name` is that of another vendor. Those the object has and this does not name are left alone.
- `skip_destroy` (true or false) Leave the object on the server when Terraform destroys or replaces the resource, and only forget it. Apply it before the destroy: what counts is the value in the state. Default: `false`: the object is revoked and destroyed, **which cannot be undone**.
- `type` (text) Its *Secret Data Type*: `Password` or `Seed`. Default: `Password`. The server does not say it when it is asked for the attributes, so a change outside Terraform is not seen. Changing it replaces the object.
- `usage` (set of texts) What the secret may do, its *Cryptographic Usage Mask*, such as `Derive Key`. Default: what the server gives it. Changing it replaces the object.

### Read-only

- `id` (text) The *Unique Identifier* the server gave the object. Of a key pair, that of the private key.
- `state` (text) The *State* of the object as KMIP names it: `Active`, `Pre-Active`, `Deactivated`, `Compromised`.
<!-- end -->

## Import

<!-- begin: examples/resources/kmip_secret_data/import.sh -->
```shell
# By its name, if only one secret has it:
terraform import kmip_secret_data.database name=database-password

# By its Unique Identifier:
terraform import kmip_secret_data.database 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11
```
<!-- end -->

After it, the first `value_wo_version` of the configuration is taken as that of
the value the server has: the secret is not replaced.

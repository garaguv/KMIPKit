---
page_title: "kmip_object Data Source - KMIP"
description: |-
  An object the server already has, found by its identifier or by its name.
---

# kmip_object (Data Source)

An object the server already has, found by its identifier or by its name: its
attributes, never the key. It is for what another team or another configuration
manages; to manage it from here, import it.

## Example

<!-- begin: examples/data-sources/kmip_object/data-source.tf -->
```terraform
data "kmip_object" "payments" {
  name        = "payments"
  object_type = "Symmetric Key"
}

output "payments_key" {
  value = data.kmip_object.payments.id
}
```
<!-- end -->

## Arguments and attributes

<!-- begin: arguments -->
### Optional

- `id` (text) Its *Unique Identifier*. Give this or `name`.
- `name` (text) Its *Name*. Exactly one object must have it: none, or more than one, is an error.
- `object_type` (text) Its *Object Type* as KMIP names it, such as `Symmetric Key` or `Public Key`. Given, only an object of that type is found.

### Read-only

- `algorithm` (text) Its *Cryptographic Algorithm*, if it has one.
- `length` (number) Its length in bits, if it has one.
- `state` (text) Its *State*: `Active`, `Pre-Active`, `Deactivated`, `Compromised`. A destroyed object is not found.
- `usage` (set of texts) What it may do, its *Cryptographic Usage Mask*.
<!-- end -->

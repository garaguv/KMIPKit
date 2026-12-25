# terraform-provider-kmip

The Terraform and OpenTofu provider of
[KMIPKit](https://github.com/garaguv/KMIPKit): the keys of any KMIP 2.0, 2.1 or
3.0 server as resources. `terraform apply` creates them, `plan` shows what
changed outside Terraform, `import` adopts those that exist, and `destroy`
retires them, **for ever** unless you say otherwise.

```terraform
resource "kmip_symmetric_key" "payments" {
  name      = "payments"
  algorithm = "AES"
  length    = 256
  usage     = ["Encrypt", "Decrypt"]

  lifecycle {
    prevent_destroy = true
  }
}
```

The guide, with how to install it:
[docs/terraform.md](https://github.com/garaguv/KMIPKit/blob/main/docs/terraform.md).
The arguments:
[docs/index.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/go-terraform/docs/index.md).

The source is
[`bindings/go-terraform`](https://github.com/garaguv/KMIPKit/tree/main/bindings/go-terraform)
of the repository of KMIPKit, where issues and changes go. What the registries
read goes to a repository of its own, with no source in it. From a clone, with
Go, Rust and OpenSSL 3:

```sh
make -C bindings/go-terraform test
```

The changes:
[CHANGELOG.md](https://github.com/garaguv/KMIPKit/blob/main/bindings/go-terraform/CHANGELOG.md).
Licence: Apache-2.0.

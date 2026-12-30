# Terraform Provider

The `kmipkit/kmip` provider manages KMIP keys and secrets as infrastructure-as-code with **Terraform** or **OpenTofu** (`>= 1.11.1`) against any KMIP 2.0, 2.1, or 3.0 server. It is a self-contained static binary (musl on Linux, works on Alpine/official Terraform images).

> [!WARNING]
> **`terraform destroy` permanently destroys keys on the KMIP server** — and any attribute change that forces replacement destroys the old key too. Always add `lifecycle { prevent_destroy = true }` to keys protecting real data.

## Install

Until published on the public Terraform / OpenTofu registries, install the platform zip from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) into your local plugins directory:

```bash
mkdir -p ~/.terraform.d/plugins/registry.terraform.io/kmipkit/kmip
cp terraform-provider-kmip_1.6.0_linux_amd64.zip \
   ~/.terraform.d/plugins/registry.terraform.io/kmipkit/kmip/
```

*(For OpenTofu, use `registry.opentofu.org`; on Windows, `%APPDATA%\terraform.d\plugins`.)*

## Usage

```hcl
terraform {
  required_version = ">= 1.11.1"
  required_providers {
    kmip = {
      source  = "kmipkit/kmip"
      version = "~> 1.6"
    }
  }
}

provider "kmip" {
  host    = "kms.example.com"
  ca      = "ca.pem"
  cert    = "client.pem"
  key     = "client.key"
  profile = "Cosmian KMS 5.30.0" # optional
}

resource "kmip_symmetric_key" "payments" {
  name      = "payments"
  algorithm = "AES"
  length    = 256
  usage     = ["Encrypt", "Decrypt"]

  custom_attributes = {
    team = "payments"
  }

  lifecycle {
    prevent_destroy = true
  }
}
```

## Resources & data sources

| Resource | Purpose | Reference |
|---|---|---|
| `kmip_symmetric_key` | Create and manage a symmetric key | [Docs](../../../bindings/go-terraform/docs/resources/symmetric_key.md) |
| `kmip_key_pair` | Create and manage an asymmetric key pair | [Docs](../../../bindings/go-terraform/docs/resources/key_pair.md) |
| `kmip_secret_data` | Store a managed secret (password, token, seed) | [Docs](../../../bindings/go-terraform/docs/resources/secret_data.md) |
| `data "kmip_object"` | Look up an existing KMS object by name or ID | [Docs](../../../bindings/go-terraform/docs/data-sources/object.md) |

- **State safety**: Symmetric keys and key pairs never write key material into Terraform state — only identifiers and metadata. (`kmip_secret_data` marks its secret attribute sensitive, so still protect your Terraform state backend.)
- **Importing existing keys**: Use standard `terraform import` / `import {}` blocks with the KMS object's *Unique Identifier*.

Full provider argument reference: [`bindings/go-terraform/docs/index.md`](../../../bindings/go-terraform/docs/index.md).

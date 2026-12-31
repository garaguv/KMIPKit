# Terraform

From 1.3.0 on. The provider `kmipkit/kmip` manages the keys of a KMS as
infrastructure, on any server of KMIP 2.0, 2.1 or 3.0, with Terraform or
OpenTofu, 1.11.1 or later. It is a program of its own
([`bindings/go-terraform`](../bindings/go-terraform/README.md)) written over
the [Go package](go.md), with the C library and OpenSSL inside. Why it is as it
is: [decision 0050](decisions/0050-terraform-provider.md).

> [!WARNING]
> **`terraform destroy` destroys the keys on the server, for ever**, and so does
> a change that replaces one: what they encrypted can never be opened again.
> Put `prevent_destroy` on every key that protects data
> ([destroying](#destroying)).

## What it has

| | What | The page |
|---|---|---|
| `kmip_symmetric_key` | A symmetric key the server makes | [symmetric_key.md](../bindings/go-terraform/docs/resources/symmetric_key.md) |
| `kmip_key_pair` | A private key and its public key | [key_pair.md](../bindings/go-terraform/docs/resources/key_pair.md) |
| `kmip_secret_data` | A secret of yours, such as a password | [secret_data.md](../bindings/go-terraform/docs/resources/secret_data.md) |
| data `kmip_object` | An object found by its name or its identifier | [object.md](../bindings/go-terraform/docs/data-sources/object.md) |

The settings of the provider are in
[index.md](../bindings/go-terraform/docs/index.md#arguments). These pages are
written for the registry too.

## Install

**The provider is not in the Terraform Registry yet**, nor in that of OpenTofu:
take it from its [GitHub release](#without-the-registry). The configuration is
the same, and once it is there `terraform init` downloads it by itself:

```terraform
terraform {
  required_version = ">= 1.11.1"

  required_providers {
    kmip = {
      source  = "kmipkit/kmip"
      version = "~> 1.3"
    }
  }
}
```

### Without the registry

Until it is there, or on a machine with no Internet, put the zip of your
platform, from the [GitHub release `v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1),
in one of the directories Terraform looks in, with this path and without
unpacking it:

```sh
mkdir -p ~/.terraform.d/plugins/registry.terraform.io/kmipkit/kmip
cp terraform-provider-kmip_1.6.1_linux_amd64.zip ~/.terraform.d/plugins/registry.terraform.io/kmipkit/kmip/
```

(On Windows, `%APPDATA%\terraform.d\plugins`; for OpenTofu,
`registry.opentofu.org` in place of `registry.terraform.io`.) How to check a
download: [releases.md](releases.md#checking-a-download).

| Platform | Runs on |
|---|---|
| `linux_amd64`, `linux_arm64` | Any Linux, Alpine too (the image `hashicorp/terraform`): it is linked to musl, whole |
| `darwin_arm64`, `darwin_amd64` | macOS 13 or newer |
| `windows_amd64` | Windows 10 or newer |

## Use it

```terraform
provider "kmip" {
  host = "kms.example.com"
  ca   = "ca.pem"
  cert = "client.pem"
  key  = "client.key"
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

The settings have the environment variables of the
[command line](cli.md) (`KMIP_HOST`, `KMIP_CA`, ...; not `KMIP_PASSWORD_FILE`, `KMIP_CONFIG` nor `KMIP_SERVER`), so a pipeline can give them without
writing them; only `insecure` and `vendors` have none. The variables of the time limits are in seconds. The certificates can be the PEM text itself, which is how
another provider gives them. A server with habits of its own is told as in the
rest of KMIPKit: `profile = "Cosmian KMS 5.30.0"` ([profiles](profiles.md)), or
only its names, `vendors = ["Cosmian KMS 5.30.0"]`.

`activate = true`, the default, leaves the object *Active*, ready to use. With
`false` it stays as the server makes it, *Pre-Active* by KMIP, for who activates
it another way.

`key` can be the key itself, so no error says what was written there, only what is wrong with it.

The names, the custom attributes and the activation change in place. KMIP lets
nobody change the algorithm, the length, the curve, the usage or the value of an
object: changing one **replaces** the object, with a warning.

> **Two names on Utimaco ESKM 8.54.9.** That server answers that it changed a name and may
> keep the old one too. After the first change of the `name` of an object it is right; from
> the second on, the object has the new name and the one before
> ([E30](interop/utimaco-eskm-8.54.9.md#e30-modify-attribute-of-a-name-may-leave-the-old-one)). Terraform says nothing: the name wanted is there. The old one
> still finds the object, and no other object can have it.

From 1.5.0 on the provider has the settings of TLS for who has [a list to follow](tls-recipes.md): `minimum_tls_version`,
`maximum_tls_version`, `cipher_list`, `cipher_suites`, `groups` and `signature_algorithms`; and `crl_file`, the
[revocation lists](tls-recipes.md#revoked-certificates) of the server's certificate, read for each connection. Also from
1.5.0 on: a PKCS#12 archive (`pkcs12`), `https_path`, the time limits `connect_timeout` and `exchange_timeout`,
`connection = "per-request"` for a server that closes the connection after its answer, and the *Device* credential
(`device_serial_number` and the rest). From 1.6.0 on, `disable_tls_session_reuse = true` makes a whole TLS handshake for
every connection ([sessions](tls-recipes.md#reusing-sessions)), and `allow_common_name = true` takes the name of the
server from the *Common Name* of a certificate that has no other ([where it is looked for](tls-recipes.md#the-name-of-the-server)). A wrong setting of TLS is said before connecting, by its name; one of the
certificate or the key, when it connects. [All of them](../bindings/go-terraform/docs/index.md#arguments).

A custom attribute `team` is the attribute `team` of the vendor `x`, the one
KMIP keeps for those a client makes; `acme:team` is that of the vendor `acme`.
The provider changes and removes only the ones the configuration has, or had.

## What changes outside Terraform

`terraform plan` asks the server for each object. What somebody changed shows as
a change to put back; an object that was destroyed, or is not there, leaves the
state, and the plan makes another. An object revoked outside, *Deactivated* or
*Compromised*, is said with a warning and not replaced, since what it protects
may still have to be opened: `terraform apply -replace=ADDRESS` replaces it.
If the server gives a *State* that cannot be read, `state` is null and a warning
says it: the object may have been revoked.

What a server does not say stays as it was: the usage, if it leaves it out, and
the type of a secret, which KMIP has no attribute for.

## Adopt keys that exist

By name, if only one object of that type has it, or by Unique Identifier:

```sh
terraform import kmip_symmetric_key.payments name=payments
terraform import kmip_symmetric_key.payments 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11
```

Or with an `import` block, which shows the plan first:

```terraform
import {
  to = kmip_symmetric_key.payments
  id = "name=payments"
}
```

A server of KMIP 3.0 may name its objects by a *Reference* and take nothing else back. From 1.6.0 on the provider
keeps that with the state. Of an identifier that you write, or of a state of an earlier version, it asks for the
*Identifier* and, if the server has none, for the *Reference*.

A search by name, here and in the data source `kmip_object`, asks the server for the objects with
the name and reads each. From 1.6.0 on it is left after 20 minutes, or if the identifiers the server
gives are more than 16 MiB: the error says to give the Unique Identifier, which needs no search.
So does the error if the server may have more objects with the name than it gives: it says so, or gives the same ones
again when it is asked for the next (*Offset Items*).

If an apply fails because the answer of the server did not arrive (a timeout, a
connection that dropped), the server may have made the object, and the state
does not have it. The error says so. Look for its name on the server before
applying again, which would make a second object with the same name, and import
it if it is there.

Look at the plan of an import before applying it: if the configuration says another
algorithm, length or usage than the key has, the plan is to **replace the key**.
Write in the configuration what the key is. `prevent_destroy` stops it too.

## Destroying

Destroying a resource, or replacing it, revokes the object if it is *Active*
(Deactivate in KMIP 3.0) and destroys it on the server. KMIP has no way back.
A server may deny it over KMIP 3.0 and allow it over 2.1, as Utimaco ESKM 8.54.9 does: the
object and the state stay as they were, and with `kmip_version = "2.1"` in the provider it is
destroyed.
The plan warns with the identifier of each object, and there are three ways not
to:

| | What it does | When |
|---|---|---|
| `lifecycle { prevent_destroy = true }` | Terraform refuses the whole plan. | Every key that protects data |
| `skip_destroy = true` | Terraform forgets the object, which stays on the server as it is. Apply it **before** the destroy: what counts is the state. | Environments that go and whose keys stay |
| A `removed` block with `destroy = false`, or `terraform state rm` | Takes one resource out of the state. | Once, to hand a key over |

To move to a new key while what the old one encrypted is still read, do not
change the resource: write a second one, and take the first away when nothing
needs it. The [envelope](envelope.md) and [crypto-agility](agility.md) are for
that move.

## Secrets

No key is ever in the state, in a plan or in a log: the provider never asks for
one. The state has identifiers, names, states and attributes.

The value of a `kmip_secret_data` comes from you, and is a *write-only* argument
(`value_wo`): Terraform gives it to the provider and writes it nowhere. So
Terraform cannot see that it changed: raise `value_wo_version` with it. Give it
from an ephemeral variable or an ephemeral resource, not written in the file.

```terraform
variable "database_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "kmip_secret_data" "database" {
  name             = "database-password"
  value_wo         = var.database_password
  value_wo_version = 1
}
```

## What it does not have

Certificates, the registration of keys made elsewhere, an activation date,
custom attributes that are not text and the public key as an output. The
[command line](cli.md) and the library do them.

## Build and test it

```sh
make -C bindings/go-terraform test                       # the tests
make -C bindings/go-terraform docs                       # the arguments in its docs/, from the schemas
make -C bindings/go-terraform dist PLATFORM=linux_amd64  # the zip of a platform
```

The tests run the provider through Terraform's protocol against the fake server
of the repository, without Terraform. One, `TestAcceptance`, runs `terraform` or
`tofu` itself with the [examples](../bindings/go-terraform/examples) as they are,
and is skipped if neither is in `PATH`; the workflow
[`terraform.yml`](../.github/workflows/terraform.yml) runs it with the oldest and
the newest of both, and with the program of each platform as it is released.

On 2026-12-24 the released file of 1.3.0 for `linux_amd64` was tried with OpenTofu
1.13.13 against Eviden KMS (formerly Cosmian KMS) 5.30.0, over KMIP 2.1, installed from the zip as
[above](#without-the-registry). What this page says of its use works there, without a profile:
the examples, with other names; a second plan with nothing to do; the
changes in place and the replacements; the imports; what was revoked, destroyed or
renamed outside; the three ways not to destroy; and pairs of RSA, P-256, P-384, P-521
and Ed25519. With the KMS stopped in the middle of an apply, what had been
made was in the state, and the next apply made the rest and nothing twice (if the answer
of the server is what is lost, [look first](#adopt-keys-that-exist)). Two things to know
of that server:

- Over `json-https` it needs `profile = "Cosmian KMS 5.30.0"`.
- ML-DSA and ML-KEM cannot be made: they are of KMIP 3.0, which it does not speak.

The same day it was tried against Utimaco ESKM 8.54.9, over KMIP 3.0, which is what the two
agree on, and over 2.1, without a profile. The same works (it offers no KMIP over HTTPS), and also a connection cut in the
middle of an apply, but for this:

- Over KMIP 3.0 no *Active* object can be destroyed nor replaced
  ([E10](interop/utimaco-eskm-8.54.9.md#e10-the-operations-of-kmip-30-on-users-groups-credentials-and-deactivate-and-obliterate-are-denied)).
  Give the provider `kmip_version = "2.1"`, with which everything else here was tried too.
- It makes no EC pairs ([E6](interop/utimaco-eskm-8.54.9.md#e6-no-ec-key-pair-can-be-created)), such as that of
  the example: only RSA was made.
- A second change of a name leaves the one before ([above](#use-it)).

Terraform itself has not been tried against a real KMS, only OpenTofu.

To use a program built here, tell Terraform where it is, in `~/.terraformrc`,
and skip `terraform init`:

```terraform
provider_installation {
  dev_overrides {
    "kmipkit/kmip" = "/path/to/KMIPKit/bindings/go-terraform/bin"
  }
  direct {}
}
```

terraform {
  required_version = ">= 1.11.1"

  required_providers {
    kmip = {
      source  = "kmipkit/kmip"
      version = "~> 1.3"
    }
  }
}

# Each of these can be left out and given in the environment instead:
# KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT and KMIP_KEY.
provider "kmip" {
  host = "kms.example.com"
  port = 5696
  ca   = "ca.pem"
  cert = "client.pem"
  key  = "client.key"
}

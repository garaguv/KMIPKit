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

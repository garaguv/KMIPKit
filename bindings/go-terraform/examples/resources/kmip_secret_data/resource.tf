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

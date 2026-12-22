data "kmip_object" "payments" {
  name        = "payments"
  object_type = "Symmetric Key"
}

output "payments_key" {
  value = data.kmip_object.payments.id
}

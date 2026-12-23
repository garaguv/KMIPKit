resource "kmip_key_pair" "signing" {
  private_key_name  = "signing"
  public_key_name   = "signing-public"
  algorithm         = "EC"
  recommended_curve = "P-256"
  private_key_usage = ["Sign"]
  public_key_usage  = ["Verify"]
}

output "signing_public_key" {
  value = kmip_key_pair.signing.public_key_id
}

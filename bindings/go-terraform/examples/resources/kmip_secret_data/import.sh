# By its name, if only one secret has it:
terraform import kmip_secret_data.database name=database-password

# By its Unique Identifier:
terraform import kmip_secret_data.database 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11

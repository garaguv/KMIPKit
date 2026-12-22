# By its name, if only one symmetric key has it:
terraform import kmip_symmetric_key.payments name=payments

# By its Unique Identifier:
terraform import kmip_symmetric_key.payments 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11

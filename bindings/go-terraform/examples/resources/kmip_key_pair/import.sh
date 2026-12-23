# By the name of the private key; the server says which its public key is:
terraform import kmip_key_pair.signing name=signing

# By the Unique Identifier of the private key:
terraform import kmip_key_pair.signing 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11

# By both, if the server does not link them:
terraform import kmip_key_pair.signing 7f0c1c9e-3c55-4a0e-9d0a-6a1f0f2b8a11,0b6f5b1e-52d7-4f0c-8a35-1f0a3f7d2c44

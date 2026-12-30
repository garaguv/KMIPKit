# Level-1 Zero-KMIP Shortcuts and Server-to-Client Extensions

Part of the [C ABI guide](../c-abi.md). These functions expose the shared
Level-1 Zero-KMIP presets, post-quantum parameter selectors, one-call client
workflows, and the full five-operation server-to-client handler set.

## Cryptographic parameter presets

Each function builds a validated `CryptographicParameters` TTLV `kmip_item`
that the caller frees with `kmip_item_free`:

- `kmip_params_aes_gcm`: AES-GCM for encryption (96-bit random IV, 16-byte tag).
- `kmip_params_aes_gcm_for_decrypt`: AES-GCM for decryption (96-bit IV, 16-byte tag, no random IV).
- `kmip_params_aes_ccm`: AES-CCM with validated nonce bit length (`56..=104`, multiple of 8) and tag byte length (`4..=16`, even).
- `kmip_params_aes_cbc_pkcs5`: AES-CBC with PKCS#5 padding.
- `kmip_params_aes_ctr`: AES-CTR with counter length and initial counter value.
- `kmip_params_aes_xts`: AES-XTS block cipher mode.
- `kmip_params_aes_kw`: NIST AES Key Wrap (unpadded KW or padded KWP).
- `kmip_params_chacha20_poly1305`: ChaCha20-Poly1305 AEAD.
- `kmip_params_rsa_oaep`: RSA-OAEP with matching hash and MGF1 hash.
- `kmip_params_rsa_pss`: RSA-PSS with explicit hash, MGF1 hash, and salt length.
- `kmip_params_rsa_pkcs1_v15`: RSA PKCS#1 v1.5 signing and verification.
- `kmip_params_ecdsa`: ECDSA with explicit hashing algorithm.
- `kmip_params_eddsa`: Ed25519 or Ed448 signature parameters.
- `kmip_params_hmac`: HMAC with explicit hashing algorithm.
- `kmip_params_cmac`: CMAC for a block cipher algorithm.
- `kmip_params_kem`: KMIP 3.0 KEM family (`ML-KEM`, `DH-KEM`, or `RSA-SVE`).

## Post-quantum selectors

- `kmip_slh_dsa_algorithm`: Resolves any of the 24 FIPS 205 SLH-DSA pure and pre-hash algorithms in KMIP 3.0.
- `kmip_ml_kem_for_nist_category`: Maps NIST security category 1, 3, or 5 to `ML-KEM-512`, `ML-KEM-768`, or `ML-KEM-1024`.
- `kmip_ml_dsa_for_nist_category`: Maps NIST security category 2, 3, or 5 to `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`.

## One-call client workflows

All output `kmip_buffer` values are freed with `kmip_buffer_free`:

- `kmip_client_encrypt_aes_gcm` and `kmip_client_decrypt_aes_gcm`: AEAD AES-GCM encryption and decryption with explicit IV, tag, and optional AAD.
- `kmip_client_seal_pqc` and `kmip_client_open_pqc`: Versioned PQC KEM + AES-256-GCM envelope sealing and opening.
- `kmip_client_random_bytes`: Retrieves random bytes via *RNG Retrieve*.
- `kmip_client_get_public_key_pem`, `kmip_client_get_certificate_pem`, `kmip_client_get_raw_symmetric_key`, and `kmip_client_get_private_key_pkcs8_pem`: Export authorized objects directly in PEM or raw bytes.
- `kmip_client_get_or_create_aes_key`: Conflict-safe lookup or creation and activation of an AES key by unique name.
- `kmip_client_purge_and_obliterate`: Retires and obliterates an object on the server.

## Server-to-client handler callbacks

In addition to `on_put`, `on_notify`, and `on_query`, `kmip_handler` supports
all five OASIS server-initiated operations via `kmip_handler.on_discover_versions`
and `kmip_handler.on_set_endpoint_role`.

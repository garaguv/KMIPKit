# KMIP server capabilities

Mark each cell with `X` (declared support), `-` (unsupported), or `?` (try and report).
`N/A` marks a capability outside the protocol version. Set unused transports to `-`.
Edit cell values or remove rows outside the scope of the verification.

## Transports

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| ttlv-tls | ? | ? | ? |
| ttlv-https | - | - | - |
| json-https | - | - | - |
| xml-https | - | - | - |

## Operations by KMIP version

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Activate | ? | ? | ? |
| Add Attribute | ? | ? | ? |
| Adjust Attribute | ? | ? | ? |
| Archive | ? | ? | ? |
| Cancel | ? | ? | ? |
| Certify | ? | ? | ? |
| Check | ? | ? | ? |
| Create | ? | ? | ? |
| Create Credential | N/A | N/A | ? |
| Create Group | N/A | N/A | ? |
| Create Key Pair | ? | ? | ? |
| Create Split Key | ? | ? | ? |
| Create User | N/A | N/A | ? |
| Deactivate | N/A | N/A | ? |
| Decapsulate | N/A | N/A | ? |
| Decrypt | ? | ? | ? |
| Delegated Login | ? | ? | ? |
| Delete Attribute | ? | ? | ? |
| Derive Key | ? | ? | ? |
| Destroy | ? | ? | ? |
| Discover Versions | ? | ? | ? |
| Encapsulate | N/A | N/A | ? |
| Encrypt | ? | ? | ? |
| Export | ? | ? | ? |
| Get | ? | ? | ? |
| Get Attribute List | ? | ? | ? |
| Get Attributes | ? | ? | ? |
| Get Constraints | N/A | ? | ? |
| Get Usage Allocation | ? | ? | ? |
| Hash | ? | ? | ? |
| Import | ? | ? | ? |
| Interop | ? | ? | ? |
| Join Split Key | ? | ? | ? |
| Locate | ? | ? | ? |
| Log | ? | ? | ? |
| Login | ? | ? | ? |
| Logout | ? | ? | ? |
| MAC | ? | ? | ? |
| MAC Verify | ? | ? | ? |
| Modify Attribute | ? | ? | ? |
| Notify | ? | ? | ? |
| Obliterate | N/A | N/A | ? |
| Obtain Lease | ? | ? | ? |
| PKCS#11 | ? | ? | ? |
| Ping | N/A | ? | ? |
| Poll | ? | ? | ? |
| Process | N/A | ? | ? |
| Put | ? | ? | ? |
| Query | ? | ? | ? |
| Query Asynchronous Requests | N/A | ? | ? |
| RNG Retrieve | ? | ? | ? |
| RNG Seed | ? | ? | ? |
| Re-Provision | ? | ? | ? |
| Re-certify | ? | ? | ? |
| Re-key | ? | ? | ? |
| Re-key Key Pair | ? | ? | ? |
| Recover | ? | ? | ? |
| Register | ? | ? | ? |
| Revoke | ? | ? | ? |
| Set Attribute | ? | ? | ? |
| Set Constraints | N/A | ? | ? |
| Set Defaults | N/A | ? | ? |
| Set Endpoint Role | ? | ? | ? |
| Sign | ? | ? | ? |
| Signature Verify | ? | ? | ? |
| Validate | ? | ? | ? |

## Messages: batches and the Asynchronous Indicator

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Batch: several operations in one message | ? | ? | ? |
| Batch: ID Placeholder | ? | ? | ? |
| Batch Error Continuation Option: Stop (and the default) | ? | ? | ? |
| Batch Error Continuation Option: Continue | ? | ? | ? |
| Batch Error Continuation Option: Undo | ? | ? | ? |
| Asynchronous Indicator: Prohibited | ? | ? | ? |
| Asynchronous Indicator: Optional | ? | ? | ? |
| Asynchronous Indicator: Mandatory | ? | ? | ? |
| Maximum Response Size | ? | ? | ? |
| Client Correlation Value | ? | ? | ? |
| Message Extension | ? | ? | ? |

## Connection: TLS and the network

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| TLS 1.2 | ? | ? | ? |
| TLS 1.3 | ? | ? | ? |
| TLS 1.3 with X25519MLKEM768 | ? | ? | ? |
| IPv6 | ? | ? | ? |

## Managed objects

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Certificate | ? | ? | ? |
| Certificate Request | ? | ? | ? |
| Symmetric Key | ? | ? | ? |
| Public Key | ? | ? | ? |
| Private Key | ? | ? | ? |
| Split Key | ? | ? | ? |
| Secret Data | ? | ? | ? |
| Opaque Object | ? | ? | ? |
| PGP Key | ? | ? | ? |
| User | ? | ? | ? |
| Group | ? | ? | ? |
| Password Credential | ? | ? | ? |
| Device Credential | ? | ? | ? |
| One Time Password Credential | ? | ? | ? |
| Hashed Password Credential | ? | ? | ? |

## Base objects

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Attribute | ? | ? | ? |
| Credential | ? | ? | ? |
| Key Block | ? | ? | ? |
| Key Value | ? | ? | ? |
| Key Wrapping Data | ? | ? | ? |
| Key Wrapping Specification | ? | ? | ? |
| Server Information | ? | ? | ? |
| Extension Information | ? | ? | ? |
| Data | ? | ? | ? |
| Data Length | ? | ? | ? |
| Signature Data | ? | ? | ? |
| MAC Data | ? | ? | ? |
| Nonce | ? | ? | ? |
| Correlation Value | ? | ? | ? |
| Init Indicator | ? | ? | ? |
| Final Indicator | ? | ? | ? |
| RNG Parameters | ? | ? | ? |
| Profile Information | ? | ? | ? |
| Validation Information | ? | ? | ? |
| Capability Information | ? | ? | ? |
| Authenticated Encryption Additional Data | ? | ? | ? |
| Authenticated Encryption Tag | ? | ? | ? |

## Transparent key structures

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Symmetric Key | ? | ? | ? |
| DSA Private Key | ? | ? | ? |
| DSA Public Key | ? | ? | ? |
| RSA Private Key | ? | ? | ? |
| RSA Public Key | ? | ? | ? |
| DH Private Key | ? | ? | ? |
| DH Public Key | ? | ? | ? |
| EC Private Key | ? | ? | ? |
| EC Public Key | ? | ? | ? |

## Key format types

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Symmetric Key: Raw | ? | ? | ? |
| Symmetric Key: Transparent Symmetric Key | ? | ? | ? |
| Symmetric Key: Opaque | ? | ? | ? |
| Secret Data: Raw | ? | ? | ? |
| Secret Data: Opaque | ? | ? | ? |
| RSA Private Key: PKCS#1 | ? | ? | ? |
| RSA Private Key: PKCS#8 | ? | ? | ? |
| RSA Private Key: Transparent RSA Private Key | ? | ? | ? |
| RSA Public Key: PKCS#1 | ? | ? | ? |
| RSA Public Key: PKCS#8 | ? | ? | ? |
| RSA Public Key: Transparent RSA Public Key | ? | ? | ? |
| RSA Public Key: X.509 | ? | ? | ? |
| EC Private Key: Transparent EC Private Key | ? | ? | ? |
| EC Private Key: PKCS#8 | ? | ? | ? |
| EC Private Key: ECPrivateKey | ? | ? | ? |
| EC Public Key: Transparent EC Public Key | ? | ? | ? |
| EC Public Key: PKCS#8 | ? | ? | ? |
| EC Public Key: X.509 | ? | ? | ? |
| DSA Private Key: Transparent DSA Private Key | ? | ? | ? |
| DSA Public Key: Transparent DSA Public Key | ? | ? | ? |
| Certificate: X.509 | ? | ? | ? |
| Certificate Request: PKCS#10 | ? | ? | ? |
| Private Key: PKCS#12 | ? | ? | ? |
| ML-KEM Private Key: Seed Private Key | ? | ? | ? |
| ML-KEM Private Key: PKCS#8 | ? | ? | ? |
| ML-KEM Public Key: X.509 | ? | ? | ? |
| ML-DSA Private Key: Seed Private Key | ? | ? | ? |
| ML-DSA Private Key: PKCS#8 | ? | ? | ? |
| ML-DSA Public Key: X.509 | ? | ? | ? |
| Key Compression Type: EC Public Key Type Uncompressed | ? | ? | ? |
| Key Compression Type: EC Public Key Type X9.62 Compressed Prime | ? | ? | ? |

## Algorithms: symmetric key generation (Create)

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| AES-128 | ? | ? | ? |
| AES-192 | ? | ? | ? |
| AES-256 | ? | ? | ? |
| AES-512 (for XTS) | ? | ? | ? |
| ChaCha20-256 | ? | ? | ? |
| ChaCha20-Poly1305-256 | ? | ? | ? |
| HMAC-SHA1 | ? | ? | ? |
| HMAC-SHA224 | ? | ? | ? |
| HMAC-SHA256 | ? | ? | ? |
| HMAC-SHA384 | ? | ? | ? |
| HMAC-SHA512 | ? | ? | ? |
| HMAC-SHA3-256 | ? | ? | ? |
| HMAC-SHA3-512 | ? | ? | ? |
| 3DES-168 | ? | ? | ? |
| Camellia-256 | ? | ? | ? |
| ARIA-256 | ? | ? | ? |
| SM4-128 | ? | ? | ? |
| Twofish-256 | ? | ? | ? |
| Secret Data (Create) | ? | ? | ? |

## Algorithms: key pairs (Create Key Pair)

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| RSA-1024 | ? | ? | ? |
| RSA-2048 | ? | ? | ? |
| RSA-3072 | ? | ? | ? |
| RSA-4096 | ? | ? | ? |
| EC P-192 | ? | ? | ? |
| EC P-224 | ? | ? | ? |
| EC P-256 | ? | ? | ? |
| EC P-384 | ? | ? | ? |
| EC P-521 | ? | ? | ? |
| EC secp256k1 | ? | ? | ? |
| EC brainpoolP256r1 | ? | ? | ? |
| X25519 | ? | ? | ? |
| X448 | ? | ? | ? |
| Ed25519 | ? | ? | ? |
| Ed448 | ? | ? | ? |
| DSA-2048 | ? | ? | ? |
| DH-2048 | ? | ? | ? |
| ML-KEM-512 | ? | ? | ? |
| ML-KEM-768 | ? | ? | ? |
| ML-KEM-1024 | ? | ? | ? |
| ML-DSA-44 | ? | ? | ? |
| ML-DSA-65 | ? | ? | ? |
| ML-DSA-87 | ? | ? | ? |
| SLH-DSA-SHA2-128s | ? | ? | ? |

## Algorithms and modes: Encrypt and Decrypt

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| AES-GCM | ? | ? | ? |
| AES-CBC (PKCS#5 padding) | ? | ? | ? |
| AES-CBC (no padding) | ? | ? | ? |
| AES-ECB | ? | ? | ? |
| AES-CTR | ? | ? | ? |
| AES-CFB | ? | ? | ? |
| AES-OFB | ? | ? | ? |
| AES-CCM | ? | ? | ? |
| AES-XTS | ? | ? | ? |
| AES Key Wrap (RFC 3394) as a mode of Encrypt | ? | ? | ? |
| AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt | ? | ? | ? |
| ChaCha20-Poly1305 | ? | ? | ? |
| ChaCha20 | ? | ? | ? |
| 3DES-CBC | ? | ? | ? |
| RSA-OAEP | ? | ? | ? |
| RSA PKCS#1 v1.5 | ? | ? | ? |

## Algorithms: Sign and Signature Verify

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| RSASSA-PSS, SHA-256 | ? | ? | ? |
| RSASSA-PSS, SHA-384 | ? | ? | ? |
| RSASSA-PSS, SHA-512 | ? | ? | ? |
| RSA PKCS#1 v1.5, SHA-1 | ? | ? | ? |
| RSA PKCS#1 v1.5, SHA-256 | ? | ? | ? |
| RSA PKCS#1 v1.5, SHA-384 | ? | ? | ? |
| RSA PKCS#1 v1.5, SHA-512 | ? | ? | ? |
| ECDSA P-256, SHA-256 | ? | ? | ? |
| ECDSA P-384, SHA-384 | ? | ? | ? |
| ECDSA P-521, SHA-512 | ? | ? | ? |
| ECDSA secp256k1, SHA-256 | ? | ? | ? |
| Ed25519 | ? | ? | ? |
| Ed448 | ? | ? | ? |
| Digested Data (RSASSA-PSS, SHA-256) | ? | ? | ? |
| Digested Data (RSA PKCS#1 v1.5, SHA-256) | ? | ? | ? |
| Digested Data (ECDSA P-256, SHA-256) | ? | ? | ? |
| ML-DSA-65 | ? | ? | ? |
| SLH-DSA-SHA2-128s | ? | ? | ? |

## Algorithms: MAC and MAC Verify

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| HMAC-MD5 | ? | ? | ? |
| HMAC-SHA1 | ? | ? | ? |
| HMAC-SHA224 | ? | ? | ? |
| HMAC-SHA256 | ? | ? | ? |
| HMAC-SHA384 | ? | ? | ? |
| HMAC-SHA512 | ? | ? | ? |
| HMAC-SHA3-224 | ? | ? | ? |
| HMAC-SHA3-256 | ? | ? | ? |
| HMAC-SHA3-384 | ? | ? | ? |
| HMAC-SHA3-512 | ? | ? | ? |
| AES-CMAC | ? | ? | ? |

## Algorithms: Hash

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| MD5 | ? | ? | ? |
| SHA-1 | ? | ? | ? |
| SHA-224 | ? | ? | ? |
| SHA-256 | ? | ? | ? |
| SHA-384 | ? | ? | ? |
| SHA-512 | ? | ? | ? |
| SHA-512/224 | ? | ? | ? |
| SHA-512/256 | ? | ? | ? |
| SHA3-224 | ? | ? | ? |
| SHA3-256 | ? | ? | ? |
| SHA3-384 | ? | ? | ? |
| SHA3-512 | ? | ? | ? |
| RIPEMD-160 | ? | ? | ? |

## Algorithms: Derive Key

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| PBKDF2, SHA-1 | ? | ? | ? |
| PBKDF2, SHA-256 | ? | ? | ? |
| PBKDF2, SHA-512 | ? | ? | ? |
| HKDF, SHA-256 | ? | ? | ? |
| HKDF, SHA-512 | ? | ? | ? |
| HASH, SHA-256 | ? | ? | ? |
| HMAC, SHA-256 | ? | ? | ? |
| ENCRYPT | ? | ? | ? |
| NIST 800-108-C | ? | ? | ? |
| NIST 800-108-F | ? | ? | ? |
| NIST 800-108-DPI | ? | ? | ? |
| Asymmetric Key | ? | ? | ? |
| AWS Signature Version 4 | ? | ? | ? |

## Algorithms: key wrapping (Get, Export, Register, Import)

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| AES Key Wrap (RFC 3394) | ? | ? | ? |
| AES Key Wrap with Padding (RFC 5649) | ? | ? | ? |
| AES-GCM | ? | ? | ? |
| RSA-OAEP | ? | ? | ? |
| RSA PKCS#1 v1.5 | ? | ? | ? |
| Wrapped for a cloud (RSA-OAEP, then RFC 5649) | ? | ? | ? |
| Encoding Option: TTLV Encoding | ? | ? | ? |
| Wrapping Method: MAC/sign | ? | ? | ? |

## Attributes

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Activation Date | ? | ? | ? |
| Alternative Name | ? | ? | ? |
| Always Sensitive | ? | ? | ? |
| Application Specific Information | ? | ? | ? |
| Archive Date | ? | ? | ? |
| Certificate Attributes | ? | ? | ? |
| Certificate Length | ? | ? | ? |
| Certificate Type | ? | ? | ? |
| Certify Counter | ? | ? | ? |
| Comment | ? | ? | ? |
| Compromise Date | ? | ? | ? |
| Compromise Occurrence Date | ? | ? | ? |
| Contact Information | ? | ? | ? |
| Credential Link | ? | ? | ? |
| Cryptographic Algorithm | ? | ? | ? |
| Cryptographic Domain Parameters | ? | ? | ? |
| Cryptographic Length | ? | ? | ? |
| Cryptographic Parameters | ? | ? | ? |
| Cryptographic Usage Mask | ? | ? | ? |
| Deactivation Date | ? | ? | ? |
| Deactivation Reason | ? | ? | ? |
| Decrypt Counter | ? | ? | ? |
| Description | ? | ? | ? |
| Destroy Date | ? | ? | ? |
| Digest | ? | ? | ? |
| Digest: of the Key Material | ? | ? | ? |
| Digital Signature Algorithm | ? | ? | ? |
| Encrypt Counter | ? | ? | ? |
| Extractable | ? | ? | ? |
| Fresh | ? | ? | ? |
| Group Link | ? | ? | ? |
| Initial Date | ? | ? | ? |
| Key Format Type | ? | ? | ? |
| Key Value Location | ? | ? | ? |
| Key Value Present | ? | ? | ? |
| Last Change Date | ? | ? | ? |
| Lease Time | ? | ? | ? |
| Link | ? | ? | ? |
| Name | ? | ? | ? |
| Never Extractable | ? | ? | ? |
| NIST Key Type | ? | ? | ? |
| NIST Security Category | ? | ? | ? |
| Object Class | ? | ? | ? |
| Object Group | ? | ? | ? |
| Object Type | ? | ? | ? |
| Opaque Data Type | ? | ? | ? |
| Original Creation Date | ? | ? | ? |
| PKCS#12 Friendly Name | ? | ? | ? |
| Process Start Date | ? | ? | ? |
| Protect Stop Date | ? | ? | ? |
| Protection Level | ? | ? | ? |
| Protection Period | ? | ? | ? |
| Protection Storage Mask | ? | ? | ? |
| Quantum Safe | ? | ? | ? |
| Random Number Generator | ? | ? | ? |
| Revocation Reason | ? | ? | ? |
| Rotate Automatic | ? | ? | ? |
| Rotate Date | ? | ? | ? |
| Rotate Generation | ? | ? | ? |
| Rotate Interval | ? | ? | ? |
| Rotate Latest | ? | ? | ? |
| Rotate Name | ? | ? | ? |
| Rotate Offset | ? | ? | ? |
| Sensitive | ? | ? | ? |
| Short Unique Identifier | ? | ? | ? |
| Sign Counter | ? | ? | ? |
| Signature Verify Counter | ? | ? | ? |
| State | ? | ? | ? |
| Unique Identifier | ? | ? | ? |
| Usage Limits | ? | ? | ? |
| Vendor Attribute | ? | ? | ? |
| X.509 Certificate Identifier | ? | ? | ? |
| X.509 Certificate Issuer | ? | ? | ? |
| X.509 Certificate Subject | ? | ? | ? |

## What each KMIP version defines

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Query Operations: only operations of the version | ? | ? | ? |
| Query Objects: only object types of the version | ? | ? | ? |
| Get Attributes: every attribute as the version defines it | ? | ? | ? |
| Links: Link (2.0, 2.1), an attribute for each type (3.0) | ? | ? | ? |
| Groups: Object Group (2.0, 2.1), Group Link (3.0) | ? | ? | ? |
| Unique Identifier: a Name Reference (3.0) | ? | ? | ? |

## Changing keys and algorithms: what the server does by itself

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Re-key: the Name moves to the new key | ? | ? | ? |
| Re-key: the old key still decrypts | ? | ? | ? |
| Re-key: a new Cryptographic Length | ? | ? | ? |
| Locate by Name and State: the key in use after Re-key | ? | ? | ? |
| Locate by Rotate Name and Rotate Latest | ? | ? | ? |
| Batch: Decrypt with Ephemeral, then Encrypt of its output | ? | ? | ? |
| Replacement links written by the client | ? | ? | ? |
| Rotate Automatic: a short interval rotates the key | ? | ? | ? |
| Quantum Safe: AES-128 for 13 years is refused (QS-M-2) | ? | ? | ? |
| Opaque Object: Last Change Date follows a change | ? | ? | ? |
| Protect Stop Date: past it, Encrypt is refused | ? | ? | ? |
| Set Constraints: a Create outside them is refused | ? | ? | ? |
| Application Specific Information: two instances in one Create | ? | ? | ? |
| Application Specific Information: 1024 characters of Application Data | ? | ? | ? |
| Application Specific Information: in the common attributes of Create Key Pair | ? | ? | ? |
| Application Specific Information: kept by Register | ? | ? | ? |
| Application Specific Information: Re-key gives it to the new key | ? | ? | ? |

"""What the suite verifies: the tables of the report and their rows, in the
order they are shown. A row is something KMIP defines (an operation, an
object type, an attribute) or a way of using it worth telling apart (an
algorithm with a mode, a key format).

The rows a product adds to KMIP are here too: a server that does not have
them refuses the check, and the report says so.

The same tables and rows as verifications/rust/src/catalogue.rs and
verifications/c/catalogue.c: a claims file names them, and the reports are
compared row by row.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Area(Enum):
    """The table of the report a check belongs to."""

    OPERATION = "operation"
    MESSAGE = "message"
    CONNECTION = "connection"
    OBJECT_TYPE = "object_type"
    BASE_OBJECT = "base_object"
    TRANSPARENT_KEY = "transparent_key"
    KEY_FORMAT = "key_format"
    KEY_GENERATION = "key_generation"
    KEY_PAIR = "key_pair"
    ENCRYPTION = "encryption"
    SIGNATURE = "signature"
    MAC = "mac"
    HASH = "hash"
    DERIVATION = "derivation"
    WRAPPING = "wrapping"
    ATTRIBUTE = "attribute"
    VERSION = "version"
    AGILITY = "agility"


@dataclass(frozen=True)
class Table:
    """One table of the report."""

    area: Area
    key: str
    """The name of the table in a claims file."""
    title: str
    heading: str
    """Of the column of row names."""
    rows: tuple[str, ...]


OPERATION_ROWS = (
    "Activate",
    "Add Attribute",
    "Adjust Attribute",
    "Archive",
    "Cancel",
    "Certify",
    "Check",
    "Create",
    "Create Credential",
    "Create Group",
    "Create Key Pair",
    "Create Split Key",
    "Create User",
    "Deactivate",
    "Decapsulate",
    "Decrypt",
    "Delegated Login",
    "Delete Attribute",
    "Derive Key",
    "Destroy",
    "Discover Versions",
    "Encapsulate",
    "Encrypt",
    "Export",
    "Get",
    "Get Attribute List",
    "Get Attributes",
    "Get Constraints",
    "Get Usage Allocation",
    "Hash",
    "Import",
    "Interop",
    "Join Split Key",
    "Locate",
    "Log",
    "Login",
    "Logout",
    "MAC",
    "MAC Verify",
    "Modify Attribute",
    "Notify",
    "Obliterate",
    "Obtain Lease",
    "PKCS#11",
    "Ping",
    "Poll",
    "Process",
    "Put",
    "Query",
    "Query Asynchronous Requests",
    "RNG Retrieve",
    "RNG Seed",
    "Re-Provision",
    "Re-certify",
    "Re-key",
    "Re-key Key Pair",
    "Recover",
    "Register",
    "Revoke",
    "Set Attribute",
    "Set Constraints",
    "Set Defaults",
    "Set Endpoint Role",
    "Sign",
    "Signature Verify",
    "Validate",
)

MESSAGE_ROWS = (
    "Batch: several operations in one message",
    "Batch: ID Placeholder",
    "Batch Error Continuation Option: Stop (and the default)",
    "Batch Error Continuation Option: Continue",
    "Batch Error Continuation Option: Undo",
    "Asynchronous Indicator: Prohibited",
    "Asynchronous Indicator: Optional",
    "Asynchronous Indicator: Mandatory",
    "Maximum Response Size",
)

CONNECTION_ROWS = ("TLS 1.2", "TLS 1.3", "TLS 1.3 with X25519MLKEM768", "IPv6")

OBJECT_TYPE_ROWS = (
    "Certificate",
    "Certificate Request",
    "Symmetric Key",
    "Public Key",
    "Private Key",
    "Split Key",
    "Secret Data",
    "Opaque Object",
    "PGP Key",
    "User",
    "Group",
    "Password Credential",
    "Device Credential",
    "One Time Password Credential",
    "Hashed Password Credential",
)

BASE_OBJECT_ROWS = (
    "Attribute",
    "Credential",
    "Key Block",
    "Key Value",
    "Key Wrapping Data",
    "Key Wrapping Specification",
    "Server Information",
    "Extension Information",
    "Data",
    "Data Length",
    "Signature Data",
    "MAC Data",
    "Nonce",
    "Correlation Value",
    "Init Indicator",
    "Final Indicator",
    "RNG Parameters",
    "Profile Information",
    "Validation Information",
    "Capability Information",
    "Authenticated Encryption Additional Data",
    "Authenticated Encryption Tag",
)

TRANSPARENT_KEY_ROWS = (
    "Symmetric Key",
    "DSA Private Key",
    "DSA Public Key",
    "RSA Private Key",
    "RSA Public Key",
    "DH Private Key",
    "DH Public Key",
    "EC Private Key",
    "EC Public Key",
)

KEY_FORMAT_ROWS = (
    "Symmetric Key: Raw",
    "Symmetric Key: Transparent Symmetric Key",
    "Symmetric Key: Opaque",
    "Secret Data: Raw",
    "Secret Data: Opaque",
    "RSA Private Key: PKCS#1",
    "RSA Private Key: PKCS#8",
    "RSA Private Key: Transparent RSA Private Key",
    "RSA Public Key: PKCS#1",
    "RSA Public Key: PKCS#8",
    "RSA Public Key: Transparent RSA Public Key",
    "RSA Public Key: X.509",
    "EC Private Key: Transparent EC Private Key",
    "EC Private Key: PKCS#8",
    "EC Private Key: ECPrivateKey",
    "EC Public Key: Transparent EC Public Key",
    "EC Public Key: PKCS#8",
    "EC Public Key: X.509",
    "DSA Private Key: Transparent DSA Private Key",
    "DSA Public Key: Transparent DSA Public Key",
    "Certificate: X.509",
    "Certificate Request: PKCS#10",
    "Private Key: PKCS#12",
    "ML-KEM Private Key: Seed Private Key",
    "Key Compression Type: EC Public Key Type Uncompressed",
    "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
)

KEY_GENERATION_ROWS = (
    "AES-128",
    "AES-192",
    "AES-256",
    "AES-512 (for XTS)",
    "ChaCha20-256",
    "ChaCha20-Poly1305-256",
    "HMAC-SHA1",
    "HMAC-SHA224",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "HMAC-SHA3-256",
    "HMAC-SHA3-512",
    "3DES-168",
    "Camellia-256",
    "ARIA-256",
    "SM4-128",
    "Twofish-256",
    "Secret Data (Create)",
)

KEY_PAIR_ROWS = (
    "RSA-1024",
    "RSA-2048",
    "RSA-3072",
    "RSA-4096",
    "EC P-192",
    "EC P-224",
    "EC P-256",
    "EC P-384",
    "EC P-521",
    "EC secp256k1",
    "EC brainpoolP256r1",
    "X25519",
    "X448",
    "Ed25519",
    "Ed448",
    "DSA-2048",
    "DH-2048",
    "ML-KEM-768",
    "ML-DSA-65",
    "SLH-DSA-SHA2-128s",
)

ENCRYPTION_ROWS = (
    "AES-GCM",
    "AES-CBC (PKCS#5 padding)",
    "AES-CBC (no padding)",
    "AES-ECB",
    "AES-CTR",
    "AES-CFB",
    "AES-OFB",
    "AES-CCM",
    "AES-XTS",
    "AES-GCM-SIV",
    "AES Key Wrap (RFC 3394) as a mode of Encrypt",
    "AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
    "ChaCha20-Poly1305",
    "ChaCha20",
    "3DES-CBC",
    "RSA-OAEP",
    "RSA PKCS#1 v1.5",
    "RSA-OAEP with AES-128-GCM (hybrid)",
    "ECIES (NIST curves)",
    "Salsa sealed box (X25519)",
)

SIGNATURE_ROWS = (
    "RSASSA-PSS, SHA-256",
    "RSASSA-PSS, SHA-384",
    "RSASSA-PSS, SHA-512",
    "RSA PKCS#1 v1.5, SHA-1",
    "RSA PKCS#1 v1.5, SHA-256",
    "RSA PKCS#1 v1.5, SHA-384",
    "RSA PKCS#1 v1.5, SHA-512",
    "ECDSA P-256, SHA-256",
    "ECDSA P-384, SHA-384",
    "ECDSA P-521, SHA-512",
    "ECDSA secp256k1, SHA-256",
    "Ed25519",
    "Ed448",
    "Digested Data (RSASSA-PSS, SHA-256)",
    "Digested Data (RSA PKCS#1 v1.5, SHA-256)",
    "Digested Data (ECDSA P-256, SHA-256)",
    "ML-DSA-65",
    "JWS: RS256",
    "JWS: PS256",
    "JWS: ES256",
    "JWS: EdDSA (Ed25519)",
)

MAC_ROWS = (
    "HMAC-MD5",
    "HMAC-SHA1",
    "HMAC-SHA224",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "HMAC-SHA3-224",
    "HMAC-SHA3-256",
    "HMAC-SHA3-384",
    "HMAC-SHA3-512",
    "AES-CMAC",
    "AES-GMAC",
)

HASH_ROWS = (
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA-512/224",
    "SHA-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "RIPEMD-160",
)

DERIVATION_ROWS = (
    "PBKDF2, SHA-1",
    "PBKDF2, SHA-256",
    "PBKDF2, SHA-512",
    "HKDF, SHA-256",
    "HKDF, SHA-512",
    "HASH, SHA-256",
    "HMAC, SHA-256",
    "ENCRYPT",
    "NIST 800-108-C",
    "NIST 800-108-F",
    "NIST 800-108-DPI",
    "Asymmetric Key",
    "AWS Signature Version 4",
)

WRAPPING_ROWS = (
    "AES Key Wrap (RFC 3394)",
    "AES Key Wrap with Padding (RFC 5649)",
    "AES-GCM",
    "RSA-OAEP",
    "RSA PKCS#1 v1.5",
    "RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)",
    "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
    "ECIES (NIST curves)",
    "Salsa sealed box (X25519)",
    "Encoding Option: TTLV Encoding",
    "Wrapping Method: MAC/sign",
)

ATTRIBUTE_ROWS = (
    "Activation Date",
    "Alternative Name",
    "Always Sensitive",
    "Application Specific Information",
    "Archive Date",
    "Certificate Attributes",
    "Certificate Length",
    "Certificate Type",
    "Certify Counter",
    "Comment",
    "Compromise Date",
    "Compromise Occurrence Date",
    "Contact Information",
    "Credential Link",
    "Cryptographic Algorithm",
    "Cryptographic Domain Parameters",
    "Cryptographic Length",
    "Cryptographic Parameters",
    "Cryptographic Usage Mask",
    "Deactivation Date",
    "Deactivation Reason",
    "Decrypt Counter",
    "Description",
    "Destroy Date",
    "Digest",
    "Digital Signature Algorithm",
    "Encrypt Counter",
    "Extractable",
    "Fresh",
    "Group Link",
    "Initial Date",
    "Key Format Type",
    "Key Value Location",
    "Key Value Present",
    "Last Change Date",
    "Lease Time",
    "Link",
    "Name",
    "Never Extractable",
    "NIST Key Type",
    "NIST Security Category",
    "Object Class",
    "Object Group",
    "Object Type",
    "Opaque Data Type",
    "Original Creation Date",
    "PKCS#12 Friendly Name",
    "Process Start Date",
    "Protect Stop Date",
    "Protection Level",
    "Protection Period",
    "Protection Storage Mask",
    "Quantum Safe",
    "Random Number Generator",
    "Revocation Reason",
    "Rotate Automatic",
    "Rotate Date",
    "Rotate Generation",
    "Rotate Interval",
    "Rotate Latest",
    "Rotate Name",
    "Rotate Offset",
    "Sensitive",
    "Short Unique Identifier",
    "Sign Counter",
    "Signature Verify Counter",
    "State",
    "Unique Identifier",
    "Usage Limits",
    "Vendor Attribute",
    "X.509 Certificate Identifier",
    "X.509 Certificate Issuer",
    "X.509 Certificate Subject",
)

VERSION_ROWS = (
    "Query Operations: only operations of the version",
    "Query Objects: only object types of the version",
    "Get Attributes: every attribute as the version defines it",
    "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
    "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
    "Unique Identifier: a Name Reference (3.0)",
)

AGILITY_ROWS = (
    "Re-key: the Name moves to the new key",
    "Re-key: the old key still decrypts",
    "Re-key: a new Cryptographic Length",
    "Locate by Name and State: the key in use after Re-key",
    "Locate by Rotate Name and Rotate Latest",
    "Batch: Decrypt with Ephemeral, then Encrypt of its output",
    "Replacement links written by the client",
    "Rotate Automatic: a short interval rotates the key",
    "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
    "Opaque Object: Last Change Date follows a change",
    "Protect Stop Date: past it, Encrypt is refused",
    "Set Constraints: a Create outside them is refused",
    "Application Specific Information: two instances in one Create",
    "Application Specific Information: 1024 characters of Application Data",
    "Application Specific Information: in the common attributes of Create Key Pair",
    "Application Specific Information: kept by Register",
    "Application Specific Information: Re-key gives it to the new key",
    "Policy: a key by recipe",
    "Policy: a key pair by recipe",
    "Policy: whether the server can make its keys",
    "Policy: what a rule refuses is not sent",
    "Policy: a field a rule fills in",
    "Policy: warn mode sends and reports",
    "Policy: the mark of the policies in a key",
    "Policy: the inventory",
    "Policy: a new version while the program runs",
    "Policy: a key rotated by its name",
    "Policy: a key pair rotated by its name",
    "Policy: a key that is not due is not rotated",
    "Policy: a key migrated to what the recipe says now",
    "Policy: data encrypted again inside the server",
    "Policy: data encrypted again through the program",
    "Policy: two signatures of a document",
    "Envelope: seal and open",
    "Envelope: a changed byte or another context is refused",
    "Envelope: rewrap to another key",
    "Envelope: rewrap of files, resumable",
    "Certificates: the one that ends soon",
    "Certificates: one issued again",
)

# Every table, in the order of the report.
TABLES = (
    Table(Area.OPERATION, "operations", "Operations by KMIP version", "Operation", OPERATION_ROWS),
    Table(
        Area.MESSAGE,
        "messages",
        "Messages: batches and the Asynchronous Indicator",
        "Feature",
        MESSAGE_ROWS,
    ),
    Table(
        Area.CONNECTION,
        "connection",
        "Connection: TLS and the network",
        "Connection",
        CONNECTION_ROWS,
    ),
    Table(
        Area.OBJECT_TYPE, "managed-objects", "Managed objects", "Managed object", OBJECT_TYPE_ROWS
    ),
    Table(Area.BASE_OBJECT, "base-objects", "Base objects", "Base object", BASE_OBJECT_ROWS),
    Table(
        Area.TRANSPARENT_KEY,
        "transparent-keys",
        "Transparent key structures",
        "Structure",
        TRANSPARENT_KEY_ROWS,
    ),
    Table(
        Area.KEY_FORMAT,
        "key-formats",
        "Key format types",
        "Object: Key Format Type",
        KEY_FORMAT_ROWS,
    ),
    Table(
        Area.KEY_GENERATION,
        "key-generation",
        "Algorithms: symmetric key generation (Create)",
        "Key",
        KEY_GENERATION_ROWS,
    ),
    Table(
        Area.KEY_PAIR,
        "key-pairs",
        "Algorithms: key pairs (Create Key Pair)",
        "Key pair",
        KEY_PAIR_ROWS,
    ),
    Table(
        Area.ENCRYPTION,
        "encryption",
        "Algorithms and modes: Encrypt and Decrypt",
        "Algorithm",
        ENCRYPTION_ROWS,
    ),
    Table(
        Area.SIGNATURE,
        "signatures",
        "Algorithms: Sign and Signature Verify",
        "Algorithm",
        SIGNATURE_ROWS,
    ),
    Table(Area.MAC, "macs", "Algorithms: MAC and MAC Verify", "Algorithm", MAC_ROWS),
    Table(Area.HASH, "hashes", "Algorithms: Hash", "Algorithm", HASH_ROWS),
    Table(Area.DERIVATION, "derivations", "Algorithms: Derive Key", "Method", DERIVATION_ROWS),
    Table(
        Area.WRAPPING,
        "wrapping",
        "Algorithms: key wrapping (Get, Export, Register, Import)",
        "Scheme",
        WRAPPING_ROWS,
    ),
    Table(Area.ATTRIBUTE, "attributes", "Attributes", "Attribute", ATTRIBUTE_ROWS),
    Table(Area.VERSION, "versions", "What each KMIP version defines", "Rule", VERSION_ROWS),
    Table(
        Area.AGILITY,
        "agility",
        "Crypto-agility: changing keys and algorithms",
        "Behaviour",
        AGILITY_ROWS,
    ),
)

package io.github.kmipkit.verify;

import java.util.ArrayList;
import java.util.List;

/**
 * What the suite verifies: the tables of the report and their rows, in the
 * order they are shown. A row is something KMIP defines (an operation, an
 * object type, an attribute) or a way of using it worth telling apart (an
 * algorithm with a mode, a key format).
 *
 * <p>What a product adds to KMIP is of the suite {@code vendor}, and of no
 * other.
 *
 * <p>The same suites, tables and rows as
 * verifications/runners/rust/src/catalogue.rs: a claims file names them, and the
 * reports are compared row by row.
 */
public final class Catalogue {
    private Catalogue() {}

    /** A suite of --suite, or a part of it: null for all of it. */
    public record Place(String suite, String part) {}

    /** A part of a suite, and what it tries. */
    public record Part(String key, String tries) {}

    /**
     * One suite of --suite (docs/decisions/0082-the-verification-in-suites.md).
     *
     * @param tries what it tries
     * @param needs what it needs of the server
     * @param options those that are only for it
     */
    public record Suite(String key, String tries, String needs, List<String> options, List<Part> parts) {}

    /**
     * One table of the report.
     *
     * @param suite the suite it is of, and its part
     * @param key the name of the table in a claims file
     * @param heading of the column of row names
     */
    public record Table(Area area, String suite, String part, String key, String title, String heading,
            List<String> rows) {
        /** Whether the table has this row. */
        public boolean hasRow(String row) {
            return rows.contains(row);
        }

        /** Where a row counts: its own suite, and post-quantum if it is one of its views. */
        public List<Place> places(String row) {
            List<Place> found = new ArrayList<>();
            found.add(new Place(suite, part));
            for (String view : VIEWS) {
                String[] of = view.split("\\|", 2);
                if (of[1].equals(key + "|" + row)) {
                    found.add(new Place("post-quantum", of[0]));
                }
            }
            return found;
        }
    }

    /** The table of an area. */
    public static Table tableOf(Area area) {
        return TABLES.stream().filter(table -> table.area() == area).findFirst().orElseThrow();
    }

    /** The area of a row of KMIP, or that of the product if the row is one of what it adds. */
    public static Area areaOf(String row, Area ofKmip) {
        return tableOf(Area.VENDOR_COSMIAN).rows().contains(row) ? Area.VENDOR_COSMIAN : ofKmip;
    }

    /** Every suite but those that only the program of Rust has, in the order of the report. */
    public static final List<Suite> SUITES = List.of(
        new Suite("kmip", "What KMIP defines, each thing tried by itself, in each version.",
            "nothing but KMIP", List.of("server-settings"),
            List.of(
                new Part("operations", "Each operation of KMIP."),
                new Part("messages", "Batches, the Asynchronous Indicator, the fields of a header and Message Extensions."),
                new Part("connection", "The versions of TLS, and IPv6."),
                new Part("objects", "Each type of object, and each structure of the messages."),
                new Part("formats", "The formats a key is registered in and read in."),
                new Part("algorithms", "Each algorithm: making keys, encrypting, signing, MAC, hash, deriving and wrapping."),
                new Part("attributes", "Each attribute: set, read and changed."),
                new Part("versions", "What is of one version of KMIP."),
                new Part("rotation", "What a server does by itself when a key or an algorithm changes."))),
        new Suite("post-quantum", "What resists a quantum computer. Its checks are of other suites: they run once, and count in both.",
            "KMIP 3.0, for most of it", List.of(),
            List.of(
                new Part("keys", "Making ML-KEM, ML-DSA and SLH-DSA keys, and what the server says of them."),
                new Part("formats", "Reading them, and registering them again, in their formats."),
                new Part("kem", "Encapsulate and Decapsulate."),
                new Part("signatures", "Signing and verifying."),
                new Part("migration", "Two signatures of a document, one of them post-quantum."),
                new Part("connection", "TLS with a post-quantum key exchange."))),
        new Suite("agility", "Crypto-agility: policies outside the program that say how keys are made.",
            "Create, Create Key Pair, Get Attributes, Locate and Re-key", List.of("policy", "policy-signers", "issuer"),
            List.of(
                new Part("policies", "Keys made by recipe, and requests that a rule refuses or fills in."),
                new Part("rotate", "A new key in place of another, by its name."),
                new Part("migrate", "A key of another algorithm, data encrypted again, and two signatures."),
                new Part("inventory", "Every key with its policy, as CSV and as a CBOM."),
                new Part("certificates", "The certificates that end soon, and having one issued again."),
                new Part("store", "Policies in a folder or in the KMS, signed, and their new versions."),
                new Part("central", "A central server of policies, which this program starts, and what it asks of the KMS."))),
        new Suite("data", "Data that the program encrypts with keys of its own, which a key of the KMS protects.",
            "Encrypt and Decrypt in AES-GCM", List.of("file-size"),
            List.of(
                new Part("envelope", "Envelope encryption of values, streams and files, and changing its key."),
                new Part("field-encryption", "The encrypted columns of a database, without a database."),
                new Part("blind-index", "Finding an encrypted value by a fingerprint."),
                new Part("secrets", "A secret of a configuration, read from the KMS."))),
        new Suite("signing", "Signing with a key that does not leave the KMS.",
            "Create Key Pair, Get and Sign", List.of("pkcs11-module"),
            List.of(
                new Part("tokens", "JSON Web Tokens, and the public keys as a JWK Set."),
                new Part("platform-keys", "A key of the KMS as a private key of the platform: certificates, decrypting and TLS."))),
        new Suite("transfer", "Taking keys to another place.",
            "Get with a Key Wrapping Specification", List.of("cloud-key", "to-host", "to-port", "to-ca", "to-cert", "to-key", "to-profile"),
            List.of(
                new Part("cloud", "A key wrapped as AWS, Azure and Google take it. No cloud is called."),
                new Part("servers", "Keys moved to a second server, that of --to-host."))),
        new Suite("client", "What the library does between the program and the server.",
            "Create, Get and Destroy", List.of("concurrency", "listen"),
            List.of(
                new Part("pool", "A pool of connections, and closing it."),
                new Part("async", "The asynchronous pool."),
                new Part("cancel", "A request that is cancelled."),
                new Part("batches", "Several requests in one message, each with its answer."),
                new Part("retry", "What is sent again when a connection is lost."),
                new Part("hooks", "A hook that sees each request, events and the log."),
                new Part("errors", "What an error says."),
                new Part("calls", "Requests the program writes or shows, and retiring an object."),
                new Part("listener", "What the server sends to the program at --listen."),
                new Part("profile", "Whether KMIPKit has a profile for the server."))),
        new Suite("vendor", "What a product adds to KMIP: the one that --vendor names, and no other.",
            "to be that product", List.of(),
            List.of(
                new Part("cosmian", "Cosmian KMS: its algorithms, its attributes, its ways of wrapping a key and its own structures."),
                new Part("cases", "Requests and right answers in files, without code. Only the program in Rust."))));

    /**
     * The suites that only the program of Rust has: they measure the server, or
     * one program of KMIPKit, and not a library.
     */
    public static final List<String> ONLY_RUST = List.of("oasis", "security", "load", "tools");

    /**
     * The rows of the suite post-quantum, which are of other suites: the part,
     * the key of the table and the row.
     */
    private static final List<String> VIEWS = List.of(
        "keys|key-pairs|ML-KEM-512",
        "keys|key-pairs|ML-KEM-768",
        "keys|key-pairs|ML-KEM-1024",
        "keys|key-pairs|ML-DSA-44",
        "keys|key-pairs|ML-DSA-65",
        "keys|key-pairs|ML-DSA-87",
        "keys|key-pairs|SLH-DSA-SHA2-128s",
        "keys|attributes|NIST Security Category",
        "keys|attributes|Quantum Safe",
        "formats|key-formats|ML-KEM Private Key: Seed Private Key",
        "formats|key-formats|ML-KEM Private Key: PKCS#8",
        "formats|key-formats|ML-KEM Public Key: X.509",
        "formats|key-formats|ML-DSA Private Key: Seed Private Key",
        "formats|key-formats|ML-DSA Private Key: PKCS#8",
        "formats|key-formats|ML-DSA Public Key: X.509",
        "kem|operations|Encapsulate",
        "kem|operations|Decapsulate",
        "signatures|signatures|ML-DSA-65",
        "signatures|signatures|SLH-DSA-SHA2-128s",
        "migration|agility-migrate|Policy: two signatures, one of them post-quantum",
        "connection|connection|TLS 1.3 with X25519MLKEM768");

    private static final List<String> OPERATION_ROWS = List.of(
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
        "Validate");

    private static final List<String> MESSAGE_ROWS = List.of(
        "Batch: several operations in one message",
        "Batch: ID Placeholder",
        "Batch Error Continuation Option: Stop (and the default)",
        "Batch Error Continuation Option: Continue",
        "Batch Error Continuation Option: Undo",
        "Asynchronous Indicator: Prohibited",
        "Asynchronous Indicator: Optional",
        "Asynchronous Indicator: Mandatory",
        "Maximum Response Size",
        "Client Correlation Value",
        "Message Extension");

    private static final List<String> CONNECTION_ROWS = List.of(
        "TLS 1.2",
        "TLS 1.3",
        "TLS 1.3 with X25519MLKEM768",
        "IPv6");

    private static final List<String> OBJECT_TYPE_ROWS = List.of(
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
        "Hashed Password Credential");

    private static final List<String> BASE_OBJECT_ROWS = List.of(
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
        "Authenticated Encryption Tag");

    private static final List<String> TRANSPARENT_KEY_ROWS = List.of(
        "Symmetric Key",
        "DSA Private Key",
        "DSA Public Key",
        "RSA Private Key",
        "RSA Public Key",
        "DH Private Key",
        "DH Public Key",
        "EC Private Key",
        "EC Public Key");

    private static final List<String> KEY_FORMAT_ROWS = List.of(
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
        "ML-KEM Private Key: PKCS#8",
        "ML-KEM Public Key: X.509",
        "ML-DSA Private Key: Seed Private Key",
        "ML-DSA Private Key: PKCS#8",
        "ML-DSA Public Key: X.509",
        "Key Compression Type: EC Public Key Type Uncompressed",
        "Key Compression Type: EC Public Key Type X9.62 Compressed Prime");

    private static final List<String> KEY_GENERATION_ROWS = List.of(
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
        "Secret Data (Create)");

    private static final List<String> KEY_PAIR_ROWS = List.of(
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
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128s");

    private static final List<String> ENCRYPTION_ROWS = List.of(
        "AES-GCM",
        "AES-CBC (PKCS#5 padding)",
        "AES-CBC (no padding)",
        "AES-ECB",
        "AES-CTR",
        "AES-CFB",
        "AES-OFB",
        "AES-CCM",
        "AES-XTS",
        "AES Key Wrap (RFC 3394) as a mode of Encrypt",
        "AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
        "ChaCha20-Poly1305",
        "ChaCha20",
        "3DES-CBC",
        "RSA-OAEP",
        "RSA PKCS#1 v1.5");

    private static final List<String> SIGNATURE_ROWS = List.of(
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
        "SLH-DSA-SHA2-128s");

    private static final List<String> MAC_ROWS = List.of(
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
        "AES-CMAC");

    private static final List<String> HASH_ROWS = List.of(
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
        "RIPEMD-160");

    private static final List<String> DERIVATION_ROWS = List.of(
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
        "AWS Signature Version 4");

    private static final List<String> WRAPPING_ROWS = List.of(
        "AES Key Wrap (RFC 3394)",
        "AES Key Wrap with Padding (RFC 5649)",
        "AES-GCM",
        "RSA-OAEP",
        "RSA PKCS#1 v1.5",
        "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
        "Encoding Option: TTLV Encoding",
        "Wrapping Method: MAC/sign");

    private static final List<String> ATTRIBUTE_ROWS = List.of(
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
        "Digest: of the Key Material",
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
        "X.509 Certificate Subject");

    private static final List<String> VERSION_ROWS = List.of(
        "Query Operations: only operations of the version",
        "Query Objects: only object types of the version",
        "Get Attributes: every attribute as the version defines it",
        "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
        "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
        "Unique Identifier: a Name Reference (3.0)");

    private static final List<String> ROTATION_ROWS = List.of(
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
        "Application Specific Information: Re-key gives it to the new key");

    private static final List<String> POLICIES_ROWS = List.of(
        "Policy: a key by recipe",
        "Policy: a key pair by recipe",
        "Policy: whether the server can make its keys",
        "Policy: what a rule refuses is not sent",
        "Policy: a field a rule fills in",
        "Policy: warn mode sends and reports",
        "Policy: the mark of the policies in a key");

    private static final List<String> ROTATE_ROWS = List.of(
        "Policy: a key rotated by its name",
        "Policy: a key pair rotated by its name",
        "Policy: a key that is not due is not rotated",
        "Policy: a key rotated over the asynchronous pool");

    private static final List<String> MIGRATE_ROWS = List.of(
        "Policy: a key migrated to what the recipe says now",
        "Policy: data encrypted again inside the server",
        "Policy: data encrypted again through the program",
        "Policy: two signatures of a document",
        "Policy: two signatures, one of them post-quantum");

    private static final List<String> INVENTORY_ROWS = List.of(
        "Policy: the inventory",
        "Inventory: without policies, with the certificates");

    private static final List<String> CERTIFICATES_ROWS = List.of(
        "Certificates: the one that ends soon",
        "Certificates: one issued again",
        "Certificates: one of the authority of --issuer");

    private static final List<String> STORE_ROWS = List.of(
        "Policy: a new version while the program runs",
        "Store: a policy kept in the KMS, and its new version",
        "Store: signed policies only",
        "Store: the policies of --policy are signed");

    private static final List<String> CENTRAL_ROWS = List.of(
        "Central: a policy and its new version reach the program",
        "Central: what the KMS of a program can make");

    private static final List<String> ENVELOPE_ROWS = List.of(
        "Envelope: seal and open",
        "Envelope: a changed byte or another context is refused",
        "Envelope: rewrap to another key",
        "Envelope: rewrap of files, resumable",
        "Envelope: the two suites",
        "Envelope: a data key used again",
        "Envelope: streams read in pieces",
        "Envelope: a writer that takes a part each time",
        "Envelope: a writer that fails",
        "Envelope: a reader that fails",
        "Envelope: a large file",
        "Envelope: the same file twice in a rewrap",
        "Envelope: data keys forgotten in the middle of a stream");

    private static final List<String> FIELDS_ROWS = List.of(
        "Columns: a value opens in its column and in no other",
        "Columns: values moved to another KMS key");

    private static final List<String> BLIND_INDEX_ROWS = List.of(
        "Blind index: a new key, opened twice",
        "Blind index: its key moved to another KMS key");

    private static final List<String> SECRETS_ROWS = List.of(
        "Secrets: one by its Name",
        "Secrets: one by its identifier",
        "Secrets: a revoked one is refused");

    private static final List<String> TOKENS_ROWS = List.of(
        "JWS: RS256",
        "JWS: PS256",
        "JWS: ES256",
        "JWS: EdDSA (Ed25519)",
        "JWK Set: the old key and the new one after a change");

    private static final List<String> PLATFORM_KEYS_ROWS = List.of(
        "Platform key: RSA, PKCS#1 v1.5 and PSS",
        "Platform key: EC P-256",
        "Platform key: Ed25519",
        "Platform key: decrypts RSA-OAEP",
        "Platform key: a certificate request",
        "Platform key: a TLS server");

    private static final List<String> CLOUD_ROWS = List.of(
        "Cloud: an AES key for AWS",
        "Cloud: a private key for AWS",
        "Cloud: a private key for Azure",
        "Cloud: an AES key for Google",
        "Cloud: a private key for Google");

    private static final List<String> SERVERS_ROWS = List.of(
        "Transfer: a key, within the server",
        "Transfer: a rehearsal writes nothing",
        "Transfer: a key, a pair and a secret to another server",
        "Transfer: a second run makes nothing again",
        "Transfer: a key that goes wrapped");

    private static final List<String> POOL_ROWS = List.of(
        "Pool: shared by threads",
        "Pool: closed with a client lent");

    private static final List<String> ASYNC_ROWS = List.of(
        "Asynchronous pool: many calls at once",
        "Asynchronous pool: one client kept for several calls");

    private static final List<String> CANCEL_ROWS = List.of("Cancel: the pool goes on after it");

    private static final List<String> BATCHES_ROWS = List.of("Batch: each request has its answer");

    private static final List<String> RETRY_ROWS = List.of(
        "Retry: a connection that was closed is opened again",
        "Retry: a Get whose answer was lost is sent again",
        "Retry: a Create that may have arrived is not sent again");

    private static final List<String> HOOKS_ROWS = List.of(
        "Hook: refuses a request",
        "Hook: fills a field",
        "Telemetry: an event for each call",
        "Log: no secret in it");

    private static final List<String> ERRORS_ROWS = List.of(
        "Error: what the server refuses",
        "Error: what was closed");

    private static final List<String> CALLS_ROWS = List.of(
        "Call: what is shown is what is sent",
        "Call: a message already encoded",
        "Call: the answer as the server wrote it",
        "Call: an object retired");

    private static final List<String> LISTENER_ROWS = List.of("Listener: a Notify or a Put of the server");

    private static final List<String> PROFILE_ROWS = List.of("Profile: the one that fits", "Profile: a key with it");

    private static final List<String> VENDOR_COSMIAN_ROWS = List.of(
        "Certify: the subject in its Certificate Attributes",
        "Vendor Attribute: requested_validity_days",
        "Vendor Attribute: x509-extension",
        "Import: a PKCS#12 with its password in the link",
        "Vendor Attribute: tag",
        "Opaque Data Type: Vendor",
        "Recommended Curve: Curve Ed25519 and Curve Ed448",
        "AES-GCM-SIV",
        "AES-GMAC, the IV before the tag",
        "RSA-OAEP with AES-128-GCM (hybrid)",
        "ECIES (NIST curves)",
        "Salsa sealed box (X25519)",
        "Key wrapping: AES-GCM, the IV inside the wrapped key",
        "Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)");

    private static final List<String> VENDOR_CASES_ROWS = List.of("Those of the product", "Those of --vendor-cases");

    /** Every table, in the order of the report. */
    public static final List<Table> TABLES = List.of(
        new Table(Area.OPERATION, "kmip", "operations", "operations", "Operations by KMIP version", "Operation",
            OPERATION_ROWS),
        new Table(Area.MESSAGE, "kmip", "messages", "messages", "Messages: batches and the Asynchronous Indicator", "Feature",
            MESSAGE_ROWS),
        new Table(Area.CONNECTION, "kmip", "connection", "connection", "Connection: TLS and the network", "Connection",
            CONNECTION_ROWS),
        new Table(Area.OBJECT_TYPE, "kmip", "objects", "managed-objects", "Managed objects", "Managed object",
            OBJECT_TYPE_ROWS),
        new Table(Area.BASE_OBJECT, "kmip", "objects", "base-objects", "Base objects", "Base object",
            BASE_OBJECT_ROWS),
        new Table(Area.TRANSPARENT_KEY, "kmip", "formats", "transparent-keys", "Transparent key structures", "Structure",
            TRANSPARENT_KEY_ROWS),
        new Table(Area.KEY_FORMAT, "kmip", "formats", "key-formats", "Key format types", "Object: Key Format Type",
            KEY_FORMAT_ROWS),
        new Table(Area.KEY_GENERATION, "kmip", "algorithms", "key-generation", "Algorithms: symmetric key generation (Create)", "Key",
            KEY_GENERATION_ROWS),
        new Table(Area.KEY_PAIR, "kmip", "algorithms", "key-pairs", "Algorithms: key pairs (Create Key Pair)", "Key pair",
            KEY_PAIR_ROWS),
        new Table(Area.ENCRYPTION, "kmip", "algorithms", "encryption", "Algorithms and modes: Encrypt and Decrypt", "Algorithm",
            ENCRYPTION_ROWS),
        new Table(Area.SIGNATURE, "kmip", "algorithms", "signatures", "Algorithms: Sign and Signature Verify", "Algorithm",
            SIGNATURE_ROWS),
        new Table(Area.MAC, "kmip", "algorithms", "macs", "Algorithms: MAC and MAC Verify", "Algorithm",
            MAC_ROWS),
        new Table(Area.HASH, "kmip", "algorithms", "hashes", "Algorithms: Hash", "Algorithm",
            HASH_ROWS),
        new Table(Area.DERIVATION, "kmip", "algorithms", "derivations", "Algorithms: Derive Key", "Method",
            DERIVATION_ROWS),
        new Table(Area.WRAPPING, "kmip", "algorithms", "wrapping", "Algorithms: key wrapping (Get, Export, Register, Import)", "Scheme",
            WRAPPING_ROWS),
        new Table(Area.ATTRIBUTE, "kmip", "attributes", "attributes", "Attributes", "Attribute",
            ATTRIBUTE_ROWS),
        new Table(Area.VERSION, "kmip", "versions", "versions", "What each KMIP version defines", "Rule",
            VERSION_ROWS),
        new Table(Area.ROTATION, "kmip", "rotation", "rotation", "Changing keys and algorithms: what the server does by itself", "Behaviour",
            ROTATION_ROWS),
        new Table(Area.POLICIES, "agility", "policies", "agility-policies", "Crypto-agility: what recipes make and rules refuse", "Function",
            POLICIES_ROWS),
        new Table(Area.ROTATE, "agility", "rotate", "agility-rotate", "Crypto-agility: rotating keys", "Function",
            ROTATE_ROWS),
        new Table(Area.MIGRATE, "agility", "migrate", "agility-migrate", "Crypto-agility: moving to another algorithm", "Function",
            MIGRATE_ROWS),
        new Table(Area.INVENTORY, "agility", "inventory", "agility-inventory", "Crypto-agility: the inventory", "Function",
            INVENTORY_ROWS),
        new Table(Area.CERTIFICATES, "agility", "certificates", "agility-certificates", "Crypto-agility: certificates", "Function",
            CERTIFICATES_ROWS),
        new Table(Area.STORE, "agility", "store", "agility-store", "Crypto-agility: where policies are kept", "Function",
            STORE_ROWS),
        new Table(Area.CENTRAL, "agility", "central", "agility-central", "Crypto-agility: the central server", "Function",
            CENTRAL_ROWS),
        new Table(Area.ENVELOPE, "data", "envelope", "data-envelope", "Data: envelope encryption", "Function",
            ENVELOPE_ROWS),
        new Table(Area.FIELDS, "data", "field-encryption", "data-field-encryption", "Data: encrypted columns", "Function",
            FIELDS_ROWS),
        new Table(Area.BLIND_INDEX, "data", "blind-index", "data-blind-index", "Data: the blind index", "Function",
            BLIND_INDEX_ROWS),
        new Table(Area.SECRETS, "data", "secrets", "data-secrets", "Data: secrets of a configuration", "Function",
            SECRETS_ROWS),
        new Table(Area.TOKENS, "signing", "tokens", "signing-tokens", "Signing: tokens", "Function",
            TOKENS_ROWS),
        new Table(Area.PLATFORM_KEYS, "signing", "platform-keys", "signing-platform-keys", "Signing: a key of the KMS as a private key of the platform", "Function",
            PLATFORM_KEYS_ROWS),
        new Table(Area.CLOUD, "transfer", "cloud", "transfer-cloud", "Transfer: a key for a cloud", "Function",
            CLOUD_ROWS),
        new Table(Area.SERVERS, "transfer", "servers", "transfer-servers", "Transfer: keys to another server", "Function",
            SERVERS_ROWS),
        new Table(Area.POOL, "client", "pool", "client-pool", "Client: the pool", "Function",
            POOL_ROWS),
        new Table(Area.ASYNC, "client", "async", "client-async", "Client: the asynchronous pool", "Function",
            ASYNC_ROWS),
        new Table(Area.CANCEL, "client", "cancel", "client-cancel", "Client: cancelling", "Function",
            CANCEL_ROWS),
        new Table(Area.BATCHES, "client", "batches", "client-batches", "Client: batches", "Function",
            BATCHES_ROWS),
        new Table(Area.RETRY, "client", "retry", "client-retry", "Client: a connection that is lost", "Function",
            RETRY_ROWS),
        new Table(Area.HOOKS, "client", "hooks", "client-hooks", "Client: hooks, events and the log", "Function",
            HOOKS_ROWS),
        new Table(Area.ERRORS, "client", "errors", "client-errors", "Client: errors", "Function",
            ERRORS_ROWS),
        new Table(Area.CALLS, "client", "calls", "client-calls", "Client: calls written by the program", "Function",
            CALLS_ROWS),
        new Table(Area.LISTENER, "client", "listener", "client-listener", "Client: requests of the server", "Function",
            LISTENER_ROWS),
        new Table(Area.PROFILE, "client", "profile", "client-profile", "Client: the profile of the server", "Function",
            PROFILE_ROWS),
        new Table(Area.VENDOR_COSMIAN, "vendor", "cosmian", "vendor-cosmian", "What Cosmian KMS adds to KMIP", "What it adds",
            VENDOR_COSMIAN_ROWS),
        new Table(Area.VENDOR_CASES, "vendor", "cases", "vendor-cases", "The cases in files", "Where they are",
            VENDOR_CASES_ROWS));
}

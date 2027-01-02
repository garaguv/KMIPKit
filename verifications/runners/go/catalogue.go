package main

// What the suite verifies: the tables of the report and their rows, in the
// order they are shown. A row is something KMIP defines (an operation, an
// object type, an attribute) or a way of using it worth telling apart (an
// algorithm with a mode, a key format).
//
// What a product adds to KMIP is of the suite `vendor`, and of no other.
//
// The same tables and rows as verifications/runners/rust/src/catalogue.rs and
// verifications/runners/c/catalogue.c: a claims file names them, and the reports
// are compared row by row.

import "strings"

// suite is one suite of --suite (docs/decisions/0082-the-verification-in-suites.md).
type suite struct {
	key     string
	tries   string   // what it tries
	needs   string   // what it needs of the server
	options []string // those that are only for it
	parts   []part
}

// part is a part of a suite, and what it tries.
type part struct{ key, tries string }

// suites are every suite but those that only the program of Rust has, in the
// order of the report.
var suites = []suite{
	{"kmip", "What KMIP defines, each thing tried by itself, in each version.",
		"nothing but KMIP", []string{"server-settings"},
		[]part{
			{"operations", "Each operation of KMIP."},
			{"messages", "Batches, the Asynchronous Indicator, the fields of a header and Message Extensions."},
			{"connection", "The versions of TLS, and IPv6."},
			{"objects", "Each type of object, and each structure of the messages."},
			{"formats", "The formats a key is registered in and read in."},
			{"algorithms", "Each algorithm: making keys, encrypting, signing, MAC, hash, deriving and wrapping."},
			{"attributes", "Each attribute: set, read and changed."},
			{"versions", "What is of one version of KMIP."},
			{"rotation", "What a server does by itself when a key or an algorithm changes."},
		}},
	{"post-quantum", "What resists a quantum computer. Its checks are of other suites: they run once, and count in both.",
		"KMIP 3.0, for most of it", nil,
		[]part{
			{"keys", "Making ML-KEM, ML-DSA and SLH-DSA keys, and what the server says of them."},
			{"formats", "Reading them, and registering them again, in their formats."},
			{"kem", "Encapsulate and Decapsulate."},
			{"signatures", "Signing and verifying."},
			{"migration", "Two signatures of a document, one of them post-quantum."},
			{"connection", "TLS with a post-quantum key exchange."},
		}},
	{"agility", "Crypto-agility: policies outside the program that say how keys are made.",
		"Create, Create Key Pair, Get Attributes, Locate and Re-key", []string{"policy", "policy-signers", "issuer"},
		[]part{
			{"policies", "Keys made by recipe, and requests that a rule refuses or fills in."},
			{"rotate", "A new key in place of another, by its name."},
			{"migrate", "A key of another algorithm, data encrypted again, and two signatures."},
			{"inventory", "Every key with its policy, as CSV and as a CBOM."},
			{"certificates", "The certificates that end soon, and having one issued again."},
			{"store", "Policies in a folder or in the KMS, signed, and their new versions."},
			{"central", "A central server of policies, which this program starts, and what it asks of the KMS."},
		}},
	{"data", "Data that the program encrypts with keys of its own, which a key of the KMS protects.",
		"Encrypt and Decrypt in AES-GCM", []string{"file-size"},
		[]part{
			{"envelope", "Envelope encryption of values, streams and files, and changing its key."},
			{"field-encryption", "The encrypted columns of a database, without a database."},
			{"blind-index", "Finding an encrypted value by a fingerprint."},
			{"secrets", "A secret of a configuration, read from the KMS."},
		}},
	{"signing", "Signing with a key that does not leave the KMS.",
		"Create Key Pair, Get and Sign", []string{"pkcs11-module"},
		[]part{
			{"tokens", "JSON Web Tokens, and the public keys as a JWK Set."},
			{"platform-keys", "A key of the KMS as a private key of the platform: certificates, decrypting and TLS."},
		}},
	{"transfer", "Taking keys to another place.",
		"Get with a Key Wrapping Specification", []string{"cloud-key", "to-host", "to-port", "to-ca", "to-cert", "to-key", "to-profile"},
		[]part{
			{"cloud", "A key wrapped as AWS, Azure and Google take it. No cloud is called."},
			{"servers", "Keys moved to a second server, that of --to-host."},
		}},
	{"client", "What the library does between the program and the server.",
		"Create, Get and Destroy", []string{"concurrency", "listen"},
		[]part{
			{"pool", "A pool of connections, and closing it."},
			{"async", "The asynchronous pool."},
			{"cancel", "A request that is cancelled."},
			{"batches", "Several requests in one message, each with its answer."},
			{"retry", "What is sent again when a connection is lost."},
			{"hooks", "A hook that sees each request, events and the log."},
			{"errors", "What an error says."},
			{"calls", "Requests the program writes or shows, and retiring an object."},
			{"listener", "What the server sends to the program at --listen."},
			{"profile", "Whether KMIPKit has a profile for the server."},
		}},
	{"vendor", "What a product adds to KMIP: the one that --vendor names, and no other.",
		"to be that product", nil,
		[]part{
			{"cosmian", "Cosmian KMS: its algorithms, its attributes, its ways of wrapping a key and its own structures."},
			{"cases", "Requests and right answers in files, without code. Only the program in Rust."},
		}},
}

// onlyRust are the suites that only the program of Rust has: they measure the
// server, or one program of KMIPKit, and not a library.
var onlyRust = []string{"oasis", "security", "load", "tools"}

// views are the rows of the suite post-quantum, which are of other suites: the
// part, the key of the table and the row.
var views = []string{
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
	"connection|connection|TLS 1.3 with X25519MLKEM768",
}

var operationRows = []string{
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
}

var messageRows = []string{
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
	"Message Extension",
}

var connectionRows = []string{"TLS 1.2", "TLS 1.3", "TLS 1.3 with X25519MLKEM768", "IPv6"}

var objectTypeRows = []string{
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
}

var baseObjectRows = []string{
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
}

var transparentKeyRows = []string{
	"Symmetric Key",
	"DSA Private Key",
	"DSA Public Key",
	"RSA Private Key",
	"RSA Public Key",
	"DH Private Key",
	"DH Public Key",
	"EC Private Key",
	"EC Public Key",
}

var keyFormatRows = []string{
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
	"Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
}

var keyGenerationRows = []string{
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
}

var keyPairRows = []string{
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
	"SLH-DSA-SHA2-128s",
}

var encryptionRows = []string{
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
	"RSA PKCS#1 v1.5",
}

var signatureRows = []string{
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
	"SLH-DSA-SHA2-128s",
}

var macRows = []string{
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
}

var hashRows = []string{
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
}

var derivationRows = []string{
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
}

var wrappingRows = []string{
	"AES Key Wrap (RFC 3394)",
	"AES Key Wrap with Padding (RFC 5649)",
	"AES-GCM",
	"RSA-OAEP",
	"RSA PKCS#1 v1.5",
	"Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
	"Encoding Option: TTLV Encoding",
	"Wrapping Method: MAC/sign",
}

var attributeRows = []string{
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
	"X.509 Certificate Subject",
}

var versionRows = []string{
	"Query Operations: only operations of the version",
	"Query Objects: only object types of the version",
	"Get Attributes: every attribute as the version defines it",
	"Links: Link (2.0, 2.1), an attribute for each type (3.0)",
	"Groups: Object Group (2.0, 2.1), Group Link (3.0)",
	"Unique Identifier: a Name Reference (3.0)",
}

var rotationRows = []string{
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
}

var policiesRows = []string{
	"Policy: a key by recipe",
	"Policy: a key pair by recipe",
	"Policy: whether the server can make its keys",
	"Policy: what a rule refuses is not sent",
	"Policy: a field a rule fills in",
	"Policy: warn mode sends and reports",
	"Policy: the mark of the policies in a key",
}

var rotateRows = []string{
	"Policy: a key rotated by its name",
	"Policy: a key pair rotated by its name",
	"Policy: a key that is not due is not rotated",
	"Policy: a key rotated over the asynchronous pool",
}

var migrateRows = []string{
	"Policy: a key migrated to what the recipe says now",
	"Policy: data encrypted again inside the server",
	"Policy: data encrypted again through the program",
	"Policy: two signatures of a document",
	"Policy: two signatures, one of them post-quantum",
}

var inventoryRows = []string{
	"Policy: the inventory",
	"Inventory: without policies, with the certificates",
}

var certificatesRows = []string{
	"Certificates: the one that ends soon",
	"Certificates: one issued again",
	"Certificates: one of the authority of --issuer",
}

var storeRows = []string{
	"Policy: a new version while the program runs",
	"Store: a policy kept in the KMS, and its new version",
	"Store: signed policies only",
	"Store: the policies of --policy are signed",
}

var centralRows = []string{
	"Central: a policy and its new version reach the program",
	"Central: what the KMS of a program can make",
}

var envelopeRows = []string{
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
	"Envelope: data keys forgotten in the middle of a stream",
}

var fieldsRows = []string{
	"Columns: a value opens in its column and in no other",
	"Columns: values moved to another KMS key",
}

var blindIndexRows = []string{
	"Blind index: a new key, opened twice",
	"Blind index: its key moved to another KMS key",
}

var secretsRows = []string{
	"Secrets: one by its Name",
	"Secrets: one by its identifier",
	"Secrets: a revoked one is refused",
}

var tokensRows = []string{
	"JWS: RS256",
	"JWS: PS256",
	"JWS: ES256",
	"JWS: EdDSA (Ed25519)",
	"JWK Set: the old key and the new one after a change",
}

var platformKeysRows = []string{
	"Platform key: RSA, PKCS#1 v1.5 and PSS",
	"Platform key: EC P-256",
	"Platform key: Ed25519",
	"Platform key: decrypts RSA-OAEP",
	"Platform key: a certificate request",
	"Platform key: a TLS server",
}

var cloudRows = []string{
	"Cloud: an AES key for AWS",
	"Cloud: a private key for AWS",
	"Cloud: a private key for Azure",
	"Cloud: an AES key for Google",
	"Cloud: a private key for Google",
}

var serversRows = []string{
	"Transfer: a key, within the server",
	"Transfer: a rehearsal writes nothing",
	"Transfer: a key, a pair and a secret to another server",
	"Transfer: a second run makes nothing again",
	"Transfer: a key that goes wrapped",
}

var poolRows = []string{"Pool: shared by threads", "Pool: closed with a client lent"}

var asyncRows = []string{
	"Asynchronous pool: many calls at once",
	"Asynchronous pool: one client kept for several calls",
}

var cancelRows = []string{"Cancel: the pool goes on after it"}

var batchesRows = []string{"Batch: each request has its answer"}

var retryRows = []string{
	"Retry: a connection that was closed is opened again",
	"Retry: a Get whose answer was lost is sent again",
	"Retry: a Create that may have arrived is not sent again",
}

var hooksRows = []string{
	"Hook: refuses a request",
	"Hook: fills a field",
	"Telemetry: an event for each call",
	"Log: no secret in it",
}

var errorsRows = []string{"Error: what the server refuses", "Error: what was closed"}

var callsRows = []string{
	"Call: what is shown is what is sent",
	"Call: a message already encoded",
	"Call: the answer as the server wrote it",
	"Call: an object retired",
}

var listenerRows = []string{"Listener: a Notify or a Put of the server"}

var profileRows = []string{"Profile: the one that fits", "Profile: a key with it"}

var vendorCosmianRows = []string{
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
	"Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)",
}

var vendorCasesRows = []string{"Those of the product", "Those of --vendor-cases"}

// table is one table of the report.
type table struct {
	area    area
	suite   string // the suite it is of, and its part
	part    string
	key     string // the name of the table in a claims file
	title   string
	heading string // of the column of row names
	rows    []string
}

// tables are every table, in the order of the report.
var tables = []table{
	{areaOperation, "kmip", "operations", "operations", "Operations by KMIP version", "Operation", operationRows},
	{areaMessage, "kmip", "messages", "messages", "Messages: batches and the Asynchronous Indicator", "Feature", messageRows},
	{areaConnection, "kmip", "connection", "connection", "Connection: TLS and the network", "Connection", connectionRows},
	{areaObjectType, "kmip", "objects", "managed-objects", "Managed objects", "Managed object", objectTypeRows},
	{areaBaseObject, "kmip", "objects", "base-objects", "Base objects", "Base object", baseObjectRows},
	{areaTransparentKey, "kmip", "formats", "transparent-keys", "Transparent key structures", "Structure", transparentKeyRows},
	{areaKeyFormat, "kmip", "formats", "key-formats", "Key format types", "Object: Key Format Type", keyFormatRows},
	{areaKeyGeneration, "kmip", "algorithms", "key-generation", "Algorithms: symmetric key generation (Create)", "Key", keyGenerationRows},
	{areaKeyPair, "kmip", "algorithms", "key-pairs", "Algorithms: key pairs (Create Key Pair)", "Key pair", keyPairRows},
	{areaEncryption, "kmip", "algorithms", "encryption", "Algorithms and modes: Encrypt and Decrypt", "Algorithm", encryptionRows},
	{areaSignature, "kmip", "algorithms", "signatures", "Algorithms: Sign and Signature Verify", "Algorithm", signatureRows},
	{areaMac, "kmip", "algorithms", "macs", "Algorithms: MAC and MAC Verify", "Algorithm", macRows},
	{areaHash, "kmip", "algorithms", "hashes", "Algorithms: Hash", "Algorithm", hashRows},
	{areaDerivation, "kmip", "algorithms", "derivations", "Algorithms: Derive Key", "Method", derivationRows},
	{areaWrapping, "kmip", "algorithms", "wrapping", "Algorithms: key wrapping (Get, Export, Register, Import)", "Scheme", wrappingRows},
	{areaAttribute, "kmip", "attributes", "attributes", "Attributes", "Attribute", attributeRows},
	{areaVersion, "kmip", "versions", "versions", "What each KMIP version defines", "Rule", versionRows},
	{areaRotation, "kmip", "rotation", "rotation", "Changing keys and algorithms: what the server does by itself", "Behaviour", rotationRows},
	{areaPolicies, "agility", "policies", "agility-policies", "Crypto-agility: what recipes make and rules refuse", "Function", policiesRows},
	{areaRotate, "agility", "rotate", "agility-rotate", "Crypto-agility: rotating keys", "Function", rotateRows},
	{areaMigrate, "agility", "migrate", "agility-migrate", "Crypto-agility: moving to another algorithm", "Function", migrateRows},
	{areaInventory, "agility", "inventory", "agility-inventory", "Crypto-agility: the inventory", "Function", inventoryRows},
	{areaCertificates, "agility", "certificates", "agility-certificates", "Crypto-agility: certificates", "Function", certificatesRows},
	{areaStore, "agility", "store", "agility-store", "Crypto-agility: where policies are kept", "Function", storeRows},
	{areaCentral, "agility", "central", "agility-central", "Crypto-agility: the central server", "Function", centralRows},
	{areaEnvelope, "data", "envelope", "data-envelope", "Data: envelope encryption", "Function", envelopeRows},
	{areaFields, "data", "field-encryption", "data-field-encryption", "Data: encrypted columns", "Function", fieldsRows},
	{areaBlindIndex, "data", "blind-index", "data-blind-index", "Data: the blind index", "Function", blindIndexRows},
	{areaSecrets, "data", "secrets", "data-secrets", "Data: secrets of a configuration", "Function", secretsRows},
	{areaTokens, "signing", "tokens", "signing-tokens", "Signing: tokens", "Function", tokensRows},
	{areaPlatformKeys, "signing", "platform-keys", "signing-platform-keys", "Signing: a key of the KMS as a private key of the platform", "Function", platformKeysRows},
	{areaCloud, "transfer", "cloud", "transfer-cloud", "Transfer: a key for a cloud", "Function", cloudRows},
	{areaServers, "transfer", "servers", "transfer-servers", "Transfer: keys to another server", "Function", serversRows},
	{areaPool, "client", "pool", "client-pool", "Client: the pool", "Function", poolRows},
	{areaAsync, "client", "async", "client-async", "Client: the asynchronous pool", "Function", asyncRows},
	{areaCancel, "client", "cancel", "client-cancel", "Client: cancelling", "Function", cancelRows},
	{areaBatches, "client", "batches", "client-batches", "Client: batches", "Function", batchesRows},
	{areaRetry, "client", "retry", "client-retry", "Client: a connection that is lost", "Function", retryRows},
	{areaHooks, "client", "hooks", "client-hooks", "Client: hooks, events and the log", "Function", hooksRows},
	{areaErrors, "client", "errors", "client-errors", "Client: errors", "Function", errorsRows},
	{areaCalls, "client", "calls", "client-calls", "Client: calls written by the program", "Function", callsRows},
	{areaListener, "client", "listener", "client-listener", "Client: requests of the server", "Function", listenerRows},
	{areaProfile, "client", "profile", "client-profile", "Client: the profile of the server", "Function", profileRows},
	{areaVendorCosmian, "vendor", "cosmian", "vendor-cosmian", "What Cosmian KMS adds to KMIP", "What it adds", vendorCosmianRows},
	{areaVendorCases, "vendor", "cases", "vendor-cases", "The cases in files", "Where they are", vendorCasesRows},
}

// place is a suite and a part of it.
type place struct{ suite, part string }

// places are the suites and parts a row counts in: its own, and post-quantum
// if it is one of its views.
func (t *table) places(row string) []place {
	found := []place{{t.suite, t.part}}
	for _, view := range views {
		if part, of, _ := strings.Cut(view, "|"); of == t.key+"|"+row {
			found = append(found, place{"post-quantum", part})
		}
	}
	return found
}

// tableOf is the table of an area.
func tableOf(a area) *table {
	for i := range tables {
		if tables[i].area == a {
			return &tables[i]
		}
	}
	panic("an area without a table")
}

// areaOf is the area of a row of KMIP, or that of the product if the row is one
// of what it adds.
func areaOf(row string, ofKMIP area) area {
	if tableOf(areaVendorCosmian).hasRow(row) {
		return areaVendorCosmian
	}
	return ofKMIP
}

// hasRow reports whether the table has the row.
func (t *table) hasRow(row string) bool {
	for _, name := range t.rows {
		if name == row {
			return true
		}
	}
	return false
}

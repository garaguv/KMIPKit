# KMIP Glossary

Reference definitions for standard OASIS KMIP terms used throughout the documentation. Protocol-defined identifiers and states appear in *italics*.

| Term | Definition |
|---|---|
| **Attribute** | A typed property stored with a managed object on the server (for example *Cryptographic Algorithm*, *Cryptographic Length*, *Name*, *State*, or *Activation Date*). |
| **Batch** | Multiple operations grouped into a single KMIP request message and processed sequentially according to a batch error-continuation policy (*Continue*, *Stop*, or *Undo*). |
| **Batch Item** | A single operation request or response entry within a KMIP message. Every message contains at least one batch item. |
| **Client-to-Server (C2S)** | Standard request direction in which the client initiates an operation and the KMIP server executes it. |
| **Credential** | Message-level authentication payload (username/password, device credential, or ticket) supplied in the request header in addition to mutual TLS client certificates. |
| ***Cryptographic Usage Mask*** | Bitmask attribute specifying the operations permitted for a key (*Encrypt*, *Decrypt*, *Sign*, *Verify*, *Wrap Key*, *Unwrap Key*, *Derive Key*, etc.). Servers reject operations outside the key's mask. |
| ***Discover Versions*** | Handshake operation used to negotiate the highest KMIP protocol version supported by both client and server. |
| **Encoding** | Wire serialization format of a KMIP message tree: binary **TTLV** (mandatory), **JSON**, or **XML**. |
| **Enumeration** | Protocol field constrained to a specification-defined set of numeric constants (such as *Object Type*, *Cryptographic Algorithm*, or *Result Reason*). |
| **Extension** | Vendor-defined tag (`0x540000`–`0x54FFFF`) or enumeration value (`0x8XXXXXXX`) within the ranges reserved by OASIS for custom server features. |
| **HSM** | Hardware Security Module—tamper-resistant cryptographic hardware that generates, stores, and uses keys internally, often exposing a KMIP network interface. |
| ***ID Placeholder*** | Special reference allowing a subsequent batch item in the same message to target the object created by the preceding batch item without knowing its identifier beforehand. |
| **Item** | Fundamental node of a KMIP message consisting of a *Tag*, *Type*, and *Value*. A *Structure* item contains nested items, forming a message tree. |
| **Key Block** | KMIP structure encapsulating key material (raw bytes, PKCS#8/X.509 encoding, or transparent key components), its algorithm/length, and optional key-wrapping metadata. |
| ***Key Format Type*** | Layout format of key material inside a *Key Block* (*Raw*, *PKCS#8*, *X.509*, *Transparent RSA Private Key*, etc.). |
| **Key Wrapping** | Encrypting a target key under a wrapping key (KEK) so key material can be exported or imported across trust boundaries without exposing plaintext bytes. |
| **KMS** | Key Management System—a server responsible for central key storage, lifecycle enforcement, access control, and audit logging. |
| **Managed Object** | Server-stored entity managed over KMIP (*Symmetric Key*, *Public Key*, *Private Key*, *Certificate*, *Certificate Request*, *Secret Data*, *Split Key*, *Opaque Object*, or *PGP Key*). |
| **Mutual TLS (mTLS)** | TLS handshake in which both server and client authenticate via X.509 certificates; required by KMIP 2.0/2.1 profiles and recommended in KMIP 3.0. |
| **Operation** | Action defined by the KMIP specification (*Create*, *Get*, *Locate*, *Encrypt*, *Sign*, *Re-key*, *Destroy*, etc.). |
| **Profile** | OASIS-defined conformance subset specifying mandatory operations, attributes, encodings, transports, and test vectors for clients or servers ([KMIP client profiles](client-profiles.md)). |
| ***Query*** | Introspection operation returning the server's supported operations, object types, vendor identification, and conformance profiles. |
| ***Result Status* / *Result Reason*** | Per-item execution outcome (*Success*, *Operation Failed*, *Operation Pending*, *Operation Undone*) paired with a standardized failure reason (*Item Not Found*, *Permission Denied*, etc.) and diagnostic message. |
| **Server-to-Client (S2C)** | Reverse operation initiated by the KMIP server toward a listening or connected client (*Notify*, *Put*, *Query*, *Discover Versions*, *Set Endpoint Role*). |
| ***State*** | Lifecycle stage of a managed object (*Pre-Active*, *Active*, *Deactivated*, *Compromised*, *Destroyed*, *Destroyed Compromised*). |
| **Tag** | 3-byte identifier indicating the semantic field of a KMIP item (for example `0x420094` for *Unique Identifier*). |
| **Transparent Key** | Key representation exposing explicit mathematical parameters (such as RSA modulus and exponents) rather than an encoded byte blob. |
| **TTLV** | *Tag, Type, Length, Value*—KMIP's canonical binary wire encoding supported by every compliant server. |
| ***Unique Identifier*** | Server-assigned string identifier uniquely addressing a managed object across subsequent KMIP requests. |

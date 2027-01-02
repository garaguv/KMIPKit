# KMIP Overview

The **Key Management Interoperability Protocol (KMIP)** is an OASIS standard defining a unified wire protocol between client applications and enterprise key management servers (KMS) or network-attached Hardware Security Modules (HSMs). Instead of integrating vendor-specific APIs or storing raw key material alongside application data, clients issue standardized KMIP operations over mutually authenticated TLS.

```mermaid
flowchart LR
    A["Client Application<br/>(KMIPKit)"] -- "KMIP Requests<br/>(TLS 5696 / HTTPS)" --> S["KMIP Server<br/>(KMS or HSM)"]
    S -- "KMIP Responses" --> A
    S --- K[("Managed Objects<br/>(Keys, Certificates, Secrets)")]
```

## Core Protocol Model

- **Managed Objects:** Cryptographic and secret items stored on the server—*Symmetric Key*, *Public Key*, *Private Key*, *Certificate*, *Secret Data*, *Split Key*, and *Opaque Object* (plus *User*, *Group*, and *Credential* objects in KMIP 3.0). Each object is referenced by a server-assigned *Unique Identifier*.
- **Attributes:** Typed metadata stored alongside an object, including *Cryptographic Algorithm*, *Cryptographic Length*, *Cryptographic Usage Mask*, *Name*, lifecycle dates, *State*, and vendor-defined extensions. Clients search objects by attribute via *Locate* and inspect metadata via *Get Attributes*.
- **Object Lifecycle (*State*):** Servers enforce a strict lifecycle state machine:
  *Pre-Active* → *Active* → *Deactivated* / *Compromised* → *Destroyed* / *Destroyed Compromised*.
  Operations such as *Activate*, *Revoke*, *Deactivate*, and *Destroy* advance an object through these states.
- **Operations & Batches:** Every KMIP message consists of a protocol header and one or more *Batch Items* (operations) executed in sequence:
  - **Provisioning & Lifecycle:** *Create*, *Create Key Pair*, *Register*, *Import*, *Export*, *Get*, *Re-key*, *Archive*, *Recover*, *Destroy*.
  - **Server-Side Cryptography:** *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify*, *Hash*, *Derive Key*, *Encapsulate*, *Decapsulate*, *RNG Retrieve*.
  - **Discovery & Session:** *Discover Versions*, *Query*, *Ping*, *Login*, *Logout*.
  - **Server-to-Client (S2C):** Asynchronous server-initiated notifications and provisioning (*Notify*, *Put*, *Query*, *Discover Versions*, *Set Endpoint Role*).

## Versions, Encodings, and Transports

KMIPKit supports all modern protocol versions, wire encodings, and transports:

| Layer | Supported Options | Protocol Behavior |
|---|---|---|
| **Protocol Version** | KMIP **2.0**, **2.1**, **3.0** (draft) | Negotiated automatically via *Discover Versions* using the highest mutually supported version in the server's preference list. Legacy KMIP 1.x is not supported. |
| **Wire Encoding** | **TTLV**, **JSON**, **XML** | **TTLV** (Tag-Type-Length-Value binary encoding) is mandatory across all KMIP servers. **JSON** and **XML** represent the exact same message tree in text form where supported by the server. |
| **Transport** | **TLS** (port `5696`), **HTTPS** | Raw TLS with mutual certificate authentication (mTLS) on TCP port `5696` is the standard KMIP transport; HTTPS (`POST`) is supported for servers exposing an HTTP profile. |

## Scope Boundaries

- **Client-only protocol implementation:** KMIPKit encodes, transmits, and validates KMIP messages; key generation and server-side cryptographic operations execute on the KMS/HSM.
- **Network protocol vs. PKCS#11:** PKCS#11 is a local C API for attached cryptographic tokens, whereas KMIP is a network protocol. (KMIPKit also provides a [PKCS#11 bridge module](pkcs11.md) backed by KMIP servers.)

<a id="the-documents-that-define-kmip"></a>

## OASIS Specifications

KMIPKit is generated from and tested against the official OASIS KMIP specifications (<https://docs.oasis-open.org/kmip/>):

| Version | Specification | Profiles | Test Cases |
|---|---|---|---|
| **2.0** | KMIP Specification v2.0 (OASIS Standard) | KMIP Profiles v2.0 (OASIS Standard) | KMIP Test Cases v2.0 (Committee Note Draft 02) |
| **2.1** | KMIP Specification v2.1 (OASIS Standard) | KMIP Profiles v2.1 (OASIS Standard) | KMIP Test Cases v2.1 (Committee Note 01) |
| **3.0** | KMIP Specification v3.0 (Draft) | KMIP Profiles v3.0 (Committee Specification Draft 02) | KMIP Test Cases v3.0 (Committee Note Draft 01) |

See the [KMIP Glossary](glossary.md) for standard protocol terminology and [The KMIP client profiles](client-profiles.md) for clause-by-clause conformance.

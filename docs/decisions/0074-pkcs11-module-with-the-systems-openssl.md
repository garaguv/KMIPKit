# 0074. A second file of the PKCS#11 module for Linux, linked to the system's OpenSSL

**Status:** Accepted · 2026-12-26. Adds to point 14 of
[0055](0055-pkcs11-module.md) (OpenSSL is inside the released files), which
stays as it is for the files there were.

## Context

The released module has OpenSSL inside and reads no configuration of OpenSSL, so it can never
use the FIPS provider of the system ([FIPS 140](../fips.md)). A module built with the system's
OpenSSL can. Who runs a system in FIPS mode had nothing to download, and would need Rust, a C
compiler and the headers of OpenSSL, which such a system seldom lets in.

The module is loaded by the process of somebody else, and that process may have an OpenSSL already.

## Decision

1. **A second archive in each release, for Linux on x86-64 and arm64**:
   `kmipkit-pkcs11-X.Y.Z-linux-x86_64-system-openssl.tar.gz` and
   `-linux-aarch64-system-openssl.tar.gz`. The code and the name of the file inside are the same. Only the
   OpenSSL changes, as in the archives of the C library.
2. **For glibc 2.34 and OpenSSL 3.0 on.** It is built in the same AlmaLinux 9 as the others,
   which has a later OpenSSL, so the workflow stops if the module asks for a function that 3.0 did not have.
3. **It follows the configuration of the system's OpenSSL**, and has no setting of its own for FIPS.
   What turns the provider on for every program of the system turns it on for the module.
4. **The file with OpenSSL inside does not change**, and is still the one to take when nobody asks for FIPS.
5. **What OpenSSL refuses to verify is refused when the operation begins**, in both files, with
   `CKR_KEY_SIZE_RANGE` or `CKR_MECHANISM_PARAM_INVALID`. The KMS signs nothing that would then
   not be handed out. `C_GetMechanismInfo` asks the OpenSSL in use for the least RSA key.
   `C_GetMechanismList` is the same list: the FIPS provider has all that the module does itself (the
   hashes of the list, and the verification of RSA and ECDSA). AES is made in the KMS.

## What was considered and left out

- **A setting of the released module, so that the OpenSSL inside loads the system's `fips.so`.**
  One archive less, and for every platform. It fails where it is needed: when the program
  uses the FIPS provider too, the process has two copies of `libcrypto` and one `fips.so`, and that
  provider serves only the first one that loads it. Its source says so (`fipsprov.c`: "We do not
  support the scenario of an application linked against multiple versions of libcrypto"), and it was
  tried: the second copy gets no algorithm at all, though its configuration loads without an error. If the
  module came first, the one to fail would be the program. A copy of `fips.so` in another path works, but
  it is not the file that the system installed and tests.
- **Only a documented build.** It is what there was. The administrator of such a system is the one who
  cannot do it, and a file built by hand has no checksum, SBOM nor attestation.
- **The system's OpenSSL in the only file for Linux.** It would undo 0055: with the project
  pkcs11-provider in the configuration of OpenSSL, the module's own connection would go through it.
- **The FIPS provider inside the archive.** A certificate is of a module built and installed as its security policy
  says. It is the system's to have.
- **Marking the keys of the module, as a provider of OpenSSL, with `fips=yes`.** Below.

## Consequences

- One `libcrypto` in the process if the program uses the system's: the module and the program share it, its
  provider and its updates.
- **A program that has an OpenSSL of its own and shows its functions to others**, as the Node.js of nodejs.org
  does, gives them to the module too, whatever the module is linked to (tried: all 148 of them). The module then uses
  that OpenSSL, with its providers. The file with OpenSSL inside does not have this.
- **As a provider of OpenSSL it does not work with `default_properties = fips=yes`** (tried, with Python,
  Node.js and the libraries of OpenSSL): OpenSSL then takes only what is marked `fips=yes`, and the keys of the module are not. The mark would say
  that a signature is made in a FIPS module, which only who runs the KMS knows.
- It is not for a program whose OpenSSL calls the module through pkcs11-provider (0055, point 14). That has not been tried.
- Two archives and one SBOM more in each release, and a job that compiles OpenSSL's FIPS provider to try the file with it.

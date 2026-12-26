/*
 * A TLS server of this program, on its own machine, whose private key is in
 * the KMS. OpenSSL takes no key from a program, so the PKCS#11 module of
 * KMIPKit (--pkcs11-module) is loaded as a provider (docs/pkcs11.md).
 */

#ifndef KMIPKIT_VERIFY_TLS_H
#define KMIPKIT_VERIFY_TLS_H

#include "verify.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Makes one TLS 1.3 connection to such a server, and fails the check unless
 * its answer arrives. `public_key` is the SubjectPublicKeyInfo of the P-256
 * pair of `private_id`; `folder` is one of the check, which removes it with
 * the files that this writes, TLS_FILE_NAMES. */
bool tls_with_a_key_of_the_kms(session *s, const char *folder, const char *private_id,
                               kmip_bytes public_key);

#define TLS_FILES 4
extern const char *const TLS_FILE_NAMES[TLS_FILES];

#ifdef __cplusplus
}
#endif

#endif

# 0055. A PKCS#11 module over the Rust crate that signs, encrypts and changes nothing

**Status:** Accepted · 2026-12-22. Adds to
[0025](0025-publishing-to-registries.md) (a twenty-third package, in no registry)
and to [0017](0017-client-decisions-are-settings.md) (two settings that only the
module has). Point 4 amended by [0064](0064-openssl-provider.md): it exports
`OSSL_provider_init` too

## Context

Many programs take their keys from PKCS#11 and will never speak KMIP: OpenSSL
through its provider, nginx, SSH, Java, the tools that sign code. A module that
turns one into the other gives them the keys of any KMS.

PKCS#11 has some seventy functions and hundreds of mechanisms. The module runs
inside programs of others, many of which are servers that start as root and make
children, and one of which may be the very OpenSSL it needs itself.

## Decision

1. **A `cdylib` in Rust over the crate `kmipkit`**, `crates/kmipkit-pkcs11`, in the
   workspace. The types and numbers of PKCS#11 come from `cryptoki-sys`, those of
   KMIP from the generated tables. `unsafe` is in the functions of C, in the file
   that follows their pointers and in the one that keeps the module of the process.
   No panic gets out.
2. **PKCS#11 2.40**, without the interfaces of version 3. Every program tried asks
   for them, and goes on with `C_GetFunctionList` when there are none. They would
   add functions that nobody calls.
3. **What the named programs need, and no more**: RSA (PKCS#1 v1.5, PSS) and ECDSA
   for TLS, SSH and code; AES in CBC and GCM; and SHA-2, because Java refuses
   RSASSA-PSS, which TLS 1.3 needs, on a token without it. The
   [guide](../pkcs11.md#functions-and-mechanisms) has the list. The rest answers
   `CKR_FUNCTION_NOT_SUPPORTED` or `CKR_MECHANISM_INVALID`, and a program can ask.
4. **It exports one symbol**, `C_GetFunctionList`. With the others exported, two
   modules in one process could call each other's.
5. **The private keys stay in the KMS, and so does the whole of a signature.** A
   message that the program gives whole is sent as *Data*, a hash as *Digested Data*.
   KMIP's own operation *PKCS#11* is not used: few servers have it, and it would
   need a module on the other side.
6. **Each signature is verified with the public key before it is handed out.** The
   servers of [the reports](../interop/README.md) have signed with another padding or
   hash than the one asked, or hashed a hash, without an error. The scheme is
   said twice in the request (the padding and the hash, and the *Digital Signature
   Algorithm*), and a wrong signature is an error here and not at whoever reads it.
   It costs a verification, much less than the request.
7. **A server of the configuration file is a token.** The file is that of the command
   line, read by the same code, with `pool` and `timeout` besides. A second format, or
   a variable for each setting, would be one more thing to learn. A module is
   configured in a place and used by programs that nobody starts by hand.
8. **`CKA_ID` is the *Unique Identifier* of the private key**, for its public key
   and its certificate too; **`CKA_LABEL` is the *Name***. Programs join the three by
   `CKA_ID`. They are joined by the links of KMIP, and a certificate without one by its
   public key, since many are registered so. A private key without a public key is left
   out: PKCS#11 wants its modulus or its curve, and the private key does not come out
   to say it.
9. **The PIN is the password of the KMIP user**, if the file has the user and not
   the password. If the certificate is enough, the token asks for none and takes any.
10. **Nothing is made, changed or destroyed.** Programs that sign do not need it, and a
    `C_DestroyObject` would be for ever. The command line, Terraform and Kubernetes
    make keys. A session that may write is given, because some programs open no other,
    and there is nothing it can write.
11. **A child of the process starts again**, as PKCS#11 says, from the configuration
    that its parent had read. The files of the certificates are read at
    `C_Initialize`, so a worker of nginx that is another user does not have to read
    them. The connections of the parent are neither used nor closed. There is no lock
    around the module: one held by another thread at `fork` would stay held in the
    child. What `C_Finalize` ends is freed when no call is inside the module, which is
    counted; until then it waits for the next one. Until 1.5.0 it was never freed, and a
    program that ends and starts the module whenever the KMS fails grew for as long as
    the failure did. A child of a process that had calls inside frees nothing.
12. **A pool of connections for each token**, made when first needed: 8 by default,
    since a program may have many threads and a KMS has other clients. A lost request
    is sent once more, also to sign and to encrypt, which the library does not do by
    itself: here twice does no harm but a count in the *Usage Limits*, and the program
    does not know what a connection is.
13. **The data of an operation in parts is kept and sent at once**, up to 15 MiB. KMIP
    can take it in parts, but a server need not, and each part would be a request. A
    program whose buffer for the last part is of a fixed size cannot have a longer
    result: `pkcs11-tool` seems to be one, with 1 KiB, and the guide says so.
14. **OpenSSL is inside the released files, also on Linux**, unlike in the
    [C library](../releases.md#openssl-in-the-prebuilt-libraries), and reads no
    configuration. The OpenSSL of the program has the provider that calls this module.
    If it were the same, the connection to the KMS would look for its keys in the KMS.
15. **In a setuid program it does not start.** `KMIP_CONFIG` would let who runs the
    program choose the KMS that says who may enter.

## Consequences

- One more package, `pkcs11`, only on GitHub. A fix of the library or of OpenSSL
  reaches its users with a new file.
- A program that does not look at the logs sees only a number of PKCS#11. The guide
  says which is which.
- The objects are kept as they were first seen. A new name, a new state, or a pair of
  keys that changes its links are seen when the program starts again; the KMS is
  what refuses. A verification is made in the module and the KMS cannot refuse it, so from 1.6.0 on
  the state and the mask of its key are read again when it begins.
- The first search for every object reads each of them, and a certificate that is asked
  for by its `CKA_ID`, the identifier of another object, is looked for among all. Later
  searches are a *Locate* and what is new. Without *Located Items*, which neither
  Eviden KMS (formerly Cosmian KMS) 5.30.0 nor Utimaco ESKM 8.54.9 sends, one *Locate* more says
  that there are no others.
- Which objects have a label may be remembered for some seconds, from 1.6.0 on
  (`remember-labels`), for a program that looks its key up at each use. It is off by default: the
  name may be another key's meanwhile, and only who runs the program knows whether that matters.
- PKCS#11 waits for each answer, and so does the program: a server with one thread for
  many clients, as nginx, stops with the KMS. A short `timeout` is what there is, and from
  1.6.0 on `find-timeout` for a whole search, whose requests a server may answer in time and
  never end. Its default is a day, more than the largest token takes to be read: the module cannot tell a
  slow list from one without an end, and to cut the first would leave a program without its keys. To
  fail at once for a while after a failure would be a state to explain and to tune.
- SSH, which signs a hash, does not work with a server that hashes it again
  (Utimaco ESKM 8.54.9).
- The distribution's updates of OpenSSL and its FIPS provider do not reach the
  connection of the module. Who needs them builds it with the system's, for programs
  that do not use the provider.

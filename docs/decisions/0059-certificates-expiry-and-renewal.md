# 0059. Certificates: read to know when they end, renewed in steps that can be repeated

**Status:** Accepted · 2026-12-22

## Context

Banks keep certificates in their KMS, and one that ends without anybody
noticing stops a service. KMIP does not help to notice: no attribute has the
dates of an X.509 certificate, and *Locate* cannot ask for those about to end. For
the renewal it has *Re-certify*, and few servers do.

What existed: every operation, typed; shortcuts for *Certify* and *Re-certify*; an
inventory of keys, a rotation and a migration in the packages of crypto-agility
([0039](0039-keys-by-name-rotation-inventory.md),
[0040](0040-migration-and-dual-signatures.md)), each written once and run in every
language. The inventory left certificates out, and nothing read a date.

## Decision

1. **It lives in the packages of crypto-agility, and needs no `Guard`.** What it is made of
   is there: the pages of a *Locate*, the moving of names, the links, the steps through
   the C ABI. A policy says nothing of a certificate, so none is asked for.
2. **A list of its own, not more rows in the inventory of keys.** It is the same walk of the
   server, in the same code, with another question. In the inventory it would be a kind of
   row with half of its fields empty (algorithm, mark, rules, due), it would double the
   requests of whoever only wants keys, and a CBOM or a gate that counts keys would change by itself.
3. **The dates are read from the certificate, by OpenSSL**, with a *Get* for each one.
   The *Deactivation Date* is a date of the object, and trusting it would be a false calm.
4. **Three answers, never two.** One that cannot be read is *not known*, and the command
   ends with a status other than 0. A replaced or revoked one is a no: a monitor that
   repeats what was solved is not read. Replaced is by one that is in use: if that one was
   revoked or destroyed, the old one is judged by its date again.
5. **`renew_certificate` picks the operation from what it is given**: nothing, *Re-certify*; a
   public key of the server, *Certify*; a PKCS#10 request, the one its key asks for.
   No *Query* first: the error of the server says it, and before it nothing has changed.
6. **The new pair is made by the program.** *Re-key Key Pair* moves the names of the pair, and
   Eviden KMS (formerly Cosmian KMS) 5.30.0 deactivates the old key at once, before there is a
   certificate of the new one: a renewal that is refused then would leave the service without
   either.
7. **The new certificate is compared with the old one before it takes its place**: subject,
   alternative names, key, dates. An authority can issue something else, and it is seen
   here or by the clients of the service. If it differs, with *Certify* the names stay where
   they were. With *Re-certify* they do not: KMIP has the server move them, and write the
   links, in the operation (2.1 §6.1.45), before there is anything to compare. The problem
   says so, and [the page](../certificates.md#when-the-new-certificate-is-not-to-be-used) how
   it is undone. KMIPKit does not undo it: it would change the server twice more
   on a guess, and a cut in between would leave the name with nobody.
8. **Once there is a certificate it does not fail**, as the rotation. What is wrong is in
   `problems`, and the same call goes on from there. It does not go on with a certificate that
   was revoked or destroyed since: it says what to take away first.
9. **An *Offset* of 0 if the old object has a *Deactivation Date***. Without it KMIP copies
   the date (2.1 §6.1.45), and the new certificate would be out of use when the old one is.
10. **Nothing is revoked.** Only the program knows when the last machine has the new one.
11. **No metric.** The telemetry ([0047](0047-metrics-and-traces.md)) measures calls as they
    happen. A gauge of dates needs somebody who asks every so often, which is a
    monitor; the command gives it the exit status and the JSON.

In C, `kmip_agility_task` could not have new fields: the library refuses a structure smaller
than its own, so a program built before would stop working. There are two new
functions instead, which begin the same steps; a binding with an older library fails only
if they are called.

## What was considered and left out

- **Writing the PKCS#10 request with the key of the KMS.** It is what a server like ESKM
  needs to renew, and what a new key with alternative names needs on any. It is a
  signature by the KMS over a structure OpenSSL only signs with a key it holds: a
  piece of its own, if somebody asks for it.
- **ACME, EST and SCEP**: another protocol and another product.
- **Checking the chain, OCSP or a revocation list.** It is asked of whoever uses the certificate.
- **CSV and CBOM of the certificates.** Nobody asked for them, and the JSON can be converted.

## Consequences

- Each certificate costs two requests. A KMS with thousands is asked once a day.
- The new kind of problem, *not as replaced*, reaches programs that look at the problems
  of a rotation only as a word a rotation never says.
- On ESKM and PQCToday, and on any server without an authority, only the list is of use.

# Certificates: which end soon, and their renewal

A KMS that keeps certificates does not say when one is about to end: KMIP has no
attribute with the dates of an X.509 certificate, and the *Deactivation Date* of the
object is another thing, which a server may leave empty. KMIPKit reads each certificate
and says it, and has one issued again when it is time:

- **the list**: every certificate the client sees, with its subject, its dates
  and whether it ends within the time you ask for;
- **the renewal**: a new certificate for the same key pair or for a new one, with
  the names and the links KMIP gives a replacement, and the old one kept until
  you revoke it.

They are in the packages of [crypto-agility](agility.md) (from 1.3.0 on for Java, C#,
C++, Python and Node.js, and from 1.2.0 on for Rust, C and Go) and in the command line (from
1.3.0 on), and need no policy and no `Guard`: a client is enough. The private key is
never asked for: it stays in the KMS.

| Language | The list | The renewal |
|---|---|---|
| The command line | [`kmipkit certificate expiring`](cli/certificate.md#kmipkit-certificate-expiring) | [`kmipkit certificate renew ID`](cli/certificate.md#kmipkit-certificate-renew-id) |
| [Rust](rust/agility.md#certificates-that-expire-and-their-renewal) | `certificates` | `renew_certificate` |
| [C](c/agility.md#certificates-that-expire-and-their-renewal) | `kmip_agility_certificates` | `kmip_agility_renew_certificate` |
| [Java](java/agility.md#certificates-that-expire-and-their-renewal) | `Certificates.list` | `Certificates.renew` |
| [C#](csharp/agility.md#certificates-that-expire-and-their-renewal) | `Certificates.List` | `Certificates.Renew` |
| [C++](cpp/agility.md#certificates-that-expire-and-their-renewal) | `certificates` | `renew_certificate` |
| [Python](python/agility.md#certificates-that-expire-and-their-renewal) | `certificates` | `renew_certificate` |
| [Go](go/agility.md#certificates-that-expire-and-their-renewal) | `Certificates` | `RenewCertificate` |
| [Node.js](node/agility.md#certificates-that-expire-and-their-renewal) | `certificates` | `renewCertificate` |

The CBOM of the KMS can have the certificates too, with the keys
([The certificates in the CBOM](agility.md#the-certificates-in-the-cbom)).

## Which end soon

```bash
kmipkit certificate expiring --within 30
```

Every certificate has one of three answers:

| `expiring` | What it means |
|---|---|
| yes | It ends within that time, or has ended already. |
| no | It lasts longer; or it is out of use in the KMS: it was revoked, its *Deactivation Date* has passed, or another one that is in use replaces it. |
| not known | Its value or its dates could not be read, or it ends within that time and the one that replaces it, or the *State* of that one, could not be read; `error` says why. **It is not a no**: a program that warns has to warn of these too. |

The answer is about the KMS, which does not know where a certificate is
installed. One whose *Deactivation Date* passed is a no although the certificate
inside may last longer and still be on a server: look at `state` and `not_after`
for those. And while the one that replaces it is in use, the old one is a no: if a
renewal went wrong, [revoke the new one](#when-the-new-certificate-is-not-to-be-used)
and the old one warns again.

The list is not complete if the server gave fewer certificates than it says it
has, which it also says (`complete`).

The dates are read by OpenSSL from the certificate itself. So it costs a
*Locate* for each page and, for each certificate, a *Get Attributes* and a *Get*:
once a day is plenty. It changes nothing on the server. A certificate that is
not X.509 (PGP) is told as not known.

If the server gives a *State* that cannot be read, `state` is empty and `error`
says it: the certificate may be revoked. It still warns if it ends.

### From a monitor

The exit status is made for it: 0, every certificate in use lasts longer; 3, at
least one ends soon; 1, none does, but one could not be read, the list is not
complete, or the server did not answer. Anything but 0 is a warning, so the
service of a systemd timer that runs it fails when there is something to do.
Nagios and those that read its plugins take a 3 for *unknown*; give them a 2,
*critical*:

```bash
kmipkit certificate expiring --within 30 || exit 2
```

### As a metric

The [telemetry](telemetry.md) of KMIPKit measures the calls a program
makes, and there is no metric of certificates in it: the library
has no thread that asks the server by itself. The date is what a metric needs,
and the alert is a rule on it. For Prometheus, through the textfile collector of
its node exporter:

```python
import json, os, subprocess

# Within so many days that every one in use ends: those out of use are left out.
command = ["kmipkit", "certificate", "expiring", "--within", "4000000", "--json"]
told = subprocess.run(command, stdout=subprocess.PIPE)
listed = json.loads(told.stdout)  # it stops here if there is no list, and the last file stays
with open("kms.prom.new", "w") as file:
    for one in listed["certificates"]:
        if one["expiring"]:
            labels = f"id={json.dumps(one['id'])}"
            file.write(f"kms_certificate_not_after_seconds{{{labels}}} {one['not_after']}\n")
os.replace("kms.prom.new", "/var/lib/node_exporter/kms.prom")
```

A program that has a gauge of its own sets it from `not_after` each time it
asks for the list.

## Renewing one

```bash
kmipkit certificate renew 5b2e90
```

Three ways, and what you give says which:

| What you give | What the server is asked | The new certificate is of |
|---|---|---|
| Nothing | *Re-certify* | The same key pair |
| The public key of a new pair of the server | *Certify* | The new pair |
| A PKCS#10 request, DER or PEM | *Re-certify* if its key is that of the certificate; otherwise *Certify* | The key of the request |

For a new key, make the pair first (*Create Key Pair*, or
[by recipe](agility.md#keys-by-name-rotation-and-the-inventory)) and give its public
key. The renewal does not call *Re-key Key Pair* itself: that moves the names of
the pair, and on some servers deactivates the old key (Eviden KMS 5.30.0, formerly Cosmian KMS,
does), before there is a certificate for the new one.

KMIP has no attribute to ask for *Subject Alternative Names* with: the one that
has them, *X.509 Certificate Subject*, is set by the server. If the old certificate
has them, which any for a web server does, one for a new public key is refused
before anything is sent: give a PKCS#10 request, which has them, or the
attributes your server reads for it. With *Re-certify* the server
copies them.

### What it does, in this order

1. It reads the old certificate. If it cannot, it stops: nobody could say
   whether the new one is right. The same if its *State* cannot be read: it may be
   *Compromised*, and that key is not to be used again. From 1.6.0 on it reads too the
   *State* of the public key the new one is for, and of its private key, if the server
   links them: *Revoke* changes one object, not the certificate of its pair. If one is
   *Compromised*, nothing is asked for, nor is a renewal that stopped gone on with: renew it for another pair. What the server does
   not say of them is in the log. A certificate with more than 64 names is not renewed.
2. It asks the server for the new one. **Until here an error is an error**, and
   nothing has changed.
3. It reads the new one, and compares it: the same subject, at least the same
   alternative names, the key it had to be of, valid now (or once `offset` has
   passed, or at the *Activation Date* given among the attributes) and not ended by then. The key is the one inside the certificate: for a new
   public key it is compared with that key as the server gives it (*Get*; from 1.6.0
   on), and only if that cannot be read is the *Certificate Link* of the public key
   enough.
4. It activates it if the server did not, and it does not have to wait (`offset`, or an
   *Activation Date* to come).
5. It writes the links KMIP gives a replacement (*Replacement Object Link*,
   *Replaced Object Link*) if the server did not, and moves the names of the old
   one to it, so that a program that looks for the certificate by name finds
   the new one. A server of KMIP 3.0 may say in a link the *Name* of the object it leads to,
   in place of its identifier: the object that has that name at that moment is looked for,
   with a *Locate*, here and in every step.
6. It reads both again and says how they were left.

From step 3 on it does not fail: the server has a certificate, and its identifier
is what matters. What is not right is in `problems`, and a problem that
leaves the new certificate in doubt stops there. Who has the names then depends on
the operation:

- With *Certify*, **the old one**: the names move last, in step 5.
- With *Re-certify*, **the new one**. KMIP has the server move the names, write the
  links and lead the public key to the new certificate in the operation itself (2.1
  §6.1.45), before anybody can compare anything. KMIPKit cannot prevent it; the
  problem says it, and [this is how it is undone](#when-the-new-certificate-is-not-to-be-used).

If a program takes its certificate from the KMS by name, and what the authority
issues may differ, renew with *Certify*: a new pair, or a PKCS#10 request of
another key.

**The old certificate is neither revoked nor destroyed**, and it is still valid
for whoever receives it. Install the new one everywhere, and then revoke the old one.

The renewal can be called again. After a cut, or a problem that was
put right, the same call goes on with the certificate that was made, and does not
ask for another: it finds it by the link of the old one, by that of the public key
or by its name (`NAME-renewing`, with the constant `RENEWING_SUFFIX`, which a
*Certify* gives it until it takes the name of the old one; if the old one has
several names, each is written so before it moves). An old certificate without a name that is renewed for a
PKCS#10 request of another key leaves nothing to find it by: see what the server
has before you call it again. It does not go on with one that was revoked.

### What to do with each problem

| Problem | What it is | What to do |
|---|---|---|
| Not as replaced | The new one is for another subject, lacks an alternative name, or is of another key, or no link says of which public key it is; or the server answered with the old one. | Do not install it. See what the authority behind the KMS issues, and who registered it, and [undo it](#when-the-new-certificate-is-not-to-be-used). |
| Dates | It has ended already, it ends before it begins, it is not valid yet, or it does not last longer than the old one: many authorities end a certificate when they end themselves. | Look at `not_before` and `not_after`. If it is not valid yet, call it again when it is. If it had ended, or ends before it begins or is *Active*, [undo it](#when-the-new-certificate-is-not-to-be-used). If it only ends too soon, the renewal went on. |
| Not active | It could not be activated. | Put the cause right and call it again. |
| Not linked | A link could not be written, or leads to another certificate; or the server did not link the public key to the new one. | If it leads to another, somebody else renewed it too. If it is that of the public key, the new certificate is good and has the names: only who looks for it from the key does not find it. Otherwise, call it again. |
| Name not moved | The new one does not have the names. | Who looks for it by name still finds the old one: call it again. |
| Replaced not active | The server took the old one out of use at once. | Install the new one now. If the text says that the old one is *Compromised* and the new one is of the same key, do not: renew it with another. |
| Unread | Something could not be read, so it is not known to be right. | Call it again. |

### When the new certificate is not to be used

Revoking it is not enough: names are unique in a server, and it has one. With its
identifier, `NEW`, and that of the old one, `OLD`, from any of the
[languages](../README.md#languages) (the command line has nothing for attributes):

1. *Delete Attribute* of each *Name* of `NEW`: after a *Certify*, `NAME-renewing`;
   after a *Re-certify*, those of `OLD`.
2. After a *Re-certify*, *Add Attribute* of those names to `OLD`: programs that look for
   it by name find it again.
3. *Revoke* `NEW`. From now on the list warns of `OLD` again, by its date.
4. After a *Re-certify*, *Delete Attribute* of the *Replacement Object Link* of `OLD` (in KMIP
   2.x, the *Link* of that type). Until then a renewal of `OLD` is refused, and says
   this: that link says it was renewed.

Then renew `OLD` again. If you destroy `NEW` and it was for a new public key, the
key may keep a *Certificate Link* to it: take that away too, or make another pair.
Until then a renewal for that key is refused, and says this.

### The dates of the object are not those of the certificate

*Re-certify* without an *Offset* copies the *Activation Date* and the
*Deactivation Date* of the old object (KMIP 2.1 §6.1.45): the new certificate
would stop being usable in the KMS when the old one did. So if the old object has a
*Deactivation Date*, KMIPKit sends an *Offset* of 0, and the server
moves both. `offset` with another number says after how many seconds the new one
is *Active* in the KMS. An *Activation Date* among the attributes is refused if there is
an `offset`, or if the old object has a *Deactivation Date*: give the `offset`. Who receives the certificate looks only at the dates inside it.

## A server that cannot renew

A KMIP server only certifies if it has a certificate authority behind it, and not
every one has: of the three below, PQCToday has none, and that of Utimaco ESKM is
off until its administrator turns it on. What the reports of [`docs/interop/`](interop/README.md) say:

| Server | The list | *Re-certify* | *Certify* for a new public key |
|---|---|---|---|
| Eviden KMS 5.30.0 | Yes | Yes, of one that is Active or Deactivated, and it deactivates the old certificate at once: install the new one now, as the problem `ReplacedNotActive` says ([D32](interop/cosmian-kms-5.31.0.md#d32-re-certify-deactivates-the-old-certificate)) | Only with the subject in [a structure of its own](vendors.md) (D13), which you give in the attributes. A PKCS#10 request needs among them a link to the private key of the issuer. |
| Utimaco ESKM 8.54.9 | Yes | Only with the PKCS#10 request again (`--request`), for the same key or another, and with its local authority turned on. Without it: *General Failure*, `StoreCA not enabled` | No: it takes only a PKCS#10 request |
| PQCToday 0.17.0 | It gives a certificate inside a structure of another type: every one is not known | No | No |

The list and the three ways to renew were run on Eviden KMS and on Utimaco ESKM on
2026-12-23. The row of PQCToday comes from its report. The rows `Certificates:` of
[`verifications/`](../verifications/README.md#certificates) try them on yours, and
`kmipkit info` says whether a server has *Re-certify* and *Certify* among its
operations.

Without them the renewal is an error of the server (*Operation Not Supported*),
with nothing changed, and the list is as useful as before. The certificate comes
from outside then:

1. Ask your authority for it, with a PKCS#10 request signed by the key. KMIPKit
   does not write one: with the key in the KMS, use the tool your authority gives
   for it (one that works through PKCS#11 takes [the module](pkcs11.md)).
2. *Register* the new certificate in the KMS, with the link to its public key
   and another name.
3. Once it is installed, move the name and revoke the old one.

## What it does not do

- It does not renew by itself: no thread, no calendar. Call it from a scheduled task,
  and from one place.
- It does not install the certificate where it is used, nor check a chain or a
  revocation list.
- It does not speak ACME, EST or SCEP: only KMIP.

Why it is like this: [decision 0059](decisions/0059-certificates-expiry-and-renewal.md).

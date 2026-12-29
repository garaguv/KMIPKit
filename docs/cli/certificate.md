# The certificates of the server

Which of them end soon, and their renewal: [Certificates](../certificates.md) says how it works. And, from 1.6.0
on, how one is registered, shown, issued and validated.

## `kmipkit certificate expiring`

The certificates of the server that end soon, by the date inside each one
([Certificates](../certificates.md)); from 1.3.0 on. `--within DAYS` says how soon: 30 if it is
not given. It changes nothing. From 1.6.0 on it takes an hour at most, or what
`--time-limit SECONDS` says: then it fails if the server has not ended its list, and those that were not
read count as not known. The exit status is for a monitor: 3 if one ends
within that time or has ended; 1 if none does, but one could not be read or
the server did not list them all, which is not a no; 0 if every certificate
in use lasts longer.

```text
$ kmipkit certificate expiring --within 30
ends soon: 5b2e90  web  CN=web.example.com, O=Example  until Jan  1 09:30:00 2027 GMT
certificates: 12; that end within 30 days or have ended: 1; not known: 0
```

## `kmipkit certificate renew ID`

Has the server issue the certificate again: for the same key pair with
*Re-certify*, or for another with *Certify*, if `--public-key ID` names the
public key of a new pair of the server or `--request FILE` gives a PKCS#10
request of another key. The new one gets the names of the old one, which stays
in the server, neither revoked nor destroyed. `--offset SECONDS`: it is
*Active* in the server only after that time. If something is not as it should
be (a `problem:` line), the exit status is 3: look at it before you install
the certificate. Who has the names then depends on the operation. With
*Certify* they move last, and stay with the old one if the new one is in doubt:
not what it had to be, with no link to the public key asked for, or not valid
yet. With *Re-certify* the server moves them itself, before the new one can be
compared: it has them whatever the problem is
([more](../certificates.md#what-it-does-in-this-order)). A server may not have *Re-certify* (PQCToday KMIP 0.17.0 does not):
[what to do then](../certificates.md#a-server-that-cannot-renew).

```text
$ kmipkit certificate renew 5b2e90
5b2e90 is replaced by 88c1d4  web  CN=web.example.com, O=Example  until Jan 22 09:30:00 2028 GMT
```

## `kmipkit certificate import FILE`

From 1.6.0 on. Registers the certificate of a file, PEM or DER, or of the standard input if it is `-`. `--name NAME`
is its *Name*, `--activate` makes it *Active*, `--attribute NAME=VALUE` gives it
[any other attribute](attribute.md#how-an-attribute-is-written), and `--dry-run` shows the request and does not send
it. A file has one certificate: of a chain, register each from a file of its own. To tell the server of which key it
is, `--attribute "public key link=ID"`.

```text
$ kmipkit certificate import web.pem --name web --activate
5b2e90  (Active)
```

## `kmipkit certificate show ID`

From 1.6.0 on. What a certificate of the server says, read from the certificate itself; and its names and its state,
which are the server's. `ID` may be `-`: the identifiers are then read from the standard input. The certificate in a
file, with [`kmipkit key export ID --key-format pem --out FILE`](objects.md#kmipkit-key-export-id).

```text
$ kmipkit certificate show 5b2e90
5b2e90  Subject: CN=web.example.com, O=Example
5b2e90  Alternative names: DNS:web.example.com, DNS:www.example.com
5b2e90  Issuer: CN=Example CA
5b2e90  Serial number: 4d8f20a1
5b2e90  Key: RSA 2048
5b2e90  Signature: sha256WithRSAEncryption
5b2e90  From: Jan  1 09:30:00 2027 GMT
5b2e90  Until: Jan  1 09:30:00 2028 GMT
5b2e90  SHA-256: 9d1c4f...
5b2e90  Name: web
5b2e90  State: Active
```

## `kmipkit certificate issue`

From 1.6.0 on. Has the authority of the server issue a new certificate (*Certify*). For a key of the server,
`certificate issue ID`, with the identifier of its public key, or of a certificate request that the server has, and the
subject in attributes; or with `--request FILE`, for the PKCS#10 request of any key, DER or PEM, which says the
subject. `--name`, `--attribute`, `--activate` and `--dry-run` are as in `certificate import`.

```text
$ kmipkit certificate issue --request web.csr --name web --activate
88c1d4  (Active)
$ kmipkit certificate issue 77a1... --attribute "certificate subject cn=web.example.com"
90ab12
```

Which authority signs, the server decides; some take it from an attribute, as
`--attribute "certificate link=ID"`, and its documentation says so. KMIP has no attribute for the alternative names, so
that a certificate of a web server needs a request. One that exists already is renewed with `certificate renew`.

## `kmipkit certificate validate ID...`

From 1.6.0 on. Asks the server whether certificates are valid (*Validate*): by their identifiers, those it has, and
with `--certificate FILE`, as many times as needed, those it does not. Together they are one chain. `--at DATE` asks
for a date in the place of now. Which authorities it trusts, and what it looks at, is the server's. The exit
status is 3 if it says *Invalid* or *Unknown*.

```text
$ kmipkit certificate validate 5b2e90 --certificate intermediate.pem
5b2e90, intermediate.pem: Valid
$ kmipkit certificate validate 5b2e90 --at 2030-01-01
5b2e90: Invalid
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `certificate expiring` | `{"certificates": [CERTIFICATE, ...] (all of them), "complete", "within_days", "expiring": how many end within that time or have ended, "unknown": how many could not be read}` |
| `certificate renew` | `{"replaced", "id", "certificate": CERTIFICATE, "problems": ["...", ...]}`; exit status 3 if `problems` is not empty |
| `certificate import` | `{"id", "activated", "subject"}` |
| `certificate show` | `{"id", "names", "state", "subject", "alternative_names", "issuer", "serial_number", "signature_algorithm", "key_algorithm" (null if this program has no name for it), "key_length", "not_before", "not_after" (seconds since 1970), "sha256": the digest of the certificate, "pem"}` |
| `certificate issue` | `{"id", "activated"}` |
| `certificate validate` | `{"certificates": [identifiers], "files": [those of --certificate], "at": seconds since 1970, or null, "validity": "Valid", "Invalid" or "Unknown", "valid": true if it is the first}` |
| `CERTIFICATE` | `{"id", "names", "state", "subject", "alternative_names", "issuer", "serial_number", "signature_algorithm", "key_algorithm", "key_length" (these three from 1.4.0 on), "not_before", "not_after" (seconds since 1970), "public_key", "replaced_by", "expiring": true/false/null, "error"}`, null where it is not known |

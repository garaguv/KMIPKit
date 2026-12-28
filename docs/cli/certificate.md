# The certificates of the server

Which of them end soon, and their renewal: [Certificates](../certificates.md) says how it works.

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

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `certificate expiring` | `{"certificates": [CERTIFICATE, ...] (all of them), "complete", "within_days", "expiring": how many end within that time or have ended, "unknown": how many could not be read}` |
| `certificate renew` | `{"replaced", "id", "certificate": CERTIFICATE, "problems": ["...", ...]}`; exit status 3 if `problems` is not empty |
| `CERTIFICATE` | `{"id", "names", "state", "subject", "alternative_names", "issuer", "serial_number", "signature_algorithm", "key_algorithm", "key_length" (these three from 1.4.0 on), "not_before", "not_after" (seconds since 1970), "public_key", "replaced_by", "expiring": true/false/null, "error"}`, null where it is not known |

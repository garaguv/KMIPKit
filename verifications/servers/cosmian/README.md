# Eviden KMS (formerly Cosmian KMS) for the verification battery

Eviden KMS 5.31.0 in a container, set up as the published report of it
([`docs/interop/cosmian-kms-5.31.0.md`](../../../docs/interop/cosmian-kms-5.31.0.md#every-check))
was made: KMIP in TTLV over TLS on port 5696, and in TTLV and JSON over
HTTPS on port 9998, both with client certificates.

| File | What it is |
|---|---|
| `start.sh DIR` | Starts the container `cosmian-kms` (the image pinned by its digest) and waits until both ports answer. Makes the certificates in `DIR` first if they are not there. With `KMIPKIT_START_UNLESS=HOST:PORT`, it does not start if something answers there: another server under test that must not run at the same time. Its ports are published on 127.0.0.1, or on the address of `KMIPKIT_COSMIAN_BIND` (`0.0.0.0` for a client on another machine, as the benchmark in the cloud has). |
| `../common/certs.sh DIR` | A certificate authority, a certificate for `localhost` and a client certificate (Common Name `kmipkit`), valid 30 days. Test keys, made fresh. |
| `kms.toml` | The server's settings. |
| `../../tests/examples/cosmian-examples.sh DIR [LANGUAGE...]` | The examples of the core package of every language, or of those named. |
| `../../tests/examples/cosmian-agility-examples.sh DIR` | The examples of crypto-agility of every language (a policy, a store of a folder, a central server, a check of what the KMS can do, a rotation, a migration, the certificates that expire), and of [envelope encryption](../../../docs/envelope.md), against the started server, with the certificates of `DIR`; the central server's certificate is the KMS's. Built first as its header says. |

```bash
C=~/.cache/kmipkit-cosmian-certs
verifications/servers/cosmian/start.sh $C
cargo xtask verify --host 127.0.0.1 --server-name localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --server-settings --vendor cosmian --name cosmian-kms-5.31.0 \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims
docker rm -f cosmian-kms
```

The workflow `interop.yml` runs that every night, then the suites that try what
KMIPKit does with the server, and in another job
`../../tests/examples/cosmian-examples.sh` and `../../tests/examples/cosmian-agility-examples.sh`: every example must end well. `../../tests/examples/check-examples.sh`
runs the same two against the test server of the repository. The eight programs must
say the same of every check, and the summary of the Rust report must be
the published one. When a change is meant to move it (a check added, a
fix of the library), the report is made again in the same commit, and
`cargo xtask server-pages --report` copies its tables and checks into
[the page of the server](../../../docs/interop/cosmian-kms-5.31.0.md):

```bash
cargo run -p kmipkit-verify -- --host 127.0.0.1 --server-name localhost --ca $C/ca.crt --cert $C/client.crt \
    --key $C/client.key --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --server-settings --vendor cosmian --name cosmian-kms-5.31.0 \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims --output ~/.cache/verify
cargo xtask server-pages --report ~/.cache/verify/cosmian-kms-5.31.0-results.md
cargo xtask measured    # what the server can make, from that page
```

The server is reached by `127.0.0.1`, the only address the container
listens on: by `localhost`, a system where that name also has `::1` would
try the IPv6 check, and the summary would not be the published one.

Each `start.sh` begins with an empty database; `docker rm -f cosmian-kms`
throws it away.

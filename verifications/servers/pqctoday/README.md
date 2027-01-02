# PQCToday KMIP server for the verification battery

The KMIP 3.0 server of [PQCToday](https://github.com/pqctoday-org/pqctoday-hsm/tree/main/kmip)
(`pqctoday-kmip`), set up as the published report of it
([`docs/interop/pqctoday-kmip-0.17.0.md`](../../../docs/interop/pqctoday-kmip-0.17.0.md#every-check))
was made: KMIP 3.0 only, in TTLV over TLS 1.3 on port 5696, with client
certificates, everything kept in memory. It is a server written in Rust on a
PKCS#11 engine of its own, aimed at post-quantum algorithms, under the
AGPL-3.0; there is no image of it, so it is built from its sources.

| File | What it is |
|---|---|
| `start.sh DIR` | Starts the server in the background and waits until the port answers. Makes the certificates in `DIR` first if they are not there, with [`../common/certs.sh`](../common/certs.sh). Its log and process number go to `DIR/server.log` and `DIR/server.pid`. `PQCTODAY_KMIP` names its program. With `KMIPKIT_START_UNLESS=HOST:PORT`, it does not start if something answers there. |

The server closes the connection after each answer, so the verification
runs with `--connection per-request`.

Built from the commit `e8ee385` of 2026-11-22 (version 0.17.0 of the crate
`pqctoday-kmip`). Only the folders `kmip` and `rust` (its PKCS#11 engine) are
needed:

```bash
git clone --filter=blob:none --sparse https://github.com/pqctoday-org/pqctoday-hsm.git
```

```bash
cd pqctoday-hsm && git sparse-checkout set kmip rust && git checkout e8ee385 && cd kmip && cargo build --release --bin pqctoday-kmip
```

Then, from this repository:

```bash
C=~/.cache/kmipkit-pqctoday-certs
PQCTODAY_KMIP=/path/to/pqctoday-hsm/kmip/target/release/pqctoday-kmip verifications/servers/pqctoday/start.sh $C
cargo xtask verify --host 127.0.0.1 --server-name localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --versions 3.0 --connection per-request --name pqctoday-kmip-0.17.0
kill $(cat $C/server.pid)
```

`cargo xtask verify` leaves the report of each language in its
`--output`; `cargo xtask server-pages --report OUTPUT/rust/pqctoday-kmip-0.17.0-results.md`
copies the tables and the checks of the Rust one into
[the page of the server](../../../docs/interop/pqctoday-kmip-0.17.0.md).

Each start begins with nothing stored; stopping the server throws it away.
Never run it with Eviden KMS (formerly Cosmian KMS) or another server on the same port.

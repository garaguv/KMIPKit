# The server of PyKMIP for the verification battery

The server of [PyKMIP](https://github.com/OpenKMIP/PyKMIP) (Apache-2.0), set up as the published
report of it ([`docs/interop/pykmip-0.11.0.md`](../../../docs/interop/pykmip-0.11.0.md#every-check)) was
made: PyKMIP 0.11.0 from PyPI, in a container, on port 5696, TTLV over TLS 1.2 with client
certificates. It speaks KMIP 1.0 to 1.4 and 2.0. KMIPKit speaks 2.0, 2.1 and 3.0, so **only KMIP 2.0
can be tried**.

| File | What it is |
|---|---|
| `start.sh DIR` | Builds the image, starts the server and waits until it is ready. Makes the certificates in `DIR` first if they are not there, with [`../common/certs.sh`](../common/certs.sh). The container has the address 172.31.97.2, in a network with no way out, which only a Linux machine reaches. |
| `Dockerfile` | Python 3.12 and PyKMIP 0.11.0, with a user that is not root. |
| `server.conf` | The settings of the server: `auth_suite=TLS1.2`, without which it speaks TLS 1.0 only, and `enable_tls_client_auth=True`, which asks for *clientAuth* in the *Extended Key Usage* of the client certificate. |

From this repository:

```bash
C=~/.cache/kmipkit-pykmip-certs
verifications/servers/pykmip/start.sh $C
cargo xtask verify --host 172.31.97.2 --server-name localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --versions 2.0 --timeout 2 --name pykmip-0.11.0
docker rm -f kmipkit-pykmip; docker network rm kmipkit-pykmip
```

`--timeout 2` because the server leaves some requests without an answer
([K13](../../../docs/interop/pykmip-0.11.0.md#k13-get-attributes-is-not-answered-when-it-has-none-of-them)),
and each is waited for twice: with the 30 seconds of the default, the battery takes more than half an
hour in each language, and with 2 about five minutes.

`cargo xtask server-pages --report OUTPUT/rust/pykmip-0.11.0-results.md` copies the tables and the
checks of the report of Rust into
[the page of the server](../../../docs/interop/pykmip-0.11.0.md).

What the server stores and its log (`/data/server.log`, which says why a request was not read) are in
the container, and go with it. The container has no way out to the network: `start.sh` makes an internal one, and starts nothing in
one of the same name that is not.

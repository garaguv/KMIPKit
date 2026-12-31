# What a server sends by itself

In KMIP a server can also ask: it sends an object to a client (*Put*), or tells it that the attributes of an object
changed (*Notify*). For that it opens a connection to the client, which listens.

From 1.6.0 on.

## `kmipkit listen ADDRESS:PORT`

Waits on an address of this machine for the connections of a server, answers what it asks, and says each thing in a
line as it comes. It runs until it is stopped, with Ctrl-C. Use it to see what a server sends, to keep the objects
it pushes, or to try the notifications of a server before you write a program for them
([in Rust](../rust/server-requests.md), and in the other languages).

```text
$ kmipkit listen 0.0.0.0:5696 --cert me.pem --key me.key --ca kms-ca.pem --out received/
listening on 0.0.0.0:5696, only for a server with a certificate of --ca
10.0.0.7:41822  connected: CN=kms
10.0.0.7:41822  Notify 3f6c...: State: Deactivated; Comment deleted
10.0.0.7:41822  Put 8b02...: Symmetric Key, New, in received/8b02....json
10.0.0.7:41822  closed
```

Which address the server connects to is a setting of the server. `127.0.0.1` is only for what runs in this same
machine; `0.0.0.0` is any of its addresses.

Of the options of the connection it uses these, from the command line, the variables or a server of the
configuration file. It does not connect to that server.

| Option | Here |
|---|---|
| `--cert` and `--key`, or `--pkcs12` | The certificate shown to who connects. Required |
| `--ca FILE` | The authority of the servers it lets in: who has no certificate of it does not get to send anything. Required |
| `--server-name NAME` | The name that the certificate of the server has to have: a host or an address. Without it any certificate of `--ca` comes in, enough only if that authority signs nothing but servers |
| `--allow-common-name` | Look for that name in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name* |
| `--crl-file FILE` | The [revocation lists](../tls-recipes.md#revoked-certificates) of `--ca`: who has a certificate in one does not come in. Read again for each connection; while it cannot be used, nobody comes in |
| `--out FOLDER` | Where the objects are kept. Without it a *Put* is refused, and the server knows that nobody has the object |
| `--transport` | `ttlv-tls` (default); with any of the three of HTTPS, HTTPS, in the encoding that each request says. `--https-path` is its path |
| `--minimum-tls-version`, `--cipher-list`, `--cipher-suites` | What it takes of TLS |
| `--timeout` | How long the server may be silent before the connection is closed. Default 30 seconds: it can connect again |
| `--connect-timeout`, `--exchange-timeout` | How long the handshake may take, and a whole message |
| `--vendor`, `--vendor-file` | The names of what is of a vendor |
| `--trace` | Each request as text on standard error, without its secrets |

`--maximum-tls-version`, `--groups`, `--signature-algorithms` and `--policy` are wrong usage here: a
listener does not have them, and to go on without what you asked for would not be right.

Each object goes to a new file, `IDENTIFIER.json`, that only you can read (on Windows, with the permissions of the
folder): the whole *Request Payload*, with its attributes, in the JSON of KMIP.
[`kmipkit message show`](send.md#kmipkit-message-show-file-) says what is in it without its secrets. A second object
with the same identifier goes to `IDENTIFIER.2.json`, and none is written over.

> [!WARNING]
> **The files have keys in the clear.** Put the folder where only you get to, and take them away when they have
> served.

> [!WARNING]
> **`--insecure` lets anybody in**: who can reach the port can send you keys, and you would take them for those of
> your server. It is for tests, it has to be on the command line and not in the configuration file, and the first
> line says it: `for ANYBODY`.

It also says when a request cannot be read (the server is answered so, and the connection goes on), and when one has a
*Message Extension*, which it does not understand (`--trace` shows its fields): if it is critical, the request is
refused, as KMIP says. It has at most 64 connections at once, and 16 from one address before their handshake ends.

## JSON

With `--json` it prints one document **in each line**, as things happen, and not one for all
([what is promised of it](../cli.md#json)). `from` is the address and the port of the other end.

| `event` | Shape |
|---|---|
| `listening` | `{"event", "address", "asks_for_certificate": bool}`: the first line |
| `connected` | `{"event", "from", "certificate": the subject of its certificate, or null}` |
| `put` | `{"event", "from", "id", "type", "function": "New"/"Replace", "replaces": an identifier or null, "file", "error"}`; `file` null and `error` why, if it was not kept |
| `notify` | `{"event", "from", "id", "attributes": [{"name", "value"}], "deleted": [names]}` |
| `query` | `{"event", "from"}` |
| `message_extension` | `{"event", "from", "operation", "vendor", "critical": bool}` |
| `unreadable` | `{"event", "from", "encoding": "ttlv"/"json"/"xml", "error"}` |
| `closed` | `{"event", "from", "error": why, or null if the other end just closed it}` |

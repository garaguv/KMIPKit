# The central server of policies, from the command line

From 1.6.0 on. A central server keeps the policies in one place and gives each program its own, when they
change ([how it works](../agility/central-server.md)). `kmipkit policy server` runs it, and the commands after
it are what its administrator does with its folders. The program
[`kmipkit-agility-server`](../agility/central-server.md#running-it) is the same server, with the same words.

They need no KMS: of the options of the connection, only the server uses some, as its own.

## `kmipkit policy server`

Runs until you stop it (Ctrl-C). It writes `listening on ADDRESS` on standard output, and its log on standard
error: each version published or left out, each connection and what each program answers. `KMIPKIT_LOG=debug`
says more, and `KMIPKIT_LOG=warn` less.

```text
$ kmipkit policy server --folder /etc/kmipkit/policies --cert server.pem --key server.key --ca clients-ca.pem
listening on 0.0.0.0:5696
```

Its certificate and what TLS it accepts are the options of any command, **given on the command line**. The
variables `KMIP_...` and the configuration file are not read: they have the certificate of a client.

| Option | |
|---|---|
| `--cert FILE`, `--key FILE` | The certificate of the server, with its chain after it, and its private key, in PEM. If the key is encrypted, `--key-passphrase-file` |
| `--pkcs12 FILE` | Both in one archive, in the place of those two, with `--pkcs12-password-file` |
| `--ca FILE` | Who signs the certificates of the programs. Required: a program with no certificate is not let in |
| `--minimum-tls-version`, `--cipher-list`, `--cipher-suites` | As in [the connection](../cli.md) |
| `--crl-file FILE` | The [revocation lists](../tls-recipes.md#revoked-certificates) of `--ca`: a program whose certificate is in one is not let in. Read again for each connection; while it cannot be used, nobody is let in |
| `--client-name NAME` | A name, a host or an address, that the certificate of a program has to be for, among its *Subject Alternative Names*: another is not let in. Given several times, one of them is enough. Default: any certificate of `--ca` is let in, and `clients.yaml` says what it gets |
| `--allow-common-name` | Look for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name* |
| `--timeout SECONDS` | The longest wait for a read, a write or the next request of a program. Default here: 10 |

`--server-name`, `--groups`, `--maximum-tls-version`, `--signature-algorithms` and `--insecure` are of a client,
and refused.

| Option | |
|---|---|
| `--folder FOLDER` | The policies, each a `.yaml` file, and [`clients.yaml`](../agility/clients-format.md), which says which program gets which. Required |
| `--clients FILE` | Which program gets which, if it is not the `clients.yaml` of the folder |
| `--state FOLDER` | [What the server keeps](../agility/central-server.md#what-the-server-keeps): its history and its status. It has to be able to write there. Default: `.state` in `--folder` |
| `--trusted FILE` | Publishes only the policies signed by this public key. May be given several times |
| `--address HOST:PORT` | Where it listens. Default: `0.0.0.0:5696` |
| `--every SECONDS` | How often it reads the folder. Default: 1 |
| `--ping SECONDS` | How often it asks each program whether it is there. Default: 10 |
| `--message-timeout SECONDS` | The longest for a whole message. Default: 120, or `--timeout` if it is longer |
| `--handshake-timeout SECONDS` | The longest for a whole TLS handshake. Default: 5 |
| `--handshakes NUMBER`, `--handshakes-per-address NUMBER` | The most handshakes at once, in all and from one address. Default: 64 and 8 |
| `--max-connections NUMBER` | The most connections open at once. Default: 2048 |
| `--max-connections-per-client NUMBER` | The most of them with one Common Name: the copies of a program that share a certificate are one client. Default: 256 |
| `--max-message-size BYTES` | The largest answer to a [`check`](#kmipkit-policy-server-check-file-) that is read. Default: 2097152, 2 MiB. Any other message has 64 KiB at most |
| `--max-message-items NUMBER` | The most items of a message of a program. Default: 16384 |

The default of an option is what it is without it: a zero is refused.

> [!WARNING]
> **Whoever writes in the folder changes the cryptography of every program that listens.** Sign the policies
> ([`policy sign`](policy.md#kmipkit-policy-sign-file-)) with a key that is on another machine, and give the
> server and the programs its public key.

## `kmipkit policy server validate`

Checks the folder as the server would publish it, without one that runs: each policy, `clients.yaml`, that
the policies it names exist, and that each set it gives goes together. With `--trusted`, the signatures too;
with `--state`, that no serial is lower than the one published last. It writes nothing. Exit status 3 when
there is a problem: for your CI, before you publish.

```text
$ kmipkit policy server validate --folder /etc/kmipkit/policies --trusted signing.pub
/etc/kmipkit/policies: valid
```

## `kmipkit policy server deprecate POLICY`

Writes a new version of the policy, with `deprecated: true` and its serial raised by one. The server publishes
it at its next read. A signed policy needs `--sign-with`, with the key that signed it. It asks first (`--yes` does not);
`--dry-run` says which file it would write, and writes nothing. If the file is an older version than the one published
last, as the server's journal says, it is refused: `--state` says where it is, if not in `.state` of `--folder`.

```text
$ kmipkit policy server deprecate payments --folder /etc/kmipkit/policies --sign-with signing.key --yes
/etc/kmipkit/policies/payments.yaml: a new version of payments, deprecated
```

> [!WARNING]
> **Every program that has the policy stops applying it.** What only it refused is let through until you
> restore it.

## `kmipkit policy server restore POLICY`

Writes a new version without the mark, its serial raised again: the rules and the recipes are those of
before. The same `--folder`, `--sign-with` and `--state`, and it does not ask.

## `kmipkit policy server status`

What the running server knows, from the `status.json` it writes in its state folder: its policies, where each
program stands with each one, and what is wrong. `--state FOLDER`, or `--folder FOLDER` if it is the one
in it. Exit status 3 when a program or a version was refused, the server has not written it for a minute, or
something else needs a person.

```text
$ kmipkit policy server status --folder /etc/kmipkit/policies
POLICIES
  payments  payments-716b700de44b0493  serial 2  in force  for 3 s

CLIENTS
  pay-01  line 1  connected 3 s  payments: applied
```

The words are explained in [the commands of the server](../agility/central-server.md#commands).

## `kmipkit policy server check FILE|-`

Has the running server ask its programs whether their KMSs can make the keys of a policy, before you publish
it ([what they answer](../agility/central-server.md#asking-what-the-kmss-can-do)). The policy is not
applied, and nothing is made. `--cn PATTERN` says which programs, by the Common Name of their certificate, `*`
being any text; `--wait SECONDS`, how long to wait for them (30 by default). It asks through the state folder,
so whoever runs it has to be able to write there. With `--trusted`, a policy that none of those keys signed is not asked
about.

Exit status 3 when a program does not answer, one says *no*, or no program is like the pattern.

```text
$ kmipkit policy server check next.yaml --cn 'pay-*' --folder /etc/kmipkit/policies
pay-01  connection 3
  main: a server that does not say what it is, KMIP 2.1, compared with no verified product
    dek  unknown  the server does not say it is a product that was verified
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `policy server` | `{"listening"}`, in one line, when it begins |
| `policy server validate` | `{"folder", "valid", "problems": ["...", ...]}`: each problem a text with its file |
| `policy server deprecate`, `policy server restore` | `{"policy", "deprecated", "file"}`: `deprecated` is what the policy is now, false after a `--dry-run` |
| `policy server status` | `{"policies": [{"name", "version", "serial", "state": "in force"/"deprecated", "since"}], "clients": [{"number", "identity", "cn", "line", "connected", "since", "policies": [{"policy", "state": "applied"/"deprecated"/"refused"/"kept"/"pending", "why"}]}], "problems": ["...", ...], "written", "trouble"}`; `since`, and `written`, when the server wrote it, in seconds since 1970; `why` is there only for `refused` and `kept` |
| `policy server check` | `{"answers": [{"cn", "connection", "outcome", "trouble"}], "trouble"}`: `outcome` is that of the crate's `CheckAnswer::to_json` |

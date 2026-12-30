# An external key store of AWS KMS

From 1.5.0 on. The services of AWS encrypt your data with keys of AWS KMS. With an *external key
store* (AWS calls it XKS), the root key is not in AWS: it is in your KMIP server, and AWS KMS asks
for each operation through a proxy that you run. If you stop answering, AWS KMS can open nothing more
that was encrypted with it.

AWS publishes [a sample of that proxy](https://github.com/aws-samples/aws-kms-xks-proxy/tree/c5dfc83e5976db02438fcea7e1c584c12389714d),
which speaks PKCS#11. With [the PKCS#11 module](pkcs11.md) of KMIPKit, it uses the keys of any KMIP
server.

```text
   AWS                      |  your network
                            |
 S3, EBS, RDS...            |
      |                     |
   AWS KMS ----- HTTPS, 443 ----> xks-proxy --------> KMIPKit's module -----> KMIP server
   encrypts     signed with |    (AWS's sample,       (PKCS#11, a file         (your KMS: the
   first, with  SigV4       |     a program)           the proxy loads)   TLS   AES-256 key)
   its own key              |                                             5696
```

AWS KMS encrypts first with a key of its own, and then asks you to encrypt the result. So the proxy
and your KMS never see your data, and AWS never sees your key.

If you want AWS to have a copy of a key that you made, and to depend on nobody after that, you want
[BYOK](byok.md) and not this.

> [!WARNING]
> **A destroyed key is the data lost for ever.** Nobody can get it back, AWS included. Before you
> use a key, have a backup of the KMIP server that you have restored once.

> [!WARNING]
> **While the proxy or the KMIP server is down, AWS cannot decrypt.** What needs the key stops with
> them. Your KMS becomes part of whatever you run in AWS.

> [!WARNING]
> **The proxy is a door from outside to your key server.** Whoever has its SigV4 credential can
> encrypt and decrypt with the keys it lists. Put it in a machine of its own, let only AWS in, and let it reach
> nothing but the KMIP server.

> **What was tried.** The proxy with AWS's
> [test client](https://github.com/aws-samples/aws-kms-xksproxy-test-client/tree/5982a4b0fb78536496c13088d7da43e1f09442a5):
> its 49 tests pass with the test server of this repository, with Eviden KMS (formerly Cosmian
> KMS) 5.31.0 and with the PQCToday laboratory server (KMIP 3.0). **It was not tried with AWS
> itself**: the project has no account there. AWS calls its proxy a sample. Whoever runs it answers
> for it: read it, keep its dependencies up to date, and watch it.

## What AWS takes

From [the pages of AWS](https://docs.aws.amazon.com/kms/latest/developerguide/keystore-external.html),
read on 2026-12-27.

| | |
|---|---|
| The key | AES of 256 bits, *Active*, that may encrypt and decrypt |
| Its identifier | Up to 128 letters, digits, `-`, `_` and `.`. It cannot be changed afterwards |
| Keys of AWS | One key of yours for each KMS key |
| Not available | Asymmetric keys, HMAC keys, imported material, automatic rotation, multi-Region keys |
| Time | 250 ms for each answer. AWS recommends 35 ms or less of network there and back |
| Load | AWS recommends that a proxy can take up to 1800 requests a second |

## Set it up

### 1. The key

The proxy finds a key by its label, which is the *Name* in KMIP. AWS knows it by the same text.

```sh
kmipkit key create --name aws-root-1 --length 256 --usage encrypt,decrypt --activate
kmipkit key list --name aws-root-1          # one, and only one
```

- **Use a name that only one key has.** If two have it, the proxy uses the one that the server gives
  first, and says nothing. That order may change, and what one key encrypted, the
  other does not decrypt. Not every server refuses a second key with the name of another.
- **Never rotate this key in the KMIP server.** *Re-key* gives the name to the new key, and what the old one
  encrypted no longer opens. Turn off any automatic rotation. To
  change it, make another key with another name, and a new KMS key in AWS with it.

### 2. The user of the KMIP server

Give the proxy a user, or a certificate, of its own, and only what it needs:

| It needs | It must not have |
|---|---|
| *Locate*, *Get Attributes*, *Encrypt*, *Decrypt*, on these keys, *Discover Versions*, and *Query* if [the check below](#watch-the-kmip-server-apart) is made as this user | *Get*, *Export*, *Revoke*, *Destroy*, *Create*, *Re-key*, or anything on other keys |

### 3. The module

[Install it](pkcs11.md#install), and write its configuration:

```yaml
# /etc/kmipkit/aws.yaml
servers:
  default:
    host: kms.example.com
    ca: /etc/kmipkit/ca.pem
    cert: /etc/kmipkit/aws-proxy.pem
    key: /etc/kmipkit/aws-proxy.key
    timeout: 1
    exchange-timeout: 2
    pool-wait: 1
    pool: 20
```

- **The time limits.** AWS waits 250 ms, and the module 30 seconds if nothing is said. The short ones do not make
  an answer arrive in time: they free the proxy from a server that does not answer. From 1.6.0 on, `find-timeout: 2`
  does it for one that goes on answering and never ends its list
  ([the time of a search](pkcs11.md#how-long-a-search-may-take)).
- **`pool`** is how many requests the KMIP server gets at once. The proxy works on as many as the machine has
  processors: the variable `TOKIO_WORKER_THREADS` of the proxy changes that. Give both about the same.
- **`remember-labels: 5`**, from 1.6.0 on, if the KMIP server is slow for what AWS asks. The proxy looks for
  the key by its name in every request; with this the module asks the server for it once every five seconds, which is
  [half the work](#how-fast-it-was). It is not above because it has a price: for those seconds, a key that was
  destroyed, or whose name was given to another, is still the one that is used
  ([read this first](pkcs11.md#a-program-that-looks-its-key-up-each-time)).

### 4. The proxy

From its repository, at the commit above and with Rust installed:

```sh
cd aws-kms-xks-proxy/xks-axum
cargo build --release
```

The repository has no `Cargo.lock`, so each build may take other versions of its dependencies. Keep the
one that your first build makes, and give `--locked` from then on.
[The one of our tests](../crates/kmipkit-pkcs11/tests/aws-xks/proxy.lock) is that of 2026-12-27.

Its configuration is a TOML file, which the variable `XKS_PROXY_SETTINGS_TOML` names. Start from
[AWS's](https://github.com/aws-samples/aws-kms-xks-proxy/blob/c5dfc83e5976db02438fcea7e1c584c12389714d/xks-axum/configuration/settings.toml),
and change these:

| Setting | Value |
|---|---|
| `[server]` `port` | 443, or that of your load balancer |
| `[server]` `port_http_ping` | A port for a health check without TLS, 80 if nothing is said. The same as `port` for not having it |
| `[server]` `region` | The region of AWS that will call |
| `[security]` `is_tls_enabled` | `true`, with `[tls]` `tls_cert_pem` and `tls_key_pem` |
| `[security]` `is_sigv4_auth_enabled` | `true`, always: it is all that tells AWS from anybody else |
| `[[external_key_stores]]` | One, without the two examples: `uri_path_prefix`, such as `/a-long-random-text`; `sigv4_access_key_id`, 20 to 30 characters of `A-Z2-7`; `sigv4_secret_access_key`, 43 to 64 characters; `xks_key_id_set = ["aws-root-1"]` |
| `[pkcs11]` `PKCS11_HSM_MODULE` | `/usr/local/lib/libkmipkit_pkcs11.so` |
| `[pkcs11]` `user_pin` | Any text, if the certificate is enough for the KMIP server. If not, see [the PIN](pkcs11.md#the-pin) |
| `[hsm_capabilities]` | Both `false` |
| `[tracing]` `level` | `INFO`. The reason of an error is only shown with `DEBUG` |

Make the credential at random, for this only, and let only the user of the proxy read the file:

```sh
LC_ALL=C tr -dc A-Z2-7 </dev/urandom | head -c 24; echo        # sigv4_access_key_id
LC_ALL=C tr -dc A-Za-z0-9 </dev/urandom | head -c 48; echo     # sigv4_secret_access_key
```

And start it:

```sh
KMIP_CONFIG=/etc/kmipkit/aws.yaml KMIPKIT_LOG=warn \
XKS_PROXY_SETTINGS_TOML=/etc/xks-proxy/settings.toml ./target/release/xks-proxy
```

It answers `/ping` even if the module is not well configured: an error there ends the program at the first request.
Do the next step before you call it done.

### 5. Try it without AWS

AWS's test client sends the same requests that AWS KMS sends, signed the same way. It needs `curl` 7.75 or later, `jq`,
`xxd` and `uuidgen`:

```sh
cd aws-kms-xksproxy-test-client
export XKS_PROXY_HOST=xks.example.com URI_PREFIX=a-long-random-text KEY_ID=aws-root-1
export SIGV4_ACCESS_KEY_ID=... SIGV4_SECRET_ACCESS_KEY=... REGION=us-east-1   # that of the proxy
./test-xks-proxy
```

Read its last line: it ends with status 0 even when a test fails.

To try everything on one machine with nothing of yours, a script of this repository starts a KMIP server
for tests, the proxy and the client, all on 127.0.0.1. It needs a clone of KMIPKit and those two of AWS:

```sh
crates/kmipkit-pkcs11/tests/aws-xks/run.sh ~/aws-kms-xks-proxy ~/aws-kms-xksproxy-test-client
```

With `KMIP_CONFIG` it uses your KMIP server instead. It makes four keys there, whose names begin with
`xks-test-`, and destroys them at the end.

### 6. With AWS

Not tried by us. By the pages of AWS
([requirements](https://docs.aws.amazon.com/kms/latest/developerguide/choose-xks-connectivity.html),
[steps](https://docs.aws.amazon.com/kms/latest/developerguide/create-xks-keystore.html), read on 2026-12-27) you need:

- a public name for the proxy, or a VPC endpoint service, which does not go through the Internet;
- a certificate for that name from
  [an authority that AWS takes](https://github.com/aws/aws-kms-xksproxy-api-spec/blob/f7604f6544ed398a3e5c5df2bc53a176d26dbbe5/TrustedCertificateAuthorities).
  One of your own authority does not work;
- port 443, with IPv4, and TLS 1.2 or 1.3;
- in AWS, the right to `kms:CreateCustomKeyStore`, `kms:ConnectCustomKeyStore`,
  `kms:DescribeCustomKeyStores` and `kms:CreateKey`.

```sh
aws kms create-custom-key-store --custom-key-store-name my-kmip \
  --custom-key-store-type EXTERNAL_KEY_STORE --xks-proxy-connectivity PUBLIC_ENDPOINT \
  --xks-proxy-uri-endpoint https://xks.example.com \
  --xks-proxy-uri-path /a-long-random-text/kms/xks/v1 \
  --xks-proxy-authentication-credential "AccessKeyId=$ID,RawSecretAccessKey=$SECRET"
aws kms connect-custom-key-store --custom-key-store-id cks-...
aws kms describe-custom-key-stores --custom-key-store-id cks-...    # until it says CONNECTED
aws kms create-key --origin EXTERNAL_KEY_STORE --custom-key-store-id cks-... --xks-key-id aws-root-1
```

[AWS's prices](https://aws.amazon.com/kms/pricing/), read the same day: 1 USD a month for each KMS key, also
those of an external key store, and the requests. It lists no other charge for the store.

## Run it

### Two credentials to rotate

| | How |
|---|---|
| The SigV4 credential, between AWS and the proxy | The proxy knows one for each path. Add a second `[[external_key_stores]]` with another path, another credential and the same keys, restart it, and give AWS both with `update-custom-key-store`. Then remove the first. Not tried with AWS |
| The certificate or the password, between the proxy and the KMIP server | Change the files and restart the proxy: the module reads them when it starts |

A new key also needs a line in the configuration of the proxy, and a restart. To go on answering meanwhile,
have two proxies behind a balancer and restart one at a time.

### Watch the KMIP server apart

**The proxy's health check says `ACTIVE` with the KMIP server down**: it asks the module, and the module does
not ask the server for that. AWS sees a healthy proxy that fails every request. Watch the server from the
machine of the proxy, with its configuration:

```sh
export KMIP_CONFIG=/etc/kmipkit/aws.yaml
kmipkit config check                                       # it answers, and the certificate is taken
kmipkit key list --name aws-root-1 --state active --json   # one key, and active
```

The first ends with an error if the server does not answer. In the second, count the keys: one.

### What happens when something fails

Tried with the test server of this repository and `timeout: 2`:

| | The proxy answers | Afterwards |
|---|---|---|
| The KMIP server is not there when the proxy starts | `InternalException` to each request | Works by itself once the server is there |
| It stops | `InternalException`, in milliseconds. With many requests at once, a few say `KeyNotFoundException`, which is not true | Works at the first request after it is back |
| It takes connections and does not answer | `InternalException` after 4 seconds, twice the `timeout`: the module tries again once | The same |
| The key is revoked | `InvalidKeyUsageException`, also to decrypt; the key's metadata still says `ENABLED` | A server may still let a revoked key decrypt |
| The key is destroyed | `KeyNotFoundException` | **The data is lost** |

In the last two the health check says `ACTIVE` as well. The log of the module
([`KMIPKIT_LOG=warn`](pkcs11.md#when-something-fails)) says what the KMIP server answered; that of the proxy does not.

## How fast it was

On one laptop, with other work on it, and with the proxy, the KMIP server and the clients all inside. **It
promises nothing of yours**: the network is missing, and it may be the greater part.

| With the test server of this repository, which only answers | Encrypt | Decrypt |
|---|---|---|
| One at a time, a hundred: typical, slowest | 1.3 ms, 1.7 ms | 1.6 ms, 2.0 ms |
| 20 clients at once, for four seconds | 4344 a second | 6551 a second |

- So the proxy and the module are not the limit: they went beyond the 1800 requests a second that AWS recommends.
- **The KMIP server is.** Two others, on that same laptop and with the settings they come with, took about 20 ms for one
  request, and 35 at worst: far from the 250 ms of AWS. With 20 clients they gave some hundreds a second, and some
  answer was over the 250 ms.
- Each request of AWS is two of KMIP: one *Locate*, to find the key by its name, and one *Encrypt* or *Decrypt*. If
  the server does not say how many objects it found (*Located Items*), there is one *Locate* more. An encrypt that AWS asks to be checked, as those of the 20 clients were, has one more *Decrypt*.
- With `remember-labels: 5` that *Locate* is almost gone: one in a run of 3641 requests of KMIP, where without it 2009 of
  4696 were. With the test server behind a delay of 8 ms for each answer, one encrypt at a time went from 21 ms to 10, and
  20 clients decrypting from 998 a second to 1948. Without the delay the difference is small: that server answers a
  *Locate* at once. AWS's 49 tests pass with it as well.

Measure your own before you count on it, above all if many services use one key.

## Who makes the random bytes

The proxy asks the module for the IV of each encryption: [the module's OpenSSL makes it](pkcs11.md#functions-and-mechanisms),
and not the KMIP server.

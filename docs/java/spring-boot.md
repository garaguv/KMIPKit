# Spring Boot

From 1.1.0 on, the starter `io.github.kmipkit:kmipkit-spring-boot-starter`
([`bindings/java-spring-boot`](../../bindings/java-spring-boot/README.md))
sets KMIPKit up in a Spring Boot application from `application.yml`:

- the [`ClientOptions`](settings.md) of the settings `kmipkit.*`, with the
  same names as the [command line](../cli.md), and their metadata, so that
  an IDE completes and explains them;
- a [`Pool`](concurrency.md) of connections, which connects at its first use
  and is closed with the context;
- an [`Envelope`](envelope.md) when `kmipkit.envelope.key` is set;
- the guard of a [crypto-agility](agility.md) policy when `kmipkit-agility`
  is on the class path;
- [metrics and spans](telemetry.md#spring-boot) of the calls and of the pool,
  with OpenTelemetry, when `kmipkit.telemetry` is `true` (from 1.2.0 on);
- a health indicator for Actuator;
- [secrets of the KMS](#secrets-from-the-kms) in any setting of the
  application (from 1.3.0 on).

Each bean is made only when the application has none of its own of that
type, and a `KmipKitOptionsCustomizer` bean changes the options in code. The
starter is thin: it uses the public API of the jar `kmipkit` and nothing else.

It is written for **Spring Boot 4.0 and later**, built and tested with 4.2,
and needs Java 22 or later, as the binding does. Spring Boot 3 is not
supported: its health classes are elsewhere.

## Install

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit-spring-boot-starter</artifactId>
  <version>1.6.1</version>
</dependency>
```

It brings the jar `kmipkit`, which carries the C library
([install](install.md)). For the policies, add
`io.github.kmipkit:kmipkit-agility` too; for the health indicator,
`spring-boot-starter-actuator`. Run the JVM with
`--enable-native-access=ALL-UNNAMED`, as every program of the binding.

From a clone of the repository, for what is not released yet:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
mvn -q -f bindings/java/pom.xml install -DskipTests
mvn -q -f bindings/java-agility/pom.xml install -DskipTests
mvn -q -f bindings/java-spring-boot/pom.xml install -DskipTests
```

## The smallest application

```yaml
# application.yml
kmipkit:
  host: kms.example.com
  ca: /etc/kmip/ca.pem
  cert: /etc/kmip/client.pem
  key: /etc/kmip/client.key
```

```java
@SpringBootApplication
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }

    @Bean
    CommandLineRunner versions(Pool pool) {
        return args -> {
            try (Client client = pool.acquire()) {
                System.out.println(ProtocolVersion.all(
                    client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions()));
            }
        };
    }
}
```

A connection taken from the pool goes back with `close()`. The example
application, [`examples/`](../../bindings/java-spring-boot/examples/src/main/java/example/application/KmipKitExample.java),
also seals and opens a word with the envelope. From the root of the
repository, after the commands above, against a server of yours:

```sh
mvn -f bindings/java-spring-boot/examples/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments="--kmipkit.host=localhost --kmipkit.ca=/etc/kmip/ca.pem --kmipkit.cert=/etc/kmip/client.pem --kmipkit.key=/etc/kmip/client.key --kmipkit.envelope.key=<id of an AES key>"
```

Give the paths of the PEM files whole: Maven runs the application in the folder
of its `pom.xml`. That `pom.xml` names the C library of Linux; on macOS and
Windows, add the path of the one just built, whole too:
`-Dkmipkit.library=/path/to/KMIPKit/target/debug/libkmipkit_c.dylib`, or
`kmipkit_c.dll`.

Spring reads each setting from the environment too: `KMIPKIT_HOST`,
`KMIPKIT_ENVELOPE_KEY`.

## Every setting

| Setting | Default | What it is |
|---|---|---|
| `kmipkit.host` | none: required | The server. |
| `kmipkit.port` | 5696, also over HTTPS, which Eviden KMS (formerly Cosmian KMS) has on 9998 | Its port. |
| `kmipkit.ca` | the system's | The CA certificates (PEM) the server is verified with. |
| `kmipkit.cert`, `kmipkit.key` | none | The client certificate and its key (PEM), together. |
| `kmipkit.key-passphrase` | none | The passphrase of the key, when it is encrypted. From 1.5.0 on. |
| `kmipkit.pkcs12`, `kmipkit.pkcs12-password` | none | The client certificate and its key in one PKCS#12 archive, instead of `cert` and `key`, and its password. From 1.5.0 on. |
| `kmipkit.server-name` | the host | The name the server's certificate is checked against. |
| `kmipkit.minimum-tls-version`, `kmipkit.maximum-tls-version` | 1.2; the newest there is | `1.2` or `1.3`: the oldest TLS accepted and the newest offered. From 1.5.0 on. |
| `kmipkit.cipher-list`, `kmipkit.cipher-suites` | OpenSSL's | The cipher suites of TLS 1.2 and those of TLS 1.3, separated by colons ([lists of a policy](../tls-recipes.md)). From 1.5.0 on. |
| `kmipkit.groups` | OpenSSL's | The key exchange groups, the first preferred. From 1.5.0 on. |
| `kmipkit.signature-algorithms` | OpenSSL's | The signature algorithms of the handshake. From 1.5.0 on. |
| `kmipkit.crl-file` | nothing is checked | The [revocation lists](../tls-recipes.md#revoked-certificates) (PEM) that the server's certificate and its chain are looked for in. Read again for each connection. From 1.5.0 on. |
| `kmipkit.require-subject-alt-name` | `false` | Look for the name of the server only in the *Subject Alternative Name* of its certificate, and not in its *Common Name* ([where](../tls-recipes.md#the-name-of-the-server)). From 1.6.0 on. |
| `kmipkit.disable-tls-session-reuse` | `false` | Make a whole TLS handshake for every connection, instead of offering the [TLS session](../tls-recipes.md#reusing-sessions) of an earlier one. From 1.6.0 on. |
| `kmipkit.kmip-version` | negotiated | `2.0`, `2.1` or `3.0`. |
| `kmipkit.profile` | standard KMIP | The server's [profile](../profiles.md), product and version: `Cosmian KMS 5.30.0`. |
| `kmipkit.profile-file` | none | A [profile file](../profiles/format.md) to load first; `kmipkit.profile` then names it. |
| `kmipkit.transport` | `ttlv-tls` | `ttlv-tls`, `ttlv-https`, `json-https` or `xml-https`. |
| `kmipkit.https-path` | `/kmip` | The path of the requests over HTTPS. From 1.5.0 on. |
| `kmipkit.timeout` | the library's, 30 seconds | How long each read and each write may take, and the whole TLS handshake; connecting too, unless `kmipkit.connect-timeout` is set: `10s`. It is not the limit of a whole request: that is `kmipkit.exchange-timeout`. |
| `kmipkit.connect-timeout` | `kmipkit.timeout` | The time connecting may take. |
| `kmipkit.exchange-timeout` | the library's, 120 seconds | The longest that a request and its whole answer may take; and, from 1.6.0 on, going through the objects that the KMS gives for the name of a [secret](#secrets-from-the-kms). From 1.5.0 on. |
| `kmipkit.connection` | `persistent` | `per-request`: a connection for each request, for a server that closes it after its answer. From 1.5.0 on. |
| `kmipkit.username`, `kmipkit.password` | none | A user name and password sent with every request, together. |
| `kmipkit.device-serial-number`, `kmipkit.device-password`, `kmipkit.device-identifier`, `kmipkit.network-identifier`, `kmipkit.machine-identifier`, `kmipkit.media-identifier` | none | A *Device* credential sent with every request, for a server that knows its clients by it. Any of its fields but the password sends it. From 1.5.0 on. |
| `kmipkit.pool.size` | 4 | The most connections at once. |
| `kmipkit.pool.wait` | 30 seconds without any coming back | The longest a thread waits for a connection when all are in use; then the call fails with the kind `POOL_TIMEOUT`. From 1.5.0 on. |
| `kmipkit.pool.connect-at-start` | `false` | Connect when the application starts, and fail the start if that fails. |
| `kmipkit.envelope.key` | none | The KMS key of the `Envelope` bean; without it there is none. |
| `kmipkit.envelope.accept` | none | Other KMS keys whose sealed data is opened too: the former keys. |
| `kmipkit.envelope.suite` | 1 | The [suite](../envelope.md#the-two-suites) of what is sealed: `2` is for programs that must use approved cryptography, and versions before 1.5.0 do not open it. |
| `kmipkit.envelope.index-keys` | none | The sealed keys, in base64, of the fingerprints that [find a row by an encrypted column](field-encryption.md#finding-a-row-by-its-value) (from 1.3.0 on): one, or two while it is being changed. They are of every column that `column-index-keys` does not name. |
| `kmipkit.envelope.column-index-keys` | none | The same of one column each, by its name between brackets: `kmipkit.envelope.column-index-keys[customers.iban]`. A key that is not of that column [is an error](field-encryption.md#where-the-keys-are). From 1.6.0 on. |
| `kmipkit.agility.policy` | none | A policy file applied to every request (with `kmipkit-agility`). |
| `kmipkit.agility.mode` | `enforce` | `enforce`, `warn` or `off`. |
| `kmipkit.telemetry` | `false` | `true`: [metrics and spans](telemetry.md#spring-boot) of every call and of the pool, with the OpenTelemetry API on the class path. From 1.2.0 on. |
| `kmipkit.health.timeout` | `5s` | The time the health check may take. |
| `management.health.kmipkit.enabled` | `true` | Spring's switch of the health indicator. |

Not to verify the server's certificate is only in code (`insecureSkipVerification`), on purpose: a property
of a test environment reaches production in a file or a variable, and then whoever answers gets your credentials
and your keys. For a server with a certificate of its own, name its authority in `kmipkit.ca`.

Any other setting of [`ClientOptions`](settings.md) is given in code:

```java
@Bean
KmipKitOptionsCustomizer tracing() {
    return options -> options.trace(event -> log.debug("{}", event));
}
```

An application that declares its own `ClientOptions`, `Pool` or `Envelope`
bean gets it instead of the starter's. Spring's SSL bundles are not read:
the files are given to the library as they are. The certificates and the key are read at the first connection and kept; with
`kmipkit.crl-file`, every file is read again for each connection.

A wrong setting of TLS fails the start, by its name: a file of `kmipkit.ca` or `kmipkit.crl-file` that cannot be read
or has something else, or a name in a list that OpenSSL does not have. One of the certificate or the key fails the
first connection, which is at the start with `kmipkit.pool.connect-at-start`. From 1.5.0 on.

## Secrets from the KMS

From 1.3.0 on. Any setting can take its value from the KMS, by the name of the
object or by its Unique Identifier:

```yaml
spring:
  datasource:
    url: jdbc:postgresql://db.example.com/app
    username: app
    password: ${kmip@name=database-password}
kmipkit:
  host: kms.example.com
  ca: /etc/kmip/ca.pem
  cert: /etc/kmip/client.pem
  key: /etc/kmip/client.key
```

It works wherever Spring resolves `${...}`: `application.yml` and its profiles,
environment variables (`SPRING_DATASOURCE_PASSWORD='${kmip@name=...}'`), the
command line, `@Value`. It does not in what says which files are read
(`spring.config.*`, `spring.profiles.*`), nor in `kmipkit.*`. What an object may
be, how it becomes text and how to change one:
[secrets in a program's configuration](../config-secrets.md).

| | |
|---|---|
| `${kmip@name=database-password}` | By *Name* |
| `${kmip@7f0c1c9e-...}` | By Unique Identifier |
| `${kmip-optional@name=smtp-password:}` | Optional: what follows the first `:` is the value when the KMS does not answer or has no such object. The log says it was left out |

Without `optional`, a secret that cannot be read stops the start, **also if the
setting has a default** (`${kmip@name=x:changeme}`). Write none there: `x:changeme` is
the name then, which goes to the KMS and into the errors, and it stops the start also if
there is an `x`.

A name with a colon works without `optional` only (`${kmip@name=app:database}`): in an
optional one, what follows the colon is the default.

**A secret is text, and never an expression of Spring.** One that has `#{` in it, which is
how such an expression starts, is given as it is to what is bound: `@ConfigurationProperties`
and the settings of Spring Boot itself, such as `spring.datasource.password`. Anywhere else
(`@Value`, `Environment.getProperty`) it is an error, from 1.6.0 on, that names the secret and
does not show its value. Bind it:

```java
@ConfigurationProperties("mail")
record Mail(String password) {}
```

> [!WARNING]
> Do not write a secret inside an expression of yours, nor right after a `#`:
> `@Value("#{'${kmip@name=tokens}'.split(',')}")`. Its text would be part of the
> expression, whatever it says. Take the secret whole, and split it in the code. Nor give one
> to a setting that a library evaluates as an expression.

**When it is read**: the first time something asks for the setting, with a
connection of its own to the KMS, before the pool of the starter exists. A
`KmipKitOptionsCustomizer`, or a `ClientOptions` bean, does not reach that
connection: it is made of `kmipkit.*` alone. The value is kept until the
application stops or is refreshed.

**To read them again** without a restart, the application needs Spring Cloud
(`spring-cloud-starter`), whose `/actuator/refresh` works as for any setting: the
beans of `@ConfigurationProperties` get the new value, and those of
`@RefreshScope` are made again. If one cannot be read, the refresh fails and all
stay as they were; if the KMS does not answer and every secret is optional, they stay
too, with a warning in the log and no failure. A reference that is only in the code, in an `@Value`, keeps
its value then, with a warning in the log. While they are read again, whoever asks for a setting gets the value
there was, without waiting. The `HikariDataSource` of Spring Boot is not refreshed (Spring
Cloud leaves it out): restart the application for a new password of the database.

**Actuator does not show them**: in `/env` and `/configprops` a setting with a
value of the KMS is `******`, also with `show-values: always`; so are a setting
whose text has a placeholder `${kmip@...}` or `${kmip-optional@...}`, the default
of an optional one, and the passwords of the connection (`kmipkit.password`,
`kmipkit.key-passphrase`, `kmipkit.pkcs12-password`, `kmipkit.device-password`),
which cannot come from the KMS.

## Health

With Actuator, the indicator `kmipkit` takes a connection of the pool and
asks the server a *Query* with the credential of this client. Up means that the KMS answered this client within
`kmipkit.health.timeout`:

| What the server answers | Health | Details |
|---|---|---|
| The *Query* | Up | `version`, the KMIP version this client speaks; `openssl`, that of the library; `fips`, whether [its FIPS module is in use](../fips.md#asking-the-library) |
| *Permission Denied* or *Operation Not Supported* | Up: it took the client | The same, and `query`, which of the two |
| Another error | Down | `error`: the reason, without the words of the server |
| Nothing in time, or no connection | Down | `error` |

Use it for readiness and not for liveness: restarting the application does not mend the KMS. Spring has it in
`/actuator/health`, and in the group `readiness` only if you include it
(`management.endpoint.health.group.readiness.include=readinessState,kmipkit`).

It never shows the password or a key. Off with
`management.health.kmipkit.enabled=false`. A check still waiting for the
server when the next one comes is not doubled: the next one waits for it.

## Envelope and agility

With `kmipkit.envelope.key`, inject `Envelope` and use it with a client of
the pool ([envelope encryption](envelope.md)); a change of the KMS key keeps
the former one in `kmipkit.envelope.accept` until everything is
[rewrapped](envelope.md).

With JPA on the class path, a column can be sealed on write and opened on
read with that envelope: [encrypted columns](field-encryption.md) (from
1.2.0 on).

With `kmipkit-agility` on the class path and `kmipkit.agility.policy` set,
the starter makes a `Guard` of that file and puts its request hook in the
options, so every request of the pool goes through the policy
([crypto-agility in Java](agility.md)). For a store or a central server of
policies, make the `Guard` bean yourself: the starter then uses it.

## Tokens signed by the KMS

An application that signs its own [tokens](../jwt.md) needs two beans: one that
reads the keys and signs, and the address of the JWK Set. The starter does not
bring them, since which keys and which tokens is the application's matter. The keys, from
the settings:

```java
@Bean
List<JwsKey> tokenKeys(Pool pool, @Value("${tokens.public-keys}") List<String> published) {
    try (Client client = pool.acquire()) {
        return published.stream().map(id -> JwsKey.read(client, id)).toList();
    }
}
```

And their address:

```java
@RestController
static class Jwks {
    private final String jwks;

    Jwks(List<JwsKey> tokenKeys) {
        jwks = JwsKey.jwkSet(tokenKeys);
    }

    @GetMapping(path = "/.well-known/jwks.json", produces = "application/jwk-set+json")
    ResponseEntity<String> jwks() {
        // Less than the time a new key is published before it signs.
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofMinutes(10)).cachePublic()).body(jwks);
    }
}
```

If the application has Spring Security, let that address through without a user. The
whole of it, with the signer of Nimbus JOSE + JWT (the library Spring Security
uses), is
[`TokensExample.java`](../../bindings/java-spring-boot/examples/src/main/java/example/tokens/TokensExample.java).
The change of a key is a change of two settings,
[one step at a time](../jwt.md#changing-the-key). Another Spring application verifies
the tokens as those of any issuer, with
`spring.security.oauth2.resourceserver.jwt.jwk-set-uri`.

## Tests of your application

The beans can be replaced as in any Spring test. To run against a server in
a test, give the settings in the test's properties; to run without one, give
a `Pool` bean of your own, or leave `kmipkit.pool.connect-at-start` off: the
starter connects nothing until a connection is taken. The starter's own
tests use `ApplicationContextRunner` against the repository's test server
([`bindings/java-spring-boot/src/test`](../../bindings/java-spring-boot/src/test/java/io/github/kmipkit/spring/KmipKitAutoConfigurationTest.java)).

## What can go wrong

| What you see | Why |
|---|---|
| The start fails with `kmipkit.host: not set` (or another setting) | That setting is missing or wrong: the message names it and says why. |
| `kmipkit.pool.connect-at-start: cannot connect to ...` | The server cannot be reached, or the TLS settings are wrong, and you asked to know at the start. |
| `UnsatisfiedLinkError` at the first use | No C library: a jar before 1.1.0, or `-Dkmipkit.library.path` pointing nowhere ([install](install.md)). |
| `kmip@name=...: the KMS has no such object, or shows none to this client` | No object has that name, it was destroyed, or the certificate of `kmipkit.cert` may not see it. |
| `kmip@name=...: could not connect to ...` | The KMS does not answer, and that secret is not `kmip-optional@`. |
| `kmip-optional@...: it could not be read, and has no default` | An optional secret that is not there, in a setting without a default: end it with `:`. |
| No `Envelope` bean | `kmipkit.envelope.key` is not set. |
| No `Guard` bean | `kmipkit-agility` is not on the class path, or `kmipkit.agility.policy` is not set. |
| `kmipkit.telemetry: true` measures nothing | `io.opentelemetry:opentelemetry-api` is not on the class path; the application has no `OpenTelemetry` bean and no global one; the application's own `ClientOptions` bean, or a customizer that sets a trace, replaced it. |
| Health down: `the server refused who the client is` | The server does not take the certificate, the user name, the password or the device of the settings. |
| Health down: `no answer in PT5S` | The server is slow or does not answer; the pool may also be busy (`kmipkit.pool.size`). |

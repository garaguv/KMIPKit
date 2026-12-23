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
- a health indicator for Actuator.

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
  <version>1.2.0</version>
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
            try (Client client = pool.get()) {
                System.out.println(ProtocolVersion.all(
                    client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions()));
            }
        };
    }
}
```

A connection taken from the pool goes back with `close()`. The example
application, [`examples/`](../../bindings/java-spring-boot/examples/src/main/java/example/KmipKitExample.java),
also seals and opens a word with the envelope. From the root of the
repository, after the commands above, against a server of yours:

```sh
mvn -f bindings/java-spring-boot/examples/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments="--kmipkit.host=localhost --kmipkit.ca=ca.pem --kmipkit.cert=client.pem --kmipkit.key=client.key --kmipkit.envelope.key=<id of an AES key>"
```

Spring reads each setting from the environment too: `KMIPKIT_HOST`,
`KMIPKIT_ENVELOPE_KEY`.

## Every setting

| Setting | Default | What it is |
|---|---|---|
| `kmipkit.host` | none: required | The server. |
| `kmipkit.port` | 5696, or 9998 over HTTPS | Its port. |
| `kmipkit.ca` | the system's | The CA certificates (PEM) the server is verified with. |
| `kmipkit.cert`, `kmipkit.key` | none | The client certificate and its key (PEM), together. |
| `kmipkit.server-name` | the host | The name the server's certificate is checked against. |
| `kmipkit.kmip-version` | negotiated | `2.0`, `2.1` or `3.0`. |
| `kmipkit.profile` | standard KMIP | The server's [profile](../profiles.md), product and version: `Cosmian KMS 5.30.0`. |
| `kmipkit.profile-file` | none | A [profile file](../profiles/format.md) to load first; `kmipkit.profile` then names it. |
| `kmipkit.transport` | `ttlv-tls` | `ttlv-tls`, `ttlv-https`, `json-https` or `xml-https`. |
| `kmipkit.timeout` | the library's | The time a request may take, connecting included: `10s`. |
| `kmipkit.connect-timeout` | the library's | The time connecting may take. |
| `kmipkit.username`, `kmipkit.password` | none | A user name and password sent with every request, together. |
| `kmipkit.pool.size` | 4 | The most connections at once. |
| `kmipkit.pool.connect-at-start` | `false` | Connect when the application starts, and fail the start if that fails. |
| `kmipkit.envelope.key` | none | The KMS key of the `Envelope` bean; without it there is none. |
| `kmipkit.envelope.accept` | none | Other KMS keys whose sealed data is opened too: the former keys. |
| `kmipkit.envelope.index-keys` | none | The sealed keys, in base64, of the fingerprints that [find a row by an encrypted column](field-encryption.md#finding-a-row-by-its-value) (from 1.3.0 on): one, or two while it is being changed. |
| `kmipkit.agility.policy` | none | A policy file applied to every request (with `kmipkit-agility`). |
| `kmipkit.agility.mode` | `enforce` | `enforce`, `warn` or `off`. |
| `kmipkit.telemetry` | `false` | `true`: [metrics and spans](telemetry.md#spring-boot) of every call and of the pool, with the OpenTelemetry API on the class path. From 1.2.0 on. |
| `kmipkit.health.timeout` | `5s` | The time the health check may take. |
| `management.health.kmipkit.enabled` | `true` | Spring's switch of the health indicator. |

Any other setting of [`ClientOptions`](settings.md) is given in code:

```java
@Bean
KmipKitOptionsCustomizer tracing() {
    return options -> options.trace(event -> log.debug("{}", event));
}
```

An application that declares its own `ClientOptions`, `Pool` or `Envelope`
bean gets it instead of the starter's. Spring's SSL bundles are not read:
the files are given to the library as they are.

## Health

With Actuator, the indicator `kmipkit` takes a connection of the pool and
asks the server a Discover Versions. Up, with the versions as its detail,
when the answer comes within `kmipkit.health.timeout`; down otherwise, with
the error as its detail. It never shows the password or a key. Off with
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
| No `Envelope` bean | `kmipkit.envelope.key` is not set. |
| No `Guard` bean | `kmipkit-agility` is not on the class path, or `kmipkit.agility.policy` is not set. |
| `kmipkit.telemetry: true` measures nothing | `io.opentelemetry:opentelemetry-api` is not on the class path; the application has no `OpenTelemetry` bean and no global one; the application's own `ClientOptions` bean, or a customizer that sets a trace, replaced it. |
| Health down: `no answer in PT5S` | The server is slow or does not answer; the pool may also be busy (`kmipkit.pool.size`). |

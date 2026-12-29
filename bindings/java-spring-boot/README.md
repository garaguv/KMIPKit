# kmipkit-spring-boot-starter

KMIPKit in [Spring Boot](https://spring.io/projects/spring-boot) 4.0 and
later: `kmipkit.*` in `application.yml`, a `Pool` of connections ready to
inject, the [envelope](../../docs/envelope.md),
[encrypted columns](../../docs/java/field-encryption.md) with JPA (from 1.2.0 on), the policies of
[crypto-agility](../../docs/agility.md), a health indicator for Actuator, and
[secrets of the KMS](../../docs/java/spring-boot.md#secrets-from-the-kms) in any setting (from 1.3.0 on).
Maven coordinates `io.github.kmipkit:kmipkit-spring-boot-starter`, package
`io.github.kmipkit.spring`. It is thin: everything goes through the public
API of the core's jar ([`bindings/java`](../java/README.md)).

```yaml
kmipkit:
  host: kms.example.com
  ca: /etc/kmip/ca.pem
  cert: /etc/kmip/client.pem
  key: /etc/kmip/client.key
```

From a clone of the repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
mvn -q -f bindings/java/pom.xml install -DskipTests
mvn -q -f bindings/java-agility/pom.xml install -DskipTests
mvn -f bindings/java-spring-boot/pom.xml install
```

The guide: [Spring Boot](../../docs/java/spring-boot.md). The example
application: [`examples/`](examples/src/main/java/example/application/KmipKitExample.java).
The changes: [CHANGELOG.md](CHANGELOG.md). Licence: Apache-2.0.

# Java Usage Guide & Spring Boot

## Connecting, pools & async

`Client` is `AutoCloseable` (use `try-with-resources`). For multi-threaded services, use `Pool` (blocking) or `AsyncPool` (`CompletableFuture`):

```java
ClientOptions options = ClientOptions.builder("kms.example.com")
    .caFile("ca.pem")
    .identityFiles("client.pem", "client.key")
    .profile(Profile.find("Cosmian KMS", "5.30.0"))
    .timeout(Duration.ofSeconds(15))
    .build();

try (Pool pool = Pool.create(options, 8)) {
    try (Client client = pool.get()) {
        client.ping().send();
    }
}

try (AsyncPool asyncPool = AsyncPool.create(options, 8)) {
    CreateResponse created = asyncPool.createAesKey(256).name("async-key").send().join();
}
```

## Batches & errors

```java
Batch batch = client.batch();
Batch.Receipt<CreateResponse> created = batch.add(client.createAesKey(256).name("temp").request());
Batch.Receipt<GetResponse> got = batch.add(client.get(Id.placeholder()).request());
Batch.Results results = batch.send();
Id id = results.get(created).uniqueIdentifier();
```

Errors throw `KmipException` (`KmipServerException` when the server refused). Check `e.status()`, `e.origin()`, and `e.hint()`:

```java
try {
    client.get(Id.of("missing")).send();
} catch (KmipServerException e) {
    System.err.println("KMS refused (" + e.reason() + "): " + e.getMessage());
} catch (KmipException e) {
    System.err.println("Error [" + e.status() + "]: " + e.getMessage());
    e.hint().ifPresent(h -> System.err.println("Hint: " + h));
}
```

## Spring Boot integration

Add `io.github.kmipkit:kmipkit-spring-boot-starter` (**Spring Boot 4.0+**, Java 22+):

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit-spring-boot-starter</artifactId>
  <version>1.6.0</version>
</dependency>
```

Configure `application.yml`:

```yaml
kmipkit:
  host: kms.example.com
  ca: /etc/kmip/ca.pem
  cert: /etc/kmip/client.pem
  key: /etc/kmip/client.key
  pool-size: 8
  envelope:
    key: my-kms-key-id
```

The starter auto-configures:
- `ClientOptions` and a managed `Pool` bean
- `Envelope` bean (when `kmipkit.envelope.key` is set)
- Spring Boot Actuator health indicator (including OpenSSL & FIPS status)
- Optional OpenTelemetry metrics/tracing (`kmipkit.telemetry: true`)
- Loading KMS secrets directly into Spring properties (`kmip:secret-name`)
- **JPA encrypted columns** (`AttributeConverter` for `String` and `byte[]`, also usable outside Spring)

## References

- **Javadoc**: Published alongside every release on [Maven Central](https://repo1.maven.org/maven2/io/github/kmipkit/kmipkit/) (attached automatically by IntelliJ / Eclipse / VS Code).
- **Crypto-agility artifact**: `io.github.kmipkit:kmipkit-agility`
- **Runnable examples**: [`bindings/java/examples/`](../../../bindings/java/examples/README.md) · [`bindings/java-spring-boot/examples/`](../../../bindings/java-spring-boot/examples/pom.xml)

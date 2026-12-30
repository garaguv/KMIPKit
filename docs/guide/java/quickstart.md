# Java Quickstart

The Java binding (`io.github.kmipkit:kmipkit`) calls `kmipkit_c` via the **Java 22 Foreign Function & Memory API** (`java.lang.foreign`) — no JNI, no extra runtime dependencies (`java.base` only), and works from Java, Kotlin, and Scala.

The Maven Central JAR bundles `kmipkit_c` for Linux (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`).

## Install

Requires **Java 22+** (64-bit):

**Maven:**

```xml
<dependency>
  <groupId>io.github.kmipkit</groupId>
  <artifactId>kmipkit</artifactId>
  <version>1.6.0</version>
</dependency>
```

**Gradle:**

```kotlin
implementation("io.github.kmipkit:kmipkit:1.6.0")
```

Run the JVM with native access enabled:

```bash
java --enable-native-access=ALL-UNNAMED -cp ... your.Main
```

## First request

```java
import io.github.kmipkit.*;
import io.github.kmipkit.spec.*;

ClientOptions options = ClientOptions.builder("kms.example.com")
    .caFile("ca.pem")
    .identityFiles("client.pem", "client.key")
    .build();

try (Client client = Client.connect(options)) {
    Id key = client.createAesKey(256)
        .name("payments")
        .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .send()
        .uniqueIdentifier();

    client.activate(key).send(); // newly created keys start Pre-Active

    Item gcm = new CryptographicParameters()
        .blockCipherMode(BlockCipherMode.GCM)
        .ivLength(96)
        .tagLength(16)
        .randomIv(true)
        .item();

    EncryptResponse encrypted = client.encrypt(key, data).parameters(gcm).send();
}
```

## Try it locally without a KMIP server

From a clone of the repository:

```bash
# Terminal 1
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs

# Terminal 2
cargo build -p kmipkit-ffi
mvn -q -f bindings/java/pom.xml compile
KMIP_PORT=<tls-port> KMIP_CA=/tmp/kmipkit-certs/ca.pem \
  KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key \
  java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
  -cp bindings/java/target/classes bindings/java/examples/Quickstart.java
```

**Next:** [Java Usage Guide & Spring Boot](guide.md) · [Runnable examples](../../../bindings/java/examples/README.md)

# A key of the KMS as a PrivateKey, in Java

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key and the provider

A `SigningKey` is a pair of the KMS. Its `privateKey()` is a `java.security.PrivateKey`
without material (`getEncoded()` is `null`), and `KmipProvider` is the provider of
the JCA that signs with it. Register it once:

```java
import io.github.kmipkit.KmipProvider;
import io.github.kmipkit.Pool;
import io.github.kmipkit.SigningKey;
import java.security.Security;
import java.security.Signature;

class Signs {
    static byte[] sign(Pool pool, byte[] message) throws java.security.GeneralSecurityException {
        Security.addProvider(new KmipProvider()); // once, when the program starts
        SigningKey key = SigningKey.read(pool, "the-private-key-id", "the-public-key-id");

        Signature signer = Signature.getInstance("SHA256withRSA"); // without naming a provider
        signer.initSign(key.privateKey());
        signer.update(message);
        return signer.sign();
    }
}
```

`addProvider` puts it last, which is its place: Java gives each key to the first
provider that takes it, and those of the JDK do not take this one. It takes no other
key, so nothing else changes in the program.

| `Signature` | Key |
|---|---|
| `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA` | RSA |
| `RSASSA-PSS`, with a `PSSParameterSpec` whose salt is as long as the hash and whose mask uses the same hash | RSA |
| `SHA256withRSAandMGF1` and those of 384 and 512, as Bouncy Castle calls PSS | RSA |
| `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA` | EC |
| `Ed25519`, `EdDSA` | Ed25519 |

With `RSASSA-PSS`, call `initSign` before `setParameter`: until it has a key, Java does
not know which provider it is for.

## TLS

`keyManager` is what `SSLContext` takes, for a server or for a client with a
certificate. Give it the certificate of the key, and those of its authorities up to the
root:

```java
import io.github.kmipkit.SigningKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;

class Serves {
    static SSLContext context(SigningKey key, X509Certificate... chain)
        throws java.security.GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] {key.keyManager(chain)}, null, null);
        return context;
    }
}
```

The `KmipProvider` must be registered: TLS asks the JCA for the signature. That context
is what Tomcat, Jetty, Netty (with the provider `JDK` and not `OPENSSL`) and `HttpClient`
take.

**A `KeyStore` file cannot have it**: there is nothing to write in it. A program that only
takes a `KeyStore` in its configuration can use the provider of PKCS#11 of the JDK,
`SunPKCS11`, with the PKCS#11 module of KMIPKit.

## Certificates

Java has no public class to make them. [Bouncy Castle](https://www.bouncycastle.org/) does,
and takes the key as any other:
`new JcaContentSignerBuilder("SHA256withECDSA").build(key.privateKey())`.
[The example](../../bindings/java/examples/TlsKeyExample.java) makes a certificate with it
and serves TLS.

## Errors

A `SignatureException` whose cause is the `KmipException`, which says the
[kind](errors.md). In TLS, the `SSLException` of the handshake has it among its causes.

There is no `Cipher`: the JDK of Oracle loads one only from a provider signed by a
certificate of theirs. To decrypt, use [*Decrypt*](operations/decrypt.md).

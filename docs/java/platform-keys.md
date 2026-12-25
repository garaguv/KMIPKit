# A key of the KMS as a PrivateKey, in Java

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key and the provider

A `KmipKey` is a pair of the KMS. Its `privateKey()` is a `java.security.PrivateKey`
without material (`getEncoded()` is `null`), and `KmipProvider` is the provider of
the JCA that signs, and decrypts, with it. `privateKeyId()` is the identifier of the private key, and
`publicKey()` the `java.security.PublicKey` of the pair. Register the provider once:

```java
import io.github.kmipkit.KmipProvider;
import io.github.kmipkit.Pool;
import io.github.kmipkit.KmipKey;
import java.security.Security;
import java.security.Signature;

class Signs {
    static byte[] sign(Pool pool, byte[] message) throws java.security.GeneralSecurityException {
        Security.addProvider(new KmipProvider()); // once, when the program starts
        KmipKey key = KmipKey.read(pool, "the-private-key-id", "the-public-key-id");

        Signature signer = Signature.getInstance("SHA256withRSA"); // without naming a provider
        signer.initSign(key.privateKey());
        signer.update(message);
        return signer.sign();
    }
}
```

`addProvider` puts it last, which is its place: Java gives each key to the first
provider that takes it, and those of the JDK do not take this one. It takes no other
key, so nothing else changes in the program. Its name is `KMIPKit`. It does not verify:
use the public key with the provider of the JDK.

| `Signature` | Key |
|---|---|
| `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA` | RSA |
| `RSASSA-PSS`, with a `PSSParameterSpec` whose salt is as long as the hash and whose mask uses the same hash | RSA |
| `SHA256withRSAandMGF1` and those of 384 and 512, as Bouncy Castle calls PSS | RSA |
| `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA`; with `inP1363Format` after the name, R and S instead of DER | EC |
| `Ed25519`, `EdDSA` | Ed25519 |
| `NONEwithECDSA`, `NONEwithECDSAinP1363Format`: of a digest | EC |
| `NONEwithRSA`: of a `DigestInfo` | RSA |
| `NONEwithRSAandMGF1`, with a `PSSParameterSpec`: of a digest | RSA |

**The `NONEwith...` are for who has only the digest**, of SHA-256, SHA-384 or SHA-512. The
length of the digest says which one to `NONEwithECDSA`. `NONEwithRSA` takes what PKCS#1
pads, as that of the JDK: the `DigestInfo`, which is the digest with the name of its hash.
When you can choose, use the others: the KMS hashes the message, and
[some servers](../platform-keys.md#who-hashes) do not sign a digest well. A message of more
than 1 MiB is hashed in the program and sent as a digest too.

With `RSASSA-PSS` and `NONEwithRSAandMGF1`, call `initSign` before `setParameter`: until it
has a key, Java does not know which provider it is for.

## Decrypting

An RSA key also decrypts, from 1.4.0 on, with [OAEP only](../platform-keys.md#decrypting). The same
`Cipher` that encrypts with the public key, in the JDK, decrypts with the key of the KMS:

```java
import io.github.kmipkit.KmipKey;
import java.security.GeneralSecurityException;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

class Decrypts {
    static final OAEPParameterSpec SHA256 =
        new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    static byte[] decrypt(KmipKey key, byte[] ciphertext) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key.privateKey(), SHA256);
        return cipher.doFinal(ciphertext);
    }

    static byte[] withoutACipher(KmipKey key, byte[] ciphertext) throws GeneralSecurityException {
        return key.decrypt(ciphertext, SHA256);
    }
}
```

- The names are `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, those with `SHA-1`, `SHA-384` and `SHA-512`,
  and `RSA/ECB/OAEPPadding`, which is SHA-1. **Without parameters the mask has SHA-1**, whatever
  the name says, as in the JDK; most other libraries use one hash for both, so give the parameters.
- `Cipher.UNWRAP_MODE` gives a `SecretKey`, and no other kind of key.
- **The JDK of Oracle loads a `Cipher` only from a provider that they have signed**, and that of
  KMIPKit is not. There, call `key.decrypt`. OpenJDK (Temurin, Corretto, the packages of the
  distributions...) has no such limit.

## TLS

`keyManager` is what `SSLContext` takes, for a server or for a client with a
certificate. Give it the certificate of the key, and those of its authorities up to the
root; if the first is not of this key, or there is none, it throws an
`IllegalArgumentException`:

```java
import io.github.kmipkit.KmipKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;

class Serves {
    static SSLContext context(KmipKey key, X509Certificate... chain)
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
[kind](errors.md); if the pool is closed, its cause is an `IllegalStateException`. In TLS, the `SSLException` of the handshake has it among its causes.

A `Cipher` throws a `BadPaddingException` with the same causes, also when it is not the padding what
failed, or an `InvalidKeyException` when it unwraps. `KmipKey.decrypt` throws the `KmipException`
itself. Parameters that are not of OAEP with those hashes are an `InvalidAlgorithmParameterException`.

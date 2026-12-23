import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.KmipProvider;
import io.github.kmipkit.Pool;
import io.github.kmipkit.KmipKey;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.RecommendedCurve;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.concurrent.CompletableFuture;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * A TLS server whose private key never leaves the KMS: {@code SSLContext} asks
 * for the signature of each handshake, and the KMS makes it.
 *
 * <p>The certificate is made with Bouncy Castle ({@code
 * org.bouncycastle:bcpkix-jdk18on} on the class path), because Java has no
 * public class for that, and is signed with the same key. The client that connects
 * knows nothing of the KMS. From 1.3.0 on.
 */
public final class TlsKeyExample {
    private TlsKeyExample() {}

    /** A certificate of {@code key} for localhost, signed by itself. A real program asks its authority for one. */
    private static X509Certificate certificate(KmipKey key) throws Exception {
        X500Name name = new X500Name("CN=localhost");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
            Date.from(now.minus(1, ChronoUnit.HOURS)), Date.from(now.plus(1, ChronoUnit.DAYS)), name, key.publicKey());
        builder.addExtension(Extension.subjectAlternativeName, false,
            new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
        return new JcaX509CertificateConverter().getCertificate(
            builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(key.privateKey())));
    }

    /** The server: it answers one connection. */
    private static void serve(SSLServerSocket listener) {
        try (SSLSocket connection = (SSLSocket) listener.accept()) {
            connection.getOutputStream().write("hello, signed by the KMS".getBytes(StandardCharsets.UTF_8));
        } catch (IOException error) {
            System.err.println("the server: " + error);
        }
    }

    /** A client that trusts the certificate, and what the server says to it. */
    private static String ask(int port, X509Certificate trusted) throws Exception {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("server", trusted);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("localhost", port)) {
            var parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            String said = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return socket.getSession().getProtocol() + ", and the server says: " + said;
        }
    }

    private static void example(Pool pool, String privateKey, String publicKey) throws Exception {
        Security.addProvider(new KmipProvider()); // once, when the program starts
        KmipKey key = KmipKey.read(pool, privateKey, publicKey);
        X509Certificate certificate = certificate(key);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] {key.keyManager(certificate)}, null, null);
        try (SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName("localhost"))) {
            CompletableFuture<Void> server = CompletableFuture.runAsync(() -> serve(listener));
            System.out.println(ask(listener.getLocalPort(), certificate));
            server.join();
        }
    }

    /** Runs the example. */
    public static void main(String[] args) {
        System.exit(Common.run(client -> {
            // A real program has the identifiers of its key in its settings.
            CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.EC, 256)
                .attribute(Structures.cryptographicDomainParameters(RecommendedCurve.P_256, 0))
                .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY).send();
            String privateKey = pair.privateKeyUniqueIdentifier().text();
            String publicKey = pair.publicKeyUniqueIdentifier().text();
            try (Pool pool = Pool.open(Common.options(), 4)) {
                client.activate(privateKey).send();
                example(pool, privateKey, publicKey);
            } catch (RuntimeException error) {
                throw error;
            } catch (Exception error) {
                throw new IllegalStateException(error);
            } finally {
                Common.retire(client, privateKey);
                Common.retire(client, publicKey);
            }
        }));
    }
}

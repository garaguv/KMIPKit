import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.JwsKey;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.RecommendedCurve;
import java.text.ParseException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Set;

/**
 * JSON Web Tokens signed with a private key that never leaves the KMS, and the
 * JWK Set with which others verify them, through the change of the key.
 *
 * <p>The tokens are of Nimbus JOSE + JWT ({@code com.nimbusds:nimbus-jose-jwt}
 * on the class path), whose signer is {@link KmsSigner}. docs/jwt.md says how
 * long to wait at each step of the change. From 1.3.0 on.
 */
public final class JwtExample {
    private JwtExample() {}

    /** What was made, the last first, to remove it at the end whatever happens. */
    private static final Deque<String> MADE = new ArrayDeque<>();

    // [signer]
    /** Signs the tokens of Nimbus with a private key of the KMS: one <em>Sign</em> for each. */
    record KmsSigner(Client client, String privateKey, JwsKey key) implements JWSSigner {
        @Override
        public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
            if (!supportedJWSAlgorithms().contains(header.getAlgorithm())) {
                throw new JOSEException("the key signs with " + key.algorithm());
            }
            try {
                return Base64URL.encode(key.sign(client, privateKey, signingInput));
            } catch (KmipException error) {
                throw new JOSEException(error.getMessage(), error);
            }
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(JWSAlgorithm.parse(key.algorithm()));
        }

        @Override
        public JCAContext getJCAContext() {
            return new JCAContext();
        }
    }
    // [/signer]

    /** A new P-256 pair. A real program has the identifiers of its keys in its settings. */
    static KmsSigner newSigner(Client client) {
        CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.EC, 256)
            .attribute(Structures.cryptographicDomainParameters(RecommendedCurve.P_256, 0))
            .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY).send();
        String privateKey = pair.privateKeyUniqueIdentifier().text();
        String publicKey = pair.publicKeyUniqueIdentifier().text();
        MADE.push(privateKey);
        MADE.push(publicKey);
        client.activate(privateKey).send();
        return new KmsSigner(client, privateKey, JwsKey.read(client, publicKey));
    }

    static String token(KmsSigner signer, String subject) throws JOSEException {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.parse(signer.key().algorithm()))
            .type(JOSEObjectType.JWT).keyID(signer.key().kid()).build();
        SignedJWT token = new SignedJWT(header, new JWTClaimsSet.Builder().subject(subject).build());
        token.sign(signer);
        return token.serialize();
    }

    /**
     * A receiver of tokens: it has read {@code jwks} from the program that
     * signs them, and takes only ES256 and the keys that are there.
     */
    static String receive(String jwks, String token) throws JOSEException, ParseException {
        DefaultJWTProcessor<?> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
            JWSAlgorithm.ES256, new ImmutableJWKSet<>(JWKSet.parse(jwks))));
        try {
            return processor.process(token, null).getSubject();
        } catch (BadJOSEException refused) {
            return "refused";
        }
    }

    static void example(Client client) throws JOSEException, ParseException {
        KmsSigner current = newSigner(client);
        // What the program answers at /.well-known/jwks.json.
        String jwks = JwsKey.jwkSet(List.of(current.key()));
        System.out.println("signs with " + current.key().algorithm());

        String token = token(current, "ana");
        System.out.println("the receiver reads: " + receive(jwks, token));
        String[] parts = token.split("\\.");
        String forged = parts[0] + "." + Base64URL.encode("{\"sub\":\"eva\"}") + "." + parts[2];
        System.out.println("an altered token: " + receive(jwks, forged));

        // Another key: first it is published, and it does not sign until every
        // receiver has read the set again.
        KmsSigner next = newSigner(client);
        jwks = JwsKey.jwkSet(List.of(current.key(), next.key()));
        System.out.println("both are published: " + receive(jwks, token));
        // Then it signs, and the old key stays there until its last token expires.
        System.out.println("the new key signs: " + receive(jwks, token(next, "luis")));
        jwks = JwsKey.jwkSet(List.of(next.key()));
        System.out.println("without the old key, its token: " + receive(jwks, token));
    }

    /** Runs the example. */
    public static void main(String[] arguments) {
        System.exit(Common.run(client -> {
            try {
                example(client);
            } catch (JOSEException | ParseException error) {
                throw new IllegalStateException(error);
            } finally {
                MADE.forEach(id -> Common.retire(client, id));
            }
        }));
    }
}

package example.tokens;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.github.kmipkit.Client;
import io.github.kmipkit.JwsKey;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tokens signed with a key that never leaves the KMS, and
 * /.well-known/jwks.json, with which others verify them. docs/jwt.md says how
 * the key is changed: that is a change of these two settings, one step at a
 * time.
 *
 * <pre>
 * --tokens.private-key=...        the key that signs
 * --tokens.public-keys=...,...    its public key, and then the others that are published
 * </pre>
 *
 * and those of the connection (--kmipkit.host=...).
 */
@SpringBootApplication
public class TokensExample {
    /** The keys of the settings, read once from the KMS. It signs the tokens of Nimbus: one <em>Sign</em> for each. */
    @Component
    static class KmsSigner implements JWSSigner {
        private final Pool pool;
        private final String privateKey;
        private final JwsKey current;
        private final String jwks;

        KmsSigner(Pool pool, @Value("${tokens.private-key}") String privateKey,
                @Value("${tokens.public-keys}") List<String> published) {
            this.pool = pool;
            this.privateKey = privateKey;
            try (Client client = pool.acquire()) {
                List<JwsKey> keys = published.stream().map(id -> JwsKey.read(client, id)).toList();
                this.current = keys.getFirst();
                this.jwks = JwsKey.jwkSet(keys);
            }
        }

        String token(JWTClaimsSet claims) throws JOSEException {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.parse(current.algorithm()))
                .type(JOSEObjectType.JWT).keyID(current.kid()).build();
            SignedJWT token = new SignedJWT(header, claims);
            token.sign(this);
            return token.serialize();
        }

        @Override
        public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
            try (Client client = pool.acquire()) {
                return Base64URL.encode(current.sign(client, privateKey, signingInput));
            } catch (KmipException error) {
                throw new JOSEException(error.getMessage(), error);
            }
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(JWSAlgorithm.parse(current.algorithm()));
        }

        @Override
        public JCAContext getJCAContext() {
            return new JCAContext();
        }
    }

    @RestController
    static class Jwks {
        private final KmsSigner signer;

        Jwks(KmsSigner signer) {
            this.signer = signer;
        }

        @GetMapping(path = "/.well-known/jwks.json", produces = "application/jwk-set+json")
        ResponseEntity<String> jwks() {
            // Less than the time a new key is published before it signs.
            return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofMinutes(10)).cachePublic())
                .body(signer.jwks);
        }
    }

    /**
     * Starts the application, signs a token, verifies it as another application would and closes it.
     *
     * @param args the settings, --tokens.private-key=... and the others
     * @throws Exception if the token is refused
     */
    public static void main(String[] args) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(TokensExample.class)
                .web(WebApplicationType.SERVLET).run(args)) {
            // What a real application does when somebody has signed in.
            String token = context.getBean(KmsSigner.class).token(new JWTClaimsSet.Builder()
                .issuer("https://login.example.com").audience("orders").subject("ana")
                .expirationTime(Date.from(Instant.now().plus(Duration.ofMinutes(10)))).build());

            // What the application that gets the token does.
            URI address = URI.create("http://localhost:" + context.getEnvironment().getProperty("local.server.port")
                + "/.well-known/jwks.json");
            DefaultJWTProcessor<?> receiver = new DefaultJWTProcessor<>();
            receiver.setJWSKeySelector(new JWSVerificationKeySelector<>(
                JWSAlgorithm.ES256, new ImmutableJWKSet<>(JWKSet.load(address.toURL()))));
            receiver.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>("orders",
                new JWTClaimsSet.Builder().issuer("https://login.example.com").build(), Set.of("sub", "exp")));
            System.out.println("the receiver reads: " + receiver.process(token, null).getSubject());
        }
    }
}

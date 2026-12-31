package example.application;

import io.github.kmipkit.Client;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import io.github.kmipkit.ProtocolVersion;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Bean;

/**
 * The smallest application of the starter: the settings come from
 * application.yml, the environment (KMIPKIT_HOST) or the command line
 * (--kmipkit.host=...). It asks the server its versions and, when
 * kmipkit.envelope.key is set, seals and opens a word.
 */
@SpringBootApplication
public class KmipKitExample {
    /**
     * Starts the application, runs it and closes it.
     *
     * @param args the settings, --kmipkit.host=... and the others
     */
    public static void main(String[] args) {
        new SpringApplicationBuilder(KmipKitExample.class).web(WebApplicationType.NONE).run(args).close();
    }

    @Bean
    CommandLineRunner example(Pool pool, ObjectProvider<Envelope> envelope) {
        return args -> {
            try (Client client = pool.acquire()) {
                System.out.println("the server speaks KMIP "
                    + ProtocolVersion.all(client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions()));
                Envelope sealer = envelope.getIfAvailable();
                if (sealer != null) {
                    byte[] context = "example".getBytes(StandardCharsets.UTF_8);
                    byte[] sealed = sealer.seal(client, "hello".getBytes(StandardCharsets.UTF_8), context);
                    System.out.println("sealed " + sealed.length + " bytes, opened: "
                        + new String(sealer.open(client, sealed, context), StandardCharsets.UTF_8));
                }
            }
        };
    }
}

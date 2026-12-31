package example.fields;

import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spring.jpa.EncryptedStringConverter;
import io.github.kmipkit.spring.jpa.KmipFieldEncryption;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Converter;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.PersistenceConfiguration;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Bean;

/**
 * A column sealed on write and opened on read, through JPA (Hibernate, on H2
 * in memory). The starter gives the converters its envelope and pool when
 * kmipkit.envelope.key is set; the settings come as for KmipKitExample.
 */
@SpringBootApplication
public class FieldEncryptionExample {
    /** A customer, whose IBAN is sealed. */
    @Entity(name = "Customer")
    @Table(name = "customer")
    public static class Customer {
        @Id
        Long id;
        // The sealed IBAN in base64: about 300 characters for 29.
        @Convert(converter = IbanConverter.class)
        @Column(length = 512)
        String iban;
        // Finds the row: docs/blind-index.md says what it reveals.
        @Column(length = 64)
        String ibanFingerprint;

        @PrePersist
        @PreUpdate
        void fingerprints() {
            ibanFingerprint = fingerprintOf(iban);
        }

        /** The fingerprint of an IBAN, written in one way to store it and to look for it. */
        static String fingerprintOf(String iban) {
            return iban == null ? null
                : KmipFieldEncryption.index("customer.iban").fingerprint(iban.replace(" ", "").toUpperCase(Locale.ROOT));
        }
    }

    /** The column customer.iban, named in the context of what it seals. */
    @Converter
    public static class IbanConverter extends EncryptedStringConverter {
        /** Made by JPA. */
        public IbanConverter() {
            super("customer.iban");
        }
    }

    /**
     * Starts the application, runs it and closes it.
     *
     * @param args the settings, --kmipkit.host=... and the others
     */
    public static void main(String[] args) {
        new SpringApplicationBuilder(FieldEncryptionExample.class).web(WebApplicationType.NONE).run(args).close();
    }

    @Bean
    CommandLineRunner example(Envelope envelope, Pool pool) {
        return args -> {
            // Once: a real program keeps it, sealed as it is, in kmipkit.envelope.column-index-keys.
            try (Client client = pool.acquire()) {
                byte[] key = BlindIndex.newKey(envelope, client, "customer.iban".getBytes(StandardCharsets.UTF_8));
                KmipFieldEncryption.use(envelope, pool, List.of(), Map.of("customer.iban", List.of(key)));
            }
            try (EntityManagerFactory factory = new PersistenceConfiguration("example").managedClass(Customer.class)
                    .property(PersistenceConfiguration.JDBC_URL, "jdbc:h2:mem:example;DB_CLOSE_DELAY=-1")
                    .property(PersistenceConfiguration.SCHEMAGEN_DATABASE_ACTION, "create")
                    .createEntityManagerFactory()) {
                factory.runInTransaction(em -> {
                    Customer customer = new Customer();
                    customer.id = 1L;
                    customer.iban = "ES91 2100 0418 4502 0005 1332";
                    em.persist(customer);
                    em.flush();
                    em.clear();
                    Object stored = em.createNativeQuery("select iban from customer").getSingleResult();
                    System.out.println("stored: " + ((String) stored).substring(0, 20) + "...");
                    Customer found = em.createQuery("select c from Customer c where c.ibanFingerprint = :iban", Customer.class)
                        .setParameter("iban", Customer.fingerprintOf("es9121000418450200051332")).getSingleResult();
                    System.out.println("found: " + found.iban);
                });
            }
        };
    }
}

package example.fields;

import io.github.kmipkit.spring.jpa.EncryptedStringConverter;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Converter;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.PersistenceConfiguration;
import jakarta.persistence.Table;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

/**
 * A column sealed on write and opened on read, through JPA (Hibernate, on H2
 * in memory). The starter gives the converters its envelope and pool when
 * kmipkit.envelope.key is set; the settings come as for KmipKitExample.
 */
@SpringBootApplication
public class FieldEncryptionExample {
    /** A customer, whose IBAN is sealed. */
    @Entity
    @Table(name = "customer")
    public static class Customer {
        @Id
        Long id;
        // The sealed IBAN in base64: about 300 characters for 29.
        @Convert(converter = IbanConverter.class)
        @Column(length = 512)
        String iban;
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
        SpringApplication.run(FieldEncryptionExample.class, args).close();
    }

    @Bean
    CommandLineRunner example() {
        return args -> {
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
                    System.out.println("read: " + em.find(Customer.class, 1L).iban);
                });
            }
        };
    }
}

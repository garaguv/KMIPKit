package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.kmipkit.Envelope;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spring.jpa.EncryptedBytesConverter;
import io.github.kmipkit.spring.jpa.EncryptedStringConverter;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Converter;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.PersistenceConfiguration;
import jakarta.persistence.Table;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.function.Consumer;
import org.hibernate.annotations.Immutable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.orm.jpa.JpaTransactionManager;

/** Encrypted columns through Hibernate on H2, with the starter's envelope. */
class FieldEncryptionTest {
    /** The table of the test. */
    @Entity
    @Table(name = "customers")
    public static class Customer {
        @Id
        public Long id;
        @Convert(converter = IbanConverter.class)
        @Column(length = 1024)
        public String iban;
        @Convert(converter = NoteConverter.class)
        @Column(length = 1024)
        public String note;
        @Convert(converter = PhotoConverter.class)
        @Column(length = 1024)
        public byte[] photo;

        /** For JPA. */
        public Customer() {}
    }

    /** customers.iban. */
    @Converter
    public static class IbanConverter extends EncryptedStringConverter {
        /** For JPA. */
        public IbanConverter() {
            super("customers.iban");
        }

        /** The calls of JPA. */
        static int seals;
        static int opens;

        @Override
        public String convertToDatabaseColumn(String value) {
            seals++;
            return super.convertToDatabaseColumn(value);
        }

        @Override
        public String convertToEntityAttribute(String column) {
            opens++;
            return super.convertToEntityAttribute(column);
        }
    }

    /** customers.note. */
    @Converter
    public static class NoteConverter extends EncryptedStringConverter {
        /** For JPA. */
        public NoteConverter() {
            super("customers.note");
        }
    }

    /** customers.photo: without Immutable, Hibernate seals and opens it again to copy the array. */
    @Immutable
    @Converter
    public static class PhotoConverter extends EncryptedBytesConverter {
        /** For JPA. */
        public PhotoConverter() {
            super("customers.photo");
        }

        /** The calls of JPA. */
        static int seals;
        static int opens;

        @Override
        public byte[] convertToDatabaseColumn(byte[] value) {
            seals++;
            return super.convertToDatabaseColumn(value);
        }

        @Override
        public byte[] convertToEntityAttribute(byte[] column) {
            opens++;
            return super.convertToEntityAttribute(column);
        }
    }

    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(TestServer.get().properties().toArray(String[]::new));
    }

    private static EntityManagerFactory factory(String name) {
        return new PersistenceConfiguration(name).managedClass(Customer.class)
            .property(PersistenceConfiguration.JDBC_URL, "jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1")
            .property(PersistenceConfiguration.SCHEMAGEN_DATABASE_ACTION, "create")
            .createEntityManagerFactory();
    }

    /** An application that writes an entity while its context starts. */
    @Configuration
    static class WritesAtStart {
        @Bean
        EntityManagerFactory entityManagerFactory() {
            return factory("start");
        }

        @Bean
        Customer first(EntityManagerFactory factory) {
            Customer customer = new Customer();
            customer.id = 1L;
            customer.iban = "at the start";
            factory.runInTransaction(em -> em.persist(customer));
            return customer;
        }
    }

    @Test
    void readyBeforeTheEntityManagers() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        runner().withUserConfiguration(WritesAtStart.class).withPropertyValues("kmipkit.envelope.key=" + key[0])
            .run(context -> assertThat(context).hasNotFailed());
    }

    /** An application of Spring Boot with JPA, as its starter makes it. */
    @Configuration
    @EnableAutoConfiguration
    static class WithSpringBootJpa {
        @Bean
        Customer first(EntityManagerFactory factory) {
            Customer customer = new Customer();
            customer.id = 1L;
            customer.iban = "at the start";
            factory.runInTransaction(em -> em.persist(customer));
            return customer;
        }
    }

    @Test
    void readyBeforeTheEntityManagerFactoryOfSpringBoot() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        new ApplicationContextRunner().withUserConfiguration(WithSpringBootJpa.class)
            .withPropertyValues(TestServer.get().properties().toArray(String[]::new))
            .withPropertyValues("kmipkit.envelope.key=" + key[0], "spring.jpa.hibernate.ddl-auto=create")
            .run(context -> {
                assertThat(context).hasNotFailed().hasSingleBean(JpaTransactionManager.class);
                context.getBean(EntityManagerFactory.class).runInTransaction(em ->
                    assertThat(em.find(Customer.class, 1L).iban).isEqualTo("at the start"));
            });
    }

    /** Two keys of the KMS, each with its envelope. */
    @Configuration
    static class TwoEnvelopes {
        @Bean
        Envelope ibans() {
            return new Envelope("ibans-key");
        }

        @Bean
        Envelope photos() {
            return new Envelope("photos-key");
        }
    }

    @Test
    void severalEnvelopesStartAndThePrimaryOneIsTheColumns() {
        runner().withUserConfiguration(TwoEnvelopes.class).run(context -> {
            assertThat(context).hasNotFailed();
            assertThatThrownBy(() -> new IbanConverter().convertToDatabaseColumn("x"))
                .hasMessageContaining("mark one of several Envelope beans @Primary");
        });
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        runner().withUserConfiguration(TwoEnvelopes.class)
            .withBean("columns", Envelope.class, () -> new Envelope(key[0]), bean -> bean.setPrimary(true))
            .run(context -> {
                byte[] sealed = Base64.getDecoder().decode(new IbanConverter().convertToDatabaseColumn("x"));
                assertThat(Envelope.info(sealed).key()).isEqualTo(key[0]);
            });
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aFailureToSealDoesNotShowTheValue(CapturedOutput output) {
        EntityManagerFactory factory = factory("down");
        try (factory) {
            String[] key = new String[1];
            runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
            runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring ->
                factory.runInTransaction(em -> {
                    Customer customer = new Customer();
                    customer.id = 1L;
                    em.persist(customer);
                }));
            // Nothing listens there.
            runner().withPropertyValues("kmipkit.port=1", "kmipkit.envelope.key=" + key[0]).run(spring -> {
                List<Consumer<EntityManager>> writes = List.of(
                    em -> {
                        Customer customer = new Customer();
                        customer.id = 2L;
                        customer.iban = "ES91 2100";
                        customer.photo = "ES91 in bytes".getBytes(StandardCharsets.UTF_8);
                        em.persist(customer);
                    },
                    em -> em.find(Customer.class, 1L).iban = "ES91 2100",
                    em -> em.createQuery("select c from FieldEncryptionTest$Customer c where c.iban = :iban", Customer.class)
                        .setParameter("iban", "ES91 2100").getResultList());
                for (Consumer<EntityManager> write : writes) {
                    assertThatThrownBy(() -> factory.runInTransaction(write))
                        .hasRootCauseInstanceOf(KmipException.class)
                        .satisfies(failure -> {
                            StringWriter text = new StringWriter();
                            failure.printStackTrace(new PrintWriter(text));
                            assertThat(text.toString()).doesNotContain("ES91");
                        });
                }
            });
        }
        assertThat(output.getAll()).doesNotContain("ES91");
    }

    @Test
    void textThatIsNotUnicodeIsRefused() {
        assertThatThrownBy(() -> new IbanConverter().convertToDatabaseColumn("ES91 \ud800"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("customers.iban: the text is not valid Unicode");
    }

    @Test
    void sealedOnWriteOpenedOnRead() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        EntityManagerFactory factory = factory("fields");
        IbanConverter.seals = IbanConverter.opens = PhotoConverter.seals = PhotoConverter.opens = 0;
        try (factory) {
            runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring -> {
                factory.runInTransaction(em -> {
                    Customer customer = new Customer();
                    customer.id = 1L;
                    customer.iban = "ES91 2100 0418 4502 0005 1332";
                    customer.photo = "a photo".getBytes(StandardCharsets.UTF_8);
                    em.persist(customer);
                });
                factory.runInTransaction(em -> {
                    Object raw = em.createNativeQuery("select iban from customers where id = 1").getSingleResult();
                    assertThat((String) raw).doesNotContain("2100").hasSizeGreaterThan(100);
                    Customer read = em.find(Customer.class, 1L);
                    assertThat(read.iban).isEqualTo("ES91 2100 0418 4502 0005 1332");
                    assertThat(read.photo).isEqualTo("a photo".getBytes(StandardCharsets.UTF_8));
                    assertThat(read.note).isNull();
                    assertThat(em.createNativeQuery("select note from customers where id = 1").getSingleResult()).isNull();
                });
                // One seal to write and one open to read, of each.
                assertThat(new int[] {IbanConverter.seals, IbanConverter.opens, PhotoConverter.seals, PhotoConverter.opens})
                    .containsExactly(1, 1, 1, 1);
                // The IBAN copied to another column does not open there.
                factory.runInTransaction(em -> em.createNativeQuery("update customers set note = iban").executeUpdate());
                assertThatThrownBy(() -> factory.runInTransaction((EntityManager em) -> em.find(Customer.class, 1L)))
                    .hasStackTraceContaining("does not open");
            });
            // Without an envelope (the context is closed), the converters say so.
            assertThatThrownBy(() -> factory.runInTransaction((EntityManager em) -> {
                Customer other = new Customer();
                other.id = 2L;
                other.iban = "x";
                em.persist(other);
            })).hasStackTraceContaining("no envelope for the encrypted columns");
        }
    }
}

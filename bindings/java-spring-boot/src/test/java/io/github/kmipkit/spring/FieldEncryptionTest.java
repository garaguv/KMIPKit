package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spring.jpa.EncryptedBytesConverter;
import io.github.kmipkit.spring.jpa.EncryptedStringConverter;
import io.github.kmipkit.spring.jpa.KmipFieldEncryption;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Converter;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.PersistenceConfiguration;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.FutureTask;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.hibernate.annotations.Immutable;
import org.hibernate.resource.jdbc.spi.StatementInspector;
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
        return factory(name, Customer.class);
    }

    private static EntityManagerFactory factory(String name, Class<?> entity) {
        return new PersistenceConfiguration(name).managedClass(entity)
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
                .hasMessageContaining("mark one of several Envelope or Pool beans @Primary");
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

    /** A literal of a query goes in the text of the SQL, sealed. */
    @Test
    void aLiteralOfAQueryIsSealed() {
        List<String> sent = new ArrayList<>();
        StatementInspector inspector = sql -> {
            sent.add(sql);
            return sql;
        };
        EntityManagerFactory factory = new PersistenceConfiguration("literals").managedClass(Customer.class)
            .property(PersistenceConfiguration.JDBC_URL, "jdbc:h2:mem:literals;DB_CLOSE_DELAY=-1")
            .property(PersistenceConfiguration.SCHEMAGEN_DATABASE_ACTION, "create")
            .property("hibernate.session_factory.statement_inspector", inspector)
            .property("hibernate.criteria.value_handling_mode", "inline")
            .createEntityManagerFactory();
        try (factory) {
            String[] key = new String[1];
            runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
            runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring -> factory.runInTransaction(em -> {
                em.createQuery("select c from FieldEncryptionTest$Customer c where c.iban = 'ES91 2100'", Customer.class)
                    .getResultList();
                em.createQuery("update FieldEncryptionTest$Customer c set c.iban = 'ES91 2100'").executeUpdate();
                CriteriaBuilder criteria = em.getCriteriaBuilder();
                CriteriaQuery<Customer> query = criteria.createQuery(Customer.class);
                query.where(criteria.equal(query.from(Customer.class).get("iban"), "ES91 2100"));
                em.createQuery(query).getResultList();
            }));
        }
        assertThat(sent.stream().filter(sql -> sql.contains("iban=")).toList()).hasSize(3)
            .noneMatch(sql -> sql.contains("ES91"));
    }

    /** What {@code KmipFieldEncryption.index} gives, or its failure, to so many threads at once. */
    private static List<Object> indexes(int threads) throws InterruptedException {
        List<Object> all = Collections.synchronizedList(new ArrayList<>());
        List<Thread> running = Stream.generate(() -> Thread.ofPlatform().start(() -> {
            try {
                all.add(KmipFieldEncryption.index("customers.threads"));
            } catch (KmipException failure) {
                all.add(failure.kind());
            }
        })).limit(threads).toList();
        for (Thread each : running) {
            each.join();
        }
        return all;
    }

    @Test
    void nobodyWaitsForAnotherToOpenAnIndex() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        runner().withPropertyValues("kmipkit.pool.size=1", "kmipkit.pool.wait=1s").run(spring -> {
            Pool pool = spring.getBean(Pool.class);
            Envelope envelope = new Envelope(key[0]);
            try {
                try (Client client = pool.acquire()) {
                    KmipFieldEncryption.use(envelope, pool, List.of(BlindIndex.newKeyForAnyColumn(envelope, client)));
                    // Each has the limit of the pool, and not that of all those before it.
                    long start = System.nanoTime();
                    assertThat(indexes(5)).hasSize(5).containsOnly(ErrorKind.POOL_TIMEOUT);
                    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
                }
                List<Object> same = indexes(5);
                assertThat(same).hasSize(5).containsOnly(same.get(0));
                assertThat(((BlindIndex) same.get(0)).fingerprint("x")).hasSize(64);
            } finally {
                KmipFieldEncryption.forget(envelope, pool);
            }
        });
    }

    /** What is forgotten while a thread waits to open an index gives it none that nobody would close. */
    @Test
    void anIndexOfWhatIsForgottenIsNotGiven() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        runner().withPropertyValues("kmipkit.pool.size=1").run(spring -> {
            Pool pool = spring.getBean(Pool.class);
            Envelope envelope = new Envelope(key[0]);
            FutureTask<BlindIndex> index = new FutureTask<>(() -> KmipFieldEncryption.index("customers.forgotten"));
            try (Client client = pool.acquire()) {
                KmipFieldEncryption.use(envelope, pool, List.of(BlindIndex.newKeyForAnyColumn(envelope, client)));
                Thread waiting = Thread.ofPlatform().start(index);
                while (waiting.isAlive() && !isAtThePool(waiting)) {
                    Thread.sleep(10);
                }
                KmipFieldEncryption.forget(envelope, pool);
            }
            assertThatThrownBy(index::get).hasCauseInstanceOf(IllegalStateException.class)
                .hasMessageContaining("no envelope for the encrypted columns");
        });
    }

    private static boolean isAtThePool(Thread waiting) {
        return Stream.of(waiting.getStackTrace()).anyMatch(frame -> frame.getClassName().equals(Pool.class.getName()));
    }

    @Test
    void textThatIsNotUnicodeIsRefused() {
        assertThatThrownBy(() -> new IbanConverter().convertToDatabaseColumn("ES91 \ud800"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("customers.iban: the text is not valid Unicode").hasNoCause();
        assertThatThrownBy(() -> new EncryptedStringConverter("customers.\ud800") { })
            .hasMessageContaining("not valid Unicode");
    }

    /** The decoder's own error has the first character that is not base64. */
    @Test
    void aColumnInClearIsRefusedWithoutShowingIt() {
        assertThatThrownBy(() -> new IbanConverter().convertToEntityAttribute("ES91-2100"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("customers.iban: the column does not hold a sealed value: it is not base64").hasNoCause();
    }

    @Test
    void aContextThatClosesLeavesTheOneBefore() {
        String[] key = new String[1];
        runner().run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(first -> {
            runner().withPropertyValues("kmipkit.envelope.key=another").run(second ->
                assertThat(second).hasNotFailed());
            byte[] sealed = Base64.getDecoder().decode(new IbanConverter().convertToDatabaseColumn("x"));
            assertThat(Envelope.info(sealed).key()).isEqualTo(key[0]);
        });
    }

    /** Pools and envelopes for something else: a program of 1.1 goes on starting. */
    @Test
    void severalPoolsStart() {
        for (String[] names : List.of(new String[] {"primary", "secondary"}, new String[0])) {
            ApplicationContextRunner several = new ApplicationContextRunner()
                .withUserConfiguration(KmipKitAutoConfiguration.FieldEncryptionConfiguration.class)
                .withBean("files", Envelope.class, () -> new Envelope("files-key"));
            for (String name : names) {
                several = several.withBean(name, Pool.class, () -> Pool.open(new ClientOptions().host("localhost"), 1));
            }
            several.run(context -> assertThat(context).hasNotFailed());
        }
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

    /** A table whose IBAN is found by its fingerprint; the second one is of the key that takes over. */
    @Entity(name = "Account")
    @Table(name = "accounts")
    public static class Account {
        @Id
        public Long id;
        @Convert(converter = IbanConverter.class)
        @Column(length = 1024)
        public String iban;
        @Column(length = 64, unique = true)
        String ibanFingerprint;
        @Column(length = 64, unique = true)
        String ibanFingerprint2;
        @Convert(converter = NoteConverter.class)
        @Column(length = 1024)
        public String note;
        @Column(length = 64)
        String noteFingerprint;

        /** For JPA. */
        public Account() {}

        Account(long id, String iban, String note) {
            this.id = id;
            this.iban = iban;
            this.note = note;
        }

        @PrePersist
        @PreUpdate
        void fingerprints() {
            ibanFingerprint = KmipFieldEncryption.index("customers.iban").fingerprint(iban);
            ibanFingerprint2 = KmipFieldEncryption.index("customers.iban", 1).fingerprint(iban);
            noteFingerprint = KmipFieldEncryption.index("customers.note").fingerprint(note);
        }
    }

    private static List<Long> found(EntityManagerFactory factory, String attribute, String fingerprint) {
        return factory.callInTransaction(em -> em
            .createQuery("select a.id from Account a where a." + attribute + " = :value", Long.class)
            .setParameter("value", fingerprint).getResultList());
    }

    @Test
    void aRowIsFoundByTheValueOfAnEncryptedColumn() {
        String[] settings = new String[2];
        runner().run(context -> {
            Pool pool = context.getBean(Pool.class);
            settings[0] = KmipKitAutoConfigurationTest.aesKey(pool);
            try (Client client = pool.acquire(); Envelope envelope = new Envelope(settings[0])) {
                Base64.Encoder base64 = Base64.getEncoder();
                settings[1] = base64.encodeToString(BlindIndex.newKeyForAnyColumn(envelope, client)) + ","
                    + base64.encodeToString(BlindIndex.newKeyForAnyColumn(envelope, client));
            }
        });
        String iban = "ES9121000418450200051332";
        try (EntityManagerFactory factory = factory("accounts", Account.class)) {
            runner().withPropertyValues("kmipkit.envelope.key=" + settings[0], "kmipkit.envelope.index-keys=" + settings[1])
                .run(spring -> {
                    factory.runInTransaction(em -> {
                        em.persist(new Account(1, iban, iban));
                        em.persist(new Account(2, "another", null));
                        em.persist(new Account(3, null, null));
                        em.persist(new Account(4, null, null));
                    });
                    BlindIndex ibans = KmipFieldEncryption.index("customers.iban");
                    assertThat(found(factory, "ibanFingerprint", ibans.fingerprint(iban))).containsExactly(1L);
                    assertThat(found(factory, "ibanFingerprint", ibans.fingerprint(iban.toLowerCase(Locale.ROOT)))).isEmpty();

                    factory.runInTransaction(em -> {
                        // NULL stays NULL, two columns do not match, and no column shows the value.
                        List<?> none = em.createNativeQuery("select ibanFingerprint from accounts where id > 2").getResultList();
                        assertThat(none).hasSize(2).containsOnlyNulls();
                        Object[] row = (Object[]) em.createNativeQuery("select iban, ibanFingerprint, note, noteFingerprint"
                            + " from accounts where id = 1").getSingleResult();
                        assertThat(row[1]).isNotEqualTo(row[3]);
                        assertThat(row).noneMatch(value -> value.toString().contains(iban));
                    });

                    // Read and not changed, nothing is written; changed, the fingerprint follows.
                    IbanConverter.seals = 0;
                    factory.runInTransaction(em -> em.find(Account.class, 1L));
                    assertThat(IbanConverter.seals).isZero();
                    factory.runInTransaction(em -> em.find(Account.class, 2L).iban = "changed");
                    assertThat(found(factory, "ibanFingerprint", ibans.fingerprint("another"))).isEmpty();
                    assertThat(found(factory, "ibanFingerprint", ibans.fingerprint("changed"))).containsExactly(2L);

                    // A unique index sees equal values.
                    assertThatThrownBy(() -> factory.runInTransaction(em -> em.persist(new Account(5, iban, null))))
                        .hasStackTraceContaining("ConstraintViolationException");

                    // Another key: the rows written before it are walked, and then found with it.
                    BlindIndex next = KmipFieldEncryption.index("customers.iban", 1);
                    factory.runInTransaction(em -> em.createNativeQuery("update accounts set ibanFingerprint2 = null").executeUpdate());
                    assertThat(found(factory, "ibanFingerprint2", next.fingerprint(iban))).isEmpty();
                    factory.runInTransaction(em -> em.createQuery("from Account where iban is not null", Account.class).getResultList()
                        .forEach(account -> account.ibanFingerprint2 = next.fingerprint(account.iban)));
                    assertThat(found(factory, "ibanFingerprint2", next.fingerprint(iban))).containsExactly(1L);
                    assertThat(found(factory, "ibanFingerprint", next.fingerprint(iban))).isEmpty();

                    assertThatThrownBy(() -> KmipFieldEncryption.index("customers.iban", 2))
                        .hasMessageContaining("kmipkit.envelope.index-keys");
                });
            runner().withPropertyValues("kmipkit.envelope.key=" + settings[0], "kmipkit.envelope.index-keys=a_b-")
                .run(spring -> assertThat(spring).getFailure().rootCause()
                    .hasMessageStartingWith("kmipkit.envelope.index-keys: not in base64: "));
        }
    }

    /** Each column has its key, which opens for no other; a column without one has those of all. */
    @Test
    void aColumnHasTheKeyOfItsFingerprints() {
        byte[] iban = "customers.iban".getBytes(StandardCharsets.UTF_8);
        String[] settings = new String[5];
        runner().run(context -> {
            Pool pool = context.getBean(Pool.class);
            settings[0] = KmipKitAutoConfigurationTest.aesKey(pool);
            try (Client client = pool.acquire(); Envelope envelope = new Envelope(settings[0])) {
                Base64.Encoder base64 = Base64.getEncoder();
                byte[] ofAny = BlindIndex.newKeyForAnyColumn(envelope, client);
                byte[] next = BlindIndex.newKey(envelope, client, iban);
                settings[1] = base64.encodeToString(ofAny);
                settings[2] = base64.encodeToString(BlindIndex.bindKey(envelope, client, ofAny, iban));
                settings[3] = base64.encodeToString(next);
                try (BlindIndex index = new BlindIndex(envelope, client, ofAny, iban)) {
                    settings[4] = index.fingerprint("x");
                }
            }
        });
        String of = "kmipkit.envelope.column-index-keys";
        runner().withPropertyValues("kmipkit.envelope.key=" + settings[0], "kmipkit.envelope.index-keys=" + settings[1],
            of + "[customers.iban][0]=" + settings[2], of + "[customers.iban][1]=" + settings[3],
            of + "[customers.note]=" + settings[2], of + "[customers.photo]=" + settings[1]).run(spring -> {
                // The key that was bound gives the fingerprints it gave.
                assertThat(KmipFieldEncryption.index("customers.iban").fingerprint("x")).isEqualTo(settings[4]);
                assertThat(KmipFieldEncryption.index("customers.iban", 1).fingerprint("x")).hasSize(64)
                    .isNotEqualTo(settings[4]);
                assertThat(KmipFieldEncryption.index("customers.other").fingerprint("x")).hasSize(64);
                // That of another column, and one of no column.
                for (String column : List.of("customers.note", "customers.photo")) {
                    assertThatThrownBy(() -> KmipFieldEncryption.index(column))
                        .isInstanceOfSatisfying(KmipException.class,
                            refused -> assertThat(refused.kind()).isEqualTo(ErrorKind.INTEGRITY));
                }
                assertThatThrownBy(() -> KmipFieldEncryption.index("customers.iban", 2))
                    .hasMessageContaining("kmipkit.envelope.column-index-keys[customers.iban]");
            });
        runner().withPropertyValues("kmipkit.envelope.key=" + settings[0], of + "[customers.iban]=a_b-")
            .run(spring -> assertThat(spring).getFailure().rootCause()
                .hasMessageStartingWith("kmipkit.envelope.column-index-keys[customers.iban]: not in base64: "));
    }

    @Test
    void theKeysOfTheFingerprintsAreCopied() {
        runner().run(context -> {
            Pool pool = context.getBean(Pool.class);
            try (Client client = pool.acquire(); Envelope envelope = new Envelope(KmipKitAutoConfigurationTest.aesKey(pool))) {
                byte[] key = BlindIndex.newKeyForAnyColumn(envelope, client);
                KmipFieldEncryption.use(envelope, pool, List.of(key));
                try {
                    Arrays.fill(key, (byte) 0);
                    assertThat(KmipFieldEncryption.index("customers.iban").fingerprint("x")).hasSize(64);
                } finally {
                    KmipFieldEncryption.forget(envelope, pool);
                }
            }
        });
    }
}

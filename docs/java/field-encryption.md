# Encrypted columns with JPA

From 1.2.0 on. A column that JPA seals on write and opens on read, with the
envelope of the application. What is stored, what cannot be done with a
sealed column and how the context works are on the
[page for every language](../field-encryption.md): read it first.

The converters are in the package `io.github.kmipkit.spring.jpa` of the
[Spring Boot starter](spring-boot.md). They are standard JPA (3.0 or
later), tested with Hibernate 7, alone and with the entity manager factory
that Spring Boot 4.2 makes.

## Marking a column

Extend `EncryptedStringConverter` (a text column, in base64) or
`EncryptedBytesConverter` (a binary column) once per column, with the
context of the column, and name it in `@Convert`:

```java
@Converter
public class IbanConverter extends EncryptedStringConverter {
    public IbanConverter() {
        super("customers.iban");
    }
}

@Entity
@Table(name = "customers")
public class Customer {
    @Id
    private Long id;

    @Convert(converter = IbanConverter.class)
    @Column(length = 512)
    private String iban;
}
```

Set `kmipkit.envelope.key`, and that is all: the starter gives the
converters its `Envelope` and `Pool` before any entity manager factory is
made.

**With several `Envelope` beans** (one for each KMS key), mark the one of the
encrypted columns `@Primary`. Without it the application starts, and the
converters refuse to seal and to open: `no envelope for the encrypted
columns`.

With Hibernate, put `@Immutable` (`org.hibernate.annotations`) on the
converter of a `byte[]`, and replace the array instead of changing it in
place. Without it Hibernate copies the array through the converter, which
seals and opens it again: more calls to the KMS for the same result.

```java
@Converter
@Immutable
public class PhotoConverter extends EncryptedBytesConverter {
    public PhotoConverter() {
        super("customers.photo");
    }
}
```

The example is
[`FieldEncryptionExample.java`](../../bindings/java-spring-boot/examples/src/main/java/example/fields/FieldEncryptionExample.java).

## Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

1. Make the key of the fingerprints of the column, once, with
   `BlindIndex.newKey(envelope, client, column)` or
   [the command line](../blind-index.md#the-key), and put it in the settings in
   base64, [by the name of the column](#where-the-keys-are).
2. Add the column to the entity, and compute it in a callback of JPA, which runs
   before each insert and each update of an entity that changed.
3. Compare it in the queries.

```java
@Entity
@Table(name = "customers")
public class SearchableCustomer {
    @Id
    private Long id;

    @Convert(converter = IbanConverter.class)
    @Column(length = 512)
    private String iban;

    @Column(name = "iban_fingerprint", length = 64)
    private String ibanFingerprint;

    @PrePersist
    @PreUpdate
    void fingerprints() {
        ibanFingerprint = fingerprintOf(iban);
    }

    static String fingerprintOf(String iban) {
        // One way to write an IBAN, to store it and to look for it. Null stays null.
        return iban == null ? null
            : KmipFieldEncryption.index("customers.iban").fingerprint(iban.replace(" ", "").toUpperCase(Locale.ROOT));
    }
}

List<SearchableCustomer> withIban(EntityManager entities, String iban) {
    return entities.createQuery(
            "select c from SearchableCustomer c where c.ibanFingerprint = :fingerprint", SearchableCustomer.class)
        .setParameter("fingerprint", SearchableCustomer.fingerprintOf(iban))
        .getResultList();
}
```

`KmipFieldEncryption.index` gives the [`BlindIndex`](envelope.md#a-blind-index) of a
column. It asks the KMS the first time for each, and never again. Without Spring,
give the keys to `KmipFieldEncryption.use(envelope, pool, List.of(), columnIndexKeys)`.

**The callbacks do not run** for an `UPDATE` in JPQL, a native query or a
`StatelessSession`: those set both columns.

### Where the keys are

From 1.6.0 on each column has its key in `column-index-keys`, by the context given
to `KmipFieldEncryption.index`, between brackets because it has a dot:

```yaml
kmipkit:
  envelope:
    column-index-keys:
      "[customers.iban]": ${IBAN_INDEX_KEY}
      "[customers.email]": ${EMAIL_INDEX_KEY}
```

There a key opens for its column alone: that of another column, or one of any column
as those of 1.5, is a `KmipException` of kind `INTEGRITY`. `index-keys` is one list
for every column that `column-index-keys` does not name, and goes on taking the keys of
1.5. To go from it to the other, make the key of each column with
`BlindIndex.bindKey(envelope, client, sealedKey, column)`: the fingerprints do not
change ([of one column, or of any](../blind-index.md#of-one-column-or-of-any)).

### Adding it to a column with data, or changing its key

[The steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key)
are the same for both. While the key is being changed, the column has two in
`column-index-keys` (or `index-keys` has two): the
old one first. The entity has both columns, the second with
`KmipFieldEncryption.index("customers.iban", 1)`. The walk, with plain JDBC:

```java
void fillFingerprints(Connection database, Envelope envelope, Client client, BlindIndex index) throws SQLException {
    byte[] column = "customers.iban".getBytes(StandardCharsets.UTF_8);
    try (PreparedStatement select = database.prepareStatement(
                "SELECT id, iban, iban_fingerprint_2 FROM customers WHERE iban IS NOT NULL");
            PreparedStatement update = database.prepareStatement(
                "UPDATE customers SET iban_fingerprint_2 = ? WHERE id = ? AND iban = ?");
            ResultSet rows = select.executeQuery()) {
        while (rows.next()) {
            String stored = rows.getString("iban");
            byte[] opened = envelope.open(client, Base64.getDecoder().decode(stored), column);
            String iban = new String(opened, StandardCharsets.UTF_8).replace(" ", "").toUpperCase(Locale.ROOT);
            String fingerprint = index.fingerprint(iban);
            if (!fingerprint.equals(rows.getString("iban_fingerprint_2"))) {
                update.setString(1, fingerprint);
                update.setLong(2, rows.getLong("id"));
                update.setString(3, stored);
                update.executeUpdate();
            }
        }
    }
}
```

At the end, the setting has only the new key, and the entity only the second
column, with `KmipFieldEncryption.index("customers.iban")`.

## Fewer calls to the KMS

Make the `Envelope` bean yourself, and the starter uses it
([what each setting costs](../envelope.md#reusing-a-data-key-and-caching-opened-ones)):

```java
@Bean
Envelope envelope() {
    return new Envelope("KMS-KEY-ID")
        .reuseDataKey(500, Duration.ofMinutes(5))
        .cacheDataKeys(1000, Duration.ofMinutes(5));
}
```

## Without Spring

JPA makes the converters itself, so the envelope and the pool are set for
the whole program, before the entity manager factory is used:

```java
void start(Envelope envelope, Pool pool) {
    KmipFieldEncryption.use(envelope, pool);
}

void stop(Envelope envelope, Pool pool) {
    KmipFieldEncryption.forget(envelope, pool); // before closing the two
}
```

`forget` also closes the indexes that `KmipFieldEncryption.index` made, which
the program does not close. With Spring, the starter calls both.

There is one envelope for all the converters of the program. In a program
with several Spring contexts, it is that of the last one started, and when that
one closes, that of the one before it.

## After a rotation of the KMS key

Put the former key in `kmipkit.envelope.accept`, then move the stored
values with plain JDBC
([why it is safe while the program runs](../field-encryption.md#rotating-the-kms-key)):

```java
record Stored(long id, String iban) {}

void rewrapIbans(Connection database, Envelope envelope, Client client, String newKey) throws SQLException {
    try (PreparedStatement select = database.prepareStatement(
                "SELECT id, iban FROM customers WHERE id > ? AND iban IS NOT NULL ORDER BY id");
            PreparedStatement update = database.prepareStatement("UPDATE customers SET iban = ? WHERE id = ? AND iban = ?")) {
        select.setMaxRows(500);
        long last = 0;
        while (true) {
            select.setLong(1, last);
            List<Stored> batch = new ArrayList<>();
            try (ResultSet rows = select.executeQuery()) {
                while (rows.next()) {
                    batch.add(new Stored(rows.getLong("id"), rows.getString("iban")));
                }
            }
            if (batch.isEmpty()) {
                return;
            }
            for (Stored row : batch) {
                byte[] sealed = Base64.getDecoder().decode(row.iban());
                if (!Envelope.info(sealed).key().equals(newKey)) {
                    update.setString(1, Base64.getEncoder().encodeToString(envelope.rewrap(client, sealed, newKey)));
                    update.setLong(2, row.id());
                    update.setString(3, row.iban());
                    update.executeUpdate();
                }
                last = row.id();
            }
        }
    }
}
```

Call it with a connection in auto-commit, as JDBC opens them: each value is
then a transaction of its own, and none waits for the KMS.

## What can go wrong

No error, and nothing Hibernate writes to its log at its default levels, has
the clear value when the KMS or the pool fails.

| What you see | Why |
|---|---|
| `no envelope for the encrypted columns` | No `kmipkit.envelope.key` and no `Envelope` bean, several and none `@Primary`, several `Pool` beans and none `@Primary`, or `KmipFieldEncryption.use` was not called. |
| `the text is not valid Unicode` when a row is written | The string has half a surrogate pair, which UTF-8 cannot hold. |
| `the column does not hold a sealed value: it is not base64` when a row is read | The text column holds something that is not sealed, such as a value in clear. |
| `KmipException` of kind `INTEGRITY`, often as the cause of a `PersistenceException` | The value was changed, or belongs to another column. |
| `value too long for column` | `@Column(length = ...)` is too short for the [sealed size](../field-encryption.md#what-is-stored). |
| A query by the column finds nothing | [Sealed values cannot be compared](../field-encryption.md#no-search-no-order-no-unique): [compare its fingerprint](#finding-a-row-by-its-value). |
| A query by the fingerprint finds nothing | The value is written in another way, the key or the context is another, or the row was written [without its fingerprint](../blind-index.md#what-keeps-the-fingerprint-right). |
| `no key number 0 for the fingerprints` | Neither `kmipkit.envelope.column-index-keys` has the column nor `kmipkit.envelope.index-keys` is set. |
| `KmipException` of kind `INTEGRITY` from `KmipFieldEncryption.index` | The key in `column-index-keys` is of another column, or of any: [where the keys are](#where-the-keys-are). |

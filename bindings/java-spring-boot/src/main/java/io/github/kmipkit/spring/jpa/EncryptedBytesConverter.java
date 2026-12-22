package io.github.kmipkit.spring.jpa;

import jakarta.persistence.AttributeConverter;

/**
 * A binary column sealed with the envelope of {@link KmipFieldEncryption}:
 * the column holds the sealed bytes, and {@code null} stays {@code null}.
 * Extend it once per column, as {@link EncryptedStringConverter} shows. With
 * Hibernate, annotate that class with {@code org.hibernate.annotations.Immutable}
 * and replace the array instead of changing it: otherwise Hibernate copies it by
 * sealing and opening it once more.
 */
public abstract class EncryptedBytesConverter implements AttributeConverter<byte[], byte[]> {
    private final byte[] context;

    /**
     * A converter that seals under this context.
     *
     * @param context where the value lives, such as {@code customers.photo}
     */
    protected EncryptedBytesConverter(String context) {
        this.context = EncryptedStringConverter.utf8(context, "the context of an encrypted column is not valid Unicode");
    }

    /**
     * Seals the value.
     *
     * @param value the value, or {@code null}
     * @return the sealed bytes, or {@code null}
     */
    @Override
    public byte[] convertToDatabaseColumn(byte[] value) {
        return value == null ? null : KmipFieldEncryption.seal(value, context);
    }

    /**
     * Opens the column.
     *
     * @param column the sealed bytes, or {@code null}
     * @return the value, or {@code null}
     */
    @Override
    public byte[] convertToEntityAttribute(byte[] column) {
        return column == null ? null : KmipFieldEncryption.open(column, context);
    }
}

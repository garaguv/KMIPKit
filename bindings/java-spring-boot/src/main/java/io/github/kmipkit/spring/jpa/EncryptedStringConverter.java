package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.Envelope;
import jakarta.persistence.AttributeConverter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * A text column sealed with the envelope of {@link KmipFieldEncryption}:
 * the column holds the sealed bytes in base64, and {@code null} stays
 * {@code null}. Extend it once per column, naming the column in the
 * context, so that a value copied to another column does not open there:
 *
 * <pre>{@code
 * @Converter
 * public class IbanConverter extends EncryptedStringConverter {
 *     public IbanConverter() { super("customers.iban"); }
 * }
 *
 * @Convert(converter = IbanConverter.class)
 * @Column(length = 512)
 * private String iban;
 * }</pre>
 */
public abstract class EncryptedStringConverter implements AttributeConverter<String, String> {
    private final byte[] context;

    /**
     * A converter that seals under this context.
     *
     * @param context where the value lives, such as {@code customers.iban}
     */
    protected EncryptedStringConverter(String context) {
        this.context = context.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Seals the value.
     *
     * @param value the value, or {@code null}
     * @return the sealed bytes in base64, or {@code null}
     */
    @Override
    public String convertToDatabaseColumn(String value) {
        return value == null ? null
            : Base64.getEncoder().encodeToString(KmipFieldEncryption.seal(value.getBytes(StandardCharsets.UTF_8), context));
    }

    /**
     * Opens the column.
     *
     * @param column the sealed bytes in base64, or {@code null}
     * @return the value, or {@code null}
     * @throws io.github.kmipkit.KmipException kind {@code INTEGRITY} when it does not open (see {@link Envelope#open})
     */
    @Override
    public String convertToEntityAttribute(String column) {
        return column == null ? null
            : new String(KmipFieldEncryption.open(Base64.getDecoder().decode(column), context), StandardCharsets.UTF_8);
    }
}

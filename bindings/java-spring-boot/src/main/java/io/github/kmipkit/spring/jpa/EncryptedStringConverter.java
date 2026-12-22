package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.Envelope;
import jakarta.persistence.AttributeConverter;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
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
     * @throws IllegalArgumentException if the value is not valid Unicode (half a surrogate pair)
     */
    @Override
    public String convertToDatabaseColumn(String value) {
        if (value == null) {
            return null;
        }
        byte[] text;
        try {
            // Not getBytes, which writes ? for what it cannot encode.
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(value));
            text = new byte[encoded.remaining()];
            encoded.get(text);
        } catch (CharacterCodingException failure) {
            throw notUnicode(failure);
        }
        return Base64.getEncoder().encodeToString(KmipFieldEncryption.seal(text, context));
    }

    /**
     * Opens the column.
     *
     * @param column the sealed bytes in base64, or {@code null}
     * @return the value, or {@code null}
     * @throws IllegalArgumentException if what was sealed is not UTF-8
     * @throws io.github.kmipkit.KmipException kind {@code INTEGRITY} when it does not open (see {@link Envelope#open})
     */
    @Override
    public String convertToEntityAttribute(String column) {
        if (column == null) {
            return null;
        }
        byte[] opened = KmipFieldEncryption.open(Base64.getDecoder().decode(column), context);
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(opened)).toString();
        } catch (CharacterCodingException failure) {
            throw notUnicode(failure);
        }
    }

    private IllegalArgumentException notUnicode(CharacterCodingException failure) {
        return new IllegalArgumentException(
            new String(context, StandardCharsets.UTF_8) + ": the text is not valid Unicode", failure);
    }
}

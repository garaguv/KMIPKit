package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.Envelope;
import jakarta.persistence.AttributeConverter;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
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
        this.context = utf8(context, "the context of an encrypted column is not valid Unicode");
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
        byte[] text = utf8(value, column() + ": the text is not valid Unicode");
        try {
            return Base64.getEncoder().encodeToString(KmipFieldEncryption.seal(text, context));
        } finally {
            Arrays.fill(text, (byte) 0);
        }
    }

    /**
     * Opens the column.
     *
     * @param column the sealed bytes in base64, or {@code null}
     * @return the value, or {@code null}
     * @throws IllegalArgumentException if the column is not base64, or what was sealed is not UTF-8
     * @throws io.github.kmipkit.KmipException kind {@code INTEGRITY} when it does not open (see {@link Envelope#open})
     */
    @Override
    public String convertToEntityAttribute(String column) {
        if (column == null) {
            return null;
        }
        byte[] sealed;
        try {
            sealed = Base64.getDecoder().decode(column);
        } catch (IllegalArgumentException failure) {
            // Not as the cause: its text has a character of the column, which may hold a value in clear.
            throw new IllegalArgumentException(column() + ": the column does not hold a sealed value: it is not base64");
        }
        byte[] opened = KmipFieldEncryption.open(sealed, context);
        CharBuffer chars = null;
        try {
            chars = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(opened));
            return chars.toString();
        } catch (CharacterCodingException failure) {
            throw new IllegalArgumentException(column() + ": the text is not valid Unicode");
        } finally {
            Arrays.fill(opened, (byte) 0);
            // The decoder's copy too, as utf8 wipes the encoder's.
            if (chars != null && chars.hasArray()) {
                Arrays.fill(chars.array(), '\0');
            }
        }
    }

    private String column() {
        return new String(context, StandardCharsets.UTF_8);
    }

    /** Not getBytes, which writes ? for what it cannot encode. */
    static byte[] utf8(String text, String wrong) {
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(text));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            Arrays.fill(encoded.array(), (byte) 0);
            return bytes;
        } catch (CharacterCodingException failure) {
            throw new IllegalArgumentException(wrong);
        }
    }
}

package io.github.kmipkit.verify;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * The little of ASN.1 DER the suite writes and reads: certificates,
 * certificate requests, and the encodings of public and private keys.
 *
 * <p>By hand because the JDK has no public API to build an X.509 certificate
 * or a PKCS#10 request, nor to read the structure of a key it does not know
 * (an elliptic curve the JDK dropped, such as secp256k1). OpenSSL does both
 * for the Rust and C verifiers.
 */
public final class Der {
    private Der() {}

    public static final int INTEGER = 0x02;
    public static final int BIT_STRING = 0x03;
    public static final int OCTET_STRING = 0x04;
    public static final int NULL = 0x05;
    public static final int OID = 0x06;
    public static final int UTF8_STRING = 0x0C;
    public static final int PRINTABLE_STRING = 0x13;
    public static final int IA5_STRING = 0x16;
    public static final int UTC_TIME = 0x17;
    public static final int GENERALIZED_TIME = 0x18;
    public static final int SEQUENCE = 0x30;
    public static final int SET = 0x31;

    // ---- Writing

    /** One element: its tag, its length and its contents. */
    public static byte[] tlv(int tag, byte[]... contents) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] part : contents) {
            body.writeBytes(part);
        }
        int length = body.size();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (length < 0x80) {
            out.write(length);
        } else {
            byte[] bytes = BigInteger.valueOf(length).toByteArray();
            int start = bytes[0] == 0 ? 1 : 0;
            out.write(0x80 | (bytes.length - start));
            out.write(bytes, start, bytes.length - start);
        }
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }

    public static byte[] sequence(byte[]... elements) {
        return tlv(SEQUENCE, elements);
    }

    public static byte[] set(byte[]... elements) {
        return tlv(SET, elements);
    }

    public static byte[] integer(BigInteger value) {
        return tlv(INTEGER, value.toByteArray());
    }

    public static byte[] integer(long value) {
        return integer(BigInteger.valueOf(value));
    }

    /** An unsigned big-endian number as an INTEGER. */
    public static byte[] integer(byte[] unsigned) {
        return integer(new BigInteger(1, unsigned));
    }

    public static byte[] nullValue() {
        return new byte[] {NULL, 0};
    }

    public static byte[] octetString(byte[] bytes) {
        return tlv(OCTET_STRING, bytes);
    }

    /** A BIT STRING of whole bytes. */
    public static byte[] bitString(byte[] bytes) {
        return tlv(BIT_STRING, new byte[] {0}, bytes);
    }

    public static byte[] utf8(String text) {
        return tlv(UTF8_STRING, text.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] printable(String text) {
        return tlv(PRINTABLE_STRING, text.getBytes(StandardCharsets.US_ASCII));
    }

    /** A UTCTime, as OpenSSL writes the validity of a certificate: YYMMDDHHMMSSZ. */
    public static byte[] utcTime(ZonedDateTime time) {
        return tlv(UTC_TIME, time.format(DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'"))
            .getBytes(StandardCharsets.US_ASCII));
    }

    /** [n] EXPLICIT: a constructed context-specific element around {@code inner}. */
    public static byte[] explicit(int n, byte[]... inner) {
        return tlv(0xA0 | n, inner);
    }

    /** An OBJECT IDENTIFIER from its dotted text: "1.2.840.113549.1.1.1". */
    public static byte[] oid(String dotted) {
        String[] parts = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            long value = Long.parseLong(parts[i]);
            byte[] groups = new byte[10];
            int count = 0;
            do {
                groups[count++] = (byte) (value & 0x7F);
                value >>>= 7;
            } while (value != 0);
            for (int g = count - 1; g >= 0; g--) {
                out.write(groups[g] | (g > 0 ? 0x80 : 0));
            }
        }
        return tlv(OID, out.toByteArray());
    }

    // ---- Reading

    /**
     * One element read from DER: its tag, its contents, and the whole of it
     * as it was written.
     */
    public record Node(int tag, byte[] content, byte[] encoded) {
        /** Whether it holds other elements (SEQUENCE, SET, [n] EXPLICIT). */
        public boolean constructed() {
            return (tag & 0x20) != 0;
        }

        /** The elements inside a constructed one. */
        public List<Node> children() {
            List<Node> children = new ArrayList<>();
            int at = 0;
            while (at < content.length) {
                Node child = read(content, at);
                children.add(child);
                at += child.encoded.length;
            }
            return children;
        }

        /** The element inside an OCTET STRING, a BIT STRING or a [n] EXPLICIT. */
        public Node inner() {
            return parse(tag == BIT_STRING ? bits() : content);
        }

        /** The value of an INTEGER. */
        public BigInteger integer() {
            expect(INTEGER);
            return new BigInteger(content);
        }

        /** The bytes of a BIT STRING of whole bytes. */
        public byte[] bits() {
            expect(BIT_STRING);
            if (content.length == 0 || content[0] != 0) {
                throw new IllegalArgumentException("DER: a BIT STRING that is not of whole bytes");
            }
            return java.util.Arrays.copyOfRange(content, 1, content.length);
        }

        /** The bytes of an OCTET STRING. */
        public byte[] octets() {
            expect(OCTET_STRING);
            return content.clone();
        }

        /** The dotted text of an OBJECT IDENTIFIER. */
        public String oid() {
            expect(OID);
            StringBuilder dotted = new StringBuilder();
            long value = 0;
            boolean first = true;
            for (byte b : content) {
                value = (value << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) {
                    if (first) {
                        long top = Math.min(value / 40, 2);
                        dotted.append(top).append('.').append(value - top * 40);
                        first = false;
                    } else {
                        dotted.append('.').append(value);
                    }
                    value = 0;
                }
            }
            return dotted.toString();
        }

        /** The text of a string type. */
        public String text() {
            return new String(content, StandardCharsets.UTF_8);
        }

        private void expect(int wanted) {
            if (tag != wanted) {
                throw new IllegalArgumentException(
                    String.format("DER: expected the tag 0x%02X, found 0x%02X", wanted, tag));
            }
        }
    }

    /**
     * Reads one element that is the whole of {@code der}.
     *
     * @throws IllegalArgumentException if it is not DER, or there is more after it
     */
    public static Node parse(byte[] der) {
        Node node = read(der, 0);
        if (node.encoded.length != der.length) {
            throw new IllegalArgumentException("DER: " + (der.length - node.encoded.length) + " bytes after the end");
        }
        return node;
    }

    private static Node read(byte[] der, int at) {
        if (at + 2 > der.length) {
            throw new IllegalArgumentException("DER: the data ends in a header");
        }
        int tag = der[at] & 0xFF;
        if ((tag & 0x1F) == 0x1F) {
            throw new IllegalArgumentException("DER: tags of more than one byte are not read");
        }
        int length = der[at + 1] & 0xFF;
        int header = 2;
        if (length >= 0x80) {
            int count = length & 0x7F;
            if (count == 0 || count > 4 || at + 2 + count > der.length) {
                throw new IllegalArgumentException("DER: a length that cannot be read");
            }
            length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (der[at + 2 + i] & 0xFF);
            }
            header += count;
        }
        if (length < 0 || at + header + length > der.length) {
            throw new IllegalArgumentException("DER: an element longer than the data");
        }
        byte[] content = java.util.Arrays.copyOfRange(der, at + header, at + header + length);
        byte[] encoded = java.util.Arrays.copyOfRange(der, at, at + header + length);
        return new Node(tag, content, encoded);
    }
}

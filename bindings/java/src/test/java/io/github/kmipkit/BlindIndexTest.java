package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** The blind index (docs/blind-index.md), with the vectors every language checks. */
class BlindIndexTest {
    private static byte[] hex(String digits) {
        return digits.equals("-") ? new byte[0] : HexFormat.of().parseHex(digits);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void commonBlindIndexVectors() throws IOException {
        try (Client client = Client.connect(EnvelopeTest.options());
             Envelope envelope = new Envelope(EnvelopeTest.kmsKey(client))) {
            byte[] key = null;
            int checked = 0;
            for (String line : Files.readAllLines(TestServer.repository().resolve("docs/blind-index/vectors.txt"))) {
                String[] words = line.split(" ");
                if (words[0].equals("#")) {
                    continue;
                }
                if (words[0].equals("key")) {
                    key = envelope.seal(client, hex(words[1]), utf8("kmipkit blind index key 1"));
                    continue;
                }
                byte[] value = hex(words[2]);
                try (BlindIndex index = new BlindIndex(envelope, client, key, hex(words[1]))) {
                    assertEquals(words[3], index.fingerprint(value), line);
                    if (words[0].equals("text")) {
                        assertEquals(words[3], index.fingerprint(new String(value, StandardCharsets.UTF_8)), line);
                    }
                }
                checked++;
            }
            assertEquals(15, checked);
        }
    }

    /** The fingerprint of {@code a}, or null if the key is not of the column. */
    private static String made(Supplier<BlindIndex> opening) {
        try (BlindIndex index = opening.get()) {
            return index.fingerprint("a");
        } catch (KmipException refused) {
            assertEquals(ErrorKind.INTEGRITY, refused.kind());
            return null;
        }
    }

    @Test
    void commonMadeByAnOlderVersion() throws IOException {
        TestServer test = TestServer.get();
        int port = Integer.parseInt(test.ask("envelope").split(" ")[1]);
        try (Client client = Client.connect(test.options().port(port));
             Envelope envelope = new Envelope("vector-kms-key")) {
            for (String[] row : Cases.rows("made_by_an_older_version")) {
                byte[] column = hex(row[1]);
                byte[] value = hex(row[2]);
                byte[] made = hex(row[3]);
                if (row[0].equals("value")) {
                    assertArrayEquals(value, envelope.open(client, made, column));
                    continue;
                }
                try (BlindIndex index = new BlindIndex(envelope, client, made, column)) {
                    assertEquals(row[4], index.fingerprint(value));
                }
                if (row[0].equals("any")) {
                    assertEquals(ErrorKind.INTEGRITY, assertThrows(KmipException.class,
                        () -> BlindIndex.openBound(envelope, client, made, column)).kind());
                    continue;
                }
                try (BlindIndex index = BlindIndex.openBound(envelope, client, made, column)) {
                    assertEquals(row[4], index.fingerprint(value));
                }
            }
        }
    }

    @Test
    void commonBlindIndexKeyOfAColumn() throws IOException {
        byte[] iban = utf8("customers.iban");
        byte[] email = utf8("customers.email");
        try (Client client = Client.connect(EnvelopeTest.options());
             Envelope envelope = new Envelope(EnvelopeTest.kmsKey(client))) {
            BiFunction<byte[], byte[], String> any = (key, column) -> made(() -> new BlindIndex(envelope, client, key, column));
            BiFunction<byte[], byte[], String> bound = (key, column) -> made(() -> BlindIndex.openBound(envelope, client, key, column));

            byte[] ofIban = BlindIndex.newKey(envelope, client, iban);
            assertNotNull(any.apply(ofIban, iban));
            assertEquals(any.apply(ofIban, iban), bound.apply(ofIban, iban));
            assertNull(any.apply(ofIban, email));
            assertNull(bound.apply(ofIban, email));

            byte[] ofAny = BlindIndex.newKeyForAnyColumn(envelope, client);
            assertNotNull(any.apply(ofAny, iban));
            assertNull(bound.apply(ofAny, iban));
            String before = any.apply(ofAny, email);
            assertNotNull(before);

            byte[] ofEmail = BlindIndex.bindKey(envelope, client, ofAny, email);
            assertEquals(before, any.apply(ofEmail, email));
            assertEquals(before, bound.apply(ofEmail, email));
            assertNull(any.apply(ofEmail, iban));
            assertNull(bound.apply(ofEmail, iban));

            byte[] none = new byte[0];
            for (Executable unnamed : List.<Executable>of(() -> BlindIndex.newKey(envelope, client, none),
                () -> BlindIndex.bindKey(envelope, client, ofAny, none),
                () -> BlindIndex.openBound(envelope, client, ofIban, none))) {
                assertEquals(ErrorKind.CONFIGURATION, assertThrows(KmipException.class, unnamed).kind());
            }

            byte[] key = new byte[32];
            Arrays.fill(key, (byte) 7);
            for (String[] row : Cases.rows("blind_index_key_of_a_column")) {
                byte[] sealed = envelope.seal(client, key, hex(row[0]));
                assertEquals(row[1].equals("-") ? null : row[2], any.apply(sealed, iban));
                assertEquals(row[1].equals("bound") ? row[2] : null, bound.apply(sealed, iban));
            }
        }
    }

    @Test
    void aNewKeyOutlivesItsKmsKeyAndWhatIsNoKeyDoesNotOpen() {
        try (Client client = Client.connect(EnvelopeTest.options())) {
            String old = EnvelopeTest.kmsKey(client);
            String rotated = EnvelopeTest.kmsKey(client);
            try (Envelope first = new Envelope(old); Envelope second = new Envelope(rotated)) {
                byte[] key = BlindIndex.newKeyForAnyColumn(first, client);
                BlindIndex index = new BlindIndex(first, client, key, utf8("t.c"));
                String fingerprint = index.fingerprint("a value");
                assertNull(index.fingerprint((String) null));
                assertNull(index.fingerprint((byte[]) null));
                assertEquals(ErrorKind.INVALID_ARGUMENT,
                    assertThrows(KmipException.class, () -> index.fingerprint("half \ud83d")).kind());
                index.close();
                assertThrows(IllegalStateException.class, () -> index.fingerprint("a value"));
                try (BlindIndex moved = new BlindIndex(second, client, first.rewrap(client, key, rotated), utf8("t.c"))) {
                    assertEquals(fingerprint, moved.fingerprint("a value"));
                }
                byte[] value = first.seal(client, new byte[32], utf8("t.c"));
                assertEquals(ErrorKind.INTEGRITY,
                    assertThrows(KmipException.class, () -> new BlindIndex(first, client, value, utf8("t.c"))).kind());
                assertArrayEquals(new byte[32], first.open(client, value, utf8("t.c")));
            }
        }
    }
}

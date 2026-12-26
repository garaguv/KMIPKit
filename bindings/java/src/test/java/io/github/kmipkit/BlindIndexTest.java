package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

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

    @Test
    void aNewKeyOutlivesItsKmsKeyAndWhatIsNoKeyDoesNotOpen() {
        try (Client client = Client.connect(EnvelopeTest.options())) {
            String old = EnvelopeTest.kmsKey(client);
            String rotated = EnvelopeTest.kmsKey(client);
            try (Envelope first = new Envelope(old); Envelope second = new Envelope(rotated)) {
                byte[] key = BlindIndex.newKey(first, client);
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

package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

/**
 * The start of an answer that cannot be read, kept in the exception when a
 * level says so ({@code keepUnreadAnswer}), against the server whose answers
 * cannot be read ({@code --unreadable}).
 */
class UnreadAnswerTest {
    private static final String JSON =
        "{\"tag\":\"ResponseMessage\",\"value\":[{\"tag\":\"NoSuchTag\",\"type\":\"TextString\",\"value\":\"hunter2\"}]}";
    private static final String XML =
        "<ResponseMessage><NoSuchTag type=\"TextString\" value=\"hunter2\"/></ResponseMessage>";
    private static final byte[] TTLV = {
        0x42, 0x00, 0x7B, 0x01, 0x00, 0x00, 0x00, 0x08, 0x42, 0x00, 0x7B, (byte) 0xFF, 0x00, 0x00, 0x00, 0x00,
    };

    private static QueryRequest query() {
        return new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
    }

    /** What a query to the unreadable server throws, with {@code call}. */
    private static KmipException unread(Client client, Call call) {
        KmipException error = assertThrows(KmipException.class, () -> client.send(query(), call));
        assertEquals(ErrorKind.INVALID_RESPONSE, error.kind(), error.toString());
        return error;
    }

    /** Nothing the exception shows by itself has the answer. */
    private static void notShown(KmipException error) {
        for (String text : new String[] {error.getMessage(), error.hint(), error.toString(),
                String.valueOf(error.unreadAnswer().orElse(null))}) {
            assertFalse(text != null && text.contains("hunter2"), text);
        }
    }

    @Test
    void offByDefault() {
        try (Client client = Client.connect(TestServer.get().unreadableOptions(Encoding.JSON))) {
            KmipException error = unread(client, null);
            assertTrue(error.unreadAnswer().isEmpty());
            // The hint says how to see it, in the names of Java.
            assertTrue(error.hint().contains("`ClientOptions.keepUnreadAnswer` or `Call.keepUnreadAnswer`"),
                error.hint());
            assertTrue(error.hint().contains("KmipException.unreadAnswer()"), error.hint());
            assertFalse(error.hint().contains("kmip_"), error.hint());
            assertFalse(error.hint().contains("keep_unread_answer"), error.hint());
        }
    }

    @Test
    void theConnectionKeepsItsStart() {
        List<Event> events = new CopyOnWriteArrayList<>();
        ClientOptions options = TestServer.get().unreadableOptions(Encoding.JSON).keepUnreadAnswer(9)
            .trace(events::add);
        try (Client client = Client.connect(options)) {
            KmipException error = unread(client, null);
            UnreadAnswer answer = error.unreadAnswer().orElseThrow();
            assertEquals(Encoding.JSON, answer.encoding());
            assertArrayEquals(JSON.substring(0, 9).getBytes(StandardCharsets.UTF_8), answer.bytes());
            assertEquals(93, answer.length());
            assertTrue(answer.isTruncated());
            assertEquals(JSON.substring(0, 9) + "\n[truncated: 9 of 93 bytes kept]", answer.text());
            assertEquals("UnreadAnswer[encoding=JSON, length=93, kept=9, bytes=<redacted>]", answer.toString());
            notShown(error);
            // Each call: the connection was closed after the answer, and opened again.
            assertTrue(unread(client, null).unreadAnswer().isPresent());
        }
        for (Event event : events) {
            assertFalse(event.toString().contains("hunter2"), event.toString());
        }
    }

    @Test
    void aCallComesBeforeTheConnection() {
        try (Client client = Client.connect(TestServer.get().unreadableOptions(Encoding.XML).keepUnreadAnswer(9))) {
            UnreadAnswer whole = unread(client, new Call().keepUnreadAnswer(4096)).unreadAnswer().orElseThrow();
            assertEquals(Encoding.XML, whole.encoding());
            assertEquals(XML, whole.text());
            assertEquals(81, whole.length());
            assertFalse(whole.isTruncated());
            // 0 keeps nothing, over the connection.
            assertTrue(unread(client, new Call().keepUnreadAnswer(0)).unreadAnswer().isEmpty());
            // Null leaves it to the connection.
            assertEquals(9, unread(client, new Call().keepUnreadAnswer(null)).unreadAnswer().orElseThrow()
                .bytes().length);
            // The raw send keeps it too.
            KmipException raw = assertThrows(KmipException.class,
                () -> client.sendRaw(query(), new Call().keepUnreadAnswer(4096)));
            assertEquals(XML, raw.unreadAnswer().orElseThrow().text());
        }
    }

    @Test
    void ttlvIsKeptAsBytesAndShownInHexadecimal() {
        try (Client client = Client.connect(TestServer.get().unreadableOptions(Encoding.TTLV))) {
            KmipException error = unread(client, new Call().keepUnreadAnswer(UnreadAnswer.MAX));
            UnreadAnswer answer = error.unreadAnswer().orElseThrow();
            assertEquals(Encoding.TTLV, answer.encoding());
            assertArrayEquals(TTLV, answer.bytes());
            assertEquals(16, answer.length());
            assertFalse(answer.isTruncated());
            assertEquals("42007B010000000842007BFF00000000", answer.text());
            assertFalse(error.toString().contains("42007B"), error.toString());
            assertFalse(error.getMessage().contains("42007B"), error.getMessage());
            // The program erases its copy.
            answer.erase();
            assertArrayEquals(new byte[16], answer.bytes());
            assertTrue(answer.text().chars().allMatch(c -> c == 0), answer.text());
        }
    }

    @Test
    void aBatchAndAnAsynchronousPoolKeepItToo() throws Exception {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.unreadableOptions(Encoding.JSON));
             Batch batch = client.batch()) {
            batch.keepUnreadAnswer(4096);
            batch.add(query());
            KmipException error = assertThrows(KmipException.class, batch::send);
            assertEquals(JSON, error.unreadAnswer().orElseThrow().text());
        }
        try (AsyncPool pool = AsyncPool.open(server.unreadableOptions(Encoding.JSON), 1)) {
            CompletionException failed = assertThrows(CompletionException.class,
                () -> pool.send(query(), new Call().keepUnreadAnswer(4096)).join());
            KmipException error = assertInstanceOf(KmipException.class, failed.getCause());
            assertEquals(JSON, error.unreadAnswer().orElseThrow().text());
        }
    }

    @Test
    void theAgreementOnTheVersionKeepsIt() {
        // Without a version, connecting asks the server; with ONLY_REFUSALS an
        // answer that cannot be read ends it, and the exception keeps it.
        ClientOptions options = TestServer.get().unreadableOptions(Encoding.JSON).versions()
            .negotiation(Negotiation.ONLY_REFUSALS).keepUnreadAnswer(4096);
        KmipException error = assertThrows(KmipException.class, () -> {
            try (Client client = Client.connect(options)) {
                client.send(query());
            }
        });
        assertEquals(ErrorKind.INVALID_RESPONSE, error.kind(), error.toString());
        assertEquals(JSON, error.unreadAnswer().orElseThrow().text());
        notShown(error);
    }

    @Test
    void theSettingsCarryIt() {
        Settings keep = new Settings().keepUnreadAnswer(5);
        assertEquals(5, keep.keepUnreadAnswer());
        assertNull(new Settings().keepUnreadAnswer());
        assertEquals(5, new Settings().or(keep).keepUnreadAnswer());
        assertEquals(0, new Settings().keepUnreadAnswer(0).or(keep).keepUnreadAnswer());
        assertEquals("Settings[keepUnreadAnswer=5]", keep.toString());
        assertThrows(IllegalArgumentException.class, () -> new Settings().keepUnreadAnswer(-1));
        assertThrows(IllegalArgumentException.class, () -> new Call().keepUnreadAnswer(-1));
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().keepUnreadAnswer(-1));
        for (Profile profile : Profile.all()) {
            assertNull(profile.settings().keepUnreadAnswer(), profile.toString());
        }

        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options())) {
            assertNull(client.settings().keepUnreadAnswer());
        }
        try (Client client = Client.connect(server.unreadableOptions(Encoding.JSON).settings(keep))) {
            assertEquals(5, client.settings().keepUnreadAnswer());
            assertEquals(5, unread(client, null).unreadAnswer().orElseThrow().bytes().length);
            client.setSettings(new Settings().keepUnreadAnswer(0));
            assertEquals(0, client.settings().keepUnreadAnswer());
            assertTrue(unread(client, null).unreadAnswer().isEmpty());
            // A call's settings say it as the setter does.
            assertEquals(7, unread(client, new Call().settings(new Settings().keepUnreadAnswer(7)))
                .unreadAnswer().orElseThrow().bytes().length);
        }
    }

    @Test
    void aSerializedExceptionDoesNotCarryIt() throws IOException, ClassNotFoundException {
        KmipException error;
        try (Client client = Client.connect(TestServer.get().unreadableOptions(Encoding.JSON))) {
            error = unread(client, new Call().keepUnreadAnswer(4096));
        }
        assertTrue(error.unreadAnswer().isPresent());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(error);
        }
        byte[] serialized = bytes.toByteArray();
        assertFalse(new String(serialized, StandardCharsets.ISO_8859_1).contains("hunter2"));
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(serialized))) {
            KmipException read = (KmipException) in.readObject();
            assertTrue(read.unreadAnswer().isEmpty());
            assertEquals(error.getMessage(), read.getMessage());
        }
    }
}

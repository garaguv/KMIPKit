package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import org.junit.jupiter.api.Test;

/** The answer of a <em>Poll</em>, read as the response of the operation polled. */
class PollTest {
    @Test
    void theAnswerIsTheResponseOfTheOperationPolled() {
        int vendor = 0x540001;
        byte[] message = {1, 2};
        PollResponse polled = new PollResponse(
            List.of(Item.text(Tag.UNIQUE_IDENTIFIER, "made-1"),
                Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)),
            message, null, null,
            List.of(Item.integer(vendor, 7)), List.of(Item.integer(Tag.STATE, 1)));
        CreateResponse created = CreateResponse.fromPoll(polled);
        assertEquals("made-1", created.uniqueIdentifier().text());
        assertEquals(vendor, created.extensions().get(0).tag());
        assertEquals(Tag.STATE, created.unreadAttributes().get(0).tag());
        assertArrayEquals(message, created.rawTtlv());
        assertNull(created.rawJson());

        KmipException other = assertThrows(KmipException.class, () -> DestroyResponse.fromPoll(polled));
        assertEquals(ErrorKind.INVALID_ARGUMENT, other.kind());
        assertTrue(other.getMessage().contains("Object Type"), other.getMessage());

        // KMIP 3.0 writes an identifier in another way.
        assertEquals("made-1", CreateResponse.fromPoll(polled, KmipVersion.V2_1).uniqueIdentifier().text());
        other = assertThrows(KmipException.class, () -> CreateResponse.fromPoll(polled, KmipVersion.V3_0));
        assertEquals(ErrorKind.INVALID_ARGUMENT, other.kind());
    }
}

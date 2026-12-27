package io.github.kmipkit;

import io.github.kmipkit.types.MessageExtension;
import java.util.List;

/**
 * The response of an operation: one record for each operation of KMIP,
 * generated from the C ABI ({@link GetResponse}, {@link CreateResponse}...).
 * Besides its fields, every response has what this interface gives.
 */
public interface Response {
    /**
     * The response message as it arrived, if it was TTLV.
     *
     * @return the bytes, or null
     */
    byte[] rawTtlv();

    /**
     * The response message as it arrived, if it was JSON.
     *
     * @return the UTF-8 text, or null
     */
    byte[] rawJson();

    /**
     * The response message as it arrived, if it was XML.
     *
     * @return the UTF-8 text, or null
     */
    byte[] rawXml();

    /**
     * The fields of the response with a vendor's tag.
     *
     * @return the items, maybe none
     */
    List<Item> extensions();

    /**
     * The attributes the library could not read, when the client keeps them
     * ({@link UnreadableAttributes#KEEP}).
     *
     * @return the items, maybe none
     */
    List<Item> unreadAttributes();

    /**
     * The <em>Message Extensions</em> of the answer that are not critical,
     * what a vendor says beside the payload. An answer with a critical one is
     * an error.
     *
     * @return the extensions, maybe none
     */
    List<MessageExtension> messageExtensions();
}

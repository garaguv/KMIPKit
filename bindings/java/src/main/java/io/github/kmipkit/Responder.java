package io.github.kmipkit;

/**
 * A {@link Transport} on which the server can send requests, once the two ends
 * have exchanged roles: what {@link Client#serve} asks of the transport of the
 * program. The messages are in the transport's {@link Transport#encoding}.
 *
 * <p>From 1.4.0 on.
 */
public interface Responder {
    /**
     * Waits for the next request message of the server.
     *
     * @return the message; null if the server closed the connection
     * @throws Exception if it could not be read: {@code serve} fails with
     *     {@link ErrorKind#CONNECTION} and its message
     */
    byte[] receive() throws Exception;

    /**
     * Sends the response to the request just received.
     *
     * @param response the message, filled with zeros as soon as this returns
     *     or throws
     * @throws Exception if it could not be sent: {@code serve} fails with
     *     {@link ErrorKind#CONNECTION} and its message
     */
    void reply(byte[] response) throws Exception;

    /**
     * The largest message {@link #receive} may give, in bytes: a larger one
     * ends {@code serve}. Asked once, by {@link Client#over}. From 1.5.0 on.
     *
     * @return the size; 0, the default, is 16 MiB
     */
    default long maxMessageSize() {
        return 0;
    }

    /**
     * The deepest nesting of such a message, in levels. Asked once, by
     * {@link Client#over}. From 1.5.0 on.
     *
     * @return the levels; 0, the default, is 64. More than 128 is 128
     */
    default long maxDepth() {
        return 0;
    }

    /**
     * The most items of such a message, counting each structure and each
     * field. Asked once, by {@link Client#over}. From 1.6.0 on.
     *
     * @return how many; 0, the default, is 262,144, or one for each 64 bytes
     *     of {@link #maxMessageSize} if that is more
     */
    default long maxMessageItems() {
        return 0;
    }
}

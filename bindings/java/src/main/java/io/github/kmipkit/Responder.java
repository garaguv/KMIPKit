package io.github.kmipkit;

/**
 * A {@link Transport} on which the server can send requests, once the two ends
 * have exchanged roles: what {@link Client#serve} asks of the transport of the
 * program. The messages are in the transport's {@link Transport#encoding}.
 *
 * <p>From 1.4.0 on; with an older kmipkit_c, {@code serve} fails as over a
 * transport that is none.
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
}

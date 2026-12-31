package io.github.kmipkit;

/**
 * A piece of plaintext that nobody has verified: what {@link DecryptParts#add} gives.
 *
 * <p>A server may give it before it looks at the tag, and if {@code finish} is refused all
 * of it is false. Without a tag (CBC, CTR) nothing ever says that it is right. Its text
 * does not show it. From 2.0.0 on.
 */
public final class Unverified {
    private final byte[] data;

    Unverified(byte[] data) {
        this.data = data;
    }

    /**
     * The plaintext: to keep apart until {@code finish} ends well. Without a tag, nothing
     * verifies it.
     *
     * @return the bytes
     */
    public byte[] unverifiedBytes() {
        return data;
    }

    @Override
    public String toString() {
        return "<unverified>";
    }
}

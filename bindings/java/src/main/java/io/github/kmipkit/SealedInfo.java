package io.github.kmipkit;

/**
 * What sealed data of an {@link Envelope} says of itself, read without the
 * KMS ({@code kmip_sealed_info} in C). Nothing of it is authenticated until
 * the data is opened.
 *
 * @param key the <em>Unique Identifier</em> of the KMS key it names
 * @param segmentSize the size of its segments
 * @param headerSize the size of its header
 * @param sealedSize its size, header included
 * @param plaintextSize the size of the data once opened
 */
public record SealedInfo(String key, long segmentSize, long headerSize, long sealedSize, long plaintextSize) {
    /**
     * What it says, on one line: whoever wrote the data chose the key it names,
     * so a control character of it is escaped.
     */
    @Override
    public String toString() {
        return "SealedInfo[key=" + Item.onOneLine(key) + ", segmentSize=" + segmentSize + ", headerSize=" + headerSize
            + ", sealedSize=" + sealedSize + ", plaintextSize=" + plaintextSize + "]";
    }
}

package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Finds a row by the exact value of an encrypted column ({@code
 * kmip_blind_index} in C): a second column holds a keyed fingerprint of the
 * value (HMAC-SHA-256), always the same for the same value.
 *
 * <pre>{@code
 * byte[] sealedKey = BlindIndex.newKey(envelope, client); // once, and kept
 *
 * BlindIndex ibans = new BlindIndex(envelope, client, sealedKey, "customers.iban".getBytes(UTF_8));
 * String fingerprint = ibans.fingerprint("ES9121000418450200051332");
 * // INSERT ... (iban, iban_fingerprint), and WHERE iban_fingerprint = ?
 * }</pre>
 *
 * <p><strong>Equal values are seen as equal</strong> by whoever reads the
 * table, and how often each appears: a column of few possible values must not
 * have one. docs/blind-index.md says what else it reveals.
 *
 * <p>One index is of one column, and used by many threads at once. The KMS is
 * asked only to make it. Since kmipkit_c 1.3.0.
 */
@SuppressWarnings("restricted")
public final class BlindIndex implements AutoCloseable {
    private final Handle handle;
    /** Calls share the index; closing has it alone. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    /**
     * The index of one column, with one <em>Decrypt</em> of the client. The
     * envelope and the client are not needed after this.
     *
     * @param envelope the envelope that sealed the key, or that accepts its KMS key
     * @param client the client, its own or one of a pool
     * @param sealedKey what {@link #newKey} gave
     * @param context the name of the column, as {@code customers.iban}: equal
     *     values of columns with different contexts have different fingerprints
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not such a key
     */
    public BlindIndex(Envelope envelope, Client client, byte[] sealedKey, byte[] context) {
        Objects.requireNonNull(sealedKey, "sealedKey");
        Objects.requireNonNull(context, "context");
        MemorySegment opened = envelope.call(client, (sealer, pointer, marshal, error) -> {
            MemorySegment out = marshal.pointer();
            KmipException.check(Native.kmip_blind_index_open(sealer, pointer, marshal.cBytes(sealedKey),
                sealedKey.length, marshal.cBytes(context), context.length, out, error), error);
            return out.get(ADDRESS, 0);
        });
        this.handle = new Handle(this, opened, Native::kmip_blind_index_free, null);
    }

    /**
     * A new random key for the fingerprints, sealed by the envelope with one
     * <em>Encrypt</em> of the client. The program keeps it, and every program
     * that uses the column needs the same: if it is lost, every fingerprint must
     * be computed again. {@link Envelope#rewrap} moves it to another KMS key,
     * and the fingerprints do not change.
     *
     * @param envelope the envelope
     * @param client the client
     * @return the sealed key
     * @throws KmipException if it cannot be sealed
     */
    public static byte[] newKey(Envelope envelope, Client client) {
        return envelope.call(client, (sealer, pointer, marshal, error) -> {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            try {
                KmipException.check(Native.kmip_blind_index_new_key(sealer, pointer, buffer, error), error);
                return Read.buffer(buffer);
            } finally {
                Native.kmip_buffer_free(buffer);
            }
        });
    }

    /**
     * The fingerprint of a text, that of its UTF-8. Upper case, accents and
     * spaces count: write a value in one way before this, when it is stored and
     * when it is looked for.
     *
     * @param value the text, or {@code null}
     * @return 64 hexadecimal digits in lower case, or {@code null}
     */
    public String fingerprint(String value) {
        if (value == null) {
            return null;
        }
        Marshal.checkSurrogates(value, "value");
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        try {
            return fingerprint(utf8);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    /**
     * The fingerprint of bytes.
     *
     * @param value the bytes, or {@code null}
     * @return 64 hexadecimal digits in lower case, or {@code null}
     */
    public String fingerprint(byte[] value) {
        if (value == null) {
            return null;
        }
        lock.readLock().lock();
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_blind_index_fingerprint(handle.get("index"), marshal.cBytes(value),
                value.length, out, error), error);
            return Read.ownedText(out.get(ADDRESS, 0));
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /** Frees the index, erasing its key. Waits for the calls running. */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            handle.close();
        } finally {
            lock.writeLock().unlock();
        }
    }
}

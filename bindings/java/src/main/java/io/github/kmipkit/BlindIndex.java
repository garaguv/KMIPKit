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
 * byte[] column = "customers.iban".getBytes(UTF_8);
 * byte[] sealedKey = BlindIndex.newKey(envelope, client, column); // once, and kept
 *
 * BlindIndex ibans = new BlindIndex(envelope, client, sealedKey, column);
 * String fingerprint = ibans.fingerprint("ES9121000418450200051332");
 * // INSERT ... (iban, iban_fingerprint), and WHERE iban_fingerprint = ?
 * }</pre>
 *
 * <p><strong>Equal values are seen as equal</strong> by whoever reads the
 * table, and how often each appears: a column of few possible values must not
 * have one. docs/blind-index.md says what else it reveals.
 *
 * <p>One index is of one column, and used by many threads at once. The KMS is
 * asked only to make it, and less than each method says if the envelope reuses
 * its data keys or keeps them in its cache.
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
     *     values of columns with different contexts have different fingerprints,
     *     and the key of another column does not open
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not such a key.
     *     One of no column opens for any, and a line of the logs says so:
     *     {@link #openBound} takes none
     */
    public BlindIndex(Envelope envelope, Client client, byte[] sealedKey, byte[] context) {
        this(envelope, client, sealedKey, context, Native::kmip_blind_index_open);
    }

    private BlindIndex(Envelope envelope, Client client, byte[] sealedKey, byte[] context, Open open) {
        Objects.requireNonNull(sealedKey, "sealedKey");
        Objects.requireNonNull(context, "context");
        MemorySegment opened = envelope.call(client, (sealer, pointer, marshal, error) -> {
            MemorySegment out = marshal.pointer();
            KmipException.check(open.call(sealer, pointer, marshal.cBytes(sealedKey),
                sealedKey.length, marshal.cBytes(context), context.length, out, error), error);
            return out.get(ADDRESS, 0);
        });
        this.handle = new Handle(this, opened, Native::kmip_blind_index_free, null);
    }

    /** One of the two functions of C that open a key. */
    private interface Open {
        int call(MemorySegment envelope, MemorySegment client, MemorySegment key, long keyLength,
            MemorySegment context, long contextLength, MemorySegment index, MemorySegment error);
    }

    /**
     * The index with a key that is of the column {@code context} names, and no
     * other: one of no column, as every key before 1.6.0, is an error until
     * {@link #bindKey} binds it. From 1.6.0 on.
     *
     * @param envelope the envelope that sealed the key, or that accepts its KMS key
     * @param client the client, its own or one of a pool
     * @param sealedKey what {@link #newKey(Envelope, Client, byte[])} or {@link #bindKey} gave
     * @param context the name of the column
     * @return the index
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not a key of that column
     */
    public static BlindIndex openBound(Envelope envelope, Client client, byte[] sealedKey, byte[] context) {
        return new BlindIndex(envelope, client, sealedKey, context, Native::kmip_blind_index_open_bound);
    }

    /**
     * A new random key for the fingerprints of one column, sealed by the
     * envelope with one <em>Encrypt</em> of the client: it opens for that column
     * alone. The program keeps it, and every program that uses the column needs
     * the same: if it is lost, every fingerprint must be computed again.
     * {@link Envelope#rewrap} moves it to another KMS key, and the fingerprints
     * do not change. From 1.6.0 on.
     *
     * @param envelope the envelope
     * @param client the client
     * @param context the name of the column, as {@code customers.iban}
     * @return the sealed key
     * @throws KmipException if it cannot be sealed, or the name is empty
     */
    public static byte[] newKey(Envelope envelope, Client client, byte[] context) {
        Objects.requireNonNull(context, "context");
        return sealed(envelope, client, (sealer, pointer, marshal, buffer, error) ->
            Native.kmip_blind_index_new_key_for(sealer, pointer, marshal.cBytes(context), context.length, buffer, error));
    }

    /**
     * A new random key that opens for any column, as those of 1.5: for one that
     * several columns share, or that a program older than 1.6.0 reads. For any
     * other, {@link #newKey(Envelope, Client, byte[])}.
     *
     * @param envelope the envelope
     * @param client the client
     * @return the sealed key
     * @throws KmipException if it cannot be sealed
     */
    public static byte[] newKey(Envelope envelope, Client client) {
        return sealed(envelope, client, (sealer, pointer, marshal, buffer, error) ->
            Native.kmip_blind_index_new_key(sealer, pointer, buffer, error));
    }

    /**
     * A key of no column, or already of the one {@code context} names, sealed
     * again for that column alone, with one <em>Decrypt</em> and one
     * <em>Encrypt</em> of the client. <strong>The fingerprints do not
     * change.</strong> One key that several columns share gives one for each.
     * From 1.6.0 on.
     *
     * @param envelope the envelope
     * @param client the client
     * @param sealedKey what {@link #newKey} gave
     * @param context the name of the column, as {@code customers.iban}
     * @return the sealed key of that column
     * @throws KmipException {@link ErrorKind#INTEGRITY} if it is not a key, or is of another column
     */
    public static byte[] bindKey(Envelope envelope, Client client, byte[] sealedKey, byte[] context) {
        Objects.requireNonNull(sealedKey, "sealedKey");
        Objects.requireNonNull(context, "context");
        return sealed(envelope, client, (sealer, pointer, marshal, buffer, error) ->
            Native.kmip_blind_index_bind_key(sealer, pointer, marshal.cBytes(sealedKey), sealedKey.length,
                marshal.cBytes(context), context.length, buffer, error));
    }

    /** A function of C that puts a sealed key in a buffer. */
    private interface Seal {
        int call(MemorySegment envelope, MemorySegment client, Marshal marshal, MemorySegment buffer, MemorySegment error);
    }

    private static byte[] sealed(Envelope envelope, Client client, Seal seal) {
        return envelope.call(client, (sealer, pointer, marshal, error) -> {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            try {
                KmipException.check(seal.call(sealer, pointer, marshal, buffer, error), error);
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

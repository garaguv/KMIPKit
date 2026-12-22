package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.AddAttributeRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.CertifyRequest;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.DeleteAttributeRequest;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.ModifyAttributeRequest;
import io.github.kmipkit.OperationData;
import io.github.kmipkit.ReCertifyRequest;
import io.github.kmipkit.ReKeyKeyPairRequest;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.Request;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Keys by name, rotation, the inventory, the migration and the certificates:
 * the library says each request and what the answers mean, and the program's
 * client sends it (decisions 0039, 0040 and 0059).
 */
final class Steps {
    static final int KEY = 1;
    static final int ROTATE = 2;
    static final int ROTATE_IF_DUE = 3;
    static final int INVENTORY = 4;
    static final int MIGRATE = 5;
    static final int REENCRYPT = 6;
    static final int SIGN_DUAL = 7;
    static final int VERIFY_DUAL = 8;

    private Steps() {}

    /**
     * What a task gave: each field, of the tasks that have it.
     *
     * @param key the identifier of the key, or null
     * @param json the rotation, the migration or the inventory, or null
     * @param encrypted the data encrypted again, or null
     * @param signatures the two signatures, or null
     * @param checks what each signature is
     * @param jsonText the JSON as the library wrote it, or null
     */
    record Done(String key, Map<?, ?> json, Encrypted encrypted, List<KeySignature> signatures,
            List<SignatureCheck> checks, String jsonText) {}

    /**
     * Does a task with {@code client}, whose other fields {@code fill} writes
     * if it is not null. Whatever a request throws is told to the library,
     * which knows whether a new key was made: only then does it not end the
     * task, and otherwise it is thrown as it is.
     */
    static Done run(Guard guard, Client client, int kind, String recipe, String name,
            BiConsumer<Arena, MemorySegment> fill) {
        return run(guard, client.version().number(), request -> client.sendRaw(request), client::batch,
            kind, recipe, name, fill);
    }

    /** The same, with {@code send} and {@code batch} for a client of KMIP {@code version}. */
    static Done run(Guard guard, int version, Function<Request<?>, Item> send, Supplier<Batch> batch, int kind,
            String recipe, String name, BiConsumer<Arena, MemorySegment> fill) {
        // Until the end, for its listener to be told every finding.
        return guard.holding(() -> steps(guard, version, send, batch, kind, recipe, name, fill));
    }

    /** The task, with {@code guard} held. */
    private static Done steps(Guard guard, int version, Function<Request<?>, Item> send, Supplier<Batch> batch,
            int kind, String recipe, String name, BiConsumer<Arena, MemorySegment> fill) {
        boolean makes = kind == ROTATE || kind == ROTATE_IF_DUE || kind == MIGRATE;
        return started(makes, send, batch, (arena, out) -> {
            MemorySegment task = arena.allocate(Native.TASK);
            task.set(JAVA_LONG, 0, Native.TASK.byteSize());
            task.set(JAVA_INT, Native.offset(Native.TASK, "kind"), kind);
            task.set(ADDRESS, Native.offset(Native.TASK, "recipe"), Native.c(arena, recipe));
            task.set(ADDRESS, Native.offset(Native.TASK, "name"), Native.c(arena, name));
            if (fill != null) {
                fill.accept(arena, task);
            }
            Native.check(arena, error -> (int) Native.GUARD_START.invokeExact(
                guard.pointer(), task, version, out, error));
        });
    }

    /**
     * The task {@code start} begins, which needs no guard; {@code makes} says
     * whether it makes an object that must not be lost.
     */
    static Done run(Client client, boolean makes, BiConsumer<Arena, MemorySegment> start) {
        return started(makes, request -> client.sendRaw(request), client::batch, start);
    }

    private static Done started(boolean makes, Function<Request<?>, Item> send, Supplier<Batch> batch,
            BiConsumer<Arena, MemorySegment> start) {
        MemorySegment steps;
        // What is signed and the parameters may be secret.
        try (Arena arena = Native.wiped(Arena.ofConfined())) {
            MemorySegment out = arena.allocate(ADDRESS);
            start.accept(arena, out);
            steps = out.get(ADDRESS, 0);
        }
        try {
            Throwable failure = null;
            Error stopped = null;
            while (true) {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment step;
                    try {
                        step = next(arena, steps, failure);
                    } catch (AgilityException ended) {
                        // The library may take the failure for less than it is.
                        if (stopped != null) {
                            throw stopped;
                        }
                        throw ended;
                    }
                    try {
                        if (step.get(JAVA_INT, Native.offset(Native.STEP, "operation")) == 0) {
                            return done(step);
                        }
                        failure = exchange(arena, steps, step, send, batch);
                        if (failure instanceof Error error) {
                            if (!makes) {
                                throw error;
                            }
                            stopped = error;
                        }
                    } finally {
                        Native.run(Native.STEP_FREE, step);
                    }
                }
            }
        } finally {
            Native.run(Native.STEPS_FREE, steps);
        }
    }

    /** The next request, or the end; {@code failure} itself is thrown if the task ends with it. */
    private static MemorySegment next(Arena arena, MemorySegment steps, Throwable failure) {
        MemorySegment step = arena.allocate(Native.STEP);
        step.set(JAVA_LONG, 0, Native.STEP.byteSize());
        try {
            Native.check(arena, error -> (int) Native.STEPS_NEXT.invokeExact(steps, step, error));
        } catch (AgilityException ended) {
            if (ended.status() == AgilityException.SENDING) {
                if (failure instanceof Error serious) {
                    throw serious;
                }
                throw (RuntimeException) failure;
            }
            throw ended;
        }
        return step;
    }

    /**
     * Sends the request of {@code step}, or all in one message if there are
     * several, and tells the library their answers, or what was thrown
     * instead: the first of these is returned, or null.
     */
    private static Throwable exchange(Arena arena, MemorySegment steps, MemorySegment step,
            Function<Request<?>, Item> send, Supplier<Batch> batch) {
        List<byte[]> payloads = new ArrayList<>();
        List<RuntimeException> failures = new ArrayList<>();
        try {
            if (next(step).equals(MemorySegment.NULL) && !ephemeral(step)) {
                payloads.add(send.apply(request(step)).encode(Encoding.TTLV));
                failures.add(null);
            } else {
                together(step, batch, payloads, failures);
            }
        } catch (RuntimeException | Error why) {
            payloads.forEach(Steps::wipe);
            tell(arena, steps, null, why);
            return why;
        }
        Throwable first = null;
        for (int index = 0; index < payloads.size(); index++) {
            RuntimeException failure = failures.get(index);
            tell(arena, steps, payloads.get(index), failure);
            first = first == null ? failure : first;
        }
        return first;
    }

    /** Sends {@code step} and those that follow it in one message: of each, its payload or its failure. */
    static void together(MemorySegment step, Supplier<Batch> batches, List<byte[]> payloads,
            List<RuntimeException> failures) {
        try (Batch batch = batches.get()) {
            List<Receipt<?>> receipts = new ArrayList<>();
            for (MemorySegment part = step; !part.equals(MemorySegment.NULL);
                    part = Native.at(next(part), Native.STEP.byteSize())) {
                Request<?> request = request(part);
                if (!(request instanceof DecryptRequest || request instanceof EncryptRequest)) {
                    throw unknown(part.get(JAVA_INT, Native.offset(Native.STEP, "operation")));
                }
                Receipt<?> receipt = batch.add(request);
                receipts.add(receipt);
                if (ephemeral(part)) {
                    batch.ephemeral(receipt);
                }
            }
            BatchResults results = batch.send();
            for (Receipt<?> receipt : receipts) {
                byte[] payload = null;
                RuntimeException failure = null;
                try {
                    payload = payload(results.get(receipt));
                } catch (KmipException why) {
                    failure = why;
                }
                payloads.add(payload);
                failures.add(failure);
            }
        }
    }

    /**
     * The answer of a <em>Decrypt</em> or an <em>Encrypt</em> of a batch as a
     * payload: what the library reads of it, which is all but the identifier
     * it asked with.
     */
    private static byte[] payload(Object response) {
        List<Item> fields = new ArrayList<>();
        if (response instanceof DecryptResponse decrypted) {
            add(fields, Tag.DATA, decrypted.data());
        } else {
            EncryptResponse encrypted = (EncryptResponse) response;
            add(fields, Tag.DATA, encrypted.data());
            add(fields, Tag.IV_COUNTER_NONCE, encrypted.ivCounterNonce());
            add(fields, Tag.AUTHENTICATED_ENCRYPTION_TAG, encrypted.authenticatedEncryptionTag());
        }
        byte[] payload = Item.structure(Tag.RESPONSE_PAYLOAD, fields).encode(Encoding.TTLV);
        if (response instanceof DecryptResponse decrypted) {
            wipe(decrypted.data());
        }
        return payload;
    }

    private static void add(List<Item> fields, int tag, byte[] value) {
        if (value != null) {
            fields.add(Item.bytes(tag, value));
        }
    }

    /** Gives the library an answer, whose bytes are wiped, or why there is none. */
    private static void tell(Arena arena, MemorySegment steps, byte[] payload, Throwable failure) {
        MemorySegment answer = payload == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, payload);
        MemorySegment told = MemorySegment.NULL;
        if (failure != null) {
            String why = failure.getMessage() != null ? failure.getMessage() : failure.toString();
            // Only to be read: what C or UTF-8 cannot hold is replaced.
            told = Native.c(arena, new String(
                why.replace("\0", "").getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8));
        }
        boolean lost = failure instanceof KmipException kmip && kmip.isConnectionFailure();
        try {
            Native.run(Native.STEPS_ANSWER, steps, answer, answer.byteSize(), told, lost);
        } finally {
            answer.fill((byte) 0);
            wipe(payload);
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // ---- what a task is given

    /** Writes {@code value} in the {@code kmip_bytes} {@code name} of a structure; null is absent. */
    static void put(Arena arena, MemorySegment structure, StructLayout layout, String name, byte[] value) {
        if (value == null) {
            return;
        }
        // One byte more: that of no bytes is not NULL, which is absent.
        MemorySegment copy = arena.allocate(value.length + 1L);
        MemorySegment.copy(value, 0, copy, JAVA_BYTE, 0, value.length);
        long at = Native.offset(layout, name);
        structure.set(ADDRESS, at, copy);
        structure.set(JAVA_LONG, at + Native.offset(Native.BYTES, "len"), value.length);
    }

    /** The same for an item, in TTLV. */
    static void put(Arena arena, MemorySegment structure, StructLayout layout, String name, Item value) {
        byte[] encoded = value == null ? null : value.encode(Encoding.TTLV);
        try {
            put(arena, structure, layout, name, encoded);
        } finally {
            wipe(encoded);
        }
    }

    /** A structure of {@code layout}, with its size and the text {@code first}. */
    private static MemorySegment sized(Arena arena, StructLayout layout, String name, String first) {
        MemorySegment made = arena.allocate(layout);
        made.set(JAVA_LONG, 0, layout.byteSize());
        made.set(ADDRESS, Native.offset(layout, name), Native.c(arena, first));
        return made;
    }

    static MemorySegment c(Arena arena, Encrypted data) {
        StructLayout layout = Native.ENCRYPTED;
        MemorySegment made = sized(arena, layout, "unique_identifier", data.uniqueIdentifier());
        put(arena, made, layout, "data", data.data());
        put(arena, made, layout, "iv_counter_nonce", data.ivCounterNonce());
        put(arena, made, layout, "authenticated_encryption_tag", data.authenticatedEncryptionTag());
        put(arena, made, layout, "authenticated_encryption_additional_data",
            data.authenticatedEncryptionAdditionalData());
        put(arena, made, layout, "cryptographic_parameters", data.cryptographicParameters());
        return made;
    }

    static MemorySegment c(Arena arena, SignWith key) {
        MemorySegment made = sized(arena, Native.SIGN_WITH, "recipe", key.recipe());
        made.set(ADDRESS, Native.offset(Native.SIGN_WITH, "name"), Native.c(arena, key.name()));
        put(arena, made, Native.SIGN_WITH, "cryptographic_parameters", key.cryptographicParameters());
        return made;
    }

    static MemorySegment c(Arena arena, KeySignature signature) {
        MemorySegment made = sized(arena, Native.SIGNATURE, "public_key", signature.publicKey());
        put(arena, made, Native.SIGNATURE, "signature", signature.signature());
        put(arena, made, Native.SIGNATURE, "cryptographic_parameters", signature.cryptographicParameters());
        return made;
    }

    // ---- what a step has

    private static String text(MemorySegment step, String field) {
        return Native.text(step.get(ADDRESS, Native.offset(Native.STEP, field)));
    }

    private static MemorySegment next(MemorySegment step) {
        return step.get(ADDRESS, Native.offset(Native.STEP, "next"));
    }

    private static boolean ephemeral(MemorySegment step) {
        return step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "ephemeral"));
    }

    /** The offset of the field {@code name}, an array, at {@code index}. */
    private static long at(String name, long index) {
        return Native.STEP.byteOffset(MemoryLayout.PathElement.groupElement(name),
            MemoryLayout.PathElement.sequenceElement(index));
    }

    /** What a task gave, copied: the step is freed. */
    private static Done done(MemorySegment step) {
        String json = text(step, "json");
        List<KeySignature> signatures = new ArrayList<>();
        List<SignatureCheck> checks = new ArrayList<>();
        for (int index = 0; index < 2; index++) {
            MemorySegment signature = step.get(ADDRESS, at("signatures", index));
            if (!signature.equals(MemorySegment.NULL)) {
                signatures.add(signature(Native.at(signature, Native.SIGNATURE.byteSize())));
            }
            checks.add(SignatureCheck.of(step.get(JAVA_INT, at("checks", index)),
                Native.text(step.get(ADDRESS, at("check_whys", index)))));
        }
        MemorySegment encrypted = step.get(ADDRESS, Native.offset(Native.STEP, "encrypted"));
        return new Done(text(step, "unique_identifier"), json == null ? null : (Map<?, ?>) Json.read(json),
            encrypted.equals(MemorySegment.NULL) ? null
                : encrypted(Native.at(encrypted, Native.ENCRYPTED.byteSize())),
            signatures.size() == 2 ? List.copyOf(signatures) : null, List.copyOf(checks), json);
    }

    private static Encrypted encrypted(MemorySegment data) {
        StructLayout layout = Native.ENCRYPTED;
        return new Encrypted(Native.text(data.get(ADDRESS, Native.offset(layout, "unique_identifier"))),
            bytes(data, layout, "data"), bytes(data, layout, "iv_counter_nonce"),
            bytes(data, layout, "authenticated_encryption_tag"),
            bytes(data, layout, "authenticated_encryption_additional_data"), parameters(data, layout));
    }

    private static KeySignature signature(MemorySegment signature) {
        return new KeySignature(Native.text(signature.get(ADDRESS, Native.offset(Native.SIGNATURE, "public_key"))),
            bytes(signature, Native.SIGNATURE, "signature"), parameters(signature, Native.SIGNATURE));
    }

    private static Item parameters(MemorySegment structure, StructLayout layout) {
        byte[] encoded = bytes(structure, layout, "cryptographic_parameters");
        try {
            return encoded == null ? null : Item.decode(Encoding.TTLV, encoded);
        } finally {
            wipe(encoded);
        }
    }

    /** The {@code kmip_bytes} {@code name} of a structure; null if absent. */
    private static byte[] bytes(MemorySegment structure, StructLayout layout, String name) {
        long at = Native.offset(layout, name);
        MemorySegment data = structure.get(ADDRESS, at);
        return data.equals(MemorySegment.NULL) ? null
            : Native.bytes(data, structure.get(JAVA_LONG, at + Native.offset(Native.BYTES, "len")));
    }

    private static List<Item> items(MemorySegment step, String field) {
        byte[] encoded = Native.bytes(step.get(ADDRESS, Native.offset(Native.STEP, field)),
            step.get(JAVA_LONG, Native.offset(Native.STEP, field + "_len")));
        try {
            return Item.decode(Encoding.TTLV, encoded).children();
        } finally {
            wipe(encoded);
        }
    }

    /**
     * The request of {@code step}, typed. A field this package does not know
     * is an error: without it the request would ask for something else.
     */
    static Request<?> request(MemorySegment step) {
        int operation = step.get(JAVA_INT, Native.offset(Native.STEP, "operation"));
        String key = text(step, "unique_identifier");
        Integer offset = step.get(JAVA_BOOLEAN, Native.offset(Native.STEP, "has_offset"))
            ? step.get(JAVA_INT, Native.offset(Native.STEP, "offset")) : null;
        List<Item> items = items(step, "items");
        Map<Integer, Item> fields = new HashMap<>();
        items(step, "fields").forEach(field -> fields.put(field.tag(), field));
        Request<?> request = switch (operation) {
            case Operation.LOCATE -> {
                int most = step.get(JAVA_INT, Native.offset(Native.STEP, "maximum_items"));
                int past = step.get(JAVA_INT, Native.offset(Native.STEP, "offset_items"));
                yield new LocateRequest()
                    .maximumItems(most == 0 ? null : most)
                    .offsetItems(past == 0 ? null : past)
                    .attributes(Guard.attributes(items));
            }
            case Operation.GET_ATTRIBUTES ->
                new GetAttributesRequest().uniqueIdentifier(key).attributeReferences(items);
            case Operation.ACTIVATE -> new ActivateRequest().uniqueIdentifier(key);
            case Operation.RE_KEY -> new ReKeyRequest().uniqueIdentifier(key).offset(offset);
            case Operation.RE_KEY_KEY_PAIR ->
                new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(key).offset(offset);
            case Operation.ADD_ATTRIBUTE ->
                new AddAttributeRequest().uniqueIdentifier(key).newAttribute(items.get(0));
            case Operation.MODIFY_ATTRIBUTE -> new ModifyAttributeRequest()
                .uniqueIdentifier(key).newAttribute(items.get(0)).currentAttribute(items.get(1));
            case Operation.DELETE_ATTRIBUTE ->
                new DeleteAttributeRequest().uniqueIdentifier(key).currentAttribute(items.get(0));
            case Operation.CREATE -> {
                Item kind = fields.remove(Tag.OBJECT_TYPE);
                yield kind == null ? null
                    : new CreateRequest().objectType(kind.enumerationValue()).attributes(Guard.attributes(items));
            }
            case Operation.CREATE_KEY_PAIR -> new CreateKeyPairRequest()
                .commonAttributes(attributes(fields.remove(Tag.COMMON_ATTRIBUTES)))
                .privateKeyAttributes(attributes(fields.remove(Tag.PRIVATE_KEY_ATTRIBUTES)))
                .publicKeyAttributes(attributes(fields.remove(Tag.PUBLIC_KEY_ATTRIBUTES)));
            case Operation.ENCRYPT -> new EncryptRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .ivCounterNonce(bytes(fields, Tag.IV_COUNTER_NONCE))
                .authenticatedEncryptionAdditionalData(
                    bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA));
            case Operation.DECRYPT -> new DecryptRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .ivCounterNonce(bytes(fields, Tag.IV_COUNTER_NONCE))
                .authenticatedEncryptionAdditionalData(
                    bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA))
                .authenticatedEncryptionTag(bytes(fields, Tag.AUTHENTICATED_ENCRYPTION_TAG));
            case Operation.SIGN -> new SignRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields));
            case Operation.SIGNATURE_VERIFY -> new SignatureVerifyRequest().uniqueIdentifier(key)
                .cryptographicParameters(fields.remove(Tag.CRYPTOGRAPHIC_PARAMETERS))
                .data(data(fields))
                .signatureData(bytes(fields, Tag.SIGNATURE_DATA));
            case Operation.GET -> new GetRequest().uniqueIdentifier(key);
            case Operation.CERTIFY -> new CertifyRequest().uniqueIdentifier(key)
                .certificateRequestType(enumeration(fields, Tag.CERTIFICATE_REQUEST_TYPE))
                .certificateRequestValue(bytes(fields, Tag.CERTIFICATE_REQUEST_VALUE))
                .attributes(attributes(fields.remove(Tag.ATTRIBUTES)));
            case Operation.RE_CERTIFY -> new ReCertifyRequest().uniqueIdentifier(key).offset(offset)
                .certificateRequestType(enumeration(fields, Tag.CERTIFICATE_REQUEST_TYPE))
                .certificateRequestValue(bytes(fields, Tag.CERTIFICATE_REQUEST_VALUE))
                .attributes(attributes(fields.remove(Tag.ATTRIBUTES)));
            default -> null;
        };
        if (request == null || !fields.isEmpty()) {
            throw unknown(operation);
        }
        return request;
    }

    private static AgilityException unknown(int operation) {
        return new AgilityException(AgilityException.INTERNAL,
            "kmipkit-agility: a request this package does not know (" + operation + ")", 0, 0, "");
    }

    private static Attributes attributes(Item list) {
        return list == null ? null : Guard.attributes(list.children());
    }

    /** The bytes of a field, taken; one of another type is left, and so is not known. */
    private static byte[] bytes(Map<Integer, Item> fields, int tag) {
        Item field = fields.get(tag);
        byte[] value = field == null ? null : field.bytesValue();
        if (value != null) {
            fields.remove(tag);
        }
        return value;
    }

    /** The number of a field, taken as {@link #bytes(Map, int)} does; 0 if absent. */
    private static int enumeration(Map<Integer, Item> fields, int tag) {
        Item field = fields.get(tag);
        Integer value = field == null ? null : field.enumerationValue();
        if (value == null) {
            return 0;
        }
        fields.remove(tag);
        return value;
    }

    /** The data of a request: bytes, or what an earlier one of the message gives. */
    private static OperationData data(Map<Integer, Item> fields) {
        Item field = fields.get(Tag.DATA);
        Integer of = field == null ? null : field.enumerationValue();
        if (of != null) {
            fields.remove(Tag.DATA);
            return OperationData.outputOf(of);
        }
        byte[] value = bytes(fields, Tag.DATA);
        return value == null ? null : OperationData.of(value);
    }
}

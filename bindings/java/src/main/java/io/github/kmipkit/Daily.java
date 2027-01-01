package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Function;

import io.github.kmipkit.spec.CertificateRequestType;
import io.github.kmipkit.spec.DerivationMethod;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.KeyWrapType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.StorageStatusMask;
import io.github.kmipkit.spec.Tag;

/**
 * What the shortcuts that programs use most send, and how the answer is read: the
 * same for a {@link Client} and for an {@link AsyncPool}. The rules are of the
 * library, for every language.
 */
final class Daily {
    private static final byte[] NONE = new byte[0];

    private Daily() {}

    /** Whose answer is read with {@code read}. */
    static <Q, R, T> Shortcut.Via<Q, T> reads(Shortcut.Via<Q, R> via, Function<R, T> read) {
        return new Shortcut.Via<>((request, call) -> read.apply(via.send().apply(request, call)),
            via.validate(), via.preview());
    }

    /** The same of a future. Cancelling it cancels the request. */
    static <Q, R, T> Shortcut.Via<Q, CompletableFuture<T>> readsLater(
            Shortcut.Via<Q, CompletableFuture<R>> via, Function<R, T> read) {
        return new Shortcut.Via<>((request, call) -> {
            CompletableFuture<R> sent = via.send().apply(request, call);
            CompletableFuture<T> all = new CompletableFuture<>() {
                @Override
                public boolean cancel(boolean interrupts) {
                    sent.cancel(interrupts);
                    return super.cancel(interrupts);
                }
            };
            sent.whenComplete((answer, failure) -> {
                if (failure != null) {
                    all.completeExceptionally(failure);
                    return;
                }
                try {
                    all.complete(read.apply(answer));
                } catch (Throwable wrong) {
                    all.completeExceptionally(wrong);
                }
            });
            return all;
        }, via.validate(), via.preview());
    }

    /** A check of the library. */
    private interface Check {
        int of(MemorySegment error);
    }

    private static void check(Check check) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(check.of(error), error);
        }
    }

    private static byte[] orNone(byte[] bytes) {
        return bytes == null ? NONE : bytes;
    }

    private static EncryptRequest encrypt(CryptographicParameters parameters, Id key, byte[] data) {
        return new EncryptRequest().uniqueIdentifier(Objects.requireNonNull(key, "key"))
            .cryptographicParameters(parameters).data(Starts.data(data));
    }

    private static Function<EncryptResponse, EncryptedData> encrypted(Id key, byte[] data) {
        long given = data.length;
        return answer -> {
            byte[] iv = orNone(answer.ivCounterNonce());
            byte[] tag = orNone(answer.authenticatedEncryptionTag());
            byte[] encrypted = orNone(answer.data());
            check(error -> Native.kmip_encrypted_check(iv.length, tag.length, encrypted.length, given, error));
            Id named = answer.uniqueIdentifier() == null ? key : answer.uniqueIdentifier();
            return new EncryptedData(named, iv, encrypted, tag);
        };
    }

    private static DecryptRequest decrypt(CryptographicParameters parameters, EncryptedData encrypted) {
        Objects.requireNonNull(encrypted, "encrypted");
        check(error -> Native.kmip_decrypt_check(encrypted.iv().length, encrypted.tag().length, error));
        return new DecryptRequest().uniqueIdentifier(encrypted.key()).cryptographicParameters(parameters)
            .data(Starts.data(encrypted.data())).ivCounterNonce(encrypted.iv())
            .authenticatedEncryptionTag(encrypted.tag());
    }

    /** {@code via}, which looks last at what is sent: what was said after the call too. */
    private static <Q, T> Shortcut.Via<Q, T> looking(
            Shortcut.Via<Q, T> via, Consumer<Q> look, Function<KmipException, T> failed) {
        return new Shortcut.Via<>((request, call) -> {
            try {
                look.accept(request);
            } catch (KmipException refused) {
                return failed.apply(refused);
            }
            return via.send().apply(request, call);
        }, (request, call) -> {
            look.accept(request);
            via.validate().accept(request, call);
        }, (request, call) -> {
            look.accept(request);
            return via.preview().apply(request, call);
        });
    }

    private static void look(int algorithm, boolean encrypts, Item parameters, boolean inParts, byte[] iv, byte[] tag) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            MemorySegment sent = parameters == null ? MemorySegment.NULL : marshal.cItem(parameters);
            KmipException.check(Native.kmip_aead_check(algorithm, encrypts, sent, inParts, orNone(iv).length,
                orNone(tag).length, error), error);
        }
    }

    private static EncryptRequest lookAt(EncryptRequest sent, int algorithm) {
        look(algorithm, true, sent.cryptographicParameters(), sent.initIndicator() != null
            || sent.finalIndicator() != null || sent.correlationValue() != null, sent.ivCounterNonce(), null);
        return sent;
    }

    private static DecryptRequest lookAt(DecryptRequest sent, int algorithm) {
        look(algorithm, false, sent.cryptographicParameters(), sent.initIndicator() != null
            || sent.finalIndicator() != null || sent.correlationValue() != null, sent.ivCounterNonce(),
            sent.authenticatedEncryptionTag());
        return sent;
    }

    private static <T> T thrown(KmipException failure) {
        throw failure;
    }

    static EncryptCall<EncryptedData> encrypt(Shortcut.Via<EncryptRequest, EncryptResponse> via, int algorithm,
            CryptographicParameters parameters, Id key, byte[] data) {
        return new EncryptCall<>(encrypt(parameters, key, data), looking(reads(via, encrypted(key, data)),
            sent -> lookAt(sent, algorithm), Daily::thrown));
    }

    static EncryptCall<CompletableFuture<EncryptedData>> encryptLater(
            Shortcut.Via<EncryptRequest, CompletableFuture<EncryptResponse>> via, int algorithm,
            CryptographicParameters parameters, Id key, byte[] data) {
        return new EncryptCall<>(encrypt(parameters, key, data), looking(readsLater(via, encrypted(key, data)),
            sent -> lookAt(sent, algorithm), CompletableFuture::failedFuture));
    }

    static DecryptCall<byte[]> decrypt(Shortcut.Via<DecryptRequest, DecryptResponse> via, int algorithm,
            CryptographicParameters parameters, EncryptedData encrypted) {
        return new DecryptCall<>(decrypt(parameters, encrypted), looking(reads(via, decrypted(encrypted)),
            sent -> lookAt(sent, algorithm), Daily::thrown));
    }

    static DecryptCall<CompletableFuture<byte[]>> decryptLater(
            Shortcut.Via<DecryptRequest, CompletableFuture<DecryptResponse>> via, int algorithm,
            CryptographicParameters parameters, EncryptedData encrypted) {
        return new DecryptCall<>(decrypt(parameters, encrypted), looking(readsLater(via, decrypted(encrypted)),
            sent -> lookAt(sent, algorithm), CompletableFuture::failedFuture));
    }

    private static Function<DecryptResponse, byte[]> decrypted(EncryptedData encrypted) {
        long size = encrypted.data().length;
        return answer -> {
            byte[] data = orNone(answer.data());
            check(error -> Native.kmip_decrypted_check(data.length, size, error));
            return data;
        };
    }

    static LocateRequest byName(String name) {
        return new LocateRequest()
            .storageStatusMask(StorageStatusMask.ON_LINE_STORAGE | StorageStatusMask.ARCHIVAL_STORAGE)
            .attributes(new Attributes().addName(Objects.requireNonNull(name, "name")).settled());
    }

    static Found found(LocateResponse answer) {
        List<Id> all = answer.uniqueIdentifiers();
        try (Marshal marshal = new Marshal()) {
            MemorySegment one = marshal.pointer();
            MemorySegment located = MemorySegment.NULL;
            if (answer.locatedItems() != null) {
                located = marshal.pointer();
                located.set(ValueLayout.JAVA_INT, 0, answer.locatedItems());
            }
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_located_one(all.size(), located, one, error), error);
            return new Found(one.get(ValueLayout.JAVA_BOOLEAN, 0) ? all.get(0) : null, all);
        }
    }

    static GetRequest wrapped(Id key, Id wrappingKey, WrapMode how) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(wrappingKey, "wrappingKey");
        Objects.requireNonNull(how, "how");
        try (Marshal marshal = new Marshal()) {
            MemorySegment specification = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_get_request_set_wrapped(MemorySegment.NULL, specification,
                MemorySegment.NULL, marshal.cId(wrappingKey, "wrappingKey"), how.number(), error), error);
            return new GetRequest().uniqueIdentifier(key).keyWrappingSpecification(
                Item.owned(specification.get(ValueLayout.ADDRESS, 0), "the Key Wrapping Specification"));
        }
    }

    static Function<GetResponse, byte[]> wrappedKey(Id wrappingKey, WrapMode how) {
        return answer -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment with = marshal.cId(wrappingKey, "wrappingKey");
                return Kmip.written(answer.object(), (object, buffer, error) ->
                    Native.kmip_object_wrapped_key(object, with, how.number(), buffer, error));
            }
        };
    }

    /** A function of C that makes a Derive Key: its attributes, and its parameters. */
    private interface Derives {
        int derive(MemorySegment attributes, MemorySegment parameters, Marshal marshal, MemorySegment error);
    }

    private static DeriveKeyRequest derived(Id from, int method, Derives derives) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment list = marshal.cAttributes(new Attributes());
            MemorySegment parameters = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(derives.derive(list, parameters, marshal, error), error);
            return new DeriveKeyRequest().objectType(ObjectType.SYMMETRIC_KEY).uniqueIdentifiers(List.of(from))
                .derivationMethod(method).derivationParameters(
                    Item.owned(parameters.get(ValueLayout.ADDRESS, 0), "the Derivation Parameters"))
                .attributes(Attributes.copied(list));
        }
    }

    static DeriveKeyRequest hkdf(Id key, int length, KeyPurpose purpose, byte[] salt, byte[] info, int hash) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(purpose, "purpose");
        byte[] salted = orNone(salt);
        byte[] about = orNone(info);
        return derived(key, DerivationMethod.HKDF, (list, parameters, marshal, error) ->
            Native.kmip_derive_key_request_set_aes_hkdf(MemorySegment.NULL, list, parameters, MemorySegment.NULL,
                length, purpose.number(), marshal.cBytes(salted), salted.length, marshal.cBytes(about),
                about.length, hash, error));
    }

    static DeriveKeyRequest pbkdf2(
            Id password, int length, KeyPurpose purpose, byte[] salt, int iterations, int hash) {
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(purpose, "purpose");
        Objects.requireNonNull(salt, "salt");
        return derived(password, DerivationMethod.PBKDF2, (list, parameters, marshal, error) ->
            Native.kmip_derive_key_request_set_aes_pbkdf2(MemorySegment.NULL, list, parameters,
                MemorySegment.NULL, length, purpose.number(), marshal.cBytes(salt), salt.length, iterations, hash,
                error));
    }

    static RegisterRequest registerWrapped(
            int algorithm, int length, byte[] wrapped, Id wrappingKey, int usage, WrapMode how) {
        Objects.requireNonNull(how, "how");
        Objects.requireNonNull(wrapped, "wrapped");
        Objects.requireNonNull(wrappingKey, "wrappingKey");
        try (Marshal marshal = new Marshal()) {
            MemorySegment list = marshal.cAttributes(new Attributes());
            MemorySegment object = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_register_request_set_wrapped_key(MemorySegment.NULL, list, object,
                algorithm, length, marshal.cBytes(wrapped), wrapped.length,
                marshal.cId(wrappingKey, "wrappingKey"), usage, how.number(), error), error);
            return Starts.register(Item.owned(object.get(ValueLayout.ADDRESS, 0), "the wrapped key"))
                .attributes(Attributes.copied(list));
        }
    }

    static ImportRequest importWrapped(
            Id id, int algorithm, int length, byte[] wrapped, Id wrappingKey, int usage, WrapMode how) {
        Objects.requireNonNull(id, "id");
        RegisterRequest made = registerWrapped(algorithm, length, wrapped, wrappingKey, usage, how);
        // The server unwraps it before it stores it, so that it can be used there.
        return new ImportRequest().uniqueIdentifier(id).objectType(made.objectType())
            .keyWrapType(KeyWrapType.NOT_WRAPPED).attributes(made.attributes()).object(made.object());
    }

    static RegisterRequest registerSeed(int algorithm, byte[] seed, int usage) {
        Objects.requireNonNull(seed, "seed");
        try (Marshal marshal = new Marshal()) {
            MemorySegment list = marshal.cAttributes(new Attributes());
            MemorySegment object = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_register_request_set_private_key_seed(MemorySegment.NULL, list,
                object, algorithm, marshal.cBytes(seed), seed.length, usage, error), error);
            return Starts.register(Item.owned(object.get(ValueLayout.ADDRESS, 0), "the private key"))
                .attributes(Attributes.copied(list));
        }
    }

    static ImportRequest importSeed(Id id, int algorithm, byte[] seed, int usage) {
        Objects.requireNonNull(id, "id");
        RegisterRequest made = registerSeed(algorithm, seed, usage);
        return new ImportRequest().uniqueIdentifier(id).objectType(made.objectType())
            .attributes(made.attributes()).object(made.object());
    }

    static GetRequest seedOf(Id key) {
        return new GetRequest().uniqueIdentifier(Objects.requireNonNull(key, "key"))
            .keyFormatType(KeyFormatType.SEED_PRIVATE_KEY);
    }

    static byte[] seed(GetResponse answer) {
        // A seed has 32 bytes or more: an empty one is that there is none.
        try {
            byte[] seed = Kmip.written(answer.object(), Native::kmip_object_private_key_seed);
            return seed.length == 0 ? null : seed;
        } finally {
            // It may have the whole private key too, and the program never sees it.
            if (answer.object() != null) {
                answer.object().erase();
            }
            for (byte[] raw : new byte[][] {answer.rawTtlv(), answer.rawJson(), answer.rawXml()}) {
                if (raw != null) {
                    Arrays.fill(raw, (byte) 0);
                }
            }
        }
    }

    private static final List<Integer> PROTECTION =
        List.of(Tag.PROTECTION_PERIOD, Tag.PROTECTION_LEVEL, Tag.QUANTUM_SAFE);

    static GetAttributesRequest protectionOf(Id id) {
        return new GetAttributesRequest().uniqueIdentifier(Objects.requireNonNull(id, "id"))
            .attributeReferences(PROTECTION.stream().map(Starts::attributeReference).toList());
    }

    /** {@code via}, for which an attribute that cannot be read is no error, if the call does not say. */
    static <Q, R> Shortcut.Via<Q, R> keeping(Shortcut.Via<Q, R> via) {
        return new Shortcut.Via<>(
            (request, call) -> via.send().apply(request, (call == null ? new Call() : call).keeping()),
            via.validate(), via.preview());
    }

    static Protection protection(GetAttributesResponse answer) {
        Attributes kept = answer.attributes() == null ? new Attributes() : answer.attributes();
        Item period = kept.first(Tag.PROTECTION_PERIOD);
        Item level = kept.first(Tag.PROTECTION_LEVEL);
        Item safe = kept.first(Tag.QUANTUM_SAFE);
        return new Protection(period == null ? null : Integer.toUnsignedLong(period.intervalValue()),
            level == null ? null : level.enumerationValue(), safe == null ? null : safe.booleanValue(),
            answer.unreadAttributes().stream().map(Item::tag).filter(PROTECTION::contains).toList());
    }

    static CertifyRequest csr(byte[] csr) {
        Objects.requireNonNull(csr, "csr");
        try (Marshal marshal = new Marshal()) {
            MemorySegment der = marshal.sized(Structs.KMIP_BUFFER);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_certify_request_set_csr(
                MemorySegment.NULL, der, marshal.cBytes(csr), csr.length, error), error);
            try {
                return new CertifyRequest().certificateRequestType(CertificateRequestType.PKCS_10)
                    .certificateRequestValue(Read.buffer(der));
            } finally {
                Native.kmip_buffer_free(der);
            }
        }
    }
}

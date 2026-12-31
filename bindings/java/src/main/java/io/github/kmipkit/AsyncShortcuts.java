package io.github.kmipkit;

import java.util.concurrent.CompletableFuture;

/**
 * The shortcuts of the Rust client on an {@link AsyncPool}: the same as
 * {@link Shortcuts}, whose {@code send()} returns at once with a
 * {@link CompletableFuture} of the response instead of waiting for it.
 *
 * <pre>{@code
 * CompletableFuture<CreateResponse> created = pool
 *     .createAesKey(256)
 *     .name("backups")
 *     .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
 *     .send();
 * }</pre>
 *
 * <p>Each method starts the request of its operation as Rust's method of the
 * same name does, and returns a {@link Shortcut} to refine and send it. Its
 * {@code validate()} and {@code preview()} are those of the pool
 * ({@link AsyncPool#validateRequest(Request, Call)}). docs/java/shortcuts.md
 * has the whole list with the Rust name of each.
 */
public sealed interface AsyncShortcuts extends AsyncOperationShortcuts permits AsyncPool {
    /**
     * Sends a request with what {@code call} adds to it, without waiting
     * ({@link AsyncPool#send(Request, Call)}).
     *
     * @param <R> the response of the operation
     * @param request the request
     * @param call what it is sent with, or null
     * @return the response, when it arrives
     */
    <R extends Response> CompletableFuture<R> send(Request<R> request, Call call);

    /**
     * Checks a request without sending it ({@link AsyncPool#validateRequest(Request, Call)}).
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @throws KmipException if it would be refused
     */
    void validateRequest(Request<?> request, Call call);

    /**
     * The message a request would be, as text, without sending it
     * ({@link AsyncPool#previewRequest(Request, Call)}).
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    String previewRequest(Request<?> request, Call call);

    /**
     * <em>Create</em> of an object of this type, with no attribute yet: give them
     * with the methods of the shortcut.
     * Rust: {@code client.create(object_type)}.
     *
     * @param objectType a value of {@link io.github.kmipkit.spec.ObjectType}
     * @return the shortcut, to refine and {@code send()}
     */
    default CreateCall<CompletableFuture<CreateResponse>> create(int objectType) {
        return new CreateCall<>(Starts.create(objectType), via());
    }

    /**
     * <em>Create</em> of a <em>Symmetric Key</em> for {@code algorithm},
     * {@code length} bits long: the attributes <em>Cryptographic Algorithm</em> and
     * <em>Cryptographic Length</em>, first in the list.
     * Rust: {@code client.create_symmetric_key(algorithm, length)}.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param length the length in bits
     * @return the shortcut, to refine and {@code send()}
     */
    default CreateCall<CompletableFuture<CreateResponse>> createSymmetricKey(int algorithm, int length) {
        return new CreateCall<>(Starts.createSymmetricKey(algorithm, length), via());
    }

    /**
     * <em>Create</em> of an AES key: {@link #createSymmetricKey(int, int)} with
     * {@link io.github.kmipkit.spec.CryptographicAlgorithm#AES}.
     * Rust: {@code client.create_aes_key(length)}.
     *
     * @param length 128, 192 or 256
     * @return the shortcut, to refine and {@code send()}
     */
    default CreateCall<CompletableFuture<CreateResponse>> createAesKey(int length) {
        return new CreateCall<>(Starts.createAesKey(length), via());
    }

    /**
     * <em>Create Key Pair</em> for {@code algorithm}, {@code length} bits long: the
     * attributes <em>Cryptographic Algorithm</em> and <em>Cryptographic Length</em>
     * in the <em>Common Attributes</em> (both keys).
     * Rust: {@code client.create_key_pair(algorithm, length)}.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm} ({@code RSA}, {@code EC}...)
     * @param length the length in bits
     * @return the shortcut, to refine and {@code send()}
     */
    default CreateKeyPairCall<CompletableFuture<CreateKeyPairResponse>> createKeyPair(int algorithm, int length) {
        return new CreateKeyPairCall<>(Starts.createKeyPair(algorithm, length), via());
    }

    /**
     * An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to
     * encrypt and decrypt, or to wrap and unwrap other keys. Another purpose or length
     * is refused.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.create_aes_key_for(length, purpose)}.
     *
     * @param length the length in bits
     * @param purpose what it is for
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default CreateCall<CompletableFuture<CreateResponse>> createAesKeyFor(int length, KeyPurpose purpose) {
        return new CreateCall<>(Starts.createAesKeyFor(length, purpose), via());
    }

    /**
     * A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a
     * hash. Another length, or a hash that KMIP has no HMAC for, is refused.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.create_hmac_key(hashing_algorithm, length)}.
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @param length the length in bits
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default CreateCall<CompletableFuture<CreateResponse>> createHmacKey(int hashingAlgorithm, int length) {
        return new CreateCall<>(Starts.createHmacKey(hashingAlgorithm, length), via());
    }

    /**
     * An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do
     * its part of the purpose: to sign, to encrypt or to wrap. Another purpose or
     * length is refused.
     *
     * <p>The server decides whether the private key may be taken out of it:
     * {@code .privateKeyAttribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.create_rsa_key_pair(length, purpose)}.
     *
     * @param length the length in bits
     * @param purpose what it is for
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default CreateKeyPairCall<CompletableFuture<CreateKeyPairResponse>> createRsaKeyPair(int length, KeyPurpose purpose) {
        return new CreateKeyPairCall<>(Starts.createRsaKeyPair(length, purpose), via());
    }

    /**
     * A pair of an elliptic curve of 224 bits or more, with its length, to sign or to
     * agree on a secret. Another purpose, or a curve whose name does not say its
     * length, is refused.
     * KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256
     * bits, with the curve.
     *
     * <p>The server decides whether the private key may be taken out of it:
     * {@code .privateKeyAttribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.create_ec_key_pair(curve, purpose)}.
     *
     * @param curve a value of {@link io.github.kmipkit.spec.RecommendedCurve}
     * @param purpose what it is for
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default CreateKeyPairCall<CompletableFuture<CreateKeyPairResponse>> createEcKeyPair(int curve, KeyPurpose purpose) {
        return new CreateKeyPairCall<>(Starts.createEcKeyPair(curve, purpose), via());
    }

    /**
     * A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA,
     * to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to
     * encapsulate one. Any other is refused.
     *
     * <p>The server decides whether the private key may be taken out of it:
     * {@code .privateKeyAttribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.create_key_pair_of(algorithm)}.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default CreateKeyPairCall<CompletableFuture<CreateKeyPairResponse>> createKeyPairOf(int algorithm) {
        return new CreateKeyPairCall<>(Starts.createKeyPairOf(algorithm), via());
    }

    /**
     * <em>Register</em> of an object the program has, with its <em>Object Type</em>
     * read from the object (a <em>Symmetric Key</em> is of type Symmetric Key).
     * Rust: {@code client.register(object)}.
     *
     * @param object the object: {@link Structures#symmetricKey}, {@link Structures#certificate}...
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the item is not a managed object
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> register(Item object) {
        return new RegisterCall<>(Starts.register(object), via());
    }

    /**
     * {@link #register(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param object the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> register(ItemSource object) {
        return register(Starts.item(object));
    }

    /**
     * <em>Register</em> of a symmetric key from its bytes, which are its length. An
     * algorithm that is not AES, Triple DES, Camellia, ARIA, SM4, ChaCha20,
     * ChaCha20-Poly1305 or an HMAC, or that has no key of that length, is refused.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.register_symmetric_key(algorithm, key, usage)}.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param key the bytes of the key
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if it cannot be read, or
     *     ({@link ErrorKind#INVALID_REQUEST}) if the usage is empty; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerSymmetricKey(int algorithm, byte[] key, int usage) {
        return new RegisterCall<>(Starts.registerSymmetricKey(algorithm, key, usage), via());
    }

    /**
     * <em>Register</em> of a private key as a file has it, in PEM or DER. One that is
     * encrypted without its passphrase is an error: nobody is asked for it.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.register_private_key(key, usage, passphrase)}.
     *
     * @param key the bytes of the file
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @param passphrase the passphrase, or null if it is not encrypted
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if it cannot be read, or
     *     ({@link ErrorKind#INVALID_REQUEST}) if the usage is empty; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerPrivateKey(byte[] key, int usage, String passphrase) {
        return new RegisterCall<>(Starts.registerPrivateKey(key, usage, passphrase), via());
    }

    /**
     * <em>Register</em> of a public key as a file has it, in PEM or DER.
     * Rust: {@code client.register_public_key(key, usage)}.
     *
     * @param key the bytes of the file
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if it cannot be read, or
     *     ({@link ErrorKind#INVALID_REQUEST}) if the usage is empty; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerPublicKey(byte[] key, int usage) {
        return new RegisterCall<>(Starts.registerPublicKey(key, usage), via());
    }

    /**
     * <em>Register</em> of an X.509 certificate as a file has it, in PEM or DER, whose
     * key is for {@code usage}, with the attributes that KMIP requires of one. Of a
     * chain, each is registered on its own.
     * Rust: {@code client.register_certificate(certificate, usage)}.
     *
     * @param certificate the bytes of the file
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if it cannot be read, or
     *     ({@link ErrorKind#INVALID_REQUEST}) if the usage is empty; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerCertificate(byte[] certificate, int usage) {
        return new RegisterCall<>(Starts.registerCertificate(certificate, usage), via());
    }

    /**
     * <em>Locate</em>, with no condition yet: the objects that have the attributes
     * given with the methods of the shortcut, or every object if none is.
     * Rust: {@code client.locate()}.
     *
     * @return the shortcut, to refine and {@code send()}
     */
    default LocateCall<CompletableFuture<LocateResponse>> locate() {
        return new LocateCall<>(Starts.locate(), via());
    }

    /**
     * <em>Get</em> of an object.
     * Rust: {@code client.get(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default GetCall<CompletableFuture<GetResponse>> get(String id) {
        return get(Id.of(id));
    }

    /**
     * {@link #get(String)} with an {@link Id}. Rust: {@code client.get(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default GetCall<CompletableFuture<GetResponse>> get(Id id) {
        return new GetCall<>(Starts.get(id), via());
    }

    /**
     * <em>Get Attributes</em> of an object: every attribute, or those asked for
     * with {@link GetAttributesCall#attribute(int)} or {@link GetAttributesCall#attribute(Item)}.
     * Rust: {@code client.get_attributes(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default GetAttributesCall<CompletableFuture<GetAttributesResponse>> getAttributes(String id) {
        return getAttributes(Id.of(id));
    }

    /**
     * {@link #getAttributes(String)} with an {@link Id}. Rust: {@code client.get_attributes(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default GetAttributesCall<CompletableFuture<GetAttributesResponse>> getAttributes(Id id) {
        return new GetAttributesCall<>(Starts.getAttributes(id), via());
    }

    /**
     * <em>Activate</em>: makes an object usable for cryptography.
     * Rust: {@code client.activate(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<ActivateRequest, CompletableFuture<ActivateResponse>> activate(String id) {
        return activate(Id.of(id));
    }

    /**
     * {@link #activate(String)} with an {@link Id}. Rust: {@code client.activate(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<ActivateRequest, CompletableFuture<ActivateResponse>> activate(Id id) {
        return new OperationCall<>(Starts.activate(id), via());
    }

    /**
     * <em>Revoke</em>: declares that an object must no longer be used, and why.
     * Rust: {@code client.revoke(id, reason)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param reason the <em>Revocation Reason</em>: {@link Structures#revocationReason(int)}
     * @return the shortcut, to refine and {@code send()}
     */
    default RevokeCall<CompletableFuture<RevokeResponse>> revoke(String id, Item reason) {
        return revoke(Id.of(id), reason);
    }

    /**
     * {@link #revoke(String, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default RevokeCall<CompletableFuture<RevokeResponse>> revoke(String id, ItemSource reason) {
        return revoke(id, Starts.item(reason));
    }

    /**
     * {@link #revoke(String, Item)} with an {@link Id}. Rust: {@code client.revoke(id, reason)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param reason the <em>Revocation Reason</em>: {@link Structures#revocationReason(int)}
     * @return the shortcut, to refine and {@code send()}
     */
    default RevokeCall<CompletableFuture<RevokeResponse>> revoke(Id id, Item reason) {
        return new RevokeCall<>(Starts.revoke(id, reason), via());
    }

    /**
     * {@link #revoke(Id, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default RevokeCall<CompletableFuture<RevokeResponse>> revoke(Id id, ItemSource reason) {
        return revoke(id, Starts.item(reason));
    }

    /**
     * <em>Destroy</em>: destroys the key material of an object.
     * Rust: {@code client.destroy(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DestroyRequest, CompletableFuture<DestroyResponse>> destroy(String id) {
        return destroy(Id.of(id));
    }

    /**
     * {@link #destroy(String)} with an {@link Id}. Rust: {@code client.destroy(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DestroyRequest, CompletableFuture<DestroyResponse>> destroy(Id id) {
        return new OperationCall<>(Starts.destroy(id), via());
    }

    /**
     * <em>Add Attribute</em>: gives an object an attribute, or one more value of an
     * attribute that can have several.
     * Rust: {@code client.add_attribute(id, attribute)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param attribute the attribute ({@link Structures#name(String)}, {@code Item.text(Tag.CONTACT_INFORMATION, ...)}...)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<AddAttributeRequest, CompletableFuture<AddAttributeResponse>> addAttribute(String id, Item attribute) {
        return addAttribute(Id.of(id), attribute);
    }

    /**
     * {@link #addAttribute(String, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<AddAttributeRequest, CompletableFuture<AddAttributeResponse>> addAttribute(String id, ItemSource attribute) {
        return addAttribute(id, Starts.item(attribute));
    }

    /**
     * {@link #addAttribute(String, Item)} with an {@link Id}. Rust: {@code client.add_attribute(id, attribute)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param attribute the attribute ({@link Structures#name(String)}, {@code Item.text(Tag.CONTACT_INFORMATION, ...)}...)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<AddAttributeRequest, CompletableFuture<AddAttributeResponse>> addAttribute(Id id, Item attribute) {
        return new OperationCall<>(Starts.addAttribute(id, attribute), via());
    }

    /**
     * {@link #addAttribute(Id, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<AddAttributeRequest, CompletableFuture<AddAttributeResponse>> addAttribute(Id id, ItemSource attribute) {
        return addAttribute(id, Starts.item(attribute));
    }

    /**
     * <em>Set Attribute</em>: gives an attribute of an object this value, whether
     * it had one or not.
     * Rust: {@code client.set_attribute(id, attribute)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param attribute the attribute
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<SetAttributeRequest, CompletableFuture<SetAttributeResponse>> setAttribute(String id, Item attribute) {
        return setAttribute(Id.of(id), attribute);
    }

    /**
     * {@link #setAttribute(String, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<SetAttributeRequest, CompletableFuture<SetAttributeResponse>> setAttribute(String id, ItemSource attribute) {
        return setAttribute(id, Starts.item(attribute));
    }

    /**
     * {@link #setAttribute(String, Item)} with an {@link Id}. Rust: {@code client.set_attribute(id, attribute)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param attribute the attribute
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<SetAttributeRequest, CompletableFuture<SetAttributeResponse>> setAttribute(Id id, Item attribute) {
        return new OperationCall<>(Starts.setAttribute(id, attribute), via());
    }

    /**
     * {@link #setAttribute(Id, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<SetAttributeRequest, CompletableFuture<SetAttributeResponse>> setAttribute(Id id, ItemSource attribute) {
        return setAttribute(id, Starts.item(attribute));
    }

    /**
     * <em>Modify Attribute</em>: changes the value of an attribute an object has.
     * Rust: {@code client.modify_attribute(id, attribute)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param attribute the attribute, with its new value
     * @return the shortcut, to refine and {@code send()}
     */
    default ModifyAttributeCall<CompletableFuture<ModifyAttributeResponse>> modifyAttribute(String id, Item attribute) {
        return modifyAttribute(Id.of(id), attribute);
    }

    /**
     * {@link #modifyAttribute(String, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default ModifyAttributeCall<CompletableFuture<ModifyAttributeResponse>> modifyAttribute(String id, ItemSource attribute) {
        return modifyAttribute(id, Starts.item(attribute));
    }

    /**
     * {@link #modifyAttribute(String, Item)} with an {@link Id}. Rust: {@code client.modify_attribute(id, attribute)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param attribute the attribute, with its new value
     * @return the shortcut, to refine and {@code send()}
     */
    default ModifyAttributeCall<CompletableFuture<ModifyAttributeResponse>> modifyAttribute(Id id, Item attribute) {
        return new ModifyAttributeCall<>(Starts.modifyAttribute(id, attribute), via());
    }

    /**
     * {@link #modifyAttribute(Id, Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param id the identifier of the object
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    default ModifyAttributeCall<CompletableFuture<ModifyAttributeResponse>> modifyAttribute(Id id, ItemSource attribute) {
        return modifyAttribute(id, Starts.item(attribute));
    }

    /**
     * <em>Delete Attribute</em> of an attribute named by its tag (a standard
     * one, or one with a tag of a vendor): its <em>Attribute Reference</em>
     * made from the tag. {@link #deleteAttribute(String, Item)} takes the
     * reference as an item. Rust: {@code client.delete_attribute(id, tag)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param attributeTag the attribute ({@link io.github.kmipkit.spec.Tag}: {@code Tag.CONTACT_INFORMATION}...)
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the number is not a tag
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(String id, int attributeTag) {
        return deleteAttribute(Id.of(id), attributeTag);
    }

    /**
     * {@link #deleteAttribute(String, int)} with an {@link Id}. Rust: {@code client.delete_attribute(id, tag)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param attributeTag the attribute ({@link io.github.kmipkit.spec.Tag}: {@code Tag.CONTACT_INFORMATION}...)
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the number is not a tag
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(Id id, int attributeTag) {
        return new OperationCall<>(Starts.deleteAttribute(id, attributeTag), via());
    }

    /**
     * <em>Delete Attribute</em> of a vendor attribute, by its name. Rust:
     * {@code client.delete_attribute(id, ("example", "tier"))}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param name the name ({@code VendorAttributeName.of("example", "tier")}, or a constant of a product)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(String id, VendorAttributeName name) {
        return deleteAttribute(Id.of(id), name);
    }

    /**
     * {@link #deleteAttribute(String, VendorAttributeName)} with an {@link Id}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param name the name
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(Id id, VendorAttributeName name) {
        return deleteAttribute(id, Starts.attributeReference(name));
    }

    /**
     * <em>Delete Attribute</em> of the attribute an <em>Attribute
     * Reference</em> item names, sent as it is.
     * Rust: {@code client.delete_attribute(id, AttributeReference::Vendor {..})}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param attributeReference the <em>Attribute Reference</em>, an item with the tag {@code Tag.ATTRIBUTE_REFERENCE}
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(String id, Item attributeReference) {
        return deleteAttribute(Id.of(id), attributeReference);
    }

    /**
     * {@link #deleteAttribute(String, Item)} with an {@link Id}. Rust: {@code client.delete_attribute(id, reference)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param attributeReference the <em>Attribute Reference</em>, an item with the tag {@code Tag.ATTRIBUTE_REFERENCE}
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<DeleteAttributeRequest, CompletableFuture<DeleteAttributeResponse>> deleteAttribute(Id id, Item attributeReference) {
        return new OperationCall<>(Starts.deleteAttribute(id, attributeReference), via());
    }

    /**
     * <em>Re-key</em>: replaces a symmetric key with a new one that has the same
     * attributes.
     * Rust: {@code client.re_key(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default ReKeyCall<CompletableFuture<ReKeyResponse>> reKey(String id) {
        return reKey(Id.of(id));
    }

    /**
     * {@link #reKey(String)} with an {@link Id}. Rust: {@code client.re_key(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default ReKeyCall<CompletableFuture<ReKeyResponse>> reKey(Id id) {
        return new ReKeyCall<>(Starts.reKey(id), via());
    }

    /**
     * <em>Re-key Key Pair</em>: replaces a key pair, named by its private key, with
     * a new one that has the same attributes.
     * Rust: {@code client.re_key_key_pair(private_key_id)}.
     *
     * @param privateKeyId the identifier of the private key, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<ReKeyKeyPairRequest, CompletableFuture<ReKeyKeyPairResponse>> reKeyKeyPair(String privateKeyId) {
        return reKeyKeyPair(Id.of(privateKeyId));
    }

    /**
     * {@link #reKeyKeyPair(String)} with an {@link Id}. Rust: {@code client.re_key_key_pair(private_key_id)}.
     *
     * @param privateKeyId the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default OperationCall<ReKeyKeyPairRequest, CompletableFuture<ReKeyKeyPairResponse>> reKeyKeyPair(Id privateKeyId) {
        return new OperationCall<>(Starts.reKeyKeyPair(privateKeyId), via());
    }

    /**
     * <em>Certify</em>: asks the server to issue a certificate for a public key (or
     * a certificate request object).
     * Rust: {@code client.certify(id)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @return the shortcut, to refine and {@code send()}
     */
    default CertifyCall<CompletableFuture<CertifyResponse>> certify(String id) {
        return certify(Id.of(id));
    }

    /**
     * {@link #certify(String)} with an {@link Id}. Rust: {@code client.certify(id)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @return the shortcut, to refine and {@code send()}
     */
    default CertifyCall<CompletableFuture<CertifyResponse>> certify(Id id) {
        return new CertifyCall<>(Starts.certify(id), via());
    }

    /**
     * <em>Encrypt</em>: encrypts {@code data} with a key on the server.
     * Rust: {@code client.encrypt(id, data)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the plaintext
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptResponse>> encrypt(String id, byte[] data) {
        return encrypt(Id.of(id), data);
    }

    /**
     * {@link #encrypt(String, byte[])} with an {@link Id}. Rust: {@code client.encrypt(id, data)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the plaintext
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptResponse>> encrypt(Id id, byte[] data) {
        return encrypt(id, Starts.data(data));
    }

    /**
     * {@link #encrypt(String, byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the plaintext
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptResponse>> encrypt(String id, OperationData data) {
        return encrypt(Id.of(id), data);
    }

    /**
     * {@link #encrypt(String, OperationData)} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the plaintext
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptResponse>> encrypt(Id id, OperationData data) {
        return new EncryptCall<>(Starts.encrypt(id, data), via());
    }

    /**
     * <em>Decrypt</em>: decrypts {@code data} with a key on the server.
     * Rust: {@code client.decrypt(id, data)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the ciphertext
     * @return the shortcut, to refine and {@code send()}
     */
    default DecryptCall<CompletableFuture<DecryptResponse>> decrypt(String id, byte[] data) {
        return decrypt(Id.of(id), data);
    }

    /**
     * {@link #decrypt(String, byte[])} with an {@link Id}. Rust: {@code client.decrypt(id, data)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the ciphertext
     * @return the shortcut, to refine and {@code send()}
     */
    default DecryptCall<CompletableFuture<DecryptResponse>> decrypt(Id id, byte[] data) {
        return decrypt(id, Starts.data(data));
    }

    /**
     * {@link #decrypt(String, byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the ciphertext
     * @return the shortcut, to refine and {@code send()}
     */
    default DecryptCall<CompletableFuture<DecryptResponse>> decrypt(String id, OperationData data) {
        return decrypt(Id.of(id), data);
    }

    /**
     * {@link #decrypt(String, OperationData)} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the ciphertext
     * @return the shortcut, to refine and {@code send()}
     */
    default DecryptCall<CompletableFuture<DecryptResponse>> decrypt(Id id, OperationData data) {
        return new DecryptCall<>(Starts.decrypt(id, data), via());
    }

    /**
     * <em>Sign</em>: signs {@code data} with a private key on the server.
     * Rust: {@code client.sign(id, data)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data to sign
     * @return the shortcut, to refine and {@code send()}
     */
    default SignCall<CompletableFuture<SignResponse>> sign(String id, byte[] data) {
        return sign(Id.of(id), data);
    }

    /**
     * {@link #sign(String, byte[])} with an {@link Id}. Rust: {@code client.sign(id, data)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data to sign
     * @return the shortcut, to refine and {@code send()}
     */
    default SignCall<CompletableFuture<SignResponse>> sign(Id id, byte[] data) {
        return sign(id, Starts.data(data));
    }

    /**
     * {@link #sign(String, byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data to sign
     * @return the shortcut, to refine and {@code send()}
     */
    default SignCall<CompletableFuture<SignResponse>> sign(String id, OperationData data) {
        return sign(Id.of(id), data);
    }

    /**
     * {@link #sign(String, OperationData)} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data to sign
     * @return the shortcut, to refine and {@code send()}
     */
    default SignCall<CompletableFuture<SignResponse>> sign(Id id, OperationData data) {
        return new SignCall<>(Starts.sign(id, data), via());
    }

    /**
     * <em>Signature Verify</em>: checks the signature of {@code data} with a public
     * key on the server.
     * Rust: {@code client.signature_verify(id, data, signature)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data that was signed
     * @param signature the signature
     * @return the shortcut, to refine and {@code send()}
     */
    default SignatureVerifyCall<CompletableFuture<SignatureVerifyResponse>> signatureVerify(String id, byte[] data, byte[] signature) {
        return signatureVerify(Id.of(id), data, signature);
    }

    /**
     * {@link #signatureVerify(String, byte[], byte[])} with an {@link Id}. Rust: {@code client.signature_verify(id, data, signature)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data that was signed
     * @param signature the signature
     * @return the shortcut, to refine and {@code send()}
     */
    default SignatureVerifyCall<CompletableFuture<SignatureVerifyResponse>> signatureVerify(Id id, byte[] data, byte[] signature) {
        return signatureVerify(id, Starts.data(data), signature);
    }

    /**
     * {@link #signatureVerify(String, byte[], byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data that was signed
     * @param signature the signature
     * @return the shortcut, to refine and {@code send()}
     */
    default SignatureVerifyCall<CompletableFuture<SignatureVerifyResponse>> signatureVerify(String id, OperationData data, byte[] signature) {
        return signatureVerify(Id.of(id), data, signature);
    }

    /**
     * {@link #signatureVerify(String, OperationData, byte[])} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data that was signed
     * @param signature the signature
     * @return the shortcut, to refine and {@code send()}
     */
    default SignatureVerifyCall<CompletableFuture<SignatureVerifyResponse>> signatureVerify(Id id, OperationData data, byte[] signature) {
        return new SignatureVerifyCall<>(Starts.signatureVerify(id, data, signature), via());
    }

    /**
     * <em>MAC</em>: computes a message authentication code of {@code data} with a
     * key on the server.
     * Rust: {@code client.mac(id, data)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default MacCall<CompletableFuture<MacResponse>> mac(String id, byte[] data) {
        return mac(Id.of(id), data);
    }

    /**
     * {@link #mac(String, byte[])} with an {@link Id}. Rust: {@code client.mac(id, data)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default MacCall<CompletableFuture<MacResponse>> mac(Id id, byte[] data) {
        return mac(id, Starts.data(data));
    }

    /**
     * {@link #mac(String, byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default MacCall<CompletableFuture<MacResponse>> mac(String id, OperationData data) {
        return mac(Id.of(id), data);
    }

    /**
     * {@link #mac(String, OperationData)} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default MacCall<CompletableFuture<MacResponse>> mac(Id id, OperationData data) {
        return new MacCall<>(Starts.mac(id, data), via());
    }

    /**
     * <em>MAC Verify</em>: checks the message authentication code of {@code data}
     * with a key on the server.
     * Rust: {@code client.mac_verify(id, data, mac)}.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data
     * @param mac the code to check
     * @return the shortcut, to refine and {@code send()}
     */
    default MacVerifyCall<CompletableFuture<MacVerifyResponse>> macVerify(String id, byte[] data, byte[] mac) {
        return macVerify(Id.of(id), data, mac);
    }

    /**
     * {@link #macVerify(String, byte[], byte[])} with an {@link Id}. Rust: {@code client.mac_verify(id, data, mac)}.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data
     * @param mac the code to check
     * @return the shortcut, to refine and {@code send()}
     */
    default MacVerifyCall<CompletableFuture<MacVerifyResponse>> macVerify(Id id, byte[] data, byte[] mac) {
        return macVerify(id, Starts.data(data), mac);
    }

    /**
     * {@link #macVerify(String, byte[], byte[])} of the data an earlier request of a batch
     * produced ({@link OperationData#outputOf(int)}), or of bytes
     * ({@link OperationData#of(byte[])}). From 1.3.0 on.
     *
     * @param id the identifier of the object, as the server gave it
     * @param data the data
     * @param mac the code to check
     * @return the shortcut, to refine and {@code send()}
     */
    default MacVerifyCall<CompletableFuture<MacVerifyResponse>> macVerify(String id, OperationData data, byte[] mac) {
        return macVerify(Id.of(id), data, mac);
    }

    /**
     * {@link #macVerify(String, OperationData, byte[])} with an {@link Id}. From 1.3.0 on.
     *
     * @param id the identifier, in any of its forms ({@link Id#placeholder(int)} in a batch...)
     * @param data the data
     * @param mac the code to check
     * @return the shortcut, to refine and {@code send()}
     */
    default MacVerifyCall<CompletableFuture<MacVerifyResponse>> macVerify(Id id, OperationData data, byte[] mac) {
        return new MacVerifyCall<>(Starts.macVerify(id, data, mac), via());
    }

    // What programs use most: the answer is read for them.

    /**
     * Encrypts data with an AES key of the server, with AES-GCM. The server makes the
     * nonce, and the answer has all that {@link #decryptAesGcm(EncryptedData)} needs.
     * {@link EncryptCall#additionalData(byte[])} gives data that goes with it without being
     * encrypted, such as the number of the customer it is of: it is not kept in the
     * answer, and is given again to decrypt.
     *
     * <p>The data goes to the server, so it is of what fits in a message; and a key is for
     * less than 2^32 of them (NIST SP 800-38D). For more, for files and for what another
     * program opens, use {@link Envelope}. An answer without the nonce or the tag is an
     * error of the kind {@link ErrorKind#INVALID_RESPONSE}: the data could not be decrypted.
     * Rust: {@code client.encrypt_aes_gcm(key, data)}. From 2.0.0 on.
     *
     * @param key the identifier of the key, as the server gave it
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptedData>> encryptAesGcm(String key, byte[] data) {
        return encryptAesGcm(Id.of(key), data);
    }

    /**
     * {@link #encryptAesGcm(String, byte[])} with an {@link Id}. From 2.0.0 on.
     *
     * @param key the key, in any of the forms of an identifier
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptedData>> encryptAesGcm(Id key, byte[] data) {
        return new EncryptCall<>(Daily.encrypt(Parameters.aesGcm(true), key, data),
            Daily.readsLater(via(), Daily.encrypted(key, data)));
    }

    /**
     * Decrypts what {@link #encryptAesGcm(String, byte[])} gave. If the key, the data, its
     * nonce, its tag or the additional data ({@link DecryptCall#additionalData(byte[])}) are
     * not the same, the server refuses, and nothing is given.
     * Rust: {@code client.decrypt_aes_gcm(&encrypted)}. From 2.0.0 on.
     *
     * @param encrypted what was given
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if the nonce is not of 12 bytes
     *     or the tag not of 16; nothing is sent
     */
    default DecryptCall<CompletableFuture<byte[]>> decryptAesGcm(EncryptedData encrypted) {
        return new DecryptCall<>(Daily.decrypt(Parameters.aesGcm(false), encrypted),
            Daily.readsLater(via(), Daily.decrypted(encrypted)));
    }

    /**
     * {@link #encryptAesGcm(String, byte[])} with a ChaCha20-Poly1305 key (RFC 8439), for
     * less than 2^32 messages too.
     * Rust: {@code client.encrypt_chacha20_poly1305(key, data)}. From 2.0.0 on.
     *
     * @param key the identifier of the key, as the server gave it
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptedData>> encryptChaCha20Poly1305(String key, byte[] data) {
        return encryptChaCha20Poly1305(Id.of(key), data);
    }

    /**
     * {@link #encryptChaCha20Poly1305(String, byte[])} with an {@link Id}. From 2.0.0 on.
     *
     * @param key the key, in any of the forms of an identifier
     * @param data the data
     * @return the shortcut, to refine and {@code send()}
     */
    default EncryptCall<CompletableFuture<EncryptedData>> encryptChaCha20Poly1305(Id key, byte[] data) {
        return new EncryptCall<>(Daily.encrypt(Parameters.chacha20Poly1305(true), key, data),
            Daily.readsLater(via(), Daily.encrypted(key, data)));
    }

    /**
     * Decrypts what {@link #encryptChaCha20Poly1305(String, byte[])} gave, as
     * {@link #decryptAesGcm(EncryptedData)} does.
     * Rust: {@code client.decrypt_chacha20_poly1305(&encrypted)}. From 2.0.0 on.
     *
     * @param encrypted what was given
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if the nonce is not of 12 bytes
     *     or the tag not of 16; nothing is sent
     */
    default DecryptCall<CompletableFuture<byte[]>> decryptChaCha20Poly1305(EncryptedData encrypted) {
        return new DecryptCall<>(Daily.decrypt(Parameters.chacha20Poly1305(false), encrypted),
            Daily.readsLater(via(), Daily.decrypted(encrypted)));
    }

    /**
     * Finds the object with a name: none, one or several, told apart. It looks at every type
     * of object, on-line and archived: a certificate or a key of a pair may have the same
     * name as a key.
     * Rust: {@code client.find_by_name(name)}. From 2.0.0 on.
     *
     * @param name the name
     * @return the shortcut, to refine and {@code send()}
     */
    default LocateCall<CompletableFuture<Found>> findByName(String name) {
        return new LocateCall<>(Daily.byName(name), Daily.readsLater(via(), Daily::found));
    }

    /**
     * Reads a key wrapped with another of the server: its bytes, wrapped alone. If the server
     * gives the key in clear, or wrapped with another, it is an error of the kind
     * {@link ErrorKind#INVALID_RESPONSE}, and the key is not given.
     *
     * <p>It is wrapped with padding, {@link WrapMode#PADDED}, which is what a key made with
     * {@code createAesKeyFor(256, KeyPurpose.WRAP)} has; {@link #getWrappedKey(Id, Id, WrapMode)}
     * asks for another way.
     * Rust: {@code client.get_wrapped_key(key, wrapping_key)}. From 2.0.0 on.
     *
     * @param key the identifier of the key, as the server gave it
     * @param wrappingKey the identifier of the key that wraps it
     * @return the shortcut, to refine and {@code send()}
     */
    default GetCall<CompletableFuture<byte[]>> getWrappedKey(String key, String wrappingKey) {
        return getWrappedKey(Id.of(key), Id.of(wrappingKey), WrapMode.PADDED);
    }

    /**
     * {@link #getWrappedKey(String, String)} with an {@link Id}, and how it is wrapped. A server
     * refuses a way that the wrapping key does not say in its <em>Cryptographic Parameters</em>;
     * and if it says that it wrapped the key another way, the key is not given. From 2.0.0 on.
     *
     * @param key the key
     * @param wrappingKey the key that wraps it
     * @param how the way
     * @return the shortcut, to refine and {@code send()}
     */
    default GetCall<CompletableFuture<byte[]>> getWrappedKey(Id key, Id wrappingKey, WrapMode how) {
        return new GetCall<>(Daily.wrapped(key, wrappingKey, how),
            Daily.readsLater(via(), Daily.wrappedKey(wrappingKey, how)));
    }

    /**
     * An AES key derived with HKDF (RFC 5869) from another key or secret of the server, which
     * has to be for <em>Derive Key</em>, with SHA-256. Each use needs an {@code info} of its own:
     * {@code purpose} is not part of what is derived.
     *
     * <p>The key does nothing until it is activated: {@code .active()} does it in this request.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.derive_aes_key_hkdf(key, length, purpose, salt, info, None)}. From 2.0.0 on.
     *
     * @param key the identifier of what it is derived from
     * @param length the length in bits: 128, 192 or 256
     * @param purpose what it is for: to encrypt or to wrap
     * @param salt the salt, or null
     * @param info what this key is for, so that another gives another key; or null
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default DeriveKeyCall<CompletableFuture<DeriveKeyResponse>> deriveAesKeyHkdf(String key, int length, KeyPurpose purpose, byte[] salt, byte[] info) {
        return deriveAesKeyHkdf(Id.of(key), length, purpose, salt, info, 0);
    }

    /**
     * {@link #deriveAesKeyHkdf(String, int, KeyPurpose, byte[], byte[])} with an {@link Id} and
     * with another hash. From 2.0.0 on.
     *
     * @param key the identifier of what it is derived from
     * @param length the length in bits: 128, 192 or 256
     * @param purpose what it is for: to encrypt or to wrap
     * @param salt the salt, or null
     * @param info what this key is for, so that another gives another key; or null
     * @param hash a value of {@link io.github.kmipkit.spec.HashingAlgorithm}, or 0 for SHA-256
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default DeriveKeyCall<CompletableFuture<DeriveKeyResponse>> deriveAesKeyHkdf(
            Id key, int length, KeyPurpose purpose, byte[] salt, byte[] info, int hash) {
        return new DeriveKeyCall<>(Daily.hkdf(key, length, purpose, salt, info, hash), via());
    }

    /**
     * An AES key derived with PBKDF2 (RFC 8018) from a password that the server has as a
     * <em>Secret Data</em> for <em>Derive Key</em>: KMIP takes an object, and not the text.
     * It is of 600,000 iterations, with SHA-256.
     *
     * <p>The key does nothing until it is activated: {@code .active()} does it in this request.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.derive_aes_key_pbkdf2(password, length, purpose, salt, None, None)}. From 2.0.0 on.
     *
     * @param password the identifier of the password
     * @param length the length in bits: 128, 192 or 256
     * @param purpose what it is for: to encrypt or to wrap
     * @param salt the salt, of 16 bytes or more at random, which is kept to derive the same key again
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default DeriveKeyCall<CompletableFuture<DeriveKeyResponse>> deriveAesKeyPbkdf2(String password, int length, KeyPurpose purpose, byte[] salt) {
        return deriveAesKeyPbkdf2(Id.of(password), length, purpose, salt);
    }

    /**
     * {@link #deriveAesKeyPbkdf2(String, int, KeyPurpose, byte[])} with an {@link Id}. From 2.0.0 on.
     *
     * @param password the password, as the server has it
     * @param length 128, 192 or 256 bits
     * @param purpose what the key is for
     * @param salt the salt
     * @return the shortcut, to refine and {@code send()}
     */
    default DeriveKeyCall<CompletableFuture<DeriveKeyResponse>> deriveAesKeyPbkdf2(Id password, int length, KeyPurpose purpose, byte[] salt) {
        return new DeriveKeyCall<>(Daily.pbkdf2(password, length, purpose, salt, 0, 0), via());
    }

    /**
     * {@link #deriveAesKeyPbkdf2(String, int, KeyPurpose, byte[])} with an {@link Id}, and with
     * other iterations and another hash.
     *
     * <p><strong>Warning</strong>: with fewer iterations than 600,000 a password is guessed
     * sooner. Say another number only for a key that was derived with it. Less than 1,000 are
     * refused. From 2.0.0 on.
     *
     * @param password the identifier of the password
     * @param length the length in bits: 128, 192 or 256
     * @param purpose what it is for: to encrypt or to wrap
     * @param salt the salt, of 16 bytes or more at random, which is kept to derive the same key again
     * @param iterations the iterations
     * @param hash a value of {@link io.github.kmipkit.spec.HashingAlgorithm}, or 0 for SHA-256
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if it is refused; nothing is sent
     */
    default DeriveKeyCall<CompletableFuture<DeriveKeyResponse>> deriveAesKeyPbkdf2(
            Id password, int length, KeyPurpose purpose, byte[] salt, int iterations, int hash) {
        return new DeriveKeyCall<>(
            Daily.pbkdf2(password, length, purpose, salt, iterations == 0 ? -1 : iterations, hash), via());
    }

    /**
     * <em>Register</em> of a symmetric key that came wrapped, alone, with another of the
     * server: what {@link #getWrappedKey(String, String)} gives, or another program. The server
     * is told that it was wrapped with padding ({@link WrapMode#PADDED}).
     *
     * <p>The key does nothing until it is activated: {@code .active()} does it in this request.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage)}.
     * From 2.0.0 on.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param length the length of the key in bits
     * @param wrapped the wrapped bytes
     * @param wrappingKey the key of the server that it is wrapped with
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if the bytes are not longer than
     *     the key, which may be in clear, or the algorithm has no such key; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerWrappedKey(
            int algorithm, int length, byte[] wrapped, String wrappingKey, int usage) {
        return registerWrappedKey(algorithm, length, wrapped, Id.of(wrappingKey), usage, WrapMode.PADDED);
    }

    /**
     * {@link #registerWrappedKey(int, int, byte[], String, int)} with an {@link Id}, and
     * how it was wrapped. From 2.0.0 on.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param length the length of the key in bits
     * @param wrapped the wrapped bytes
     * @param wrappingKey the key of the server that it is wrapped with
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @param how how it was wrapped
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if the bytes are not longer than
     *     the key, which may be in clear, or the algorithm has no such key; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerWrappedKey(
            int algorithm, int length, byte[] wrapped, Id wrappingKey, int usage, WrapMode how) {
        return new RegisterCall<>(Daily.registerWrapped(algorithm, length, wrapped, wrappingKey, usage, how), via());
    }

    /**
     * <em>Import</em> of the key of {@link #registerWrappedKey(int, int, byte[], String, int)},
     * with the identifier that it has to have. The server unwraps it before it stores it.
     *
     * <p>The key does nothing until it is activated: {@code .active()} does it in this request.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage)}.
     * From 2.0.0 on.
     *
     * @param id the identifier that it has to have
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param length the length of the key in bits
     * @param wrapped the wrapped bytes
     * @param wrappingKey the key of the server that it is wrapped with
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if the bytes are not longer than
     *     the key, which may be in clear, or the algorithm has no such key; nothing is sent
     */
    default ImportCall<CompletableFuture<ImportResponse>> importWrappedKey(
            String id, int algorithm, int length, byte[] wrapped, String wrappingKey, int usage) {
        return importWrappedKey(
            Id.of(id), algorithm, length, wrapped, Id.of(wrappingKey), usage, WrapMode.PADDED);
    }

    /**
     * {@link #importWrappedKey(String, int, int, byte[], String, int)} with an {@link Id}. From 2.0.0 on.
     *
     * @param id the identifier that it has to have
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param length the length of the key in bits
     * @param wrapped the wrapped bytes
     * @param wrappingKey the key of the server that it is wrapped with
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @param how how it was wrapped
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if the bytes are not longer than
     *     the key, which may be in clear, or the algorithm has no such key; nothing is sent
     */
    default ImportCall<CompletableFuture<ImportResponse>> importWrappedKey(
            Id id, int algorithm, int length, byte[] wrapped, Id wrappingKey, int usage, WrapMode how) {
        return new ImportCall<>(
            Daily.importWrapped(id, algorithm, length, wrapped, wrappingKey, usage, how), via());
    }

    /**
     * <em>Certify</em> of a certificate request (CSR) that a file has in PEM or DER. The answer
     * has the identifier of the certificate, which {@code get} gives and {@link Item#toPem()}
     * writes.
     * Rust: {@code client.certify_csr(csr)}. From 2.0.0 on.
     *
     * @param csr the bytes of the file
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#CONFIGURATION}) if they are not one; nothing is
     *     sent
     */
    default CertifyCall<CompletableFuture<CertifyResponse>> certifyCsr(byte[] csr) {
        return new CertifyCall<>(Daily.csr(csr), via());
    }

    /** What the shortcuts of this pool are sent, checked and previewed with. */
    private <R extends Response, Q extends Request<R>> Shortcut.Via<Q, CompletableFuture<R>> via() {
        return new Shortcut.Via<>(this::send, this::validateRequest, this::previewRequest);
    }

    /**
     * <em>Register</em> of a private key of ML-DSA or ML-KEM by its seed, of 32 bytes for
     * ML-DSA and of 64 for ML-KEM, <em>d</em> and then <em>z</em>. KMIP 3.0.
     *
     * <p><strong>Warning</strong>: the seed is the private key. The program erases its
     * array.
     *
     * <p>The server decides whether the key may be taken out of it:
     * {@code .attribute(Item.bool(Tag.SENSITIVE, true))} lets it out only wrapped, and
     * {@code Item.bool(Tag.EXTRACTABLE, false)} never.
     * Rust: {@code client.register_private_key_seed(algorithm, seed, usage)}. From 2.0.0 on.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param seed the seed
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if the seed is not one of the
     *     algorithm; nothing is sent
     */
    default RegisterCall<CompletableFuture<RegisterResponse>> registerPrivateKeySeed(int algorithm, byte[] seed, int usage) {
        return new RegisterCall<>(Daily.registerSeed(algorithm, seed, usage), via());
    }

    /**
     * <em>Import</em> of the key of {@link #registerPrivateKeySeed(int, byte[], int)}, with the
     * identifier that it has to have. More servers take the <em>Register</em>.
     * Rust: {@code client.import_private_key_seed(id, algorithm, seed, usage)}. From 2.0.0 on.
     *
     * @param id the identifier that it has to have
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param seed the seed
     * @param usage bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return the shortcut, to refine and {@code send()}
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) if the seed is not one of the
     *     algorithm; nothing is sent
     */
    default ImportCall<CompletableFuture<ImportResponse>> importPrivateKeySeed(Id id, int algorithm, byte[] seed, int usage) {
        return new ImportCall<>(Daily.importSeed(id, algorithm, seed, usage), via());
    }

    /**
     * Takes the seed of a private key of ML-DSA or ML-KEM out of the server. Null is that the
     * server gave the key without it. KMIP 3.0.
     *
     * <p><strong>Warning</strong>: the seed is the private key: once it is out, the server
     * protects it no more. The program erases the array.
     * Rust: {@code client.get_private_key_seed(key)}. From 2.0.0 on.
     *
     * @param key the identifier of the private key
     * @return the shortcut, to refine and {@code send()}
     */
    default GetCall<CompletableFuture<byte[]>> getPrivateKeySeed(Id key) {
        return new GetCall<>(Daily.seedOf(key), Daily.readsLater(via(), Daily::seed));
    }

    /**
     * What the server keeps of
     * {@link AttributesCall#protectedFor(int, int) protectedFor}, which may be nothing: a
     * server may make the key and drop what it was told.
     * Rust: {@code client.get_protection(id)}. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @return the shortcut, to refine and {@code send()}
     */
    default GetAttributesCall<CompletableFuture<Protection>> getProtection(String id) {
        return getProtection(Id.of(id));
    }

    /**
     * {@link #getProtection(String)} with an {@link Id}. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @return the shortcut, to refine and {@code send()}
     */
    default GetAttributesCall<CompletableFuture<Protection>> getProtection(Id id) {
        return new GetAttributesCall<>(Daily.protectionOf(id), Daily.readsLater(Daily.keeping(via()), Daily::protection));
    }
}

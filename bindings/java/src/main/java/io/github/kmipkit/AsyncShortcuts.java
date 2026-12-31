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

    /** What the shortcuts of this pool are sent, checked and previewed with. */
    private <R extends Response, Q extends Request<R>> Shortcut.Via<Q, CompletableFuture<R>> via() {
        return new Shortcut.Via<>(this::send, this::validateRequest, this::previewRequest);
    }
}

package io.github.kmipkit;

import io.github.kmipkit.spec.Tag;
import java.util.Objects;

/**
 * The shortcut of <em>Create Key Pair</em>: what
 * {@code createKeyPair(algorithm, length, purpose)} returns. {@link #attribute(Item)} goes to the
 * <em>Common Attributes</em> (both keys);
 * {@link #privateKeyAttribute(Item)} and {@link #publicKeyAttribute(Item)} to
 * one key. Rust: {@code Call<CreateKeyPairRequest>}.
 *
 * <pre>{@code
 * CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN)
 *     .name("signing", "verifying")
 *     .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link CreateKeyPairResponse}, or its future
 */
public final class CreateKeyPairCall<T> extends AttributesCall<CreateKeyPairRequest, T, CreateKeyPairCall<T>> {
    CreateKeyPairCall(CreateKeyPairRequest request, Via<CreateKeyPairRequest, T> via) {
        super(request, via, CreateKeyPairRequest::commonAttributes, CreateKeyPairRequest::commonAttributes);
    }

    @Override
    CreateKeyPairCall<T> self() {
        return this;
    }

    /**
     * Adds an attribute for both keys. A <em>Cryptographic Usage Mask</em> takes the place of
     * those that each key has, which would win over it.
     *
     * @param attribute the attribute
     * @return this shortcut
     */
    @Override
    public CreateKeyPairCall<T> attribute(Item attribute) {
        if (Objects.requireNonNull(attribute, "attribute").tag() == Tag.CRYPTOGRAPHIC_USAGE_MASK) {
            if (privateKey().emptyWithoutUsage()) {
                request().privateKeyAttributes(null);
            }
            if (publicKey().emptyWithoutUsage()) {
                request().publicKeyAttributes(null);
            }
        }
        return super.attribute(attribute);
    }

    /**
     * Adds an attribute for the private key only, to its <em>Private Key
     * Attributes</em>. Rust: {@code .private_key_attribute(attribute)}.
     *
     * @param attribute the attribute
     * @return this shortcut
     */
    public CreateKeyPairCall<T> privateKeyAttribute(Item attribute) {
        Objects.requireNonNull(attribute, "attribute");
        privateKey().addItem(attribute).settled();
        return this;
    }

    /**
     * {@link #privateKeyAttribute(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public CreateKeyPairCall<T> privateKeyAttribute(ItemSource attribute) {
        return privateKeyAttribute(Starts.item(attribute));
    }

    /**
     * Adds an attribute for the public key only, to its <em>Public Key
     * Attributes</em>. Rust: {@code .public_key_attribute(attribute)}.
     *
     * @param attribute the attribute
     * @return this shortcut
     */
    public CreateKeyPairCall<T> publicKeyAttribute(Item attribute) {
        Objects.requireNonNull(attribute, "attribute");
        publicKey().addItem(attribute).settled();
        return this;
    }

    /**
     * {@link #publicKeyAttribute(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public CreateKeyPairCall<T> publicKeyAttribute(ItemSource attribute) {
        return publicKeyAttribute(Starts.item(attribute));
    }

    /**
     * Gives each key a name: a <em>Name</em> in the <em>Private Key
     * Attributes</em> and one in the <em>Public Key Attributes</em>. In KMIP a
     * name is of one object only, so the two are different.
     * Rust: {@code .name(private, public)}.
     *
     * @param privateName the name of the private key
     * @param publicName the name of the public key
     * @return this shortcut
     */
    public CreateKeyPairCall<T> name(String privateName, String publicName) {
        privateKey().addName(privateName);
        publicKey().addName(publicName);
        return this;
    }

    /**
     * Says what each key may be used for: a <em>Cryptographic Usage
     * Mask</em> in the <em>Private Key Attributes</em> and one in the
     * <em>Public Key Attributes</em>, for example
     * {@code CryptographicUsageMask.SIGN} and {@code CryptographicUsageMask.VERIFY}.
     * Rust: {@code .usage(private, public)}.
     *
     * @param privateMask bits of {@link io.github.kmipkit.spec.CryptographicUsageMask} for the private key
     * @param publicMask the same, for the public key
     * @return this shortcut
     */
    public CreateKeyPairCall<T> usage(int privateMask, int publicMask) {
        privateKey().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, privateMask).settled();
        publicKey().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, publicMask).settled();
        return this;
    }

    /**
     * Makes the new object Active, ready to use, in this one request, without an
     * Activate: its Activation Date is one that has passed. The answer does not
     * have the state. If a server does not take the date as one that has passed,
     * the object is there and is Pre-Active: its attribute State says so, and an
     * Activate activates it.
     * A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field):
     * nothing is made then, and the program asks again without it and sends an
     * Activate. Of both keys.
     * Rust: {@code .active()}.
     *
     * @return this shortcut
     */
    public CreateKeyPairCall<T> active() {
        attributes().addActive().settled();
        return this;
    }

    private Attributes privateKey() {
        if (request().privateKeyAttributes() == null) {
            request().privateKeyAttributes(new Attributes());
        }
        return request().privateKeyAttributes();
    }

    private Attributes publicKey() {
        if (request().publicKeyAttributes() == null) {
            request().publicKeyAttributes(new Attributes());
        }
        return request().publicKeyAttributes();
    }

    /**
     * The pair comes from {@code seed}, and the same seed makes the same pair: of 32 bytes
     * for ML-DSA; of 64 for ML-KEM, <em>d</em> and then <em>z</em>; and of 48, 72 or 96 for
     * SLH-DSA. One of another size is refused before it is sent. KMIP 3.0.
     *
     * <p><strong>Warning</strong>: the seed is the private key. Who has it has the key,
     * wherever the server keeps it. The program erases its array.
     * Rust: {@code .seed(seed)}. From 2.0.0 on.
     *
     * @param seed the seed
     * @return this shortcut
     */
    public CreateKeyPairCall<T> seed(byte[] seed) {
        request().seed(Objects.requireNonNull(seed, "seed"));
        return this;
    }
}

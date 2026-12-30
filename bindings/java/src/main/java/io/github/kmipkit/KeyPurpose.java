package io.github.kmipkit;

/**
 * What a new key is for, which decides its Cryptographic Usage Mask: what that needs,
 * and nothing else.
 */
public enum KeyPurpose {
    /** To encrypt and decrypt data. Of a pair, the public key encrypts and the private
     * one decrypts. */
    ENCRYPT(Abi.KEY_PURPOSE_ENCRYPT),

    /** To wrap and unwrap other keys. Of a pair, the public key wraps and the private
     * one unwraps. */
    WRAP(Abi.KEY_PURPOSE_WRAP),

    /** To sign, with the private key, and to verify, with the public one. */
    SIGN(Abi.KEY_PURPOSE_SIGN),

    /** To agree on a secret with the key of another: Key Agreement, and Derive Key,
     * the operation of KMIP that does it. */
    KEY_AGREEMENT(Abi.KEY_PURPOSE_KEY_AGREEMENT);

    private final int number;

    KeyPurpose(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_KEY_PURPOSE_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }
}

package io.github.kmipkit;

import io.github.kmipkit.spec.HashingAlgorithm;
import java.io.ByteArrayOutputStream;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.interfaces.RSAKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidParameterSpecException;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * RSA-OAEP with a private key of the KMS, for {@link KmipProvider}: it decrypts, and unwraps a secret key. What is of
 * the public key is of the providers of Java.
 */
final class OaepCipher extends CipherSpi {
    private static final Map<String, Integer> HASHES = Map.of("SHA", HashingAlgorithm.SHA_1, "SHA1",
        HashingAlgorithm.SHA_1, "SHA256", HashingAlgorithm.SHA_256, "SHA384", HashingAlgorithm.SHA_384, "SHA512",
        HashingAlgorithm.SHA_512);

    /** Those of the name of the algorithm. */
    private final OAEPParameterSpec named;
    private OAEPParameterSpec parameters;
    private KmipKey key;
    /** Of the modulus, in bytes, and so of what is decrypted. */
    private int size;
    private final ByteArrayOutputStream ciphertext = new ByteArrayOutputStream();

    /** The mask has SHA-1 if nothing says another, as in the {@code Cipher} of the JDK, which encrypts so. */
    OaepCipher(String digest) {
        this.named = new OAEPParameterSpec(digest, "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
    }

    static int hash(OAEPParameterSpec parameters) throws InvalidAlgorithmParameterException {
        if (!(parameters.getPSource() instanceof PSource.PSpecified label) || label.getValue().length > 0) {
            throw new InvalidAlgorithmParameterException("KMIPKit decrypts RSA-OAEP without a label");
        }
        return known(parameters.getDigestAlgorithm());
    }

    static int mask(OAEPParameterSpec parameters) throws InvalidAlgorithmParameterException {
        if (!"MGF1".equalsIgnoreCase(parameters.getMGFAlgorithm())
            || !(parameters.getMGFParameters() instanceof MGF1ParameterSpec mask)) {
            throw new InvalidAlgorithmParameterException("the mask of RSA-OAEP has to be MGF1");
        }
        return known(mask.getDigestAlgorithm());
    }

    private static int known(String digest) throws InvalidAlgorithmParameterException {
        Integer hash = HASHES.get(digest.replace("-", "").toUpperCase(Locale.ROOT));
        if (hash == null) {
            throw new InvalidAlgorithmParameterException("only SHA-1, SHA-256, SHA-384 and SHA-512, not " + digest);
        }
        return hash;
    }

    @Override
    protected void engineInit(int mode, Key given, SecureRandom random) throws InvalidKeyException {
        try {
            engineInit(mode, given, (AlgorithmParameterSpec) null, random);
        } catch (InvalidAlgorithmParameterException error) {
            throw new InvalidKeyException(error);
        }
    }

    @Override
    protected void engineInit(int mode, Key given, AlgorithmParameterSpec asked, SecureRandom random)
        throws InvalidKeyException, InvalidAlgorithmParameterException {
        if (!(given instanceof KmipKey.Rsa rsa)) {
            throw new InvalidKeyException("not a private key of an RSA KmipKey");
        }
        if (mode != Cipher.DECRYPT_MODE && mode != Cipher.UNWRAP_MODE) {
            throw new InvalidKeyException("a private key of the KMS only decrypts: encrypt with the public key");
        }
        if (asked != null && !(asked instanceof OAEPParameterSpec)) {
            throw new InvalidAlgorithmParameterException("RSA-OAEP needs an OAEPParameterSpec");
        }
        OAEPParameterSpec chosen = asked == null ? named : (OAEPParameterSpec) asked;
        hash(chosen);
        mask(chosen);
        parameters = chosen;
        key = rsa.key;
        size = (rsa.getModulus().bitLength() + 7) / 8;
        ciphertext.reset();
    }

    @Override
    protected void engineInit(int mode, Key given, AlgorithmParameters asked, SecureRandom random)
        throws InvalidKeyException, InvalidAlgorithmParameterException {
        try {
            engineInit(mode, given, asked == null ? null : asked.getParameterSpec(OAEPParameterSpec.class), random);
        } catch (InvalidParameterSpecException error) {
            throw new InvalidAlgorithmParameterException("RSA-OAEP needs an OAEPParameterSpec", error);
        }
    }

    @Override
    protected byte[] engineUpdate(byte[] input, int offset, int length) {
        // No more is kept than what shows that it is too long.
        ciphertext.write(input, offset, Math.min(length, size + 1 - ciphertext.size()));
        return new byte[0];
    }

    @Override
    protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int outputOffset) {
        engineUpdate(input, offset, length);
        return 0;
    }

    @Override
    protected byte[] engineDoFinal(byte[] input, int offset, int length)
        throws IllegalBlockSizeException, BadPaddingException {
        if (length > 0) {
            engineUpdate(input, offset, length);
        }
        byte[] whole = ciphertext.toByteArray();
        ciphertext.reset();
        if (whole.length != size) {
            throw new IllegalBlockSizeException("what this key decrypts has " + size + " bytes");
        }
        byte[] plain;
        try {
            plain = key.decrypt(whole, parameters);
        } catch (KmipException | IllegalStateException | InvalidAlgorithmParameterException error) {
            // Also of a closed pool: who decrypts what others send expects no other exception.
            BadPaddingException failed = new BadPaddingException(error.getMessage());
            failed.initCause(error);
            throw failed;
        }
        // The length is the server's word: the output is given room for the size of the key.
        if (plain.length > size) {
            Arrays.fill(plain, (byte) 0);
            throw new BadPaddingException("the KMS answered with more bytes than the key has");
        }
        return plain;
    }

    @Override
    protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int outputOffset)
        throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        if (output.length - outputOffset < size) {
            throw new ShortBufferException("the output needs " + size + " bytes");
        }
        byte[] plain = engineDoFinal(input, offset, length);
        try {
            System.arraycopy(plain, 0, output, outputOffset, plain.length);
            return plain.length;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    @Override
    protected Key engineUnwrap(byte[] wrapped, String algorithm, int type) throws InvalidKeyException {
        if (type != Cipher.SECRET_KEY) {
            throw new InvalidKeyException("KMIPKit unwraps secret keys only");
        }
        byte[] plain = null;
        try {
            plain = engineDoFinal(wrapped, 0, wrapped.length);
            return new SecretKeySpec(plain, algorithm);
        } catch (GeneralSecurityException | IllegalArgumentException error) {
            throw new InvalidKeyException("the key is not unwrapped: " + error.getMessage(), error);
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        try {
            AlgorithmParameters made = AlgorithmParameters.getInstance("OAEP");
            made.init(parameters == null ? named : parameters);
            return made;
        } catch (GeneralSecurityException error) {
            throw new ProviderException("Java has no parameters of RSA-OAEP", error);
        }
    }

    @Override
    protected int engineGetKeySize(Key given) throws InvalidKeyException {
        if (!(given instanceof RSAKey rsa)) {
            throw new InvalidKeyException("not an RSA key");
        }
        return rsa.getModulus().bitLength();
    }

    @Override
    protected int engineGetOutputSize(int inputLength) {
        return size;
    }

    @Override
    protected int engineGetBlockSize() {
        return 0;
    }

    @Override
    protected byte[] engineGetIV() {
        return null;
    }

    /** The provider names each with its padding, and Java asks for no other. */
    @Override
    protected void engineSetMode(String mode) throws NoSuchAlgorithmException {
        throw new NoSuchAlgorithmException("KMIPKit has no mode " + mode);
    }

    @Override
    protected void engineSetPadding(String padding) throws NoSuchPaddingException {
        throw new NoSuchPaddingException("KMIPKit has no padding " + padding);
    }
}

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

/** Uses the keys of a token, as an application of Java does (programs.rs). */
public class Token {
    public static void main(String[] arguments) throws Exception {
        Provider kms = Security.getProvider("SunPKCS11").configure(arguments[0]);
        KeyStore keys = KeyStore.getInstance("PKCS11", kms);
        keys.load(null, null);
        byte[] message = "what is signed".getBytes();

        PrivateKey key = (PrivateKey) keys.getKey("web-certificate", null);
        Certificate certificate = keys.getCertificate("web-certificate");
        for (String algorithm : new String[] {"SHA256withRSA", "SHA512withRSA", "RSASSA-PSS"}) {
            // Verified by the JDK, which does not have the key.
            Signature signer = Signature.getInstance(algorithm, kms);
            Signature verifier = Signature.getInstance(algorithm);
            String name = algorithm;
            if (algorithm.equals("RSASSA-PSS")) {
                PSSParameterSpec pss =
                        new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
                signer.setParameter(pss);
                verifier.setParameter(pss);
                name = "SHA256withRSA/PSS";
            }
            signer.initSign(key);
            signer.update(message);
            verifier.initVerify(certificate);
            verifier.update(message);
            boolean good = verifier.verify(signer.sign());
            System.out.println("web: " + name + (good ? " verified" : " WRONG"));
        }

        SecretKey box = (SecretKey) keys.getKey("box", null);
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding", kms);
        IvParameterSpec iv = new IvParameterSpec(new byte[16]);
        cbc.init(Cipher.ENCRYPT_MODE, box, iv);
        byte[] sealed = cbc.doFinal(message);
        cbc.init(Cipher.DECRYPT_MODE, box, iv);
        told("AES/CBC/PKCS5Padding", Arrays.equals(message, cbc.doFinal(sealed)));

        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding", kms);
        GCMParameterSpec nonce = new GCMParameterSpec(128, new byte[12]);
        gcm.init(Cipher.ENCRYPT_MODE, box, nonce);
        gcm.updateAAD(new byte[] {1, 2, 3});
        sealed = gcm.doFinal(message);
        gcm.init(Cipher.DECRYPT_MODE, box, nonce);
        gcm.updateAAD(new byte[] {1, 2, 3});
        told("AES/GCM/NoPadding", Arrays.equals(message, gcm.doFinal(sealed)));
    }

    private static void told(String what, boolean good) {
        System.out.println("box: " + what + (good ? " opened" : " WRONG"));
    }
}

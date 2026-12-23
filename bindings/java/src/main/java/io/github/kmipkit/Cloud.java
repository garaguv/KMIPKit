package io.github.kmipkit;

/** The cloud a key is wrapped for ({@link Byok}). */
public enum Cloud {
    /** AWS KMS: the encrypted key material of {@code aws kms import-key-material}. */
    AWS(Abi.CLOUD_AWS),

    /**
     * Azure Key Vault and Managed HSM: the key transfer blob of {@code az
     * keyvault key import --byok-file}.
     */
    AZURE(Abi.CLOUD_AZURE),

    /** Google Cloud KMS: the wrapped key of {@code gcloud kms keys versions import}. */
    GOOGLE(Abi.CLOUD_GOOGLE);

    private final int number;

    Cloud(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_CLOUD_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }
}

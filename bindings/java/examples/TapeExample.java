import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.Tape;
import io.github.kmipkit.TapeFormat;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * The key of a tape, as the <em>Tape Library Client</em> profile of KMIP asks: made
 * with the barcode of the cartridge and with the bytes (the KAD) by which the tape
 * names it, and found again with what the tape says (docs/tape.md).
 */
public final class TapeExample {
    private static final byte[] NONE = {};

    private TapeExample() {}

    /** The tape is back in the drive: which is its key? */
    private static void find(Client client, byte[] kad) {
        System.out.println("key identifier: " + Tape.keyIdentifier(TapeFormat.LTO6, kad, NONE));
        // By the KAD, never by the barcode: two keys can have the same.
        List<Id> keys = client.locate(new LocateRequest()
            .attributes(Tape.attributesToLocate(TapeFormat.LTO6, kad, NONE)
                .addEnumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY))).uniqueIdentifiers();
        if (keys.size() != 1) {
            throw new IllegalStateException(keys.size() + " keys for this tape, and not one");
        }
        byte[] key = client.keyBytes(client.get(keys.get(0)).send().object());
        System.out.println("found the key of the tape: " + key.length * 8 + " bits");
        Arrays.fill(key, (byte) 0);
    }

    /** Runs the example. */
    public static void main(String[] args) {
        System.exit(Common.run(client -> {
            // The program chooses it, writes it on the tape and never repeats it: at
            // most 32 bytes of unauthenticated KAD and 60 of authenticated in LTO-6.
            // This one is new for each process only: enough here, where its key is destroyed.
            byte[] kad = Common.uniqueName("tape").getBytes(StandardCharsets.UTF_8);
            Id key = client.create(new CreateRequest()
                .objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(Tape.attributesToCreate(TapeFormat.LTO6, kad, NONE, "XXA012L6")
                    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                    .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
                .uniqueIdentifier();
            try {
                find(client, kad);
            } finally {
                Common.retire(client, key);
            }
        }));
    }
}

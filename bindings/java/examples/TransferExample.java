import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Id;
import io.github.kmipkit.Transfer;
import io.github.kmipkit.TransferOptions;
import io.github.kmipkit.TransferReport;
import io.github.kmipkit.TransferredObject;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Move a key of one KMIP server to another, wrapped on the way: first a
 * rehearsal, which changes nothing, and then the transfer, with its report and
 * the table of old and new identifiers.
 *
 * <p>The source is the server of every example. {@code KMIP_TARGET_HOST}, {@code
 * KMIP_TARGET_PORT}, {@code KMIP_TARGET_CA}, {@code KMIP_TARGET_CERT} and {@code
 * KMIP_TARGET_KEY} name the target; what is not set is as in the source. {@code
 * KMIP_WRAPPING_KEY} and {@code KMIP_TARGET_WRAPPING_KEY} are the same AES key, by
 * its identifier in each server: docs/transfer.md says how to put it in both.
 */
public final class TransferExample {
    private TransferExample() {}

    private static ClientOptions target() {
        ClientOptions options = Common.standardOptions();
        if (Common.variable("KMIP_TARGET_HOST") != null) {
            options.host(Common.variable("KMIP_TARGET_HOST"));
        }
        if (Common.variable("KMIP_TARGET_PORT") != null) {
            options.port(Common.port(Common.variable("KMIP_TARGET_PORT")));
        }
        if (Common.variable("KMIP_TARGET_CA") != null) {
            options.caFile(Path.of(Common.variable("KMIP_TARGET_CA")));
        }
        if (Common.variable("KMIP_TARGET_CERT") != null && Common.variable("KMIP_TARGET_KEY") != null) {
            options.certificateFile(Path.of(Common.variable("KMIP_TARGET_CERT")))
                .keyFile(Path.of(Common.variable("KMIP_TARGET_KEY")));
        }
        return options;
    }

    private static void example(Client source, Client target, Id key) {
        Path journal = Path.of(Common.uniqueName("journal"));
        // everything(true) in place of only(...) moves every object the client can see.
        TransferOptions options = new TransferOptions()
            .wrappingKey(Common.variable("KMIP_WRAPPING_KEY"), Common.variable("KMIP_TARGET_WRAPPING_KEY"))
            .only(List.of(key.text()));

        TransferReport rehearsal = Transfer.run(source, target, "old-kms", journal, options.dryRun(true));
        System.out.println(rehearsal.text());

        TransferReport report = Transfer.run(source, target, "old-kms", journal, options.dryRun(false));
        // report.json() has all of it, for a program.
        System.out.println(report.text());
        System.out.print(report.csv());

        for (TransferredObject object : report.objects()) {
            // Only what this run made: with no way, it was there already.
            if (object.way() != null && object.targetId() != null) {
                Common.retire(target, Id.of(object.targetId()));
            }
        }
        try {
            Files.deleteIfExists(journal);
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    /** Runs the example. */
    public static void main(String[] args) {
        if (Common.variable("KMIP_WRAPPING_KEY") == null || Common.variable("KMIP_TARGET_WRAPPING_KEY") == null) {
            System.err.println("KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have");
            System.exit(1);
        }
        System.exit(Common.run(source -> {
            try (Client target = Client.connect(target())) {
                // A key to move; yours are there already.
                Id key = Common.createAesKey(source, Common.uniqueName("transfer"),
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
                try {
                    example(source, target, key);
                } finally {
                    Common.retire(source, key);
                }
            }
        }));
    }
}

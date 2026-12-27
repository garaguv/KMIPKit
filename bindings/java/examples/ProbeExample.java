import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Probe;
import io.github.kmipkit.ProbeExit;
import io.github.kmipkit.ProbeFinding;
import io.github.kmipkit.ProbeObject;
import io.github.kmipkit.ProbeObservation;
import io.github.kmipkit.ProbeOptions;
import io.github.kmipkit.ProbeOutcome;
import io.github.kmipkit.ProbeRemains;
import io.github.kmipkit.ProbeResult;
import io.github.kmipkit.ProbeVerdict;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Measure what a server needs beyond the standard, from a program's own code:
 * what the probe found for each setting, the profile it wrote and what became
 * of the objects it made. {@code java -jar} with the jar of the binding is the
 * same as a command.
 *
 * <pre>
 * KMIP_HTTPS_PORT=9998 java ... examples/ProbeExample.java
 * </pre>
 *
 * <p>The server is the one KMIP_HOST, KMIP_PORT... name, and the same over
 * HTTPS at KMIP_HTTPS_PORT (9998 if not set). KMIP_PROBE_VENDOR names the
 * vendor tables of the product (cosmian), KMIP_PROBE_READ_ONLY makes it send
 * nothing that creates an object. KMIP_PROBE_PRODUCT,
 * KMIP_PROBE_PRODUCT_VERSION and KMIP_PROBE_PRODUCT_VENDOR say what a server
 * does not say of itself: without them such a run fails. It writes
 * profile.yaml and report.md here, and while it runs the ledger kmipkit-probe.ledger, which it removes when
 * nothing is left; if the program is killed, {@code Probe.cleanup} reads it.
 *
 * <p>There is nothing to do for Ctrl-C: the JVM waits until the probe has
 * destroyed what it had made.
 */
public final class ProbeExample {
    private ProbeExample() {}

    public static void main(String[] arguments) throws IOException {
        Path ledger = Path.of("kmipkit-probe.ledger");
        // Where the server is and who the client is, as for Client.connect. The
        // ports are the probe's own: it uses both, and it tries every setting
        // itself.
        ClientOptions connection = Common.standardOptions().port(null).trace(null);
        ProbeOptions options = new ProbeOptions()
            .connection(connection)
            .vendor(Common.variable("KMIP_PROBE_VENDOR"))
            .product(Common.variable("KMIP_PROBE_PRODUCT"))
            .productVersion(Common.variable("KMIP_PROBE_PRODUCT_VERSION"))
            .productVendor(Common.variable("KMIP_PROBE_PRODUCT_VENDOR"))
            .readOnly(Common.variable("KMIP_PROBE_READ_ONLY") != null)
            .ledger(ledger);
        String port = Common.variable("KMIP_PORT");
        if (port != null) {
            options.tlsPort(Common.port(port));
        }
        port = Common.variable("KMIP_HTTPS_PORT");
        if (port != null) {
            options.httpsPort(Common.port(port));
        }

        ProbeResult result;
        try {
            result = Probe.run(options);
        } catch (KmipException error) {
            System.exit(Common.report(error));
            return;
        }
        // A server may not say who it is.
        System.out.println((result.serverName() != null ? result.serverName() : "a server without a name")
            + " " + (result.serverVersion() != null ? result.serverVersion() : ""));
        for (ProbeFinding found : result.findings()) {
            if (found.outcome() == ProbeOutcome.NEEDS) {
                System.out.println("  " + found.setting() + ": " + found.value());
            }
        }
        for (ProbeObservation seen : result.observations()) {
            if (seen.verdict() == ProbeVerdict.DEVIATES) {
                System.out.println("  departs from KMIP: " + seen.subject() + " (KMIP " + seen.version() + "): "
                    + seen.text());
            }
        }
        for (ProbeObject object : result.objects()) {
            System.out.println("  made " + object.name() + (object.remains() == ProbeRemains.LEFT
                ? ": IT MAY STILL BE USABLE: " + object.remainsText() : " and destroyed it"));
        }
        result.problems().forEach(problem -> System.err.println("problem: " + problem));
        // The profile and the report are texts: the library writes neither. A
        // program can load the first with Profile.loadText.
        if (result.profile() != null) {
            Files.writeString(Path.of("profile.yaml"), result.profile());
            System.out.println("wrote profile.yaml");
        }
        Files.writeString(Path.of("report.md"), result.report());
        System.out.println("wrote report.md");
        // A run that only reads writes no ledger: one that is there is of an
        // earlier run, and says what that one left on the server.
        if (result.exit() != ProbeExit.FAILED && Common.variable("KMIP_PROBE_READ_ONLY") == null) {
            Files.deleteIfExists(ledger);
        }
        System.exit(result.exit().number());
    }
}

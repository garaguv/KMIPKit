import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.Store;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Which policies each program is given: the central server's clients.yaml,
 * by the Common Name of each program's certificate. A policy given to the
 * program reaches it (<em>Put</em>), and one no longer given is taken away
 * (<em>Notify</em>, then the program reads its set again).
 *
 * <p>The variables are those of {@code CentralExample}; the folder of the
 * server is one of the example's own.
 */
public final class PolicyTargetingExample {
    /** A second policy, besides the sample. */
    private static final String ORDERS = """
        format: 1
        name: orders
        rules:
          - rule: no-rc4
            operations: [Create]
            field: Cryptographic Algorithm
            deny: [RC4]
        """;

    private PolicyTargetingExample() {}

    // [assign]
    /**
     * The assignments: the programs whose Common Name starts with
     * {@code pay-} are given {@code pay}; every other program,
     * {@code others}. The first line that matches decides.
     */
    static void assign(Path folder, String pay, String others) throws IOException, InterruptedException {
        Common.write(folder, "clients.yaml", """
            format: 1
            clients:
              - cn: pay-*
                policies: [%s]
              - cn: "*"
                policies: [%s]
            """.formatted(pay, others));
    }
    // [/assign]

    static List<String> names(Guard guard) {
        return guard.policies().stream().map(Policy::name).toList();
    }

    static void told(Change change) {
        System.out.println("the store: " + change.policy() + " " + change.kind() + ": " + change.message());
    }

    static void run(Path folder) throws IOException, InterruptedException {
        Common.write(folder, "payments.yaml", Common.sample());
        Common.write(folder, "orders.yaml", ORDERS);
        assign(folder, "payments, orders", "payments");
        // [targeting]
        // The program: its certificate is that of KMIP_CERT, whose Common
        // Name does not start with pay-: it is given payments only.
        BlockingQueue<Change> changes = new LinkedBlockingQueue<>();
        try (CentralServer central = Common.central(folder);
             Store store = Store.of(Common.source(central));
             Guard guard = store.guard(Mode.ENFORCE)) {
            store.onChange(changes::add);
            System.out.println("given: " + names(guard));
            Common.waitListening(central);

            // Every program is given orders too: the server sends it.
            assign(folder, "payments, orders", "payments, orders");
            told(Common.expect(changes, Change.Kind.APPLIED));
            System.out.println("given: " + names(guard));

            // And then no longer: the server tells the program, which reads
            // its set again, and stops applying it.
            assign(folder, "payments, orders", "payments");
            told(Common.expect(changes, Change.Kind.WITHDRAWN));
            System.out.println("given: " + names(guard));
        }
        // [/targeting]
    }

    public static void main(String[] args) throws IOException, InterruptedException {
        Common.inFolder("targeting", PolicyTargetingExample::run);
    }
}

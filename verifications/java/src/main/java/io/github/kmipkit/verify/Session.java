package io.github.kmipkit.verify;

import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.ObliterateRequest;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.RecoverRequest;
import io.github.kmipkit.Request;
import io.github.kmipkit.Response;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

/**
 * The machinery of the suite: a connection in one configuration, running one
 * check without letting it stop the run, recording what happened, and
 * cleaning up.
 *
 * <p>A check is a {@link Body} given to {@link #check}. Every step that can
 * fail throws {@link Fail} with its outcome; the first one thrown out of the
 * body is the one that counts. Whatever the body created and handed to
 * {@link #track} is revoked and destroyed when the check ends.
 */
public final class Session {
    /** The body of a check: returns if it passes, throws {@link Fail} if not. */
    @FunctionalInterface
    public interface Body {
        void run(Session s) throws Fail;
    }

    private final Config config;
    /** How the library behaves in the running attempt. */
    private Way way = Way.STANDARD;
    /** Null until a step needs it. */
    private Client client;
    /** How the running check reaches the server. */
    private Reach reach = Reach.RUN;
    private final List<Record> records = new ArrayList<>();
    /** Objects to destroy when the check ends. */
    private List<String> created = new ArrayList<>();
    /** Users, groups and credentials (KMIP 3.0), destroyed after the rest. */
    private List<String> system = new ArrayList<>();
    /** Of the running check. */
    private List<String> notes = new ArrayList<>();
    /** For names. */
    private int counter;
    /** Whether the last check ran (--suite and --only skip some). */
    private boolean ran;
    /** The operations the server lists in Query, by their names, once asked. */
    private List<String> operations;
    /** Objects that could not be destroyed. */
    private final List<String> leftBehind = new ArrayList<>();

    public Session(Config config) {
        this.config = config;
    }

    public Config config() {
        return config;
    }

    /** The KMIP version of the session. */
    public KmipVersion version() {
        return config.version();
    }

    /** How the library behaves in the running attempt. */
    public Way way() {
        return way;
    }

    /** The records of the checks that ran. */
    public List<Record> records() {
        return records;
    }

    /** The objects that could not be destroyed. */
    public List<String> leftBehind() {
        return leftBehind;
    }

    /** Whether --vendor says the server is this product ("cosmian"). */
    public boolean serverIs(String product) {
        return Options.vendorIs(product);
    }

    /** The client, connecting first if there is no connection. */
    public Client client() throws Fail {
        if (client == null) {
            try {
                client = config.connect(way, reach);
            } catch (KmipException e) {
                // A check that reaches the server in another way may fail to
                // connect without the server being out of reach.
                String step = reach.equals(Reach.RUN) ? "connect" : "connect as the check asks";
                throw new Fail(Outcome.transport(step, e.getMessage() != null ? e.getMessage() : "no details"));
            }
        }
        return client;
    }

    private void dropClient() {
        if (client != null) {
            client.close();
            client = null;
        }
    }

    /**
     * The error of a request a check sent on the client itself, to read the
     * server's refusal: as the other requests, a failure of the transport
     * makes the next request open another connection.
     */
    public KmipException keep(KmipException e) {
        if (Outcome.isTransportFailure(e.kind())) {
            dropClient();
        }
        return e;
    }

    /** Forgets the connection, so that the next request opens a clean one. */
    public void reconnect() {
        dropClient();
    }

    /** Reaches the server as {@code reach} says until the check ends, on a new connection. */
    public void reach(Reach reach) {
        this.reach = reach;
        dropClient();
    }

    /** Back to the options of the run, after a check that changed them. */
    private void reachAsTheRun() {
        if (!reach.equals(Reach.RUN)) {
            reach = Reach.RUN;
            dropClient();
        }
    }

    /**
     * Sends every request from now on with {@code credential} (a Credential
     * structure) too, on a new connection that the next check does not
     * inherit.
     */
    public void withCredential(Item credential) throws Fail {
        dropClient();
        Client c = client();
        try {
            c.addCredential(credential);
        } catch (KmipException e) {
            throw fail("Credential", e);
        }
    }

    /**
     * Sends one request and settles its result: the response if the server
     * did it; else a {@link Fail} with {@code step} naming the request.
     */
    public <R extends Response> R go(String step, Request<R> request) throws Fail {
        return go(step, request, null);
    }

    /** The same, with what {@code call} adds to the request (may be null). */
    public <R extends Response> R go(String step, Request<R> request, Call call) throws Fail {
        Client c = client();
        try {
            return c.send(request, call);
        } catch (KmipException e) {
            throw settle(step, e);
        }
    }

    /**
     * Sends one request and gives the payload of the response as the server
     * sent it, unread (Client.sendRaw).
     */
    public Item goRaw(String step, Request<?> request, Call call) throws Fail {
        Client c = client();
        try {
            return c.sendRaw(request, call);
        } catch (KmipException e) {
            throw settle(step, e);
        }
    }

    /** What a failed request means; a connection that may be unusable is dropped. */
    private Fail settle(String step, KmipException e) {
        if (Outcome.isTransportFailure(e.kind())) {
            dropClient();
        }
        return fail(step, e);
    }

    /**
     * What a failed call means, for the checks that talk to the client
     * themselves (batches). It does not drop the connection:
     * {@link #keep(KmipException)} does, after a failure of the transport.
     */
    public static Fail fail(String step, KmipException e) {
        return new Fail(Outcome.of(step, e));
    }

    /** Fails the check with {@code what} unless {@code condition} holds. */
    public static void ensure(boolean condition, String what) throws Fail {
        if (!condition) {
            throw Fail.wrong(what);
        }
    }

    /** The same, building the message only when it is needed. */
    public static void ensure(boolean condition, java.util.function.Supplier<String> what) throws Fail {
        if (!condition) {
            throw Fail.wrong(what.get());
        }
    }

    /** A name no other object of this run has: kmipkit-interop-PID-21TTLVTLS-N. */
    public String name() {
        String label = config.label().replace(" ", "").replace("/", "").replace(".", "");
        counter++;
        return "kmipkit-interop-" + ProcessHandle.current().pid() + "-" + label + "-" + counter;
    }

    /** Remembers an object to destroy when the check ends. */
    public void track(String id) {
        if (id != null) {
            created.add(id);
        }
    }

    /** The same for an identifier of a response. */
    public void track(Id id) {
        if (id != null && id.text() != null) {
            created.add(id.text());
        }
    }

    /**
     * Remembers a user, a group or a credential to remove when the check ends.
     * The standard does not say that Destroy does it, so where it is refused
     * Obliterate is tried; one that neither removes is reported as left on the
     * server, because it may let somebody in.
     */
    public void trackSystem(String id) {
        if (id != null) {
            system.add(id);
        }
    }

    /**
     * Says that the server may have something, by a name: nothing is done to
     * it, since what has that name was not seen.
     */
    public void leave(String name) {
        leftBehind.add(name);
    }

    /** Adds a fact to the record of the running check. */
    public void note(String note) {
        notes.add(note);
    }

    /** Destroys the objects of the check that just ended, whatever state they are in. */
    private void cleanUp() {
        List<String> objects = created;
        created = new ArrayList<>();
        List<String> accounts = system;
        system = new ArrayList<>();
        if (objects.isEmpty() && accounts.isEmpty()) {
            return;
        }
        // A check may have left credentials on the connection, or broken it.
        if (client == null) {
            try {
                client = config.connect(way, Reach.RUN);
            } catch (KmipException e) {
                client = null;
                leftBehind.addAll(objects);
                leftBehind.addAll(accounts);
                return;
            }
        }
        Destroyed done = destroyAll(client, objects);
        leftBehind.addAll(done.left());
        if (done.lost()) {
            leftBehind.addAll(accounts);
            dropClient();
            return;
        }
        // The last one made first: a user before its credential.
        for (int i = accounts.size() - 1; i >= 0; i--) {
            if (!removeAccount(accounts.get(i))) {
                leftBehind.add(accounts.get(i));
            }
        }
    }

    /** What {@link #destroyAll} could not destroy, and whether it lost the connection. */
    public record Destroyed(List<String> left, boolean lost) {}

    /** Destroys objects, the last one made first; with the connection lost, those before are left too. */
    public static Destroyed destroyAll(Client client, List<String> objects) {
        List<String> left = new ArrayList<>();
        Item reason = Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.CESSATION_OF_OPERATION));
        for (int i = objects.size() - 1; i >= 0; i--) {
            String id = objects.get(i);
            // Only an active object needs revoking; the result does not matter.
            try {
                client.revoke(new RevokeRequest().uniqueIdentifier(id).revocationReason(reason));
            } catch (KmipException e) {
                // Not active, or gone already.
            }
            try {
                destroy(client, id);
            } catch (KmipException e) {
                if (e.kind() != ErrorKind.SERVER) {
                    // The object may still be there, and the ones before it too.
                    left.addAll(objects.subList(0, i + 1));
                    return new Destroyed(left, true);
                }
                // Destroyed already, with its key pair or by the check, or
                // refused and still there. Some servers still answer for
                // the record of what they destroyed.
                if (!isNotThere(e) && exists(client, id)) {
                    left.add(id);
                }
            }
        }
        return new Destroyed(left, false);
    }

    /** Objects of another server that could not be destroyed. */
    public void leftIn(String server, List<String> ids) {
        ids.forEach(id -> leftBehind.add(id + " (in the server of " + server + ")"));
    }

    /** Destroy; an archived object is not destroyed until it is recovered. */
    private static void destroy(Client client, String id) {
        try {
            client.destroy(new DestroyRequest().uniqueIdentifier(id));
        } catch (KmipException refused) {
            if (refused.kind() != ErrorKind.SERVER) {
                throw refused;
            }
            try {
                client.recover(new RecoverRequest().uniqueIdentifier(id));
            } catch (KmipException e) {
                throw refused;
            }
            client.destroy(new DestroyRequest().uniqueIdentifier(id));
        }
    }

    /** Whether a server says with this error that it does not have the object. */
    private static boolean isNotThere(KmipException error) {
        int reason = error.kind() == ErrorKind.SERVER ? error.resultReason() : 0;
        return reason == ResultReason.ITEM_NOT_FOUND || reason == ResultReason.OBJECT_NOT_FOUND
            || reason == ResultReason.OBJECT_DESTROYED;
    }

    /**
     * Whether the server still has an object it did not destroy: it answers for
     * it with a State other than the destroyed ones, or does not say that it has
     * it no more.
     */
    private static boolean exists(Client client, String id) {
        try {
            GetAttributesResponse answer = client.getAttributes(new GetAttributesRequest().uniqueIdentifier(id)
                .attributeReferences(List.of(Kit.makeReference(Tag.STATE))));
            Item state = answer.attributes() != null ? Kit.itemsGet(answer.attributes().items(), Tag.STATE) : null;
            Integer value = state != null ? state.enumerationValue() : null;
            return value == null || value != State.DESTROYED && value != State.DESTROYED_COMPROMISED;
        } catch (KmipException e) {
            return !isNotThere(e);
        }
    }

    /** Destroy, or Obliterate if that fails: whether one of them removed the user, group or credential. */
    private boolean removeAccount(String id) {
        try {
            client.destroy(new DestroyRequest().uniqueIdentifier(id));
            return true;
        } catch (KmipException e) {
            // Obliterate may do it.
        }
        try {
            client.obliterate(new ObliterateRequest().uniqueIdentifier(id));
            return true;
        } catch (KmipException e) {
            return false;
        }
    }

    /** Runs the body once and says how it went. */
    private Outcome attempt(Body body) {
        try {
            return attemptOnce(body);
        } finally {
            reachAsTheRun();
        }
    }

    private Outcome attemptOnce(Body body) {
        try {
            body.run(this);
            return Outcome.pass();
        } catch (Fail f) {
            return f.outcome();
        } catch (KmipException e) {
            // A call the body made outside go(): what it means, as for any other.
            if (Outcome.isTransportFailure(e.kind())) {
                dropClient();
            }
            return Outcome.of("a call of the check", e);
        } catch (RuntimeException | LinkageError e) {
            // A mistake in the suite, not in the server, or no library of
            // crypto-agility: said as plainly as possible.
            return Outcome.wrong("the check stopped on " + e);
        }
    }

    /**
     * Runs one check and records its outcome; whatever it created is
     * destroyed afterwards.
     *
     * <p>The check is tried the standard way. If it does not pass, it is
     * tried again the flexible way, from the start and on a new connection:
     * passing either way is passing (the record says which), and only failing
     * both is failing. Then the record is the flexible way's, the furthest the
     * check got (the server could read what it was sent), and the standard
     * way's failure is a note if it was another.
     *
     * @param area the table
     * @param row its row; --suite and --only skip some
     * @param variant what is tried for that row
     * @param sent the requests of the check, for the detail list
     * @param body the check
     */
    public void check(Area area, String row, String variant, String sent, Body body) {
        checkIf(area, row, variant, sent, List.of(), body);
    }

    /**
     * A check that cannot be done without {@code needs}, each an option of the
     * run (--to-host) or an operation of the server (Re-key). If one is not
     * there it is not run, and the record says which.
     */
    public void checkIf(Area area, String row, String variant, String sent, List<String> needs, Body body) {
        ran = Options.asks(area, row);
        if (!ran) {
            return;
        }
        String why = lacks(needs);
        if (why != null) {
            notRun(area, row, variant, sent, why);
            return;
        }
        notes = new ArrayList<>();
        int left = leftBehind.size();
        Outcome result = attempt(body);
        // What the standard does not have in this version, no option adds; nor
        // what the server lacks. Nor what was left other than it was: a second
        // time would take it for what there was.
        if (!result.isPass() && result.counts() && leftBehind.size() == left) {
            cleanUp();
            notes = new ArrayList<>();
            way = Way.FLEXIBLE;
            dropClient();
            Outcome flexible = attempt(body);
            if (flexible.isPass()) {
                result = Outcome.flexible(result);
            } else {
                // Both ways fail: the record is the flexible way's, the
                // furthest the check got, and the standard way's failure a
                // note if it was another.
                if (!flexible.equals(result)) {
                    note("the standard way: " + result.text());
                }
                result = flexible;
            }
            cleanUp();
            way = Way.STANDARD;
            dropClient();
        }
        if (Options.option("verbose") != null || !result.isPass()) {
            System.out.println("[" + config.label() + "] " + row + " / " + variant + ": " + result.text());
            System.out.flush();
        }
        records.add(new Record(area, row, variant, sent, config, result, notes));
        notes = new ArrayList<>();
        cleanUp();
    }

    /** Records that a check was not run, and why. */
    public void notRun(Area area, String row, String variant, String sent, String why) {
        ran = Options.asks(area, row);
        if (!ran) {
            return;
        }
        Outcome result = Outcome.notRun(why);
        System.out.println("[" + config.label() + "] " + row + " / " + variant + ": " + result.text());
        records.add(new Record(area, row, variant, sent, config, result, List.of()));
    }

    /**
     * What is not there of what a check needs, as a sentence; null if nothing
     * is. The options first, since whoever runs this can give them.
     */
    private String lacks(List<String> needs) {
        List<String> options = needs.stream()
            .filter(need -> need.startsWith("--") && Options.option(need.substring(2)) == null).toList();
        if (!options.isEmpty()) {
            return "needs " + String.join(" and ", options);
        }
        List<String> operations = needs.stream().filter(need -> !need.startsWith("--")).toList();
        if (operations.isEmpty()) {
            return null;
        }
        List<String> listed = listedOperations();
        List<String> missing = operations.stream().filter(name -> !listed.contains(name)).toList();
        // The server does not say: everything is tried.
        return listed.isEmpty() || missing.isEmpty() ? null
            : "the server has no " + String.join(", no ", missing) + ", as Query says";
    }

    /** The operations of Query, by their names in KMIP; none if the server does not say. */
    private List<String> listedOperations() {
        if (operations == null) {
            operations = List.of();
            try (Client asking = config.connect(Way.FLEXIBLE, Reach.RUN)) {
                operations = asking.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)))
                    .operations().stream().map(operation -> Kit.enumName(Tag.OPERATION, operation)).toList();
            } catch (KmipException e) {
                // It does not say.
            }
        }
        return operations;
    }

    /**
     * Records, for another row, the outcome the last check had: one exchange
     * can be the evidence for two tables.
     */
    public void also(Area area, String row) {
        if (!ran || records.isEmpty() || !Options.asksRow(Catalogue.tableOf(area), row)) {
            return;
        }
        Record last = records.get(records.size() - 1);
        records.add(new Record(area, row, last.variant(), last.sent(), last.config(), last.outcome(), last.notes()));
    }

    /** What {@link #keeping} runs. */
    @FunctionalInterface
    public interface Step<T> {
        T run() throws Fail;
    }

    /**
     * Runs {@code body}, which changes a setting of the whole server, and leaves
     * the server with the one it had, whatever happened in between.
     *
     * <p>It is read and compared the standard way, always: the flexible one
     * reads an answer without what it does not understand, and that would be
     * put back without it. What cannot be read cannot be put back, and then
     * nothing is changed. It is put back on a connection of its own, since the
     * one of the check may be what failed.
     */
    public <T> T keeping(Settings setting, Step<T> body) throws Fail {
        Item had;
        try {
            had = setting.readNow(config, Way.STANDARD);
        } catch (KmipException e) {
            Outcome outcome = Outcome.of("read the " + setting.what, e);
            throw outcome.kind() == Outcome.Kind.NOT_IN_VERSION ? new Fail(outcome)
                : Fail.notRun("the " + setting.what + " of the server cannot be read, so they could not be put back ("
                    + outcome.text() + ")");
        }
        T done = null;
        Fail failed = null;
        String left = null;
        try {
            done = body.run();
        } catch (Fail f) {
            failed = f;
        } finally {
            left = putBack(setting, had);
        }
        if (left != null) {
            // Said even if the body failed: somebody has to look at the server.
            throw Fail.wrong("the " + setting.what + " of before were not put back: " + left);
        }
        if (failed != null) {
            throw failed;
        }
        return done;
    }

    /** Null if the server has {@code had} again; else why not, which is in {@link #leftBehind} too. */
    private String putBack(Settings setting, Item had) {
        String left = null;
        // The second time, in case the server takes only that.
        for (Way each : Way.values()) {
            KmipException refused = null;
            try {
                setting.writeNow(config, each, had);
            } catch (KmipException e) {
                refused = e;
            }
            try {
                if (Objects.equals(setting.readNow(config, Way.STANDARD), had)) {
                    return null;
                }
                left = "the server says others";
            } catch (KmipException e) {
                left = e.getMessage();
            }
            if (refused != null) {
                left = refused.getMessage();
            }
        }
        leftBehind.add("the " + setting.what + " of before, not put back (" + left + ")");
        return left;
    }

    /** The options of the connection of the check. */
    public ClientOptions options() {
        return config.transport().options(config.version(), way, reach);
    }

    /** A step of the check that does not go through {@link #go}. */
    public <T> T step(String step, Supplier<T> call) throws Fail {
        try {
            return call.get();
        } catch (KmipException e) {
            throw settle(step, e);
        }
    }

    /** The same, with nothing to return. */
    public void run(String step, Runnable call) throws Fail {
        step(step, () -> {
            call.run();
            return null;
        });
    }

    /** What an asynchronous step ends with. */
    public <T> T await(String step, CompletableFuture<T> future) throws Fail {
        try {
            return future.join();
        } catch (CompletionException e) {
            throw settle(step, KmipException.from(e).orElseThrow(() -> e));
        }
    }

    /** Closes the connection. */
    public void close() {
        dropClient();
    }
}

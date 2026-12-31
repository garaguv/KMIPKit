import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Structures;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.KeyRequest;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.RevocationReasonCode;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * One guard for an asynchronous pool: the hook is in the options of the
 * pool, so every request goes through the same policy on whatever connection
 * it leaves, and a key is made by recipe without blocking the thread that
 * asks. The policy is docs/agility/samples/payments.yaml.
 */
public final class PolicyAsyncExample {
    private PolicyAsyncExample() {}

    // [create]
    /**
     * Asks the pool for the key the recipe says, which the guard writes: the
     * request createKey sends on a client, here without waiting. The future
     * is of the identifier of the key.
     */
    static CompletableFuture<Id> createKey(AsyncPool pool, Guard guard, String recipe, String name) {
        if (guard.keyRequest(recipe, name, pool.version()) instanceof KeyRequest.Key key) {
            return pool.send(key.create()).thenApply(CreateResponse::uniqueIdentifier);
        }
        throw new IllegalArgumentException(recipe + " is the recipe of a pair");
    }
    // [/create]

    static void example(AsyncPool pool, Guard guard) {
        // [async]
        // join() waits for an answer: this program has nothing else to do.
        Id key = createKey(pool, guard, "payments-dek", Common.uniqueName("async-dek")).join();
        System.out.println("made " + key + " as the recipe payments-dek says");
        try {
            // Another request, on any connection of the pool: the same
            // policy refuses a DES key, and nothing is sent.
            Id made = pool.createSymmetricKey(CryptographicAlgorithm.DES, 64, KeyPurpose.ENCRYPT).send()
                .join().uniqueIdentifier();
            throw new IllegalStateException("the policy did not refuse " + made);
        } catch (CompletionException failed) {
            // A future that failed gives its error wrapped.
            if (!(failed.getCause() instanceof KmipException refused) || refused.kind() != ErrorKind.REFUSED) {
                throw failed;
            }
            System.out.println("refused: " + refused.getMessage());
        } finally {
            pool.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, null))
                .send().join();
        }
        // [/async]
    }

    public static void main(String[] args) {
        // [pool]
        // Every connection the pool opens asks this guard.
        try (Policy policy = Policy.fromFile(Path.of("docs/agility/samples/payments.yaml"));
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             AsyncPool pool = AsyncPool.open(Common.options().requestHook(guard.hook()), 2)) {
            example(pool, guard);
        }
        // [/pool]
    }
}

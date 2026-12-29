package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;

/**
 * The certificates of a server: which end soon, and their renewal
 * (docs/certificates.md). They need no {@link Guard}. From 1.3.0 on.
 */
public final class Certificates {
    /**
     * What is added to the name of a certificate while {@link #renew} has a
     * <em>Certify</em> make the new one.
     */
    public static final String RENEWING_SUFFIX = "-renewing";

    private Certificates() {}

    /**
     * {@link #list(Client, Duration, int)} with pages of 500 certificates.
     *
     * @param client the client
     * @param within how long before its end a certificate is marked
     * @return the certificates
     */
    public static CertificateInventory list(Client client, Duration within) {
        return list(client, within, 0);
    }

    /**
     * The certificates {@code client} sees, and which end within {@code within}
     * or have ended ({@link InventoryCertificate#expiring()}). It only reads: a
     * <em>Locate</em> for each page, then two requests for each certificate,
     * whose dates are read from the certificate itself. It fails only if they
     * cannot be listed: one that cannot be read has its
     * {@link InventoryCertificate#error()}, and {@code expiring} is null, of
     * which a program that warns has to warn too.
     *
     * @param client the client
     * @param within how long before its end a certificate is marked, in whole seconds
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @return the certificates
     */
    public static CertificateInventory list(Client client, Duration within, int pageSize) {
        return list(client, within, pageSize, null);
    }

    /**
     * {@link #list(Client, Duration, int)} with a time limit of its own. From 1.6.0 on.
     *
     * @param client the client
     * @param within how long before its end a certificate is marked, in whole seconds
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it
     *     takes. If the server has not ended its list by then, it fails; if it has, those left have their
     *     {@link InventoryCertificate#error()}
     * @return the certificates
     */
    public static CertificateInventory list(Client client, Duration within, int pageSize, Duration timeLimit) {
        return Steps.now(list(Steps.Sender.of(client), within, pageSize, timeLimit));
    }

    /**
     * {@link #list(Client, Duration, int)} over the connections of
     * {@code pool}: no thread waits.
     *
     * @param pool the asynchronous pool
     * @param within how soon is soon
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @return the certificates
     */
    public static CompletableFuture<CertificateInventory> listAsync(AsyncPool pool, Duration within, int pageSize) {
        return listAsync(pool, within, pageSize, null);
    }

    /**
     * {@link #list(Client, Duration, int, Duration)} over the connections of {@code pool}: no thread waits. From
     * 1.6.0 on.
     *
     * @param pool the asynchronous pool
     * @param within how soon is soon
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the certificates
     */
    public static CompletableFuture<CertificateInventory> listAsync(AsyncPool pool, Duration within, int pageSize,
            Duration timeLimit) {
        return list(Steps.Sender.of(pool), within, pageSize, timeLimit);
    }

    /**
     * {@link #list(Client, Duration, int, Duration)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param within how long before its end a certificate is <em>expiring</em>
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the task, with nothing sent yet
     */
    public static Steps<CertificateInventory> listSteps(KmipVersion version, Duration within, int pageSize,
            Duration timeLimit) {
        return Steps.of(version, sender -> list(sender, within, pageSize, timeLimit));
    }

    private static CompletableFuture<CertificateInventory> list(Steps.Sender sender, Duration within, int pageSize,
            Duration timeLimit) {
        if (within.isNegative()) {
            throw new IllegalArgumentException("within is negative: " + within);
        }
        int size = (int) Native.count(pageSize, "pageSize");
        return Steps.start(sender, false, (arena, out) -> {
            MemorySegment options = Native.listing(arena, size, timeLimit);
            Native.check(arena, error -> (int) Native.CERTIFICATES_START.invokeExact(
                within.toSeconds(), options, sender.version(), out, error));
        }).then(done -> CertificateInventory.of(done.jsonText()));
    }

    /**
     * {@link #renew(Client, String, RenewOptions)} for the same key, at once.
     *
     * @param client the client
     * @param certificate the identifier of the certificate
     * @return what was done
     */
    public static Renewed renew(Client client, String certificate) {
        return renew(client, certificate, new RenewOptions());
    }

    /**
     * Renews a certificate: the server issues another for the same subject,
     * by <em>Re-certify</em> or, for another key, by <em>Certify</em>, and
     * its names move to it. The old one is neither revoked nor destroyed.
     *
     * <p>Look at {@link Renewed#problems()} before you install the new one:
     * once the server made it this does not fail. Before it, it throws
     * {@link AgilityException}, or what the request threw: many servers do
     * not have <em>Re-certify</em>. Call it again with the same options if it
     * was interrupted or has problems: it goes on with the certificate made
     * before.
     *
     * @param client the client
     * @param certificate the identifier of the certificate
     * @param options the options
     * @return what was done
     * @throws AgilityException {@link AgilityException#NOT_KNOWN} if the
     *     certificate cannot be read, {@link AgilityException#SEVERAL} if it is
     *     not known which one renews it, {@link AgilityException#REFUSED} if
     *     what is asked cannot be done
     */
    public static Renewed renew(Client client, String certificate, RenewOptions options) {
        return renew(client, Id.of(certificate), options);
    }

    /**
     * {@link #renew(Client, String, RenewOptions)} of a certificate that may be a <em>Reference</em> of KMIP
     * 3.0. From 1.4.0 on, a reference with {@code kmipkit_agility_c} 1.3.0.
     *
     * @param client the client
     * @param certificate {@link Id#of} or {@link Id#reference}
     * @param options how
     * @return what was done
     */
    public static Renewed renew(Client client, Id certificate, RenewOptions options) {
        return Steps.now(renew(Steps.Sender.of(client), certificate, options));
    }

    /**
     * {@link #renew(Client, Id, RenewOptions)} for the same key, at once: of a certificate as {@link #list} named it.
     * From 1.5.0 on.
     *
     * @param client the client
     * @param certificate {@link Id#of} or {@link Id#reference}
     * @return what was done
     */
    public static Renewed renew(Client client, Id certificate) {
        return renew(client, certificate, new RenewOptions());
    }

    /**
     * {@link #renew(Client, String, RenewOptions)} over the connections of
     * {@code pool}: no thread waits. To cancel what it returns stops the
     * renewal as in {@link Guard#rotateAsync}.
     *
     * @param pool the asynchronous pool
     * @param certificate the identifier of the certificate
     * @param options the options
     * @return what was done
     */
    public static CompletableFuture<Renewed> renewAsync(AsyncPool pool, String certificate, RenewOptions options) {
        return renewAsync(pool, Id.of(certificate), options);
    }

    /**
     * {@link #renew(Client, Id, RenewOptions)} over the connections of {@code pool}: no thread waits. From
     * 1.4.0 on.
     *
     * @param pool the asynchronous pool
     * @param certificate {@link Id#of} or {@link Id#reference}
     * @param options how
     * @return what was done
     */
    public static CompletableFuture<Renewed> renewAsync(AsyncPool pool, Id certificate, RenewOptions options) {
        return renew(Steps.Sender.of(pool), certificate, options);
    }

    /**
     * {@link #renew(Client, Id, RenewOptions)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param certificate the certificate
     * @param options how it is renewed
     * @return the task, with nothing sent yet
     */
    public static Steps<Renewed> renewSteps(KmipVersion version, Id certificate, RenewOptions options) {
        return Steps.of(version, sender -> renew(sender, certificate, options));
    }

    private static CompletableFuture<Renewed> renew(Steps.Sender sender, Id certificate, RenewOptions options) {
        boolean reference = Native.isReference(certificate, "certificate");
        return Steps.start(sender, true, (arena, out) -> {
            MemorySegment renewal = arena.allocate(Native.RENEWAL);
            renewal.set(JAVA_LONG, 0, Native.RENEWAL.byteSize());
            Native.id(arena, renewal, Native.RENEWAL, "certificate", certificate.text(), reference);
            Native.id(arena, renewal, Native.RENEWAL, "public_key", options.publicKey(), options.reference());
            if (options.offset() != null) {
                renewal.set(ADDRESS, Native.offset(Native.RENEWAL, "offset"),
                    arena.allocateFrom(JAVA_INT, Guard.seconds(options.offset())));
            }
            Steps.put(arena, renewal, Native.RENEWAL, "certificate_request", options.certificateRequest());
            if (!options.attributes().isEmpty()) {
                Steps.put(arena, renewal, Native.RENEWAL, "attributes",
                    Item.structure(Tag.ATTRIBUTES, options.attributes()));
            }
            Native.check(arena, error -> (int) Native.RENEWAL_START.invokeExact(
                renewal, sender.version(), out, error));
        }).then(done -> Renewed.of(done.json()));
    }
}

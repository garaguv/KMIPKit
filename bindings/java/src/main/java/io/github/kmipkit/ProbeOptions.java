package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

/**
 * What a run of the {@link Probe} is told. Only {@link #connection} is
 * required; null gives any other back its default.
 */
public final class ProbeOptions {
    private static final long SIZE = offset("size");
    private static final long CONNECTION = offset("connection");
    private static final long TLS_PORT = offset("tls_port");
    private static final long HTTPS_PORT = offset("https_port");
    private static final long TRANSPORTS = offset("transports");
    private static final long VENDOR = offset("vendor");
    private static final long PRODUCT = offset("product");
    private static final long PRODUCT_VERSION = offset("product_version");
    private static final long PRODUCT_VENDOR = offset("product_vendor");
    private static final long RUN = offset("run");
    private static final long DATE = offset("date");
    private static final long LEDGER = offset("ledger");
    private static final long READ_ONLY = offset("read_only");
    private static final long RECORD = offset("record");
    private static final long REPLAY = offset("replay");
    private static final long PROGRESS = offset("progress");
    private static final long PROGRESS_USER = offset("progress_user");
    private static final long STOP = offset("stop");

    private static long offset(String name) {
        return Layouts.offset(Structs.KMIP_PROBE_OPTIONS, name);
    }

    /**
     * What is told each request of the probe before it is sent, until the run
     * is stopped. It is called by the thread that measures, {@code
     * kmipkit-probe}, not by the one that called {@link Probe#run}; if it
     * interrupts that thread, its own, the run is stopped too. It must not
     * call {@link System#exit}, nor must the trace of the connection: that
     * would wait for the run, and the run for it.
     */
    @FunctionalInterface
    public interface Progress {
        /**
         * A request is about to be sent.
         *
         * @param number its number, as in the report
         * @param what what it asks
         */
        void request(long number, String what);
    }

    private ClientOptions connection;
    private int tlsPort;
    private int httpsPort;
    private List<ProbeTransport> transports = List.of();
    private String vendor;
    private String product;
    private String productVersion;
    private String productVendor;
    private String run;
    private LocalDate date;
    private Path ledger;
    private boolean readOnly;
    private boolean record;
    private String replay;
    private Progress progress;

    /** Options with every default and no server yet. */
    public ProbeOptions() {}

    /**
     * The server and how to reach it: the host, the setters of TLS, the
     * waiting ({@link ClientOptions#timeout}, {@link ClientOptions#connectTimeout},
     * {@link ClientOptions#exchangeTimeout}), the credentials,
     * {@link ClientOptions#httpsPath}, and in {@link ClientOptions#versions}
     * the versions of KMIP to measure (none: every one the server answers
     * in). The probe opens every connection and tries every setting itself,
     * so any other that is set is an {@link ErrorKind#INVALID_ARGUMENT} that
     * names it.
     *
     * @param connection the options of the connection
     * @return this
     */
    public ProbeOptions connection(ClientOptions connection) {
        this.connection = connection;
        return this;
    }

    /**
     * The port of KMIP over TLS. Default: 5696.
     *
     * @param port the port, or 0 for the default
     * @return this
     */
    public ProbeOptions tlsPort(int port) {
        this.tlsPort = port(port);
        return this;
    }

    /**
     * The port of KMIP over HTTPS. Default: 5696.
     *
     * @param port the port, or 0 for the default
     * @return this
     */
    public ProbeOptions httpsPort(int port) {
        this.httpsPort = port(port);
        return this;
    }

    /**
     * The ways of talking to the server to measure. Default: the four. One
     * in TTLV says more: JSON and XML are compared with it.
     *
     * @param transports the ways; none, or null, is the default
     * @return this
     */
    public ProbeOptions transports(ProbeTransport... transports) {
        this.transports = transports == null ? List.of() : List.of(transports);
        return this;
    }

    /**
     * The vendor tables of the product ({@code "cosmian"}), with which
     * {@code extension_names} is measured. Default: none, and it is not.
     *
     * @param vendor the vendor
     * @return this
     */
    public ProbeOptions vendor(String vendor) {
        this.vendor = vendor;
        return this;
    }

    /**
     * The product's name in the profile. Default: what the server says. If
     * it does not say it, the run measures nothing without this:
     * {@link ProbeExit#FAILED}, and {@link ProbeResult#problems()} says what
     * to give.
     *
     * @param product the name
     * @return this
     */
    public ProbeOptions product(String product) {
        this.product = product;
        return this;
    }

    /**
     * The product's version in the profile. Default: what the server says,
     * and required in the same way if it says none.
     *
     * @param version the version
     * @return this
     */
    public ProbeOptions productVersion(String version) {
        this.productVersion = version;
        return this;
    }

    /**
     * Who makes the product. Default: the <em>Vendor Identification</em> the
     * server gives, and required in the same way if it gives none. It is not
     * {@link #vendor}, which names tables of the library.
     *
     * @param vendor who makes it
     * @return this
     */
    public ProbeOptions productVendor(String vendor) {
        this.productVendor = vendor;
        return this;
    }

    /**
     * The identifier of the run, in the names of its objects
     * ({@code kmipkit-probe-<run>-<n>}): letters and digits, at most 32.
     * Default: a new one. {@link Probe#cleanup} takes that of the run to
     * clean up.
     *
     * @param run the identifier
     * @return this
     */
    public ProbeOptions run(String run) {
        this.run = run;
        return this;
    }

    /**
     * The date of the notes of the profile. Default: today, in UTC.
     *
     * @param date the date
     * @return this
     */
    public ProbeOptions date(LocalDate date) {
        this.date = date;
        return this;
    }

    /**
     * A file, which must not be there, where the run lists its objects as it
     * goes: the only file it writes. {@link Probe#cleanup} reads it. Default:
     * none, and then nothing lists what a run that was killed had made.
     *
     * @param file the file
     * @return this
     */
    public ProbeOptions ledger(Path file) {
        this.ledger = file;
        return this;
    }

    /**
     * Whether to send nothing that creates or changes anything: the settings
     * that need an object are then not measured. Default: no.
     *
     * @param readOnly whether to
     * @return this
     */
    public ProbeOptions readOnly(boolean readOnly) {
        this.readOnly = readOnly;
        return this;
    }

    /**
     * Whether to keep every exchange, without credentials or key material:
     * {@link ProbeResult#transcript()}. Default: no.
     *
     * @param record whether to
     * @return this
     */
    public ProbeOptions record(boolean record) {
        this.record = record;
        return this;
    }

    /**
     * A transcript to play back instead of talking to a server, with the
     * {@link #run} and the {@link #date} of its run.
     *
     * @param transcript the text of the transcript
     * @return this
     */
    public ProbeOptions replay(String transcript) {
        this.replay = transcript;
        return this;
    }

    /**
     * What is told each request before it is sent. The thread of the probe,
     * {@code kmipkit-probe}, calls it, and what it throws is dropped. It must not
     * end the JVM: {@link System#exit} waits for the run, and the run for
     * this function.
     *
     * @param progress the function
     * @return this
     */
    public ProbeOptions progress(Progress progress) {
        this.progress = progress;
        return this;
    }

    ClientOptions connection() {
        return connection;
    }

    Progress progress() {
        return progress;
    }

    private static int port(int port) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("not a port: " + port);
        }
        return port;
    }

    /** The C structure, which lives as long as {@code marshal}. */
    MemorySegment write(Marshal marshal, MemorySegment traceUser, MemorySegment hookUser,
                        MemorySegment progressUser, MemorySegment stop) {
        MemorySegment o = marshal.allocate(Structs.KMIP_PROBE_OPTIONS);
        o.set(JAVA_LONG, SIZE, Structs.KMIP_PROBE_OPTIONS.byteSize());
        o.set(ADDRESS, CONNECTION, connection.write(marshal, traceUser, hookUser));
        o.set(JAVA_SHORT, TLS_PORT, (short) tlsPort);
        o.set(JAVA_SHORT, HTTPS_PORT, (short) httpsPort);
        if (!transports.isEmpty()) {
            marshal.integers(o, TRANSPORTS, transports.stream().map(ProbeTransport::number).toList());
        }
        marshal.text(o, VENDOR, vendor, "ProbeOptions.vendor");
        marshal.text(o, PRODUCT, product, "ProbeOptions.product");
        marshal.text(o, PRODUCT_VERSION, productVersion, "ProbeOptions.productVersion");
        marshal.text(o, PRODUCT_VENDOR, productVendor, "ProbeOptions.productVendor");
        marshal.text(o, RUN, run, "ProbeOptions.run");
        marshal.text(o, DATE, date == null ? null : date.toString(), "ProbeOptions.date");
        marshal.text(o, LEDGER, ledger == null ? null : ledger.toString(), "ProbeOptions.ledger");
        o.set(JAVA_BOOLEAN, READ_ONLY, readOnly);
        o.set(JAVA_BOOLEAN, RECORD, record);
        marshal.text(o, REPLAY, replay, "ProbeOptions.replay");
        o.set(ADDRESS, PROGRESS, Upcalls.Progress.FUNCTION);
        o.set(ADDRESS, PROGRESS_USER, progressUser);
        o.set(ADDRESS, STOP, stop);
        return o;
    }
}

package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.ObjIntConsumer;

/**
 * The library's logs in Java: each line the C library writes, given to the
 * {@link System.Logger} of its target ({@code io.github.kmipkit.client} for
 * {@code kmipkit::client}...), all under {@code io.github.kmipkit}.
 *
 * <p>The function the library calls is made once and lives as long as the
 * program; it catches everything, since nothing may be thrown into C.
 */
@SuppressWarnings("restricted")
final class Logs {
    /** The name every logger of the library is under. */
    static final String LOGGER = "io.github.kmipkit";

    /** The system property that turns the logs on to the standard error. */
    static final String PROPERTY = "kmipkit.log";

    /** What comes before the hint in the line of a failure. */
    private static final String HINT = "; hint: ";

    /**
     * How long the end of the JVM waits for the lines being given to a
     * logger: one may be what ends it, and would wait for itself.
     */
    private static final long LAST_LINES_MS = 2_000;

    /**
     * Held while the logs are turned on or off, but by a logger that does it
     * while it is given a line: whoever holds it may be waiting for that line.
     */
    private static final ReentrantLock SETTING = new ReentrantLock();

    /** Whether the JVM's end turns the logs off. */
    private static final AtomicBoolean HOOKED = new AtomicBoolean();

    /** The {@code kmip_log_set} of the other libraries of KMIPKit in the program. */
    private static final List<ObjIntConsumer<MemorySegment>> OTHERS = new CopyOnWriteArrayList<>();

    /** What the program said last, for a library loaded later; null if nothing. */
    private static volatile Said said;

    private record Said(int level, MemorySegment function) {}

    /** Whether this thread is in {@link #line}. */
    private static final ThreadLocal<Boolean> IN_LINE = ThreadLocal.withInitial(() -> false);

    /** Whether the JVM is ending: the library is not to call Java any more. */
    private static volatile boolean ended;

    private Logs() {}

    /** The C function: made when the logs are first turned on. */
    private static final class Function {
        static final MemorySegment STUB;

        static {
            try {
                STUB = Library.upcall(
                    MethodHandles.lookup().findStatic(
                        Logs.class, "line", Native.KMIP_LOG_FUNCTION.toMethodType()),
                    Native.KMIP_LOG_FUNCTION);
            } catch (ReflectiveOperationException missing) {
                throw new IllegalStateException(missing);
            }
        }

        private Function() {}
    }

    /** Called by the library, from any thread, for each line. */
    static void line(MemorySegment context, int level, MemorySegment target, MemorySegment text) {
        Upcalls.guarded(() -> {
            // The library drops the lines a logger causes: never one in another.
            IN_LINE.set(true);
            try {
                System.Logger logger = System.getLogger(loggerName(Read.cText(target)));
                System.Logger.Level of = level(level);
                if (logger.isLoggable(of)) {
                    logger.log(of, inJava(level, Read.cText(text)));
                }
            } finally {
                IN_LINE.set(false);
            }
        });
    }

    /**
     * The line of a failure with its hint, if it has one, in the names of
     * Java; the rest as it is: it may be the server's words. The first
     * {@code "; hint: "} of such a line is the library's: it escapes those of
     * the server.
     */
    static String inJava(int level, String line) {
        int hint = level == Abi.LOG_ERROR ? line.indexOf(HINT) : -1;
        return hint < 0 ? line : line.substring(0, hint) + CNames.translate(line.substring(hint));
    }

    /** {@code kmipkit::client} is {@code io.github.kmipkit.client}. */
    static String loggerName(String target) {
        if (target == null || !target.equals("kmipkit") && !target.startsWith("kmipkit::")) {
            return LOGGER;
        }
        return LOGGER + target.substring("kmipkit".length()).replace("::", ".");
    }

    /** The level of a line; what is more detailed than any known is a trace. */
    static System.Logger.Level level(int level) {
        return switch (level) {
            case Abi.LOG_OFF -> System.Logger.Level.OFF;
            case Abi.LOG_ERROR -> System.Logger.Level.ERROR;
            case Abi.LOG_WARN -> System.Logger.Level.WARNING;
            case Abi.LOG_INFO -> System.Logger.Level.INFO;
            case Abi.LOG_DEBUG -> System.Logger.Level.DEBUG;
            default -> System.Logger.Level.TRACE;
        };
    }

    /** The level of the C library for a level of {@code System.Logger}. */
    static int number(System.Logger.Level level) {
        return switch (level) {
            case OFF -> Abi.LOG_OFF;
            case ERROR -> Abi.LOG_ERROR;
            case WARNING -> Abi.LOG_WARN;
            case INFO -> Abi.LOG_INFO;
            case DEBUG -> Abi.LOG_DEBUG;
            case TRACE, ALL -> Abi.LOG_TRACE;
        };
    }

    /** The level a text names: off, error, warn, info, debug, trace; -1 for none. */
    static int parse(String text) {
        return switch (text.trim().toLowerCase(Locale.ROOT)) {
            case "off" -> Abi.LOG_OFF;
            case "error" -> Abi.LOG_ERROR;
            case "warn", "warning" -> Abi.LOG_WARN;
            case "info" -> Abi.LOG_INFO;
            case "debug" -> Abi.LOG_DEBUG;
            case "trace" -> Abi.LOG_TRACE;
            default -> -1;
        };
    }

    static void enable(System.Logger.Level level) {
        int number = number(level);
        if (number == Abi.LOG_OFF) {
            disable();
            return;
        }
        setting(() -> {
            if (!ended && HOOKED.compareAndSet(false, true)) {
                try {
                    Runtime.getRuntime().addShutdownHook(new Thread(Logs::quiet, "kmipkit-logs-off"));
                } catch (IllegalStateException ending) {
                    ended = true;
                }
            }
            if (ended) {
                return;
            }
            set(number, Function.STUB);
            // A logger does this without the lock: the JVM may have begun to
            // end, and turned the logs off, just before.
            if (ended) {
                set(Abi.LOG_OFF, MemorySegment.NULL);
            }
        });
    }

    static void disable() {
        setting(() -> set(Abi.LOG_OFF, MemorySegment.NULL));
    }

    /** One at a time, but for a logger in the middle of a line. */
    private static void setting(Runnable change) {
        if (IN_LINE.get()) {
            change.run();
            return;
        }
        SETTING.lock();
        try {
            change.run();
        } finally {
            SETTING.unlock();
        }
    }

    /** Before the program ends, the library stops calling Java, for good. */
    private static void quiet() {
        ended = true;
        Thread off = new Thread(() -> {
            try {
                disable();
            } catch (Throwable ignored) {
                // The library may not be usable: then it calls nothing either.
            }
        }, "kmipkit-logs-quiet");
        off.setDaemon(true);
        off.start();
        try {
            off.join(LAST_LINES_MS);
        } catch (InterruptedException hurried) {
            Thread.currentThread().interrupt();
        }
    }

    /** The logs of another library go where these do, from now on. */
    static void also(ObjIntConsumer<MemorySegment> set) {
        setting(() -> {
            OTHERS.add(set);
            Said last = said;
            if (last != null) {
                set.accept(last.function(), last.level());
            }
        });
    }

    private static void set(int level, MemorySegment function) {
        int status = Native.kmip_log_set(level, function, MemorySegment.NULL);
        if (status != 0) {
            throw KmipException.ofBinding(ErrorKind.of(status), "the library refused the level of its logs");
        }
        said = new Said(level, function);
        OTHERS.forEach(set -> set.accept(function, level));
    }

    /**
     * {@code -Dkmipkit.log=debug}: the logs to the standard error, as
     * {@code KMIPKIT_LOG} does, when the library is loaded. Called while
     * {@link Library} is being initialized, perhaps from {@link Native}'s own
     * initialization, whose handles are not there yet: hence one of its own.
     */
    static void fromProperty() {
        String value = System.getProperty(PROPERTY);
        if (value == null || value.isBlank()) {
            return;
        }
        int number = parse(value);
        if (number < 0) {
            System.err.println("KMIPKit: -D" + PROPERTY + "=\"" + value
                + "\" is not a level (off, error, warn, info, debug, trace): the library's logs stay as they were");
            return;
        }
        try {
            MethodHandle set = Library.function("kmip_log_set",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
            int status = (int) set.invokeExact(number, MemorySegment.NULL, MemorySegment.NULL);
            said = new Said(number, MemorySegment.NULL);
        } catch (Throwable failure) {
            // The logs are a help: the library works without them.
            System.err.println("KMIPKit: -D" + PROPERTY + " cannot turn the library's logs on: " + failure.getMessage());
        }
    }
}

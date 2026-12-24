package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

/**
 * Measures what a KMIP server needs beyond the standard, setting by setting,
 * and writes it as a {@link Profile}, leaving nothing of its own on the server
 * that can be used (docs/java/probe.md).
 *
 * <pre>{@code
 * ProbeResult result = Probe.run(new ProbeOptions()
 *     .connection(new ClientOptions().host("kms.example.com").caFile(Path.of("ca.pem")))
 *     .ledger(Path.of("kmipkit-probe.ledger")));
 * }</pre>
 *
 * <p>It is also the command {@code kmipkit-probe} of every language
 * ({@link #main}): {@code java -jar kmipkit-VERSION.jar --help}.
 *
 * <p>Whatever ends a run, its objects are destroyed first: the end of what it
 * measures, an error, {@link Thread#interrupt()} and the end of the JVM
 * (Ctrl-C, SIGTERM, {@link System#exit}), which waits for that. Only a JVM
 * that is killed, or ended with {@link Runtime#halt}, leaves them:
 * {@link #cleanup} then destroys them.
 */
public final class Probe {
    private Probe() {}

    /**
     * Measures a server. It takes from some seconds to minutes, and opens its
     * own connections.
     *
     * <p>Whatever was found is a result, not an exception: so is a run that
     * could not be done ({@link ProbeResult#exit()},
     * {@link ProbeResult#problems()}).
     *
     * <p>Interrupting the thread, at any moment and as many times as wanted,
     * stops the measuring: what is under way is waited for (at most
     * {@link ClientOptions#exchangeTimeout}), the objects of the run are destroyed,
     * and the result says what remains, with {@link ProbeResult#stopped()},
     * {@link ProbeExit#FAILED} and no profile. The thread stays interrupted.
     * One that was interrupted before gets that result, and nothing is sent.
     *
     * @param options the server, and what to do
     * @return what was found
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the options
     *     cannot be, before anything is sent
     * @throws IllegalStateException if the JVM is already ending
     */
    public static ProbeResult run(ProbeOptions options) {
        return call(options, Native::kmip_probe_run);
    }

    /**
     * Destroys what a run that was killed left, and nothing else: the objects
     * the {@link ProbeOptions#ledger} lists, or those with the names of the
     * {@link ProbeOptions#run}. Of the other options it reads the connection,
     * the ports and the transports, which are those of the run. It can be
     * repeated, and nothing stops it once it has started.
     *
     * @param options the server, and the run to clean up after
     * @return what became of each object
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the options
     *     cannot be, before anything is sent
     * @throws IllegalStateException if the JVM is already ending
     */
    public static ProbeResult cleanup(ProbeOptions options) {
        return call(options, Native::kmip_probe_cleanup);
    }

    /**
     * The command {@code kmipkit-probe}, whole, with its options
     * (docs/probe.md) and the variables {@code KMIPKIT_PROBE_*}, where the
     * passwords go: it writes on the standard output and error of the process
     * and the files of the run. Interrupting the thread stops it as Ctrl-C
     * does.
     *
     * @param arguments its arguments
     * @return its exit code: the number of a {@link ProbeExit}
     * @throws IllegalStateException if the JVM is already ending
     */
    public static int command(String... arguments) {
        try (Running running = new Running()) {
            return running.inAThread(() -> command(arguments, running.stop));
        }
    }

    private static int command(String[] arguments, MemorySegment stop) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment texts = marshal.arena().allocate(ADDRESS, Math.max(arguments.length, 1));
            for (int index = 0; index < arguments.length; index++) {
                texts.setAtIndex(ADDRESS, index, marshal.cText(arguments[index], "an argument"));
            }
            MemorySegment code = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_probe_command(texts, arguments.length, stop, code, error);
            KmipException.check(status, error);
            return code.get(JAVA_INT, 0);
        }
    }

    /**
     * The command as a program. It ends the JVM with the exit code of the
     * command, also after Ctrl-C or SIGTERM, which stop it: what it had made
     * is destroyed first.
     *
     * @param arguments its arguments
     */
    public static void main(String[] arguments) {
        CountDownLatch over = new CountDownLatch(1);
        int[] code = {ProbeExit.FAILED.number()};
        // A JVM that a signal ends gives the code of the signal, whatever the
        // command says: this waits for the command and gives its own.
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                over.await();
            } catch (InterruptedException nobodyDoes) {
                return;
            }
            Runtime.getRuntime().halt(code[0]);
        }, "kmipkit-probe-exit"));
        try {
            code[0] = command(arguments);
        } catch (KmipException | UnsatisfiedLinkError | UnsupportedOperationException failure) {
            System.err.println("kmipkit-probe: " + failure.getMessage());
        } finally {
            over.countDown();
        }
        System.exit(code[0]);
    }

    private interface Function {
        int call(MemorySegment options, MemorySegment result, MemorySegment error);
    }

    private static ProbeResult call(ProbeOptions options, Function function) {
        if (options.connection() == null) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "ProbeOptions.connection is not set");
        }
        Consumer<Event> trace = options.connection().trace();
        MemorySegment traceUser = trace == null ? MemorySegment.NULL : Upcalls.register(trace);
        // Given to the library as the other bindings give it, which refuses
        // it: a probe sends its own requests.
        RequestHook hook = options.connection().requestHook();
        MemorySegment hookUser = hook == null ? MemorySegment.NULL : Upcalls.register(hook);
        MemorySegment progressUser = MemorySegment.NULL;
        try (Running running = new Running()) {
            progressUser = Upcalls.register(running.before(options.progress()));
            MemorySegment toldUser = progressUser;
            return running.inAThread(() -> call(options, function, traceUser, hookUser, toldUser, running.stop));
        } finally {
            Upcalls.unregister(traceUser);
            Upcalls.unregister(hookUser);
            Upcalls.unregister(progressUser);
        }
    }

    private static ProbeResult call(ProbeOptions options, Function function, MemorySegment traceUser,
                                    MemorySegment hookUser, MemorySegment progressUser, MemorySegment stop) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = function.call(
                options.write(marshal, traceUser, hookUser, progressUser, stop), out, error);
            KmipException.check(status, error);
            MemorySegment result = out.get(ADDRESS, 0);
            try {
                return ProbeResult.read(result);
            } finally {
                Native.kmip_probe_result_free(result);
            }
        }
    }

    /**
     * A run under way, which the end of the JVM stops and waits for: Java
     * ends without waiting for a native call, and the objects of the run
     * would stay on the server.
     */
    private static final class Running implements AutoCloseable {
        final MemorySegment stop = Native.kmip_probe_stop_new();
        private final Thread caller = Thread.currentThread();
        private final Thread hook = new Thread(this::end, "kmipkit-probe-cleanup");
        private boolean over;

        Running() {
            try {
                Runtime.getRuntime().addShutdownHook(hook);
            } catch (IllegalStateException ending) {
                Native.kmip_probe_stop_free(stop);
                throw ending;
            }
        }

        /**
         * What {@code work} gives, done by a thread of its own: a native call
         * cannot be interrupted, and the one that called can, while it waits.
         * It waits until the work is over, whatever interrupts it.
         */
        <T> T inAThread(Callable<T> work) {
            FutureTask<T> task = new FutureTask<>(work) {
                @Override
                protected void done() {
                    LockSupport.unpark(caller);
                }
            };
            boolean interrupted = false;
            if (caller.isInterrupted()) {
                stop();
            }
            new Thread(task, "kmipkit-probe").start();
            while (!task.isDone()) {
                if (caller.isInterrupted()) {
                    // In this order: until the stop is told, the progress
                    // function sees the interruption (before).
                    stop();
                    interrupted |= Thread.interrupted();
                } else {
                    LockSupport.park(this);
                }
            }
            if (interrupted) {
                caller.interrupt();
            }
            if (task.state() == Future.State.FAILED) {
                throw Library.rethrow(withThisStack(task.exceptionNow()));
            }
            return task.resultNow();
        }

        /** A failure of the other thread, which says who called this one too. */
        private static Throwable withThisStack(Throwable failure) {
            StackTraceElement[] there = failure.getStackTrace();
            StackTraceElement[] here = new Throwable().getStackTrace();
            StackTraceElement[] both = Arrays.copyOf(there, there.length + here.length);
            System.arraycopy(here, 0, both, there.length, here.length);
            failure.setStackTrace(both);
            return failure;
        }

        synchronized void stop() {
            if (!over) {
                Native.kmip_probe_stop_now(stop);
            }
        }

        /**
         * The progress function of the run: {@code progress}, if any. It runs
         * in the thread of the work. Whichever thread is interrupted, the one
         * that called or this one, the request it was told of is not sent.
         */
        ProbeOptions.Progress before(ProbeOptions.Progress progress) {
            return (number, what) -> {
                try {
                    if (progress != null) {
                        progress.request(number, what);
                    }
                } finally {
                    if (Thread.interrupted() || caller.isInterrupted()) {
                        stop();
                    }
                }
            };
        }

        /** The JVM is ending. */
        private synchronized void end() {
            stop();
            while (!over) {
                try {
                    wait();
                } catch (InterruptedException ignored) {
                    // The end of the JVM waits all the same.
                }
            }
        }

        @Override
        public void close() {
            synchronized (this) {
                over = true;
                notifyAll();
                Native.kmip_probe_stop_free(stop);
            }
            try {
                Runtime.getRuntime().removeShutdownHook(hook);
            } catch (IllegalStateException ending) {
                // The JVM is ending, and the hook with it.
            }
        }
    }
}

package com.zalexdev.stryker.utils;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * App-wide bounded thread pools, replacing ad-hoc {@code new Thread(...)}
 * spawns scattered through the UI layer.
 *
 * <p>Unbounded thread creation is a classic Android slowdown: every scan,
 * probe, and refresh used to fork a fresh thread, and a fast refresh loop
 * could pile up dozens of concurrent {@code su} processes. One shared,
 * bounded pool means:</p>
 * <ul>
 *   <li>concurrency is capped (no thread/exec storms),</li>
 *   <li>threads are named, so {@code dump} / profiler output is readable,</li>
 *   <li>idle threads are reused instead of created/destroyed per task.</li>
 * </ul>
 *
 * <p>Pure {@code java.util.concurrent} — no Android types — so it can be
 * exercised on a desktop JVM.</p>
 */
public final class StrykerThreads {

    private StrykerThreads() {}

    private static final class NamedDaemonFactory implements ThreadFactory {
        private final String prefix;
        private final AtomicInteger seq = new AtomicInteger();

        NamedDaemonFactory(String prefix) {
            this.prefix = prefix;
        }

        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, prefix + "-" + seq.incrementAndGet());
            t.setDaemon(true);
            return t;
        }
    }

    private static ThreadPoolExecutor newPool(String prefix, int maxThreads, int queueCapacity) {
        int cores = Math.max(2, Runtime.getRuntime().availableProcessors());
        int max = Math.max(2, Math.min(maxThreads, cores * 2));
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                Math.min(2, max), max,
                30L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(queueCapacity),
                new NamedDaemonFactory(prefix),
                // Never drop a submitted command silently: if the bounded
                // queue is full, run it on the caller thread instead.
                new ThreadPoolExecutor.CallerRunsPolicy());
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    /** Slow/blocking work: shell commands, file scans, DB lookups. */
    private static final ExecutorService IO = newPool("stryker-io", 16, 256);

    /** CPU-bound work: parsing large outputs, hashing, sorting. */
    private static final ExecutorService CPU = newPool("stryker-cpu", 8, 256);

    /** Shared pool for blocking I/O-style tasks. */
    public static ExecutorService io() {
        return IO;
    }

    /** Shared pool for CPU-bound tasks. */
    public static ExecutorService cpu() {
        return CPU;
    }
}

package com.zalexdev.stryker.utils;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Small thread-safe cache where each entry expires after a fixed TTL.
 *
 * <p>Used for facts that are expensive to recompute (spawning {@code su},
 * opening a SQLite DB, ...) but may legitimately change over time
 * (a tool gets installed, a mount appears). When the underlying fact
 * changes through this app, callers {@link #invalidate(Object)} explicitly
 * so the TTL is only a safety net, not the consistency mechanism.</p>
 *
 * <p>Pure Java (no Android types) so it is unit-testable on a desktop JVM.</p>
 */
public final class TtlCache<K, V> {

    private static final class Entry<V> {
        final V value;
        final long expiresAtNanos;

        Entry(V value, long expiresAtNanos) {
            this.value = value;
            this.expiresAtNanos = expiresAtNanos;
        }
    }

    private final ConcurrentHashMap<K, Entry<V>> map = new ConcurrentHashMap<>();
    private final long ttlNanos;
    private final int maxSize;

    /**
     * @param ttlMillis how long an entry stays valid
     * @param maxSize   hard bound; when exceeded, expired entries are purged
     *                  first and, if still over, the whole map is cleared
     *                  (correctness over cleverness: misses just recompute)
     */
    public TtlCache(long ttlMillis, int maxSize) {
        if (ttlMillis <= 0) throw new IllegalArgumentException("ttlMillis must be > 0");
        if (maxSize <= 0) throw new IllegalArgumentException("maxSize must be > 0");
        this.ttlNanos = TimeUnit.MILLISECONDS.toNanos(ttlMillis);
        this.maxSize = maxSize;
    }

    /** @return the cached value, or {@code null} if absent/expired. */
    public V get(K key) {
        if (key == null) return null;
        Entry<V> e = map.get(key);
        if (e == null) return null;
        if (System.nanoTime() - e.expiresAtNanos > 0) {
            map.remove(key, e);
            return null;
        }
        return e.value;
    }

    public void put(K key, V value) {
        if (key == null || value == null) return;
        if (map.size() >= maxSize && !map.containsKey(key)) {
            purgeExpired();
            if (map.size() >= maxSize) map.clear();
        }
        map.put(key, new Entry<>(value, System.nanoTime() + ttlNanos));
    }

    /** Removes one entry now (call when the underlying fact changed). */
    public void invalidate(K key) {
        if (key != null) map.remove(key);
    }

    public void invalidateAll() {
        map.clear();
    }

    public int size() {
        purgeExpired();
        return map.size();
    }

    private void purgeExpired() {
        long now = System.nanoTime();
        for (Map.Entry<K, Entry<V>> e : map.entrySet()) {
            if (now - e.getValue().expiresAtNanos > 0) map.remove(e.getKey(), e.getValue());
        }
    }
}

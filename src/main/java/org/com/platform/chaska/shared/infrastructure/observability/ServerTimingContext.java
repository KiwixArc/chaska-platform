package org.com.platform.chaska.shared.infrastructure.observability;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.function.Supplier;

/**
 * Lightweight request-scoped collector for W3C {@code Server-Timing} metrics.
 * Adds negligible nanosecond overhead and introduces zero breaking changes to JSON DTOs.
 */
public final class ServerTimingContext {

    public record Metric(String name, double durationMs) {
    }

    private static final ThreadLocal<List<Metric>> METRICS = new ThreadLocal<>();

    private ServerTimingContext() {
    }

    public static void start() {
        METRICS.set(new ArrayList<>(8));
    }

    public static void clear() {
        METRICS.remove();
    }

    public static void recordMs(String name, double durationMs) {
        List<Metric> list = METRICS.get();
        if (list != null && name != null && !name.isBlank()) {
            list.add(new Metric(sanitizeName(name), Math.max(0.0, durationMs)));
        }
    }

    public static <T> T measure(String name, Supplier<T> supplier) {
        if (METRICS.get() == null) {
            return supplier.get();
        }
        long t0 = System.nanoTime();
        try {
            return supplier.get();
        } finally {
            recordMs(name, (System.nanoTime() - t0) / 1_000_000.0);
        }
    }

    public static void measureVoid(String name, Runnable action) {
        if (METRICS.get() == null) {
            action.run();
            return;
        }
        long t0 = System.nanoTime();
        try {
            action.run();
        } finally {
            recordMs(name, (System.nanoTime() - t0) / 1_000_000.0);
        }
    }

    public static <T> T measureChecked(String name, Callable<T> callable) throws Exception {
        if (METRICS.get() == null) {
            return callable.call();
        }
        long t0 = System.nanoTime();
        try {
            return callable.call();
        } finally {
            recordMs(name, (System.nanoTime() - t0) / 1_000_000.0);
        }
    }

    public static String formatHeaderValue() {
        List<Metric> list = METRICS.get();
        if (list == null || list.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            Metric m = list.get(i);
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(m.name())
                    .append(";dur=")
                    .append(String.format(Locale.US, "%.3f", m.durationMs()));
        }
        return sb.toString();
    }

    private static String sanitizeName(String raw) {
        return raw.trim().replaceAll("[^a-zA-Z0-9_.-]", "_");
    }
}

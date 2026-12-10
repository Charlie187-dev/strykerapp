package com.zalexdev.stryker.utils;

import java.util.ArrayList;
import java.util.List;

/**
 * Builds one shell script that answers many yes/no questions in a single
 * invocation, and parses the answers back.
 *
 * <p>Every {@code su} spawn is expensive on Android (fork + Magisk/KernelSU
 * round-trip). Historically each file/tool check cost one spawn; checking
 * N things cost N spawns. With this helper N checks cost exactly 1 spawn:
 * the script prints one {@code __STRYKER_PROBE__<index>:1|0} line per
 * condition, in order.</p>
 *
 * <p>Pure Java (no Android types) so the build/parse logic is unit-testable
 * on a desktop JVM.</p>
 */
public final class ProbeScript {

    public static final String MARK = "__STRYKER_PROBE__";

    /** Parse result when a condition produced no marker line. */
    public static final int UNKNOWN = -1;
    public static final int NO = 0;
    public static final int YES = 1;

    private ProbeScript() {}

    /**
     * @param conditions shell boolean expressions, e.g. {@code "[ -f '/x' ]"}
     *                   or {@code "[ -e '/a' ] || command -v 'nmap' >/dev/null 2>&1"}.
     *                   Callers must quote literals themselves (see Apt.shellQuote).
     * @return a one-line script; run it through a single shell command and
     *         feed its output to {@link #parseProbeOutput(List, int)}.
     */
    public static String buildScript(List<String> conditions) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < conditions.size(); i++) {
            if (i > 0) sb.append("; ");
            sb.append("printf '").append(MARK).append(i).append(":%s\\n' ")
              .append("\"$(if ").append(conditions.get(i))
              .append("; then echo 1; else echo 0; fi)\"");
        }
        return sb.toString();
    }

    /** Convenience single-condition test: {@code "[ -f '/path' ]"} / {@code "[ -d '/path' ]"}. */
    public static String fileTest(String test, String shellQuotedPath) {
        return "[ " + test + " " + shellQuotedPath + " ]";
    }

    /**
     * Parses marker lines ({@code __STRYKER_PROBE__<i>:1}) out of shell output.
     *
     * @return array of length {@code count}; {@link #YES}, {@link #NO}, or
     *         {@link #UNKNOWN} for indices whose marker never appeared
     *         (shell died, timeout, ...) — callers decide whether to retry.
     */
    public static int[] parseProbeOutput(List<String> lines, int count) {
        int[] out = new int[count];
        for (int i = 0; i < count; i++) out[i] = UNKNOWN;
        if (lines == null || count <= 0) return out;
        for (String line : lines) {
            if (line == null) continue;
            int at = line.indexOf(MARK);
            if (at < 0) continue;
            String rest = line.substring(at + MARK.length());
            int colon = rest.indexOf(':');
            if (colon <= 0) continue;
            int idx;
            try {
                idx = Integer.parseInt(rest.substring(0, colon).trim());
            } catch (NumberFormatException e) {
                continue;
            }
            if (idx < 0 || idx >= count) continue;
            String value = rest.substring(colon + 1).trim();
            if (value.startsWith("1")) out[idx] = YES;
            else if (value.startsWith("0")) out[idx] = NO;
        }
        return out;
    }

    /** True when every index got a definitive YES/NO answer. */
    public static boolean allResolved(int[] codes) {
        if (codes == null) return false;
        for (int c : codes) if (c == UNKNOWN) return false;
        return true;
    }

    /** Builds a condition list for one-or-more file-existence tests. */
    public static List<String> anyExistsConditions(List<String> shellQuotedPaths) {
        List<String> out = new ArrayList<>(1);
        StringBuilder sb = new StringBuilder();
        for (String p : shellQuotedPaths) {
            if (sb.length() > 0) sb.append(" || ");
            sb.append("[ -e ").append(p).append(" ]");
        }
        out.add(sb.toString());
        return out;
    }
}

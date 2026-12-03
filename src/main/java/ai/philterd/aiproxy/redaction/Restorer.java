/*
 *     Copyright 2026 Philterd, LLC @ https://www.philterd.ai
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *          http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ai.philterd.aiproxy.redaction;

import ai.philterd.phileas.model.filtering.Span;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Puts a request's original values back in its response. It knows only the replacements made in this exchange's
 * request, by {@code CRYPTO_REPLACE} and {@code FPE_ENCRYPT_REPLACE}, and substitutes those: it decrypts nothing, so
 * a ciphertext from another request is returned as it is. Held in memory for one exchange only.
 *
 * <p>Safe to use from several threads.</p>
 */
public final class Restorer {

    /** The strategies whose replacements are restored. */
    public static final Set<String> STRATEGIES = Set.of("CRYPTO_REPLACE", "FPE_ENCRYPT_REPLACE");

    /** What {@code CRYPTO_REPLACE} makes: Base64 between double braces. One left in a response was not restored. */
    private static final Pattern CRYPTO_TOKEN = Pattern.compile("\\{\\{[A-Za-z0-9+/]+={0,2}}}");

    /** The outcome, as the {@code X-Philter-Restored} header and the audit log report it. */
    public enum Outcome {
        /** Nothing in the response looks like a replacement left unrestored. */
        ALL,
        /** Some replacements were restored, and something that looks like a replacement was left. */
        PARTIAL,
        /** Nothing was restored, and something that looks like a replacement was left. */
        NONE,
        /** The response was not read, so nothing was restored. */
        SKIPPED;

        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    /** One replacement found in a text, and the original to put in its place. */
    public record Match(int start, int end, String original) {
    }

    private final Map<String, String> originals;
    private final List<String> byLength;
    private final int longest;
    private final Set<String> restored = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.concurrent.atomic.AtomicInteger restorations = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicBoolean leftover = new java.util.concurrent.atomic.AtomicBoolean();

    private Restorer(final Map<String, String> originals) {
        this.originals = Map.copyOf(originals);
        this.byLength = originals.keySet().stream().sorted(Comparator.comparingInt(String::length).reversed()).toList();
        this.longest = byLength.isEmpty() ? 0 : byLength.getFirst().length();
    }

    /**
     * The restorer for a request's redactions, or null when none of its replacements can be restored. A replacement
     * that stands for more than one original in the request, as a shared redaction token would, is left out.
     */
    public static Restorer of(final Collection<Redactor.Redaction> redactions) {
        final Map<String, String> originals = new HashMap<>();
        final Set<String> ambiguous = new HashSet<>();
        for (final Redactor.Redaction redaction : redactions) {
            for (final Span span : redaction.spans()) {
                final String replacement = span.getReplacement();
                if (!STRATEGIES.contains(span.getStrategy()) || replacement == null || replacement.isEmpty()
                        || replacement.equals(span.getText())) {
                    continue;
                }
                final String earlier = originals.putIfAbsent(replacement, span.getText());
                if (earlier != null && !earlier.equals(span.getText())) {
                    ambiguous.add(replacement);
                }
            }
        }
        ambiguous.forEach(originals::remove);
        return originals.isEmpty() ? null : new Restorer(originals);
    }

    /** The length of the longest replacement, which a streamed response must hold back to see each one whole. */
    public int longest() {
        return longest;
    }

    /** The number of distinct replacements the request made that can be restored. */
    public int replacements() {
        return originals.size();
    }

    /** The number of replacements put back so far, counting each occurrence. */
    public int restorations() {
        return restorations.get();
    }

    /**
     * The replacements in the text, in order and not overlapping, with their originals. A longer replacement is
     * preferred where two overlap. A replacement that starts or ends with a letter or digit is found only where the
     * text does not continue it, so an {@code FPE_ENCRYPT_REPLACE} number inside a longer number is left alone. Also
     * notes any {@code CRYPTO_REPLACE} token that is not one of this request's, for {@link #outcome()}.
     */
    public List<Match> find(final String text) {
        if (text == null || text.isEmpty()) {
            return List.of();
        }
        final List<Match> found = new ArrayList<>();
        final boolean[] taken = new boolean[text.length()];
        for (final String replacement : byLength) {
            int from = 0;
            int at;
            while ((at = text.indexOf(replacement, from)) >= 0) {
                final int end = at + replacement.length();
                if (free(taken, at, end) && bounded(text, replacement, at, end)) {
                    java.util.Arrays.fill(taken, at, end, true);
                    found.add(new Match(at, end, originals.get(replacement)));
                }
                from = at + 1;
            }
        }
        found.sort(Comparator.comparingInt(Match::start));
        final Matcher token = CRYPTO_TOKEN.matcher(text);
        while (token.find()) {
            if (!originals.containsKey(token.group())) {
                leftover.set(true);
            }
        }
        return found;
    }

    private static boolean bounded(final String text, final String replacement, final int start, final int end) {
        if (Character.isLetterOrDigit(replacement.charAt(0)) && start > 0 && Character.isLetterOrDigit(text.charAt(start - 1))) {
            return false;
        }
        return !(Character.isLetterOrDigit(replacement.charAt(replacement.length() - 1)) && end < text.length()
                && Character.isLetterOrDigit(text.charAt(end)));
    }

    private static boolean free(final boolean[] taken, final int start, final int end) {
        for (int i = start; i < end; i++) {
            if (taken[i]) {
                return false;
            }
        }
        return true;
    }

    /** The text with the given matches, found in it, replaced by their originals, and counts them as restored. */
    public String apply(final String text, final List<Match> matches) {
        if (matches.isEmpty()) {
            return text;
        }
        final StringBuilder sb = new StringBuilder(text.length());
        int position = 0;
        for (final Match match : matches) {
            sb.append(text, position, match.start()).append(match.original());
            position = match.end();
        }
        sb.append(text, position, text.length());
        record(text, matches);
        return sb.toString();
    }

    /** Counts the matches, found in the text, as restored. */
    public void record(final String text, final List<Match> matches) {
        for (final Match match : matches) {
            restored.add(text.substring(match.start(), match.end()));
        }
        restorations.addAndGet(matches.size());
    }

    /** {@link #find} and {@link #apply} together. */
    public String restore(final String text) {
        return apply(text, find(text));
    }

    /**
     * How restoration went, from what has been seen. A replacement the model altered is found only when it is still
     * shaped like a {@code CRYPTO_REPLACE} token; one that is not, and any altered {@code FPE_ENCRYPT_REPLACE}
     * value, looks like ordinary text and is not reported.
     */
    public Outcome outcome() {
        if (!leftover.get()) {
            return Outcome.ALL;
        }
        return restored.isEmpty() ? Outcome.NONE : Outcome.PARTIAL;
    }

}

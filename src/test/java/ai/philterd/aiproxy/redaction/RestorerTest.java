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

import ai.philterd.phileas.model.filtering.FilterType;
import ai.philterd.phileas.model.filtering.Span;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class RestorerTest {

    private static Span span(final String text, final String replacement, final String strategy) {
        final Span span = Span.make(0, text.length(), FilterType.SSN, "ctx", 1.0, text, replacement, "", false, true,
                new String[0], 0);
        span.setStrategy(strategy);
        return span;
    }

    private static Restorer restorer(final Span... spans) {
        return Restorer.of(List.of(new Redactor.Redaction("", "", List.of(spans))));
    }

    @Test
    void restoresOnlyEncryptedReplacements() {
        final Restorer restorer = restorer(span("123-45-6789", "{{abc=}}", "CRYPTO_REPLACE"),
                span("987-65-4321", "555-12-0000", "FPE_ENCRYPT_REPLACE"),
                span("111-22-3333", "{{{REDACTED-ssn}}}", "REDACT"),
                span("222-33-4444", "Fake Value", "RANDOM_REPLACE"));
        assertEquals(2, restorer.replacements());
        assertEquals("a 123-45-6789 b 987-65-4321 c {{{REDACTED-ssn}}} d Fake Value",
                restorer.restore("a {{abc=}} b 555-12-0000 c {{{REDACTED-ssn}}} d Fake Value"));
        assertEquals(2, restorer.restorations());
        assertEquals(Restorer.Outcome.ALL, restorer.outcome());
    }

    @Test
    void leavesOutAReplacementThatStandsForMoreThanOneValue() {
        // As the redaction token FPE_ENCRYPT_REPLACE falls back to would, were it reported as encrypted.
        final Restorer restorer = restorer(span("123-45-6789", "shared", "FPE_ENCRYPT_REPLACE"),
                span("987-65-4321", "shared", "FPE_ENCRYPT_REPLACE"),
                span("111-22-3333", "{{xyz}}", "CRYPTO_REPLACE"));
        assertEquals(1, restorer.replacements());
        assertEquals("shared 111-22-3333", restorer.restore("shared {{xyz}}"));
    }

    @Test
    void hasNothingToDoWithoutEncryptedReplacements() {
        assertNull(restorer(span("123-45-6789", "{{{REDACTED-ssn}}}", "REDACT")));
        assertNull(restorer());
    }

    @Test
    void prefersTheLongerOfOverlappingReplacements() {
        final Restorer restorer = restorer(span("short", "1234567", "FPE_ENCRYPT_REPLACE"),
                span("long", "123456789", "FPE_ENCRYPT_REPLACE"));
        assertEquals("long and short", restorer.restore("123456789 and 1234567"));
        assertEquals(9, restorer.longest());
    }

    @Test
    void restoresANumberOnlyWhereItStandsAlone() {
        final Restorer restorer = restorer(span("123456789", "555120000", "FPE_ENCRYPT_REPLACE"));
        assertEquals("id 123456789, not 15551200001 or x555120000", restorer.restore("id 555120000, not 15551200001 or x555120000"));
        // A CRYPTO_REPLACE token is delimited by its braces, so it is found next to anything.
        final Restorer crypto = restorer(span("123-45-6789", "{{abc=}}", "CRYPTO_REPLACE"));
        assertEquals("a123-45-6789b", crypto.restore("a{{abc=}}b"));
    }

    @Test
    void reportsATokenItDidNotMake() {
        final Restorer partial = restorer(span("123-45-6789", "{{abc=}}", "CRYPTO_REPLACE"));
        partial.restore("{{abc=}} and {{other}}");
        assertEquals(Restorer.Outcome.PARTIAL, partial.outcome());

        final Restorer none = restorer(span("123-45-6789", "{{abc=}}", "CRYPTO_REPLACE"));
        none.restore("only {{other}}");
        assertEquals(Restorer.Outcome.NONE, none.outcome());
    }

}

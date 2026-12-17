package uk.gov.di.orchestration.result;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static java.util.function.Function.identity;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static uk.gov.di.orchestration.sharedtest.matchers.ResultMatcher.errWithValue;
import static uk.gov.di.orchestration.sharedtest.matchers.ResultMatcher.okWithValue;

class ResultTest {

    @Test
    void mapAppliesToOkValue() {
        var ok = Result.<String, String>ok("hello").map(String::toUpperCase);

        assertThat(ok, is(okWithValue("HELLO")));
    }

    @Test
    void mapDoesNotApplyToErrValue() {
        var err = Result.<String, String>err("hello").map(String::toUpperCase);

        assertThat(err, is(errWithValue("hello")));
    }

    @Test
    void okFlatMapReturnsOkWhenMapperDoes() {
        Result<Integer, String> result =
                Result.<Integer, String>ok(21).flatMap(n -> Result.ok(n * 2));

        assertThat(result, is(okWithValue(42)));
    }

    @Test
    void okFlatMapReturnsAnErrWhenMapperDoes() {
        Result<Integer, String> result =
                Result.<Integer, String>ok(21).flatMap(n -> Result.err("failed"));

        assertThat(result, is(Result.err("failed")));
    }

    @Test
    void errFlatMapIsUnmodified() {
        Result<Integer, String> result =
                Result.<Integer, String>err("failed").flatMap(n -> Result.ok(n * 2));

        assertThat(result, is(Result.err("failed")));
    }

    @Test
    void resolveAppliesToOkValue() {
        var ok =
                Result.<String, String>ok("hello")
                        .map(String::toUpperCase)
                        .resolve(identity(), identity());

        assertThat(ok, is("HELLO"));
    }

    @Test
    void resolveAppliesToErrValue() {
        var err =
                Result.<String, String>err("hello")
                        .map(String::toUpperCase)
                        .resolve(identity(), identity());

        assertThat(err, is("hello"));
    }

    @Test
    void flatMapErrModifiesErr() {
        Result<Integer, Integer> result =
                Result.<Integer, Integer>err(21).flatMapErr(n -> Result.err(n * 2));

        assertThat(result, is(errWithValue(42)));
    }

    @Test
    void flatMapErrIgnoresOk() {
        Result<Integer, Integer> result =
                Result.<Integer, Integer>ok(21).flatMapErr(n -> Result.err(n * 2));

        assertThat(result, is(okWithValue(21)));
    }

    @Nested
    class ResultTapTest {

        private int count;

        @Test
        void okTapAppliesSideEffects() {
            Result<String, String> result = Result.ok("hello");

            Result<String, String> returned = result.tap(v -> count++);

            assertEquals(1, count);
            assertSame(result, returned);
        }

        @Test
        void okTapErrDoesNotApplySideEffects() {
            Result<String, String> result = Result.ok("hello");

            Result<String, String> returned = result.tapErr(e -> count++);

            assertEquals(0, count);
            assertSame(result, returned);
        }

        @Test
        void errTapDoesNotApplySideEffects() {
            Result<String, String> result = Result.err("boom");

            Result<String, String> returned = result.tap(v -> count++);

            assertEquals(0, count);
            assertSame(result, returned);
        }

        @Test
        void errTapErrAppliesSideEffects() {
            Result<String, String> result = Result.err("boom");

            Result<String, String> returned = result.tapErr(e -> count++);

            assertEquals(1, count);
            assertSame(result, returned);
        }
    }
}

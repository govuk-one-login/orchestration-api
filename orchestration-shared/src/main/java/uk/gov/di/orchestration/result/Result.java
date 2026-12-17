package uk.gov.di.orchestration.result;

import java.util.function.Consumer;
import java.util.function.Function;

public sealed interface Result<T, E> permits Ok, Err {

    boolean isOk();

    boolean isErr();

    T getOk();

    E getErr();

    static <T, E> Result<T, E> ok(T value) {
        return new Ok<>(value);
    }

    static <T, E> Result<T, E> err(E value) {
        return new Err<>(value);
    }

    <U> Result<U, E> map(Function<T, U> mapper);

    <U> Result<U, E> flatMap(Function<T, Result<U, E>> mapper);

    <U> Result<T, U> flatMapErr(Function<E, Result<T, U>> mapper);

    <U> U resolve(Function<T, U> okMap, Function<E, U> errMap);

    Result<T, E> tap(Consumer<? super T> action);

    Result<T, E> tapErr(Consumer<? super E> action);
}

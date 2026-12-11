package uk.gov.di.orchestration.result;

import java.util.function.Consumer;
import java.util.function.Function;

public record Err<T, E>(E value) implements Result<T, E> {
    @Override
    public boolean isOk() {
        return false;
    }

    @Override
    public boolean isErr() {
        return true;
    }

    @Override
    public T getOk() {
        throw new IllegalStateException("Cannot get Ok from Err");
    }

    @Override
    public E getErr() {
        return value;
    }

    @Override
    public <U> Result<U, E> map(Function<T, U> mapper) {
        return new Err<>(value);
    }

    public <U> Result<U, E> flatMap(Function<T, Result<U, E>> mapper) {
        return Result.err(value);
    }

    @Override
    public <U> Result<T, U> flatMapErr(Function<E, Result<T, U>> mapper) {
        return mapper.apply(value);
    }

    @Override
    public <U> U resolve(Function<T, U> okMap, Function<E, U> errMap) {
        return errMap.apply(value);
    }

    @Override
    public Result<T, E> tap(Consumer<? super T> action) {
        return this; // No-op for Err
    }

    @Override
    public Result<T, E> tapErr(Consumer<? super E> action) {
        action.accept(value);
        return this;
    }
}

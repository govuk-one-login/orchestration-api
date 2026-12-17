package uk.gov.di.orchestration.result;

import java.util.function.Consumer;
import java.util.function.Function;

public record Ok<T, E>(T value) implements Result<T, E> {
    @Override
    public boolean isOk() {
        return true;
    }

    @Override
    public boolean isErr() {
        return false;
    }

    @Override
    public T getOk() {
        return value;
    }

    @Override
    public E getErr() {
        throw new IllegalStateException("Cannot get Err from Ok");
    }

    @Override
    public <U> Result<U, E> map(Function<T, U> mapper) {
        return new Ok<>(mapper.apply(value));
    }

    @Override
    public <U> U resolve(Function<T, U> okMap, Function<E, U> errMap) {
        return okMap.apply(value);
    }

    @Override
    public <U> Result<U, E> flatMap(Function<T, Result<U, E>> mapper) {
        return mapper.apply(value);
    }

    @Override
    public <U> Result<T, U> flatMapErr(Function<E, Result<T, U>> mapper) {
        return Result.ok(value);
    }

    @Override
    public Result<T, E> tap(Consumer<? super T> action) {
        action.accept(value);
        return this;
    }

    @Override
    public Result<T, E> tapErr(Consumer<? super E> action) {
        return this; // No-op for Ok
    }
}

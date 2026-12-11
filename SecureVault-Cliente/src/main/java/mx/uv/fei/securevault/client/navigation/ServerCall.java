package mx.uv.fei.securevault.client.navigation;

import mx.uv.fei.securevault.client.network.ServerCallException;


@FunctionalInterface
public interface ServerCall<T> {

    T call() throws ServerCallException;
}

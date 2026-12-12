package mx.uv.fei.securevault.client.navigation;

import java.util.function.Consumer;

import javafx.concurrent.Task;
import mx.uv.fei.securevault.client.network.ServerCallException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class BackgroundWork {

    private static final Logger log = LoggerFactory.getLogger(BackgroundWork.class);
    private static final String THREAD_NAME = "securevault-server-call";
    private static final String UNEXPECTED_MESSAGE = "Ocurrió un error inesperado. Intenta de nuevo.";
    private static final String UNEXPECTED_LOG = "A server call failed unexpectedly";

    private BackgroundWork() {
    }

    public static <T> void run(ServerCall<T> call, Consumer<T> onSuccess, Consumer<ServerCallException> onFailure) {
        Task<T> task = new Task<T>() {
            @Override
            protected T call() throws ServerCallException {
                return callServer(call);
            }
        };
        task.setOnSucceeded(event -> onSuccess.accept(task.getValue()));
        task.setOnFailed(event -> onFailure.accept(failureOf(task.getException())));
        Thread thread = new Thread(task::run, THREAD_NAME);
        thread.setDaemon(true);
        thread.start();
    }

    private static <T> T callServer(ServerCall<T> call) throws ServerCallException {
        return call.call();
    }

    private static ServerCallException failureOf(Throwable failure) {
        ServerCallException known;
        if (failure instanceof ServerCallException) {
            known = (ServerCallException) failure;
        } else {
            log.error(UNEXPECTED_LOG, failure);
            known = new ServerCallException(ServerCallException.NO_CODE, UNEXPECTED_MESSAGE);
        }

        return known;
    }
}

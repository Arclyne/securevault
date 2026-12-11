package mx.uv.fei.securevault.core.order;


import java.lang.reflect.Proxy;
import java.sql.Connection;


final class RecordingConnections implements ConnectionSource {

    private static final String CLOSE_METHOD = "close";
    private static final String IS_VALID_METHOD = "isValid";
    private int closed;
    private boolean valid = true;

    @Override
    public Connection open() {
        return (Connection) Proxy.newProxyInstance(RecordingConnections.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, arguments) -> {
                    Object result = null;
                    if (CLOSE_METHOD.equals(method.getName())) {
                        closed++;
                    } else if (IS_VALID_METHOD.equals(method.getName())) {
                        result = valid;
                    }

                    return result;
                });
    }

    void dropConnections() {
        valid = false;
    }

    int getClosed() {
        return closed;
    }
}

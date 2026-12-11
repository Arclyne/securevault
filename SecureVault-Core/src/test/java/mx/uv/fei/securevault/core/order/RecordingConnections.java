package mx.uv.fei.securevault.core.order;


import java.lang.reflect.Proxy;
import java.sql.Connection;


final class RecordingConnections implements ConnectionSource {

    private static final String CLOSE_METHOD = "close";
    private int closed;

    @Override
    public Connection open() {
        return (Connection) Proxy.newProxyInstance(RecordingConnections.class.getClassLoader(),
                new Class<?>[] {Connection.class}, (proxy, method, arguments) -> {
                    if (CLOSE_METHOD.equals(method.getName())) {
                        closed++;
                    }

                    return null;
                });
    }

    int getClosed() {
        return closed;
    }
}

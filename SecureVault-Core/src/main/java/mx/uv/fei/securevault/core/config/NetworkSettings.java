package mx.uv.fei.securevault.core.config;


public final class NetworkSettings {

    private final String host;
    private final int port;

    public NetworkSettings(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }
}

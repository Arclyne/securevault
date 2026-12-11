package mx.uv.fei.securevault.client.network;

import java.nio.file.Path;


public final class ProxySettings {

    private final String host;
    private final int port;
    private final Path certificate;

    public ProxySettings(String host, int port, Path certificate) {
        this.host = host;
        this.port = port;
        this.certificate = certificate;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public Path getCertificate() {
        return certificate;
    }
}

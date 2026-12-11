package mx.uv.fei.securevault.core.config;


public final class ServerSettings {

    private final NetworkSettings network;
    private final KeystoreSettings keystore;
    private final ConnectionLimits limits;

    public ServerSettings(NetworkSettings network, KeystoreSettings keystore, ConnectionLimits limits) {
        this.network = network;
        this.keystore = keystore;
        this.limits = limits;
    }

    public NetworkSettings getNetwork() {
        return network;
    }

    public KeystoreSettings getKeystore() {
        return keystore;
    }

    public ConnectionLimits getLimits() {
        return limits;
    }
}

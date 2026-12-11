package mx.uv.fei.securevault.proxy.config;


import mx.uv.fei.securevault.proxy.security.Secret;


public final class ClientChannelConfig {

    private final String keystorePath;
    private final String keyAlias;
    private final Secret keystorePassword;
    private final int maxClockSkewSeconds;
    private final int nonceCapacity;

    public ClientChannelConfig(String keystorePath, String keyAlias, Secret keystorePassword,
                               int maxClockSkewSeconds, int nonceCapacity) {
        this.keystorePath = keystorePath;
        this.keyAlias = keyAlias;
        this.keystorePassword = keystorePassword;
        this.maxClockSkewSeconds = maxClockSkewSeconds;
        this.nonceCapacity = nonceCapacity;
    }

    public String getKeystorePath() {
        return keystorePath;
    }

    public String getKeyAlias() {
        return keyAlias;
    }

    public Secret getKeystorePassword() {
        return keystorePassword;
    }

    public int getMaxClockSkewSeconds() {
        return maxClockSkewSeconds;
    }

    public int getNonceCapacity() {
        return nonceCapacity;
    }
}

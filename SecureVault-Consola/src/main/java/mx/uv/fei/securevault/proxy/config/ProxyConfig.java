package mx.uv.fei.securevault.proxy.config;


import javax.crypto.SecretKey;

import mx.uv.fei.securevault.proxy.security.Secret;


public final class ProxyConfig {

    private final String coreHost;
    private final int corePort;
    private final String trustStorePath;
    private final Secret trustStorePassword;
    private final int connectTimeoutMillis;
    private final int responseTimeoutMillis;
    private final int maxEnvelopeBytes;
    private final int maxResponseBytes;
    private final String accessKeyId;
    private final SecretKey proxyKey;
    private final ClientChannelConfig clientChannel;

    public ProxyConfig(String coreHost, int corePort, String trustStorePath, Secret trustStorePassword,
                       int connectTimeoutMillis, int responseTimeoutMillis, int maxEnvelopeBytes,
                       int maxResponseBytes, String accessKeyId, SecretKey proxyKey,
                       ClientChannelConfig clientChannel) {
        this.coreHost = coreHost;
        this.corePort = corePort;
        this.trustStorePath = trustStorePath;
        this.trustStorePassword = trustStorePassword;
        this.connectTimeoutMillis = connectTimeoutMillis;
        this.responseTimeoutMillis = responseTimeoutMillis;
        this.maxEnvelopeBytes = maxEnvelopeBytes;
        this.maxResponseBytes = maxResponseBytes;
        this.accessKeyId = accessKeyId;
        this.proxyKey = proxyKey;
        this.clientChannel = clientChannel;
    }

    public String getCoreHost() {
        return coreHost;
    }

    public int getCorePort() {
        return corePort;
    }

    public String getTrustStorePath() {
        return trustStorePath;
    }

    public Secret getTrustStorePassword() {
        return trustStorePassword;
    }

    public int getConnectTimeoutMillis() {
        return connectTimeoutMillis;
    }

    public int getResponseTimeoutMillis() {
        return responseTimeoutMillis;
    }

    public int getMaxEnvelopeBytes() {
        return maxEnvelopeBytes;
    }

    public int getMaxResponseBytes() {
        return maxResponseBytes;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public SecretKey getProxyKey() {
        return proxyKey;
    }

    public ClientChannelConfig getClientChannel() {
        return clientChannel;
    }
}

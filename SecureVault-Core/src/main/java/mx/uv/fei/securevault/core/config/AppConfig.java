package mx.uv.fei.securevault.core.config;


import javax.crypto.SecretKey;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.security.Secret;


public final class AppConfig {

    private final String serverHost;
    private final int serverPort;
    private final String keystorePath;
    private final Secret keystorePassword;
    private final int threadCount;
    private final LineLimits lineLimits;
    private final int maxLargeRequests;
    private final int requestTimeoutMillis;
    private final int connectionLifetimeMillis;
    private final String databaseUrl;
    private final String databaseUser;
    private final Secret databasePassword;
    private final AccessKeyId proxyAccessKeyId;
    private final SecretKey proxyKey;
    private final int proxyMaxClockSkewSeconds;
    private final SecretKey securityLogKey;
    private final String securityLogAnchorPath;
    private final SecretKey dataKey;
    private final SecretKey tokenKey;

    public AppConfig(String serverHost, int serverPort, String keystorePath, Secret keystorePassword,
                     int threadCount, LineLimits lineLimits, int maxLargeRequests, int requestTimeoutMillis,
                     int connectionLifetimeMillis,
                     String databaseUrl, String databaseUser, Secret databasePassword,
                     AccessKeyId proxyAccessKeyId, SecretKey proxyKey, int proxyMaxClockSkewSeconds,
                     SecretKey securityLogKey, String securityLogAnchorPath, SecretKey dataKey, SecretKey tokenKey) {
        this.serverHost = serverHost;
        this.serverPort = serverPort;
        this.keystorePath = keystorePath;
        this.keystorePassword = keystorePassword;
        this.threadCount = threadCount;
        this.lineLimits = lineLimits;
        this.maxLargeRequests = maxLargeRequests;
        this.requestTimeoutMillis = requestTimeoutMillis;
        this.connectionLifetimeMillis = connectionLifetimeMillis;
        this.databaseUrl = databaseUrl;
        this.databaseUser = databaseUser;
        this.databasePassword = databasePassword;
        this.proxyAccessKeyId = proxyAccessKeyId;
        this.proxyKey = proxyKey;
        this.proxyMaxClockSkewSeconds = proxyMaxClockSkewSeconds;
        this.securityLogKey = securityLogKey;
        this.securityLogAnchorPath = securityLogAnchorPath;
        this.dataKey = dataKey;
        this.tokenKey = tokenKey;
    }

    public SecretKey getDataKey() {
        return dataKey;
    }

    public SecretKey getTokenKey() {
        return tokenKey;
    }

    public SecretKey getSecurityLogKey() {
        return securityLogKey;
    }

    public String getSecurityLogAnchorPath() {
        return securityLogAnchorPath;
    }

    public String getServerHost() {
        return serverHost;
    }

    public int getServerPort() {
        return serverPort;
    }

    public String getKeystorePath() {
        return keystorePath;
    }

    public Secret getKeystorePassword() {
        return keystorePassword;
    }

    public int getThreadCount() {
        return threadCount;
    }

    public LineLimits getLineLimits() {
        return lineLimits;
    }

    public int getMaxLargeRequests() {
        return maxLargeRequests;
    }

    public int getRequestTimeoutMillis() {
        return requestTimeoutMillis;
    }

    public int getConnectionLifetimeMillis() {
        return connectionLifetimeMillis;
    }

    public String getDatabaseUrl() {
        return databaseUrl;
    }

    public String getDatabaseUser() {
        return databaseUser;
    }

    public Secret getDatabasePassword() {
        return databasePassword;
    }

    public AccessKeyId getProxyAccessKeyId() {
        return proxyAccessKeyId;
    }

    public SecretKey getProxyKey() {
        return proxyKey;
    }

    public int getProxyMaxClockSkewSeconds() {
        return proxyMaxClockSkewSeconds;
    }

    public void clearSecrets() {
        keystorePassword.wipe();
        databasePassword.wipe();
    }
}

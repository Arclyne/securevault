package mx.uv.fei.securevault.core.config;


import java.nio.file.Path;

import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import mx.uv.fei.securevault.core.security.Secret;
import mx.uv.fei.securevault.core.security.TestSecretKeys;


public final class TestAppConfigBuilder {

    private static final String HOST = "127.0.0.1";
    private static final int EPHEMERAL_PORT = 0;
    private static final String DEFAULT_KEYSTORE = "core.p12";
    private static final String DEFAULT_KEYSTORE_PASSWORD = "keystore-secret";
    private static final int DEFAULT_THREAD_COUNT = 2;
    private static final int DEFAULT_MAX_LINE_BYTES = 1024;
    private static final int DEFAULT_LARGE_LINE_THRESHOLD_BYTES = 512;
    private static final int DEFAULT_MAX_LARGE_REQUESTS = 2;
    private static final int DEFAULT_REQUEST_TIMEOUT_MILLIS = 5000;
    private static final int DEFAULT_CONNECTION_LIFETIME_MILLIS = 60000;
    private static final String DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault";
    private static final String DATABASE_USER = "securevault_app";
    private static final String DATABASE_PASSWORD = "secret";
    private static final int MAX_CLOCK_SKEW_SECONDS = 30;
    private static final String AUDIT_ANCHOR_FILE = "security-log.anchor";

    private String keystorePath = DEFAULT_KEYSTORE;
    private String keystorePassword = DEFAULT_KEYSTORE_PASSWORD;
    private int threadCount = DEFAULT_THREAD_COUNT;
    private int requestTimeoutMillis = DEFAULT_REQUEST_TIMEOUT_MILLIS;
    private int connectionLifetimeMillis = DEFAULT_CONNECTION_LIFETIME_MILLIS;
    private String databaseUrl = DATABASE_URL;
    private LineLimits lineLimits = new LineLimits(DEFAULT_MAX_LINE_BYTES, DEFAULT_LARGE_LINE_THRESHOLD_BYTES);
    private int maxLargeRequests = DEFAULT_MAX_LARGE_REQUESTS;

    public TestAppConfigBuilder withKeystore(Path path, String password) {
        keystorePath = path.toString();
        keystorePassword = password;

        return this;
    }

    public TestAppConfigBuilder withThreadCount(int count) {
        threadCount = count;

        return this;
    }

    public TestAppConfigBuilder withRequestTimeoutMillis(int millis) {
        requestTimeoutMillis = millis;

        return this;
    }

    public TestAppConfigBuilder withConnectionLifetimeMillis(int millis) {
        connectionLifetimeMillis = millis;

        return this;
    }

    public TestAppConfigBuilder withDatabaseUrl(String url) {
        databaseUrl = url;

        return this;
    }

    public TestAppConfigBuilder withLineLimits(LineLimits limits) {
        lineLimits = limits;

        return this;
    }

    public TestAppConfigBuilder withMaxLargeRequests(int count) {
        maxLargeRequests = count;

        return this;
    }

    public AppConfig build() {
        return new AppConfig(HOST, EPHEMERAL_PORT, keystorePath, new Secret(keystorePassword.toCharArray()),
                threadCount, lineLimits, maxLargeRequests, requestTimeoutMillis, connectionLifetimeMillis, databaseUrl,
                DATABASE_USER, new Secret(DATABASE_PASSWORD.toCharArray()), TestProxySigner.keyId(),
                TestProxySigner.key(), MAX_CLOCK_SKEW_SECONDS, TestProxySigner.key(), AUDIT_ANCHOR_FILE,
                TestSecretKeys.dataKey(), TestSecretKeys.tokenKey());
    }
}

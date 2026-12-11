package mx.uv.fei.securevault.core.config;


import java.util.Arrays;


public final class AppConfig {

    private static final char CLEARED_CHARACTER = '\0';

    private final String serverHost;
    private final int serverPort;
    private final String keystorePath;
    private final char[] keystorePassword;
    private final int threadCount;
    private final int maxLineBytes;
    private final int readTimeoutMillis;
    private final String databaseUrl;
    private final String databaseUser;
    private final char[] databasePassword;

    public AppConfig(String serverHost, int serverPort, String keystorePath, char[] keystorePassword,
                     int threadCount, int maxLineBytes, int readTimeoutMillis,
                     String databaseUrl, String databaseUser, char[] databasePassword) {
        this.serverHost = serverHost;
        this.serverPort = serverPort;
        this.keystorePath = keystorePath;
        this.keystorePassword = Arrays.copyOf(keystorePassword, keystorePassword.length);
        this.threadCount = threadCount;
        this.maxLineBytes = maxLineBytes;
        this.readTimeoutMillis = readTimeoutMillis;
        this.databaseUrl = databaseUrl;
        this.databaseUser = databaseUser;
        this.databasePassword = Arrays.copyOf(databasePassword, databasePassword.length);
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

    public char[] copyKeystorePassword() {
        return Arrays.copyOf(keystorePassword, keystorePassword.length);
    }

    public int getThreadCount() {
        return threadCount;
    }

    public int getMaxLineBytes() {
        return maxLineBytes;
    }

    public int getReadTimeoutMillis() {
        return readTimeoutMillis;
    }

    public String getDatabaseUrl() {
        return databaseUrl;
    }

    public String getDatabaseUser() {
        return databaseUser;
    }

    public char[] copyDatabasePassword() {
        return Arrays.copyOf(databasePassword, databasePassword.length);
    }

    public void clearKeystorePassword() {
        Arrays.fill(keystorePassword, CLEARED_CHARACTER);
    }

    public void clearSecrets() {
        clearKeystorePassword();
        Arrays.fill(databasePassword, CLEARED_CHARACTER);
    }
}

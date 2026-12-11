package mx.uv.fei.securevault.core.config;


import java.util.Arrays;


public final class DatabaseSettings {

    private static final char CLEARED_CHARACTER = '\0';

    private final String url;
    private final String user;
    private final char[] password;

    public DatabaseSettings(String url, String user, char[] password) {
        this.url = url;
        this.user = user;
        this.password = Arrays.copyOf(password, password.length);
    }

    public String getUrl() {
        return url;
    }

    public String getUser() {
        return user;
    }

    public char[] copyPassword() {
        return Arrays.copyOf(password, password.length);
    }

    public void clearPassword() {
        Arrays.fill(password, CLEARED_CHARACTER);
    }
}

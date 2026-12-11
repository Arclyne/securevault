package mx.uv.fei.securevault.core.config;


import java.util.Arrays;


public final class KeystoreSettings {

    private static final char CLEARED_CHARACTER = '\0';

    private final String path;
    private final char[] password;

    public KeystoreSettings(String path, char[] password) {
        this.path = path;
        this.password = Arrays.copyOf(password, password.length);
    }

    public String getPath() {
        return path;
    }

    public char[] copyPassword() {
        return Arrays.copyOf(password, password.length);
    }

    public void clearPassword() {
        Arrays.fill(password, CLEARED_CHARACTER);
    }
}

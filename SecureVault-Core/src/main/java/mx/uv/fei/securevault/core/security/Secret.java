package mx.uv.fei.securevault.core.security;


import java.util.Arrays;


public final class Secret {

    public static final char CLEARED_CHARACTER = '\0';

    private final char[] value;

    public Secret(char[] value) {
        this.value = Arrays.copyOf(value, value.length);
    }

    public static void wipe(char[] characters) {
        Arrays.fill(characters, CLEARED_CHARACTER);
    }

    public char[] copyValue() {
        return Arrays.copyOf(value, value.length);
    }

    public void wipe() {
        wipe(value);
    }
}

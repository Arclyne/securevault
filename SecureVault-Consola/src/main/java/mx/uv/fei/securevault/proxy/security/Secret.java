package mx.uv.fei.securevault.proxy.security;


import java.util.Arrays;


public final class Secret {

    public static final char CLEARED_CHARACTER = '\0';
    public static final byte CLEARED_BYTE = 0;

    private final char[] value;

    public Secret(char[] value) {
        this.value = Arrays.copyOf(value, value.length);
    }

    public static void wipe(char[] characters) {
        Arrays.fill(characters, CLEARED_CHARACTER);
    }

    public static void wipe(byte[] bytes) {
        Arrays.fill(bytes, CLEARED_BYTE);
    }

    public char[] copyValue() {
        return Arrays.copyOf(value, value.length);
    }

    public void wipe() {
        wipe(value);
    }
}

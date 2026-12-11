package mx.uv.fei.securevault.channel;


import java.util.Arrays;


final class Secrets {

    private static final byte CLEARED_BYTE = 0;

    private Secrets() {
    }

    static void wipe(byte[] bytes) {
        Arrays.fill(bytes, CLEARED_BYTE);
    }

    static void requireNotNull(Object value, String message) {
        if (value == null) {
            throw new IllegalArgumentException(message);
        }
    }
}

package mx.uv.fei.securevault.core.security;


import java.util.Arrays;


public final class StoredPassword {

    public static final int HASH_LENGTH = 32;
    public static final int SALT_LENGTH = 16;
    public static final int MIN_ITERATIONS = 100000;
    public static final int MAX_ITERATIONS = 5000000;
    private static final String INVALID_STORED_PASSWORD_MESSAGE =
            "Stored password has an invalid hash, salt or iteration count";

    private final byte[] hash;
    private final byte[] salt;
    private final int iterations;

    public StoredPassword(byte[] hash, byte[] salt, int iterations) {
        if (!isValid(hash, salt, iterations)) {
            throw new IllegalArgumentException(INVALID_STORED_PASSWORD_MESSAGE);
        }
        this.hash = Arrays.copyOf(hash, hash.length);
        this.salt = Arrays.copyOf(salt, salt.length);
        this.iterations = iterations;
    }

    public byte[] copyHash() {
        return Arrays.copyOf(hash, hash.length);
    }

    public byte[] copySalt() {
        return Arrays.copyOf(salt, salt.length);
    }

    public int getIterations() {
        return iterations;
    }

    private static boolean isValid(byte[] hash, byte[] salt, int iterations) {
        return hash != null && hash.length == HASH_LENGTH && salt != null && salt.length == SALT_LENGTH
                && iterations >= MIN_ITERATIONS && iterations <= MAX_ITERATIONS;
    }
}

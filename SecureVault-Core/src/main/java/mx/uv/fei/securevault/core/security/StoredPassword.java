package mx.uv.fei.securevault.core.security;


import java.util.Arrays;


public final class StoredPassword {

    private final byte[] hash;
    private final byte[] salt;
    private final int iterations;

    public StoredPassword(byte[] hash, byte[] salt, int iterations) {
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
}

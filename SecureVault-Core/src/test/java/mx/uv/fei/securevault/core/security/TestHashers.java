package mx.uv.fei.securevault.core.security;


import java.util.concurrent.Semaphore;


public final class TestHashers {

    private static final int NO_PERMITS = 0;
    private static final long NO_WAIT_MILLIS = 0L;

    private TestHashers() {
    }

    public static PasswordHasher saturated() {
        return new PasswordHasher(new Semaphore(NO_PERMITS), NO_WAIT_MILLIS);
    }

    public static PasswordHasher standard() {
        return new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
    }
}

package mx.uv.fei.securevault.core.user;


public final class LockoutPolicy {

    public static final int LOCK_THRESHOLD = 5;
    public static final int MAX_LOCK_EXPONENT = 4;
    public static final int MAX_LOCK_MINUTES = 15;

    private LockoutPolicy() {
    }

    public static boolean locksAccount(int failedAttempts) {
        return failedAttempts >= LOCK_THRESHOLD;
    }
}

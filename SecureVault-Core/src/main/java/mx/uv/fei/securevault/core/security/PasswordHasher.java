package mx.uv.fei.securevault.core.security;


import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import mx.uv.fei.securevault.core.domain.Password;


public final class PasswordHasher {

    public static final int DEFAULT_ITERATIONS = 600000;
    public static final int DEFAULT_MAX_CONCURRENT_HASHES = 4;
    public static final long DEFAULT_PERMIT_WAIT_MILLIS = 3000L;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int HASH_BITS = 256;
    private static final boolean FAIR_ORDER = true;
    private static final String INVALID_CONCURRENCY_MESSAGE = "At least one concurrent password hash is required";

    private final Semaphore permits;
    private final long permitWaitMillis;

    public PasswordHasher(int maxConcurrentHashes, long permitWaitMillis) {
        this(createPermits(maxConcurrentHashes), permitWaitMillis);
    }

    PasswordHasher(Semaphore permits, long permitWaitMillis) {
        this.permits = permits;
        this.permitWaitMillis = permitWaitMillis;
    }

    public PasswordCheck verify(Password password, StoredPassword storedPassword) throws GeneralSecurityException {
        PasswordCheck check = PasswordCheck.BUSY;
        if (acquirePermit()) {
            try {
                check = compare(password, storedPassword);
            } finally {
                permits.release();
            }
        }

        return check;
    }

    private static Semaphore createPermits(int maxConcurrentHashes) {
        if (maxConcurrentHashes < 1) {
            throw new IllegalArgumentException(INVALID_CONCURRENCY_MESSAGE);
        }

        return new Semaphore(maxConcurrentHashes, FAIR_ORDER);
    }

    private boolean acquirePermit() {
        boolean acquired = false;
        try {
            acquired = permits.tryAcquire(permitWaitMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        return acquired;
    }

    private PasswordCheck compare(Password password, StoredPassword storedPassword) throws GeneralSecurityException {
        byte[] expectedHash = storedPassword.copyHash();
        byte[] actualHash = new byte[0];
        PasswordCheck check = PasswordCheck.MISMATCH;
        try {
            actualHash = derive(password, storedPassword);
            if (MessageDigest.isEqual(expectedHash, actualHash)) {
                check = PasswordCheck.MATCH;
            }
        } finally {
            Secret.wipe(expectedHash);
            Secret.wipe(actualHash);
        }

        return check;
    }

    private byte[] derive(Password password, StoredPassword storedPassword) throws GeneralSecurityException {
        char[] characters = password.copyCharacters();
        byte[] salt = storedPassword.copySalt();
        PBEKeySpec specification = new PBEKeySpec(characters, salt, storedPassword.getIterations(), HASH_BITS);
        byte[] derivedHash;
        try {
            derivedHash = SecretKeyFactory.getInstance(ALGORITHM).generateSecret(specification).getEncoded();
        } finally {
            specification.clearPassword();
            Secret.wipe(characters);
            Secret.wipe(salt);
        }

        return derivedHash;
    }
}

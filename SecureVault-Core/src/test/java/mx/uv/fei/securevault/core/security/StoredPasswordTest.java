package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class StoredPasswordTest {

    private static final int SHORT_LENGTH = 8;

    @Test
    public void constructor_CallerWipesHash_KeepsOwnCopy() {
        byte[] hash = hash();
        StoredPassword storedPassword = new StoredPassword(hash, salt(), PasswordHasher.DEFAULT_ITERATIONS);

        Secret.wipe(hash);

        assertArrayEquals(hash(), storedPassword.copyHash());
    }

    @Test
    public void copySalt_CallerWipesCopy_KeepsOwnSalt() {
        StoredPassword storedPassword = new StoredPassword(hash(), salt(), PasswordHasher.DEFAULT_ITERATIONS);

        Secret.wipe(storedPassword.copySalt());

        assertArrayEquals(salt(), storedPassword.copySalt());
    }

    @Test
    public void constructor_ZeroIterations_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new StoredPassword(hash(), salt(), 0));
    }

    @Test
    public void constructor_IterationsBelowMinimum_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new StoredPassword(hash(), salt(), StoredPassword.MIN_ITERATIONS - 1));
    }

    @Test
    public void constructor_IterationsAboveMaximum_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new StoredPassword(hash(), salt(), StoredPassword.MAX_ITERATIONS + 1));
    }

    @Test
    public void constructor_EmptySalt_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new StoredPassword(hash(), new byte[0], PasswordHasher.DEFAULT_ITERATIONS));
    }

    @Test
    public void constructor_ShortHash_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new StoredPassword(new byte[SHORT_LENGTH], salt(), PasswordHasher.DEFAULT_ITERATIONS));
    }

    @Test
    public void constructor_NullHash_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new StoredPassword(null, salt(), PasswordHasher.DEFAULT_ITERATIONS));
    }

    private byte[] hash() {
        return TestPasswords.bytesOf(TestPasswords.OPERATOR_HASH);
    }

    private byte[] salt() {
        return TestPasswords.bytesOf(TestPasswords.OPERATOR_SALT);
    }
}

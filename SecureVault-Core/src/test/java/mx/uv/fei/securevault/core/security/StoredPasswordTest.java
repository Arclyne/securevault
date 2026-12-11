package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import org.junit.jupiter.api.Test;


public class StoredPasswordTest {

    private static final String HASH = "21151775D985810BA597A8804BDA5E56859F9B23959298D96618174A4D61AD5E";
    private static final String SALT = "DD3ABE84C28EF3755A137A40C4085EA4";

    @Test
    public void constructor_CallerWipesHash_KeepsOwnCopy() {
        byte[] hash = TestPasswords.bytesOf(HASH);
        StoredPassword storedPassword = new StoredPassword(hash, TestPasswords.bytesOf(SALT),
                PasswordHasher.DEFAULT_ITERATIONS);

        Secret.wipe(hash);

        assertArrayEquals(TestPasswords.bytesOf(HASH), storedPassword.copyHash());
    }

    @Test
    public void copySalt_CallerWipesCopy_KeepsOwnSalt() {
        StoredPassword storedPassword = new StoredPassword(TestPasswords.bytesOf(HASH), TestPasswords.bytesOf(SALT),
                PasswordHasher.DEFAULT_ITERATIONS);

        Secret.wipe(storedPassword.copySalt());

        assertArrayEquals(TestPasswords.bytesOf(SALT), storedPassword.copySalt());
    }
}

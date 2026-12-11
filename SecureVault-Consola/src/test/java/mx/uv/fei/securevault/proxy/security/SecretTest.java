package mx.uv.fei.securevault.proxy.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import org.junit.jupiter.api.Test;


class SecretTest {

    @Test
    void wipe_StoredValue_ClearsEveryCharacter() {
        Secret secret = new Secret("password".toCharArray());

        secret.wipe();

        assertArrayEquals(new char[8], secret.copyValue());
    }

    @Test
    void constructor_OriginalArrayWiped_KeepsCopy() {
        char[] original = "password".toCharArray();
        Secret secret = new Secret(original);

        Secret.wipe(original);

        assertArrayEquals("password".toCharArray(), secret.copyValue());
    }

    @Test
    void wipe_ByteArray_ClearsEveryByte() {
        byte[] bytes = {1, 2, 3};

        Secret.wipe(bytes);

        assertArrayEquals(new byte[3], bytes);
    }
}

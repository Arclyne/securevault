package mx.uv.fei.securevault.core.security;


public final class TestPasswords {

    public static final String OPERATOR_USERNAME = "operador1";
    public static final String OPERATOR_PASSWORD = "Operador1#2026";
    private static final String OPERATOR_HASH = "21151775D985810BA597A8804BDA5E56859F9B23959298D96618174A4D61AD5E";
    private static final String OPERATOR_SALT = "DD3ABE84C28EF3755A137A40C4085EA4";
    private static final int HEX_RADIX = 16;
    private static final int HEX_DIGITS_PER_BYTE = 2;

    private TestPasswords() {
    }

    public static StoredPassword operatorStoredPassword() {
        return new StoredPassword(bytesOf(OPERATOR_HASH), bytesOf(OPERATOR_SALT), PasswordHasher.DEFAULT_ITERATIONS);
    }

    public static byte[] bytesOf(String hex) {
        byte[] bytes = new byte[hex.length() / HEX_DIGITS_PER_BYTE];
        for (int index = 0; index < bytes.length; index++) {
            int start = index * HEX_DIGITS_PER_BYTE;
            bytes[index] = (byte) Integer.parseInt(hex.substring(start, start + HEX_DIGITS_PER_BYTE), HEX_RADIX);
        }

        return bytes;
    }
}

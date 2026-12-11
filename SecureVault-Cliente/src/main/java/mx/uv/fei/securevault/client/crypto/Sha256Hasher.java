package mx.uv.fei.securevault.client.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;


public final class Sha256Hasher {

    private Sha256Hasher() {
    }

    public static String hashToHex(byte[] data) {
        byte[] hash = createSha256().digest(data);
        StringBuilder hexString = new StringBuilder();
        for (byte currentByte : hash) {
            String hexadecimal = Integer.toHexString(0xff & currentByte);
            if (hexadecimal.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hexadecimal);
        }
        return hexString.toString();
    }

    private static MessageDigest createSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no está disponible en este JDK", e);
        }
    }
}
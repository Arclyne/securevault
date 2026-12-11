package mx.uv.fei.securevault.core.domain;


import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.regex.Pattern;


public final class DocumentHash {

    public static final String DIGEST_ALGORITHM = "SHA-256";
    private static final Pattern VALID_FORMAT = Pattern.compile("^[0-9a-f]{64}$");
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
    private static final int HEX_DIGITS_PER_BYTE = 2;
    private static final int LOW_NIBBLE_OFFSET = 1;
    private static final int HIGH_NIBBLE_SHIFT = 4;
    private static final int NIBBLE_MASK = 0x0f;
    private static final String INVALID_HASH_MESSAGE = "Document hash must be a lowercase hexadecimal SHA-256 digest";
    private static final String DIGEST_UNAVAILABLE_MESSAGE = "SHA-256 is not available in this JDK";

    private final String value;

    private DocumentHash(String value) {
        this.value = value;
    }

    public static DocumentHash of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_HASH_MESSAGE);
        }

        return new DocumentHash(value);
    }

    public static DocumentHash digestOf(byte[] content) {
        return new DocumentHash(toHex(sha256().digest(content)));
    }

    private static MessageDigest sha256() {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance(DIGEST_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(DIGEST_UNAVAILABLE_MESSAGE, e);
        }

        return digest;
    }

    private static String toHex(byte[] bytes) {
        char[] hex = new char[bytes.length * HEX_DIGITS_PER_BYTE];
        for (int index = 0; index < bytes.length; index++) {
            hex[index * HEX_DIGITS_PER_BYTE] = HEX_DIGITS[(bytes[index] >> HIGH_NIBBLE_SHIFT) & NIBBLE_MASK];
            hex[index * HEX_DIGITS_PER_BYTE + LOW_NIBBLE_OFFSET] = HEX_DIGITS[bytes[index] & NIBBLE_MASK];
        }

        return new String(hex);
    }

    public String getValue() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        boolean same = this == other;
        if (!same && other instanceof DocumentHash) {
            same = value.equals(((DocumentHash) other).value);
        }

        return same;
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return value;
    }
}

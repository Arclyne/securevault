package mx.uv.fei.securevault.core.audit;


import java.security.GeneralSecurityException;

import javax.crypto.SecretKey;

import mx.uv.fei.securevault.core.security.MessageAuthenticator;


public final class AuditEntryHasher {

    public static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";
    private static final String HEX_DIGITS = "0123456789abcdef";
    private static final int HIGH_NIBBLE_SHIFT = 4;
    private static final int NIBBLE_MASK = 0x0F;

    private final AuditEntryEncoder encoder = new AuditEntryEncoder();
    private final MessageAuthenticator authenticator;

    public AuditEntryHasher(SecretKey key) {
        this.authenticator = new MessageAuthenticator(key);
    }

    public String hash(AuditLogEntry entry, String previousHash) throws GeneralSecurityException {
        return toHex(authenticator.sign(encoder.encode(entry, previousHash)));
    }

    private String toHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder();
        for (byte value : bytes) {
            hex.append(HEX_DIGITS.charAt((value >> HIGH_NIBBLE_SHIFT) & NIBBLE_MASK));
            hex.append(HEX_DIGITS.charAt(value & NIBBLE_MASK));
        }

        return hex.toString();
    }
}

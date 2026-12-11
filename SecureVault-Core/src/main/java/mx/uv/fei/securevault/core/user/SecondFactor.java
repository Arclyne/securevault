package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.FieldLocation;
import mx.uv.fei.securevault.core.security.Secret;
import mx.uv.fei.securevault.core.security.TotpVerifier;


public final class SecondFactor {

    public static final String USERS_TABLE = "usuarios";
    public static final String TOTP_SECRET_COLUMN = "totp_secreto_cifrado";

    private final FieldCipher cipher;
    private final TotpVerifier verifier;

    public SecondFactor(FieldCipher cipher, TotpVerifier verifier) {
        this.cipher = cipher;
        this.verifier = verifier;
    }

    public static FieldLocation secretLocationOf(Username username) {
        return new FieldLocation(USERS_TABLE, TOTP_SECRET_COLUMN, username.getValue());
    }

    public Optional<Long> matchingStep(UserCredentials account, TotpCode code, Instant now)
            throws GeneralSecurityException {
        Optional<byte[]> sealedSecret = account.getEncryptedTotpSecret();
        Optional<Long> step = Optional.empty();
        if (sealedSecret.isPresent()) {
            byte[] secret = cipher.decrypt(sealedSecret.get(), secretLocationOf(account.getUsername()));
            try {
                step = verifier.matchingStep(secret, code, now);
            } finally {
                Secret.wipe(secret);
            }
        }

        return step;
    }
}
